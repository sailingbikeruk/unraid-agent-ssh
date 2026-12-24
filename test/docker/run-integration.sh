#!/usr/bin/env bash
set -euo pipefail

echo "=== Setting up mock Unraid environment ==="
mkdir -p /boot/config/plugins/unraid-agent-ssh /var/local/emhttp /var/log

cat > /var/local/emhttp/var.ini <<'EOF'
NAME="TestUnraid"
version="7.0.1"
mdState="STARTED"
fsState="Started"
mdNumDisks="2"
mdNumInvalid="0"
sbSyncErrs="0"
regKey="TOP-SECRET-KEY-DO-NOT-LEAK"
EOF

cat > /var/local/emhttp/disks.ini <<'EOF'
["parity"]
name="parity"
device="sdb"
type="Parity"
status="DISK_OK"
temp="35"
numErrors="0"
EOF

printf 'Dec 19 09:00:00 TestUnraid kernel: line 1\nDec 19 09:00:01 TestUnraid kernel: line 2\n' > /var/log/syslog

# Mock docker CLI so we can test container allowlist isolation end-to-end.
cat > /usr/local/bin/docker <<'EOF'
#!/usr/bin/env bash
if [ "$1" = "ps" ]; then
  echo '{"ID":"111111","Names":"plex","Image":"plexinc/pms","State":"running","Status":"Up 2 hours"}'
  echo '{"ID":"222222","Names":"secret-vault","Image":"vault:latest","State":"running","Status":"Up 2 hours"}'
  exit 0
fi
if [ "$1" = "logs" ]; then
  echo "mock-logs for $*"
  exit 0
fi
if [ "$1" = "inspect" ]; then
  echo '[{"Name":"/plex","Args":["--token","ARG-SECRET"],"State":{"Running":true,"Health":{"Status":"healthy","Log":[{"Output":"HEALTH-SECRET"}]}},"Config":{"Image":"plexinc/pms","Env":["PLEX_TOKEN=SUPER-SECRET-TOKEN","DB_PASS=secret123"],"Labels":{"auth":"LABEL-SECRET"}}}]'
  exit 0
fi
if [ "$1" = "restart" ]; then
  echo "restarted ${*: -1}"
  exit 0
fi
echo "unexpected docker call: $*" >&2
exit 1
EOF
chmod 0755 /usr/local/bin/docker

echo "=== Generating test SSH client keys ==="
KEY_DIR="$(mktemp -d)"
ssh-keygen -q -t ed25519 -N "" -f "$KEY_DIR/diag_key"
ssh-keygen -q -t ed25519 -N "" -f "$KEY_DIR/docker_key"
DIAG_PUB="$(cat "$KEY_DIR/diag_key.pub")"
DOCKER_PUB="$(cat "$KEY_DIR/docker_key.pub")"

echo "=== Provisioning identities via unraid-agent-ssh config ==="
/usr/local/sbin/unraid-agent-ssh config upsert-identity <<EOF >/dev/null
{
  "username": "agent-diag",
  "enabled": true,
  "preset": "readonly-diagnostics",
  "public_keys": ["$DIAG_PUB"],
  "capabilities": {
    "diagnostics": {"enabled": true, "array": true, "system": true, "zfs": true, "smart": true, "syslog": true},
    "docker": {"enabled": false, "allowed_containers": [], "actions": []}
  }
}
EOF

/usr/local/sbin/unraid-agent-ssh config upsert-identity <<EOF >/dev/null
{
  "username": "agent-docker",
  "enabled": true,
  "preset": "docker-scoped",
  "public_keys": ["$DOCKER_PUB"],
  "capabilities": {
    "diagnostics": {"enabled": false},
    "docker": {"enabled": true, "allowed_containers": ["plex"], "actions": ["ps", "logs", "inspect", "restart"]}
  }
}
EOF

/usr/local/sbin/unraid-agent-ssh status

echo "=== Test 0: Process isolation from native Unraid rc.sshd ==="
DAEMON_PID="$(cat /run/unraid-agent-ssh/daemon.pid)"
if [ "$(cat "/proc/$DAEMON_PID/comm")" != "agent-ssh-d" ]; then
  echo "FAIL: expected daemon comm=agent-ssh-d, got $(cat "/proc/$DAEMON_PID/comm")" >&2
  exit 1
fi
if pidof sshd >/dev/null 2>&1; then
  echo "FAIL: pidof sshd matched plugin daemon!" >&2
  exit 1
fi
if pgrep sshd >/dev/null 2>&1; then
  echo "FAIL: pgrep sshd matched plugin daemon!" >&2
  exit 1
fi
if pgrep -f sshd >/dev/null 2>&1; then
  echo "FAIL: pgrep -f sshd matched plugin daemon!" >&2
  exit 1
fi
pgrep -x agent-ssh-d | grep -qx "$DAEMON_PID"

# Verify coexistence with native /usr/sbin/sshd (simulating Unraid rc.sshd restart)
ssh-keygen -A >/dev/null 2>&1
mkdir -p /run/sshd
/usr/sbin/sshd -o PidFile=/var/run/sshd.pid
NATIVE_PID="$(cat /var/run/sshd.pid)"
kill "$NATIVE_PID"
for _ in $(seq 1 20); do
  kill -0 "$NATIVE_PID" 2>/dev/null || break
  sleep 0.1
done
if pidof sshd >/dev/null 2>&1 || pgrep sshd >/dev/null 2>&1; then
  echo "FAIL: after stopping native sshd, rc.sshd checks would falsely detect plugin daemon!" >&2
  exit 1
fi
/usr/sbin/sshd -o PidFile=/var/run/sshd.pid
NATIVE_PID="$(cat /var/run/sshd.pid)"
kill -0 "$NATIVE_PID"
kill -0 "$DAEMON_PID"

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -p 2222"

echo "=== Test 1: agent-diag allowed commands ==="
OUT_CAP="$(ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "capabilities --json")"
echo "$OUT_CAP" | grep -q '"username": "agent-diag"'

OUT_ARR="$(ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "array-status --json")"
echo "$OUT_ARR" | grep -q '"server_name": "TestUnraid"'
if echo "$OUT_ARR" | grep -q "TOP-SECRET-KEY"; then
  echo "FAIL: regKey leaked in array-status!" >&2
  exit 1
fi

OUT_SYS="$(ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "syslog --lines 5")"
echo "$OUT_SYS" | grep -q "line 2"

echo "=== Test 2: agent-diag denied commands & injection ==="
if ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "uptime; id" >/dev/null 2>&1; then
  echo "FAIL: shell injection was not denied!" >&2
  exit 1
fi
if ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "docker ps" >/dev/null 2>&1; then
  echo "FAIL: docker ps should be denied for agent-diag!" >&2
  exit 1
fi

echo "=== Test 3: agent-docker container allowlist isolation ==="
OUT_PS="$(ssh $SSH_OPTS -i "$KEY_DIR/docker_key" agent-docker@127.0.0.1 "docker ps")"
echo "$OUT_PS" | grep -q "plex"
if echo "$OUT_PS" | grep -q "secret-vault"; then
  echo "FAIL: secret-vault leaked in filtered docker ps!" >&2
  exit 1
fi

OUT_INSPECT="$(ssh $SSH_OPTS -i "$KEY_DIR/docker_key" agent-docker@127.0.0.1 "docker inspect plex")"
echo "$OUT_INSPECT" | grep -q '"Image": "plexinc/pms"'
echo "$OUT_INSPECT" | grep -q '"Status": "healthy"'
for SECRET in SUPER-SECRET-TOKEN ARG-SECRET HEALTH-SECRET LABEL-SECRET; do
  if echo "$OUT_INSPECT" | grep -q "$SECRET"; then
    echo "FAIL: secret $SECRET leaked in docker inspect!" >&2
    exit 1
  fi
done

OUT_RESTART="$(ssh $SSH_OPTS -i "$KEY_DIR/docker_key" agent-docker@127.0.0.1 "docker restart plex")"
echo "$OUT_RESTART" | grep -q "restarted plex"

if ssh $SSH_OPTS -i "$KEY_DIR/docker_key" agent-docker@127.0.0.1 "docker restart secret-vault" >/dev/null 2>&1; then
  echo "FAIL: disallowed container restart succeeded!" >&2
  exit 1
fi

echo "=== Test 4: Kill switch de-provisioning (M2) ==="
/usr/local/sbin/unraid-agent-ssh config save-settings <<'EOF' >/dev/null
{"enabled": false, "port": 2222, "listen_address": "0.0.0.0", "max_log_lines": 500, "command_timeout_sec": 30}
EOF
if [ -f /etc/sudoers.d/unraid-agent-ssh ]; then
  echo "FAIL: sudoers rule still exists when daemon is disabled!" >&2
  exit 1
fi
if id agent-diag >/dev/null 2>&1; then
  echo "FAIL: managed user still exists when daemon is disabled!" >&2
  exit 1
fi
# Re-enable and verify recovery
/usr/local/sbin/unraid-agent-ssh config save-settings <<'EOF' >/dev/null
{"enabled": true, "port": 2222, "listen_address": "0.0.0.0", "max_log_lines": 500, "command_timeout_sec": 30}
EOF
ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "uptime" >/dev/null

echo "=== Test 5: Audit log verification ==="
HUGE_CMD="badcmd $(printf 'X%.0s' {1..4096})"
if ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "$HUGE_CMD" >/dev/null 2>&1; then
  echo "FAIL: oversized refused command should be denied!" >&2
  exit 1
fi
AUDIT="$(/usr/local/sbin/unraid-agent-ssh audit --tail 20 --json)"
echo "$AUDIT" | grep -q '"decision": "allow"'
echo "$AUDIT" | grep -q '"decision": "deny"'
echo "$AUDIT" | grep -q '\[truncated '

echo "=== Test 6: Legacy sshd.pid upgrade migration ==="
/usr/local/sbin/unraid-agent-ssh stop >/dev/null
sed 's|daemon.pid|sshd.pid|' /etc/unraid-agent-ssh/daemon.conf > /etc/unraid-agent-ssh/sshd_config
/usr/sbin/sshd -f /etc/unraid-agent-ssh/sshd_config
LEGACY_PID="$(cat /run/unraid-agent-ssh/sshd.pid)"
kill -0 "$LEGACY_PID"
/usr/local/sbin/unraid-agent-ssh apply >/dev/null
if kill -0 "$LEGACY_PID" 2>/dev/null; then
  echo "FAIL: legacy sshd process ($LEGACY_PID) was not stopped during upgrade apply!" >&2
  exit 1
fi
if [ -e /run/unraid-agent-ssh/sshd.pid ] || [ -e /etc/unraid-agent-ssh/sshd_config ]; then
  echo "FAIL: legacy sshd.pid or sshd_config still exists after apply!" >&2
  exit 1
fi
# Native sshd must remain untouched throughout upgrade migration.
kill -0 "$NATIVE_PID"
ssh $SSH_OPTS -i "$KEY_DIR/diag_key" agent-diag@127.0.0.1 "uptime" >/dev/null

echo "=== Test 7: Clean uninstall ==="
/usr/local/sbin/unraid-agent-ssh uninstall
if id agent-diag >/dev/null 2>&1; then
  echo "FAIL: agent-diag user still exists after uninstall!" >&2
  exit 1
fi
if [ -e /usr/local/libexec/unraid-agent-ssh/agent-ssh-d ]; then
  echo "FAIL: staged daemon binary still exists after uninstall!" >&2
  exit 1
fi
kill -0 "$NATIVE_PID"

echo "ALL INTEGRATION TESTS PASSED!"
