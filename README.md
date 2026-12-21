# unraid-agent-ssh

Persistent, least-privilege **multi-identity non-root SSH** for AI agents and automation tools on **Unraid** (targeting Unraid 7.x+, compatible with 6.12+).

## Why

Unraid's built-in SSH is `root`-only and its root filesystem lives in RAM (wiped on reboot). Giving AI agents `root` SSH or raw `/var/run/docker.sock` access is unsafe.

`unraid-agent-ssh` runs an **isolated secondary OpenSSH daemon** (default port `2222`, leaving Unraid's native port `22` untouched) backed by a single static Go binary with a **root-enforced policy boundary**:

- **Zero shell execution:** Commands arrive via `ForceCommand` and are parsed with a strict shell-free tokenizer that rejects `; | & $ > <` and backticks.
- **Root-enforced sudo boundary:** A single wildcard-free `/etc/sudoers.d/unraid-agent-ssh` rule lets managed agent users invoke only `/usr/local/sbin/unraid-agent-ssh run`. Running as `root`, `run` trusts only `SUDO_USER`, reads root-owned flash config, logs every allow/deny decision to root-owned `/var/log/unraid-agent-ssh/audit.log`, and drops privileges for commands that do not need root.
- **Persistent across reboots:** Identities, public keys, settings, and SSH host keys persist on `/boot/config/plugins/unraid-agent-ssh/` (host keys are staged to RAM at `0600` and verified via `ssh-keygen -y` to work cleanly with Unraid's FAT32 `/boot` flash drive; note that because `/boot` is FAT32, physical or `root` access to the flash drive can read persisted host keys, though non-root agents have no arbitrary file read).
- **Composable capabilities (v1):**
  - **Read-only host diagnostics:** `array-status` (filtered `var.ini`/`disks.ini` health fields—never leaks registration keys or passwords), `uptime`, `uname`, `df`, `free`, `lsblk`, `zpool status|list`, `zfs list`, `smartctl` (validated block devices only), and `syslog` (clamped line count).
  - **Scoped Docker control:** `docker ps` (filtered in Go to allowlisted containers only), `docker logs`, `docker inspect` (returns a fixed list of status, port and mount fields; environment, arguments, labels and health checks are left out because they can hold secrets/API keys), and `docker restart` strictly restricted to an explicit per-identity container allowlist.
  - **Built-in self-discovery:** `capabilities [--json]` / `help` tells an AI agent exactly what it is allowed to run.

## Repository Layout

- `cmd/unraid-agent-ssh/` — CLI entrypoint (`dispatch`, `run`, `apply`, `start|stop|restart|status`, `config`, `audit`, `uninstall`)
- `internal/config/` — JSON schema, OpenSSH key/username/container validation, atomic flash store
- `internal/policy/` — Strict tokenizer and capability/flag/argument allowlist engine
- `internal/runner/` — Safe `exec.Command` execution, filtered Unraid `array-status`, Go-filtered `docker ps`
- `internal/audit/` — Root-owned JSONL audit logger and tail reader
- `internal/system/` — User/group reconciliation, FAT32-safe host key staging, `sshd -t` & `visudo -c` validation
- `plugin/` — Unraid `.plg` manifest, WebGUI (`Settings -> Network Services -> Agent SSH`), CSRF-verified `api.php`, and array lifecycle hooks
- `packaging/` — Reproducible Slackware `.txz` packager and Community Applications XML templates
- `test/docker/` — Full Linux + OpenSSH + `sudo` end-to-end integration test harness

## Testing Locally

```bash
# Run Go unit tests (or use `make docker-unit` if Go isn't installed locally)
make test

# Run full end-to-end SSH + sudo + allowlist integration tests in Docker
make docker-test

# Build static linux/amd64 binary and Slackware .txz package
make txz
```

## Installing on Unraid (Development / Release)

1. Push a release tag (e.g. `v2026.12.19`) to trigger GitHub Actions, which builds the static Go binary and `.txz` package with its `.sha256` checksum.
2. Update `txzSHA256` and `version` in `plugin/unraid-agent-ssh.plg`.
3. In Unraid WebGUI, go to **Plugins -> Install Plugin** and paste:
   ```
   https://raw.githubusercontent.com/sailingbikeruk/unraid-agent-ssh/main/plugin/unraid-agent-ssh.plg
   ```
4. Configure identities under **Settings -> Network Services -> Agent SSH**.

## License

MIT — see [LICENSE](LICENSE).
