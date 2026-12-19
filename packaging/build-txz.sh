#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="unraid-agent-ssh"
VERSION="${1:-$(date -u +%Y.%m.%d)}"
BINARY="${2:-$ROOT_DIR/dist/$NAME-linux-amd64}"
OUT_DIR="$ROOT_DIR/dist"
STAGE_DIR="$(mktemp -d)"

cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

if [ ! -f "$BINARY" ]; then
  echo "error: binary not found at $BINARY" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
chmod 0755 "$STAGE_DIR"
mkdir -p "$STAGE_DIR/usr/local/sbin"
mkdir -p "$STAGE_DIR/usr/local/emhttp/plugins/$NAME/event"
mkdir -p "$STAGE_DIR/install"

install -m 0755 "$BINARY" "$STAGE_DIR/usr/local/sbin/$NAME"
install -m 0644 "$ROOT_DIR/plugin/usr/local/emhttp/plugins/$NAME/UnraidAgentSSH.page" \
  "$STAGE_DIR/usr/local/emhttp/plugins/$NAME/UnraidAgentSSH.page"
install -m 0644 "$ROOT_DIR/plugin/usr/local/emhttp/plugins/$NAME/api.php" \
  "$STAGE_DIR/usr/local/emhttp/plugins/$NAME/api.php"
install -m 0755 "$ROOT_DIR/plugin/usr/local/emhttp/plugins/$NAME/event/started" \
  "$STAGE_DIR/usr/local/emhttp/plugins/$NAME/event/started"
install -m 0755 "$ROOT_DIR/plugin/usr/local/emhttp/plugins/$NAME/event/stopping_svcs" \
  "$STAGE_DIR/usr/local/emhttp/plugins/$NAME/event/stopping_svcs"

cat > "$STAGE_DIR/install/slack-desc" <<'EOF'
unraid-agent-ssh: unraid-agent-ssh (Multi-Identity Non-Root SSH for AI Agents)
unraid-agent-ssh:
unraid-agent-ssh: Provides persistent, least-privilege non-root SSH identities on
unraid-agent-ssh: Unraid via an isolated secondary sshd instance and a strict
unraid-agent-ssh: Go command allowlist dispatcher.
unraid-agent-ssh:
unraid-agent-ssh: Native Unraid SSH on port 22 remains untouched.
unraid-agent-ssh:
unraid-agent-ssh: https://github.com/sailingbikeruk/unraid-agent-ssh
unraid-agent-ssh:
unraid-agent-ssh:
EOF

PKG_FILE="$OUT_DIR/${NAME}-${VERSION}.txz"

# Build Slackware-compatible .txz archive (root ownership, never archiving ./ itself).
if tar --version 2>/dev/null | grep -qi "GNU tar"; then
  tar --owner=0 --group=0 -C "$STAGE_DIR" -cJf "$PKG_FILE" install usr
else
  # BSD tar (macOS) + xz
  tar --uid 0 --gid 0 --uname root --gname root -C "$STAGE_DIR" -cf - install usr | xz -9e > "$PKG_FILE"
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA256="$(sha256sum "$PKG_FILE" | awk '{print $1}')"
else
  SHA256="$(shasum -a 256 "$PKG_FILE" | awk '{print $1}')"
fi

echo "$SHA256  $(basename "$PKG_FILE")" > "${PKG_FILE}.sha256"
echo "Built:  $PKG_FILE"
echo "SHA256: $SHA256"

if [ "${3:-}" = "--stamp-plg" ]; then
  PLG_SRC="$ROOT_DIR/plugin/${NAME}.plg"
  PLG_OUT="$OUT_DIR/${NAME}.plg"
  sed -E \
    -e "s|(<!ENTITY version[[:space:]]+\")[^\"]+(\">)|\1${VERSION}\2|" \
    -e "s|(<!ENTITY txzSHA256[[:space:]]+\")[^\"]+(\">)|\1${SHA256}\2|" \
    "$PLG_SRC" > "$PLG_OUT"
  echo "Stamped: $PLG_OUT"
fi
