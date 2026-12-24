# Unraid Multi-Identity Non-Root SSH for Agents — Design Spec & Handoff

## 1. Goal

Build a tool specifically for **Unraid** that enables **multiple persistent SSH identities**—including **non-root, least-privilege identities**—so AI agents and automation tools can perform specific, scoped functions on an Unraid server without being granted `root` access, packaged cleanly for submission to **Unraid Community Applications (CA)**.

---

## 2. Unraid-Specific Constraints & Security Realities

Any solution targeting Unraid must account for how the OS works:

1. **RAM-based OS (ephemeral root filesystem):**
   - `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/ssh/sshd_config`, `/etc/sudoers.d/`, and `/home/*` are wiped and recreated on every reboot.
   - All configuration, identity definitions, public keys, and policies must persist on the USB flash drive (e.g. `/boot/config/plugins/<plugin-name>/`) and be re-applied cleanly at boot.
2. **Native SSH is intentionally `root`-only:**
   - Unraid’s built-in WebGUI users get `/bin/false` shells and cannot SSH in.
   - Modifying Unraid’s native `/etc/ssh/sshd_config` on port 22 is fragile across OS upgrades, risks locking the user out of root SSH, and attracts extra scrutiny during CA plugin review.
3. **"Non-root" alone is not sufficient isolation on Unraid:**
   - Most Unraid array shares are owned by `nobody:users` (`99:100`) with permissive group/world modes (`0775`/`0777`/`0666`). Adding an agent user to the `users` group (`GID 100`) can unintentionally expose far more data than intended.
   - Granting direct access to `/var/run/docker.sock` is effectively equivalent to `root` (anyone with Docker socket access can mount `/` into a privileged container).
   - Therefore, agent identities need **capability scoping** (command allowlisting, forced commands, chroot/SFTP scoping, or socket-proxy filtering), not just a non-root UID.

---

## 3. Architectural Options

### Option A (Recommended for Host + Docker + Share Tasks): Native Unraid Plugin (`.plg` + WebGUI)
Best if agents need host-level Unraid visibility/actions (e.g., array/SMART/ZFS status, host logs, restarting specific Docker containers, running specific User Scripts, or scoped file access).

- **Isolated secondary OpenSSH daemon (`agent-ssh-d`)** running on a dedicated port (default e.g. `2222`), launched from a staged copy of Unraid's built-in OpenSSH binary (`/usr/sbin/sshd` -> `/usr/local/libexec/unraid-agent-ssh/agent-ssh-d`) with its own config (`daemon.conf`), PID file (`daemon.pid`), and host keys. Using a dedicated binary copy avoids colliding with Unraid's `/etc/rc.d/rc.sshd` process checks (`pidof`/`pgrep`), leaving native Unraid SSH on port 22 untouched.
- **Persistent identity registry** on `/boot/config/plugins/<plugin-name>/` re-provisioned at boot via Unraid plugin event hooks (`started` / boot install).
- **Least-privilege enforcement per identity** using OpenSSH `Match User` + `ForceCommand` (and/or `authorized_keys` options: `no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty`) routing into a **small, auditable allowlisted command dispatcher** and tightly constrained `/etc/sudoers.d/` rules.
- **Unraid WebGUI Settings page** to manage identities, public keys, capability profiles, enable/disable toggles, and view an audit log.

### Option B (Simpler, Stricter Host Isolation): Docker Container on CA
Best if agents only need scoped SFTP/file access to specific bind-mounted shares, git workspaces, or restricted Docker API calls via a Docker Socket Proxy (e.g., `tecnativa/docker-socket-proxy`), with **no** need to run native host binaries (`zpool`, `smartctl`, `mdcmd`, `virsh`).

- Zero risk to host OS or boot process.
- Much faster and simpler approval in Community Applications (container templates vs. manual plugin security review).

---

## 4. Finalized v1 Design (`unraid-agent-ssh`)

### 4.1 Flash & Runtime File Layout
- **Persistent config (USB flash):**
  - `/boot/config/plugins/unraid-agent-ssh/settings.json` — daemon port (default `2222`), bind address/interface, global logging toggle, max log lines (`0600` `root:root`).
  - `/boot/config/plugins/unraid-agent-ssh/identities.json` — identity definitions, composable capabilities, allowed containers/actions, enabled state (`0600` `root:root`).
  - `/boot/config/plugins/unraid-agent-ssh/keys/<username>.pub` — SSH public keys per identity (`0600` `root:root`).
  - `/boot/config/plugins/unraid-agent-ssh/host_keys/` — persistent SSH host keys for the secondary daemon (`0600` `root:root`, so agent `known_hosts` stays stable across reboots).
- **Installed binaries & plugin files (RAM, unpacked from `.txz`):**
  - `/usr/local/sbin/unraid-agent-ssh` — single static Go binary (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`, SHA256-verified in `.plg`).
  - `/usr/local/emhttp/plugins/unraid-agent-ssh/` — Unraid WebGUI `.page`, thin PHP API endpoint, assets, and event scripts (`event/started`, `event/stopping_svcs`).
- **Runtime (RAM):**
  - `/usr/local/libexec/unraid-agent-ssh/agent-ssh-d` — staged copy of `/usr/sbin/sshd` (distinct path, inode, `comm`, and `cmdline` so Unraid's `/etc/rc.d/rc.sshd` never mistakes it for native port-22 `sshd`).
  - `/etc/unraid-agent-ssh/daemon.conf` — generated from `settings.json` + `identities.json`.
  - `/run/unraid-agent-ssh/daemon.pid`
  - `/run/unraid-agent-ssh/authorized_keys/<username>` — root-owned `0644` generated key files referenced via `AuthorizedKeysFile /run/unraid-agent-ssh/authorized_keys/%u` (avoids needing persistent `/home/<user>` directories on flash or array).
  - `/etc/sudoers.d/unraid-agent-ssh` — strictly generated, wildcard-free rule validated with `visudo -c` before activation.
  - `/var/log/unraid-agent-ssh/audit.log` — root-owned (`0640`) JSON-lines audit log recording timestamp, identity, client IP, requested command, allow/deny decision, and exit code.

### 4.2 Hardened `sshd_config` Baseline & Root-Enforced Policy Boundary
- Secondary `sshd` settings:
  - `Port 2222` (configurable; disallow `22` to prevent collision with native Unraid SSH)
  - `PermitRootLogin no`
  - `PasswordAuthentication no`
  - `KbdInteractiveAuthentication no`
  - `PubkeyAuthentication yes`
  - `PermitUserEnvironment no`
  - `PermitUserRC no`
  - `AuthorizedKeysFile /run/unraid-agent-ssh/authorized_keys/%u`
  - `AllowUsers <explicit list of enabled managed identities>`
  - `AllowTcpForwarding no`
  - `AllowAgentForwarding no`
  - `X11Forwarding no`
  - `PermitTunnel no`
  - `ForceCommand /usr/local/sbin/unraid-agent-ssh dispatch`
- **Root-enforced policy boundary:**
  - `dispatch` runs as the unprivileged agent user (`UID 20000+`, member of dedicated `unraid-agent-ssh` group only — never `users` or `docker`) and invokes `sudo -n /usr/local/sbin/unraid-agent-ssh run`.
  - `/etc/sudoers.d/unraid-agent-ssh` grants **one wildcard-free rule**:
    ```sudoers
    Defaults!/usr/local/sbin/unraid-agent-ssh env_keep += "SSH_ORIGINAL_COMMAND SSH_CONNECTION"
    %unraid-agent-ssh ALL=(root) NOPASSWD: /usr/local/sbin/unraid-agent-ssh run
    ```
  - Running as `root`, `run` trusts only `SUDO_USER` (set by `sudo`), loads root-owned `identities.json` (`0600`), validates the identity is enabled, strictly parses and authorizes `SSH_ORIGINAL_COMMAND`, writes the root-owned `audit.log`, and executes the target binary directly via `exec.Command` (never `/bin/sh -c`, sanitized `PATH`, dropping privileges back to `SUDO_UID`/`SUDO_GID` where root is not needed).
  - Agents cannot read other agents' configurations or forge/modify `audit.log`.

### 4.3 Identity & Composable Capability Model
Each managed identity has:
- `username` — validated strict regex `^agent-[a-z0-9_-]{1,20}$`, never colliding with system/Unraid GUI users.
- `uid` / `gid` — allocated in a dedicated reserved range (`20000–20999`), locked password (`!`), shell `/bin/bash` (constrained by `ForceCommand`), primary group per-user + supplementary group `unraid-agent-ssh` only.
- `enabled` — `true` / `false` (instant kill switch).
- `public_keys[]` — validated OpenSSH public keys (`ssh-ed25519`, `ecdsa-sha2-*`, `ssh-rsa`).
- `capabilities` — composable capability toggles (with WebGUI quick-select starter presets: **`readonly-diagnostics`**, **`docker-scoped`**, **`diagnostics-and-docker`**; schema extensible for future `sftp` / `custom` capabilities):
  1. **`diagnostics`** (`enabled: bool`, optional fine-grained toggles for `array`, `zfs`, `smart`, `system`, `syslog`):
     - `array-status` / `unraid-status` — Go-parsed summary of `/var/local/emhttp/var.ini` and `disks.ini` **strictly filtered to safe health fields** (array state, disk count/invalid count, parity sync status/errors, Unraid version, disk status/temps; never exposes raw `var.ini` keys/tokens/SMTP config).
     - System metrics: `uptime`, `uname` (`-a`, `-r`, `-s`, `-m`), `df` (`-h`, `-T`, `-P`), `free` (`-m`, `-h`, `-b`), `lsblk` (read-only output flags).
     - ZFS (when present): `zpool status`, `zpool list`, `zfs list` (read-only flags).
     - SMART: `smartctl` (`-H`, `-i`, `-A`, `-a`, `-j`) limited strictly to validated block devices (`^/dev/(sd[a-z]+|nvme[0-9]+n[0-9]+)$`).
     - Syslog: `syslog` (with optional `--lines N`) or `tail -n <N> /var/log/syslog` (clamped to configured max lines, default `500`).
  2. **`docker`** (`enabled: bool`, `allowed_containers: []string`, `actions: []string` subset of `["ps", "logs", "inspect", "restart"]`):
     - Container names validated strictly (`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`) and checked against `allowed_containers`.
     - `docker ps` — filtered strictly to `allowed_containers` (never leaks unrelated containers).
     - `docker logs [--tail N] [--since <dur>] [--timestamps] <container>` — allowlisted container only, rejects `-f`/`--follow`, clamps `--tail`.
     - `docker inspect <container>` — allowlisted container only; returns a fixed list of safe fields (`inspectFields`) so container secrets/tokens/API keys are never leaked to agents.
     - `docker restart <container>` — allowlisted container only, requires `restart` in `actions`.
  3. **Built-in introspection (always allowed for enabled identities):**
     - `capabilities` / `help` (optional `--json`) — prints the calling identity's allowed commands, flags, and container allowlist so AI agents can self-discover their scope.

### 4.4 Command Dispatcher Safety Rules
- Reads `SSH_ORIGINAL_COMMAND` (empty command prints usage/capabilities hint and exits cleanly).
- Parses tokens with a strict shell-word tokenizer (rejects shell metacharacters `;`, `|`, `&`, `` ` ``, `$(`, `>`, `<`, `\n`; no `eval`, no `sh -c`).
- Matches command + subcommand + explicit flag allowlist + validated positional arguments against the identity's enabled capabilities.
- Logs every attempt (allowed and denied) as structured JSON to `/var/log/unraid-agent-ssh/audit.log` and optionally `syslog`.
- Executes allowed commands with absolute binary paths, explicit argv slices, clean environment, and command timeouts.

### 4.5 Unraid WebGUI & Plugin Lifecycle
- Located under **Settings -> Agent SSH** (`UnraidAgentSSH.page`) targeting **Unraid 7.x+** (compatible with 6.12+ where straightforward).
- **Thin PHP frontend + single Go backend:**
  - PHP validates `csrf_token` on every POST/state-changing request, forwards structured JSON payloads to `/usr/local/sbin/unraid-agent-ssh` via `proc_open` (argv array, never shell interpolation), and escapes all rendered HTML output.
  - All config validation, user provisioning, `daemon.conf` / `sudoers.d` generation (`agent-ssh-d -t` + `visudo -c`), daemon management (`apply`, `start`, `stop`, `restart`, `status`), and audit log reading live in the unit-tested Go binary.
- **Clean lifecycle:**
  - `.plg` installs a versioned `.txz` Slackware package built via GitHub Actions and verified by SHA256.
  - Boot/array hook (`event/started` and plugin install) runs `unraid-agent-ssh apply` to recreate managed users, stage `agent-ssh-d`, regenerate `daemon.conf` + `sudoers.d`, and start the secondary daemon.
  - Uninstall runs `unraid-agent-ssh uninstall` to stop `agent-ssh-d`, remove the staged binary, managed users (`userdel`), `/etc/sudoers.d/unraid-agent-ssh`, and runtime files, and leave native Unraid SSH (port 22) untouched.

---

## 5. Community Applications (CA) Submission Checklist

Submissions are managed via `https://ca.unraid.net`:

- [ ] **Public, active GitHub repository** with an **OSI-approved open-source license** (MIT / GPLv3).
- [ ] **`ca_profile.xml`** at repository root with author profile and support metadata.
- [ ] **CA XML template** (`<Plugin>` with `<PluginURL>` pointing to `.plg`, `<Name>`, `<Overview>`, `<Description>`, `<Category>`, `<Icon>`, `<Support>`, `<Project>`).
- [ ] **Unraid Forum support thread** created and linked in `<Support>`.
- [ ] **Manual plugin review readiness:**
  - Transparent, auditable source code (no opaque precompiled blobs unless built reproducibly via GitHub Actions with verifiable SHA256 hashes).
  - Strict adherence to Unraid WebGUI security guidelines (CSRF, XSS, command injection prevention).
  - Non-destructive coexistence with native Unraid SSH (port 22) and Unraid share users.

---

## 6. Finalized v1 Design Decisions

All design decisions are locked for v1 scaffolding:
1. **Target agent workflows (v1):** Read-only host diagnostics (array, ZFS, SMART, disk/mem, syslog) + scoped Docker control (`ps`, `logs`, `inspect`, `restart` on allowlisted containers). Composable capability flags with starter presets (`readonly-diagnostics`, `docker-scoped`, `diagnostics-and-docker`). Schema stays extensible for future `sftp-scoped` and `custom-allowlist` capabilities.
2. **Packaging choice:** **Option A — Native Unraid Plugin** (`.plg` + Slackware `.txz` + Unraid WebGUI).
3. **Plugin name & target OS:** **`unraid-agent-ssh`**, targeting **Unraid 7.x+** (6.12+ compatible where straightforward).
4. **Core engine & dispatcher:** Single static **Go** binary (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`) built reproducibly via GitHub Actions with SHA256 verification in `.plg`. Thin PHP WebGUI delegates validation and system operations to Go via `proc_open`.
5. **Command interface & output handling:** Familiar CLI commands (`zpool status`, `smartctl -H /dev/sda`, `docker logs --tail 100 <container>`, etc.) with strict flag/argument allowlists + built-in `capabilities` / `help` introspection. `array-status` filters Unraid `var.ini`/`disks.ini` to safe health fields; `docker inspect` returns a fixed list of safe fields to prevent container secret leakage.
6. **Testing setup:** Live Unraid server for `.plg` installs, WebGUI, and SSH verification, backed by Go unit tests and a local Docker/Linux `sshd` integration harness.
