package system

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

const keyOptionsPrefix = "no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc"

// RenderSSHDConfig generates the hardened secondary sshd_config.
func RenderSSHDConfig(paths config.Paths, settings config.Settings, enabledUsers []string) string {
	var b strings.Builder
	b.WriteString("# Managed by unraid-agent-ssh. Do not edit manually.\n")
	fmt.Fprintf(&b, "Port %d\n", settings.Port)
	if settings.ListenAddress != "" {
		fmt.Fprintf(&b, "ListenAddress %s\n", settings.ListenAddress)
	}
	fmt.Fprintf(&b, "PidFile %s\n", paths.PIDFile())
	fmt.Fprintf(&b, "HostKey %s\n", filepath.Join(paths.EtcDir, "host_keys", "ssh_host_ed25519_key"))
	fmt.Fprintf(&b, "HostKey %s\n", filepath.Join(paths.EtcDir, "host_keys", "ssh_host_rsa_key"))
	b.WriteString("\n")
	b.WriteString("PermitRootLogin no\n")
	b.WriteString("PasswordAuthentication no\n")
	b.WriteString("KbdInteractiveAuthentication no\n")
	b.WriteString("PubkeyAuthentication yes\n")
	b.WriteString("AuthenticationMethods publickey\n")
	b.WriteString("PermitEmptyPasswords no\n")
	b.WriteString("PermitUserEnvironment no\n")
	b.WriteString("PermitUserRC no\n")
	b.WriteString("StrictModes yes\n")
	b.WriteString("MaxAuthTries 3\n")
	b.WriteString("LoginGraceTime 20\n")
	b.WriteString("ClientAliveInterval 60\n")
	b.WriteString("ClientAliveCountMax 2\n")
	b.WriteString("AllowTcpForwarding no\n")
	b.WriteString("AllowAgentForwarding no\n")
	b.WriteString("X11Forwarding no\n")
	b.WriteString("PermitTunnel no\n")
	b.WriteString("GatewayPorts no\n")
	b.WriteString("PermitTTY no\n")
	b.WriteString("PrintMotd no\n")
	b.WriteString("PrintLastLog no\n")
	b.WriteString("SyslogFacility AUTH\n")
	b.WriteString("LogLevel INFO\n")
	fmt.Fprintf(&b, "AuthorizedKeysFile %s/%%u\n", paths.AuthorizedKeysDir())
	if len(enabledUsers) > 0 {
		fmt.Fprintf(&b, "AllowUsers %s\n", strings.Join(enabledUsers, " "))
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "ForceCommand %s dispatch\n", paths.BinaryPath)
	return b.String()
}

// RenderAuthorizedKeys renders a user's authorized_keys file with hardened key options.
func RenderAuthorizedKeys(publicKeys []string) string {
	var b strings.Builder
	for _, k := range publicKeys {
		fmt.Fprintf(&b, "%s %s\n", keyOptionsPrefix, strings.TrimSpace(k))
	}
	return b.String()
}

// RenderSudoers generates the single wildcard-free sudoers.d rule.
func RenderSudoers(paths config.Paths) string {
	var b strings.Builder
	b.WriteString("# Managed by unraid-agent-ssh. Do not edit manually.\n")
	fmt.Fprintf(&b, "Defaults:%%%s !requiretty, env_keep += \"SSH_ORIGINAL_COMMAND SSH_CONNECTION\"\n", config.ManagedGroup)
	fmt.Fprintf(&b, "%%%s ALL=(root) NOPASSWD: %s run\n", config.ManagedGroup, paths.BinaryPath)
	return b.String()
}
