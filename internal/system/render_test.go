package system

import (
	"strings"
	"testing"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

func TestRenderSSHDConfigAndSudoers(t *testing.T) {
	paths := config.DefaultPaths()
	settings := config.DefaultSettings()
	cfg := RenderSSHDConfig(paths, settings, []string{"agent-diag", "agent-docker"})

	mustContain := []string{
		"Port 2222",
		"PermitRootLogin no",
		"PasswordAuthentication no",
		"AllowTcpForwarding no",
		"AllowUsers agent-diag agent-docker",
		"ForceCommand /usr/local/sbin/unraid-agent-ssh dispatch",
		"HostKey /etc/unraid-agent-ssh/host_keys/ssh_host_ed25519_key",
	}
	for _, want := range mustContain {
		if !strings.Contains(cfg, want) {
			t.Errorf("sshd_config missing %q\nfull config:\n%s", want, cfg)
		}
	}

	sudoers := RenderSudoers(paths)
	if !strings.Contains(sudoers, "%unraid-agent-ssh ALL=(root) NOPASSWD: /usr/local/sbin/unraid-agent-ssh run") {
		t.Errorf("unexpected sudoers content:\n%s", sudoers)
	}
	if strings.Contains(sudoers, "*") {
		t.Errorf("sudoers rule must not contain wildcards:\n%s", sudoers)
	}
	if !strings.Contains(sudoers, "!requiretty") {
		t.Errorf("sudoers rule should set !requiretty:\n%s", sudoers)
	}
}

func TestSafeRemoveAllGuard(t *testing.T) {
	for _, bad := range []string{"/", "/etc", "/var/log", "relative/unraid-agent-ssh"} {
		if err := safeRemoveAll(bad); err == nil {
			t.Errorf("expected safeRemoveAll(%q) to refuse", bad)
		}
	}
	dir := t.TempDir() + "/unraid-agent-ssh-test"
	if err := safeRemoveAll(dir); err != nil {
		t.Errorf("expected safeRemoveAll(%q) to succeed, got: %v", dir, err)
	}
}
