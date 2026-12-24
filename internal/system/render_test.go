package system

import (
	"os"
	"path/filepath"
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
		"PidFile /run/unraid-agent-ssh/daemon.pid",
		"PermitRootLogin no",
		"PasswordAuthentication no",
		"AllowTcpForwarding no",
		"AllowUsers agent-diag agent-docker",
		"ForceCommand /usr/local/sbin/unraid-agent-ssh dispatch",
		"HostKey /etc/unraid-agent-ssh/host_keys/ssh_host_ed25519_key",
	}
	for _, want := range mustContain {
		if !strings.Contains(cfg, want) {
			t.Errorf("daemon config missing %q\nfull config:\n%s", want, cfg)
		}
	}
	if strings.Contains(paths.DaemonBinary, "sshd") || strings.Contains(paths.PIDFile(), "sshd") || strings.Contains(paths.SSHDConfigFile(), "sshd") {
		t.Errorf("daemon paths must not contain substring \"sshd\" to avoid matching rc.sshd checks: bin=%q pid=%q cfg=%q",
			paths.DaemonBinary, paths.PIDFile(), paths.SSHDConfigFile())
	}
	if len(filepath.Base(paths.DaemonBinary)) > 15 {
		t.Errorf("daemon binary basename %q exceeds Linux TASK_COMM_LEN (15)", filepath.Base(paths.DaemonBinary))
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

func TestStageDaemonBinary(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "sshd")
	dst := filepath.Join(tmp, "libexec", "unraid-agent-ssh", "agent-ssh-d")

	if err := os.WriteFile(src, []byte("fake-sshd-v1"), 0o755); err != nil {
		t.Fatalf("write src: %v", err)
	}
	got, err := stageDaemonBinary(src, dst)
	if err != nil {
		t.Fatalf("stageDaemonBinary v1 failed: %v", err)
	}
	if got != dst {
		t.Fatalf("got %q, want %q", got, dst)
	}
	st, err := os.Lstat(dst)
	if err != nil {
		t.Fatalf("lstat dst: %v", err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0o755 {
		t.Fatalf("unexpected mode %v", st.Mode())
	}

	// Replace dst with a symlink and ensure staging replaces it with a regular copy.
	if err := os.Remove(dst); err != nil {
		t.Fatalf("remove dst: %v", err)
	}
	if err := os.Symlink(src, dst); err != nil {
		t.Fatalf("symlink dst: %v", err)
	}
	if _, err := stageDaemonBinary(src, dst); err != nil {
		t.Fatalf("stageDaemonBinary over symlink failed: %v", err)
	}
	st, err = os.Lstat(dst)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("expected symlink to be replaced with regular file, got mode=%v err=%v", st.Mode(), err)
	}

	// Update src binary and verify staged copy refreshes automatically.
	if err := os.WriteFile(src, []byte("fake-sshd-v2-longer"), 0o755); err != nil {
		t.Fatalf("write src v2: %v", err)
	}
	if _, err := stageDaemonBinary(src, dst); err != nil {
		t.Fatalf("stageDaemonBinary v2 failed: %v", err)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "fake-sshd-v2-longer" {
		t.Fatalf("expected updated contents, got %q err=%v", string(data), err)
	}
}
