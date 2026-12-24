package system

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

type StatusInfo struct {
	Enabled         bool     `json:"enabled"`
	Running         bool     `json:"running"`
	PID             int      `json:"pid,omitempty"`
	Port            int      `json:"port"`
	ListenAddress   string   `json:"listen_address"`
	TotalIdentities int      `json:"total_identities"`
	ActiveUsers     []string `json:"active_users"`
	Message         string   `json:"message,omitempty"`
}

// Provisioner manages Linux users, host keys, sshd_config, sudoers.d, and secondary sshd lifecycle.
type Provisioner struct {
	Paths config.Paths
	Store *config.Store
}

func NewProvisioner(paths config.Paths) *Provisioner {
	return &Provisioner{
		Paths: paths,
		Store: config.NewStore(paths),
	}
}

func (p *Provisioner) withLock(fn func() error) error {
	if err := os.MkdirAll(p.Paths.RuntimeDir, 0o755); err != nil {
		return fmt.Errorf("create runtime dir for lock: %w", err)
	}
	lockPath := filepath.Join(p.Paths.RuntimeDir, "apply.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("acquire apply lock: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

// Apply reconciles all runtime state from persistent flash config and starts/restarts secondary sshd.
// When disabled (kill switch) or when no identities are enabled, runtime privileges (sudoers,
// authorized_keys, sshd_config, and when disabled, managed users) are torn down cleanly.
func (p *Provisioner) Apply() (StatusInfo, error) {
	var status StatusInfo
	err := p.withLock(func() error {
		settings, err := p.Store.LoadSettings()
		if err != nil {
			return err
		}
		store, err := p.Store.LoadIdentities()
		if err != nil {
			return err
		}

		enabledUsers := make([]string, 0, len(store.Identities))
		for _, id := range store.Identities {
			if id.Enabled {
				enabledUsers = append(enabledUsers, id.Username)
			}
		}

		// Kill switch / zero active identities: tear down standing privileges before returning.
		if !settings.Enabled || len(enabledUsers) == 0 {
			_ = p.stopUnlocked()
			_ = os.Remove(p.Paths.SudoersFile)
			_ = os.Remove(p.Paths.SSHDConfigFile())
			_ = os.Remove(p.Paths.LegacySSHDConfigFile())
			_ = os.Remove(p.Paths.DaemonBinary)
			_ = p.clearAuthorizedKeys()
			if !settings.Enabled {
				p.removeManagedUsers()
			} else {
				// Still reconcile users so deleted identities are removed even if remaining ones are disabled.
				if err := p.ensureDirectories(); err == nil {
					_ = p.reconcileUsers(store.Identities)
				}
			}

			msg := "daemon disabled in settings; sudoers and managed users de-provisioned"
			if settings.Enabled && len(enabledUsers) == 0 {
				msg = "no enabled identities configured; daemon stopped and sudoers removed"
			}
			status = StatusInfo{
				Enabled:         settings.Enabled,
				Running:         false,
				Port:            settings.Port,
				ListenAddress:   settings.ListenAddress,
				TotalIdentities: len(store.Identities),
				ActiveUsers:     enabledUsers,
				Message:         msg,
			}
			return nil
		}

		if err := p.ensureDirectories(); err != nil {
			return err
		}
		if err := p.ensureHostKeys(); err != nil {
			return err
		}
		if err := p.reconcileUsers(store.Identities); err != nil {
			return err
		}
		if err := p.writeAuthorizedKeys(store.Identities); err != nil {
			return err
		}
		if err := p.writeSudoers(); err != nil {
			return err
		}
		if _, err := p.ensureDaemonBinary(); err != nil {
			return err
		}
		if err := p.writeSSHDConfig(settings, enabledUsers); err != nil {
			return err
		}
		_ = os.Remove(p.Paths.LegacySSHDConfigFile())
		if err := p.restartUnlocked(); err != nil {
			return err
		}
		st, err := p.Status()
		if err != nil {
			return err
		}
		status = st
		return nil
	})
	return status, err
}

func (p *Provisioner) Start() error {
	return p.withLock(p.startUnlocked)
}

func (p *Provisioner) startUnlocked() error {
	if running, _ := p.isRunning(); running {
		return nil
	}
	daemonBin, err := p.ensureDaemonBinary()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.Paths.SSHDConfigFile()); err != nil {
		return fmt.Errorf("daemon config missing (%w); run apply first", err)
	}
	_ = os.MkdirAll("/var/empty", 0o755)
	_ = os.MkdirAll("/run/sshd", 0o755)

	cmd := exec.Command(daemonBin, "-f", p.Paths.SSHDConfigFile())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("start secondary SSH daemon: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if running, _ := p.isRunning(); running {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("secondary SSH daemon started but PID file did not appear")
}

func (p *Provisioner) Stop() error {
	return p.withLock(p.stopUnlocked)
}

func (p *Provisioner) stopUnlocked() error {
	p.stopPIDFile(p.Paths.PIDFile(), p.daemonProcessToken(), false)
	// Cleanly stop any pre-upgrade daemon still tracked by the legacy sshd.pid file.
	p.stopPIDFile(p.Paths.LegacyPIDFile(), []byte("sshd"), true)
	return nil
}

func (p *Provisioner) stopPIDFile(pidPath string, expectedToken []byte, guardNativeSSHD bool) {
	running, pid := checkPIDFile(pidPath, expectedToken)
	if !running || pid <= 0 {
		_ = os.Remove(pidPath)
		return
	}
	if guardNativeSSHD && isNativeSSHDPID(pid) {
		_ = os.Remove(pidPath)
		return
	}
	proc, err := os.FindProcess(pid)
	if err == nil {
		_ = proc.Signal(syscall.SIGTERM)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if still, _ := checkPIDFile(pidPath, expectedToken); !still {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if still, _ := checkPIDFile(pidPath, expectedToken); still {
			_ = proc.Signal(syscall.SIGKILL)
		}
	}
	_ = os.Remove(pidPath)
}

func (p *Provisioner) Restart() error {
	return p.withLock(p.restartUnlocked)
}

func (p *Provisioner) restartUnlocked() error {
	if err := p.stopUnlocked(); err != nil {
		return err
	}
	return p.startUnlocked()
}

func (p *Provisioner) Status() (StatusInfo, error) {
	settings, err := p.Store.LoadSettings()
	if err != nil {
		return StatusInfo{}, err
	}
	store, err := p.Store.LoadIdentities()
	if err != nil {
		return StatusInfo{}, err
	}
	active := make([]string, 0)
	for _, id := range store.Identities {
		if id.Enabled {
			active = append(active, id.Username)
		}
	}
	running, pid := p.isRunning()
	return StatusInfo{
		Enabled:         settings.Enabled,
		Running:         running,
		PID:             pid,
		Port:            settings.Port,
		ListenAddress:   settings.ListenAddress,
		TotalIdentities: len(store.Identities),
		ActiveUsers:     active,
	}, nil
}

func (p *Provisioner) Uninstall(purgeConfig bool) error {
	_ = p.stopUnlocked()
	p.removeManagedUsers()
	_ = os.Remove(p.Paths.SudoersFile)
	if p.Paths.DaemonBinary != "" {
		_ = os.Remove(p.Paths.DaemonBinary)
		daemonDir := filepath.Dir(p.Paths.DaemonBinary)
		if strings.Contains(daemonDir, config.PluginName) {
			_ = safeRemoveAll(daemonDir)
		}
	}
	if err := safeRemoveAll(p.Paths.RuntimeDir); err != nil {
		return err
	}
	if err := safeRemoveAll(p.Paths.EtcDir); err != nil {
		return err
	}
	if purgeConfig {
		if err := safeRemoveAll(p.Paths.ConfigDir); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provisioner) removeManagedUsers() {
	existing, _ := listManagedPasswdUsers()
	for username := range existing {
		_ = runCmd("userdel", username)
		_ = runCmd("groupdel", username)
	}
	_ = runCmd("groupdel", config.ManagedGroup)
}

func (p *Provisioner) clearAuthorizedKeys() error {
	entries, err := os.ReadDir(p.Paths.AuthorizedKeysDir())
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			_ = os.Remove(filepath.Join(p.Paths.AuthorizedKeysDir(), e.Name()))
		}
	}
	return nil
}

// safeRemoveAll guards destructive directory removal when paths are env-overridden.
func safeRemoveAll(path string) error {
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(cleaned) || cleaned == "/" || !strings.Contains(cleaned, config.PluginName) {
		return fmt.Errorf("refusing to remove unsafe path %q", path)
	}
	return os.RemoveAll(cleaned)
}

func (p *Provisioner) ensureDirectories() error {
	// Ensure OpenSSH privilege separation directories exist before `sshd -t`.
	_ = os.MkdirAll("/var/empty", 0o755)
	_ = os.MkdirAll("/run/sshd", 0o755)

	dirs := []struct {
		path string
		perm os.FileMode
	}{
		{p.Paths.ConfigDir, 0o700},
		{p.Paths.HostKeysDir(), 0o700},
		{p.Paths.RuntimeDir, 0o755},
		{p.Paths.AuthorizedKeysDir(), 0o755},
		{filepath.Join(p.Paths.RuntimeDir, "empty"), 0o755},
		{p.Paths.EtcDir, 0o755},
		{filepath.Join(p.Paths.EtcDir, "host_keys"), 0o700},
		{filepath.Dir(p.Paths.AuditLogFile), 0o750},
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d.path, d.perm); err != nil {
			return fmt.Errorf("mkdir %s: %w", d.path, err)
		}
	}
	return nil
}

// ensureHostKeys persists SSH host keys on USB flash (/boot) and stages them into
// RAM (/etc/unraid-agent-ssh/host_keys) with strict 0600 permissions, verifying
// each staged private key with `ssh-keygen -y` before sshd loads it.
func (p *Provisioner) ensureHostKeys() error {
	sshKeygen, err := findBin("ssh-keygen")
	if err != nil {
		return err
	}
	ramDir := filepath.Join(p.Paths.EtcDir, "host_keys")
	flashDir := p.Paths.HostKeysDir()

	keys := []struct {
		name string
		typ  string
		bits string
	}{
		{"ssh_host_ed25519_key", "ed25519", ""},
		{"ssh_host_rsa_key", "rsa", "4096"},
	}

	for _, k := range keys {
		flashPriv := filepath.Join(flashDir, k.name)
		flashPub := flashPriv + ".pub"
		ramPriv := filepath.Join(ramDir, k.name)
		ramPub := ramPriv + ".pub"

		if _, err := os.Stat(flashPriv); errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(ramPriv)
			_ = os.Remove(ramPub)
			args := []string{"-q", "-t", k.typ, "-N", "", "-f", ramPriv}
			if k.bits != "" {
				args = append(args, "-b", k.bits)
			}
			if err := exec.Command(sshKeygen, args...).Run(); err != nil {
				return fmt.Errorf("generate host key %s: %w", k.name, err)
			}
			privBytes, err := os.ReadFile(ramPriv)
			if err != nil {
				return err
			}
			pubBytes, err := os.ReadFile(ramPub)
			if err != nil {
				return err
			}
			if err := os.WriteFile(flashPriv, privBytes, 0o600); err != nil {
				return fmt.Errorf("persist host key to flash: %w", err)
			}
			if err := os.WriteFile(flashPub, pubBytes, 0o644); err != nil {
				return fmt.Errorf("persist host pubkey to flash: %w", err)
			}
		}

		// Stage from flash -> RAM with strict permissions and verify integrity.
		privBytes, err := os.ReadFile(flashPriv)
		if err != nil {
			return fmt.Errorf("read flash host key %s: %w", flashPriv, err)
		}
		if err := writeAtomic(ramPriv, privBytes, 0o600); err != nil {
			return err
		}
		derivedPub, err := exec.Command(sshKeygen, "-y", "-f", ramPriv).Output()
		if err != nil {
			return fmt.Errorf("staged host key %s failed integrity verification: %w", k.name, err)
		}
		if err := writeAtomic(ramPub, derivedPub, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provisioner) reconcileUsers(identities []config.Identity) error {
	if !groupExists(config.ManagedGroup) {
		if err := runCmd("groupadd", "-g", strconv.Itoa(config.ManagedGroupGID), config.ManagedGroup); err != nil {
			return fmt.Errorf("create group %s: %w", config.ManagedGroup, err)
		}
	}

	desired := make(map[string]config.Identity, len(identities))
	for _, id := range identities {
		desired[id.Username] = id
	}

	existing, err := listManagedPasswdUsers()
	if err != nil {
		return err
	}

	for username := range existing {
		if _, ok := desired[username]; !ok {
			_ = runCmd("userdel", username)
			_ = runCmd("groupdel", username)
		}
	}

	emptyHome := filepath.Join(p.Paths.RuntimeDir, "empty")
	for _, id := range identities {
		if !groupExists(id.Username) {
			if err := runCmd("groupadd", "-g", strconv.Itoa(id.GID), id.Username); err != nil {
				return fmt.Errorf("create group for %s: %w", id.Username, err)
			}
		}
		existingUID, exists := existing[id.Username]
		if !exists {
			err := runCmd("useradd",
				"-M",
				"-u", strconv.Itoa(id.UID),
				"-g", strconv.Itoa(id.GID),
				"-G", config.ManagedGroup,
				"-d", emptyHome,
				"-s", "/bin/bash",
				"-p", "*",
				id.Username,
			)
			if err != nil {
				return fmt.Errorf("create user %s: %w", id.Username, err)
			}
		} else {
			args := []string{
				"-g", strconv.Itoa(id.GID),
				"-G", config.ManagedGroup,
				"-d", emptyHome,
				"-s", "/bin/bash",
				"-p", "*",
			}
			if existingUID != id.UID {
				args = append([]string{"-u", strconv.Itoa(id.UID)}, args...)
			}
			args = append(args, id.Username)
			if err := runCmd("usermod", args...); err != nil {
				return fmt.Errorf("update user %s: %w", id.Username, err)
			}
		}
	}
	return nil
}

func (p *Provisioner) writeAuthorizedKeys(identities []config.Identity) error {
	dir := p.Paths.AuthorizedKeysDir()
	keep := make(map[string]bool)
	for _, id := range identities {
		if !id.Enabled {
			continue
		}
		keep[id.Username] = true
		content := RenderAuthorizedKeys(id.PublicKeys)
		if err := writeAtomic(filepath.Join(dir, id.Username), []byte(content), 0o644); err != nil {
			return fmt.Errorf("write authorized_keys for %s: %w", id.Username, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() && !keep[e.Name()] {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// ensureDaemonBinary stages a dedicated copy (not a symlink) of the system sshd
// binary under a distinct process name (e.g. agent-ssh-d). A copy gets its own
// /proc/<pid>/exe path and inode, comm, and cmdline so Unraid's /etc/rc.d/rc.sshd
// (which checks for running sshd processes by name/exe) never mistakes this plugin's
// daemon for native port-22 sshd.
func (p *Provisioner) ensureDaemonBinary() (string, error) {
	sshdBin, err := findBin("sshd")
	if err != nil {
		return "", err
	}
	return stageDaemonBinary(sshdBin, p.Paths.DaemonBinary)
}

func stageDaemonBinary(srcBin, dstBin string) (string, error) {
	cleaned := filepath.Clean(dstBin)
	if !filepath.IsAbs(cleaned) || cleaned == "/" {
		return "", fmt.Errorf("invalid daemon binary path %q", dstBin)
	}
	if err := os.MkdirAll(filepath.Dir(cleaned), 0o755); err != nil {
		return "", fmt.Errorf("create daemon binary dir: %w", err)
	}
	srcBytes, err := os.ReadFile(srcBin)
	if err != nil {
		return "", fmt.Errorf("read system sshd binary %s: %w", srcBin, err)
	}
	if st, err := os.Lstat(cleaned); err == nil && st.Mode().IsRegular() && st.Mode().Perm() == 0o755 && st.Size() == int64(len(srcBytes)) {
		if dstBytes, err := os.ReadFile(cleaned); err == nil && bytes.Equal(srcBytes, dstBytes) {
			return cleaned, nil
		}
	}
	if err := writeAtomic(cleaned, srcBytes, 0o755); err != nil {
		return "", fmt.Errorf("stage daemon binary %s: %w", cleaned, err)
	}
	return cleaned, nil
}

func (p *Provisioner) writeSSHDConfig(settings config.Settings, enabledUsers []string) error {
	daemonBin, err := p.ensureDaemonBinary()
	if err != nil {
		return err
	}
	content := RenderSSHDConfig(p.Paths, settings, enabledUsers)
	tmp, err := os.CreateTemp(p.Paths.EtcDir, ".daemon.conf-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	cmd := exec.Command(daemonBin, "-t", "-f", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("daemon config validation (-t) failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return os.Rename(tmpPath, p.Paths.SSHDConfigFile())
}

func (p *Provisioner) writeSudoers() error {
	visudoBin, err := findBin("visudo")
	if err != nil {
		return err
	}
	sudoersDir := filepath.Dir(p.Paths.SudoersFile)
	if err := os.MkdirAll(sudoersDir, 0o750); err != nil {
		return err
	}
	content := RenderSudoers(p.Paths)
	tmp, err := os.CreateTemp(sudoersDir, ".unraid-agent-ssh-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o440); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	cmd := exec.Command(visudoBin, "-cf", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("visudo -cf validation failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return os.Rename(tmpPath, p.Paths.SudoersFile)
}

func (p *Provisioner) daemonProcessToken() []byte {
	name := filepath.Base(p.Paths.DaemonBinary)
	if name == "" || name == "." || name == "/" {
		name = config.DaemonName
	}
	return []byte(name)
}

func (p *Provisioner) isRunning() (bool, int) {
	return checkPIDFile(p.Paths.PIDFile(), p.daemonProcessToken())
}

func checkPIDFile(pidPath string, expectedToken []byte) (bool, int) {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return false, 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		return false, 0
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false, 0
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err == nil && len(expectedToken) > 0 && !bytes.Contains(cmdline, expectedToken) {
		return false, 0
	}
	return true, pid
}

func isNativeSSHDPID(pid int) bool {
	for _, path := range []string{"/var/run/sshd.pid", "/run/sshd.pid"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		nativePID, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err == nil && nativePID == pid {
			return true
		}
	}
	return false
}

func listManagedPasswdUsers() (map[string]int, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	users := make(map[string]int)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) < 4 {
			continue
		}
		name := parts[0]
		uid, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}
		if uid >= config.MinUID && uid <= config.MaxUID && config.UsernameRegex.MatchString(name) {
			users[name] = uid
		}
	}
	return users, scanner.Err()
}

func groupExists(name string) bool {
	f, err := os.Open("/etc/group")
	if err != nil {
		return false
	}
	defer f.Close()
	prefix := name + ":"
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), prefix) {
			return true
		}
	}
	return false
}

func findBin(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"} {
		candidate := filepath.Join(dir, name)
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return exec.LookPath(name)
}

func runCmd(name string, args ...string) error {
	bin, err := findBin(name)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, strings.TrimSpace(out.String()))
	}
	return nil
}

func writeAtomic(target string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
