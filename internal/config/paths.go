package config

import (
	"os"
	"path/filepath"
)

const (
	PluginName      = "unraid-agent-ssh"
	DaemonName      = "agent-ssh-d"
	ManagedGroup    = "unraid-agent-ssh"
	ManagedGroupGID = 20000
	MinUID          = 20001
	MaxUID          = 20999
)

// Paths holds filesystem locations used by unraid-agent-ssh.
// Defaults follow Unraid flash/RAM conventions and can be overridden via
// environment variables for local or container-based testing.
type Paths struct {
	ConfigDir          string
	RuntimeDir         string
	EtcDir             string
	SudoersFile        string
	AuditLogFile       string
	EmhttpStateDir     string
	SyslogFile         string
	ComposeProjectsDir string
	BinaryPath         string
	DaemonBinary       string
}

func DefaultPaths() Paths {
	return Paths{
		ConfigDir:          envOr("UNRAID_AGENT_SSH_CONFIG_DIR", "/boot/config/plugins/"+PluginName),
		RuntimeDir:         envOr("UNRAID_AGENT_SSH_RUNTIME_DIR", "/run/"+PluginName),
		EtcDir:             envOr("UNRAID_AGENT_SSH_ETC_DIR", "/etc/"+PluginName),
		SudoersFile:        envOr("UNRAID_AGENT_SSH_SUDOERS_FILE", "/etc/sudoers.d/"+PluginName),
		AuditLogFile:       envOr("UNRAID_AGENT_SSH_AUDIT_LOG", "/var/log/"+PluginName+"/audit.log"),
		EmhttpStateDir:     envOr("UNRAID_AGENT_SSH_EMHTTP_DIR", "/var/local/emhttp"),
		SyslogFile:         envOr("UNRAID_AGENT_SSH_SYSLOG_FILE", "/var/log/syslog"),
		ComposeProjectsDir: envOr("UNRAID_AGENT_SSH_COMPOSE_DIR", "/boot/config/plugins/compose.manager/projects"),
		BinaryPath:         envOr("UNRAID_AGENT_SSH_BINARY", "/usr/local/sbin/"+PluginName),
		DaemonBinary:       envOr("UNRAID_AGENT_SSH_DAEMON_BINARY", "/usr/local/libexec/"+PluginName+"/"+DaemonName),
	}
}

func (p Paths) SettingsFile() string         { return filepath.Join(p.ConfigDir, "settings.json") }
func (p Paths) IdentitiesFile() string       { return filepath.Join(p.ConfigDir, "identities.json") }
func (p Paths) KeysDir() string              { return filepath.Join(p.ConfigDir, "keys") }
func (p Paths) HostKeysDir() string          { return filepath.Join(p.ConfigDir, "host_keys") }
func (p Paths) AuthorizedKeysDir() string    { return filepath.Join(p.RuntimeDir, "authorized_keys") }
func (p Paths) PIDFile() string              { return filepath.Join(p.RuntimeDir, "daemon.pid") }
func (p Paths) SSHDConfigFile() string       { return filepath.Join(p.EtcDir, "daemon.conf") }
func (p Paths) LegacyPIDFile() string        { return filepath.Join(p.RuntimeDir, "sshd.pid") }
func (p Paths) LegacySSHDConfigFile() string { return filepath.Join(p.EtcDir, "sshd_config") }
func (p Paths) VarIniFile() string           { return filepath.Join(p.EmhttpStateDir, "var.ini") }
func (p Paths) DisksIniFile() string         { return filepath.Join(p.EmhttpStateDir, "disks.ini") }

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
