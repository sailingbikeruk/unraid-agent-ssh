package config

// Settings controls the isolated secondary sshd instance and global policy limits.
type Settings struct {
	Enabled           bool   `json:"enabled"`
	Port              int    `json:"port"`
	ListenAddress     string `json:"listen_address"`
	SyslogAudit       bool   `json:"syslog_audit"`
	MaxLogLines       int    `json:"max_log_lines"`
	CommandTimeoutSec int    `json:"command_timeout_sec"`
}

func DefaultSettings() Settings {
	return Settings{
		Enabled:           true,
		Port:              2222,
		ListenAddress:     "0.0.0.0",
		SyslogAudit:       false,
		MaxLogLines:       500,
		CommandTimeoutSec: 30,
	}
}

// DiagnosticsCap controls read-only host diagnostic commands.
type DiagnosticsCap struct {
	Enabled bool `json:"enabled"`
	Array   bool `json:"array"`
	System  bool `json:"system"`
	ZFS     bool `json:"zfs"`
	SMART   bool `json:"smart"`
	Syslog  bool `json:"syslog"`
}

// DockerCap controls container-allowlisted Docker commands.
type DockerCap struct {
	Enabled           bool     `json:"enabled"`
	AllowedContainers []string `json:"allowed_containers"`
	Actions           []string `json:"actions"`
}

// Capabilities defines composable per-identity permissions.
type Capabilities struct {
	Diagnostics DiagnosticsCap `json:"diagnostics"`
	Docker      DockerCap      `json:"docker"`
}

// Identity represents a persistent non-root SSH identity managed by the plugin.
type Identity struct {
	Username     string       `json:"username"`
	UID          int          `json:"uid"`
	GID          int          `json:"gid"`
	Enabled      bool         `json:"enabled"`
	Description  string       `json:"description,omitempty"`
	Preset       string       `json:"preset,omitempty"`
	PublicKeys   []string     `json:"public_keys"`
	Capabilities Capabilities `json:"capabilities"`
	CreatedAt    string       `json:"created_at,omitempty"`
	UpdatedAt    string       `json:"updated_at,omitempty"`
}

// IdentityStore is the persistent JSON schema stored in identities.json.
type IdentityStore struct {
	Version    int        `json:"version"`
	Identities []Identity `json:"identities"`
}

func DefaultIdentityStore() IdentityStore {
	return IdentityStore{
		Version:    1,
		Identities: []Identity{},
	}
}

// ApplyPreset builds a Capabilities struct from a starter preset name.
func ApplyPreset(preset string, containers []string) Capabilities {
	cleanContainers := append([]string(nil), containers...)
	if cleanContainers == nil {
		cleanContainers = []string{}
	}
	switch preset {
	case "readonly-diagnostics":
		return Capabilities{
			Diagnostics: DiagnosticsCap{
				Enabled: true,
				Array:   true,
				System:  true,
				ZFS:     true,
				SMART:   true,
				Syslog:  true,
			},
			Docker: DockerCap{
				Enabled:           false,
				AllowedContainers: []string{},
				Actions:           []string{},
			},
		}
	case "docker-scoped":
		return Capabilities{
			Diagnostics: DiagnosticsCap{Enabled: false},
			Docker: DockerCap{
				Enabled:           true,
				AllowedContainers: cleanContainers,
				Actions:           []string{"ps", "logs", "inspect", "restart"},
			},
		}
	case "diagnostics-and-docker":
		return Capabilities{
			Diagnostics: DiagnosticsCap{
				Enabled: true,
				Array:   true,
				System:  true,
				ZFS:     true,
				SMART:   true,
				Syslog:  true,
			},
			Docker: DockerCap{
				Enabled:           true,
				AllowedContainers: cleanContainers,
				Actions:           []string{"ps", "logs", "inspect", "restart"},
			},
		}
	default:
		return Capabilities{
			Docker: DockerCap{
				AllowedContainers: cleanContainers,
				Actions:           []string{},
			},
		}
	}
}
