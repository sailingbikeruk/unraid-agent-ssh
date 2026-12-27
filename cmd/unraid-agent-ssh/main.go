package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/audit"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/policy"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/runner"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/system"
)

// Version is stamped at build time via -ldflags "-X main.Version=..."
var Version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	paths := config.DefaultPaths()
	sub := os.Args[1]
	args := os.Args[2:]

	var code int
	var err error

	switch sub {
	case "dispatch":
		code, err = cmdDispatch(paths)
	case "run":
		code, err = cmdRun(paths)
	case "apply":
		code, err = cmdApply(paths, args)
	case "start":
		code, err = cmdService(paths, "start")
	case "stop":
		code, err = cmdService(paths, "stop")
	case "restart":
		code, err = cmdService(paths, "restart")
	case "status":
		code, err = cmdStatus(paths, args)
	case "uninstall":
		code, err = cmdUninstall(paths, args)
	case "config":
		code, err = cmdConfig(paths, args)
	case "audit":
		code, err = cmdAudit(paths, args)
	case "version", "--version", "-v":
		fmt.Println(Version)
		os.Exit(0)
	case "help", "--help", "-h":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintf(os.Stderr, `unraid-agent-ssh %s

Usage:
  unraid-agent-ssh dispatch                      SSH ForceCommand entrypoint (runs as agent user)
  unraid-agent-ssh run                           Root policy enforcer (invoked only via sudo)
  unraid-agent-ssh apply [--json]                Reconcile users, configs, sudoers, and sshd
  unraid-agent-ssh start|stop|restart            Control secondary sshd
  unraid-agent-ssh status [--json]               Show daemon and identity status
  unraid-agent-ssh uninstall [--purge-config]    Remove runtime state and managed users
  unraid-agent-ssh config <subcommand>           Read/write validated JSON configuration
  unraid-agent-ssh audit [--tail N] [--json]     Read audit log entries
  unraid-agent-ssh version                       Print version
`, Version)
}

// cmdDispatch is invoked by sshd ForceCommand as the unprivileged agent user.
// It delegates immediately to the root-enforced policy boundary via sudo.
func cmdDispatch(paths config.Paths) (int, error) {
	sudoBin, err := exec.LookPath("sudo")
	if err != nil {
		sudoBin = "/usr/bin/sudo"
	}
	argv := []string{sudoBin, "-n", paths.BinaryPath, "run"}
	if err := syscall.Exec(sudoBin, argv, os.Environ()); err != nil {
		return 1, fmt.Errorf("exec sudo boundary: %w", err)
	}
	return 0, nil
}

// cmdRun executes as root via sudo. It trusts SUDO_USER, enforces policy against
// root-owned identities.json, writes audit.log, and executes authorized plans.
func cmdRun(paths config.Paths) (int, error) {
	if os.Geteuid() != 0 {
		return 1, errors.New("run must be executed as root via sudo")
	}

	user := os.Getenv("SUDO_USER")
	if user == "" {
		return 1, errors.New("SUDO_USER is empty; refusing direct execution")
	}

	rawCmd := os.Getenv("SSH_ORIGINAL_COMMAND")
	clientIP := audit.ParseClientIP(os.Getenv("SSH_CONNECTION"))
	start := time.Now()

	store := config.NewStore(paths)
	settings, err := store.LoadSettings()
	if err != nil {
		return 1, fmt.Errorf("load settings: %w", err)
	}
	auditLog := &audit.Logger{
		Path:        paths.AuditLogFile,
		SyslogAudit: settings.SyslogAudit,
	}

	record := func(action, decision, reason string, exitCode int) {
		_ = auditLog.Log(audit.Entry{
			User:       user,
			ClientIP:   clientIP,
			Command:    rawCmd,
			Action:     action,
			Decision:   decision,
			Reason:     reason,
			ExitCode:   exitCode,
			DurationMS: time.Since(start).Milliseconds(),
		})
	}

	if err := config.ValidateUsername(user); err != nil {
		record("", "deny", "unmanaged user", 126)
		return 126, errors.New("access denied")
	}

	id, found, err := store.FindIdentity(user)
	if err != nil {
		record("", "deny", "config load error", 1)
		return 1, errors.New("internal configuration error")
	}
	if !found || !id.Enabled {
		record("", "deny", "identity not found or disabled", 126)
		return 126, errors.New("access denied: identity is disabled")
	}

	plan, err := policy.Authorize(id, settings, rawCmd)
	if err != nil {
		record("", "deny", err.Error(), 126)
		fmt.Fprintf(os.Stderr, "denied: %v\n", err)
		return 126, nil
	}

	r := &runner.Runner{
		Paths:    paths,
		Settings: settings,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
	}
	exitCode, runErr := r.Execute(id, plan)
	if errors.Is(runErr, runner.ErrAccessDenied) {
		record(plan.Action, "deny", runErr.Error(), 126)
		fmt.Fprintf(os.Stderr, "denied: %v\n", runErr)
		return 126, nil
	}
	reason := ""
	if runErr != nil {
		reason = runErr.Error()
		fmt.Fprintf(os.Stderr, "execution error: %v\n", runErr)
	}
	record(plan.Action, "allow", reason, exitCode)
	return exitCode, nil
}

func requireRoot(sub string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("%s must be run as root", sub)
	}
	return nil
}

func cmdApply(paths config.Paths, args []string) (int, error) {
	if err := requireRoot("apply"); err != nil {
		return 1, err
	}
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	prov := system.NewProvisioner(paths)
	st, err := prov.Apply()
	if err != nil {
		return 1, err
	}
	if *asJSON {
		return writeJSON(st)
	}
	fmt.Printf("applied: running=%v port=%d active_users=%d\n", st.Running, st.Port, len(st.ActiveUsers))
	if st.Message != "" {
		fmt.Println(st.Message)
	}
	return 0, nil
}

func cmdService(paths config.Paths, action string) (int, error) {
	if err := requireRoot(action); err != nil {
		return 1, err
	}
	prov := system.NewProvisioner(paths)
	var err error
	switch action {
	case "start":
		err = prov.Start()
	case "stop":
		err = prov.Stop()
	case "restart":
		err = prov.Restart()
	}
	if err != nil {
		return 1, err
	}
	st, err := prov.Status()
	if err != nil {
		return 1, err
	}
	return writeJSON(st)
}

func cmdStatus(paths config.Paths, args []string) (int, error) {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	prov := system.NewProvisioner(paths)
	st, err := prov.Status()
	if err != nil {
		return 1, err
	}
	if *asJSON {
		return writeJSON(st)
	}
	state := "stopped"
	if st.Running {
		state = fmt.Sprintf("running (pid %d)", st.PID)
	}
	fmt.Printf("status: %s | port: %d | listen: %s | active identities: %d/%d\n",
		state, st.Port, st.ListenAddress, len(st.ActiveUsers), st.TotalIdentities)
	return 0, nil
}

func cmdUninstall(paths config.Paths, args []string) (int, error) {
	if err := requireRoot("uninstall"); err != nil {
		return 1, err
	}
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge-config", false, "also delete persistent flash configuration")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	prov := system.NewProvisioner(paths)
	if err := prov.Uninstall(*purge); err != nil {
		return 1, err
	}
	fmt.Println("unraid-agent-ssh uninstalled cleanly")
	return 0, nil
}

func cmdConfig(paths config.Paths, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("config requires a subcommand: get, discover-docker, save-settings, upsert-identity, delete-identity, toggle-identity")
	}
	store := config.NewStore(paths)
	prov := system.NewProvisioner(paths)
	sub := args[0]
	rest := args[1:]

	if sub != "get" && sub != "discover-docker" {
		if err := requireRoot("config " + sub); err != nil {
			return 1, err
		}
	}

	switch sub {
	case "get":
		settings, err := store.LoadSettings()
		if err != nil {
			return 1, err
		}
		ids, err := store.LoadIdentities()
		if err != nil {
			return 1, err
		}
		st, _ := prov.Status()
		return writeJSON(map[string]any{
			"version":    Version,
			"settings":   settings,
			"identities": ids.Identities,
			"status":     st,
		})

	case "discover-docker":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return writeJSON(runner.DiscoverDocker(ctx, paths))

	case "save-settings":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return 1, err
		}
		cfg := config.DefaultSettings()
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return 1, fmt.Errorf("invalid settings JSON: %w", err)
		}
		if err := store.SaveSettings(cfg); err != nil {
			return 1, err
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"settings": cfg, "status": st})

	case "upsert-identity":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return 1, err
		}
		var id config.Identity
		if err := json.Unmarshal(raw, &id); err != nil {
			return 1, fmt.Errorf("invalid identity JSON: %w", err)
		}
		saved, err := store.UpsertIdentity(id)
		if err != nil {
			return 1, err
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"identity": saved, "status": st})

	case "delete-identity":
		fs := flag.NewFlagSet("delete-identity", flag.ContinueOnError)
		user := fs.String("user", "", "identity username")
		if err := fs.Parse(rest); err != nil {
			return 2, err
		}
		deleted, err := store.DeleteIdentity(*user)
		if err != nil {
			return 1, err
		}
		if !deleted {
			return 1, fmt.Errorf("identity %q not found", *user)
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"deleted": *user, "status": st})

	case "toggle-identity":
		fs := flag.NewFlagSet("toggle-identity", flag.ContinueOnError)
		user := fs.String("user", "", "identity username")
		enabledStr := fs.String("enabled", "", "true or false")
		if err := fs.Parse(rest); err != nil {
			return 2, err
		}
		enabled, err := strconv.ParseBool(strings.ToLower(*enabledStr))
		if err != nil {
			return 2, fmt.Errorf("invalid --enabled value %q", *enabledStr)
		}
		updated, err := store.ToggleIdentity(*user, enabled)
		if err != nil {
			return 1, err
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"identity": updated, "status": st})

	default:
		return 2, fmt.Errorf("unknown config subcommand %q", sub)
	}
}

func cmdAudit(paths config.Paths, args []string) (int, error) {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	tail := fs.Int("tail", 100, "number of entries to return")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	entries, err := audit.Tail(paths.AuditLogFile, *tail)
	if err != nil {
		return 1, err
	}
	if *asJSON {
		return writeJSON(entries)
	}
	for _, e := range entries {
		fmt.Printf("%s user=%s ip=%s decision=%s action=%s exit=%d cmd=%q\n",
			e.Timestamp, e.User, e.ClientIP, e.Decision, e.Action, e.ExitCode, e.Command)
	}
	return 0, nil
}

func writeJSON(v any) (int, error) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return 1, err
	}
	return 0, nil
}
