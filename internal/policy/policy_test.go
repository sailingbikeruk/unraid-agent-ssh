package policy

import (
	"testing"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

func diagIdentity() config.Identity {
	return config.Identity{
		Username:     "agent-diag",
		UID:          20001,
		GID:          20001,
		Enabled:      true,
		Capabilities: config.ApplyPreset("readonly-diagnostics", nil),
	}
}

func dockerIdentity() config.Identity {
	return config.Identity{
		Username:     "agent-docker",
		UID:          20002,
		GID:          20002,
		Enabled:      true,
		Capabilities: config.ApplyPreset("docker-scoped", []string{"plex", "sonarr"}),
	}
}

func TestTokenizerRejectsShellInjection(t *testing.T) {
	bad := []string{
		"uptime; id",
		"uptime && cat /etc/shadow",
		"zpool status | sh",
		"docker logs $(whoami)",
		"docker logs `id`",
		"df -h > /tmp/out",
		"uptime\nid",
		"docker logs \"bad\x07bell\"",
		"docker logs 'bad\x1besc'",
		"docker logs \"unterminated",
	}
	for _, cmd := range bad {
		if _, err := Tokenize(cmd); err == nil {
			t.Errorf("expected Tokenize(%q) to fail", cmd)
		}
	}
}

func TestAuthorizeDiagnostics(t *testing.T) {
	id := diagIdentity()
	settings := config.DefaultSettings()

	allowed := []struct {
		cmd       string
		kind      PlanKind
		needsRoot bool
	}{
		{"", KindCapabilities, false},
		{"capabilities --json", KindCapabilities, false},
		{"array-status --json", KindArrayStatus, true},
		{"uptime -p", KindExec, false},
		{"df -h /mnt/user", KindExec, false},
		{"free -m", KindExec, false},
		{"zpool status -v tank", KindExec, false},
		{"zfs list -H -t filesystem tank/data", KindExec, false},
		{"smartctl -H /dev/sda", KindExec, true},
		{"smartctl -a /dev/nvme0n1", KindExec, true},
		{"syslog --lines 200", KindSyslog, true},
		{"tail -n 50 /var/log/syslog", KindSyslog, true},
	}

	for _, tc := range allowed {
		plan, err := Authorize(id, settings, tc.cmd)
		if err != nil {
			t.Errorf("expected %q to be allowed, got error: %v", tc.cmd, err)
			continue
		}
		if plan.Kind != tc.kind {
			t.Errorf("cmd %q: got kind %q want %q", tc.cmd, plan.Kind, tc.kind)
		}
		if plan.NeedsRoot != tc.needsRoot {
			t.Errorf("cmd %q: got needsRoot=%v want %v", tc.cmd, plan.NeedsRoot, tc.needsRoot)
		}
	}

	denied := []string{
		"bash",
		"cat /etc/shadow",
		"zpool destroy tank",
		"zfs destroy tank/data",
		"smartctl -t short /dev/sda",
		"smartctl -H /dev/sda1",
		"smartctl -H /etc/passwd",
		"tail -n 50 /etc/shadow",
		"df -h /etc",
		"docker ps",
		"docker restart plex",
	}
	for _, cmd := range denied {
		if _, err := Authorize(id, settings, cmd); err == nil {
			t.Errorf("expected %q to be denied for diag identity", cmd)
		}
	}
}

func TestAuthorizeDockerScoped(t *testing.T) {
	id := dockerIdentity()
	settings := config.DefaultSettings()

	allowed := []string{
		"docker ps",
		"docker ps -a --json",
		"docker status",
		"docker status --json",
		"docker logs --tail 100 --timestamps plex",
		"docker logs --since 1h sonarr",
		"docker inspect plex",
		"docker restart plex",
		"docker restart --time 15 sonarr",
	}
	for _, cmd := range allowed {
		if _, err := Authorize(id, settings, cmd); err != nil {
			t.Errorf("expected %q to be allowed, got: %v", cmd, err)
		}
	}

	// Verify tail clamping.
	plan, err := Authorize(id, settings, "docker logs --tail 99999 plex")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if plan.Lines != settings.MaxLogLines {
		t.Fatalf("expected --tail to clamp to %d, got %d", settings.MaxLogLines, plan.Lines)
	}

	denied := []string{
		"docker status --all",
		"docker logs -f plex",
		"docker logs nginx",
		"docker inspect nginx",
		"docker restart nginx",
		"docker exec -it plex sh",
		"docker run alpine",
		"docker rm -f plex",
		"docker -H unix:///var/run/docker.sock ps",
		"smartctl -H /dev/sda",
	}
	for _, cmd := range denied {
		if _, err := Authorize(id, settings, cmd); err == nil {
			t.Errorf("expected %q to be denied for docker-scoped identity", cmd)
		}
	}
}

func TestAuthorizeDockerStackScoped(t *testing.T) {
	id := dockerIdentity()
	id.Capabilities.Docker.AllowedContainers = []string{"plex"}
	id.Capabilities.Docker.AllowedStacks = []string{"Obsidian-Dropbox-Backup"}
	settings := config.DefaultSettings()

	// Directly allowlisted container does not require runtime stack check.
	plan, err := Authorize(id, settings, "docker inspect plex")
	if err != nil {
		t.Fatalf("expected plex inspect to succeed: %v", err)
	}
	if plan.RequireStackCheck {
		t.Fatal("expected directly allowlisted container to skip runtime stack check")
	}

	// Other valid container name requires runtime stack verification in runner.
	for _, cmd := range []string{"docker inspect backrest", "docker logs --tail 50 backrest", "docker restart backrest"} {
		plan, err := Authorize(id, settings, cmd)
		if err != nil {
			t.Fatalf("expected %q to defer to stack check, got error: %v", cmd, err)
		}
		if !plan.RequireStackCheck {
			t.Errorf("expected %q to set RequireStackCheck=true", cmd)
		}
	}

	// docker status requires ps action.
	id.Capabilities.Docker.Actions = []string{"inspect"}
	if _, err := Authorize(id, settings, "docker status"); err == nil {
		t.Fatal("expected docker status to be denied when ps action is not granted")
	}
}
