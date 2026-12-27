package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

func TestDiscoverComposeProjects(t *testing.T) {
	dir := t.TempDir()

	// Caddy without name file (only docker-compose.yml)
	if err := os.MkdirAll(filepath.Join(dir, "Caddy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Caddy", "docker-compose.yml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Proxmox_Pulse with friendly name containing space
	if err := os.MkdirAll(filepath.Join(dir, "Proxmox_Pulse"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Proxmox_Pulse", "name"), []byte("Proxmox Pulse\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Hidden and empty dirs should be ignored
	if err := os.MkdirAll(filepath.Join(dir, ".hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "empty-dir"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := DiscoverComposeProjects(dir)
	if len(got) != 2 {
		t.Fatalf("expected 2 compose projects, got %d: %#v", len(got), got)
	}
	if got[0].Name != "Caddy" || got[0].DisplayName != "Caddy" {
		t.Errorf("unexpected first project: %#v", got[0])
	}
	if got[1].Name != "Proxmox_Pulse" || got[1].DisplayName != "Proxmox Pulse" {
		t.Errorf("unexpected second project: %#v", got[1])
	}
}

func TestBuildDockerDiscoveryAndStatus(t *testing.T) {
	composeDir := "/boot/config/plugins/compose.manager/projects"
	projects := []ComposeProject{
		{Name: "Caddy", DisplayName: "Caddy", Path: composeDir + "/Caddy"},
		{Name: "Immich", DisplayName: "Immich", Path: composeDir + "/Immich"},
		{Name: "Obsidian-Dropbox-Backup", DisplayName: "Obsidian-Dropbox-Backup", Path: composeDir + "/Obsidian-Dropbox-Backup"},
		{Name: "Proxmox_Pulse", DisplayName: "Proxmox Pulse", Path: composeDir + "/Proxmox_Pulse"},
	}
	rows := []rawDockerPSRow{
		{
			ID: "111", Names: "caddy", Image: "caddy:2", State: "running", Status: "Up 2 hours",
			Project: "caddy", WorkingDir: composeDir + "/Caddy", Service: "caddy",
		},
		{
			ID: "222", Names: "backrest", Image: "garethgeorge/backrest", State: "running", Status: "Up 3 days",
			Project: "obsidian_dropbox_backup", WorkingDir: composeDir + "/Obsidian-Dropbox-Backup", Service: "backrest",
		},
		{
			ID: "333", Names: "proxmox-pulse", Image: "rcourtman/pulse", State: "running", Status: "Up 1 day",
			Project: "proxmox", WorkingDir: composeDir + "/Proxmox_Pulse", Service: "pulse",
		},
		{
			ID: "444", Names: "Plex-Media-Server", Image: "plexinc/pms", State: "created", Status: "Created",
		},
		{
			ID: "555", Names: "secret-app", Image: "secret:latest", State: "running", Status: "Up 5 days",
			Project: "secret_stack", WorkingDir: "/opt/other/secret_stack",
		},
	}

	disc := buildDockerDiscovery(true, rows, projects, composeDir)
	if !disc.DockerAvailable {
		t.Fatal("expected DockerAvailable=true")
	}
	if len(disc.StandaloneContainers) != 1 || disc.StandaloneContainers[0].Name != "Plex-Media-Server" {
		t.Fatalf("unexpected standalone containers: %#v", disc.StandaloneContainers)
	}
	if len(disc.Stacks) != 5 {
		t.Fatalf("expected 5 stacks (4 compose.manager + 1 docker_label), got %d: %#v", len(disc.Stacks), disc.Stacks)
	}

	// Verify Proxmox_Pulse matched via working_dir despite project=proxmox, and Immich is down.
	stackByName := make(map[string]DiscoveredStack)
	for _, st := range disc.Stacks {
		stackByName[st.Name] = st
	}
	if stackByName["Proxmox_Pulse"].State != "running" || stackByName["Proxmox_Pulse"].ContainerCount != 1 {
		t.Errorf("expected Proxmox_Pulse running with 1 container, got: %#v", stackByName["Proxmox_Pulse"])
	}
	if stackByName["Immich"].State != "down" || stackByName["Immich"].ContainerCount != 0 {
		t.Errorf("expected Immich down with 0 containers, got: %#v", stackByName["Immich"])
	}

	// Verify filterDockerPSRows for plain `docker ps` vs `docker ps -a`.
	id := config.Identity{
		Username: "agent-hermes-default",
		Enabled:  true,
		Capabilities: config.Capabilities{
			Docker: config.DockerCap{
				Enabled:           true,
				AllowedContainers: []string{"Plex-Media-Server", "MissingBox"},
				AllowedStacks:     []string{"Obsidian-Dropbox-Backup", "Proxmox_Pulse", "Immich", "GhostStack"},
				Actions:           []string{"ps", "inspect"},
			},
		},
	}

	runningOnly := filterDockerPSRows(id, rows[:3], false, projects, composeDir)
	if len(runningOnly) != 2 {
		t.Fatalf("expected 2 running allowlisted containers (backrest, proxmox-pulse), got %d: %#v", len(runningOnly), runningOnly)
	}

	allRows := filterDockerPSRows(id, rows, true, projects, composeDir)
	// backrest, proxmox-pulse, Plex-Media-Server + synthetic Immich (down), GhostStack (not_found), MissingBox (not_found)
	if len(allRows) != 6 {
		t.Fatalf("expected 6 rows in docker ps -a, got %d: %#v", len(allRows), allRows)
	}
	for _, r := range allRows {
		if r.Names == "secret-app" || r.Names == "caddy" {
			t.Errorf("disallowed container %q leaked into filtered docker ps", r.Names)
		}
	}

	// Verify docker status report.
	report := buildDockerStatusReport(id, rows, projects, composeDir)
	if len(report.Stacks) != 4 || len(report.Containers) != 2 {
		t.Fatalf("unexpected status counts: stacks=%d containers=%d", len(report.Stacks), len(report.Containers))
	}
	if report.Stacks[0].State != "running" || report.Stacks[1].State != "running" ||
		report.Stacks[2].State != "down" || report.Stacks[3].State != "not_found" {
		t.Fatalf("unexpected stack states: %#v", report.Stacks)
	}
	if report.Containers[0].State != "created" || report.Containers[1].State != "not_found" {
		t.Fatalf("unexpected container states: %#v", report.Containers)
	}

	var textOut bytes.Buffer
	writeDockerStatusText(&textOut, report)
	txt := textOut.String()
	for _, want := range []string{"Obsidian-Dropbox-Backup [running]", "Proxmox Pulse (Proxmox_Pulse) [running]", "Immich [down]", "GhostStack [not_found]", "Plex-Media-Server: created", "MissingBox: not_found"} {
		if !strings.Contains(txt, want) {
			t.Errorf("expected %q in docker status text output:\n%s", want, txt)
		}
	}
}

func TestParseDockerPSLinesOver64KiB(t *testing.T) {
	// Ensure lines larger than bufio.MaxScanTokenSize (64 KiB) do not silently truncate output.
	bigStatus := strings.Repeat("A", 80*1024)
	line1 := `{"ID":"111","Names":"first","Image":"img","State":"running","Status":"` + bigStatus + `"}` + "\n"
	line2 := `{"ID":"222","Names":"second","Image":"img","State":"running","Status":"Up"}` + "\n"
	rows, err := parseDockerPSLines([]byte(line1 + line2))
	if err != nil {
		t.Fatalf("parseDockerPSLines failed: %v", err)
	}
	if len(rows) != 2 || rows[1].Names != "second" {
		t.Fatalf("expected 2 parsed rows after >64KiB line, got %d: %#v", len(rows), rows)
	}
}
