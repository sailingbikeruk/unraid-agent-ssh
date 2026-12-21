package runner

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

func TestStripDockerInspectSecrets(t *testing.T) {
	raw := []byte(`[
  {
    "Name": "/plex",
    "Args": ["--token", "arg-secret"],
    "State": {
      "Running": true,
      "Health": {"Status": "healthy", "Log": [{"Output": "health-log-secret"}]}
    },
    "Config": {
      "Image": "plexinc/pms",
      "Env": ["PLEX_CLAIM=secret-claim-token", "DB_PASSWORD=supersecret"],
      "Cmd": ["--token", "cmd-secret"],
      "Entrypoint": ["/start", "entrypoint-secret"],
      "Labels": {"traefik.auth": "label-secret"},
      "Healthcheck": {"Test": ["CMD", "curl", "healthcheck-secret"]}
    }
  }
]`)
	out, err := StripDockerInspectSecrets(raw)
	if err != nil {
		t.Fatalf("StripDockerInspectSecrets failed: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "plexinc/pms") || !strings.Contains(s, `"Running": true`) || !strings.Contains(s, `"Status": "healthy"`) {
		t.Fatalf("expected non-secret inspect fields to be preserved, got:\n%s", s)
	}
	for _, secret := range []string{"PLEX_CLAIM", "secret-claim-token", "DB_PASSWORD", "supersecret", `"Env"`,
		"arg-secret", "health-log-secret", "cmd-secret", "entrypoint-secret", "label-secret", "healthcheck-secret"} {
		if strings.Contains(s, secret) {
			t.Errorf("secret/Env field %q leaked in docker inspect output:\n%s", secret, s)
		}
	}

	// Fail closed on malformed JSON.
	if _, err := StripDockerInspectSecrets([]byte("not-json")); err == nil {
		t.Fatal("expected StripDockerInspectSecrets to fail on invalid JSON")
	}
}

func TestResolveDropCredentialFailClosed(t *testing.T) {
	id := config.Identity{Username: "agent-diag", UID: 20001, GID: 20001}

	uid, gid, err := resolveDropCredential("20001", "20001", id)
	if err != nil || uid != 20001 || gid != 20001 {
		t.Fatalf("expected valid drop credential, got uid=%d gid=%d err=%v", uid, gid, err)
	}

	bad := [][2]string{
		{"", ""},
		{"0", "0"},
		{"abc", "20001"},
		{"1000", "1000"},   // outside managed range
		{"20002", "20002"}, // mismatch with identity UID
	}
	for _, tc := range bad {
		if _, _, err := resolveDropCredential(tc[0], tc[1], id); err == nil {
			t.Errorf("expected resolveDropCredential(%q, %q) to fail closed", tc[0], tc[1])
		}
	}
}

func TestTailFileBackwardChunks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "syslog")
	var content strings.Builder
	for i := 1; i <= 3000; i++ {
		fmt.Fprintf(&content, "line-%04d %s\n", i, strings.Repeat("x", 40))
	}
	if err := os.WriteFile(path, []byte(content.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := tailFile(path, 5, &out); err != nil {
		t.Fatalf("tailFile failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 lines, got %d", len(lines))
	}
	if !strings.HasPrefix(lines[0], "line-2996 ") || !strings.HasPrefix(lines[4], "line-3000 ") {
		t.Fatalf("unexpected tailed lines: first=%q last=%q", lines[0], lines[4])
	}
}
