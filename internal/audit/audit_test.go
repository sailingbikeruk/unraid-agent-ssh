package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestLoggerRotatesAtMaxBytes(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	logger := &Logger{
		Path:     logPath,
		MaxBytes: 300,
	}

	for i := 0; i < 10; i++ {
		if err := logger.Log(Entry{
			User:     "agent-diag",
			Command:  "uptime",
			Action:   "diagnostics:uptime",
			Decision: "allow",
		}); err != nil {
			t.Fatalf("Log failed: %v", err)
		}
	}

	st, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("audit.log missing: %v", err)
	}
	if st.Size() > 300 {
		t.Fatalf("audit.log exceeded MaxBytes cap: %d > 300", st.Size())
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup audit.log.1 to exist: %v", err)
	}

	entries, err := Tail(logPath, 50)
	if err != nil || len(entries) == 0 {
		t.Fatalf("Tail failed: entries=%d err=%v", len(entries), err)
	}
}

func TestLoggerTruncatesOversizedCommandAndReason(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	logger := &Logger{
		Path:     logPath,
		MaxBytes: 4096,
	}

	// Seed an older legitimate entry that must not be pushed out by a huge refused command.
	if err := logger.Log(Entry{
		User:     "agent-diag",
		Command:  "uptime -p",
		Action:   "diagnostics:uptime",
		Decision: "allow",
	}); err != nil {
		t.Fatalf("seed Log failed: %v", err)
	}

	hugeCmd := "badcmd " + strings.Repeat("A", 64*1024)
	hugeReason := "command " + strings.Repeat("B", 8*1024) + " is not allowed"
	if err := logger.Log(Entry{
		User:     "agent-diag",
		Command:  hugeCmd,
		Decision: "deny",
		Reason:   hugeReason,
		ExitCode: 126,
	}); err != nil {
		t.Fatalf("oversized Log failed: %v", err)
	}

	// UTF-8 multi-byte rune spanning MaxAuditCommandBytes boundary.
	utf8Cmd := strings.Repeat("a", MaxAuditCommandBytes-1) + "ééé"
	if err := logger.Log(Entry{
		User:     "agent-diag",
		Command:  utf8Cmd,
		Decision: "deny",
		Reason:   "disallowed",
		ExitCode: 126,
	}); err != nil {
		t.Fatalf("utf8 Log failed: %v", err)
	}

	// Ensure log did not rotate and older entry is still intact.
	if _, err := os.Stat(logPath + ".1"); !os.IsNotExist(err) {
		t.Fatalf("expected oversized refused commands not to trigger rotation")
	}

	entries, err := Tail(logPath, 10)
	if err != nil {
		t.Fatalf("Tail failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries preserved, got %d", len(entries))
	}
	if entries[0].Command != "uptime -p" {
		t.Fatalf("short allowed command should be unchanged, got %q", entries[0].Command)
	}
	if !strings.Contains(entries[1].Command, "... [truncated ") || len(entries[1].Command) > MaxAuditCommandBytes+40 {
		t.Fatalf("expected oversized command to be truncated, got len=%d: %q", len(entries[1].Command), entries[1].Command)
	}
	if !strings.Contains(entries[1].Reason, "... [truncated ") || len(entries[1].Reason) > MaxAuditReasonBytes+40 {
		t.Fatalf("expected oversized reason to be truncated, got len=%d: %q", len(entries[1].Reason), entries[1].Reason)
	}
	if !utf8.ValidString(entries[2].Command) || !strings.Contains(entries[2].Command, "... [truncated ") {
		t.Fatalf("expected UTF-8 truncation to remain valid UTF-8, got %q", entries[2].Command)
	}
}
