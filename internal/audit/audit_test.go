package audit

import (
	"os"
	"path/filepath"
	"testing"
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
