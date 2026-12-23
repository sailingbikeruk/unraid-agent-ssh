package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// DefaultMaxAuditBytes caps audit.log at 2 MiB (plus one rotated .1 backup = <= 4 MiB total
// on Unraid's RAM-backed /var/log filesystem).
const DefaultMaxAuditBytes int64 = 2 * 1024 * 1024

// MaxAuditCommandBytes and MaxAuditReasonBytes cap untrusted command and reason
// strings per audit entry so oversized refused commands cannot bloat or rapidly
// push out older entries in the bounded audit log (or syslog mirror).
const (
	MaxAuditCommandBytes = 256
	MaxAuditReasonBytes  = 256
)

// Entry represents a single audit log line for an SSH command attempt.
type Entry struct {
	Timestamp  string `json:"timestamp"`
	User       string `json:"user"`
	ClientIP   string `json:"client_ip,omitempty"`
	Command    string `json:"command"`
	Action     string `json:"action,omitempty"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason,omitempty"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
}

// Logger writes root-owned JSONL audit records with bounded rotation and optional syslog mirroring.
type Logger struct {
	Path        string
	SyslogAudit bool
	MaxBytes    int64
}

func (l *Logger) maxBytes() int64 {
	if l.MaxBytes > 0 {
		return l.MaxBytes
	}
	return DefaultMaxAuditBytes
}

func (l *Logger) Log(e Entry) error {
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	e.Command = truncateField(e.Command, MaxAuditCommandBytes)
	e.Reason = truncateField(e.Reason, MaxAuditReasonBytes)
	dir := filepath.Dir(l.Path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create audit log dir: %w", err)
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	lockFile, err := os.OpenFile(l.Path+".lock", os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return fmt.Errorf("open audit lock: %w", err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock audit log: %w", err)
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)

	// Rotate to a single .1 backup if appending would exceed MaxBytes.
	if st, err := os.Stat(l.Path); err == nil && st.Size()+int64(len(data)) > l.maxBytes() {
		_ = os.Rename(l.Path, l.Path+".1")
	}

	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}

	if l.SyslogAudit {
		msg := fmt.Sprintf("user=%s ip=%s decision=%s action=%s exit=%d cmd=%q reason=%q",
			e.User, e.ClientIP, e.Decision, e.Action, e.ExitCode, e.Command, e.Reason)
		if loggerBin, err := exec.LookPath("logger"); err == nil {
			_ = exec.Command(loggerBin, "-t", "unraid-agent-ssh", "--", msg).Run()
		}
	}
	return nil
}

// truncateField caps s at maxBytes on a valid UTF-8 boundary and appends a truncation marker.
func truncateField(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && cut > maxBytes-utf8.UTFMax && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if !utf8.ValidString(s[:cut]) {
		var b strings.Builder
		for _, r := range s {
			n := utf8.RuneLen(r)
			if b.Len()+n > maxBytes {
				break
			}
			b.WriteRune(r)
		}
		return fmt.Sprintf("%s... [truncated %d bytes]", b.String(), len(s))
	}
	return fmt.Sprintf("%s... [truncated %d bytes]", s[:cut], len(s))
}

// ParseClientIP extracts the client IP from SSH_CONNECTION ("<client_ip> <client_port> <server_ip> <server_port>").
func ParseClientIP(sshConnection string) string {
	fields := strings.Fields(sshConnection)
	if len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// Tail reads up to limit most recent audit entries (newest last).
func Tail(path string, limit int) ([]Entry, error) {
	if limit <= 0 {
		limit = 100
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return []Entry{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ring := make([]Entry, 0, limit)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		if len(ring) < limit {
			ring = append(ring, e)
		} else {
			copy(ring, ring[1:])
			ring[limit-1] = e
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ring, nil
}
