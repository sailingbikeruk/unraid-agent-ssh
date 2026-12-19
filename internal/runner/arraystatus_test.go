package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadArrayStatusFiltersSecrets(t *testing.T) {
	dir := t.TempDir()
	varIni := filepath.Join(dir, "var.ini")
	disksIni := filepath.Join(dir, "disks.ini")

	varContent := `
NAME="Tower"
version="7.0.1"
mdState="STARTED"
fsState="Started"
mdNumDisks="4"
mdNumInvalid="0"
sbSyncErrs="0"
regKey="SUPER-SECRET-UNRAID-KEY"
flashGUID="0123-4567-89AB-CDEF"
SMTP_PASSWORD="secret-smtp-password"
`
	disksContent := `
["parity"]
name="parity"
device="sdb"
type="Parity"
status="DISK_OK"
temp="34"
numErrors="0"

["disk1"]
name="disk1"
device="sdc"
type="Data"
status="DISK_OK"
temp="32"
fsType="xfs"
numErrors="0"
`
	if err := os.WriteFile(varIni, []byte(varContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(disksIni, []byte(disksContent), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := ReadArrayStatus(varIni, disksIni)
	if err != nil {
		t.Fatalf("ReadArrayStatus failed: %v", err)
	}
	if st.ServerName != "Tower" || st.ArrayState != "STARTED" || len(st.Disks) != 2 {
		t.Fatalf("unexpected parsed status: %+v", st)
	}

	var buf bytes.Buffer
	if err := WriteArrayStatus(&buf, st, true); err != nil {
		t.Fatalf("WriteArrayStatus failed: %v", err)
	}
	out := buf.String()
	for _, secret := range []string{"SUPER-SECRET", "flashGUID", "SMTP_PASSWORD", "secret-smtp-password"} {
		if strings.Contains(out, secret) {
			t.Errorf("sensitive field %q leaked into array-status output!", secret)
		}
	}
}
