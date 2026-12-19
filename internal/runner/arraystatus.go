package runner

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// SafeArrayStatus exposes only non-sensitive health fields from Unraid var.ini and disks.ini.
type SafeArrayStatus struct {
	ServerName    string           `json:"server_name,omitempty"`
	UnraidVersion string           `json:"unraid_version,omitempty"`
	ArrayState    string           `json:"array_state,omitempty"`
	FSState       string           `json:"fs_state,omitempty"`
	NumDisks      string           `json:"num_disks,omitempty"`
	NumInvalid    string           `json:"num_invalid,omitempty"`
	NumMissing    string           `json:"num_missing,omitempty"`
	NumDisabled   string           `json:"num_disabled,omitempty"`
	Resync        string           `json:"resync,omitempty"`
	ResyncPos     string           `json:"resync_pos,omitempty"`
	ResyncSize    string           `json:"resync_size,omitempty"`
	ParitySynced  string           `json:"parity_synced,omitempty"`
	ParityErrors  string           `json:"parity_errors,omitempty"`
	Disks         []SafeDiskStatus `json:"disks"`
}

type SafeDiskStatus struct {
	Name      string `json:"name"`
	Device    string `json:"device,omitempty"`
	Type      string `json:"type,omitempty"`
	Status    string `json:"status,omitempty"`
	Color     string `json:"color,omitempty"`
	TempC     string `json:"temp_c,omitempty"`
	Spundown  string `json:"spundown,omitempty"`
	FSType    string `json:"fs_type,omitempty"`
	FSSizeKB  string `json:"fs_size_kb,omitempty"`
	FSUsedKB  string `json:"fs_used_kb,omitempty"`
	FSFreeKB  string `json:"fs_free_kb,omitempty"`
	NumReads  string `json:"num_reads,omitempty"`
	NumWrites string `json:"num_writes,omitempty"`
	NumErrors string `json:"num_errors,omitempty"`
}

func ReadArrayStatus(varIniPath, disksIniPath string) (SafeArrayStatus, error) {
	status := SafeArrayStatus{Disks: []SafeDiskStatus{}}

	varKV, err := parseFlatINI(varIniPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return status, fmt.Errorf("read var.ini: %w", err)
	}
	status.ServerName = varKV["NAME"]
	status.UnraidVersion = varKV["version"]
	status.ArrayState = varKV["mdState"]
	status.FSState = varKV["fsState"]
	status.NumDisks = varKV["mdNumDisks"]
	status.NumInvalid = varKV["mdNumInvalid"]
	status.NumMissing = varKV["mdNumMissing"]
	status.NumDisabled = varKV["mdNumDisabled"]
	status.Resync = varKV["mdResync"]
	status.ResyncPos = varKV["mdResyncPos"]
	status.ResyncSize = varKV["mdResyncSize"]
	status.ParitySynced = varKV["sbSynced"]
	status.ParityErrors = varKV["sbSyncErrs"]

	sections, err := parseSectionedINI(disksIniPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return status, fmt.Errorf("read disks.ini: %w", err)
	}
	for _, sec := range sections {
		kv := sec.Values
		if kv["device"] == "" && kv["status"] == "DISK_NP" {
			continue
		}
		name := kv["name"]
		if name == "" {
			name = sec.Name
		}
		status.Disks = append(status.Disks, SafeDiskStatus{
			Name:      name,
			Device:    kv["device"],
			Type:      kv["type"],
			Status:    kv["status"],
			Color:     kv["color"],
			TempC:     kv["temp"],
			Spundown:  kv["spundown"],
			FSType:    kv["fsType"],
			FSSizeKB:  kv["fsSize"],
			FSUsedKB:  kv["fsUsed"],
			FSFreeKB:  kv["fsFree"],
			NumReads:  kv["numReads"],
			NumWrites: kv["numWrites"],
			NumErrors: kv["numErrors"],
		})
	}
	return status, nil
}

func WriteArrayStatus(w io.Writer, status SafeArrayStatus, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(status)
	}
	fmt.Fprintf(w, "Server:  %s (Unraid %s)\n", fallbackStr(status.ServerName, "unknown"), fallbackStr(status.UnraidVersion, "unknown"))
	fmt.Fprintf(w, "Array:   state=%s fs=%s disks=%s invalid=%s missing=%s disabled=%s\n",
		fallbackStr(status.ArrayState, "unknown"),
		fallbackStr(status.FSState, "unknown"),
		fallbackStr(status.NumDisks, "0"),
		fallbackStr(status.NumInvalid, "0"),
		fallbackStr(status.NumMissing, "0"),
		fallbackStr(status.NumDisabled, "0"))
	if status.ParityErrors != "" || status.Resync != "" {
		fmt.Fprintf(w, "Parity:  resync=%s errors=%s\n",
			fallbackStr(status.Resync, "0"),
			fallbackStr(status.ParityErrors, "0"))
	}
	if len(status.Disks) > 0 {
		fmt.Fprintln(w, "\nNAME\tDEVICE\tSTATUS\tTEMP(C)\tFS\tERRORS")
		for _, d := range status.Disks {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
				d.Name,
				fallbackStr(d.Device, "-"),
				fallbackStr(d.Status, "-"),
				fallbackStr(d.TempC, "*"),
				fallbackStr(d.FSType, "-"),
				fallbackStr(d.NumErrors, "0"))
		}
	}
	return nil
}

func fallbackStr(v, fb string) string {
	if v == "" {
		return fb
	}
	return v
}

func parseFlatINI(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = unquoteINI(strings.TrimSpace(v))
	}
	return out, scanner.Err()
}

type iniSection struct {
	Name   string
	Values map[string]string
}

func parseSectionedINI(path string) ([]iniSection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var sections []iniSection
	var current *iniSection
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.Trim(line[1:len(line)-1], `"'`)
			sections = append(sections, iniSection{Name: name, Values: map[string]string{}})
			current = &sections[len(sections)-1]
			continue
		}
		if current == nil {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		current.Values[strings.TrimSpace(k)] = unquoteINI(strings.TrimSpace(v))
	}
	return sections, scanner.Err()
}

func unquoteINI(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}
