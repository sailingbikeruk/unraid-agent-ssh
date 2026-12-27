package config

import (
	"encoding/base64"
	"encoding/binary"
	"path/filepath"
	"testing"
)

func makeFakeEd25519Key(comment string) string {
	keyType := "ssh-ed25519"
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	blob := make([]byte, 4+len(keyType)+4+len(pub))
	binary.BigEndian.PutUint32(blob[0:4], uint32(len(keyType)))
	copy(blob[4:4+len(keyType)], keyType)
	off := 4 + len(keyType)
	binary.BigEndian.PutUint32(blob[off:off+4], uint32(len(pub)))
	copy(blob[off+4:], pub)
	encoded := base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		return keyType + " " + encoded + " " + comment
	}
	return keyType + " " + encoded
}

func TestValidateSettings(t *testing.T) {
	s := DefaultSettings()
	if err := ValidateSettings(s); err != nil {
		t.Fatalf("default settings should be valid: %v", err)
	}

	s.Port = 22
	if err := ValidateSettings(s); err == nil {
		t.Fatal("expected error when port is 22")
	}

	s.Port = 2222
	s.ListenAddress = "not-an-ip"
	if err := ValidateSettings(s); err == nil {
		t.Fatal("expected error for invalid listen_address")
	}

	s.ListenAddress = "192.168.1.50"
	if err := ValidateSettings(s); err != nil {
		t.Fatalf("expected valid IPv4 listen address: %v", err)
	}
}

func TestValidatePublicKey(t *testing.T) {
	valid := makeFakeEd25519Key("agent@test")
	got, err := ValidatePublicKey(valid)
	if err != nil {
		t.Fatalf("expected valid key: %v", err)
	}
	if got != valid {
		t.Fatalf("unexpected normalized key: got %q want %q", got, valid)
	}

	badCases := []string{
		"",
		"command=\"/bin/sh\" " + valid,
		valid + "\n" + valid,
		"ssh-dss AAAAB3NzaC1kc3M=",
		"ssh-ed25519 not-base64!!!",
	}
	for _, tc := range badCases {
		if _, err := ValidatePublicKey(tc); err == nil {
			t.Errorf("expected key %q to fail validation", tc)
		}
	}

	// RSA key size enforcement: reject 1024-bit, accept 2048-bit.
	if _, err := ValidatePublicKey(makeFakeRSAKey(1024)); err == nil {
		t.Error("expected 1024-bit ssh-rsa key to be rejected")
	}
	if _, err := ValidatePublicKey(makeFakeRSAKey(2048)); err != nil {
		t.Errorf("expected 2048-bit ssh-rsa key to be accepted, got: %v", err)
	}
}

func makeFakeRSAKey(bits int) string {
	keyType := "ssh-rsa"
	exp := []byte{0x01, 0x00, 0x01}
	modBytes := make([]byte, (bits+7)/8)
	modBytes[0] = 0x80 // high bit set -> exact bit count
	// SSH mpint adds a leading 0x00 when MSB has high bit set.
	mpintMod := append([]byte{0x00}, modBytes...)

	var blob []byte
	appendStr := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		blob = append(blob, l[:]...)
		blob = append(blob, b...)
	}
	appendStr([]byte(keyType))
	appendStr(exp)
	appendStr(mpintMod)
	return keyType + " " + base64.StdEncoding.EncodeToString(blob) + " rsa@test"
}

func TestStoreUpsertToggleDelete(t *testing.T) {
	tmp := t.TempDir()
	paths := DefaultPaths()
	paths.ConfigDir = filepath.Join(tmp, "config")
	store := NewStore(paths)

	id, err := store.UpsertIdentity(Identity{
		Username:     "agent-monitor",
		Enabled:      true,
		Description:  "Read-only monitoring agent",
		Preset:       "readonly-diagnostics",
		PublicKeys:   []string{makeFakeEd25519Key("monitor")},
		Capabilities: ApplyPreset("readonly-diagnostics", nil),
	})
	if err != nil {
		t.Fatalf("UpsertIdentity failed: %v", err)
	}
	if id.UID != MinUID || id.GID != MinUID {
		t.Fatalf("unexpected allocated UID/GID: %d/%d", id.UID, id.GID)
	}

	toggled, err := store.ToggleIdentity("agent-monitor", false)
	if err != nil {
		t.Fatalf("ToggleIdentity failed: %v", err)
	}
	if toggled.Enabled {
		t.Fatal("expected identity to be disabled")
	}

	deleted, err := store.DeleteIdentity("agent-monitor")
	if err != nil || !deleted {
		t.Fatalf("DeleteIdentity failed: deleted=%v err=%v", deleted, err)
	}
}

func TestValidateStackName(t *testing.T) {
	valid := []string{
		"Caddy",
		"Obsidian-Dropbox-Backup",
		"Proxmox_Pulse",
		"obsidian_dropbox_backup",
		"immich.prod",
	}
	for _, s := range valid {
		if err := ValidateStackName(s); err != nil {
			t.Errorf("expected stack %q to be valid, got: %v", s, err)
		}
	}

	invalid := []string{
		"",
		"../etc",
		"foo/bar",
		"foo..bar",
		"-leading-dash",
		"has space",
	}
	for _, s := range invalid {
		if err := ValidateStackName(s); err == nil {
			t.Errorf("expected stack %q to fail validation", s)
		}
	}
}

func TestValidateIdentityAllowedStacks(t *testing.T) {
	id := Identity{
		Username:   "agent-stacks",
		UID:        MinUID,
		GID:        MinUID,
		Enabled:    true,
		PublicKeys: []string{makeFakeEd25519Key("stacks")},
		Capabilities: Capabilities{
			Docker: DockerCap{
				Enabled:           true,
				AllowedContainers: []string{"Plex-Media-Server"},
				AllowedStacks:     []string{" Caddy ", "Immich", "Caddy", ""},
				Actions:           []string{"ps", "inspect"},
			},
		},
	}
	if err := ValidateIdentity(&id); err != nil {
		t.Fatalf("ValidateIdentity failed: %v", err)
	}
	if len(id.Capabilities.Docker.AllowedStacks) != 2 ||
		id.Capabilities.Docker.AllowedStacks[0] != "Caddy" ||
		id.Capabilities.Docker.AllowedStacks[1] != "Immich" {
		t.Fatalf("unexpected normalized stacks: %#v", id.Capabilities.Docker.AllowedStacks)
	}

	id.Capabilities.Docker.AllowedStacks = []string{"../escape"}
	if err := ValidateIdentity(&id); err == nil {
		t.Fatal("expected path traversal stack name to fail validation")
	}
}
