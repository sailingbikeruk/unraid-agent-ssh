package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Store manages persistent JSON configuration files on flash storage.
type Store struct {
	Paths Paths
}

func NewStore(paths Paths) *Store {
	return &Store{Paths: paths}
}

func (s *Store) LoadSettings() (Settings, error) {
	data, err := os.ReadFile(s.Paths.SettingsFile())
	if errors.Is(err, os.ErrNotExist) {
		return DefaultSettings(), nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("read settings: %w", err)
	}
	cfg := DefaultSettings()
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Settings{}, fmt.Errorf("parse settings: %w", err)
	}
	if err := ValidateSettings(cfg); err != nil {
		return Settings{}, fmt.Errorf("invalid settings: %w", err)
	}
	return cfg, nil
}

func (s *Store) SaveSettings(cfg Settings) error {
	if err := ValidateSettings(cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(s.Paths.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic(s.Paths.SettingsFile(), data, 0o600)
}

func (s *Store) LoadIdentities() (IdentityStore, error) {
	data, err := os.ReadFile(s.Paths.IdentitiesFile())
	if errors.Is(err, os.ErrNotExist) {
		return DefaultIdentityStore(), nil
	}
	if err != nil {
		return IdentityStore{}, fmt.Errorf("read identities: %w", err)
	}
	store := DefaultIdentityStore()
	if err := json.Unmarshal(data, &store); err != nil {
		return IdentityStore{}, fmt.Errorf("parse identities: %w", err)
	}
	if store.Identities == nil {
		store.Identities = []Identity{}
	}
	if err := ValidateIdentityStore(&store); err != nil {
		return IdentityStore{}, fmt.Errorf("invalid identities: %w", err)
	}
	return store, nil
}

func (s *Store) SaveIdentities(store IdentityStore) error {
	if err := ValidateIdentityStore(&store); err != nil {
		return err
	}
	sort.Slice(store.Identities, func(i, j int) bool {
		return store.Identities[i].Username < store.Identities[j].Username
	})
	if err := os.MkdirAll(s.Paths.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(s.Paths.IdentitiesFile(), data, 0o600); err != nil {
		return err
	}
	return s.syncPublicKeyFiles(store)
}

func (s *Store) FindIdentity(username string) (Identity, bool, error) {
	store, err := s.LoadIdentities()
	if err != nil {
		return Identity{}, false, err
	}
	for _, id := range store.Identities {
		if id.Username == username {
			return id, true, nil
		}
	}
	return Identity{}, false, nil
}

// UpsertIdentity creates or updates an identity, allocating a UID/GID automatically
// for new identities.
func (s *Store) UpsertIdentity(id Identity) (Identity, error) {
	store, err := s.LoadIdentities()
	if err != nil {
		return Identity{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339)

	idx := -1
	for i, existing := range store.Identities {
		if existing.Username == id.Username {
			idx = i
			break
		}
	}

	if idx >= 0 {
		existing := store.Identities[idx]
		if id.UID == 0 {
			id.UID = existing.UID
		}
		if id.GID == 0 {
			id.GID = existing.GID
		}
		id.CreatedAt = existing.CreatedAt
		if id.CreatedAt == "" {
			id.CreatedAt = now
		}
		id.UpdatedAt = now
		if err := ValidateIdentity(&id); err != nil {
			return Identity{}, err
		}
		store.Identities[idx] = id
	} else {
		if id.UID == 0 {
			uid, err := allocateUID(store.Identities)
			if err != nil {
				return Identity{}, err
			}
			id.UID = uid
		}
		if id.GID == 0 {
			id.GID = id.UID
		}
		id.CreatedAt = now
		id.UpdatedAt = now
		if err := ValidateIdentity(&id); err != nil {
			return Identity{}, err
		}
		store.Identities = append(store.Identities, id)
	}

	if err := s.SaveIdentities(store); err != nil {
		return Identity{}, err
	}
	return id, nil
}

func (s *Store) DeleteIdentity(username string) (bool, error) {
	if err := ValidateUsername(username); err != nil {
		return false, err
	}
	store, err := s.LoadIdentities()
	if err != nil {
		return false, err
	}
	found := false
	next := make([]Identity, 0, len(store.Identities))
	for _, id := range store.Identities {
		if id.Username == username {
			found = true
			continue
		}
		next = append(next, id)
	}
	if !found {
		return false, nil
	}
	store.Identities = next
	if err := s.SaveIdentities(store); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) ToggleIdentity(username string, enabled bool) (Identity, error) {
	if err := ValidateUsername(username); err != nil {
		return Identity{}, err
	}
	store, err := s.LoadIdentities()
	if err != nil {
		return Identity{}, err
	}
	for i := range store.Identities {
		if store.Identities[i].Username == username {
			store.Identities[i].Enabled = enabled
			store.Identities[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			updated := store.Identities[i]
			if err := s.SaveIdentities(store); err != nil {
				return Identity{}, err
			}
			return updated, nil
		}
	}
	return Identity{}, fmt.Errorf("identity %q not found", username)
}

func (s *Store) syncPublicKeyFiles(store IdentityStore) error {
	keysDir := s.Paths.KeysDir()
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		return fmt.Errorf("create keys dir: %w", err)
	}
	keep := make(map[string]bool, len(store.Identities))
	for _, id := range store.Identities {
		fname := id.Username + ".pub"
		keep[fname] = true
		content := strings.Join(id.PublicKeys, "\n") + "\n"
		if err := writeFileAtomic(filepath.Join(keysDir, fname), []byte(content), 0o600); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(keysDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pub") {
			continue
		}
		if !keep[entry.Name()] {
			_ = os.Remove(filepath.Join(keysDir, entry.Name()))
		}
	}
	return nil
}

func allocateUID(existing []Identity) (int, error) {
	used := make(map[int]bool, len(existing))
	for _, id := range existing {
		used[id.UID] = true
	}
	for uid := MinUID; uid <= MaxUID; uid++ {
		if !used[uid] {
			return uid, nil
		}
	}
	return 0, fmt.Errorf("no free UIDs left in reserved range %d-%d", MinUID, MaxUID)
}

func writeFileAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	// Best-effort chmod: Unraid's /boot flash drive is FAT32 (vfat), where chmod
	// may return EPERM even though mount fmask/dmask already restricts access.
	_ = tmp.Chmod(perm)
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
