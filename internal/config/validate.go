package config

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
)

var (
	UsernameRegex      = regexp.MustCompile(`^agent-[a-z0-9_-]{1,20}$`)
	ContainerNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	StackNameRegex     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	AllowedDockerActs  = []string{"ps", "logs", "inspect", "restart"}
	AllowedKeyTypes    = map[string]bool{
		"ssh-ed25519":                        true,
		"ecdsa-sha2-nistp256":                true,
		"ecdsa-sha2-nistp384":                true,
		"ecdsa-sha2-nistp521":                true,
		"ssh-rsa":                            true,
		"sk-ssh-ed25519@openssh.com":         true,
		"sk-ecdsa-sha2-nistp256@openssh.com": true,
	}
)

func ValidateSettings(s Settings) error {
	if s.Port == 22 {
		return errors.New("port 22 is reserved for native Unraid SSH and cannot be used")
	}
	if s.Port < 1024 || s.Port > 65535 {
		return fmt.Errorf("port %d out of allowed range (1024-65535)", s.Port)
	}
	if s.ListenAddress != "" && s.ListenAddress != "0.0.0.0" && s.ListenAddress != "::" {
		if ip := net.ParseIP(s.ListenAddress); ip == nil {
			return fmt.Errorf("invalid listen_address %q: must be a valid IP address", s.ListenAddress)
		}
	}
	if s.MaxLogLines < 10 || s.MaxLogLines > 5000 {
		return fmt.Errorf("max_log_lines %d out of allowed range (10-5000)", s.MaxLogLines)
	}
	if s.CommandTimeoutSec < 5 || s.CommandTimeoutSec > 300 {
		return fmt.Errorf("command_timeout_sec %d out of allowed range (5-300)", s.CommandTimeoutSec)
	}
	return nil
}

func ValidateUsername(username string) error {
	if !UsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username %q: must match %s", username, UsernameRegex.String())
	}
	return nil
}

func ValidateContainerName(name string) error {
	if !ContainerNameRegex.MatchString(name) {
		return fmt.Errorf("invalid container name %q", name)
	}
	return nil
}

func ValidateStackName(name string) error {
	if strings.Contains(name, "..") || !StackNameRegex.MatchString(name) {
		return fmt.Errorf("invalid stack name %q", name)
	}
	return nil
}

// ValidatePublicKey verifies a single OpenSSH public key line and rejects
// newlines, control characters, and authorized_keys option injection.
func ValidatePublicKey(raw string) (string, error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return "", errors.New("public key is empty")
	}
	if strings.ContainsAny(line, "\r\n\x00") {
		return "", errors.New("public key must be a single line with no control characters")
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", errors.New("public key must contain at least key type and base64 key data")
	}
	keyType := fields[0]
	if !AllowedKeyTypes[keyType] {
		return "", fmt.Errorf("unsupported or disallowed SSH key type %q (do not include authorized_keys options)", keyType)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(blob) < 4 {
		return "", fmt.Errorf("invalid base64 key blob for key type %q", keyType)
	}
	wireLen := int(binary.BigEndian.Uint32(blob[:4]))
	if wireLen <= 0 || 4+wireLen > len(blob) {
		return "", errors.New("malformed OpenSSH public key wire format")
	}
	wireType := string(blob[4 : 4+wireLen])
	if wireType != keyType {
		return "", fmt.Errorf("key type mismatch: header %q does not match blob %q", keyType, wireType)
	}
	if keyType == "ssh-rsa" {
		if err := validateRSAKeySize(blob[4+wireLen:], 2048); err != nil {
			return "", err
		}
	}
	// Sanitize optional comment to prevent weird characters in authorized_keys.
	if len(fields) > 2 {
		comment := strings.Join(fields[2:], " ")
		if len(comment) > 128 {
			comment = comment[:128]
		}
		for _, r := range comment {
			if r < 0x20 || r == 0x7f {
				return "", errors.New("public key comment contains control characters")
			}
		}
		return fmt.Sprintf("%s %s %s", keyType, fields[1], comment), nil
	}
	return fmt.Sprintf("%s %s", keyType, fields[1]), nil
}

// validateRSAKeySize parses RFC 4253 ssh-rsa fields (mpint e, mpint n) and enforces minBits.
func validateRSAKeySize(rest []byte, minBits int) error {
	// Skip mpint e.
	if len(rest) < 4 {
		return errors.New("malformed ssh-rsa key blob")
	}
	eLen := int(binary.BigEndian.Uint32(rest[:4]))
	if eLen <= 0 || 4+eLen+4 > len(rest) {
		return errors.New("malformed ssh-rsa exponent")
	}
	rest = rest[4+eLen:]
	nLen := int(binary.BigEndian.Uint32(rest[:4]))
	if nLen <= 0 || 4+nLen > len(rest) {
		return errors.New("malformed ssh-rsa modulus")
	}
	nBytes := rest[4 : 4+nLen]
	// Strip leading zero sign byte(s) in SSH mpint encoding.
	for len(nBytes) > 0 && nBytes[0] == 0 {
		nBytes = nBytes[1:]
	}
	if len(nBytes) == 0 {
		return errors.New("empty ssh-rsa modulus")
	}
	// Compute exact bit length from the most significant byte.
	msb := nBytes[0]
	bits := (len(nBytes) - 1) * 8
	for msb > 0 {
		bits++
		msb >>= 1
	}
	if bits < minBits {
		return fmt.Errorf("ssh-rsa key too small (%d bits); minimum is %d bits", bits, minBits)
	}
	return nil
}

func ValidateIdentity(id *Identity) error {
	if err := ValidateUsername(id.Username); err != nil {
		return err
	}
	if id.UID < MinUID || id.UID > MaxUID {
		return fmt.Errorf("uid %d out of reserved range (%d-%d)", id.UID, MinUID, MaxUID)
	}
	if id.GID < MinUID || id.GID > MaxUID {
		return fmt.Errorf("gid %d out of reserved range (%d-%d)", id.GID, MinUID, MaxUID)
	}
	if len(id.Description) > 200 {
		return errors.New("description exceeds 200 characters")
	}
	for _, r := range id.Description {
		if r < 0x20 || r == 0x7f {
			return errors.New("description contains control characters")
		}
	}
	if len(id.PublicKeys) == 0 {
		return errors.New("at least one SSH public key is required")
	}
	cleanedKeys := make([]string, 0, len(id.PublicKeys))
	seenKeys := make(map[string]bool, len(id.PublicKeys))
	for i, k := range id.PublicKeys {
		norm, err := ValidatePublicKey(k)
		if err != nil {
			return fmt.Errorf("public_keys[%d]: %w", i, err)
		}
		if !seenKeys[norm] {
			seenKeys[norm] = true
			cleanedKeys = append(cleanedKeys, norm)
		}
	}
	id.PublicKeys = cleanedKeys

	// Normalize & validate Docker capability fields.
	cleanContainers := make([]string, 0, len(id.Capabilities.Docker.AllowedContainers))
	seenContainers := make(map[string]bool)
	for _, c := range id.Capabilities.Docker.AllowedContainers {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if err := ValidateContainerName(c); err != nil {
			return err
		}
		if !seenContainers[c] {
			seenContainers[c] = true
			cleanContainers = append(cleanContainers, c)
		}
	}
	id.Capabilities.Docker.AllowedContainers = cleanContainers

	cleanStacks := make([]string, 0, len(id.Capabilities.Docker.AllowedStacks))
	seenStacks := make(map[string]bool)
	for _, s := range id.Capabilities.Docker.AllowedStacks {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if err := ValidateStackName(s); err != nil {
			return err
		}
		if !seenStacks[s] {
			seenStacks[s] = true
			cleanStacks = append(cleanStacks, s)
		}
	}
	id.Capabilities.Docker.AllowedStacks = cleanStacks

	cleanActions := make([]string, 0, len(id.Capabilities.Docker.Actions))
	seenActions := make(map[string]bool)
	for _, a := range id.Capabilities.Docker.Actions {
		a = strings.TrimSpace(strings.ToLower(a))
		if a == "" {
			continue
		}
		if !slices.Contains(AllowedDockerActs, a) {
			return fmt.Errorf("unsupported docker action %q", a)
		}
		if !seenActions[a] {
			seenActions[a] = true
			cleanActions = append(cleanActions, a)
		}
	}
	id.Capabilities.Docker.Actions = cleanActions

	if id.Capabilities.Docker.Enabled && len(id.Capabilities.Docker.Actions) == 0 {
		return errors.New("docker capability is enabled but no docker actions are selected")
	}

	return nil
}

func ValidateIdentityStore(store *IdentityStore) error {
	if store.Version == 0 {
		store.Version = 1
	}
	seenUser := make(map[string]bool, len(store.Identities))
	seenUID := make(map[int]bool, len(store.Identities))
	for i := range store.Identities {
		id := &store.Identities[i]
		if err := ValidateIdentity(id); err != nil {
			return fmt.Errorf("identity %q: %w", id.Username, err)
		}
		if seenUser[id.Username] {
			return fmt.Errorf("duplicate username %q", id.Username)
		}
		seenUser[id.Username] = true
		if seenUID[id.UID] {
			return fmt.Errorf("duplicate uid %d", id.UID)
		}
		seenUID[id.UID] = true
	}
	return nil
}
