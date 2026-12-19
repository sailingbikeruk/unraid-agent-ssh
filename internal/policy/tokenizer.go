package policy

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const forbiddenMeta = ";|&$`><()\n\r\x00"

// Tokenize splits a command string into argv tokens while rejecting shell
// metacharacters, command substitution, pipelines, and control characters.
func Tokenize(input string) ([]string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, nil
	}
	if len(trimmed) > 2048 {
		return nil, errors.New("command exceeds maximum allowed length")
	}
	if strings.ContainsAny(trimmed, forbiddenMeta) {
		return nil, errors.New("command contains disallowed shell metacharacters or control characters")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, fmt.Errorf("disallowed control byte 0x%02x", trimmed[i])
		}
	}

	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	hasToken := false

	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
		case inDouble:
			if ch == '"' {
				inDouble = false
			} else if ch == '\\' {
				return nil, errors.New("backslash escaping is not permitted")
			} else {
				cur.WriteByte(ch)
			}
		default:
			switch {
			case ch == '\'':
				inSingle = true
				hasToken = true
			case ch == '"':
				inDouble = true
				hasToken = true
			case ch == '\\':
				return nil, errors.New("backslash escaping is not permitted")
			case unicode.IsSpace(rune(ch)):
				if hasToken {
					tokens = append(tokens, cur.String())
					cur.Reset()
					hasToken = false
				}
			default:
				if ch < 0x20 || ch == 0x7f {
					return nil, fmt.Errorf("disallowed control byte 0x%02x", ch)
				}
				cur.WriteByte(ch)
				hasToken = true
			}
		}
	}

	if inSingle || inDouble {
		return nil, errors.New("unterminated quote in command")
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	if len(tokens) > 32 {
		return nil, errors.New("too many command arguments")
	}
	return tokens, nil
}
