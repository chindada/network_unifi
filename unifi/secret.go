package unifi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode"
)

const redacted = "[REDACTED]"

// Secret holds an API key in memory and renders it as [REDACTED] in diagnostics.
type Secret struct{ value string }

// NewSecret validates a key for programmatic configuration without putting it in errors.
func NewSecret(value string) (Secret, error) {
	if value == "" ||
		strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return Secret{}, invalidConfig("UNIFI_API_KEY")
	}
	return Secret{value}, nil
}

// String returns the redaction marker.
func (Secret) String() string { return redacted }

// GoString returns the same marker for Go-syntax formatting.
func (Secret) GoString() string { return redacted }

// Format redacts every fmt verb, including %q and %#v.
func (Secret) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }

// MarshalJSON encodes only the marker, never the original key.
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// encodedForms lists the raw key and both encodings used by requests.
func (s Secret) encodedForms() [3]string {
	return [3]string{s.value, url.QueryEscape(s.value), url.PathEscape(s.value)}
}

// contains identifies credential material even when the input equals a redaction marker.
func (s Secret) contains(text string) bool {
	if s.value == "" {
		return false
	}
	for _, key := range s.encodedForms() {
		if strings.Contains(text, key) {
			return true
		}
	}
	return false
}

// containsJSON checks decoded string values and object keys, including escaped keys.
func (s Secret) containsJSON(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if text, ok := token.(string); ok && s.contains(text) {
			return true
		}
	}
}

// Scrub replaces raw and URL-encoded credential text before it reaches diagnostics.
func (cfg Config) Scrub(text string) string {
	if cfg.APIKey.value == "" {
		return text
	}
	keys := cfg.APIKey.encodedForms()
	return strings.NewReplacer(keys[1], redacted, keys[2], redacted, keys[0], redacted).Replace(text)
}
