package unifi

import (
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

// Scrub replaces raw and URL-encoded credential text before it reaches diagnostics.
func (cfg Config) Scrub(text string) string {
	key := cfg.APIKey.value
	if key == "" {
		return text
	}
	return strings.NewReplacer(url.QueryEscape(key), redacted, url.PathEscape(key), redacted, key, redacted).
		Replace(text)
}
