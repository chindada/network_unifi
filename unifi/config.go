package unifi

import (
	"errors"
	"os"
	"strings"
	"unicode"

	"github.com/joho/godotenv"
)

// CloudOrigin is the fixed UniFi cloud origin recorded in new snapshots.
const CloudOrigin = "https://api.ui.com"

// Config selects a Cloud Connector console and optionally a site within it.
// ConsoleID is the opaque Site Manager host ID, such as "fixture:console".
type Config struct {
	ConsoleID string
	APIKey    Secret
	SiteID    string
	Warnings  []string
}

// LoadConfig reads one dotenv file, overlays nonempty environment values, and validates the result.
// An empty envFile selects the optional ./.env default.
func LoadConfig(envFile string, environ []string) (Config, error) {
	values, warnings, err := configValues(envFile, environ)
	if err != nil {
		return Config{}, err
	}
	key, err := NewSecret(values["UNIFI_API_KEY"])
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		ConsoleID: values["UNIFI_CONSOLE_ID"], APIKey: key, SiteID: values["UNIFI_SITE_ID"], Warnings: warnings,
	}
	if validationErr := cfg.validate(); validationErr != nil {
		return Config{}, validationErr
	}
	return cfg, nil
}

// LoadAPIKey loads the Site Manager credential without requiring a Console ID or site.
func LoadAPIKey(envFile string, environ []string) (Secret, error) {
	values, _, err := configValues(envFile, environ)
	if err != nil {
		return Secret{}, err
	}
	return NewSecret(values["UNIFI_API_KEY"])
}

// configValues shares dotenv precedence and legacy-setting rejection with host bootstrap.
func configValues(envFile string, environ []string) (map[string]string, []string, error) {
	implicit := envFile == ""
	if implicit {
		envFile = "./.env"
	}
	values, warnings, err := readEnv(envFile, implicit)
	if err != nil {
		return nil, nil, err
	}
	for _, entry := range environ {
		key, value, ok := strings.Cut(entry, "=")
		if ok && value != "" {
			values[key] = value
		}
	}
	for _, key := range []string{"UNIFI_CONSOLE_URL", "UNIFI_CA_FILE", "UNIFI_TLS_SERVER_NAME"} {
		if values[key] != "" {
			return nil, nil, &Error{Kind: ConfigInvalid, Message: key + " is no longer supported"}
		}
	}
	return values, warnings, nil
}

// readEnv reports file failures without retaining raw dotenv content or parser errors.
func readEnv(path string, optional bool) (map[string]string, []string, error) {
	readError := &Error{Kind: ConfigInvalid, Message: "env file " + path + ": read error"}
	info, err := os.Stat(path)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return make(map[string]string), nil, nil
		}
		return nil, nil, readError
	}
	values, err := godotenv.Read(path)
	if err != nil {
		if _, ok := errors.AsType[*os.PathError](err); ok {
			return nil, nil, readError
		}
		return nil, nil, &Error{Kind: ConfigInvalid, Message: "env file " + path + ": parse error"}
	}
	var warnings []string
	if info.Mode().Perm()&0o077 != 0 {
		warnings = append(warnings, "env file allows group or world access")
	}
	return values, warnings, nil
}

// validate applies the same checks to dotenv and programmatic callers.
func (cfg Config) validate() error {
	if cfg.APIKey.value == "" {
		return invalidConfig("UNIFI_API_KEY")
	}
	if err := validateConsoleID(cfg.ConsoleID, cfg.APIKey); err != nil {
		return err
	}
	if cfg.SiteID != "" && !validUUID(cfg.SiteID) {
		return invalidConfig("UNIFI_SITE_ID")
	}
	return nil
}

// validateConsoleID checks one unescaped path segment, including for prior-record bindings.
func validateConsoleID(id string, key Secret) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\?#%") ||
		strings.ContainsFunc(id, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) ||
		key.contains(id) {
		return invalidConfig("UNIFI_CONSOLE_ID")
	}
	return nil
}

// invalidConfig names the rejected variable without embedding a supplied value.
func invalidConfig(name string) *Error {
	return &Error{Kind: ConfigInvalid, Message: name + " is invalid"}
}

// validUUID checks the canonical hex and hyphen form used for site and resource IDs.
func validUUID(value string) bool {
	const (
		uuidLength      = 36
		firstSeparator  = 8
		secondSeparator = 13
		thirdSeparator  = 18
		lastSeparator   = 23
	)
	if len(value) != uuidLength {
		return false
	}
	for i, ch := range []byte(value) {
		switch i {
		case firstSeparator, secondSeparator, thirdSeparator, lastSeparator:
			if ch != '-' {
				return false
			}
		default:
			if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
				return false
			}
		}
	}
	return true
}
