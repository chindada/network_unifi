package unifi

import (
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

// Config holds the validated console origin, credentials, and optional site and trust settings.
// For example, ConsoleURL is "https://console.test:443" with no trailing slash.
type Config struct {
	ConsoleURL                    string
	APIKey                        Secret
	SiteID, CAFile, TLSServerName string
	Warnings                      []string
}

// LoadConfig reads one dotenv file, overlays nonempty environment values, and validates the result.
// An empty envFile selects the optional ./.env default.
func LoadConfig(envFile string, environ []string) (Config, error) {
	implicit := envFile == ""
	if implicit {
		envFile = "./.env"
	}
	values, warnings, err := readEnv(envFile, implicit)
	if err != nil {
		return Config{}, err
	}
	for _, entry := range environ {
		key, value, ok := strings.Cut(entry, "=")
		if ok && value != "" {
			values[key] = value
		}
	}
	key, err := NewSecret(values["UNIFI_API_KEY"])
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		ConsoleURL: values["UNIFI_CONSOLE_URL"], APIKey: key, SiteID: values["UNIFI_SITE_ID"],
		CAFile: values["UNIFI_CA_FILE"], TLSServerName: values["UNIFI_TLS_SERVER_NAME"], Warnings: warnings,
	}
	origin, err := cfg.validate()
	if err != nil {
		return Config{}, err
	}
	if _, rootErr := trustRoots(cfg.CAFile); rootErr != nil {
		return Config{}, rootErr
	}
	cfg.ConsoleURL = origin.Scheme + "://" + origin.Host
	return cfg, nil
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

// validate checks configuration supplied by either dotenv or a programmatic caller.
func (cfg Config) validate() (*url.URL, error) {
	origin, err := url.Parse(cfg.ConsoleURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.ForceQuery || origin.RawQuery != "" || strings.Contains(cfg.ConsoleURL, "#") ||
		origin.RawPath != "" || origin.Path != "" && origin.Path != "/" || strings.HasSuffix(origin.Host, ":") {
		return nil, invalidConfig("UNIFI_CONSOLE_URL")
	}
	if port := origin.Port(); port != "" {
		n, portErr := strconv.ParseUint(port, 10, 16)
		if portErr != nil || n == 0 {
			return nil, invalidConfig("UNIFI_CONSOLE_URL")
		}
	}
	if cfg.APIKey.value == "" {
		return nil, invalidConfig("UNIFI_API_KEY")
	}
	if cfg.SiteID != "" && !validUUID(cfg.SiteID) {
		return nil, invalidConfig("UNIFI_SITE_ID")
	}
	if cfg.TLSServerName != "" && (cfg.CAFile == "" || !validDNSName(cfg.TLSServerName)) {
		return nil, invalidConfig("UNIFI_TLS_SERVER_NAME")
	}
	return origin, nil
}

// trustConfig leaves the transport on system roots when its pool is nil.
type trustConfig struct{ pool *x509.CertPool }

// trustRoots loads an exclusive PEM pool when configured.
func trustRoots(path string) (trustConfig, error) {
	if path == "" {
		return trustConfig{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return trustConfig{}, invalidConfig("UNIFI_CA_FILE")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return trustConfig{}, invalidConfig("UNIFI_CA_FILE")
	}
	return trustConfig{pool: roots}, nil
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

// validDNSName recognizes DNS SAN names such as console.test without an IP, port, or wildcard.
func validDNSName(name string) bool {
	if len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}
	return true
}
