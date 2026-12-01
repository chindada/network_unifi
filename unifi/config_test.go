package unifi_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/unifi"
)

func TestLoadConfig(t *testing.T) {
	t.Chdir(t.TempDir())
	env := []string{"UNIFI_CONSOLE_URL=https://console.test:443/", "UNIFI_API_KEY=process-key"}
	cfg, loadErr := unifi.LoadConfig("", env)
	if loadErr != nil || cfg.ConsoleURL != "https://console.test:443" {
		t.Fatalf("implicit default: %v", loadErr)
	}
	if _, err := unifi.LoadConfig("./.env", env); err == nil {
		t.Fatal("missing explicit file accepted")
	}

	path := filepath.Join(t.TempDir(), "fixture.env")
	data := "BASE=file\nUNIFI_CONSOLE_URL=https://file.test\nUNIFI_API_KEY='$literal'\n"
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, loadErr = unifi.LoadConfig(path, env)
	if loadErr != nil || cfg.ConsoleURL != "https://console.test:443" || cfg.Scrub("process-key") != "[REDACTED]" ||
		len(cfg.Warnings) != 1 {
		t.Fatalf("process precedence or permissions: %v", loadErr)
	}
	cfg, loadErr = unifi.LoadConfig(path, []string{"UNIFI_API_KEY="})
	if loadErr != nil || cfg.Scrub("$literal") != "[REDACTED]" {
		t.Fatalf("literal value: %v", loadErr)
	}

	t.Setenv("ONLY_PROCESS", "process")
	data = "BASE=file\nUNIFI_CONSOLE_URL=https://file.test\nUNIFI_API_KEY=$BASE-$ONLY_PROCESS-suffix\nSHELL_CANDIDATE='$(touch unexpected)'\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, loadErr = unifi.LoadConfig(path, []string{"ONLY_PROCESS=process"})
	if loadErr != nil || cfg.Scrub("file--suffix") != "[REDACTED]" {
		t.Fatalf("file expansion: %v", loadErr)
	}
	if _, err := os.Stat("unexpected"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dotenv unexpectedly executed a command")
	}

	for _, bad := range []string{"http://console.test", "https://console.test/path", "https://name@console.test", "https://console.test?", "https://console.test#", "https://console.test/%2F", "https://console.test:65536", "https://:443"} {
		_, err := unifi.LoadConfig("", []string{"UNIFI_CONSOLE_URL=" + bad, "UNIFI_API_KEY=process-key"})
		assertKind(t, err, unifi.ConfigInvalid)
	}
	for _, extra := range []string{"UNIFI_SITE_ID=not-a-uuid", "UNIFI_API_KEY=has space", "UNIFI_TLS_SERVER_NAME=console.test", "UNIFI_TLS_SERVER_NAME=127.0.0.1", "UNIFI_TLS_SERVER_NAME=*.console.test", "UNIFI_TLS_SERVER_NAME=console.test."} {
		_, err := unifi.LoadConfig("", append(append([]string{}, env...), extra))
		assertKind(t, err, unifi.ConfigInvalid)
	}
}

func TestDotenvParseErrorRedacted(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "invalid.env")
	const key = "SYNTHETIC-PARSE-SENTINEL"
	if err := os.WriteFile(path, []byte("UNIFI_API_KEY=\""+key), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := unifi.LoadConfig(path, nil)
	e := assertKind(t, err, unifi.ConfigInvalid)
	if errors.Unwrap(err) != nil || e.Message != "env file "+path+": parse error" {
		t.Fatal("parse diagnostics are not fixed")
	}
	requireNoLeak(t, e, key)
}

func assertKind(t *testing.T, err error, want unifi.Kind) *unifi.Error {
	t.Helper()
	var e *unifi.Error
	if !errors.As(err, &e) || e.Kind != want {
		t.Fatalf("error = %v, want %s", err, want)
	}
	return e
}

func requireNoLeak(t *testing.T, value any, needles ...string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, rendered := range []string{fmt.Sprint(value), fmt.Sprintf("%#v", value), string(encoded)} {
		for _, needle := range needles {
			if strings.Contains(rendered, needle) {
				t.Fatal("diagnostic leaked a sentinel")
			}
		}
	}
}

func TestDiagnosticFormatting(t *testing.T) {
	t.Parallel()

	const key = "synthetic-key+/=%"
	secret, err := unifi.NewSecret(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{secret.String(), secret.GoString(), fmt.Sprintf("%q", secret)} {
		if output != "[REDACTED]" {
			t.Fatal("secret formatter did not redact")
		}
	}
	requireNoLeak(t, secret, key)
	cfg := unifi.Config{APIKey: secret}
	input := key + "|" + url.QueryEscape(key) + "|" + url.PathEscape(key)
	if got := cfg.Scrub(input); got != "[REDACTED]|[REDACTED]|[REDACTED]" {
		t.Fatal("scrubber missed an encoding")
	}
	e := unifi.ErrorWithRawBodyForTest(
		unifi.Error{Kind: unifi.APIStatus, Status: 400, Message: cfg.Scrub(input)},
		[]byte(key),
	)
	requireNoLeak(t, e, key, url.QueryEscape(key))
	if string(e.RawBody()) != key {
		t.Fatal("raw body accessor lost body")
	}
	body := e.RawBody()
	body[0] = 'x'
	if string(e.RawBody()) != key {
		t.Fatal("raw body accessor aliases the error")
	}
}
