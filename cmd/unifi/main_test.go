package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/internal/mockconsole"
)

const fixtureSite = "a0000000-0000-4000-8000-000000000001"
const absentSite = "a0000000-0000-4000-8000-000000000002"
const fixtureKey = "synthetic-cli-key"

func invoke(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return invokeWithContext(t.Context(), args...)
}

func invokeWithContext(ctx context.Context, args ...string) (int, string, string) {
	var out, stderr bytes.Buffer
	code := runWithEnv(ctx, args, &out, &stderr, nil)
	return code, out.String(), stderr.String()
}

// cloudContext binds a CLI invocation to its own TLS fixture.
func cloudContext(t *testing.T, fixture *mockconsole.Cloud) context.Context {
	t.Helper()
	ctx, err := fixture.Context(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// cliFile supplies only synthetic credentials and a synthetic Console ID.
func cliFile(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "fixture.env")
	if err := os.WriteFile(
		f,
		[]byte("UNIFI_CONSOLE_ID="+mockconsole.ConsoleID+"\nUNIFI_API_KEY="+fixtureKey+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCommandContract(t *testing.T) {
	t.Parallel()

	bad := filepath.Join(t.TempDir(), "bad.env")
	if err := os.WriteFile(bad, []byte("UNIFI_API_KEY=\"CONFIG_SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	catalogCode, out, catalogDiag := invoke(t, "--env-file", bad, "catalog", "--json")
	var entries []json.RawMessage
	if catalogCode != 0 || json.Unmarshal([]byte(out), &entries) != nil || len(entries) != 73 {
		t.Fatalf("catalog code %d, entries %d, %s", catalogCode, len(entries), catalogDiag)
	}
	for _, id := range []string{"getVouchers", "getVoucher", "createNetwork", "invented"} {
		if code, _, diag := invoke(
			t,
			"--env-file",
			bad,
			"get",
			id,
		); code != 2 ||
			strings.Contains(diag, "parse error") {
			t.Fatalf("refusal %s code %d: %s", id, code, diag)
		}
	}
	if code, _, diag := invoke(
		t,
		"--env-file",
		bad,
		"config",
		"check",
	); code != 2 ||
		strings.Contains(diag, "CONFIG_SENTINEL") {
		t.Fatalf("config error code %d: %s", code, diag)
	}
}

// consoleFixture creates a minimal synthetic console and the flags used to call it.
func consoleFixture(t *testing.T) (*mockconsole.Scenario, []string) {
	t.Helper()

	mock, fixtureErr := mockconsole.NewScenario(fixtureKey, map[string]mockconsole.Reply{
		"GET /v1/info": {Body: `{"applicationVersion":"11.0.104"}`},
		"GET /v1/sites": {
			Items: []string{`{"id":"` + fixtureSite + `","name":"Fixture","internalReference":"fixture"}`},
		},
		"GET /v1/pending-devices": {Items: []string{}},
	})
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	t.Cleanup(mock.Close)
	f := cliFile(t)
	live := []string{"--env-file", f, "--rps", "10000", "--timeout", "3s", "--max-response-bytes", "200000"}
	return mock, live
}

// TestConsoleCommandContract verifies read-only console commands and their errors.
func TestConsoleCommandContract(t *testing.T) {
	t.Parallel()
	mock, live := consoleFixture(t)
	ctx := cloudContext(t, mock.Cloud)
	f := live[1]

	if code, out, _ := invoke(
		t,
		"config",
		"check",
		"--env-file",
		f,
	); code != 0 || !strings.Contains(out, "[REDACTED]") || strings.Contains(out, fixtureKey) ||
		len(mock.Requests()) != 0 {
		t.Fatal("config check performed I/O or failed to redact")
	}
	if code, out, diag := invokeWithContext(
		ctx,
		append(live, "info")...); code != 0 ||
		!strings.Contains(out, `"versionMatch":"exact"`) {
		t.Fatalf("info %d %s %s", code, out, diag)
	}
	if code, out, diag := invokeWithContext(
		ctx,
		append(live, "sites")...); code != 0 ||
		!strings.Contains(out, fixtureSite) {
		t.Fatalf("sites %d %s %s", code, out, diag)
	}
	if code, _, diag := invokeWithContext(
		ctx,
		append(
			live,
			"get",
			"getAclRule",
			"--path",
			"aclRuleId="+fixtureSite,
		)...); code != 2 || !strings.Contains(diag, fixtureSite) ||
		!strings.Contains(diag, "Fixture") {
		t.Fatalf("missing site %d: %s", code, diag)
	}
	if code, _, _ := invokeWithContext(ctx, append(live, "get", "getDpiApplications")...); code != 1 {
		t.Fatalf("API error exit=%d", code)
	}
}

// TestBaselineCommandContract checks private snapshot creation and offline evaluation.
func TestBaselineCommandContract(t *testing.T) {
	t.Parallel()
	mock, live := consoleFixture(t)
	ctx := cloudContext(t, mock.Cloud)
	// An unreadable env path proves topology doesn't consult dotenv.
	bad := filepath.Join(t.TempDir(), "missing.env")

	p := filepath.Join(t.TempDir(), "private", "baseline.json")
	if code, _, diag := invokeWithContext(
		ctx,
		append(live, "baseline", "--site", absentSite, "--out", p, "--reference-data")...); code != 3 {
		t.Fatalf("baseline exit=%d: %s", code, diag)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), fixtureSite) || !strings.Contains(string(raw), absentSite) ||
		!strings.Contains(string(raw), "https://api.ui.com") || strings.Contains(string(raw), fixtureKey) {
		t.Fatal("baseline content mismatch")
	}
	for path, mode := range map[string]os.FileMode{p: 0o600, filepath.Dir(p): 0o700} {
		info, statErr := os.Stat(path)
		if statErr != nil || info.Mode().Perm() != mode {
			t.Fatalf("private permissions for %s", path)
		}
	}
	count := len(mock.Requests())
	top := []string{"--env-file", bad, "topology", "--from", p, "--json"}
	if code, out, diag := invoke(
		t,
		top...); code != 0 || !strings.Contains(out, "not_ready") ||
		len(mock.Requests()) != count {
		t.Fatalf("topology exit=%d: %s", code, diag)
	}
	if code, _, _ := invoke(t, append(top, "--accept-version", "11.0.104")...); code != 2 {
		t.Fatal("incomplete waiver accepted")
	}
	if code, _, _ := invoke(
		t,
		append(top, "--accept-version", "11.0.105", "--decision-note", "synthetic note")...); code != 2 {
		t.Fatal("incorrect version waiver accepted")
	}
}

func TestCLIOutputRedaction(t *testing.T) {
	t.Parallel()

	const wifi = `{"type":"STANDARD","id":"` + fixtureSite + `","name":"wifi","securityConfiguration":{"type":"WPA2_PERSONAL","passphrase":"PASS_SENTINEL"},"wifiCredentialBlob":"UNKNOWN_SENTINEL"}`
	mock, fixtureErr := mockconsole.NewScenario(fixtureKey, map[string]mockconsole.Reply{
		"GET /v1/sites/" + fixtureSite + "/wifi/broadcasts/" + fixtureSite: {Body: wifi},
		"GET /v1/sites/" + fixtureSite + "/wifi/broadcasts":                {Items: []string{wifi}},
		"GET /v1/sites/" + fixtureSite + "/acl-rules/" + fixtureSite:       {Body: `{"displayName":"ACL_SENTINEL"}`},
		"GET /v1/sites/" + fixtureSite + "/clients/" + fixtureSite:         {Body: `{"name":"CLIENT_SENTINEL"}`},
	})
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	t.Cleanup(mock.Close)
	f := cliFile(t)
	for _, tc := range []struct {
		id, key string
		extra   []string
	}{
		{"getWifiBroadcastDetails", "wifiBroadcastId", nil},
		{"getWifiBroadcastPage", "", []string{"--query", "limit=1"}},
		{"getWifiBroadcastPage", "", []string{"--all-pages"}},
		{"getAclRule", "aclRuleId", nil},
		{"getConnectedClientDetails", "clientId", nil},
	} {
		args := []string{"--env-file", f, "get", tc.id, "--path", "siteId=" + fixtureSite}
		if tc.key != "" {
			args = append(args, "--path", tc.key+"="+fixtureSite)
		}
		code, out, diag := invokeWithContext(cloudContext(t, mock.Cloud), append(args, tc.extra...)...)
		if code != 0 || !json.Valid([]byte(out)) || strings.Contains(out+diag, "SENTINEL") ||
			strings.Contains(out+diag, fixtureKey) {
			t.Fatalf("%s output was not safe, code=%d", tc.id, code)
		}
		if tc.id == "getAclRule" || tc.id == "getConnectedClientDetails" {
			var metadata map[string]any
			_ = json.Unmarshal([]byte(out), &metadata)
			if len(metadata) != 4 || metadata["classification"] != "json" || metadata["bodyBytes"] == nil {
				t.Fatalf("fallback metadata shape: %v", metadata)
			}
		} else if !strings.Contains(out, "/wifiCredentialBlob") ||
			tc.id == "getWifiBroadcastDetails" && !strings.Contains(out, `"redacted":true`) {
			t.Fatalf("%s (flags %v) projection evidence: %s", tc.id, tc.extra, out)
		}
	}
}

// TestCLIDiagnosticRedaction verifies server-controlled strings stay out of diagnostics.
func TestCLIDiagnosticRedaction(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		header, value string
		status        int
		class         string
	}{
		{"Location", "https://example.invalid/REDIRECT_SENTINEL", 302, "other_origin"},
		{"Location", "/invalid%xx/REDIRECT_SENTINEL", 302, "invalid_location"},
		{"Content-Type", "text/x-HEADER_SENTINEL; note=PARAMETER_SENTINEL", 200, "non_json"},
		{"Content-Type", "application/json", 400, "api_status"},
	} {
		t.Run(tc.class, func(t *testing.T) {
			t.Parallel()

			s, err := mockconsole.NewCloud(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(tc.header, tc.value)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"message":"SERVER_SENTINEL `+fixtureKey+`","requestPath":"/`+fixtureKey+`"}`)
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			code, out, diag := invokeWithContext(cloudContext(t, s), "--env-file", cliFile(t), "get", "getInfo")
			if code != 1 || !strings.Contains(diag, tc.class) || strings.Contains(out+diag, "SENTINEL") ||
				strings.Contains(out+diag, fixtureKey) {
				t.Fatalf("unsafe or missing %s diagnostic", tc.class)
			}
		})
	}
}

func TestRepoHygiene(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../.gitignore")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/.env",
		"/docs/superpowers/plans/",
		"/.env.*",
		"!/.env.example",
		"/private/",
		"*.har",
		"/captures/",
		"/.bin/",
		"/.zed/",
	}
	if got := strings.Fields(string(data)); !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected ignore rules %v", got)
	}
	data, err = os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || value != "" {
			t.Fatal("example has a value or invalid setting")
		}
		keys = append(keys, key)
	}
	if !reflect.DeepEqual(
		keys,
		[]string{"UNIFI_API_KEY", "UNIFI_CONSOLE_ID", "UNIFI_SITE_ID"},
	) ||
		!strings.Contains(string(data), "single-quote") {
		t.Fatal("example keys or guidance differ")
	}
}

func TestSnapshotRedactsJSONEscapedKey(t *testing.T) {
	t.Parallel()

	const key = `synthetic"quoted-key`
	siteBody, err := json.Marshal(map[string]string{"id": fixtureSite, "name": key, "internalReference": "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	mock, fixtureErr := mockconsole.NewScenario(key, map[string]mockconsole.Reply{
		"GET /v1/info":            {Body: `{"applicationVersion":"11.0.104"}`},
		"GET /v1/sites":           {Items: []string{string(siteBody)}},
		"GET /v1/pending-devices": {Items: []string{}},
	})
	if fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	t.Cleanup(mock.Close)
	f := cliFile(t)
	data, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.ReplaceAll(data, []byte("UNIFI_API_KEY="+fixtureKey), []byte("UNIFI_API_KEY='"+key+"'"))
	if writeErr := os.WriteFile(f, data, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	out := filepath.Join(t.TempDir(), "baseline", "snapshot.json")
	code, _, _ := invokeWithContext(
		cloudContext(t, mock.Cloud),
		"--env-file",
		f,
		"baseline",
		"--site",
		absentSite,
		"--out",
		out,
	)
	data, err = os.ReadFile(out)
	if err != nil || code != 3 || !json.Valid(data) || bytes.Contains(data, []byte("quoted-key")) ||
		!bytes.Contains(data, []byte("[REDACTED]")) {
		t.Fatalf("unsafe snapshot output or incorrect status %d: %v", code, err)
	}
}
