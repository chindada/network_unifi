package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/internal/mockconsole"
)

func TestHostsBootstrap(t *testing.T) {
	t.Parallel()

	peer, err := mockconsole.NewCloud(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != fixtureKey {
			t.Error("host bootstrap did not receive the process overlay key")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(
			w,
			`{"data":[{"id":"fixture:host","reportedState":{"hostname":"Desk"},"ipAddress":"SENTINEL"}]}`,
		)
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	path := filepath.Join(t.TempDir(), "fixture.env")
	if writeErr := os.WriteFile(
		path,
		[]byte("UNIFI_API_KEY=file-key\nUNIFI_CONSOLE_ID=bad/path\n"),
		0o600,
	); writeErr != nil {
		t.Fatal(writeErr)
	}
	var out, diag strings.Builder
	code := runWithEnv(
		cloudContext(t, peer), []string{"hosts", "--env-file", path}, &out, &diag,
		[]string{"UNIFI_API_KEY=" + fixtureKey},
	)
	if code != 0 || out.String() != "[{\"id\":\"fixture:host\",\"name\":\"Desk\"}]\n" || diag.Len() != 0 {
		t.Fatalf("unexpected hosts exit or projection: %d", code)
	}
	got := peer.WireRequests()
	if len(got) != 1 ||
		got[0] != (mockconsole.WireRequest{Method: http.MethodGet, Host: "api.ui.com", URI: "/v1/hosts"}) {
		t.Fatalf("unexpected host bootstrap route: %+v", got)
	}
	code, _, _ = invoke(t, "config", "check", "--env-file", path)
	if code != 2 || len(peer.WireRequests()) != 1 {
		t.Fatal("bootstrap unexpectedly selected a console")
	}
}

func TestCloudSnapshotCompatibility(t *testing.T) {
	t.Parallel()

	for _, provenance := range []string{
		`"consoleOrigin":"https://old-console.test"`,
		`"consoleOrigin":"https://api.ui.com","connectorConsoleId":"fixture:console"`,
	} {
		snapshot := filepath.Join(t.TempDir(), "snapshot.json")
		if err := os.WriteFile(snapshot, []byte(`{"schema":"unifi-baseline/v1",`+provenance+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		missing := filepath.Join(t.TempDir(), "missing.env")
		code, out, diag := invoke(t, "--env-file", missing, "topology", "--from", snapshot, "--json")
		if code != 0 || strings.Contains(out, "snapshot_decode") || !strings.Contains(out, "spec_digest") ||
			diag != "" {
			t.Fatalf("offline v1 topology failed with exit %d", code)
		}
	}
}
