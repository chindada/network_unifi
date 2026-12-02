package unifi_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/internal/mockconsole"
	"github.com/chindada/network_unifi/unifi"
)

func TestHostsBootstrap(t *testing.T) {
	t.Parallel()

	const token = "next/+"
	key, err := unifi.NewSecret(wireKey)
	if err != nil {
		t.Fatal(err)
	}
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/hosts" || r.Header.Get("X-Api-Key") != wireKey {
			t.Error("not the fixed key-only hosts request")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("nextToken") {
		case "":
			_, _ = io.WriteString(
				w,
				`{"data":[{"id":"host:one","reportedState":{"hostname":"Desk `+wireKey+`"},"ipAddress":"sentinel"}],"nextToken":"`+token+`"}`,
			)
		case token:
			_, _ = io.WriteString(w, `{"data":[{"id":"host:`+wireKey+`","reportedState":null}]}`)
		default:
			t.Error("unexpected page token")
		}
	}))
	ctx := fixtureContext(t.Context(), t, server)
	hosts, err := unifi.ListHosts(ctx, key)
	if err != nil || len(hosts) != 2 ||
		hosts[0] != (unifi.HostSummary{ID: "host:one", Name: "Desk [REDACTED]"}) ||
		hosts[1] != (unifi.HostSummary{ID: "host:[REDACTED]"}) {
		t.Fatalf("host projection or paging failed: %v", err)
	}
	hosts, err = unifi.ListHosts(ctx, key, unifi.WithMaxPageRequests(1))
	assertKind(t, err, unifi.PagingInconsistent)
	if len(hosts) != 0 {
		t.Fatal("presented a partial listing as complete")
	}
}

func TestHostsRejectsIncompletePages(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, body string
		kind       unifi.Kind
	}{
		{"missing data", `{"nextToken":null}`, unifi.Decode},
		{"missing id", `{"data":[{}]}`, unifi.Decode},
		{"repeat token", `{"data":[],"nextToken":"same"}`, unifi.PagingInconsistent},
		{"reflected key token", `{"data":[],"nextToken":"` + url.QueryEscape(wireKey) + `"}`, unifi.PagingInconsistent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			peer, err := mockconsole.NewCloud(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(peer.Close)
			ctx, err := peer.Context(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			hosts, err := unifi.ListHosts(ctx, mockConfig(t, peer.Server).APIKey)
			requireNoLeak(t, assertKind(t, err, tc.kind), wireKey)
			if len(hosts) != 0 || strings.Contains(peer.WireRequests()[0].URI, wireKey) {
				t.Fatal("an incomplete page or reflected credential escaped")
			}
		})
	}
}

// TestHostsRejectsPartialStatus ensures a non-200 page discards prior host results.
func TestHostsRejectsPartialStatus(t *testing.T) {
	t.Parallel()

	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("nextToken") == "" {
			_, _ = io.WriteString(w, `{"data":[{"id":"host:one"}],"nextToken":"second"}`)
			return
		}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(w, `{"data":[{"id":"host:two"}]}`)
	}))
	ctx := fixtureContext(t.Context(), t, server)
	hosts, err := unifi.ListHosts(ctx, mockConfig(t, server).APIKey)
	e := assertKind(t, err, unifi.APIStatus)
	if e.Status != http.StatusPartialContent || len(hosts) != 0 {
		t.Fatal("partial page produced a host listing or lost its status")
	}
}
