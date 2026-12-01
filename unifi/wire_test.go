package unifi_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chindada/network_unifi/unifi"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/internal/mockconsole"
)

const wireKey = "synthetic-wire-key"
const fixtureID = "a9d1a58b-7e78-4703-9a4b-f3725b7926ae"

// sampleRequest prepares representative valid scalar inputs without using buildRequest.
func sampleRequest(op catalog.Operation) (unifi.CallInput, string) {
	in := unifi.CallInput{Path: map[string]string{}, Query: url.Values{}}
	path := op.PathTemplate
	for _, p := range op.PathParams {
		value := fixtureID
		if p.Kind == catalog.Int32 {
			value = "3"
		}
		in.Path[p.Name] = value
		path = strings.ReplaceAll(path, "{"+p.Name+"}", value)
	}
	for _, p := range op.QueryParams {
		var value string
		switch p.Kind {
		case catalog.UUID:
			value = fixtureID
		case catalog.Int32:
			value = *p.Default
		case catalog.Bool:
			value = "true"
		case catalog.String:
			value = "name.eq('a+b / c')"
		}
		in.Query.Set(p.Name, value)
	}
	if op.Body != nil {
		in.Body = []byte(`{"synthetic":true}`)
	}
	if query := in.Query.Encode(); query != "" {
		path += "?" + query
	}
	return in, "/proxy/network/integration" + path
}

func TestWireCatalog(t *testing.T) {
	t.Parallel()

	var expected []mockconsole.Expectation
	type sample struct {
		op    catalog.Operation
		input unifi.CallInput
	}
	var cases []sample
	var gets, other int
	for _, op := range catalog.All() {
		in, uri := sampleRequest(op)
		body := ""
		if op.SuccessBody {
			body = `{"applicationVersion":"11.0.104"}`
		}
		expected = append(expected, mockconsole.Expectation{
			Method: op.Method, URI: uri, Body: string(in.Body), Status: op.SuccessStatus, Response: body,
		})
		cases = append(cases, sample{op, in})
		if op.Method == http.MethodGet {
			gets++
		} else {
			other++
		}
	}
	mock := mockconsole.New(expected, wireKey)
	t.Cleanup(mock.Close)
	client := newMockClient(t, mock.Server)
	for _, tc := range cases {
		t.Run(tc.op.ID, func(t *testing.T) {
			t.Parallel()

			var got *unifi.RawResponse
			var err error
			if tc.op.Method == http.MethodGet {
				got, err = client.Call(t.Context(), tc.op.ID, tc.input)
			} else {
				got, err = dispatchMockWrite(t.Context(), client, mock.Server, tc.op, tc.input)
			}
			if err != nil || got.Status != tc.op.SuccessStatus {
				t.Fatalf("response %v: %v", got, err)
			}
		})
	}
	t.Cleanup(func() {
		if gets != 41 || other != 32 || mock.Requests() != 73 || len(mock.Mismatches()) != 0 {
			t.Errorf(
				"catalog counts %d/%d with %d requests and mismatches %v",
				gets,
				other,
				mock.Requests(),
				mock.Mismatches(),
			)
		}
	})
}

// dispatchMockWrite is compiled only in tests and accepts only this TLS loopback server.
func dispatchMockWrite(
	ctx context.Context,
	c *unifi.Client,
	server *httptest.Server,
	op catalog.Operation,
	in unifi.CallInput,
) (*unifi.RawResponse, error) {
	req, err := c.BuildRequestForTest(ctx, op, in)
	if err != nil {
		return nil, err
	}
	origin, _ := url.Parse(server.URL)
	if req.URL.Scheme != "https" || req.URL.Host != origin.Host {
		return nil, fmt.Errorf("test request left loopback fixture")
	}
	local := *server.Client()
	local.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := local.Do(req)
	if err != nil {
		return nil, err
	}
	return c.ClassifyForTest(req, op, resp)
}

func TestRequiredQueryBeforeIO(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	server := tlsFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	c := newMockClient(t, server)
	for id, keys := range map[string][]string{
		"getFirewallPolicyOrdering":    {"sourceFirewallZoneId", "destinationFirewallZoneId"},
		"updateFirewallPolicyOrdering": {"sourceFirewallZoneId", "destinationFirewallZoneId"},
		"deleteVouchers":               {"filter"},
	} {
		op, _ := catalog.Lookup(id)
		for _, key := range keys {
			in, _ := sampleRequest(op)
			in.Query.Del(key)
			_, err := c.Call(t.Context(), op.ID, in)
			assertKind(t, err, unifi.MissingRequiredParameter)
		}
	}
	op, _ := catalog.Lookup("getNetworksOverviewPage")
	for key, value := range map[string]string{"limit": "201", "offset": "-1", "unknown": "x", "siteId": fixtureID} {
		in, _ := sampleRequest(op)
		in.Query.Set(key, value)
		_, err := c.Call(t.Context(), op.ID, in)
		assertKind(t, err, unifi.InvalidParameter)
	}
	badInput := []unifi.CallInput{
		{Path: map[string]string{"siteId": "bad/site"}},
		{Path: map[string]string{"siteId": fixtureID}, Body: []byte(`{}`)},
		{Path: map[string]string{"siteId": fixtureID}, Query: url.Values{"limit": {"1", "2"}}},
	}
	for _, in := range badInput {
		_, err := c.Call(t.Context(), op.ID, in)
		assertKind(t, err, unifi.InvalidParameter)
	}
	if requests.Load() != 0 {
		t.Fatal("invalid requests reached the fixture")
	}
}

func TestProductionGETOnly(t *testing.T) {
	t.Parallel()

	var requests, dials atomic.Int32
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/proxy/network/integration/v1/info" {
			t.Error("unexpected wire request")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"applicationVersion":"11.0.104"}`)
	}))
	c := newMockClient(t, server)
	tr := c.TransportForTest().(*http.Transport)
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return dial(ctx, network, address)
	}
	verify := func() {
		beforeDials, beforeRequests := dials.Load(), requests.Load()
		var rejected int
		for _, op := range catalog.All() {
			if op.Method == http.MethodGet {
				continue
			}
			in, _ := sampleRequest(op)
			_, err := c.Call(t.Context(), op.ID, in)
			assertKind(t, err, unifi.WriteNotPermitted)
			rejected++
		}
		if rejected != 32 || dials.Load() != beforeDials || requests.Load() != beforeRequests {
			t.Fatal("valid non-GET call performed I/O")
		}
	}
	verify()
	info, err := c.Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
	if err != nil || !strings.Contains(string(info.RawBody()), "11.0.104") {
		t.Fatalf("exact version fixture failed: %v", err)
	}
	verify()
}

// TestNoProductionMutationSeam checks that fixture-only write and TLS hooks stay in tests.
func TestNoProductionMutationSeam(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range entries {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		data, readErr := os.ReadFile(f.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		for _, token := range []string{"dispatchMockWrite", "WithWrite", "AllowWrite", "UNIFI_ALLOW_WRITE", "InsecureSkipVerify", "VerifyPeerCertificate", "VerifyConnection"} {
			if strings.Contains(string(data), token) {
				t.Fatalf("%s contains %s", f.Name(), token)
			}
		}
	}
}
