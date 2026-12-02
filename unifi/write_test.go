package unifi_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/internal/mockconsole"
	"github.com/chindada/network_unifi/internal/wirefixture"
	"github.com/chindada/network_unifi/unifi"
)

const writeZoneBody = `{"name":"Fixture zone","networkIds":[]}`

const writeOrderingBody = `{"orderedFirewallPolicyIds":{"beforeSystemDefined":["` + fixtureID + `"],"afterSystemDefined":[]}}`
const otherWriteID = "0b28c3dd-ae4c-4467-8eae-4252ebbda45c"

func writeTarget(idParam string) unifi.CallInput {
	path := map[string]string{"siteId": fixtureID}
	if idParam != "" {
		path[idParam] = fixtureID
	}
	return unifi.CallInput{Path: path}
}

func zoneUpdate() unifi.CallInput {
	in := writeTarget("firewallZoneId")
	in.Body = []byte(writeZoneBody)
	return in
}

func orderingUpdate() unifi.CallInput {
	in := writeTarget("")
	in.Query = url.Values{
		"sourceFirewallZoneId":      {fixtureID},
		"destinationFirewallZoneId": {otherWriteID},
	}
	in.Body = []byte(writeOrderingBody)
	return in
}

// loopbackWriter uses the real writer transport, a private fixture certificate and a dial counter.
func loopbackWriter(
	t *testing.T,
	handler http.Handler,
	opts ...unifi.Option,
) (*unifi.Client, context.Context, *atomic.Int32) {
	t.Helper()
	server := tlsFixture(t, handler)
	cfg := mockConfig(t, server)
	c, err := unifi.New(cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	ctx := fixtureContext(t.Context(), t, server)
	dials := &atomic.Int32{}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) { dials.Add(1) },
	})
	return c, ctx, dials
}

func TestWriteAllowlist(t *testing.T) {
	t.Parallel()

	want := []string{
		catalog.CreateNetwork, catalog.UpdateNetwork, catalog.DeleteNetwork,
		catalog.CreateFirewallZone, catalog.UpdateFirewallZone, catalog.DeleteFirewallZone,
		catalog.CreateFirewallPolicy, catalog.UpdateFirewallPolicy, catalog.DeleteFirewallPolicy,
		catalog.UpdateFirewallPolicyOrdering, catalog.UpdateDnsPolicy, catalog.UpdateTrafficMatchingList,
	}
	if got := unifi.WriteOperations(); !slices.Equal(got, want) {
		t.Fatalf("allowlist = %v, want %v", got, want)
	}
	c, ctx, dials := loopbackWriter(t, http.NotFoundHandler())
	for _, op := range catalog.All() {
		if slices.Contains(want, op.ID) {
			continue
		}
		result, err := c.Write(ctx, op.ID, unifi.CallInput{})
		assertKind(t, err, unifi.WriteNotPermitted)
		if result.Disposition != unifi.WriteNotSent {
			t.Fatal("unsupported operation was not marked not sent")
		}
	}
	_, err := c.Write(ctx, "unsupported", unifi.CallInput{})
	assertKind(t, err, unifi.WriteNotPermitted)
	if previewErr := c.ValidateWrite(catalog.UpdateFirewallZone, zoneUpdate()); previewErr != nil {
		t.Fatalf("valid preview: %v", previewErr)
	}
	if previewErr := c.ValidateWrite(catalog.UpdateFirewallPolicyOrdering, orderingUpdate()); previewErr != nil {
		t.Fatalf("valid ordering preview: %v", previewErr)
	}
	if dials.Load() != 0 {
		t.Fatal("refusal or preview dialed")
	}
}

func TestWriteInputGuards(t *testing.T) {
	t.Parallel()

	c, ctx, dials := loopbackWriter(t, http.NotFoundHandler())
	for _, value := range []string{"true", "false", ""} {
		in := writeTarget("networkId")
		in.Query = url.Values{"force": {value}}
		_, err := c.Write(ctx, catalog.DeleteNetwork, in)
		assertKind(t, err, unifi.InvalidParameter)
	}
	in := zoneUpdate()
	in.Query = url.Values{"other": {"true"}}
	_, err := c.Write(ctx, catalog.UpdateFirewallZone, in)
	assertKind(t, err, unifi.InvalidParameter)
	in = orderingUpdate()
	in.Query.Set("sourceFirewallZoneId", "not-a-uuid")
	assertKind(t, c.ValidateWrite(catalog.UpdateFirewallPolicyOrdering, in), unifi.InvalidParameter)
	in = zoneUpdate()
	in.Body = []byte(`{"name":null,"networkIds":[]}`)
	_, err = c.Write(ctx, catalog.UpdateFirewallZone, in)
	assertKind(t, err, unifi.InvalidParameter)
	if dials.Load() != 0 {
		t.Fatal("invalid input dialed")
	}
}

func TestWriteSingleAttempt(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		status      int
		kind        unifi.Kind
		disposition unifi.WriteDisposition
	}{
		{"unavailable", http.StatusServiceUnavailable, unifi.APIStatus, unifi.WriteHTTPStatus},
		{"limited", http.StatusTooManyRequests, unifi.RateLimited, unifi.WriteHTTPStatus},
		{"redirect", http.StatusTemporaryRedirect, unifi.RedirectRefused, unifi.WriteHTTPStatus},
		{"cloud timeout", http.StatusRequestTimeout, unifi.WriteOutcomeUnknown, unifi.WriteUnknown},
		{"bad gateway", http.StatusBadGateway, unifi.WriteOutcomeUnknown, unifi.WriteUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assertWriteAttempt(t, catalog.UpdateFirewallZone, zoneUpdate(), tc.status, tc.kind, tc.disposition)
			assertWriteAttempt(
				t,
				catalog.DeleteFirewallZone,
				writeTarget("firewallZoneId"),
				tc.status,
				tc.kind,
				tc.disposition,
			)
		})
	}
}

func assertWriteAttempt(
	t *testing.T,
	id string,
	in unifi.CallInput,
	status int,
	kind unifi.Kind,
	disposition unifi.WriteDisposition,
) {
	t.Helper()
	op, _ := catalog.Lookup(id)
	var seen atomic.Int32
	client, ctx, dials := loopbackWriter(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		wantURI := mockconsole.ConnectorMount + "/v1/sites/" + fixtureID + "/firewall/zones/" + fixtureID
		if r.Method != op.Method || r.Host != "api.ui.com" || r.RequestURI != wantURI || r.ProtoMajor != 1 ||
			r.Header.Get("X-Api-Key") != wireKey || !r.Close ||
			r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-Idempotency-Key") != "" {
			t.Error("wrong write request on the loopback wire")
		}
		data, readErr := io.ReadAll(r.Body)
		if readErr != nil || string(data) != string(in.Body) {
			t.Error("wire body differs from the prepared bytes")
		}
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Location", "https://redirect.invalid/LOCATION_SENTINEL")
		w.WriteHeader(status)
	}))
	result, err := client.Write(ctx, id, in)
	e := assertKind(t, err, kind)
	if result.Status != status || e.Status != status || result.Disposition != disposition ||
		dials.Load() != 1 || seen.Load() != 1 {
		t.Fatalf("result %v, dials %d, requests %d", result, dials.Load(), seen.Load())
	}
	requireNoLeak(t, e, "LOCATION_SENTINEL", wireKey)
}

func TestWriteOutputBoundary(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, id, body string
		status         int
		receipt        unifi.WriteReceipt
		resourceID     string
	}{
		{"create", catalog.CreateFirewallZone, `{"id":"` + fixtureID + `","name":"` + wireKey + `"}`, http.StatusCreated,
			unifi.ReceiptMatched, fixtureID},
		{"invalid ID", catalog.CreateFirewallZone, `{"id":"` + wireKey + `"}`, http.StatusCreated,
			unifi.ReceiptUnverified, ""},
		{"update mismatch", catalog.UpdateFirewallZone, `{"id":"` + otherWriteID + `"}`, http.StatusOK,
			unifi.ReceiptMismatch, otherWriteID},
		{"bodyless delete", catalog.DeleteFirewallZone, "", http.StatusOK, unifi.ReceiptNotRequired, ""},
		{"ordering match", catalog.UpdateFirewallPolicyOrdering, writeOrderingBody, http.StatusOK,
			unifi.ReceiptMatched, ""},
		{"ordering before mismatch", catalog.UpdateFirewallPolicyOrdering,
			`{"orderedFirewallPolicyIds":{"beforeSystemDefined":[],"afterSystemDefined":[]}}`,
			http.StatusOK, unifi.ReceiptMismatch, ""},
		{"ordering after mismatch", catalog.UpdateFirewallPolicyOrdering,
			`{"orderedFirewallPolicyIds":{"beforeSystemDefined":["` + fixtureID + `"],"afterSystemDefined":["` + otherWriteID + `"]}}`,
			http.StatusOK, unifi.ReceiptMismatch, ""},
		{"ordering missing bucket", catalog.UpdateFirewallPolicyOrdering,
			`{"orderedFirewallPolicyIds":{"beforeSystemDefined":["` + fixtureID + `"]}}`,
			http.StatusOK, unifi.ReceiptUnverified, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, ctx, _ := loopbackWriter(t, jsonWriteReply(tc.status, tc.body))
			result, err := client.Write(ctx, tc.id, inputForReceipt(tc.id))
			if err != nil || result.Disposition != unifi.WriteHTTPStatus || result.Receipt != tc.receipt ||
				result.Status != tc.status || result.ResourceID != tc.resourceID {
				t.Fatalf("receipt = %v, err = %v", result, err)
			}
			wantVerification := unifi.WriteUnverified
			if tc.receipt == unifi.ReceiptMismatch {
				wantVerification = unifi.WriteMismatch
			}
			if result.Verification != wantVerification {
				t.Fatalf("verification = %s, want %s", result.Verification, wantVerification)
			}
			requireNoLeak(t, result, wireKey, "HEADER_SENTINEL")
		})
	}
}

func inputForReceipt(id string) unifi.CallInput {
	switch id {
	case catalog.CreateFirewallZone:
		in := writeTarget("")
		in.Body = []byte(writeZoneBody)
		return in
	case catalog.UpdateFirewallPolicyOrdering:
		return orderingUpdate()
	case catalog.DeleteFirewallZone:
		return writeTarget("firewallZoneId")
	default:
		return zoneUpdate()
	}
}

func jsonWriteReply(status int, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Sentinel", "HEADER_SENTINEL")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}

func TestWriteDropsRawErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, body string
		status     int
		limit      int64
		kind       unifi.Kind
	}{
		{"error echo", `{"code":"` + wireKey + `","message":"BODY_SENTINEL"}`, http.StatusBadRequest, 256, unifi.APIStatus},
		{"invalid success", `{"BODY_SENTINEL":`, http.StatusOK, 256, unifi.WriteOutcomeUnknown},
		{"oversized success", `{"BODY_SENTINEL":true}`, http.StatusOK, 8, unifi.WriteOutcomeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, ctx, dials := loopbackWriter(
				t,
				jsonWriteReply(tc.status, tc.body),
				unifi.WithMaxResponseBytes(tc.limit),
			)
			result, err := client.Write(ctx, catalog.UpdateFirewallZone, zoneUpdate())
			e := assertKind(t, err, tc.kind)
			if e.RawBody() != nil || dials.Load() != 1 || result.Status != tc.status {
				t.Fatal("write error retained bytes, lost status, or replayed")
			}
			requireNoLeak(t, e, wireKey, "BODY_SENTINEL", "HEADER_SENTINEL")
			requireNoLeak(t, result, wireKey, "BODY_SENTINEL", "HEADER_SENTINEL")
		})
	}
}

func TestWriteGuardsDecodedCredential(t *testing.T) {
	t.Parallel()

	const bodyKey = `fixture"key+/=`
	secret, err := unifi.NewSecret(bodyKey)
	if err != nil {
		t.Fatal(err)
	}
	server := tlsFixture(t, http.NotFoundHandler())
	ctx := fixtureContext(t.Context(), t, server)
	var dials atomic.Int32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) { dials.Add(1) },
	})
	client, err := unifi.New(unifi.Config{ConsoleID: mockconsole.ConsoleID, APIKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]any{
		{"name": bodyKey, "networkIds": []string{}},
		{"name": url.QueryEscape(bodyKey), "networkIds": []string{}},
		{"name": url.PathEscape(bodyKey), "networkIds": []string{}},
		{"name": "fixture", "networkIds": []string{}, bodyKey: true},
	} {
		data, marshalErr := json.Marshal(body)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		in := zoneUpdate()
		in.Body = data
		_, err = client.Write(ctx, catalog.UpdateFirewallZone, in)
		e := assertKind(t, err, unifi.WriteBodySensitive)
		requireNoLeak(t, e, bodyKey, url.QueryEscape(bodyKey), url.PathEscape(bodyKey))
		assertKind(t, client.ValidateWrite(catalog.UpdateFirewallZone, in), unifi.WriteBodySensitive)
	}
	if dials.Load() != 0 {
		t.Fatal("credential-bearing input attempted to dial")
	}
}

func TestWriteInterrupted(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		wait bool
	}{
		{name: "reset after request"},
		{name: "timeout after request", wait: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			for _, id := range []string{catalog.UpdateFirewallZone, catalog.DeleteFirewallZone} {
				assertWriteInterrupted(t, id, tc.wait)
			}
		})
	}
}

func assertWriteInterrupted(t *testing.T, id string, wait bool) {
	t.Helper()
	var requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		if wait {
			<-r.Context().Done()
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error("fixture did not hijack the connection")
			return
		}
		_ = conn.Close()
	})
	client, ctx, dials := loopbackWriter(t, handler, unifi.WithTimeout(250*time.Millisecond))
	in := writeTarget("firewallZoneId")
	if id == catalog.UpdateFirewallZone {
		in = zoneUpdate()
	}
	result, err := client.Write(ctx, id, in)
	assertKind(t, err, unifi.WriteOutcomeUnknown)
	if dials.Load() != 1 || requests.Load() != 1 || result.Disposition != unifi.WriteUnknown {
		t.Fatalf("interrupted result %v, dials %d, handlers %d", result, dials.Load(), requests.Load())
	}
}

func TestWriteDialFailure(t *testing.T) {
	t.Parallel()

	server := tlsFixture(t, http.NotFoundHandler())
	ctx := fixtureContext(t.Context(), t, server)
	server.Close()
	var dials atomic.Int32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) { dials.Add(1) },
	})
	client, err := unifi.New(mockConfig(t, server))
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Write(ctx, catalog.DeleteFirewallZone, writeTarget("firewallZoneId"))
	assertKind(t, err, unifi.Network)
	if dials.Load() != 1 || result.Disposition != unifi.WriteNotSent {
		t.Fatalf("dial error result %v, dials %d", result, dials.Load())
	}
}

func TestWriteSharesGETGateAndPace(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	client, ctx, dials := loopbackWriter(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			close(started)
			select {
			case <-release:
			case <-r.Context().Done():
			}
			_, _ = io.WriteString(w, "{}")
			return
		}
		_, _ = io.WriteString(w, `{"id":"`+fixtureID+`"}`)
	}))
	read := make(chan error, 1)
	go func() {
		_, err := client.Call(ctx, catalog.GetInfo, unifi.CallInput{})
		read <- err
	}()
	select {
	case <-started:
	case err := <-read:
		t.Fatalf("read did not reach the handler: %v", err)
	}
	probeWriteDeadline(ctx, t, client) // Blocked by the read holding the gate.
	close(release)
	if err := <-read; err != nil {
		t.Fatal(err)
	}
	probeWriteDeadline(ctx, t, client) // Blocked by the same client's pacing interval.
	if dials.Load() != 1 {
		t.Fatal("write used a separate gate or pacing budget")
	}
	result, err := client.Write(ctx, catalog.UpdateFirewallZone, zoneUpdate())
	if err != nil || result.Receipt != unifi.ReceiptMatched || dials.Load() != 2 {
		t.Fatalf("write after GET and pacing window = %v, %v", result, err)
	}
}

func probeWriteDeadline(ctx context.Context, t *testing.T, client *unifi.Client) {
	t.Helper()
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	result, err := client.Write(short, catalog.UpdateFirewallZone, zoneUpdate())
	assertKind(t, err, unifi.Timeout)
	if result.Disposition != unifi.WriteNotSent {
		t.Fatalf("wait disposition %s", result.Disposition)
	}
}

// TestWritePeerClosesBeforeReading closes a verified socket before the HTTP request is read.
func TestWritePeerClosesBeforeReading(t *testing.T) {
	t.Parallel()

	for _, id := range []string{catalog.UpdateFirewallZone, catalog.DeleteFirewallZone} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()

			client, ctx, dials := closingPeer(t)
			in := writeTarget("firewallZoneId")
			if id == catalog.UpdateFirewallZone {
				in = zoneUpdate()
			}
			result, err := client.Write(ctx, id, in)
			assertKind(t, err, unifi.WriteOutcomeUnknown)
			if dials.Load() != 1 || result.Disposition != unifi.WriteUnknown {
				t.Fatalf("unread request result %v, dials %d", result, dials.Load())
			}
		})
	}
}

func closingPeer(t *testing.T) (*unifi.Client, context.Context, *atomic.Int32) {
	t.Helper()
	cert := tlsFixture(t, http.NotFoundHandler())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	t.Cleanup(cancel)
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	addr, err := netip.ParseAddrPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, err = wirefixture.Bind(ctx, addr, cert.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	acquired, closed := make(chan struct{}), make(chan struct{})
	go closeAfterHandshake(ctx, listener, cert.TLS.Clone(), acquired, closed)
	dials := &atomic.Int32{}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) { dials.Add(1) },
		GotConn: func(httptrace.GotConnInfo) {
			close(acquired)
			<-closed
		},
	})
	c, err := unifi.New(mockConfig(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	return c, ctx, dials
}

func closeAfterHandshake(
	ctx context.Context, listener net.Listener, config *tls.Config, acquired, closed chan struct{},
) {
	defer close(closed)
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	if tls.Server(conn, config).HandshakeContext(ctx) != nil {
		return
	}
	select {
	case <-acquired:
	case <-ctx.Done():
	}
}

// TestWriteDiscardsReflectedKeyID verifies that a credential-shaped UUID is not a usable receipt.
func TestWriteDiscardsReflectedKeyID(t *testing.T) {
	t.Parallel()

	server := tlsFixture(t, jsonWriteReply(http.StatusCreated, `{"id":"`+otherWriteID+`"}`))
	key, err := unifi.NewSecret(otherWriteID)
	if err != nil {
		t.Fatal(err)
	}
	client, err := unifi.New(unifi.Config{ConsoleID: mockconsole.ConsoleID, APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.Write(
		fixtureContext(t.Context(), t, server), catalog.CreateFirewallZone, inputForReceipt(catalog.CreateFirewallZone),
	)
	if err != nil || result.Receipt != unifi.ReceiptUnverified || result.ResourceID != "" {
		t.Fatal("credential-shaped response ID became a usable receipt")
	}
	requireNoLeak(t, result, otherWriteID)
}
