package unifi

import (
	"testing"

	"github.com/chindada/network_unifi/catalog"
)

// TestWriteTransportPrerequisites pins the options that prevent net/http replay.
func TestWriteTransportPrerequisites(t *testing.T) {
	t.Parallel()

	const site = "03cc5916-fc53-4395-9f80-5e9681364e3d"
	key, err := NewSecret("synthetic-prerequisite")
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{ConsoleID: "fixture:console", APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	transport := newWriteTransport(ctx)
	defer transport.CloseIdleConnections()
	if !transport.DisableKeepAlives || transport.ForceAttemptHTTP2 || transport.TLSNextProto == nil ||
		len(transport.TLSNextProto) != 0 || !transport.Protocols.HTTP1() || transport.Protocols.HTTP2() ||
		transport.Protocols.UnencryptedHTTP2() || transport.Proxy != nil {
		t.Fatal("write transport exposes connection reuse, another protocol or a proxy")
	}
	for _, tc := range []struct {
		id   string
		body []byte
	}{
		{catalog.UpdateFirewallZone, []byte(`{"name":"zone","networkIds":[]}`)},
		{catalog.DeleteFirewallZone, nil},
	} {
		path := map[string]string{"siteId": site, "firewallZoneId": site}
		req, _, prepareErr := c.prepareWrite(ctx, tc.id, CallInput{Path: path, Body: tc.body})
		if prepareErr != nil {
			t.Fatal(prepareErr)
		}
		if req.GetBody != nil || req.Header.Get("Idempotency-Key") != "" || req.Header.Get("X-Idempotency-Key") != "" {
			t.Fatal("write request permits replay")
		}
	}
}
