package wirefixture_test

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/chindada/network_unifi/internal/mockconsole"
	"github.com/chindada/network_unifi/internal/wirefixture"
)

func TestLoopbackBinding(t *testing.T) {
	t.Parallel()

	t.Run("invalid binding", testInvalidBinding)
	t.Run("unexpected dial target", testUnexpectedDialTarget)
	t.Run("untrusted peer", testUntrustedPeer)
	for _, value := range []string{"first fixture", "second fixture"} {
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			testCloudWireRequest(t, value)
		})
	}
}

func testInvalidBinding(t *testing.T) {
	t.Parallel()
	fixture := newCloud(t, "fixture")
	for _, endpoint := range []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.1:443"),
		netip.MustParseAddrPort("127.0.0.1:0"),
	} {
		if _, err := wirefixture.Bind(t.Context(), endpoint, fixture.Certificate()); err == nil {
			t.Errorf("accepted invalid loopback endpoint %v", endpoint)
		}
	}
	if _, err := wirefixture.Bind(t.Context(), netip.MustParseAddrPort("127.0.0.1:443"), nil); err == nil {
		t.Fatal("accepted missing fixture certificate")
	}
	if _, ok := wirefixture.FromContext(t.Context()); ok {
		t.Fatal("an unbound context inherited fixture settings")
	}
}

func testUnexpectedDialTarget(t *testing.T) {
	t.Parallel()
	fixture := newCloud(t, "unexpected")
	transport := fixtureTransport(t, fixture)
	conn, err := transport.DialContext(t.Context(), "tcp", fixture.Listener.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("allowed a dial for an authority other than api.ui.com:443")
	}
}

func testUntrustedPeer(t *testing.T) {
	t.Parallel()
	fixture := newCloud(t, "untrusted")
	other := newCloud(t, "wrong certificate")
	endpoint := netip.MustParseAddrPort(fixture.Listener.Addr().String())
	ctx, err := wirefixture.Bind(t.Context(), endpoint, other.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	binding, ok := wirefixture.FromContext(ctx)
	if !ok {
		t.Fatal("fixture binding missing")
	}
	transport := &http.Transport{}
	binding.Configure(transport)
	t.Cleanup(transport.CloseIdleConnections)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.ui.com/v1/hosts", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if err == nil {
		t.Fatal("accepted a peer outside the fixture trust pool")
	}
	if len(fixture.WireRequests()) != 0 {
		t.Fatal("request reached the handler after failed trust verification")
	}
}

func testCloudWireRequest(t *testing.T, value string) {
	t.Helper()
	fixture := newCloud(t, value)
	transport := fixtureTransport(t, fixture)
	const uri = "/v1/connector/consoles/fixture:1/proxy/network/integration/v1/info?k=a%2Fb"
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.ui.com"+uri, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != value {
		t.Fatalf("unexpected fixture result %q, %v", body, err)
	}
	got := fixture.WireRequests()
	if len(got) != 1 || got[0].Host != "api.ui.com" || got[0].URI != uri || got[0].Method != http.MethodGet {
		t.Fatalf("unexpected wire observations: %+v", got)
	}
}

func newCloud(t *testing.T, value string) *mockconsole.Cloud {
	t.Helper()
	fixture, err := mockconsole.NewCloud(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, value)
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fixture.Close)
	return fixture
}

func fixtureTransport(t *testing.T, cloud *mockconsole.Cloud) *http.Transport {
	t.Helper()
	ctx, err := cloud.Context(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	binding, ok := wirefixture.FromContext(ctx)
	if !ok {
		t.Fatal("fixture binding missing")
	}
	transport := &http.Transport{TLSHandshakeTimeout: time.Second}
	binding.Configure(transport)
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}
