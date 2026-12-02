package unifi

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/internal/wirefixture"
)

// BuildRequestForTest exposes request construction to the external wire contract.
func (c *Client) BuildRequestForTest(ctx context.Context, op catalog.Operation, in CallInput) (*http.Request, error) {
	return c.buildRequest(ctx, op, in)
}

// ClassifyForTest applies the same response contract to synthetic test-only writes.
func (c *Client) ClassifyForTest(req *http.Request, op catalog.Operation, resp *http.Response) (*RawResponse, error) {
	return c.classify(req, op, resp)
}

// ForTestRedirectClass verifies redirect-origin comparison without sending a request.
func ForTestRedirectClass(origin *url.URL, location string) string {
	return redirectClass(origin, location)
}

// ForTestNextOffset verifies the arithmetic boundary without constructing many pages.
func ForTestNextOffset(offset, count int64) (int64, bool) {
	return nextOffset(offset, count)
}

// TransportForTest returns the transport for assertions on synthetic loopback requests.
func (c *Client) TransportForTest() http.RoundTripper {
	return c.transport
}

// SetTransportForTest injects a transport that records attempts or synthetic failures.
func (c *Client) SetTransportForTest(transport http.RoundTripper) {
	c.transport = transport
}

// ErrorWithRawBodyForTest attaches a synthetic body to an error for redaction assertions.
func ErrorWithRawBodyForTest(value Error, body []byte) *Error {
	value.rawBody = body
	return &value
}

// UseFixtureForTest applies a context-bound transport and fast pace to legacy SDK suites.
func (c *Client) UseFixtureForTest(ctx context.Context) {
	c.transport = newTransport(ctx)
	c.options.interval = time.Millisecond
}

// RoundTripFixtureForTest sends contract requests through the loopback binding only.
func (c *Client) RoundTripFixtureForTest(
	req *http.Request, addr string, cert *x509.Certificate,
) (*http.Response, error) {
	peer, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	ctx, err := wirefixture.Bind(req.Context(), peer, cert)
	if err != nil {
		return nil, err
	}
	return newTransport(ctx).RoundTrip(req.WithContext(ctx))
}
