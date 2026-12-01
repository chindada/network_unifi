package unifi

import (
	"context"
	"net/http"
	"net/url"

	"github.com/chindada/network_unifi/catalog"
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
