// Package wirefixture binds approved loopback TLS peers to individual test contexts.
package wirefixture

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

const (
	cloudAuthority     = "api.ui.com"
	fixtureDialTimeout = 5 * time.Second
)

type contextKey struct{}

// Binding holds a loopback target and its private trust pool for a single fixture.
// It changes connection setup while leaving the request URL and Host intact.
type Binding struct {
	roots *x509.CertPool
	addr  netip.AddrPort
}

// Bind stores a validated fixture in a context. For example, a test can bind its
// httptest server's loopback address and certificate before calling the real client.
func Bind(ctx context.Context, addr netip.AddrPort, cert *x509.Certificate) (context.Context, error) {
	if !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return nil, errors.New("wire fixture requires a loopback address and port")
	}
	if cert == nil || len(cert.Raw) == 0 {
		return nil, errors.New("wire fixture requires a certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return context.WithValue(ctx, contextKey{}, Binding{roots: roots, addr: addr}), nil
}

// FromContext reads the fixture binding. For an ordinary production context,
// it returns false and the caller uses its normal transport.
func FromContext(ctx context.Context) (Binding, bool) {
	binding, ok := ctx.Value(contextKey{}).(Binding)
	return binding, ok
}

// Configure sets the dial and verification fields on an unused SDK transport.
// Call it on a fresh write transport to retain that transport's retry policy.
func (b Binding) Configure(transport *http.Transport) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if transport.TLSClientConfig != nil {
		config = transport.TLSClientConfig.Clone()
		config.MinVersion = max(config.MinVersion, tls.VersionTLS12)
	}
	config.RootCAs = b.roots
	config.ServerName = cloudAuthority
	config.InsecureSkipVerify = false
	transport.TLSClientConfig = config
	transport.Proxy = nil
	transport.DialTLSContext = nil
	dialer := &net.Dialer{Timeout: fixtureDialTimeout}
	transport.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
		if network != "tcp" || target != cloudAuthority+":443" {
			return nil, errors.New("unexpected wire fixture dial target")
		}
		return dialer.DialContext(ctx, network, b.addr.String())
	}
}
