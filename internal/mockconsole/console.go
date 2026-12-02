// Package mockconsole serves offline TLS contract fixtures on a loopback listener.
package mockconsole

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chindada/network_unifi/internal/wirefixture"
)

// ConsoleID is a synthetic colon-bearing Site Manager host ID.
const ConsoleID = "fixture:console"

// ConnectorMount is the expected Network mount for ConsoleID in fixture requests.
const ConnectorMount = "/v1/connector/consoles/" + ConsoleID + "/proxy/network/integration"

// WireRequest is the observed method, authority and encoded URI of a fixture request.
// For example, a test can compare URI with the pinned Connector mount and query.
type WireRequest struct {
	Method, Host, URI string
}

// Cloud serves loopback TLS for the pinned cloud authority. It records wire
// metadata before calling the supplied handler and keeps no headers or bodies.
type Cloud struct {
	*httptest.Server

	mu       sync.Mutex
	requests []WireRequest
}

// NewCloud starts a fixture with a fresh certificate for api.ui.com.
// For example, pass a handler that returns a synthetic Network version.
func NewCloud(handler http.Handler) (*Cloud, error) {
	cert, err := cloudCertificate()
	if err != nil {
		return nil, err
	}
	cloud := &Cloud{}
	cloud.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloud.mu.Lock()
		cloud.requests = append(cloud.requests, WireRequest{Method: r.Method, Host: r.Host, URI: r.RequestURI})
		cloud.mu.Unlock()
		handler.ServeHTTP(w, r)
	}))
	cloud.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	cloud.StartTLS()
	return cloud, nil
}

// Context binds the fixture address and trust to a child of ctx.
// Pass the child to an SDK request to keep parallel fixtures isolated.
func (c *Cloud) Context(ctx context.Context) (context.Context, error) {
	addr, err := netip.ParseAddrPort(c.Listener.Addr().String())
	if err != nil {
		return nil, err
	}
	return wirefixture.Bind(ctx, addr, c.Certificate())
}

// WireRequests returns a snapshot in arrival order for method, Host and URI assertions.
func (c *Cloud) WireRequests() []WireRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]WireRequest(nil), c.requests...)
}

// cloudCertificate issues a short-lived self-signed server certificate trusted by one fixture.
func cloudCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     []string{"api.ui.com"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Expectation binds a catalog-derived request shape to a fixed reply.
type Expectation struct {
	Method, URI, Body string
	Status            int
	Response          string
}

// Console records contract violations and exposes its own fixture TLS client.
type Console struct {
	*Cloud

	mu         sync.Mutex
	requests   int
	mismatches []string
}

// New starts a TLS fixture from expected method/URI pairs and a synthetic key.
// For example, a GET info expectation can return a JSON application version.
func New(expected []Expectation, key string) (*Console, error) {
	console := &Console{}
	routes := make(map[string]Expectation, len(expected))
	for _, route := range expected {
		routes[route.Method+" "+route.URI] = route
	}
	cloud, err := NewCloud(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		console.mu.Lock()
		defer console.mu.Unlock()
		console.requests++
		id := r.Method + " " + r.RequestURI
		expect, found := routes[id]
		if !found {
			console.mismatches = append(console.mismatches, "unexpected route: "+id)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(routes, id)
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(expect.Body))+1))
		content := ""
		if expect.Body != "" {
			content = "application/json"
		}
		if err != nil || string(body) != expect.Body || r.Header.Get("X-Api-Key") != key ||
			r.Header.Get("Accept") != "application/json" || r.Header.Get("Content-Type") != content ||
			r.Header.Get("User-Agent") != "network_unifi-go" {
			console.mismatches = append(console.mismatches, "request contract mismatch: "+id)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if expect.Response != "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(expect.Status)
		_, _ = io.WriteString(w, expect.Response)
	}))
	if err != nil {
		return nil, err
	}
	console.Cloud = cloud
	return console, nil
}

// Requests reports how many requests reached the fixture.
func (c *Console) Requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requests
}

// Mismatches returns a snapshot of contract violations without sensitive headers or bodies.
func (c *Console) Mismatches() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.mismatches...)
}

// Reply is one scenario response. With Items set, the scenario serves a paged envelope
// that honors the request's offset and limit; otherwise it returns Status (default 200) and Body.
type Reply struct {
	Status int
	Body   string
	Items  []string
}

// Scenario is a GET-routed TLS console for baseline fixtures.
//
// Design: routes are keyed by "METHOD /v1/…" after the integration mount. A route key may
// add "?" plus the encoded non-paging query (for example the firewall ordering zone pair),
// which takes precedence over the bare path. Unknown routes answer 404 with an Error Message.
// Every request is logged as "METHOD path" so tests can assert GET-only, voucher-free reads.
type Scenario struct {
	*Cloud

	mu       sync.Mutex
	routes   map[string]Reply
	requests []string
}

// NewScenario starts a scenario that accepts only the given synthetic API key.
// Example: NewScenario("k", map[string]Reply{"GET /v1/info": {Body: `{"applicationVersion":"11.0.104"}`}}).
func NewScenario(key string, routes map[string]Reply) (*Scenario, error) {
	s := &Scenario{routes: routes}
	cloud, err := NewCloud(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, mounted := strings.CutPrefix(r.URL.Path, ConnectorMount)
		if !mounted {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+path)
		s.mu.Unlock()
		if r.Header.Get("X-Api-Key") != key {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		query := r.URL.Query()
		offset, _ := strconv.Atoi(query.Get("offset"))
		limit, _ := strconv.Atoi(query.Get("limit"))
		query.Del("offset")
		query.Del("limit")
		id := r.Method + " " + path
		reply, found := s.routes[id+"?"+query.Encode()]
		if !found {
			reply, found = s.routes[id]
		}
		w.Header().Set("Content-Type", "application/json")
		if !found {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(
				w,
				`{"statusCode":404,"statusName":"NOT_FOUND","code":"api.not-found","message":"no fixture"}`,
			)
			return
		}
		status := reply.Status
		if status == 0 {
			status = http.StatusOK
		}
		body := reply.Body
		if reply.Items != nil {
			end := min(offset+limit, len(reply.Items))
			start := min(offset, end)
			body = fmt.Sprintf(`{"offset":%d,"limit":%d,"count":%d,"totalCount":%d,"data":[%s]}`,
				offset, limit, end-start, len(reply.Items), strings.Join(reply.Items[start:end], ","))
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	if err != nil {
		return nil, err
	}
	s.Cloud = cloud
	return s, nil
}

// Requests returns the "METHOD path" log in arrival order.
func (s *Scenario) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}
