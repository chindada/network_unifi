// Package mockconsole serves offline TLS contract fixtures on a loopback listener.
package mockconsole

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
)

// Expectation binds a catalog-derived request shape to a fixed reply.
type Expectation struct {
	Method, URI, Body string
	Status            int
	Response          string
}

// Console records contract violations and exposes its own fixture TLS client.
type Console struct {
	*httptest.Server

	mu         sync.Mutex
	requests   int
	mismatches []string
}

// New starts a TLS fixture from expected method/URI pairs and a synthetic key.
// For example, a GET info expectation can return a JSON application version.
func New(expected []Expectation, key string) *Console {
	console := &Console{}
	routes := make(map[string]Expectation, len(expected))
	for _, route := range expected {
		routes[route.Method+" "+route.URI] = route
	}
	console.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	return console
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
	*httptest.Server

	mu       sync.Mutex
	routes   map[string]Reply
	requests []string
}

// NewScenario starts a scenario that accepts only the given synthetic API key.
// Example: NewScenario("k", map[string]Reply{"GET /v1/info": {Body: `{"applicationVersion":"11.0.104"}`}}).
func NewScenario(key string, routes map[string]Reply) *Scenario {
	s := &Scenario{routes: routes}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/proxy/network/integration")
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
	return s
}

// Requests returns the "METHOD path" log in arrival order.
func (s *Scenario) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}
