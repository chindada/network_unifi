package unifi_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chindada/network_unifi/unifi"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/internal/mockconsole"
	"github.com/chindada/network_unifi/internal/wirefixture"
)

// tlsFixture starts an api.ui.com loopback peer and registers cleanup.
func tlsFixture(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	fixture, err := mockconsole.NewCloud(handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fixture.Close)
	return fixture.Server
}

// fixtureContext bounds a request context to one loopback peer and certificate.
func fixtureContext(ctx context.Context, t *testing.T, server *httptest.Server) context.Context {
	t.Helper()
	addr, err := netip.ParseAddrPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	bound, err := wirefixture.Bind(ctx, addr, server.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

// mockConfig returns a synthetic Cloud Connector identity for fixtures.
func mockConfig(t *testing.T, _ *httptest.Server) unifi.Config {
	t.Helper()
	key, err := unifi.NewSecret(wireKey)
	if err != nil {
		t.Fatal(err)
	}
	return unifi.Config{ConsoleID: mockconsole.ConsoleID, APIKey: key}
}

// newMockClient binds existing SDK suites to one TLS peer and shortens their pace.
func newMockClient(t *testing.T, server *httptest.Server, opts ...unifi.Option) *unifi.Client {
	t.Helper()
	c, err := unifi.New(mockConfig(t, server), opts...)
	if err != nil {
		t.Fatal(err)
	}
	useFixture(t, c, server)
	return c
}

// useFixture adapts earlier suites that call SDK methods with an unbound context.
func useFixture(t *testing.T, c *unifi.Client, server *httptest.Server) {
	t.Helper()
	c.UseFixtureForTest(fixtureContext(t.Context(), t, server))
}

func TestSuccessClassification(t *testing.T) {
	t.Parallel()

	for _, status := range []int{200, 204} {
		server := tlsFixture(
			t,
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }),
		)
		c := newMockClient(t, server)
		op, _ := catalog.Lookup("deleteNetwork")
		in, _ := sampleRequest(op)
		got, err := dispatchMockWrite(t.Context(), c, server, op, in)
		if err != nil || got.Status != status || len(got.RawBody()) != 0 {
			t.Fatalf("bodyless %d: %v", status, err)
		}
		if status == 204 {
			_, callErr := c.Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
			assertKind(t, callErr, unifi.UnexpectedEmptyBody)
		}
	}
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, "{}")
	}))
	c := newMockClient(t, server)
	op, _ := catalog.Lookup("createNetwork")
	in, _ := sampleRequest(op)
	got, err := dispatchMockWrite(t.Context(), c, server, op, in)
	if err != nil || got.Status != 200 || got.Deviation == nil || got.Deviation.Expected != 201 ||
		got.Deviation.Actual != 200 {
		t.Fatalf("status deviation: %v, %v", got, err)
	}
}

type countedTransport struct {
	http.RoundTripper

	calls atomic.Int32
}

func (c *countedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return c.RoundTripper.RoundTrip(r)
}

func TestTLSAndRedirects(t *testing.T) {
	t.Parallel()

	var followed atomic.Int32
	other := tlsFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	for _, test := range []struct {
		name, location, class string
		status                int
	}{
		{"external", other.URL + "/LOCATION_SENTINEL", "other_origin", 302},
		{"malformed", "/invalid%zz/INVALID_SENTINEL", "invalid_location", 302},
		{"relative", "../same/RELATIVE_SENTINEL", "same_origin", 307},
		{"absent", "", "location_absent", 301},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != mockconsole.ConnectorMount+"/v1/info" {
					followed.Add(1)
				}
				if test.location != "" {
					w.Header().Set("Location", test.location)
				}
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, "BODY_SENTINEL")
			}))
			c := newMockClient(t, server, unifi.WithLogger(logger))
			counter := &countedTransport{RoundTripper: c.TransportForTest()}
			c.SetTransportForTest(counter)
			_, err := c.Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
			e := assertKind(t, err, unifi.RedirectRefused)
			if e.Status != test.status || e.Classification != test.class || counter.calls.Load() != 1 ||
				followed.Load() != 0 {
				t.Fatalf("redirect result %v, calls %d, next %d", e, counter.calls.Load(), followed.Load())
			}
			requireNoLeak(t, e, "SENTINEL", other.URL, wireKey)
			if strings.Contains(logs.String(), "SENTINEL") || strings.Contains(logs.String(), wireKey) {
				t.Fatal("redirect logs leaked a sentinel")
			}
		})
	}
}

func TestConnectorTrust(t *testing.T) {
	t.Parallel()

	server := tlsFixture(t, http.NotFoundHandler())
	wrong := tlsFixture(t, http.NotFoundHandler())
	client, err := unifi.New(mockConfig(t, server))
	if err != nil {
		t.Fatal(err)
	}
	transport := client.TransportForTest().(*http.Transport)
	if transport.TLSClientConfig.RootCAs != nil || transport.TLSClientConfig.ServerName != "" ||
		transport.TLSClientConfig.InsecureSkipVerify || transport.Proxy != nil {
		t.Fatal("production transport must use verified system TLS without a proxy")
	}
	addr, err := netip.ParseAddrPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := wirefixture.Bind(t.Context(), addr, wrong.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Call(ctx, catalog.GetInfo, unifi.CallInput{})
	assertKind(t, err, unifi.TLSFailure)
}

func TestTransportLimitsAndRetry(t *testing.T) {
	t.Parallel()

	t.Run("body bound", func(t *testing.T) {
		t.Parallel()

		server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"over":"body limit"}`)
		}))
		_, err := newMockClient(
			t,
			server,
			unifi.WithMaxResponseBytes(8),
		).Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
		assertKind(t, err, unifi.ResponseTooLarge)
	})
	t.Run("body stalls after headers", func(t *testing.T) {
		t.Parallel()

		server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		_, err := newMockClient(
			t,
			server,
			unifi.WithTimeout(120*time.Millisecond),
		).Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
		assertKind(t, err, unifi.Timeout)
	})
	t.Run("error body honors the same deadline", func(t *testing.T) {
		t.Parallel()

		server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		_, err := newMockClient(
			t,
			server,
			unifi.WithTimeout(120*time.Millisecond),
		).Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
		assertKind(t, err, unifi.Timeout)
	})
	t.Run("429 stops after two retries", func(t *testing.T) {
		t.Parallel()

		var requests atomic.Int32
		server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		_, err := newMockClient(t, server).Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
		assertKind(t, err, unifi.RateLimited)
		if requests.Load() != 3 {
			t.Fatalf("requests = %d", requests.Load())
		}
	})
}

func TestTransportRedaction(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, media, body, class string
		status                   int
		kind                     unifi.Kind
	}{
		{"opaque status", "application/json", `{"code":"synthetic-wire-key","statusName":"REJECTED","requestId":"a9d1a58b-7e78-4703-9a4b-f3725b7926ae","timestamp":"2026-12-01T00:00:00Z","message":"BODY_SENTINEL synthetic-wire-key","requestPath":"/BODY_SENTINEL/synthetic-wire-key"}`, "", 400, unifi.APIStatus},
		{"plain error body", "text/plain", `{"code":"BODY_SENTINEL"}`, "", 400, unifi.APIStatus},
		{"media tokens", "text/x-MEDIA_SENTINEL; note=PARAM_SENTINEL", "BODY_SENTINEL", "non_json", 200, unifi.Decode},
		{"missing media", "", "{}", "content_type_absent", 200, unifi.Decode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var logs bytes.Buffer
			server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Request-ID", "HEADER_SENTINEL")
				if tc.media != "" {
					w.Header().Set("Content-Type", tc.media)
				} else {
					w.Header()["Content-Type"] = nil
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			_, err := newMockClient(
				t,
				server,
				unifi.WithLogger(logger),
			).Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
			e := assertKind(t, err, tc.kind)
			if e.Classification != tc.class {
				t.Fatalf("class = %q", e.Classification)
			}
			if tc.name == "opaque status" &&
				(e.Code != "[REDACTED]" || e.StatusName != "REJECTED" || e.RequestID != fixtureID || e.Message != "") {
				t.Fatal("server error allowlist differs")
			}
			requireNoLeak(t, e, "SENTINEL", wireKey)
			requireNoLeak(t, logs.String(), "SENTINEL", wireKey)
			if string(e.RawBody()) != tc.body {
				t.Fatal("raw accessor lost the error body")
			}
		})
	}
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", "RESPONSE_HEADER_SENTINEL")
		_, _ = io.WriteString(w, `{"secret":"RESPONSE_BODY_SENTINEL"}`)
	}))
	response, err := newMockClient(t, server).Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
	if err != nil {
		t.Fatal(err)
	}
	requireNoLeak(t, response, "SENTINEL", wireKey)
	if !strings.Contains(string(response.RawBody()), "RESPONSE_BODY_SENTINEL") ||
		response.RawHeaders().Get("X-Request-ID") != "RESPONSE_HEADER_SENTINEL" {
		t.Fatal("raw accessors lost bounded response data")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGETConnectionRetryOnlyBeforeResponse(t *testing.T) {
	t.Parallel()

	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	for _, partialHeader := range []bool{false, true} {
		c := newMockClient(t, server)
		local := c.TransportForTest()
		attempts := 0
		c.SetTransportForTest(roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts++
			if attempts > 1 {
				return local.RoundTrip(req)
			}
			if partialHeader {
				httptrace.ContextClientTrace(req.Context()).GotFirstResponseByte()
			}
			return nil, io.ErrUnexpectedEOF
		}))
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		_, err := c.Call(ctx, catalog.GetInfo, unifi.CallInput{})
		cancel()
		if partialHeader {
			assertKind(t, err, unifi.Network)
			if attempts != 1 {
				t.Fatalf("partial header sent %d attempts", attempts)
			}
		} else if err != nil || attempts != 2 {
			t.Fatalf("connection retry performed %d attempts: %v", attempts, err)
		}
	}
}

func TestRedirectOriginUsesDNSCaseAndDefaultPort(t *testing.T) {
	t.Parallel()

	origin, err := url.Parse("https://console.test/v1/info")
	if err != nil {
		t.Fatal(err)
	}
	if class := unifi.ForTestRedirectClass(origin, "https://CONSOLE.test:443/elsewhere"); class != "same_origin" {
		t.Fatalf("origin classification = %q", class)
	}
}

// TestConnectorReadBudget checks the default cloud pace before the next wire attempt.
func TestConnectorReadBudget(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	ctx := fixtureContext(t.Context(), t, server)
	c, err := unifi.New(mockConfig(t, server))
	if err != nil {
		t.Fatal(err)
	}
	if _, callErr := c.Call(ctx, catalog.GetInfo, unifi.CallInput{}); callErr != nil {
		t.Fatal(callErr)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err = c.Call(short, catalog.GetInfo, unifi.CallInput{})
	assertKind(t, err, unifi.Timeout)
	if got := attempts.Load(); got != 1 {
		t.Fatalf("wire attempts = %d", got)
	}
}

// TestConnectorReadCeilings exercises the hard cloud caps with higher caller limits.
func TestConnectorReadCeilings(t *testing.T) {
	t.Parallel()

	const (
		cloudBodyLimit = 10_000_000
		cloudDeadline  = 25 * time.Second
		callerDeadline = 30 * time.Second
	)
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Repeat(" ", cloudBodyLimit)+"{}")
	}))
	ctx := fixtureContext(t.Context(), t, server)
	c, err := unifi.New(
		mockConfig(t, server), unifi.WithTimeout(callerDeadline), unifi.WithMaxResponseBytes(cloudBodyLimit+100),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Call(ctx, catalog.GetInfo, unifi.CallInput{})
	assertKind(t, err, unifi.ResponseTooLarge)

	c, err = unifi.New(mockConfig(t, server), unifi.WithTimeout(callerDeadline))
	if err != nil {
		t.Fatal(err)
	}
	c.SetTransportForTest(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		deadline, ok := r.Context().Deadline()
		if remaining := time.Until(deadline); !ok || remaining <= 0 || remaining > cloudDeadline {
			t.Error("request deadline exceeds the cloud ceiling")
		}
		return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody}, nil
	}))
	_, err = c.Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
	assertKind(t, err, unifi.APIStatus)
}

// TestCloudAPIErrorBodyCap exercises the lower caller limit on both GET entry points.
func TestCloudAPIErrorBodyCap(t *testing.T) {
	t.Parallel()

	const limit = 16
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/hosts" {
			w.WriteHeader(http.StatusUnauthorized)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		_, _ = io.WriteString(w, `{"message":"BODY_SENTINEL `+wireKey+`","code":"CODE_SENTINEL"}`)
	}))
	ctx := fixtureContext(t.Context(), t, server)
	cfg := mockConfig(t, server)
	c, err := unifi.New(cfg, unifi.WithMaxResponseBytes(limit))
	if err != nil {
		t.Fatal(err)
	}
	_, networkErr := c.Call(ctx, catalog.GetInfo, unifi.CallInput{})
	_, hostsErr := unifi.ListHosts(ctx, cfg.APIKey, unifi.WithMaxResponseBytes(limit))
	for status, callErr := range map[int]error{http.StatusBadRequest: networkErr, http.StatusUnauthorized: hostsErr} {
		e := assertKind(t, callErr, unifi.APIStatus)
		if e.Status != status || len(e.RawBody()) != limit || e.Code != "" {
			t.Errorf(
				"error status %d, body length %d, expected status %d and %d bytes",
				e.Status,
				len(e.RawBody()),
				status,
				limit,
			)
		}
		requireNoLeak(t, e, "SENTINEL", wireKey)
	}
}
