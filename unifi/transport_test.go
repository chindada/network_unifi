package unifi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chindada/network_unifi/unifi"

	"github.com/chindada/network_unifi/catalog"
)

// tlsFixture starts a loopback console and registers cleanup with the test.
func tlsFixture(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// mockConfig trusts just the fixture certificate and uses a synthetic credential.
func mockConfig(t *testing.T, server *httptest.Server) unifi.Config {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "console.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := unifi.NewSecret(wireKey)
	if err != nil {
		t.Fatal(err)
	}
	return unifi.Config{ConsoleURL: server.URL, APIKey: key, CAFile: ca}
}

// newMockClient leaves transport verification enabled while speeding up fixture pacing.
func newMockClient(t *testing.T, server *httptest.Server, opts ...unifi.Option) *unifi.Client {
	t.Helper()
	c, err := unifi.New(mockConfig(t, server), append([]unifi.Option{unifi.WithRPS(10000)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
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
				if r.URL.Path != "/proxy/network/integration/v1/info" {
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
	server := dnsFixture(t)
	cfg := mockConfig(t, server)
	run := func(cfg unifi.Config) error {
		c, err := unifi.New(cfg)
		if err != nil {
			return err
		}
		_, err = c.Call(t.Context(), catalog.GetInfo, unifi.CallInput{})
		return err
	}
	assertKind(t, run(cfg), unifi.TLSFailure) // Trust is present, but the dial IP has no SAN.
	cfg.TLSServerName = "console.test"
	if err := run(cfg); err != nil {
		t.Fatalf("DNS SAN override: %v", err)
	}
	cfg.TLSServerName = "other.test"
	assertKind(t, run(cfg), unifi.TLSFailure)
	cfg.TLSServerName = "127.0.0.1"
	assertKind(t, run(cfg), unifi.ConfigInvalid)
	cfg.TLSServerName = "console.test"
	cfg.CAFile = ""
	assertKind(t, run(cfg), unifi.ConfigInvalid)
	cfg.TLSServerName = ""
	assertKind(t, run(cfg), unifi.TLSFailure)
}

// dnsFixture demonstrates a valid DNS SAN without a matching 127.0.0.1 IP SAN.
func dnsFixture(t *testing.T) *httptest.Server {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"console.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	server.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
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
