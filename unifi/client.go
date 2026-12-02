// Package unifi provides read and explicitly allowlisted write APIs for UniFi Cloud Connector.
package unifi

import (
	"context"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/chindada/network_unifi/catalog"
)

const (
	defaultCallTimeout      = 25 * time.Second
	defaultMaxResponseBytes = 10_000_000
	consoleInterval         = time.Minute / 100
	defaultMaxPageRequests  = 1000
)

// Client sends catalogued reads and allowlisted writes through one sequential Connector budget.
type Client struct {
	// cfg is a pointer so that fmt's reflection over a Client value prints an address
	// instead of the unexported Secret bytes; String and GoString cover pointer formatting.
	cfg         *Config
	options     clientOptions
	transport   http.RoundTripper
	gate        chan struct{}
	nextAttempt time.Time
}

// clientOptions controls time, memory, request pacing and safe diagnostics.
type clientOptions struct {
	timeout          time.Duration
	maxResponseBytes int64
	interval         time.Duration
	logger           *slog.Logger
	// maxPageRequests bounds every Pages traversal independently of page size (spec Section 10).
	maxPageRequests int
}

// Option adjusts a client's resource limits or logger.
// Options cannot replace its transport or allow another HTTP method.
type Option func(*clientOptions) error

// WithTimeout sets the overall operation deadline, including waits and body reads.
func WithTimeout(timeout time.Duration) Option {
	return func(options *clientOptions) error {
		if timeout <= 0 {
			return invalidConfig("timeout")
		}
		options.timeout = min(timeout, defaultCallTimeout)
		return nil
	}
}

// WithMaxResponseBytes sets the largest successful response body retained in memory.
func WithMaxResponseBytes(limit int64) Option {
	return func(options *clientOptions) error {
		if limit <= 0 || limit == math.MaxInt64 {
			return invalidConfig("max response bytes")
		}
		options.maxResponseBytes = min(limit, defaultMaxResponseBytes)
		return nil
	}
}

// WithRPS lowers the request rate below the cloud ceiling when requested.
func WithRPS(rps int) Option {
	return func(options *clientOptions) error {
		if rps <= 0 {
			return invalidConfig("requests per second")
		}
		options.interval = max(consoleInterval, time.Second/time.Duration(rps))
		return nil
	}
}

// WithLogger enables sanitized Debug records. A nil logger disables them.
func WithLogger(logger *slog.Logger) Option {
	return func(options *clientOptions) error {
		options.logger = logger
		return nil
	}
}

// WithMaxPageRequests sets how many page requests one Pages traversal may send.
// The default is 1,000. Zero or negative values fail in New before any I/O.
// Example: New(cfg, WithMaxPageRequests(3)) stops a traversal after three pages.
func WithMaxPageRequests(n int) Option {
	return func(options *clientOptions) error {
		if n <= 0 {
			return invalidConfig("max page requests")
		}
		options.maxPageRequests = n
		return nil
	}
}

// New validates configuration and builds the TLS transport without making a request.
func New(cfg Config, opts ...Option) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return newClient(cfg, opts...)
}

// newClient builds the shared reader for Network calls or key-only host bootstrap.
func newClient(cfg Config, opts ...Option) (*Client, error) {
	options := clientOptions{
		timeout:          defaultCallTimeout,
		maxResponseBytes: defaultMaxResponseBytes,
		interval:         consoleInterval,
		maxPageRequests:  defaultMaxPageRequests,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, invalidConfig("client option")
		}
		if optionErr := opt(&options); optionErr != nil {
			return nil, optionErr
		}
	}
	return &Client{
		cfg: &cfg, options: options, gate: make(chan struct{}, 1),
		transport: newTransport(context.Background()),
	}, nil
}

// GoString renders only the client type, including with %#v.
func (*Client) GoString() string { return "unifi.Client" }

// String renders only the client type and hides its credential and transport state.
func (*Client) String() string { return "unifi.Client" }

// Scrub removes the raw or URL-encoded API key from text before external output.
func (c *Client) Scrub(text string) string { return c.cfg.Scrub(text) }

// Call validates the selected operation and sends it only if its method is GET.
// Example: Call(ctx, catalog.GetInfo, CallInput{}) retrieves application metadata.
func (c *Client) Call(ctx context.Context, id string, in CallInput) (*RawResponse, error) {
	op, found := catalog.Lookup(id)
	if !found {
		return nil, &Error{Kind: UnknownOperation}
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.timeout)
	defer cancel()
	req, err := c.buildRequest(ctx, op, in)
	if err != nil {
		return nil, err
	}
	if req.Method != http.MethodGet {
		return nil, c.operationError(WriteNotPermitted, op)
	}
	return c.sendGET(req, op)
}

// sendGET serializes reads through the same gate used to pace wire attempts.
func (c *Client) sendGET(req *http.Request, op catalog.Operation) (*RawResponse, error) {
	if err := c.enter(req.Context()); err != nil {
		return nil, c.operationError(transportKind(err), op)
	}
	defer func() { <-c.gate }()
	return c.get(req, op)
}

// enter acquires the operation slot shared by reads and writes until the deadline.
func (c *Client) enter(ctx context.Context) error {
	select {
	case c.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// operationError attaches only scrubbed catalog identifiers to a local error.
func (c *Client) operationError(kind Kind, op catalog.Operation) *Error {
	return &Error{
		Kind:         kind,
		OperationID:  c.Scrub(op.ID),
		Method:       c.Scrub(op.Method),
		PathTemplate: c.Scrub(op.PathTemplate),
	}
}
