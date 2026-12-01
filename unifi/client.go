// Package unifi provides a GET-only client for the pinned integration API.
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
	defaultCallTimeout      = 30 * time.Second
	defaultMaxResponseBytes = 16 << 20
	defaultRPS              = 5
	defaultMaxPageRequests  = 1000
)

// Client sends catalogued GET requests. Its gate keeps network operations sequential.
type Client struct {
	// cfg is a pointer so that fmt's reflection over a Client value prints an address
	// instead of the unexported Secret bytes; String and GoString cover pointer formatting.
	cfg        *Config
	origin     string
	options    clientOptions
	transport  http.RoundTripper
	gate       chan struct{}
	tokens     float64
	refilledAt time.Time
}

// clientOptions controls time, memory, request pacing and safe diagnostics.
type clientOptions struct {
	timeout          time.Duration
	maxResponseBytes int64
	rps              int
	logger           *slog.Logger
	// maxPageRequests bounds every Pages traversal independently of page size (spec Section 10).
	maxPageRequests int
}

// Option adjusts a GET client's resource limits or logger.
// Options cannot replace its transport or allow another HTTP method.
type Option func(*clientOptions) error

// WithTimeout sets the overall Call deadline, including retries and body reads.
func WithTimeout(timeout time.Duration) Option {
	return func(options *clientOptions) error {
		if timeout <= 0 {
			return invalidConfig("timeout")
		}
		options.timeout = timeout
		return nil
	}
}

// WithMaxResponseBytes sets the largest successful response body retained in memory.
func WithMaxResponseBytes(limit int64) Option {
	return func(options *clientOptions) error {
		if limit <= 0 || limit == math.MaxInt64 {
			return invalidConfig("max response bytes")
		}
		options.maxResponseBytes = limit
		return nil
	}
}

// WithRPS sets the token refill rate. The bucket admits bursts of five requests.
func WithRPS(rps int) Option {
	return func(options *clientOptions) error {
		if rps <= 0 {
			return invalidConfig("requests per second")
		}
		options.rps = rps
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
	origin, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	options := clientOptions{
		timeout:          defaultCallTimeout,
		maxResponseBytes: defaultMaxResponseBytes,
		rps:              defaultRPS,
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
	transport, err := newTransport(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{
		cfg: &cfg, origin: origin.Scheme + "://" + origin.Host, options: options,
		transport: transport, gate: make(chan struct{}, 1), tokens: burstCapacity, refilledAt: time.Now(),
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
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return nil, c.operationError(transportKind(ctx.Err()), op)
	}
	return c.get(req, op)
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
