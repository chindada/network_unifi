package unifi

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/internal/wirefixture"
)

const (
	maxRetries            = 2
	dialTimeout           = 10 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	responseHeaderTimeout = 20 * time.Second
	maxRetryAfterSeconds  = 30
)

// newTransport pins system TLS unless the request context binds an internal loopback fixture.
// Fresh connections keep net/http from silently replaying a GET on a stale pooled socket.
func newTransport(ctx context.Context) *http.Transport {
	dialer := &net.Dialer{Timeout: dialTimeout}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		DisableKeepAlives:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if binding, ok := wirefixture.FromContext(ctx); ok {
		binding.Configure(transport)
	}
	return transport
}

// newWriteTransport retains the verified settings and selects a fresh HTTP/1.1 connection.
func newWriteTransport(ctx context.Context) *http.Transport {
	transport := newTransport(ctx)
	transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	return transport
}

// get performs sequential GET attempts with an overall request deadline.
func (c *Client) get(req *http.Request, op catalog.Operation) (*RawResponse, error) {
	ctx := req.Context()
	transport := c.transport
	if _, bound := wirefixture.FromContext(ctx); bound {
		transport = newTransport(ctx)
	}
	for attempt := 0; ; attempt++ {
		if err := c.pace(ctx); err != nil {
			return nil, c.operationError(transportKind(err), op)
		}

		result, shouldRetry, retryAfter, err := c.getAttempt(transport, req, op)
		if attempt == maxRetries || !shouldRetry {
			return result, err
		}
		if pauseErr := pause(ctx, retryDelay(retryAfter, attempt)); pauseErr != nil {
			return nil, c.operationError(transportKind(pauseErr), op)
		}
	}
}

// getAttempt distinguishes failures before a response from retryable response statuses.
func (c *Client) getAttempt(
	transport http.RoundTripper,
	req *http.Request,
	op catalog.Operation,
) (*RawResponse, bool, string, error) {
	ctx := req.Context()
	start := time.Now()
	var firstByte atomic.Bool
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { firstByte.Store(true) }}
	resp, err := transport.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		kind := transportKind(err)
		retry := !firstByte.Load() && ctx.Err() == nil && (kind == Network || kind == Timeout)
		return nil, retry, "", c.operationError(kind, op)
	}
	retryAfter := resp.Header.Get("Retry-After")
	result, err := c.classify(req, op, resp)
	if logger := c.options.logger; logger != nil {
		logger.DebugContext(
			ctx, "UniFi request",
			"operationId", c.Scrub(op.ID),
			"method", c.Scrub(op.Method),
			"pathTemplate", c.Scrub(op.PathTemplate),
			"status", resp.StatusCode,
			"duration", time.Since(start),
			"pageOffset", c.Scrub(req.URL.Query().Get("offset")),
		)
	}
	retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable
	return result, retry, retryAfter, err
}

// pace starts at most one wire attempt per interval. The caller holds the shared gate.
func (c *Client) pace(ctx context.Context) error {
	if err := pause(ctx, time.Until(c.nextAttempt)); err != nil {
		return err
	}
	c.nextAttempt = time.Now().Add(c.options.interval)
	return nil
}

// pause waits for request pacing or retry delay without blocking cancellation.
func pause(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

// retryDelay honors nonnegative Retry-After seconds or dates up to 30 seconds.
func retryDelay(value string, attempt int) time.Duration {
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		return time.Duration(min(seconds, maxRetryAfterSeconds)) * time.Second
	}
	if timestamp, err := http.ParseTime(value); err == nil {
		return min(maxRetryAfterSeconds*time.Second, max(0, time.Until(timestamp)))
	}
	return time.Second << attempt
}

// transportKind classifies underlying errors without retaining their diagnostic text.
func transportKind(err error) Kind {
	var timeout net.Error
	var verification *tls.CertificateVerificationError
	var tlsHeader tls.RecordHeaderError
	var alert tls.AlertError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return Timeout
	case errors.As(err, &verification), errors.As(err, &tlsHeader), errors.As(err, &alert):
		return TLSFailure
	default:
		return Network
	}
}
