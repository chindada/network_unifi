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
)

const (
	burstCapacity         = 5
	maxRetries            = 2
	dialTimeout           = 10 * time.Second
	dialKeepAlive         = 30 * time.Second
	tlsHandshakeTimeout   = 10 * time.Second
	responseHeaderTimeout = 20 * time.Second
	idleConnTimeout       = 90 * time.Second
	maxRetryAfterSeconds  = 30
)

// newTransport selects system roots or an exclusive supplied PEM pool without proxies.
func newTransport(cfg Config) (*http.Transport, error) {
	roots, err := trustRoots(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: dialKeepAlive}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		IdleConnTimeout:       idleConnTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots.pool, ServerName: cfg.TLSServerName,
		},
	}, nil
}

// get performs sequential GET attempts with an overall request deadline.
func (c *Client) get(req *http.Request, op catalog.Operation) (*RawResponse, error) {
	ctx := req.Context()
	for attempt := 0; ; attempt++ {
		if err := c.takeToken(ctx); err != nil {
			return nil, c.operationError(transportKind(err), op)
		}

		result, shouldRetry, retryAfter, err := c.getAttempt(req, op)
		if attempt == maxRetries || !shouldRetry {
			return result, err
		}
		if pauseErr := pause(ctx, retryDelay(retryAfter, attempt)); pauseErr != nil {
			return nil, c.operationError(transportKind(pauseErr), op)
		}
	}
}

// getAttempt distinguishes failures before a response from retryable response statuses.
func (c *Client) getAttempt(req *http.Request, op catalog.Operation) (*RawResponse, bool, string, error) {
	ctx := req.Context()
	start := time.Now()
	var firstByte atomic.Bool
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { firstByte.Store(true) }}
	resp, err := c.transport.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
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

// takeToken refills the shared bucket under the Call gate and honors cancellation.
func (c *Client) takeToken(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now()
		rate := float64(c.options.rps)
		c.tokens = min(burstCapacity, c.tokens+now.Sub(c.refilledAt).Seconds()*rate)
		c.refilledAt = now
		if c.tokens >= 1 {
			c.tokens--
			return nil
		}
		delay := max(time.Nanosecond, time.Duration((1-c.tokens)/rate*float64(time.Second)))
		if err := pause(ctx, delay); err != nil {
			return err
		}
	}
}

// pause waits for token refill or retry delay without blocking cancellation.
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
