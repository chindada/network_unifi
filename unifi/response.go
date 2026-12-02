package unifi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/chindada/network_unifi/catalog"
)

const (
	maxErrorBody       = 64 << 10
	classificationJSON = "json"
)

var safeStatusToken = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// StatusDeviation notes when a successful status differs from the pinned declaration.
type StatusDeviation struct {
	Expected int `json:"expected"`
	Actual   int `json:"actual"`
}

// RawResponse carries bounded GET results. Formatting and JSON expose metadata only.
type RawResponse struct {
	Status         int              `json:"status"`
	OperationID    string           `json:"operationId"`
	Classification string           `json:"classification"`
	BodyBytes      int              `json:"bodyBytes"`
	Deviation      *StatusDeviation `json:"statusDeviation,omitempty"`
	rawBody        []byte
	rawHeaders     http.Header
}

// RawBody returns a defensive copy for explicit SDK decoding.
func (r RawResponse) RawBody() []byte { return bytes.Clone(r.rawBody) }

// RawHeaders returns a copy of the allowed headers for explicit SDK use.
func (r RawResponse) RawHeaders() http.Header { return r.rawHeaders.Clone() }

// String renders only safe response metadata.
func (r RawResponse) String() string {
	data, _ := r.MarshalJSON()
	return string(data)
}

// Format keeps raw bytes and headers out of fmt output, including %#v.
func (r RawResponse) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, r.String()) }

// MarshalJSON emits metadata without including headers or raw response text.
func (r RawResponse) MarshalJSON() ([]byte, error) {
	type metadata RawResponse
	return json.Marshal(metadata(r))
}

// classify takes ownership of the response body and classifies a single hop.
func (c *Client) classify(req *http.Request, op catalog.Operation, resp *http.Response) (*RawResponse, error) {
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &Error{Kind: RedirectRefused, Status: resp.StatusCode,
			Classification: redirectClass(req.URL, resp.Header.Get("Location"))}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, c.readAPIError(op, resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.options.maxResponseBytes+1))
	if err != nil {
		return nil, c.operationError(transportKind(err), op)
	}
	if int64(len(data)) > c.options.maxResponseBytes {
		return nil, c.operationError(ResponseTooLarge, op)
	}
	if op.SuccessBody && (len(data) == 0 || resp.StatusCode == http.StatusNoContent) {
		return nil, &Error{Kind: UnexpectedEmptyBody, Status: resp.StatusCode}
	}

	classification := classifyBody(resp.Header.Get("Content-Type"), data, op.SuccessBody)
	if op.SuccessBody && classification != classificationJSON {
		return nil, &Error{
			Kind: Decode, Status: resp.StatusCode, Classification: classification,
			rawBody: bytes.Clone(data[:min(len(data), maxErrorBody)]),
		}
	}

	allowed := make(http.Header)
	for _, key := range []string{"Content-Type", "Retry-After", "X-Request-Id"} {
		for _, value := range resp.Header.Values(key) {
			allowed.Add(key, value)
		}
	}
	result := &RawResponse{Status: resp.StatusCode, OperationID: c.Scrub(op.ID),
		Classification: classification, BodyBytes: len(data), rawBody: data, rawHeaders: allowed}
	if resp.StatusCode != op.SuccessStatus {
		result.Deviation = &StatusDeviation{Expected: op.SuccessStatus, Actual: resp.StatusCode}
	}
	return result, nil
}

// classifyBody reports the body shape without exposing its contents.
func classifyBody(mediaType string, data []byte, validateJSON bool) string {
	if len(data) == 0 {
		return "empty"
	}
	media, _, err := mime.ParseMediaType(mediaType)
	switch {
	case mediaType == "":
		return "content_type_absent"
	case err != nil || media != "application/json":
		return "non_json"
	case validateJSON && !json.Valid(data):
		return "invalid_json"
	default:
		return classificationJSON
	}
}

func (c *Client) readAPIError(op catalog.Operation, resp *http.Response) *Error {
	limit := min(c.options.maxResponseBytes, maxErrorBody)
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		failure := c.operationError(transportKind(err), op)
		failure.Status, failure.rawBody = resp.StatusCode, data
		return failure
	}
	media, _, mediaErr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return c.apiError(op, resp.StatusCode, data, mediaErr == nil && media == "application/json")
}

// apiError retains bounded bytes separately and exposes only allowlisted fields.
func (c *Client) apiError(op catalog.Operation, status int, data []byte, isJSON bool) *Error {
	kind := APIStatus
	if status == http.StatusTooManyRequests {
		kind = RateLimited
	}
	e := c.operationError(kind, op)
	e.Status, e.rawBody = status, data
	var fields struct {
		Code       string `json:"code"`
		StatusName string `json:"statusName"`
		RequestID  string `json:"requestId"`
		Timestamp  string `json:"timestamp"`
	}
	if !isJSON || json.Unmarshal(data, &fields) != nil {
		return e
	}
	if safeStatusToken.MatchString(fields.Code) {
		e.Code = c.Scrub(fields.Code)
	}
	if safeStatusToken.MatchString(fields.StatusName) {
		e.StatusName = c.Scrub(fields.StatusName)
	}
	if validUUID(fields.RequestID) {
		e.RequestID = c.Scrub(fields.RequestID)
	}
	if _, err := time.Parse(time.RFC3339, fields.Timestamp); err == nil {
		e.Timestamp = c.Scrub(fields.Timestamp)
	}
	return e
}

// redirectClass handles relative or absolute locations without retaining the raw value.
func redirectClass(origin *url.URL, location string) string {
	if location == "" {
		return "location_absent"
	}
	target, err := url.Parse(location)
	if err != nil {
		return "invalid_location"
	}
	target = origin.ResolveReference(target)
	if strings.EqualFold(target.Scheme, origin.Scheme) && strings.EqualFold(target.Hostname(), origin.Hostname()) &&
		effectivePort(target) == effectivePort(origin) {
		return "same_origin"
	}
	return "other_origin"
}

// effectivePort treats an omitted HTTPS port as 443 when comparing origins.
func effectivePort(target *url.URL) string {
	if target.Port() == "" && target.Scheme == "https" {
		return "443"
	}
	return target.Port()
}
