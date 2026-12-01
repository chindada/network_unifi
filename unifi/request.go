package unifi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/chindada/network_unifi/catalog"
)

// CallInput carries scalar path and query values and an optional JSON request body.
// For example, Path can supply "siteId" and Query can supply "limit" for a collection.
type CallInput struct {
	Path  map[string]string
	Query url.Values
	Body  json.RawMessage
}

// buildRequest expands a pinned route and validates every input before any I/O.
func (c *Client) buildRequest(ctx context.Context, op catalog.Operation, input CallInput) (*http.Request, error) {
	fail := func(kind Kind, msg string) (*http.Request, error) {
		e := c.operationError(kind, op)
		e.Message = c.Scrub(msg)
		return nil, e
	}
	path := op.PathTemplate
	for _, parameter := range op.PathParams {
		value, ok := input.Path[parameter.Name]
		if !ok || value == "" {
			return fail(MissingRequiredParameter, parameter.Name)
		}
		if !validParameter(parameter, value) {
			return fail(InvalidParameter, parameter.Name)
		}
		path = strings.ReplaceAll(path, "{"+parameter.Name+"}", url.PathEscape(value))
	}
	if len(input.Path) != len(op.PathParams) {
		return fail(InvalidParameter, "unknown path parameter")
	}

	query := url.Values{}
	for _, parameter := range op.QueryParams {
		values, ok := input.Query[parameter.Name]
		if !ok {
			if parameter.Required {
				return fail(MissingRequiredParameter, parameter.Name)
			}
			continue
		}
		if len(values) == 0 || parameter.Required && len(values) == 1 && values[0] == "" {
			return fail(MissingRequiredParameter, parameter.Name)
		}
		if len(values) != 1 || !validParameter(parameter, values[0]) {
			return fail(InvalidParameter, parameter.Name)
		}
		query.Set(parameter.Name, values[0])
	}
	if len(query) != len(input.Query) {
		return fail(InvalidParameter, "unknown query parameter")
	}

	hasBody := input.Body != nil
	if op.Body == nil && hasBody || op.Body != nil && op.Body.Required && !hasBody || hasBody && !json.Valid(input.Body) {
		return fail(InvalidParameter, "request body")
	}
	target := c.origin + "/proxy/network/integration" + path
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	var body *bytes.Reader
	if hasBody {
		body = bytes.NewReader(input.Body)
	} else {
		body = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, op.Method, target, body)
	if err != nil {
		return fail(InvalidParameter, "request URL")
	}
	req.Header.Set("X-API-Key", c.cfg.APIKey.value)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "network_unifi-go")
	if hasBody {
		req.Header.Set("Content-Type", op.Body.MediaType)
	}
	return req, nil
}

// validParameter checks the archived scalar kind and any declared integer bounds.
func validParameter(parameter catalog.Parameter, value string) bool {
	switch parameter.Kind {
	case catalog.UUID:
		return validUUID(value)
	case catalog.Int32:
		n, err := strconv.ParseInt(value, 10, 32)
		return err == nil && (parameter.Min == nil || n >= *parameter.Min) &&
			(parameter.Max == nil || n <= *parameter.Max)
	case catalog.Bool:
		return value == "true" || value == "false"
	case catalog.String:
		return true
	default:
		return false
	}
}
