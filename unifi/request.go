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
	path, err := c.requestPath(op, input.Path)
	if err != nil {
		return nil, err
	}
	query, err := c.requestQuery(op, input.Query)
	if err != nil {
		return nil, err
	}
	hasBody := input.Body != nil
	if op.Body == nil && hasBody || op.Body != nil && op.Body.Required && !hasBody ||
		hasBody && !json.Valid(input.Body) {
		return nil, c.parameterError(op, InvalidParameter, "request body")
	}
	const connectorPrefix = CloudOrigin + "/v1/connector/consoles/"
	target := connectorPrefix + url.PathEscape(c.cfg.ConsoleID) + "/proxy/network/integration" + path
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, op.Method, target, bytes.NewReader(input.Body))
	if err != nil {
		return nil, c.parameterError(op, InvalidParameter, "request URL")
	}
	req.Header.Set("X-Api-Key", c.cfg.APIKey.value)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "network_unifi-go")
	if hasBody {
		req.Header.Set("Content-Type", op.Body.MediaType)
	}
	return req, nil
}

func (c *Client) parameterError(op catalog.Operation, kind Kind, message string) *Error {
	e := c.operationError(kind, op)
	e.Message = c.Scrub(message)
	return e
}

func (c *Client) requestPath(op catalog.Operation, input map[string]string) (string, error) {
	path := op.PathTemplate
	for _, parameter := range op.PathParams {
		value, ok := input[parameter.Name]
		if !ok || value == "" {
			return "", c.parameterError(op, MissingRequiredParameter, parameter.Name)
		}
		if !validParameter(parameter, value) || c.cfg.APIKey.contains(value) {
			return "", c.parameterError(op, InvalidParameter, parameter.Name)
		}
		path = strings.ReplaceAll(path, "{"+parameter.Name+"}", url.PathEscape(value))
	}
	if len(input) != len(op.PathParams) {
		return "", c.parameterError(op, InvalidParameter, "unknown path parameter")
	}

	return path, nil
}

func (c *Client) requestQuery(op catalog.Operation, input url.Values) (url.Values, error) {
	query := url.Values{}
	for _, parameter := range op.QueryParams {
		values, ok := input[parameter.Name]
		if !ok {
			if parameter.Required {
				return nil, c.parameterError(op, MissingRequiredParameter, parameter.Name)
			}
			continue
		}
		if len(values) == 0 || parameter.Required && len(values) == 1 && values[0] == "" {
			return nil, c.parameterError(op, MissingRequiredParameter, parameter.Name)
		}
		if len(values) != 1 || !validParameter(parameter, values[0]) || c.cfg.APIKey.contains(values[0]) {
			return nil, c.parameterError(op, InvalidParameter, parameter.Name)
		}
		query.Set(parameter.Name, values[0])
	}
	if len(query) != len(input) {
		return nil, c.parameterError(op, InvalidParameter, "unknown query parameter")
	}

	return query, nil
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
