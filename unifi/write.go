package unifi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/chindada/network_unifi/catalog"
)

// WriteDisposition records what the transport established about a single mutation.
type WriteDisposition string

const (
	WriteNotSent    WriteDisposition = "not_sent"
	WriteHTTPStatus WriteDisposition = "http_status"
	WriteUnknown    WriteDisposition = "write_outcome_unknown"
)

// WriteReceipt records how the mutation response compares with the requested identity or ordering.
type WriteReceipt string

const (
	ReceiptUnverified  WriteReceipt = "unverified"
	ReceiptMatched     WriteReceipt = "matched"
	ReceiptMismatch    WriteReceipt = "mismatch"
	ReceiptNotRequired WriteReceipt = "not_required"
)

// WriteVerification is the reconciliation state, independent of the transport disposition.
type WriteVerification string

const (
	WriteUnverified WriteVerification = "unverified"
	WriteMismatch   WriteVerification = "mismatch"
	WriteVerified   WriteVerification = "verified"
)

// WriteResult exposes only mutation metadata. ReceiptMatched still needs a read-only
// check before reconciliation can report WriteVerified.
type WriteResult struct {
	OperationID  string            `json:"operationId"`
	Status       int               `json:"status,omitempty"`
	ResourceID   string            `json:"resourceId,omitempty"`
	Disposition  WriteDisposition  `json:"disposition"`
	Receipt      WriteReceipt      `json:"receipt"`
	Verification WriteVerification `json:"verification"`
}

// WriteOperations returns a fresh list of the twelve supported mutations in contract order.
func WriteOperations() []string {
	return []string{
		catalog.CreateNetwork, catalog.UpdateNetwork, catalog.DeleteNetwork,
		catalog.CreateFirewallZone, catalog.UpdateFirewallZone, catalog.DeleteFirewallZone,
		catalog.CreateFirewallPolicy, catalog.UpdateFirewallPolicy, catalog.DeleteFirewallPolicy,
		catalog.UpdateFirewallPolicyOrdering, catalog.UpdateDnsPolicy, catalog.UpdateTrafficMatchingList,
	}
}

// ValidateWrite checks a complete mutation input without taking a network slot.
// For example, a CLI preview can validate a prepared firewall zone update before apply.
func (c *Client) ValidateWrite(id string, in CallInput) error {
	_, _, err := c.prepareWrite(context.Background(), id, in)
	return err
}

// Write validates and makes one attempt at an allowlisted mutation. The caller
// selects the target and checks the result by GET if read-only reconciliation is needed.
func (c *Client) Write(ctx context.Context, id string, in CallInput) (WriteResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.options.timeout)
	defer cancel()
	req, op, err := c.prepareWrite(ctx, id, in)
	result := WriteResult{
		OperationID: c.Scrub(op.ID), Disposition: WriteNotSent,
		Receipt: ReceiptUnverified, Verification: WriteUnverified,
	}
	if err != nil {
		return result, err
	}
	if gateErr := c.enter(ctx); gateErr != nil {
		return result, c.operationError(transportKind(gateErr), op)
	}
	defer func() { <-c.gate }()
	if waitErr := c.pace(ctx); waitErr != nil {
		return result, c.operationError(transportKind(waitErr), op)
	}
	return c.writeOnce(req, op, in, result)
}

// prepareWrite shares the no-I/O boundary between preview and send.
func (c *Client) prepareWrite(
	ctx context.Context,
	id string,
	in CallInput,
) (*http.Request, catalog.Operation, error) {
	op, found := catalog.Lookup(id)
	if !found || !slices.Contains(WriteOperations(), id) {
		return nil, op, c.operationError(WriteNotPermitted, op)
	}
	if id != catalog.UpdateFirewallPolicyOrdering && len(in.Query) != 0 {
		return nil, op, c.parameterError(op, InvalidParameter, "query parameters are not allowed for this write")
	}
	if len(in.Body) <= maxWriteBodyBytes && json.Valid(in.Body) && c.cfg.APIKey.containsJSON(in.Body) {
		return nil, op, c.parameterError(op, WriteBodySensitive, "request body contains configured credential")
	}
	if err := validateWriteBody(op, in.Body); err != nil {
		if failure, ok := errors.AsType[*Error](err); ok {
			return nil, op, c.parameterError(op, failure.Kind, failure.Message)
		}
		return nil, op, c.parameterError(op, InvalidParameter, "invalid request body")
	}
	req, err := c.buildRequest(ctx, op, in)
	if err != nil {
		return nil, op, err
	}
	req.GetBody = nil
	return req, op, nil
}

// writeOnce uses a fresh verified connection. GotConn marks the boundary after
// which a client-side failure cannot prove that the request stayed local.
func (c *Client) writeOnce(
	req *http.Request,
	op catalog.Operation,
	in CallInput,
	result WriteResult,
) (WriteResult, error) {
	transport := newWriteTransport(req.Context())
	defer transport.CloseIdleConnections()
	var connected atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if connected.Load() {
			return c.unknownWrite(op, result)
		}
		return result, c.operationError(transportKind(err), op)
	}
	return c.receiveWrite(req, op, in, result, resp)
}

// receiveWrite consumes the bounded response and retains only scrubbed write metadata.
func (c *Client) receiveWrite(
	req *http.Request,
	op catalog.Operation,
	in CallInput,
	result WriteResult,
	resp *http.Response,
) (WriteResult, error) {
	result.Status = resp.StatusCode
	if result.Status == http.StatusRequestTimeout || result.Status == http.StatusBadGateway {
		_ = resp.Body.Close()
		return c.unknownWrite(op, result)
	}
	result.Disposition = WriteHTTPStatus
	raw, err := c.classify(req, op, resp)
	if err != nil {
		if failure, ok := errors.AsType[*Error](err); ok &&
			(failure.Kind == APIStatus || failure.Kind == RateLimited || failure.Kind == RedirectRefused) {
			failure.rawBody = nil
			return result, failure
		}
		return c.unknownWrite(op, result)
	}
	if !op.SuccessBody {
		result.Receipt = ReceiptNotRequired
		return result, nil
	}
	fields, ok := objectFields(raw.rawBody)
	if !ok {
		return c.unknownWrite(op, result)
	}
	if op.ID == catalog.UpdateFirewallPolicyOrdering {
		if result.Status == http.StatusOK {
			sent, _ := objectFields(in.Body)
			result.Receipt = orderingReceipt(sent[orderingRoot], fields[orderingRoot])
		}
	} else {
		result.ResourceID, result.Receipt = c.objectReceipt(fields["id"], in.Path)
	}
	if result.Receipt == ReceiptMismatch {
		result.Verification = WriteMismatch
	}
	return result, nil
}

// unknownWrite preserves any HTTP status without exposing response or transport text.
func (c *Client) unknownWrite(op catalog.Operation, result WriteResult) (WriteResult, error) {
	result.Disposition = WriteUnknown
	failure := c.operationError(WriteOutcomeUnknown, op)
	failure.Status = result.Status
	failure.Message = c.Scrub("write may have been sent")
	return result, failure
}

// objectReceipt validates a create ID or compares an update ID with its item path.
func (c *Client) objectReceipt(raw json.RawMessage, path map[string]string) (string, WriteReceipt) {
	id, ok := stringValue(raw)
	if !ok || !validUUID(id) || c.cfg.APIKey.contains(id) {
		return "", ReceiptUnverified
	}
	for key, target := range path {
		if key != "siteId" && !strings.EqualFold(id, target) {
			return id, ReceiptMismatch
		}
	}
	return id, ReceiptMatched
}

// orderingReceipt compares both ordered UUID arrays before discarding the response.
func orderingReceipt(sent, received json.RawMessage) WriteReceipt {
	if checkOrdering(received) != nil {
		return ReceiptUnverified
	}
	var before, after map[string][]string
	if json.Unmarshal(sent, &before) != nil || json.Unmarshal(received, &after) != nil {
		return ReceiptUnverified
	}
	for _, bucket := range []string{orderingBefore, orderingAfter} {
		if !slices.EqualFunc(before[bucket], after[bucket], strings.EqualFold) {
			return ReceiptMismatch
		}
	}
	return ReceiptMatched
}
