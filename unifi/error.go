package unifi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// Kind is a stable classification callers can use without parsing an error message.
type Kind string

const (
	ConfigInvalid            Kind = "config_invalid"
	UnknownOperation         Kind = "unknown_operation"
	InvalidParameter         Kind = "invalid_parameter"
	MissingRequiredParameter Kind = "missing_required_parameter"
	WriteNotPermitted        Kind = "write_not_permitted"
	WriteOutcomeUnknown      Kind = "write_outcome_unknown"
	WriteBodySensitive       Kind = "credential_in_body"
	RedirectRefused          Kind = "redirect_refused"
	TLSFailure               Kind = "tls"
	Timeout                  Kind = "timeout"
	Network                  Kind = "network"
	ResponseTooLarge         Kind = "response_too_large"
	APIStatus                Kind = "api_status"
	UnexpectedEmptyBody      Kind = "unexpected_empty_body"
	Decode                   Kind = "decode"
	PagingInconsistent       Kind = "paging_inconsistent"
	RateLimited              Kind = "rate_limited"
)

// CredentialInBody is the typed network name for the SDK's shared credential rejection.
const CredentialInBody = WriteBodySensitive

// Error exposes fixed or allowlisted diagnostics. Raw server bytes remain separate.
type Error struct {
	Kind           Kind   `json:"kind"`
	Status         int    `json:"status,omitempty"`
	Classification string `json:"classification,omitempty"`
	OperationID    string `json:"operationId,omitempty"`
	Method         string `json:"method,omitempty"`
	PathTemplate   string `json:"pathTemplate,omitempty"`
	Code           string `json:"code,omitempty"`
	StatusName     string `json:"statusName,omitempty"`
	RequestID      string `json:"requestId,omitempty"`
	Timestamp      string `json:"timestamp,omitempty"`
	Message        string `json:"message,omitempty"`
	rawBody        []byte
}

// Error describes the failure using only the safe diagnostic representation.
func (e Error) Error() string {
	data, _ := e.MarshalJSON()
	return string(data)
}

// String renders the same safe diagnostics for non-error formatting.
func (e Error) String() string { return e.Error() }

// Format prevents Go-syntax formatting from revealing the raw body.
func (e Error) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, e.Error()) }

// MarshalJSON encodes the diagnostic fields and excludes the private body.
func (e Error) MarshalJSON() ([]byte, error) {
	type diagnostic Error
	return json.Marshal(diagnostic(e))
}

// RawBody explicitly returns a defensive copy of the bounded server error body.
func (e Error) RawBody() []byte { return bytes.Clone(e.rawBody) }
