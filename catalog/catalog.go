package catalog

import "slices"

// Generate the operation catalog from the pinned UniFi Network reference.
//go:generate go run ../internal/catalog-gen -spec ../docs/unifi-network-api/v11.0.104/openapi.json -out operations_gen.go

// ParamKind describes how the request builder validates and encodes a parameter.
type ParamKind string

const (
	UUID   ParamKind = "uuid"
	Int32  ParamKind = "int32"
	Bool   ParamKind = "bool"
	String ParamKind = "string"
)

// Parameter describes a wire input. A nil bound or default means the source omits it.
// Default preserves the wire text, for example "false" or "25".
type Parameter struct {
	Name           string
	Kind           ParamKind
	Required       bool
	Default        *string
	Min, Max       *int64
	DeclaredSchema string
}

// Body describes the media type and schema of an operation's request body.
type Body struct {
	MediaType string
	Required  bool
	Schema    string
}

// Paging holds the operation-specific request limits and optional filter capability.
type Paging struct {
	DefaultLimit, MaxLimit int
	Filterable             bool
}

// Operation is one archived HTTP method and path, with the metadata to build a request.
type Operation struct {
	ID, Method, PathTemplate, Tag string
	PathParams, QueryParams       []Parameter
	Body                          *Body
	SuccessStatus                 int
	SuccessBody                   bool
	ResponseSchema                string
	Paging                        *Paging
	Write                         bool
}

// All returns independent copies of every operation in operation ID order.
func All() []Operation {
	out := make([]Operation, len(operations))
	for i, op := range operations {
		out[i] = copyOperation(op)
	}
	return out
}

// Lookup returns a copy of the metadata for an exact ID such as GetInfo.
func Lookup(id string) (Operation, bool) {
	i, ok := slices.BinarySearchFunc(operations[:], id, func(op Operation, id string) int {
		if op.ID < id {
			return -1
		}
		if op.ID > id {
			return 1
		}
		return 0
	})
	if !ok {
		return Operation{}, false
	}
	return copyOperation(operations[i]), true
}

// ptr gives generated optional values a distinct address.
//
//go:fix inline
func ptr[T any](value T) *T { return new(value) }

// copyValue preserves absence when copying an optional value.
func copyValue[T any](value *T) *T {
	if value == nil {
		return nil
	}
	return new(*value)
}

// copyOperation keeps edits by SDK consumers out of the pinned catalog.
func copyOperation(op Operation) Operation {
	op.PathParams = slices.Clone(op.PathParams)
	op.QueryParams = slices.Clone(op.QueryParams)
	for _, params := range [][]Parameter{op.PathParams, op.QueryParams} {
		for i := range params {
			params[i].Default = copyValue(params[i].Default)
			params[i].Min = copyValue(params[i].Min)
			params[i].Max = copyValue(params[i].Max)
		}
	}
	op.Body = copyValue(op.Body)
	op.Paging = copyValue(op.Paging)
	return op
}
