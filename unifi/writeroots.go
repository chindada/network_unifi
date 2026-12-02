package unifi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/chindada/network_unifi/catalog"
)

// Generate the approved request-root table from the pinned UniFi Network reference.
//go:generate go run ../internal/catalog-gen -mode writeroots -spec ../docs/unifi-network-api/v11.0.104/openapi.json -out writeroots_gen.go

// maxWriteBodyBytes is the 0002 section 5.5 request body limit of 64 KiB.
const maxWriteBodyBytes = 64 << 10

// Request schemas and ordering buckets that carry focused invariants beyond the generated roots.
const (
	networkSchema  = "Create or update Network"
	orderingSchema = "IntegrationFirewallPolicyOrderingDto"
	orderingRoot   = "orderedFirewallPolicyIds"
	orderingBefore = "beforeSystemDefined"
	orderingAfter  = "afterSystemDefined"
)

// jsonKind is the archived JSON type of a request root or array item.
type jsonKind string

const (
	jsonString  jsonKind = "string"
	jsonBoolean jsonKind = "boolean"
	jsonInteger jsonKind = "integer"
	jsonArray   jsonKind = "array"
	jsonObject  jsonKind = "object"
	jsonNull    jsonKind = "null"
	jsonNumber  jsonKind = "number"
)

// writeSchema is one approved request schema. A schema without a discriminator has one variant
// whose value is empty.
type writeSchema struct {
	name, discriminator string
	variants            []writeVariant
}

// writeVariant lists the roots of one discriminator value, including roots inherited through allOf.
type writeVariant struct {
	value string
	roots []writeRoot
}

// writeRoot holds the archived rules for one top-level property. A nil bound means the archive has none.
type writeRoot struct {
	name                                                       string
	kind                                                       jsonKind
	required, uuid, int32Format, uniqueItems                   bool
	enum                                                       []string
	minimum, maximum, minLength, maxLength, minItems, maxItems *int64
	items                                                      *writeItem
}

// writeItem holds the element rules of an array root. Object elements are checked only for type.
type writeItem struct {
	kind jsonKind
	uuid bool
	enum []string
}

// validateWriteBody applies the 0002 section 5.5 checks to a write body before any transport work.
// It never rewrites the body, so presence, null and absence reach the wire exactly as supplied.
// Diagnostics are fixed text that may name an archived root, never a caller key or value.
// For example, an A_RECORD body without ttlSeconds returns invalid_parameter.
func validateWriteBody(op catalog.Operation, body json.RawMessage) error {
	if op.Body == nil || body == nil {
		if op.Body == nil && body != nil || op.Body != nil && op.Body.Required {
			return bodyError(op, "request body presence does not match the operation")
		}
		return nil
	}
	if len(body) > maxWriteBodyBytes || !utf8.Valid(body) {
		return bodyError(op, "request body exceeds 64 KiB or is not UTF-8")
	}
	if scanUniqueKeys(body) != nil {
		return bodyError(op, "request body is not one JSON value without duplicate keys")
	}
	roots, ok := objectFields(body)
	if !ok {
		return bodyError(op, "request body is not a JSON object")
	}
	schema, ok := lookupWriteSchema(op.Body.Schema)
	if !ok {
		return bodyError(op, "request body schema is not writable")
	}
	variant, err := selectVariant(schema, roots)
	if err == nil {
		err = checkRoots(schema.name, variant, roots)
	}
	if err == nil {
		switch schema.name {
		case orderingSchema:
			err = checkOrdering(roots[orderingRoot])
		case networkSchema:
			err = guardNetworkIPv4(op, roots)
		}
	}
	if err != nil {
		return bodyError(op, "request body "+err.Error())
	}
	return nil
}

// bodyError reports a local body failure. The message must be fixed text or archived names only.
func bodyError(op catalog.Operation, message string) *Error {
	return &Error{
		Kind:         InvalidParameter,
		OperationID:  op.ID,
		Method:       op.Method,
		PathTemplate: op.PathTemplate,
		Message:      message,
	}
}

func lookupWriteSchema(name string) (writeSchema, bool) {
	for _, schema := range writeSchemas {
		if schema.name == name {
			return schema, true
		}
	}
	return writeSchema{}, false
}

// selectVariant chooses the generated variant named by the discriminator root.
func selectVariant(schema writeSchema, roots map[string]json.RawMessage) (writeVariant, error) {
	if schema.discriminator == "" {
		return schema.variants[0], nil
	}
	value, ok := stringValue(roots[schema.discriminator])
	if ok {
		for _, variant := range schema.variants {
			if variant.value == value {
				return variant, nil
			}
		}
	}
	return writeVariant{}, errors.New(schema.discriminator + " is not an approved variant")
}

// checkRoots refuses unknown or cross-variant roots, missing required roots, undocumented nulls,
// and values that break the generated rules.
func checkRoots(schema string, variant writeVariant, roots map[string]json.RawMessage) error {
	for key := range roots {
		if !slices.ContainsFunc(variant.roots, func(root writeRoot) bool { return root.name == key }) {
			return errors.New("has a root outside the selected schema")
		}
	}
	for _, root := range variant.roots {
		raw, present := roots[root.name]
		switch {
		case !present && root.required:
			return errors.New("is missing required root " + root.name)
		case !present:
		case kindOf(raw) == jsonNull:
			if !documentedNull(schema, root.name) {
				return errors.New("has null root " + root.name)
			}
		case !rootValueValid(root, raw):
			return errors.New("has invalid root " + root.name)
		}
	}
	return nil
}

// documentedNull lists the only roots whose archived text defines null: the site mDNS default,
// IPv6 not configured, and DHCP guarding disabled. TestWriteRootParity compares it with the archive.
func documentedNull(schema, root string) bool {
	if schema != networkSchema {
		return false
	}
	switch root {
	case "mdnsForwardingEnabled", "ipv6Configuration", "dhcpGuarding":
		return true
	default:
		return false
	}
}

// rootValueValid checks the JSON type and archived bounds of one non-null root value.
func rootValueValid(root writeRoot, raw json.RawMessage) bool {
	if kind := kindOf(raw); kind != root.kind && (root.kind != jsonInteger || kind != jsonNumber) {
		return false
	}
	switch root.kind {
	case jsonString:
		value, ok := stringValue(raw)
		return ok && scalarValid(value, root.uuid, root.enum) &&
			within(int64(utf8.RuneCountInString(value)), root.minLength, root.maxLength)
	case jsonInteger:
		value, ok := integerValue(raw)
		return ok && within(value, root.minimum, root.maximum) &&
			(!root.int32Format || value >= math.MinInt32 && value <= math.MaxInt32)
	case jsonArray:
		return arrayValid(root, raw)
	case jsonBoolean, jsonObject:
		return true
	case jsonNull, jsonNumber:
		return false
	default:
		return false
	}
}

// arrayValid checks item count, item rules, and uniqueness of decoded string items.
func arrayValid(root writeRoot, raw json.RawMessage) bool {
	var items []json.RawMessage
	if root.items == nil || json.Unmarshal(raw, &items) != nil ||
		!within(int64(len(items)), root.minItems, root.maxItems) {
		return false
	}
	seen := map[string]bool{}
	for _, item := range items {
		if kindOf(item) != root.items.kind {
			return false
		}
		if root.items.kind != jsonString {
			continue
		}
		value, ok := stringValue(item)
		if !ok || !scalarValid(value, root.items.uuid, root.items.enum) || root.uniqueItems && seen[value] {
			return false
		}
		seen[value] = true
	}
	return true
}

// checkOrdering requires exactly both buckets, UUID entries, and no ID repeated within or across them.
// UUIDs are compared without regard to hexadecimal case.
func checkOrdering(raw json.RawMessage) error {
	buckets, ok := objectFields(raw)
	if !ok || len(buckets) != 2 {
		return errors.New("has invalid root " + orderingRoot)
	}
	seen := map[string]bool{}
	for _, name := range []string{orderingBefore, orderingAfter} {
		var ids []json.RawMessage
		if kindOf(buckets[name]) != jsonArray || json.Unmarshal(buckets[name], &ids) != nil {
			return errors.New("has invalid ordering bucket " + name)
		}
		for _, item := range ids {
			id, isString := stringValue(item)
			key := strings.ToLower(id)
			if !isString || !validUUID(id) || seen[key] {
				return errors.New("has an invalid or repeated policy ID in " + name)
			}
			seen[key] = true
		}
	}
	return nil
}

func scalarValid(value string, uuid bool, enum []string) bool {
	return (!uuid || validUUID(value)) && (enum == nil || slices.Contains(enum, value))
}

func within(value int64, minimum, maximum *int64) bool {
	return (minimum == nil || value >= *minimum) && (maximum == nil || value <= *maximum)
}

// kindOf classifies a JSON value by its first significant byte. The body was already syntax-checked.
func kindOf(raw json.RawMessage) jsonKind {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 {
		return ""
	}
	switch trimmed[0] {
	case '"':
		return jsonString
	case 't', 'f':
		return jsonBoolean
	case 'n':
		return jsonNull
	case '{':
		return jsonObject
	case '[':
		return jsonArray
	default:
		return jsonNumber
	}
}

// stringValue decodes a JSON string, refusing null and every other type.
func stringValue(raw json.RawMessage) (string, bool) {
	var value string
	if kindOf(raw) != jsonString || json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

// integerValue accepts only a plain decimal JSON integer that fits int64, such as 300 or -1.
// Fractions and exponents such as 300.0 or 3e2 are refused.
func integerValue(raw json.RawMessage) (int64, bool) {
	if kindOf(raw) != jsonNumber {
		return 0, false
	}
	value, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	return value, err == nil
}

// objectFields decodes one JSON object into its members, refusing null and every other type.
func objectFields(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if kindOf(raw) != jsonObject || json.Unmarshal(raw, &fields) != nil {
		return nil, false
	}
	return fields, true
}

// scanUniqueKeys walks every token so a duplicate key at any depth, or trailing data, is refused.
func scanUniqueKeys(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := scanValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func scanValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	keys := map[string]bool{}
	for decoder.More() {
		if delim == '{' {
			key, keyErr := decoder.Token()
			name, isString := key.(string)
			if keyErr != nil || !isString || keys[name] {
				return errors.New("duplicate or invalid key")
			}
			keys[name] = true
		}
		if err = scanValue(decoder); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}
