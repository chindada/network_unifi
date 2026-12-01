// Package inventory turns archived UniFi response bodies into allowlisted projections.
//
// Design: the allowlist is the pinned archive's own schema graph (schema_gen.go), so a
// field that a newer console adds is dropped by default and reported only as a JSON
// pointer. Secret-bearing members get fixed markers, and addressing evidence is
// normalized with net/netip. The package consumes bytes and schema names only and
// never imports the transport package, so the SDK, baseline and CLI can share it.
//
// Usage: p, ok, err := inventory.Project("Network details", body). ok is false for a
// schema with no projection, in which case callers fall back to metadata-only output.
package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// schemaSpec is one archived object schema flattened over its allOf parents.
// discriminator and mapping are set only on a schema that declares them itself.
type schemaSpec struct {
	props         map[string]propSpec
	required      []string
	discriminator string
	mapping       map[string]string
}

// propSpec describes one property: ref names the referenced schema ("" for a scalar)
// and array marks an array of that schema or scalar.
type propSpec struct {
	ref   string
	array bool
}

// Projection is the only persisted form of a response object.
// Fields holds allowlisted values, Addressing holds normalized prefix evidence,
// Deviations and UnknownFields hold fixed codes with JSON pointers and never raw values.
type Projection struct {
	Schema        string          `json:"schema"`
	Variant       string          `json:"variant,omitempty"`
	Unknown       bool            `json:"unknownVariant,omitempty"`
	Fields        map[string]any  `json:"fields"`
	Addressing    []AddressRecord `json:"addressing,omitempty"`
	Deviations    []string        `json:"schemaDeviations,omitempty"`
	UnknownFields []string        `json:"unknownFields,omitempty"`
}

// ErrBody reports a body that is not exactly one JSON object. Its text is fixed.
var ErrBody = errors.New("inventory: response body is not a JSON object")

var (
	uuidPattern  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	tokenPattern = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)
)

const (
	additionalSubnets    = "additionalHostIpSubnets"
	networkDetailsSchema = "Network details"
	passphraseField      = "passphrase"
	saeConfigField       = "saeConfiguration"
	radiusConfigField    = "radiusConfiguration"
	radiusProfileID      = "profileId"
	gatewayV4Schema      = "Gateway Managed IPv4 Configuration"
	staticV6Schema       = "IPv6 Static Configuration"
	delegatedV6Schema    = "Prefix delegation IPv6 Configuration"
	hostAddressField     = "hostIpAddress"
	prefixLengthField    = "prefixLength"
	switchV4Schema       = "Switch Managed IPv4 Configuration"
	networkV6Schema      = "Network IPv6 Configuration"
)

// usesAddressRecords identifies fields represented by normalized addressing records.
func usesAddressRecords(schema, key string) bool {
	switch schema {
	case gatewayV4Schema, switchV4Schema,
		networkV6Schema, staticV6Schema, delegatedV6Schema:
		return key == hostAddressField || key == prefixLengthField || key == additionalSubnets
	}
	return false
}

// ProjectedSchemas lists the schema names that Project accepts, sorted.
func ProjectedSchemas() []string { return append([]string(nil), projectionRoots...) }

// Project decodes body as schemaName and returns its allowlisted projection.
// It returns ok=false without error when schemaName has no projection.
// Example: Project("Site overview", []byte(`{"id":"…","name":"Default"}`)).
func Project(schemaName string, body json.RawMessage) (Projection, bool, error) {
	if _, found := slices.BinarySearch(projectionRoots, schemaName); !found {
		return Projection{}, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return Projection{}, true, ErrBody
	}
	if _, err := dec.Token(); err != io.EOF {
		return Projection{}, true, ErrBody
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return Projection{}, true, ErrBody
	}
	p := Projection{Schema: schemaName}
	w := walker{p: &p}
	p.Fields = w.object(schemaName, obj, "", true)
	if schemaName == networkDetailsSchema && !p.Unknown {
		p.Addressing = w.addressing(obj, p.Variant)
	}
	sort.Strings(p.Deviations)
	sort.Strings(p.UnknownFields)
	return p, true, nil
}

// walker accumulates deviations and unknown-field pointers for one projection.
type walker struct{ p *Projection }

func (w *walker) deviate(code, pointer string) {
	w.p.Deviations = append(w.p.Deviations, code+":"+pointer)
}

// object projects obj as schema name, resolving a discriminator to its variant first.
func (w *walker) object(name string, obj map[string]any, pointer string, root bool) map[string]any {
	name, spec := w.variant(name, obj, pointer, root)
	for _, key := range spec.required {
		if value, ok := obj[key]; !ok || value == nil {
			w.deviate("missing_required", pointer+"/"+escapePointer(key))
		}
	}
	out := map[string]any{}
	for key, value := range obj {
		path := pointer + "/" + escapePointer(key)
		prop, known := spec.props[key]
		switch {
		case !known:
			w.p.UnknownFields = append(w.p.UnknownFields, path)
		case value == nil, usesAddressRecords(name, key):
			// JSON null equals absence because the archive declares no nullable fields.
		case key == passphraseField:
			text, _ := value.(string)
			out[key] = map[string]any{"redacted": true, "present": text != ""}
		case key == saeConfigField:
			out[key] = map[string]any{"present": true}
		case key == radiusConfigField:
			if profile, ok := radiusProfile(value); ok {
				out[key] = profile
			}
		default:
			if projected, ok := w.value(prop, value, path); ok {
				out[key] = projected
			}
		}
	}
	return out
}

// variant keeps unknown discriminator values out of the projection except fixed tokens.
func (w *walker) variant(name string, obj map[string]any, pointer string, root bool) (string, schemaSpec) {
	spec := schemaTable[name]
	if spec.discriminator == "" {
		return name, spec
	}
	value, _ := obj[spec.discriminator].(string)
	if variant, ok := spec.mapping[value]; ok {
		if root {
			w.p.Variant = value
		}
		return variant, schemaTable[variant]
	}
	if !root {
		w.deviate("unknown_variant", pointer+"/"+escapePointer(spec.discriminator))
		return name, spec
	}
	w.p.Unknown = true
	w.p.Variant = "invalid"
	if tokenPattern.MatchString(value) {
		w.p.Variant = value
	}
	return name, spec
}

func escapePointer(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func radiusProfile(value any) (map[string]any, bool) {
	config, _ := value.(map[string]any)
	id, _ := config[radiusProfileID].(string)
	if !uuidPattern.MatchString(id) {
		return nil, false
	}
	return map[string]any{radiusProfileID: id}, true
}

// value projects one property value according to its archived shape.
func (w *walker) value(prop propSpec, value any, path string) (any, bool) {
	if prop.array {
		items, ok := value.([]any)
		if !ok {
			w.deviate("type_mismatch", path)
			return nil, false
		}
		out := make([]any, 0, len(items))
		for i, item := range items {
			if projected, valid := w.single(prop.ref, item, path+"/"+strconv.Itoa(i)); valid {
				out = append(out, projected)
			}
		}
		return out, true
	}
	return w.single(prop.ref, value, path)
}

// single projects one non-array value: an object of schema ref, or a scalar.
// A ref without properties is an enum-like schema and accepts a scalar.
func (w *walker) single(ref string, value any, path string) (any, bool) {
	if m, ok := value.(map[string]any); ok && ref != "" {
		return w.object(ref, m, path, false), true
	}
	if isScalar(value) && (ref == "" || len(schemaTable[ref].props) == 0 && schemaTable[ref].discriminator == "") {
		return value, true
	}
	w.deviate("type_mismatch", path)
	return nil, false
}

func isScalar(v any) bool {
	switch v.(type) {
	case string, bool, json.Number:
		return true
	}
	return false
}
