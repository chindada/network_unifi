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
	pointerEsc   = strings.NewReplacer("~", "~0", "/", "~1")
	rootSet      = func() map[string]bool {
		set := make(map[string]bool, len(projectionRoots))
		for _, name := range projectionRoots {
			set[name] = true
		}
		return set
	}()
	// addressingSchemas own the fields that Addressing represents; Fields omits them so
	// an invalid prefix string can never be persisted verbatim.
	addressingSchemas = map[string]bool{
		"Gateway Managed IPv4 Configuration": true, "Switch Managed IPv4 Configuration": true,
		"Network IPv6 Configuration": true, "IPv6 Static Configuration": true,
		"Prefix delegation IPv6 Configuration": true,
	}
	addressingKeys = map[string]bool{"hostIpAddress": true, "prefixLength": true, "additionalHostIpSubnets": true}
)

// ProjectedSchemas lists the schema names that Project accepts, sorted.
func ProjectedSchemas() []string { return append([]string(nil), projectionRoots...) }

// Project decodes body as schemaName and returns its allowlisted projection.
// It returns ok=false without error when schemaName has no projection.
// Example: Project("Site overview", []byte(`{"id":"…","name":"Default"}`)).
func Project(schemaName string, body json.RawMessage) (Projection, bool, error) {
	if !rootSet[schemaName] {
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
	if schemaName == "Network details" && !p.Unknown {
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
	spec := schemaTable[name]
	if spec.discriminator != "" {
		value, _ := obj[spec.discriminator].(string)
		if variant, ok := spec.mapping[value]; ok {
			if root {
				w.p.Variant = value
			}
			name, spec = variant, schemaTable[variant]
		} else if root {
			w.p.Unknown = true
			w.p.Variant = "invalid"
			if tokenPattern.MatchString(value) {
				w.p.Variant = value
			}
		} else {
			w.deviate("unknown_variant", pointer+"/"+pointerEsc.Replace(spec.discriminator))
		}
	}
	for _, key := range spec.required {
		if value, ok := obj[key]; !ok || value == nil {
			w.deviate("missing_required", pointer+"/"+pointerEsc.Replace(key))
		}
	}
	out := map[string]any{}
	for key, value := range obj {
		path := pointer + "/" + pointerEsc.Replace(key)
		prop, known := spec.props[key]
		switch {
		case !known:
			w.p.UnknownFields = append(w.p.UnknownFields, path)
		case value == nil, addressingSchemas[name] && addressingKeys[key]:
			// JSON null equals absence because the archive declares no nullable fields.
		case key == "passphrase":
			text, _ := value.(string)
			out[key] = map[string]any{"redacted": true, "present": text != ""}
		case key == "saeConfiguration":
			out[key] = map[string]any{"present": true}
		case key == "radiusConfiguration":
			if m, ok := value.(map[string]any); ok {
				if id, ok := m["profileId"].(string); ok && uuidPattern.MatchString(id) {
					out[key] = map[string]any{"profileId": id}
				}
			}
		default:
			if projected, ok := w.value(prop, value, path); ok {
				out[key] = projected
			}
		}
	}
	return out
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
			if projected, ok := w.single(prop.ref, item, path+"/"+strconv.Itoa(i)); ok {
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
