package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// writeDoc models the archive paths and raw component schemas read by the write-root mode.
type writeDoc struct {
	Paths      map[string]map[string]operation `json:"paths"`
	Components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
}

// writeScope names the approved operations. Variants limits a request schema to the listed
// discriminator values; a schema without an entry keeps every archived variant.
type writeScope struct {
	operations []string
	variants   map[string][]string
}

// writeSchema is one request schema with its variants in discriminator value order.
type writeSchema struct {
	Name, Discriminator string
	Variants            []writeVariant
}

// writeVariant holds the resolved roots of one discriminator value, or of a schema without one.
type writeVariant struct {
	Value string
	Roots []writeRoot
}

// writeRoot records the archived rules the SDK checks for one top-level body property.
type writeRoot struct {
	Name, Kind                                                 string
	Required, UUID, Int32, UniqueItems                         bool
	Enum                                                       []string
	Minimum, Maximum, MinLength, MaxLength, MinItems, MaxItems *int64
	Items                                                      *writeItem
}

// writeItem records the element rules of an array root. Object elements are checked only for type.
type writeItem struct {
	Kind string
	UUID bool
	Enum []string
}

// approvedWriteScope is the 0002 section 4 allowlist. Network bodies use only the gateway variant.
func approvedWriteScope() writeScope {
	return writeScope{
		operations: []string{
			"createNetwork", "updateNetwork", "deleteNetwork",
			"createFirewallZone", "updateFirewallZone", "deleteFirewallZone",
			"createFirewallPolicy", "updateFirewallPolicy", "deleteFirewallPolicy",
			"updateFirewallPolicyOrdering", "updateDnsPolicy", "updateTrafficMatchingList",
		},
		variants: map[string][]string{"Create or update Network": {"GATEWAY"}},
	}
}

// generateWriteRoots checks the archive pin and emits the approved request-root table.
func generateWriteRoots(data []byte) ([]byte, error) {
	if fmt.Sprintf("%x", sha256.Sum256(data)) != pinnedSHA {
		return nil, errors.New("unexpected OpenAPI SHA-256")
	}
	var doc writeDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	schemas, err := parseWriteRoots(doc, approvedWriteScope())
	if err != nil {
		return nil, err
	}
	return emitWriteRoots(schemas)
}

// parseWriteRoots resolves each approved request schema without consulting the archive pin, so tests
// can feed it unsupported rules directly.
func parseWriteRoots(doc writeDoc, scope writeScope) ([]writeSchema, error) {
	byID := map[string]operation{}
	for _, methods := range doc.Paths {
		for _, op := range methods {
			byID[op.OperationID] = op
		}
	}
	used := map[string]bool{}
	for _, id := range scope.operations {
		op, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("approved operation %q is not archived", id)
		}
		if op.RequestBody == nil {
			continue
		}
		content, ok := op.RequestBody.Content["application/json"]
		if len(op.RequestBody.Content) != 1 || !ok || !strings.HasPrefix(content.Schema.Ref, schemaPrefix) {
			return nil, fmt.Errorf("unsupported request body in %s", id)
		}
		used[strings.TrimPrefix(content.Schema.Ref, schemaPrefix)] = true
	}
	for name := range scope.variants {
		if !used[name] {
			return nil, fmt.Errorf("variant selection for unused schema %q", name)
		}
	}
	var out []writeSchema
	for _, name := range slices.Sorted(maps.Keys(used)) {
		values, selected := scope.variants[name]
		schema, err := resolveWriteSchema(doc.Components.Schemas, name, values, selected)
		if err != nil {
			return nil, err
		}
		out = append(out, schema)
	}
	return out, nil
}

// discriminator is the OpenAPI discriminator object accepted on a request schema.
type discriminator struct {
	PropertyName string            `json:"propertyName"`
	Mapping      map[string]string `json:"mapping"`
}

// resolveWriteSchema selects each variant once and resolves inherited roots through allOf.
func resolveWriteSchema(schemas map[string]json.RawMessage, name string, values []string, selected bool) (
	writeSchema, error,
) {
	base, err := schemaObject(schemas, name)
	if err != nil {
		return writeSchema{}, err
	}
	out := writeSchema{Name: name}
	if base["discriminator"] == nil {
		if selected {
			return out, fmt.Errorf("variant selection for %q without a discriminator", name)
		}
		roots, rootErr := resolveRoots(schemas, name, name)
		out.Variants = []writeVariant{{Roots: roots}}
		return out, rootErr
	}
	var disc discriminator
	if err = strictDecode(base["discriminator"], &disc); err != nil || disc.PropertyName == "" {
		return out, fmt.Errorf("unsupported discriminator in %q", name)
	}
	out.Discriminator = disc.PropertyName
	if !selected {
		values = slices.Sorted(maps.Keys(disc.Mapping))
	}
	for _, value := range slices.Sorted(slices.Values(values)) {
		ref, ok := disc.Mapping[value]
		if !ok || !strings.HasPrefix(ref, schemaPrefix) {
			return out, fmt.Errorf("unsupported discriminator value %q in %q", value, name)
		}
		roots, rootErr := resolveRoots(schemas, strings.TrimPrefix(ref, schemaPrefix), name)
		if rootErr != nil {
			return out, rootErr
		}
		i, found := slices.BinarySearchFunc(roots, disc.PropertyName, func(r writeRoot, n string) int {
			return strings.Compare(r.Name, n)
		})
		if !found || roots[i].Kind != stringKind || roots[i].Enum != nil || !roots[i].Required {
			return out, fmt.Errorf("discriminator %q of %q is not a required plain string", disc.PropertyName, name)
		}
		out.Variants = append(out.Variants, writeVariant{Value: value, Roots: roots})
	}
	return out, nil
}

// merged collects inherited property definitions and required names.
type merged struct {
	props    map[string]json.RawMessage
	required map[string]bool
}

// resolveRoots merges one variant (or plain schema) and parses each top-level property.
func resolveRoots(schemas map[string]json.RawMessage, name, base string) ([]writeRoot, error) {
	m := merged{props: map[string]json.RawMessage{}, required: map[string]bool{}}
	schema, err := schemaObject(schemas, name)
	if err == nil {
		err = m.add(schemas, schema, name == base, base, []string{name})
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var roots []writeRoot
	for _, key := range slices.Sorted(maps.Keys(m.props)) {
		root, rootErr := parseRoot(schemas, key, m.props[key])
		if rootErr != nil {
			return nil, fmt.Errorf("%s root %q: %w", name, key, rootErr)
		}
		root.Required = m.required[key]
		delete(m.required, key)
		roots = append(roots, root)
	}
	if len(m.required) != 0 {
		return nil, fmt.Errorf("%s requires undeclared roots %v", name, slices.Sorted(maps.Keys(m.required)))
	}
	return roots, nil
}

// add merges one schema object. Only the request base may carry the discriminator, and a
// property inherited twice must have the same definition.
func (m merged) add(
	schemas map[string]json.RawMessage, schema map[string]json.RawMessage, isBase bool, base string, path []string,
) error {
	if schema["discriminator"] != nil && !isBase {
		return errors.New("nested discriminator")
	}
	var parts []json.RawMessage
	if err := optionalDecode(schema["allOf"], &parts); err != nil {
		return errors.New("unsupported allOf")
	}
	for _, part := range parts {
		if err := m.addPart(schemas, part, base, path); err != nil {
			return err
		}
	}
	return m.addOwn(schema)
}

// addPart merges one allOf entry: an inline object schema, or a bare local reference that is not
// already on the inheritance path.
func (m merged) addPart(schemas map[string]json.RawMessage, part json.RawMessage, base string, path []string) error {
	sub, err := objectSchema(part)
	if err != nil {
		return err
	}
	if sub[refKey] == nil {
		return m.add(schemas, sub, false, base, path)
	}
	if err = noRules(sub, refKey); err != nil {
		return err
	}
	name, err := refName(sub)
	if err != nil || slices.Contains(path, name) {
		return fmt.Errorf("unsupported allOf reference %q", name)
	}
	target, err := schemaObject(schemas, name)
	if err != nil {
		return err
	}
	return m.add(schemas, target, name == base, base, append(slices.Clone(path), name))
}

// addOwn merges the schema's own properties and required names.
func (m merged) addOwn(schema map[string]json.RawMessage) error {
	var props map[string]json.RawMessage
	var required []string
	if optionalDecode(schema["properties"], &props) != nil || optionalDecode(schema["required"], &required) != nil {
		return errors.New("unsupported properties or required list")
	}
	for key, value := range props {
		var compact bytes.Buffer
		if err := json.Compact(&compact, value); err != nil {
			return err
		}
		if previous, ok := m.props[key]; ok && !bytes.Equal(previous, compact.Bytes()) {
			return fmt.Errorf("conflicting definitions of root %q", key)
		}
		m.props[key] = compact.Bytes()
	}
	for _, key := range required {
		m.required[key] = true
	}
	return nil
}

// Keyword and type names shared by the parser.
const (
	refKey     = "$ref"
	typeKey    = "type"
	stringKind = "string"
)

// schemaKeys are the object-schema keywords this generator understands. Annotations are ignored.
func schemaKeys() []string {
	return append([]string{refKey, "allOf", "discriminator", "properties", "required", typeKey}, annotationKeys()...)
}

// rootKeys are the property keywords this generator understands. Anything else is refused.
func rootKeys() []string {
	return append([]string{
		refKey, "enum", "format", "items", "maxItems", "maxLength", "maximum", "minItems", "minLength", "minimum",
		typeKey, "uniqueItems",
	}, annotationKeys()...)
}

// annotationKeys never constrain a value, so they may accompany any keyword.
func annotationKeys() []string { return []string{"description", "example", "examples", "title"} }

// schemaObject decodes a named component schema and refuses an alias or a non-object schema.
func schemaObject(schemas map[string]json.RawMessage, name string) (map[string]json.RawMessage, error) {
	raw, ok := schemas[name]
	if !ok {
		return nil, fmt.Errorf("missing schema %q", name)
	}
	schema, err := objectSchema(raw)
	if err == nil && schema[refKey] != nil {
		err = errors.New("alias schema")
	}
	if err != nil {
		return nil, fmt.Errorf("schema %q: %w", name, err)
	}
	return schema, nil
}

// objectSchema decodes an object schema whose type, when present, is object.
func objectSchema(raw json.RawMessage) (map[string]json.RawMessage, error) {
	schema, err := rawObject(raw, schemaKeys())
	if err == nil && schema[typeKey] != nil && string(schema[typeKey]) != `"object"` {
		err = errors.New("schema type is not object")
	}
	return schema, err
}

// rawObject decodes one JSON object and refuses any keyword outside allowed.
func rawObject(raw json.RawMessage, allowed []string) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return nil, errors.New("not an object")
	}
	for key := range object {
		if !slices.Contains(allowed, key) {
			return nil, fmt.Errorf("unsupported rule %q", key)
		}
	}
	return object, nil
}

// parseRoot converts one property definition into generated rules.
func parseRoot(schemas map[string]json.RawMessage, name string, raw json.RawMessage) (writeRoot, error) {
	prop, err := rawObject(raw, rootKeys())
	if err != nil {
		return writeRoot{}, err
	}
	root := writeRoot{Name: name}
	if prop[refKey] != nil {
		root.Kind, err = refKind(schemas, prop)
		return root, err
	}
	if err = strictDecode(prop[typeKey], &root.Kind); err != nil {
		return root, errors.New("missing or non-scalar type")
	}
	switch root.Kind {
	case stringKind:
		err = stringRules(&root, prop)
	case "integer":
		err = integerRules(&root, prop)
	case "array":
		err = arrayRules(schemas, &root, prop)
	case "boolean", "object":
		err = noRules(prop, typeKey)
	default:
		err = fmt.Errorf("unsupported type %q", root.Kind)
	}
	return root, err
}

// refKind accepts a reference whose target is an object schema and whose siblings are annotations.
// Nested rules of the target are left to the console; only the object type is checked.
func refKind(schemas map[string]json.RawMessage, prop map[string]json.RawMessage) (string, error) {
	if err := noRules(prop, refKey); err != nil {
		return "", err
	}
	name, err := refName(prop)
	if err != nil {
		return "", err
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(schemas[name], &object) != nil || object == nil {
		return "", fmt.Errorf("reference %q is not an object schema", name)
	}
	typed := object[typeKey] != nil
	shaped := object["discriminator"] != nil || object["properties"] != nil || object["required"] != nil ||
		object["allOf"] != nil
	if typed && string(object[typeKey]) != `"object"` || !typed && !shaped {
		return "", fmt.Errorf("reference %q is not an object schema", name)
	}
	return "object", nil
}

// refName extracts a local component reference.
func refName(object map[string]json.RawMessage) (string, error) {
	var ref string
	if err := strictDecode(object[refKey], &ref); err != nil || !strings.HasPrefix(ref, schemaPrefix) {
		return "", fmt.Errorf("unsupported reference %s", object[refKey])
	}
	return strings.TrimPrefix(ref, schemaPrefix), nil
}

// stringRules reads uuid format, enum, and length bounds.
func stringRules(root *writeRoot, prop map[string]json.RawMessage) error {
	if err := noRules(prop, typeKey, "format", "enum", "minLength", "maxLength"); err != nil {
		return err
	}
	var err error
	if root.UUID, err = formatIs(prop, "uuid"); err != nil {
		return err
	}
	if err = optionalDecode(prop["enum"], &root.Enum); err != nil || prop["enum"] != nil && len(root.Enum) == 0 {
		return errors.New("unsupported enum")
	}
	if err = bound(prop["minLength"], &root.MinLength); err != nil {
		return err
	}
	return bound(prop["maxLength"], &root.MaxLength)
}

// integerRules reads the int32 format and integral numeric bounds.
func integerRules(root *writeRoot, prop map[string]json.RawMessage) error {
	if err := noRules(prop, typeKey, "format", "minimum", "maximum"); err != nil {
		return err
	}
	var err error
	if root.Int32, err = formatIs(prop, "int32"); err != nil {
		return err
	}
	if err = bound(prop["minimum"], &root.Minimum); err != nil {
		return err
	}
	return bound(prop["maximum"], &root.Maximum)
}

// arrayRules reads item rules, item-count bounds, and uniqueness of scalar items.
func arrayRules(schemas map[string]json.RawMessage, root *writeRoot, prop map[string]json.RawMessage) error {
	if err := noRules(prop, typeKey, "items", "minItems", "maxItems", "uniqueItems"); err != nil {
		return err
	}
	if prop["items"] == nil {
		return errors.New("array without items")
	}
	item, err := parseItem(schemas, prop["items"])
	if err != nil {
		return err
	}
	root.Items = &item
	if err = bound(prop["minItems"], &root.MinItems); err != nil {
		return err
	}
	if err = bound(prop["maxItems"], &root.MaxItems); err != nil {
		return err
	}
	if err = optionalDecode(prop["uniqueItems"], &root.UniqueItems); err != nil {
		return errors.New("unsupported uniqueItems")
	}
	if root.UniqueItems && item.Kind != stringKind {
		return errors.New("uniqueItems on non-scalar items")
	}
	return nil
}

// parseItem accepts an object reference or a string item with uuid format or enum.
func parseItem(schemas map[string]json.RawMessage, raw json.RawMessage) (writeItem, error) {
	object, err := rawObject(raw, append([]string{refKey, typeKey, "format", "enum"}, annotationKeys()...))
	if err != nil {
		return writeItem{}, fmt.Errorf("items: %w", err)
	}
	if object[refKey] != nil {
		kind, refErr := refKind(schemas, object)
		return writeItem{Kind: kind}, refErr
	}
	item := writeItem{}
	if err = strictDecode(object[typeKey], &item.Kind); err != nil || item.Kind != stringKind {
		return item, errors.New("unsupported item type")
	}
	if item.UUID, err = formatIs(object, "uuid"); err != nil {
		return item, err
	}
	if err = optionalDecode(object["enum"], &item.Enum); err != nil || object["enum"] != nil && len(item.Enum) == 0 {
		return item, errors.New("unsupported item enum")
	}
	return item, nil
}

// noRules refuses any keyword outside the allowed set and the annotations.
func noRules(object map[string]json.RawMessage, allowed ...string) error {
	for key := range object {
		if !slices.Contains(allowed, key) && !slices.Contains(annotationKeys(), key) {
			return fmt.Errorf("unsupported rule %q", key)
		}
	}
	return nil
}

// formatIs reports whether format equals the one supported value, and refuses any other format.
func formatIs(object map[string]json.RawMessage, supported string) (bool, error) {
	if object["format"] == nil {
		return false, nil
	}
	var value string
	if err := strictDecode(object["format"], &value); err != nil || value != supported {
		return false, fmt.Errorf("unsupported format %s", object["format"])
	}
	return true, nil
}

// bound stores an optional integral bound in target and leaves target nil when the bound is absent.
// Fractional or exponent forms are refused.
func bound(raw json.RawMessage, target **int64) error {
	if raw == nil {
		return nil
	}
	value, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return fmt.Errorf("non-integral bound %s", raw)
	}
	*target = &value
	return nil
}

// strictDecode decodes a required value of the exact Go type.
func strictDecode(raw json.RawMessage, target any) error {
	if raw == nil {
		return errors.New("missing value")
	}
	return json.Unmarshal(raw, target)
}

// optionalDecode decodes a value when present, leaving target unchanged when absent.
func optionalDecode(raw json.RawMessage, target any) error {
	if raw == nil {
		return nil
	}
	return json.Unmarshal(raw, target)
}

// emitWriteRoots renders the resolved table as gofmt-formatted Go source for package unifi.
func emitWriteRoots(schemas []writeSchema) ([]byte, error) {
	var out bytes.Buffer
	fmt.Fprintf(&out, "// Code generated by catalog-gen -mode writeroots from UniFi Network %s, SHA-256 %s. "+
		"DO NOT EDIT.\n\npackage unifi\n\n", version, pinnedSHA)
	out.WriteString("// writeSchemas holds the approved request roots, inherited through allOf and selected by " +
		"discriminator.\nvar writeSchemas = [...]writeSchema{\n")
	for _, schema := range schemas {
		fmt.Fprintf(
			&out,
			"{name: %q, discriminator: %q, variants: []writeVariant{\n",
			schema.Name,
			schema.Discriminator,
		)
		for _, variant := range schema.Variants {
			fmt.Fprintf(&out, "{value: %q, roots: []writeRoot{\n", variant.Value)
			for _, root := range variant.Roots {
				emitRoot(&out, root)
			}
			out.WriteString("}},\n")
		}
		out.WriteString("}},\n")
	}
	out.WriteString("}\n")
	return format.Source(out.Bytes())
}

// emitRoot writes only the rules a root declares, so absent bounds stay nil.
func emitRoot(out *bytes.Buffer, root writeRoot) {
	fmt.Fprintf(out, "{name: %q, kind: %s", root.Name, kindIdent(root.Kind))
	for _, flag := range []struct {
		name string
		set  bool
	}{{"required", root.Required}, {"uuid", root.UUID}, {"int32Format", root.Int32}, {"uniqueItems", root.UniqueItems}} {
		if flag.set {
			fmt.Fprintf(out, ", %s: true", flag.name)
		}
	}
	if root.Enum != nil {
		fmt.Fprintf(out, ", enum: %s", stringList(root.Enum))
	}
	for _, b := range []struct {
		name  string
		value *int64
	}{
		{"minimum", root.Minimum}, {"maximum", root.Maximum}, {"minLength", root.MinLength},
		{"maxLength", root.MaxLength}, {"minItems", root.MinItems}, {"maxItems", root.MaxItems},
	} {
		if b.value != nil {
			fmt.Fprintf(out, ", %s: new(int64(%d))", b.name, *b.value)
		}
	}
	if root.Items != nil {
		fmt.Fprintf(out, ", items: &writeItem{kind: %s", kindIdent(root.Items.Kind))
		if root.Items.UUID {
			out.WriteString(", uuid: true")
		}
		if root.Items.Enum != nil {
			fmt.Fprintf(out, ", enum: %s", stringList(root.Items.Enum))
		}
		out.WriteString("}")
	}
	out.WriteString("},\n")
}

// kindIdent names the package unifi constant for an archived JSON type.
func kindIdent(kind string) string { return "json" + strings.ToUpper(kind[:1]) + kind[1:] }

func stringList(values []string) string {
	quoted := make([]string, len(values))
	for i, value := range values {
		quoted[i] = strconv.Quote(value)
	}
	return "[]string{" + strings.Join(quoted, ", ") + "}"
}
