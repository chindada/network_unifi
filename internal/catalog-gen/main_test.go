package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

const archivePath = "../../docs/unifi-network-api/v11.0.104/openapi.json"

// syntheticDoc wraps component schemas in one approved PUT whose body references Base.
func syntheticDoc(t *testing.T, schemas string) writeDoc {
	t.Helper()
	text := `{"paths":{"/v1/x":{"put":{"operationId":"putX","requestBody":{"required":true,"content":` +
		`{"application/json":{"schema":{"$ref":"#/components/schemas/Base"}}}}}}},` +
		`"components":{"schemas":` + schemas + `}}`
	var doc writeDoc
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("synthetic document: %v", err)
	}
	return doc
}

func TestWriteRootParserRejectsUnsupportedRules(t *testing.T) {
	t.Parallel()

	root := func(property string) string {
		return `{"Base":{"type":"object","properties":{"a":` + property + `}}}`
	}
	variantBase := `"Base":{"type":"object","discriminator":{"propertyName":"k","mapping":{"V":` +
		`"#/components/schemas/V"}},"properties":{"k":{"type":"string"},"a":{"type":"string"}}}`
	cases := map[string]struct {
		schemas  string
		variants map[string][]string
		ops      []string
	}{
		"root pattern":            {schemas: root(`{"type":"string","pattern":"^x$"}`)},
		"root type list":          {schemas: root(`{"type":["string","null"]}`)},
		"root nullable":           {schemas: root(`{"type":"string","nullable":true}`)},
		"root default":            {schemas: root(`{"type":"string","default":"x"}`)},
		"root const":              {schemas: root(`{"type":"string","const":"x"}`)},
		"root exclusive minimum":  {schemas: root(`{"type":"integer","exclusiveMinimum":1}`)},
		"root multipleOf":         {schemas: root(`{"type":"integer","multipleOf":2}`)},
		"root unsupported format": {schemas: root(`{"type":"string","format":"email"}`)},
		"uuid on integer":         {schemas: root(`{"type":"integer","format":"uuid"}`)},
		"enum on integer":         {schemas: root(`{"type":"integer","enum":[1,2]}`)},
		"minimum on string":       {schemas: root(`{"type":"string","minimum":1}`)},
		"minLength on integer":    {schemas: root(`{"type":"integer","minLength":1}`)},
		"fractional bound":        {schemas: root(`{"type":"integer","maximum":1.5}`)},
		"items on string":         {schemas: root(`{"type":"string","items":{"type":"string"}}`)},
		"array without items":     {schemas: root(`{"type":"array"}`)},
		"unique object items": {
			schemas: `{"Base":{"type":"object","properties":{"a":{"type":"array","uniqueItems":true,"items":{"$ref":"#/components/schemas/O"}}}},"O":{"type":"object"}}`,
		},
		"inline object items":      {schemas: root(`{"type":"array","items":{"type":"object"}}`)},
		"items with pattern":       {schemas: root(`{"type":"array","items":{"type":"string","pattern":"x"}}`)},
		"root without type or ref": {schemas: root(`{"description":"untyped"}`)},
		"ref with sibling rule": {
			schemas: `{"Base":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/O","minLength":1}}},"O":{"type":"object"}}`,
		},
		"ref to string schema": {
			schemas: `{"Base":{"type":"object","properties":{"a":{"$ref":"#/components/schemas/S"}}},"S":{"type":"string"}}`,
		},
		"ref to missing schema": {schemas: root(`{"$ref":"#/components/schemas/Missing"}`)},
		"schema additionalProps": {
			schemas: `{"Base":{"type":"object","additionalProperties":false,"properties":{}}}`,
		},
		"schema oneOf":      {schemas: `{"Base":{"type":"object","oneOf":[{"type":"object"}]}}`},
		"schema not object": {schemas: `{"Base":{"type":"string"}}`},
		"undeclared required root": {
			schemas: `{"Base":{"type":"object","required":["b"],"properties":{"a":{"type":"string"}}}}`,
		},
		"external discriminator ref": {
			schemas: `{` + strings.Replace(variantBase, `"#/components/schemas/V"`, `"other.json#/V"`, 1) + `}`,
		},
		"nested variant discriminator": {
			schemas: `{` + variantBase + `,"V":{"allOf":[{"$ref":"#/components/schemas/Base"}],` +
				`"discriminator":{"propertyName":"z","mapping":{}}}}`,
		},
		"conflicting inherited root": {
			schemas: `{` + variantBase + `,"V":{"allOf":[{"$ref":"#/components/schemas/Base"},` +
				`{"type":"object","properties":{"a":{"type":"integer"}}}]}}`,
		},
		"discriminator not a root": {
			schemas: `{"Base":{"type":"object","discriminator":{"propertyName":"k","mapping":{"V":` +
				`"#/components/schemas/V"}},"properties":{}},"V":{"allOf":[{"$ref":"#/components/schemas/Base"}]}}`,
		},
		"discriminator with enum": {schemas: `{` + strings.Replace(variantBase, `"k":{"type":"string"}`,
			`"k":{"type":"string","enum":["V"]}`, 1) + `,"V":{"allOf":[{"$ref":"#/components/schemas/Base"}]}}`},
		"unknown selected variant": {
			schemas:  `{` + variantBase + `,"V":{"allOf":[{"$ref":"#/components/schemas/Base"}]}}`,
			variants: map[string][]string{"Base": {"W"}},
		},
		"selection without discriminator": {
			schemas:  root(`{"type":"string"}`),
			variants: map[string][]string{"Base": {"V"}},
		},
		"selection for unused schema": {
			schemas:  root(`{"type":"string"}`),
			variants: map[string][]string{"Other": {"V"}},
		},
		"missing approved operation": {schemas: root(`{"type":"string"}`), ops: []string{"putX", "postY"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ops := tc.ops
			if ops == nil {
				ops = []string{"putX"}
			}
			got, err := parseWriteRoots(syntheticDoc(t, tc.schemas), writeScope{operations: ops, variants: tc.variants})
			if err == nil {
				t.Fatalf("parseWriteRoots accepted unsupported input: %+v", got)
			}
		})
	}
}

func TestWriteRootParserResolvesVariants(t *testing.T) {
	t.Parallel()

	schemas := `{
"Base":{"type":"object","discriminator":{"propertyName":"kind","mapping":{
  "ONE":"#/components/schemas/One","TWO":"#/components/schemas/Two"}},
  "required":["kind","name"],"description":"base",
  "properties":{"kind":{"type":"string"},"name":{"type":"string","minLength":1,"maxLength":5,"description":"d"}}},
"One":{"required":["count"],"allOf":[{"$ref":"#/components/schemas/Base"},{"type":"object","properties":{
  "count":{"type":"integer","format":"int32","minimum":0,"maximum":9,"example":3},
  "ids":{"type":"array","minItems":0,"items":{"type":"string","format":"uuid","example":"x"}},
  "cfg":{"$ref":"#/components/schemas/Obj"},
  "mode":{"type":"string","enum":["A","B"]}}}]},
"Two":{"allOf":[{"$ref":"#/components/schemas/Base"},{"type":"object","properties":{
  "tags":{"type":"array","items":{"type":"string","enum":["X","Y"]},"uniqueItems":true,"maxItems":2},
  "list":{"type":"array","items":{"$ref":"#/components/schemas/Obj"}}}}]},
"Obj":{"discriminator":{"propertyName":"t","mapping":{}},"required":["t"]}}`
	doc := syntheticDoc(t, schemas)

	one := writeVariant{Value: "ONE", Roots: []writeRoot{
		{Name: "cfg", Kind: "object"},
		{Name: "count", Kind: "integer", Required: true, Int32: true, Minimum: new(int64(0)), Maximum: new(int64(9))},
		{Name: "ids", Kind: "array", MinItems: new(int64(0)), Items: &writeItem{Kind: "string", UUID: true}},
		{Name: "kind", Kind: "string", Required: true},
		{Name: "mode", Kind: "string", Enum: []string{"A", "B"}},
		{Name: "name", Kind: "string", Required: true, MinLength: new(int64(1)), MaxLength: new(int64(5))},
	}}
	two := writeVariant{Value: "TWO", Roots: []writeRoot{
		{Name: "kind", Kind: "string", Required: true},
		{Name: "list", Kind: "array", Items: &writeItem{Kind: "object"}},
		{Name: "name", Kind: "string", Required: true, MinLength: new(int64(1)), MaxLength: new(int64(5))},
		{
			Name: "tags", Kind: "array", UniqueItems: true, MaxItems: new(int64(2)),
			Items: &writeItem{Kind: "string", Enum: []string{"X", "Y"}},
		},
	}}

	for name, tc := range map[string]struct {
		variants map[string][]string
		want     []writeVariant
	}{
		"selected variant only": {variants: map[string][]string{"Base": {"ONE"}}, want: []writeVariant{one}},
		"all variants sorted":   {want: []writeVariant{one, two}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := parseWriteRoots(doc, writeScope{operations: []string{"putX"}, variants: tc.variants})
			if err != nil {
				t.Fatal(err)
			}
			want := []writeSchema{{Name: "Base", Discriminator: "kind", Variants: tc.want}}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("resolved roots\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestWriteRootParserSkipsBodylessOperations(t *testing.T) {
	t.Parallel()

	text := `{"paths":{"/v1/x":{"delete":{"operationId":"deleteX"}}},"components":{"schemas":{}}}`
	var doc writeDoc
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	got, err := parseWriteRoots(doc, writeScope{operations: []string{"deleteX"}})
	if err != nil || len(got) != 0 {
		t.Fatalf("bodyless operation: %+v, %v", got, err)
	}
}

func TestGenerateWriteRootsMatchesCheckedIn(t *testing.T) {
	t.Parallel()

	archive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	first, err := generateWriteRoots(archive)
	if err != nil {
		t.Fatal(err)
	}
	second, err := generateWriteRoots(archive)
	if err != nil {
		t.Fatal(err)
	}
	checkedIn, err := os.ReadFile("../../unifi/writeroots_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) || !bytes.Equal(first, checkedIn) {
		t.Fatal("write-root regeneration changed bytes")
	}
}

func TestGenerateWriteRootsRequiresPinnedArchive(t *testing.T) {
	t.Parallel()

	archive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(bytes.Clone(archive), '\n')
	if _, err = generateWriteRoots(changed); err == nil {
		t.Fatal("generateWriteRoots accepted an unpinned archive")
	}
}

func TestCatalogEmissionUnchanged(t *testing.T) {
	t.Parallel()

	archive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := generate(archive)
	if err != nil {
		t.Fatal(err)
	}
	checkedIn, err := os.ReadFile("../../catalog/operations_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, checkedIn) {
		t.Fatal("catalog emission changed bytes")
	}
}
