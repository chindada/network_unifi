package catalog_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/catalog"
)

const archive = "../docs/unifi-network-api/v11.0.104/openapi.json"
const expectedSHA = "a2056d4d6f30f7512dd434c2f6a2a7e3e6a59ac3611a2dc950ddeab5d933fcda"

// archiveCoverage records counts independently derived from the archived operations.
type archiveCoverage struct {
	bodies, bodyless, paged, filtered, created int
}

func TestCatalogMatchesArchive(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != expectedSHA {
		t.Fatalf("archive SHA-256 = %s", got)
	}
	if catalog.SpecSHA256 != expectedSHA || catalog.SpecVersion != "11.0.104" {
		t.Fatalf("unexpected catalog identity: %s, %s", catalog.SpecSHA256, catalog.SpecVersion)
	}
	var doc map[string]any
	if decodeErr := json.Unmarshal(data, &doc); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	paths := doc["paths"].(map[string]any)
	if len(paths) != 44 {
		t.Fatalf("paths = %d", len(paths))
	}

	coverage := archiveCoverage{}
	counts := map[string]int{}
	seen := map[string]bool{}
	placeholder := regexp.MustCompile(`\{([^}]+)\}`)
	for path, verbs := range paths {
		for verb, raw := range verbs.(map[string]any) {
			source := raw.(map[string]any)
			id := source["operationId"].(string)
			method := strings.ToUpper(verb)
			if seen[id] {
				t.Fatalf("duplicate %s", id)
			}
			seen[id] = true
			counts[method]++
			op, present := catalog.Lookup(id)
			if !present || op.ID != id || op.Method != method || op.PathTemplate != path ||
				op.Tag != source["tags"].([]any)[0] || op.Write != (verb != "get") {
				t.Fatalf("%s catalog identity = %+v", id, op)
			}
			checkParameters(t, op, source, placeholder)
			checkRequestBody(t, op, source, &coverage)
			checkResponses(t, op, source, &coverage)
			checkPaging(t, op, &coverage)
		}
	}
	checkCoverage(t, seen, counts, coverage)
}

// checkParameters validates parameter types and bounds against the OpenAPI operation.
func checkParameters(t *testing.T, op catalog.Operation, source map[string]any, placeholder *regexp.Regexp) {
	t.Helper()
	id, path := op.ID, op.PathTemplate
	pathKinds := map[string]catalog.ParamKind{}
	query := map[string]catalog.Parameter{}
	params, _ := source["parameters"].([]any)
	for _, rawParam := range params {
		raw := rawParam.(map[string]any)
		name := raw["name"].(string)
		schema := raw["schema"].(map[string]any)
		kind := map[any]catalog.ParamKind{"integer": catalog.Int32, "boolean": catalog.Bool, nil: catalog.String, "string": catalog.String}[schema["type"]]
		if schema["format"] == "uuid" {
			kind = catalog.UUID
		}
		if raw["in"] == "path" {
			pathKinds[name] = kind
			continue
		}
		p := expectedQuery(name, kind, raw, schema)
		query[name] = p
	}
	if len(pathKinds) != len(op.PathParams) || len(query) != len(op.QueryParams) {
		t.Fatalf("%s parameter count", id)
	}
	for i, match := range placeholder.FindAllStringSubmatch(path, -1) {
		p := op.PathParams[i]
		if p.Name != match[1] || p.Kind != pathKinds[p.Name] || !p.Required {
			t.Fatalf("%s path parameter %+v", id, p)
		}
	}
	for _, p := range op.QueryParams {
		if !reflect.DeepEqual(p, query[p.Name]) {
			t.Fatalf("%s query %s differs", id, p.Name)
		}
		delete(query, p.Name)
	}
	if len(query) != 0 {
		t.Fatalf("%s duplicate query", id)
	}
}

// expectedQuery maps the source type, reference and limits to a query parameter.
func expectedQuery(name string, kind catalog.ParamKind, raw, schema map[string]any) catalog.Parameter {
	p := catalog.Parameter{Name: name, Kind: kind, Required: raw["required"] == true}
	if ref, ok := schema["$ref"].(string); ok {
		p.DeclaredSchema = ref
	}
	if value, ok := schema["default"]; ok {
		s := fmt.Sprint(value)
		p.Default = &s
	}
	if value, ok := schema["minimum"].(float64); ok {
		n := int64(value)
		p.Min = &n
	}
	if value, ok := schema["maximum"].(float64); ok {
		n := int64(value)
		p.Max = &n
	}
	return p
}

// checkRequestBody verifies the archived request body and media type.
func checkRequestBody(t *testing.T, op catalog.Operation, source map[string]any, coverage *archiveCoverage) {
	t.Helper()
	id := op.ID
	if raw, ok := source["requestBody"].(map[string]any); ok {
		coverage.bodies++
		for media, body := range raw["content"].(map[string]any) {
			want := catalog.Body{MediaType: media, Required: raw["required"] == true, Schema: refName(body)}
			if op.Body == nil || *op.Body != want {
				t.Fatalf("%s request body differs", id)
			}
		}
	} else if op.Body != nil {
		t.Fatalf("%s unexpected request body", id)
	}
}

// checkResponses verifies success codes, body presence and response schemas.
func checkResponses(t *testing.T, op catalog.Operation, source map[string]any, coverage *archiveCoverage) {
	t.Helper()
	id := op.ID
	for key, raw := range source["responses"].(map[string]any) {
		status, _ := strconv.Atoi(key)
		resp, _ := raw.(map[string]any)["content"].(map[string]any)
		if status == 201 {
			coverage.created++
		}
		if resp == nil {
			coverage.bodyless++
		}
		schema := ""
		if resp != nil {
			schema = refName(resp["application/json"])
		}
		if op.SuccessStatus != status || op.SuccessBody != (resp != nil) || op.ResponseSchema != schema {
			t.Fatalf("%s success differs", id)
		}
	}
}

// checkPaging verifies the projected paging contract for one operation.
func checkPaging(t *testing.T, op catalog.Operation, coverage *archiveCoverage) {
	t.Helper()
	id := op.ID
	var limit, maxLimit int
	var hasFilter bool
	for _, p := range op.QueryParams {
		switch p.Name {
		case "limit":
			limit, _ = strconv.Atoi(*p.Default)
			maxLimit = int(*p.Max)
		case "filter":
			hasFilter = true
			coverage.filtered++
		}
	}
	if limit != 0 {
		coverage.paged++
		if op.Paging == nil ||
			*op.Paging != (catalog.Paging{DefaultLimit: limit, MaxLimit: maxLimit, Filterable: hasFilter}) {
			t.Fatalf("%s paging differs", id)
		}
	} else if op.Paging != nil {
		t.Fatalf("%s unexpectedly paged", id)
	}
}

// checkCoverage validates totals, ordering and the port-action path exception.
func checkCoverage(t *testing.T, seen map[string]bool, counts map[string]int, coverage archiveCoverage) {
	t.Helper()
	ops := catalog.All()
	if len(ops) != 73 || len(seen) != 73 ||
		!reflect.DeepEqual(counts, map[string]int{"GET": 41, "POST": 12, "PUT": 9, "PATCH": 1, "DELETE": 10}) ||
		coverage.bodies != 22 ||
		coverage.bodyless != 10 ||
		coverage.paged != 23 ||
		coverage.filtered != 23 ||
		coverage.created != 8 {
		t.Fatalf(
			"incorrect catalog coverage: %v %d %d %d %d %d",
			counts,
			coverage.bodies,
			coverage.bodyless,
			coverage.paged,
			coverage.filtered,
			coverage.created,
		)
	}
	for i, op := range ops {
		if !seen[op.ID] || i > 0 && ops[i-1].ID >= op.ID {
			t.Fatalf("unexpected catalog row: %s", op.ID)
		}
	}
	op, _ := catalog.Lookup("executePortAction")
	var order []string
	for _, p := range op.PathParams {
		order = append(order, p.Name)
	}
	if !slices.Equal(order, []string{"siteId", "deviceId", "portIdx"}) {
		t.Fatalf("port action order %v", order)
	}
}

func refName(body any) string {
	return strings.TrimPrefix(
		body.(map[string]any)["schema"].(map[string]any)["$ref"].(string),
		"#/components/schemas/",
	)
}

func TestGenerateDeterministic(t *testing.T) {
	t.Parallel()

	run := func() []byte {
		t.Helper()
		cmd := exec.Command("go", "run", "../internal/catalog-gen", "-spec", archive, "-out", "-")
		got, err := cmd.Output()
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		return got
	}
	checkedIn, err := os.ReadFile("operations_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	first, second := run(), run()
	if !bytes.Equal(first, second) || !bytes.Equal(first, checkedIn) {
		t.Fatal("catalog regeneration changed bytes")
	}
}
