package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/format"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const archivePath = "../../docs/unifi-network-api/v11.0.104/openapi.json"

// referenceOperations are the optional --reference-data lists from spec Section 13 step 12.
var referenceOperations = []string{"getCountries", "getDpiApplicationCategories", "getDpiApplications"}

// specAdapterOperations is the Section 9 list of 30 typed baseline GET operations,
// copied from the accepted spec so the production list is checked independently.
var specAdapterOperations = []string{
	"getInfo", "getSiteOverviewPage", "getNetworksOverviewPage", "getNetworkDetails",
	"getNetworkReferences", "getWansOverviewPage", "getAdoptedDeviceOverviewPage",
	"getAdoptedDeviceDetails", "getAdoptedDeviceLatestStatistics", "getPendingDevicePage",
	"getConnectedClientOverviewPage", "getWifiBroadcastPage", "getWifiBroadcastDetails",
	"getFirewallZones", "getFirewallPolicies", "getFirewallPolicyOrdering", "getAclRulePage",
	"getAclRuleOrdering", "getDnsPolicyPage", "getTrafficMatchingLists", "getSwitchStackPage",
	"getSwitchStack", "getMcLagDomainPage", "getMcLagDomain", "getLagPage", "getLag",
	"getVpnServerPage", "getSiteToSiteVpnTunnelPage", "getRadiusProfileOverviewPage", "getDeviceTagPage",
}

// archiveDoc decodes the pinned OpenAPI document with a plain map parser.
func archiveDoc(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func refName(v any) string {
	m, _ := v.(map[string]any)
	ref, _ := m["$ref"].(string)
	return ref[strings.LastIndex(ref, "/")+1:]
}

// archiveGETs returns operationId -> GET operation object for every archived GET.
func archiveGETs(doc map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, item := range doc["paths"].(map[string]any) {
		if op, ok := item.(map[string]any)["get"].(map[string]any); ok {
			out[op["operationId"].(string)] = op
		}
	}
	return out
}

// responseSchemaName follows the 200 response and, for envelopes, the data item schema.
func responseSchemaName(schemas, op map[string]any) (envelope, item string) {
	resp := op["responses"].(map[string]any)["200"].(map[string]any)
	envelope = refName(resp["content"].(map[string]any)["application/json"].(map[string]any)["schema"])
	props, _ := schemas[envelope].(map[string]any)["properties"].(map[string]any)
	if data, ok := props["data"].(map[string]any); ok {
		return envelope, refName(data["items"])
	}
	return envelope, ""
}

// deriveSchemas independently rebuilds the reachable schema table from the archive.
func deriveSchemas(doc map[string]any, roots []string) map[string]schemaSpec {
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	out := map[string]schemaSpec{}
	stack := append([]string(nil), roots...)
	for len(stack) > 0 {
		name := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, done := out[name]; done {
			continue
		}
		raw := schemas[name].(map[string]any)
		spec := schemaSpec{props: map[string]propSpec{}}
		var walk func(s map[string]any, own bool)
		walk = func(s map[string]any, own bool) {
			for _, part := range asSlice(s["allOf"]) {
				pm := part.(map[string]any)
				if base := refName(pm); base != "" {
					walk(schemas[base].(map[string]any), false)
				} else {
					walk(pm, false)
				}
			}
			for key, value := range asMap(s["properties"]) {
				pv := value.(map[string]any)
				p := propSpec{}
				if pv["type"] == "array" {
					p.array = true
					p.ref = refName(pv["items"])
				} else {
					p.ref = refName(pv)
				}
				if p.ref != "" {
					stack = append(stack, p.ref)
				}
				spec.props[key] = p
			}
			for _, r := range asSlice(s["required"]) {
				spec.required = append(spec.required, r.(string))
			}
			if disc, ok := s["discriminator"].(map[string]any); ok && own {
				spec.discriminator = disc["propertyName"].(string)
				spec.mapping = map[string]string{}
				for value, target := range asMap(disc["mapping"]) {
					variant := refName(map[string]any{"$ref": target})
					spec.mapping[value] = variant
					stack = append(stack, variant)
				}
			}
		}
		walk(raw, true)
		sort.Strings(spec.required)
		spec.required = dedupe(spec.required)
		out[name] = spec
	}
	return out
}

func asSlice(v any) []any        { s, _ := v.([]any); return s }
func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func dedupe(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// derivedRoots maps the adapter and reference operations to their projected schema names.
func derivedRoots(doc map[string]any) []string {
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	gets := archiveGETs(doc)
	set := map[string]bool{}
	for _, id := range append(append([]string(nil), specAdapterOperations...), referenceOperations...) {
		envelope, item := responseSchemaName(schemas, gets[id])
		if item != "" {
			set[item] = true
		} else {
			set[envelope] = true
		}
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// renderSchemaTable writes the generated Go source for the schema table.
func renderSchemaTable(roots []string, table map[string]schemaSpec) []byte {
	var b bytes.Buffer
	b.WriteString("// Code generated by TestTypedReadProjection with INVENTORY_REGEN=1 from the pinned archive. DO NOT EDIT.\n\npackage inventory\n\n")
	fmt.Fprintf(&b, "// projectionRoots are the schema names Project accepts.\nvar projectionRoots = %#v\n\n", roots)
	b.WriteString("// schemaTable lists every schema reachable from projectionRoots.\nvar schemaTable = map[string]schemaSpec{\n")
	names := make([]string, 0, len(table))
	for name := range table {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s := table[name]
		fmt.Fprintf(&b, "%q: {props: map[string]propSpec{", name)
		keys := make([]string, 0, len(s.props))
		for k := range s.props {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := s.props[k]
			fmt.Fprintf(&b, "%q: {ref: %q, array: %t}, ", k, p.ref, p.array)
		}
		b.WriteString("}")
		if len(s.required) > 0 {
			fmt.Fprintf(&b, ", required: %#v", s.required)
		}
		if s.discriminator != "" {
			fmt.Fprintf(&b, ", discriminator: %q, mapping: %#v", s.discriminator, s.mapping)
		}
		b.WriteString("},\n")
	}
	b.WriteString("}\n")
	src, err := format.Source(b.Bytes())
	if err != nil {
		panic(err)
	}
	return src
}

func mustProject(t *testing.T, schema, body string) Projection {
	t.Helper()
	p, ok, err := Project(schema, json.RawMessage(body))
	if err != nil || !ok {
		t.Fatalf("Project(%q) ok=%v err=%v", schema, ok, err)
	}
	return p
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const (
	uuidA = "11111111-1111-4111-8111-111111111111"
	uuidB = "22222222-2222-4222-8222-222222222222"
)

func TestTypedReadProjection(t *testing.T) {
	doc := archiveDoc(t)

	t.Run("schema table matches archive", func(t *testing.T) {
		roots := derivedRoots(doc)
		derived := deriveSchemas(doc, roots)
		if os.Getenv("INVENTORY_REGEN") == "1" {
			if err := os.WriteFile("schema_gen.go", renderSchemaTable(roots, derived), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Skip("regenerated schema_gen.go")
		}
		if !reflect.DeepEqual(roots, ProjectedSchemas()) {
			t.Fatalf("projection roots differ:\n%v\n%v", roots, ProjectedSchemas())
		}
		if !reflect.DeepEqual(derived, schemaTable) {
			t.Fatalf("schema table differs from archive (%d derived, %d generated)", len(derived), len(schemaTable))
		}
	})

	t.Run("page item table matches archive", func(t *testing.T) {
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		var want []string
		for id, op := range archiveGETs(doc) {
			for _, p := range asSlice(op["parameters"]) {
				if p.(map[string]any)["name"] == "limit" {
					want = append(want, id)
				}
			}
		}
		sort.Strings(want)
		if got := PageOperations(); !reflect.DeepEqual(got, want) {
			t.Fatalf("paged operations:\n%v\n%v", got, want)
		}
		for _, id := range want {
			spec, ok := PageItem(id)
			_, item := responseSchemaName(schemas, archiveGETs(doc)[id])
			if !ok || spec.Schema != item {
				t.Fatalf("%s item schema %q, archive %q", id, spec.Schema, item)
			}
			itemSpec := deriveSchemas(doc, []string{item})[item]
			field := asMap(asMap(schemas[item])["properties"])[spec.KeyField]
			if field == nil {
				field = itemSpec.props[spec.KeyField]
			}
			required := false
			for _, r := range itemSpec.required {
				required = required || r == spec.KeyField
			}
			if _, present := itemSpec.props[spec.KeyField]; !present || !required {
				t.Fatalf("%s key %q is not a required archive field", id, spec.KeyField)
			}
			fm := asMap(asMap(schemas[item])["properties"])[spec.KeyField]
			kind := KeyCode
			switch {
			case spec.KeyField == "macAddress":
				kind = KeyMAC
			case asMap(fm)["format"] == "uuid":
				kind = KeyUUID
			case asMap(fm)["type"] == "integer":
				kind = KeyInt
			}
			if fm != nil && spec.KeyKind != kind {
				t.Fatalf("%s key kind %q, archive implies %q", id, spec.KeyKind, kind)
			}
		}
	})

	t.Run("item keys normalize by kind", func(t *testing.T) {
		cases := []struct {
			op, body, want string
			ok             bool
		}{
			{"getNetworksOverviewPage", `{"id":"` + uuidA + `"}`, uuidA, true},
			{"getNetworksOverviewPage", `{"id":"not-a-uuid"}`, "", false},
			{"getPendingDevicePage", `{"macAddress":"AA-BB-CC-DD-EE-0F"}`, "aa:bb:cc:dd:ee:0f", true},
			{"getPendingDevicePage", `{"macAddress":"zz:bb"}`, "", false},
			{"getDpiApplications", `{"id":7}`, "7", true},
			{"getDpiApplications", `{"id":"7"}`, "", false},
			{"getCountries", `{"code":"TW"}`, "TW", true},
			{"getCountries", `{}`, "", false},
		}
		for _, c := range cases {
			got, ok := ItemKey(c.op, json.RawMessage(c.body))
			if got != c.want || ok != c.ok {
				t.Errorf("ItemKey(%s,%s) = %q,%v want %q,%v", c.op, c.body, got, ok, c.want, c.ok)
			}
		}
	})

	t.Run("wifi security is allowlisted", func(t *testing.T) {
		body := `{"type":"STANDARD","id":"` + uuidA + `","name":"Home","enabled":true,"hideName":false,
			"metadata":{"origin":"USER_DEFINED"},
			"network":{"type":"SPECIFIC","networkId":"` + uuidB + `"},
			"securityConfiguration":{"type":"WPA2_PERSONAL","passphrase":"sentinel-pass","pmfMode":"OPTIONAL",
				"presharedKeys":[{"network":{"type":"NATIVE"},"passphrase":"sentinel-psk"}],
				"radiusConfiguration":{"profileId":"` + uuidB + `","secret":"sentinel-radius"}},
			"wifiCredentialBlob":"sentinel-blob"}`
		p := mustProject(t, "Wifi broadcast details", body)
		out := jsonText(t, p)
		for _, leak := range []string{"sentinel-pass", "sentinel-psk", "sentinel-radius", "sentinel-blob"} {
			if strings.Contains(out, leak) {
				t.Fatalf("projection leaked %s: %s", leak, out)
			}
		}
		for _, want := range []string{`"redacted":true`, `"present":true`, `"profileId":"` + uuidB, `"pmfMode":"OPTIONAL"`, `"networkId":"` + uuidB} {
			if !strings.Contains(out, want) {
				t.Fatalf("projection missing %s: %s", want, out)
			}
		}
		if p.Variant != "STANDARD" || !reflect.DeepEqual(p.UnknownFields, []string{"/wifiCredentialBlob"}) {
			t.Fatalf("variant %q unknown %v", p.Variant, p.UnknownFields)
		}
	})

	gateway := func(ipv4, ipv6 string) string {
		return `{"management":"GATEWAY","id":"` + uuidA + `","name":"LAN","enabled":true,"vlanId":10,"default":false,
			"metadata":{"origin":"USER_DEFINED"},"isolationEnabled":false,"cellularBackupEnabled":false,
			"internetAccessEnabled":true,"mdnsForwardingEnabled":true,"zoneId":"` + uuidB + `",
			"ipv4Configuration":` + ipv4 + ipv6 + `}`
	}

	t.Run("addressing records keep provenance and hide invalid text", func(t *testing.T) {
		ipv4 := `{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24,
			"additionalHostIpSubnets":["10.0.2.1/24","bad\u0001sentinel4","fd00::1/64","10.0.3.1/40"]}`
		ipv6 := `,"ipv6Configuration":{"interfaceType":"STATIC","hostIpAddress":"fd00:1::1","prefixLength":64,
			"clientAddressAssignment":{"slaacEnabled":true},"additionalHostIpSubnets":["fd00:2::1/64"]}`
		p := mustProject(t, "Network details", gateway(ipv4, ipv6))
		out := jsonText(t, p)
		if strings.Contains(out, "sentinel4") || strings.Contains(out, "10.0.3.1/40") {
			t.Fatalf("invalid prefix text persisted: %s", out)
		}
		want := []AddressRecord{
			{Family: "ipv4", Role: "primary", Prefix: "10.0.1.0/24", HostAddress: "10.0.1.1", Evidence: "configured", Source: Source{"getNetworkDetails", "/ipv4Configuration/hostIpAddress"}},
			{Family: "ipv4", Role: "additional", Prefix: "10.0.2.0/24", HostAddress: "10.0.2.1", Evidence: "configured", Source: Source{"getNetworkDetails", "/ipv4Configuration/additionalHostIpSubnets/0"}},
			{Family: "ipv4", Role: "additional", Invalid: "not_cidr", Source: Source{"getNetworkDetails", "/ipv4Configuration/additionalHostIpSubnets/1"}},
			{Family: "ipv4", Role: "additional", Invalid: "family_mismatch", Source: Source{"getNetworkDetails", "/ipv4Configuration/additionalHostIpSubnets/2"}},
			{Family: "ipv4", Role: "additional", Invalid: "prefix_length_out_of_range", Source: Source{"getNetworkDetails", "/ipv4Configuration/additionalHostIpSubnets/3"}},
			{Family: "ipv6", Role: "primary", Prefix: "fd00:1::/64", HostAddress: "fd00:1::1", Evidence: "configured", Source: Source{"getNetworkDetails", "/ipv6Configuration/hostIpAddress"}},
			{Family: "ipv6", Role: "additional", Prefix: "fd00:2::/64", HostAddress: "fd00:2::1", Evidence: "configured", Source: Source{"getNetworkDetails", "/ipv6Configuration/additionalHostIpSubnets/0"}},
		}
		if !reflect.DeepEqual(p.Addressing, want) {
			t.Fatalf("addressing:\n%+v\nwant\n%+v", p.Addressing, want)
		}
		if fields := jsonText(t, p.Fields); strings.Contains(fields, "additionalHostIpSubnets") || strings.Contains(fields, `"hostIpAddress"`) {
			t.Fatalf("addressing source fields duplicated into fields: %s", out)
		}
	})

	t.Run("parseable prefix outside archive bounds is kept with a deviation", func(t *testing.T) {
		p := mustProject(t, "Network details", gateway(`{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":31}`, ""))
		if len(p.Addressing) != 1 || p.Addressing[0].Prefix != "10.0.1.0/31" {
			t.Fatalf("addressing %+v", p.Addressing)
		}
		if !contains(p.Deviations, "prefix_bound:/ipv4Configuration/prefixLength") {
			t.Fatalf("deviations %v", p.Deviations)
		}
	})

	t.Run("prefix delegation stays unknown and empty additional list deviates", func(t *testing.T) {
		ipv6 := `,"ipv6Configuration":{"interfaceType":"PREFIX_DELEGATION","prefixDelegationWanInterfaceId":"` + uuidB + `",
			"clientAddressAssignment":{"slaacEnabled":true}}`
		p := mustProject(t, "Network details", gateway(`{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24,"additionalHostIpSubnets":[]}`, ipv6))
		last := p.Addressing[len(p.Addressing)-1]
		if last.Prefix != "unknown" || last.Evidence != "unknown" || last.WanID != uuidB || last.Family != "ipv6" {
			t.Fatalf("delegated record %+v", last)
		}
		if !contains(p.Deviations, "min_items:/ipv4Configuration/additionalHostIpSubnets") {
			t.Fatalf("deviations %v", p.Deviations)
		}
	})

	t.Run("unknown discriminator, lenient enum types and null handling", func(t *testing.T) {
		p := mustProject(t, "Network details", `{"management":"FUTURE","id":"`+uuidA+`","name":"x","enabled":true,"vlanId":3,"default":false,"metadata":{"origin":"USER_DEFINED"}}`)
		if !p.Unknown || p.Variant != "FUTURE" {
			t.Fatalf("unknown variant %+v", p)
		}
		dev := `{"id":"` + uuidA + `","macAddress":"aa:bb:cc:dd:ee:ff","ipAddress":"10.0.0.2","name":"sw","model":"USW",
			"supported":true,"state":"ONLINE","firmwareUpdatable":false,"configurationId":"c","uplink":null,"name":"sw",
			"features":{},"interfaces":{"ports":[{"idx":1,"state":"UP","connector":"RJ45","maxSpeedMbps":1000,
			"poe":{"standard":"802.3at","type":"3","enabled":true,"state":"UP"}},{"idx":2,"state":"UP","connector":"RJ45","maxSpeedMbps":1000,
			"poe":{"standard":"802.3at","type":3,"enabled":true,"state":"UP"}}]}}`
		p = mustProject(t, "Adopted device details", dev)
		out := jsonText(t, p)
		if !strings.Contains(out, `"type":"3"`) || !strings.Contains(out, `"type":3`) || strings.Contains(out, "uplink") {
			t.Fatalf("lenient PoE or null uplink: %s", out)
		}
		if len(p.Deviations) != 0 {
			t.Fatalf("unexpected deviations %v", p.Deviations)
		}
		p = mustProject(t, "Site overview", `{"id":"`+uuidA+`","internalReference":"default","name":null}`)
		if !contains(p.Deviations, "missing_required:/name") {
			t.Fatalf("deviations %v", p.Deviations)
		}
	})

	t.Run("non-root schemas and malformed bodies", func(t *testing.T) {
		if _, ok, _ := Project("ACL rule", json.RawMessage(`{}`)); ok {
			t.Fatal("ACL rule must use the metadata-only fallback")
		}
		if _, _, err := Project("Site overview", json.RawMessage(`[1]`)); err == nil {
			t.Fatal("non-object body accepted")
		}
	})

	t.Run("version states", func(t *testing.T) {
		for in, want := range map[string]string{"11.0.104": "exact", "11.2.0": "compatible_unverified", "12.0.1": "mismatch", "garbage": "mismatch"} {
			if got := VersionMatch(in); got != want {
				t.Errorf("VersionMatch(%q)=%q want %q", in, got, want)
			}
		}
	})

	t.Run("item raw bytes stay in memory", func(t *testing.T) {
		item := NewItem(uuidA, mustProject(t, "Site overview", `{"id":"`+uuidA+`","internalReference":"d","name":"n","extra":"sentinel-raw"}`), json.RawMessage(`{"extra":"sentinel-raw"}`))
		if strings.Contains(jsonText(t, item), "sentinel-raw") || !bytes.Contains(item.Raw(), []byte("sentinel-raw")) {
			t.Fatal("raw bytes must be reachable only through Raw")
		}
	})
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
