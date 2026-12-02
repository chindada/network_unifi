package unifi

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/catalog"
)

const (
	testArchive = "../docs/unifi-network-api/v11.0.104/openapi.json"
	uuidA       = "0b9f3f7e-0c55-4c2e-9d2a-1f3b7a0e5c11"
	uuidB       = "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	uuidC       = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
	networkRoot = "Create or update Network"
)

// approvedWrites mirrors the 0002 section 4 allowlist. B2 owns the exported WriteOperations list.
func approvedWrites() []string {
	return []string{
		catalog.CreateNetwork, catalog.UpdateNetwork, catalog.DeleteNetwork,
		catalog.CreateFirewallZone, catalog.UpdateFirewallZone, catalog.DeleteFirewallZone,
		catalog.CreateFirewallPolicy, catalog.UpdateFirewallPolicy, catalog.DeleteFirewallPolicy,
		catalog.UpdateFirewallPolicyOrdering, catalog.UpdateDnsPolicy, catalog.UpdateTrafficMatchingList,
	}
}

func lookupOp(t *testing.T, id string) catalog.Operation {
	t.Helper()
	op, ok := catalog.Lookup(id)
	if !ok {
		t.Fatalf("missing catalog operation %s", id)
	}
	return op
}

// requireInvalid asserts the stable kind and that the diagnostic never repeats the synthetic secret.
func requireInvalid(t *testing.T, err error) {
	t.Helper()
	var target *Error
	if !errors.As(err, &target) || target.Kind != InvalidParameter {
		t.Fatalf("got %v, want invalid_parameter", err)
	}
	if strings.Contains(target.Error(), "sk-live") {
		t.Fatalf("diagnostic repeats caller input: %s", target.Error())
	}
}

// edit decodes an object body, applies changes, and re-encodes it for one test case.
func edit(t *testing.T, body string, change func(map[string]any)) []byte {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	change(value)
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const (
	aRecord = `{"type":"A_RECORD","enabled":true,"domain":"nas.lan","ipv4Address":"172.16.72.10","ttlSeconds":300}`
	ipv4TML = `{"type":"IPV4_ADDRESSES","name":"lab","items":[{"type":"SUBNET","value":"172.16.78.0/24"}]}`
	zone    = `{"name":"IoT","networkIds":["` + uuidA + `"]}`
	policy  = `{"enabled":true,"name":"Block IoT","action":{"type":"BLOCK"},"source":{"zoneId":"` + uuidA +
		`"},"destination":{"zoneId":"` + uuidB + `"},"ipProtocolScope":{"ipVersion":"IPV4"},` +
		`"loggingEnabled":false,"connectionStateFilter":["NEW","ESTABLISHED"],"ipsecFilter":"MATCH_ENCRYPTED"}`
	ordering = `{"orderedFirewallPolicyIds":{"beforeSystemDefined":["` + uuidA + `","` + uuidB +
		`"],"afterSystemDefined":["` + uuidC + `"]}}`
)

func TestWriteBodyAcceptsApprovedRoots(t *testing.T) {
	t.Parallel()

	nulls := edit(t, string(gatewayNetwork(t, nil)), func(v map[string]any) {
		v["mdnsForwardingEnabled"], v["ipv6Configuration"], v["dhcpGuarding"], v["zoneId"] = nil, nil, nil, uuidA
	})
	padded := []byte(aRecord + strings.Repeat(" ", maxWriteBodyBytes-len(aRecord)))
	cases := map[string]struct {
		id   string
		body []byte
	}{
		"network create":           {catalog.CreateNetwork, gatewayNetwork(t, nil)},
		"network documented nulls": {catalog.UpdateNetwork, nulls},
		"dns A":                    {catalog.UpdateDnsPolicy, []byte(aRecord)},
		"dns AAAA": {catalog.UpdateDnsPolicy, []byte(`{"type":"AAAA_RECORD","enabled":true,"domain":"nas.lan",` +
			`"ipv6Address":"fd00::10","ttlSeconds":0}`)},
		"dns CNAME": {catalog.UpdateDnsPolicy, []byte(`{"type":"CNAME_RECORD","enabled":true,"domain":"www.lan",` +
			`"targetDomain":"nas.lan","ttlSeconds":86400}`)},
		"dns MX": {catalog.UpdateDnsPolicy, []byte(`{"type":"MX_RECORD","enabled":false,"domain":"lan",` +
			`"mailServerDomain":"mail.lan","priority":10}`)},
		"dns TXT": {catalog.UpdateDnsPolicy, []byte(`{"type":"TXT_RECORD","enabled":true,"domain":"lan",` +
			`"text":"v=spf1 -all"}`)},
		"dns SRV": {catalog.UpdateDnsPolicy, []byte(`{"type":"SRV_RECORD","enabled":true,"domain":"lan",` +
			`"serverDomain":"sip.lan","service":"_sip","protocol":"_tcp","port":5060,"priority":10,"weight":5}`)},
		"dns forward": {catalog.UpdateDnsPolicy, []byte(`{"type":"FORWARD_DOMAIN","enabled":true,"domain":"corp",` +
			`"ipAddress":"10.0.0.53"}`)},
		"dns multibyte length": {catalog.UpdateDnsPolicy, edit(t, aRecord, func(v map[string]any) {
			v["domain"] = strings.Repeat("é", 127)
		})},
		"tml ipv4": {catalog.UpdateTrafficMatchingList, []byte(ipv4TML)},
		"tml ports": {catalog.UpdateTrafficMatchingList, []byte(`{"type":"PORTS","name":"web",` +
			`"items":[{"type":"PORT_NUMBER","value":443}]}`)},
		"tml ipv6": {catalog.UpdateTrafficMatchingList, []byte(`{"type":"IPV6_ADDRESSES","name":"v6",` +
			`"items":[{"type":"SUBNET","value":"fd00::/64"}]}`)},
		"zone":                 {catalog.CreateFirewallZone, []byte(zone)},
		"zone without members": {catalog.UpdateFirewallZone, []byte(`{"name":"Empty","networkIds":[]}`)},
		"policy":               {catalog.CreateFirewallPolicy, []byte(policy)},
		"ordering":             {catalog.UpdateFirewallPolicyOrdering, []byte(ordering)},
		"ordering empty buckets": {catalog.UpdateFirewallPolicyOrdering,
			[]byte(`{"orderedFirewallPolicyIds":{"beforeSystemDefined":[],"afterSystemDefined":[]}}`)},
		"body at size limit": {catalog.UpdateDnsPolicy, padded},
		"bodyless delete":    {catalog.DeleteNetwork, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before := bytes.Clone(tc.body)
			if err := validateWriteBody(lookupOp(t, tc.id), tc.body); err != nil {
				t.Fatalf("validateWriteBody: %v", err)
			}
			if !bytes.Equal(before, tc.body) || (before == nil) != (tc.body == nil) {
				t.Fatal("validation changed the body or its presence")
			}
		})
	}
}

func TestWriteBodyGuards(t *testing.T) {
	t.Parallel()

	dns := func(change func(map[string]any)) []byte { return edit(t, aRecord, change) }
	network := func(change func(map[string]any)) []byte { return edit(t, string(gatewayNetwork(t, nil)), change) }
	order := func(before, after string) []byte {
		return []byte(`{"orderedFirewallPolicyIds":{"beforeSystemDefined":` + before +
			`,"afterSystemDefined":` + after + `}}`)
	}
	deepDuplicate := bytes.Replace(gatewayNetwork(t, nil), []byte(`"start":"172.16.73.0"`),
		[]byte(`"start":"172.16.73.0","start":"172.16.73.1"`), 1)
	if bytes.Equal(deepDuplicate, gatewayNetwork(t, nil)) {
		t.Fatal("depth-3 duplicate fixture did not apply")
	}
	cases := map[string]struct {
		id   string
		body []byte
	}{
		"invalid JSON":   {catalog.UpdateDnsPolicy, []byte(`{"type":`)},
		"array body":     {catalog.UpdateDnsPolicy, []byte(`[]`)},
		"null body":      {catalog.UpdateDnsPolicy, []byte(`null`)},
		"string body":    {catalog.UpdateDnsPolicy, []byte(`"A_RECORD"`)},
		"trailing value": {catalog.UpdateDnsPolicy, []byte(aRecord + ` {}`)},
		"oversized":      {catalog.UpdateDnsPolicy, []byte(aRecord + strings.Repeat(" ", maxWriteBodyBytes))},
		"invalid UTF-8":  {catalog.UpdateDnsPolicy, []byte(strings.Replace(aRecord, "nas", "n\xffs", 1))},
		"duplicate depth 0": {
			catalog.UpdateDnsPolicy,
			[]byte(strings.Replace(aRecord, `{`, `{"enabled":false,`, 1)),
		},
		"duplicate escaped key": {
			catalog.UpdateDnsPolicy,
			[]byte(strings.Replace(aRecord, `{`, `{"type":"A_RECORD",`, 1)),
		},
		"duplicate depth 3":  {catalog.UpdateNetwork, deepDuplicate},
		"body on delete":     {catalog.DeleteNetwork, []byte(`{}`)},
		"missing body":       {catalog.UpdateNetwork, nil},
		"empty body":         {catalog.UpdateNetwork, []byte{}},
		"unsupported schema": {catalog.UpdateWifiBroadcast, []byte(`{}`)},
		"unknown root":       {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["comment"] = "x" })},
		"secret-like root": {
			catalog.UpdateDnsPolicy,
			dns(func(v map[string]any) { v["sk-live-123"] = "sk-live-123" }),
		},
		"cross-variant root": {
			catalog.UpdateDnsPolicy,
			dns(func(v map[string]any) { v["ipv6Address"] = "fd00::1" }),
		},
		"missing variant root": {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { delete(v, "ttlSeconds") })},
		"missing base root":    {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { delete(v, "enabled") })},
		"missing tml items": {catalog.UpdateTrafficMatchingList, edit(t, ipv4TML, func(v map[string]any) {
			delete(v, "items")
		})},
		"missing discriminator": {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { delete(v, "type") })},
		"unknown discriminator": {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["type"] = "PTR_RECORD" })},
		"discriminator type":    {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["type"] = 1 })},
		"null discriminator":    {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["type"] = nil })},
		"unmanaged network": {
			catalog.UpdateNetwork,
			network(func(v map[string]any) { v["management"] = "UNMANAGED" }),
		},
		"switch network": {
			catalog.CreateNetwork,
			network(func(v map[string]any) { v["management"] = "SWITCH" }),
		},
		"missing network root": {
			catalog.CreateNetwork,
			network(func(v map[string]any) { delete(v, "ipv4Configuration") }),
		},
		"boolean as string": {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["enabled"] = "true" })},
		"integer as string": {catalog.UpdateNetwork, network(func(v map[string]any) { v["vlanId"] = "20" })},
		"fractional integer": {
			catalog.UpdateDnsPolicy,
			dns(func(v map[string]any) { v["ttlSeconds"] = json.Number("300.5") }),
		},
		"exponent integer": {
			catalog.UpdateDnsPolicy,
			dns(func(v map[string]any) { v["ttlSeconds"] = json.Number("3e2") }),
		},
		"huge integer": {
			catalog.UpdateDnsPolicy,
			dns(func(v map[string]any) { v["ttlSeconds"] = json.Number("1" + strings.Repeat("0", 30)) }),
		},
		"string as object": {
			catalog.CreateFirewallPolicy,
			edit(t, policy, func(v map[string]any) { v["action"] = "BLOCK" }),
		},
		"string as array": {
			catalog.CreateFirewallZone,
			edit(t, zone, func(v map[string]any) { v["networkIds"] = uuidA }),
		},
		"object as string": {
			catalog.UpdateDnsPolicy,
			dns(func(v map[string]any) { v["domain"] = map[string]any{} }),
		},
		"above maximum":      {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["ttlSeconds"] = 86401 })},
		"below minimum":      {catalog.UpdateNetwork, network(func(v map[string]any) { v["vlanId"] = 0 })},
		"vlan above maximum": {catalog.UpdateNetwork, network(func(v map[string]any) { v["vlanId"] = 4010 })},
		"short string":       {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["domain"] = "" })},
		"long string": {
			catalog.UpdateDnsPolicy,
			dns(func(v map[string]any) { v["domain"] = strings.Repeat("a", 128) }),
		},
		"empty tml name": {
			catalog.UpdateTrafficMatchingList,
			edit(t, ipv4TML, func(v map[string]any) { v["name"] = "" }),
		},
		"too few items": {
			catalog.UpdateTrafficMatchingList,
			edit(t, ipv4TML, func(v map[string]any) { v["items"] = []any{} }),
		},
		"item not object": {
			catalog.UpdateTrafficMatchingList,
			edit(t, ipv4TML, func(v map[string]any) { v["items"] = []any{"10.0.0.0/8"} }),
		},
		"repeated unique item": {
			catalog.CreateFirewallPolicy,
			edit(t, policy, func(v map[string]any) { v["connectionStateFilter"] = []any{"NEW", "NEW"} }),
		},
		"item outside enum": {
			catalog.CreateFirewallPolicy,
			edit(t, policy, func(v map[string]any) { v["connectionStateFilter"] = []any{"OLD"} }),
		},
		"root outside enum": {
			catalog.UpdateFirewallPolicy,
			edit(t, policy, func(v map[string]any) { v["ipsecFilter"] = "MATCH_ANY" }),
		},
		"non-UUID root": {catalog.UpdateNetwork, network(func(v map[string]any) { v["zoneId"] = "lan" })},
		"non-UUID item": {
			catalog.UpdateFirewallZone,
			edit(t, zone, func(v map[string]any) { v["networkIds"] = []any{"lan"} }),
		},
		"item wrong type": {
			catalog.UpdateFirewallZone,
			edit(t, zone, func(v map[string]any) { v["networkIds"] = []any{1} }),
		},
		"null name":             {catalog.UpdateNetwork, network(func(v map[string]any) { v["name"] = nil })},
		"null required boolean": {catalog.UpdateDnsPolicy, dns(func(v map[string]any) { v["enabled"] = nil })},
		"null array": {
			catalog.UpdateFirewallZone,
			edit(t, zone, func(v map[string]any) { v["networkIds"] = nil }),
		},
		"null network zone": {catalog.UpdateNetwork, network(func(v map[string]any) { v["zoneId"] = nil })},
		"null ipv4 configuration": {
			catalog.UpdateNetwork,
			network(func(v map[string]any) { v["ipv4Configuration"] = nil }),
		},
		"null policy state filter": {catalog.UpdateFirewallPolicy, edit(t, policy, func(v map[string]any) {
			v["connectionStateFilter"] = nil
		})},
		"null policy ipsec filter": {catalog.UpdateFirewallPolicy, edit(t, policy, func(v map[string]any) {
			v["ipsecFilter"] = nil
		})},
		"ordering missing bucket": {catalog.UpdateFirewallPolicyOrdering,
			[]byte(`{"orderedFirewallPolicyIds":{"beforeSystemDefined":["` + uuidA + `"]}}`)},
		"ordering missing root":    {catalog.UpdateFirewallPolicyOrdering, []byte(`{}`)},
		"ordering null root":       {catalog.UpdateFirewallPolicyOrdering, []byte(`{"orderedFirewallPolicyIds":null}`)},
		"ordering null bucket":     {catalog.UpdateFirewallPolicyOrdering, order(`null`, `[]`)},
		"ordering bucket type":     {catalog.UpdateFirewallPolicyOrdering, order(`"`+uuidA+`"`, `[]`)},
		"ordering non-UUID":        {catalog.UpdateFirewallPolicyOrdering, order(`["policy-1"]`, `[]`)},
		"ordering entry type":      {catalog.UpdateFirewallPolicyOrdering, order(`[1]`, `[]`)},
		"ordering duplicate":       {catalog.UpdateFirewallPolicyOrdering, order(`["`+uuidA+`","`+uuidA+`"]`, `[]`)},
		"ordering cross duplicate": {catalog.UpdateFirewallPolicyOrdering, order(`["`+uuidA+`"]`, `["`+uuidA+`"]`)},
		"ordering case duplicate": {catalog.UpdateFirewallPolicyOrdering,
			order(`["`+uuidC+`"]`, `["`+strings.ToUpper(uuidC)+`"]`)},
		"ordering extra bucket": {catalog.UpdateFirewallPolicyOrdering, []byte(`{"orderedFirewallPolicyIds":` +
			`{"beforeSystemDefined":[],"afterSystemDefined":[],"systemDefined":[]}}`)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requireInvalid(t, validateWriteBody(lookupOp(t, tc.id), tc.body))
		})
	}
}

func TestWriteRootValueChecks(t *testing.T) {
	t.Parallel()

	limited := writeRoot{name: "list", kind: jsonArray, maxItems: new(int64(2)), items: &writeItem{kind: jsonString}}
	wide := writeRoot{name: "count", kind: jsonInteger, int32Format: true}
	cases := []struct {
		root  writeRoot
		value string
		want  bool
	}{
		{limited, `["a","b"]`, true},
		{limited, `["a","b","c"]`, false},
		{wide, `2147483647`, true},
		{wide, `2147483648`, false},
		{wide, `-2147483648`, true},
		{wide, `-2147483649`, false},
		{wide, `-0`, true},
	}
	for _, tc := range cases {
		if got := rootValueValid(tc.root, json.RawMessage(tc.value)); got != tc.want {
			t.Errorf("%s=%s: got %t, want %t", tc.root.name, tc.value, got, tc.want)
		}
	}
}

func TestWriteRootParity(t *testing.T) {
	t.Parallel()

	archive := archiveSchemas(t)
	for name, check := range map[string]func(*testing.T){
		"generated from pinned archive": checkGeneratedTable,
		"approved schemas":              checkApprovedSchemas,
		"roots match archive":           func(t *testing.T) { t.Helper(); checkArchiveRoots(t, archive) },
		"spec required roots":           checkSpecRequired,
		"documented nulls":              func(t *testing.T) { t.Helper(); checkDocumentedNulls(t, archive) },
		"ordering buckets":              func(t *testing.T) { t.Helper(); checkOrderingBuckets(t, archive) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			check(t)
		})
	}
}

func archiveSchemas(t *testing.T) map[string]map[string]any {
	t.Helper()
	data, err := os.ReadFile(testArchive)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err = json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Components.Schemas
}

// checkGeneratedTable regenerates the table from the pinned archive and compares bytes.
func checkGeneratedTable(t *testing.T) {
	t.Helper()
	checkedIn, err := os.ReadFile("writeroots_gen.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(checkedIn, []byte(catalog.SpecSHA256)) {
		t.Fatal("generated table does not name the pinned archive")
	}
	cmd := exec.CommandContext(t.Context(), "go", "run", "../internal/catalog-gen", "-mode", "writeroots",
		"-spec", testArchive, "-out", "-")
	got, err := cmd.Output()
	if err != nil || !bytes.Equal(got, checkedIn) {
		t.Fatalf("write-root regeneration changed bytes: %v", err)
	}
}

// checkApprovedSchemas requires exactly the request schemas of the approved bodied operations.
func checkApprovedSchemas(t *testing.T) {
	t.Helper()
	want := map[string]bool{}
	for _, id := range approvedWrites() {
		if op := lookupOp(t, id); op.Body != nil {
			want[op.Body.Schema] = true
		}
	}
	got := map[string]bool{}
	for _, schema := range writeSchemas {
		got[schema.name] = true
	}
	if !maps.Equal(got, want) {
		t.Fatalf("schemas %v, want %v", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
}

// checkArchiveRoots compares every generated variant with an independent archive derivation.
func checkArchiveRoots(t *testing.T, archive map[string]map[string]any) {
	t.Helper()
	for _, schema := range writeSchemas {
		variants := archiveVariants(t, archive, schema.name)
		if schema.name == networkRoot {
			variants = map[string]map[string]string{"GATEWAY": variants["GATEWAY"]}
		}
		got := map[string]map[string]string{}
		for _, variant := range schema.variants {
			got[variant.value] = tableRoots(t, variant)
		}
		if !maps.EqualFunc(got, variants, maps.Equal) {
			t.Errorf("%s roots\n got %v\nwant %v", schema.name, got, variants)
		}
	}
}

// checkDocumentedNulls compares the null allowlist with archive text. The archive also defines null
// for two policy roots, but 0002 R4 section 5.5 and acceptance 6 admit only the three network roots,
// so the validator refuses them. The lead decides any change.
func checkDocumentedNulls(t *testing.T, archive map[string]map[string]any) {
	t.Helper()
	specExcluded := map[string]bool{
		"Create or update firewall policy/connectionStateFilter": true,
		"Create or update firewall policy/ipsecFilter":           true,
	}
	var nulls []string
	for _, schema := range writeSchemas {
		for _, variant := range schema.variants {
			for _, root := range variant.roots {
				text := strings.ToLower(archiveDescription(archive, schema.name, variant.value, root.name))
				admitted := documentedNull(schema.name, root.name)
				if strings.Contains(text, "null") != (admitted || specExcluded[schema.name+"/"+root.name]) {
					t.Errorf("%s %s: archive null text and allowlist disagree", schema.name, root.name)
				}
				if admitted {
					nulls = append(nulls, root.name)
				}
			}
		}
	}
	slices.Sort(nulls)
	if want := []string{"dhcpGuarding", "ipv6Configuration", "mdnsForwardingEnabled"}; !slices.Equal(nulls, want) {
		t.Fatalf("documented nulls %v, want %v", nulls, want)
	}
}

// checkOrderingBuckets confirms the hand-written ordering invariant matches the archived DTO.
func checkOrderingBuckets(t *testing.T, archive map[string]map[string]any) {
	t.Helper()
	ids := archive["Ordered firewall policy IDs"]
	props := asMap(ids["properties"])
	want := []string{orderingAfter, orderingBefore}
	if got := slices.Sorted(maps.Keys(props)); !slices.Equal(got, want) ||
		!slices.Equal(sortedStrings(ids["required"]), want) {
		t.Fatalf("ordering buckets %v", got)
	}
	for _, name := range want {
		bucket := asMap(props[name])
		items := asMap(bucket["items"])
		if bucket["type"] != "array" || items["type"] != "string" || items["format"] != "uuid" {
			t.Fatalf("ordering bucket %s is not a UUID array", name)
		}
	}
}

// checkSpecRequired compares required roots with the lists written in 0002 section 5.5.
func checkSpecRequired(t *testing.T) {
	t.Helper()

	want := map[string][]string{
		networkRoot + "/GATEWAY": {
			"cellularBackupEnabled", "enabled", "internetAccessEnabled", "ipv4Configuration", "isolationEnabled",
			"management", "name", "vlanId",
		},
		"Create or update DNS policy/A_RECORD":     {"domain", "enabled", "ipv4Address", "ttlSeconds", "type"},
		"Create or update DNS policy/AAAA_RECORD":  {"domain", "enabled", "ipv6Address", "ttlSeconds", "type"},
		"Create or update DNS policy/CNAME_RECORD": {"domain", "enabled", "targetDomain", "ttlSeconds", "type"},
		"Create or update DNS policy/MX_RECORD":    {"domain", "enabled", "mailServerDomain", "priority", "type"},
		"Create or update DNS policy/TXT_RECORD":   {"domain", "enabled", "text", "type"},
		"Create or update DNS policy/SRV_RECORD": {
			"domain", "enabled", "port", "priority", "protocol", "serverDomain", "service", "type", "weight",
		},
		"Create or update DNS policy/FORWARD_DOMAIN":            {"domain", "enabled", "ipAddress", "type"},
		"Create or update traffic matching list/PORTS":          {"items", "name", "type"},
		"Create or update traffic matching list/IPV4_ADDRESSES": {"items", "name", "type"},
		"Create or update traffic matching list/IPV6_ADDRESSES": {"items", "name", "type"},
		"Create or update firewall zone/":                       {"name", "networkIds"},
		"Create or update firewall policy/": {
			"action", "destination", "enabled", "ipProtocolScope", "loggingEnabled", "name", "source",
		},
		"IntegrationFirewallPolicyOrderingDto/": {"orderedFirewallPolicyIds"},
	}
	got := map[string][]string{}
	for _, schema := range writeSchemas {
		for _, variant := range schema.variants {
			var required []string
			for _, root := range variant.roots {
				if root.required {
					required = append(required, root.name)
				}
			}
			got[schema.name+"/"+variant.value] = required
		}
	}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("required roots\n got %v\nwant %v", got, want)
	}
}

// archiveVariants independently resolves each discriminator variant to canonical root rules.
func archiveVariants(t *testing.T, schemas map[string]map[string]any, name string) map[string]map[string]string {
	t.Helper()
	base := schemas[name]
	disc, _ := base["discriminator"].(map[string]any)
	if disc == nil {
		return map[string]map[string]string{"": canonicalRoots(t, schemas, name)}
	}
	out := map[string]map[string]string{}
	mapping, _ := disc["mapping"].(map[string]any)
	for value, ref := range mapping {
		out[value] = canonicalRoots(t, schemas, strings.TrimPrefix(ref.(string), "#/components/schemas/"))
	}
	return out
}

func canonicalRoots(t *testing.T, schemas map[string]map[string]any, name string) map[string]string {
	t.Helper()
	props, required := map[string]map[string]any{}, map[string]bool{}
	var merge func(map[string]any)
	merge = func(schema map[string]any) {
		for _, part := range asSlice(schema["allOf"]) {
			sub := part.(map[string]any)
			if ref, ok := sub["$ref"].(string); ok {
				merge(schemas[strings.TrimPrefix(ref, "#/components/schemas/")])
				continue
			}
			merge(sub)
		}
		for key, value := range asMap(schema["properties"]) {
			props[key] = value.(map[string]any)
		}
		for _, key := range sortedStrings(schema["required"]) {
			required[key] = true
		}
	}
	merge(schemas[name])
	out := map[string]string{}
	for key, prop := range props {
		rule := ruleMap(prop)
		rule["required"] = required[key]
		if items, ok := prop["items"].(map[string]any); ok {
			rule["items"] = ruleMap(items)
		}
		out[key] = canonicalJSON(t, rule)
	}
	return out
}

func ruleMap(prop map[string]any) map[string]any {
	rule := map[string]any{"kind": prop["type"]}
	if _, ok := prop["$ref"]; ok {
		rule["kind"] = "object"
	}
	for _, key := range []string{"format", "enum", "minimum", "maximum", "minLength", "maxLength", "minItems",
		"maxItems", "uniqueItems"} {
		if value, ok := prop[key]; ok {
			rule[key] = value
		}
	}
	return rule
}

// tableRoots renders generated roots in the same canonical form as the archive derivation.
func tableRoots(t *testing.T, variant writeVariant) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range variant.roots {
		rule := map[string]any{"kind": string(root.kind), "required": root.required}
		switch {
		case root.uuid:
			rule["format"] = "uuid"
		case root.int32Format:
			rule["format"] = "int32"
		}
		if root.enum != nil {
			rule["enum"] = root.enum
		}
		for key, bound := range map[string]*int64{
			"minimum": root.minimum, "maximum": root.maximum, "minLength": root.minLength,
			"maxLength": root.maxLength, "minItems": root.minItems, "maxItems": root.maxItems,
		} {
			if bound != nil {
				rule[key] = *bound
			}
		}
		if root.uniqueItems {
			rule["uniqueItems"] = true
		}
		if root.items != nil {
			items := map[string]any{"kind": string(root.items.kind)}
			if root.items.uuid {
				items["format"] = "uuid"
			}
			if root.items.enum != nil {
				items["enum"] = root.items.enum
			}
			rule["items"] = items
		}
		out[root.name] = canonicalJSON(t, rule)
	}
	return out
}

func canonicalJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var normalized any
	if err = json.Unmarshal(data, &normalized); err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(normalized)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// archiveDescription returns a root's description from the base or the selected variant.
func archiveDescription(schemas map[string]map[string]any, name, value, root string) string {
	candidates := []map[string]any{schemas[name]}
	if disc, ok := schemas[name]["discriminator"].(map[string]any); ok && value != "" {
		ref, _ := asMap(disc["mapping"])[value].(string)
		variant := schemas[strings.TrimPrefix(ref, "#/components/schemas/")]
		candidates = append(candidates, variant)
		for _, part := range asSlice(variant["allOf"]) {
			candidates = append(candidates, part.(map[string]any))
		}
	}
	for _, schema := range candidates {
		if prop, ok := asMap(schema["properties"])[root].(map[string]any); ok {
			if text, found := prop["description"].(string); found {
				return text
			}
		}
	}
	return ""
}

func asMap(value any) map[string]any {
	out, _ := value.(map[string]any)
	return out
}

func asSlice(value any) []any {
	out, _ := value.([]any)
	return out
}

func sortedStrings(value any) []string {
	var out []string
	for _, item := range asSlice(value) {
		out = append(out, item.(string))
	}
	slices.Sort(out)
	return out
}
