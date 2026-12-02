package baseline_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chindada/network_unifi/baseline"

	"github.com/chindada/network_unifi/internal/mockconsole"
	"github.com/chindada/network_unifi/unifi"
)

const (
	testKey = "synthetic-baseline-key"
	siteA   = "a0000000-0000-4000-8000-000000000001"
	siteB   = "b0000000-0000-4000-8000-000000000002"
	siteC   = "c0000000-0000-4000-8000-000000000003"
	netA1   = "a1000000-0000-4000-8000-000000000001"
	netA2   = "a1000000-0000-4000-8000-000000000002"
	netA3   = "a1000000-0000-4000-8000-000000000003"
	zoneZ1  = "a2000000-0000-4000-8000-000000000001"
	zoneZ2  = "a2000000-0000-4000-8000-000000000002"
	zoneZB  = "b2000000-0000-4000-8000-000000000001" // exists only in site B
	devD1   = "a3000000-0000-4000-8000-000000000001"
	devD2   = "a3000000-0000-4000-8000-000000000002"
	stackS1 = "a4000000-0000-4000-8000-000000000001"
	lagL1   = "a5000000-0000-4000-8000-000000000001"
	lagL2   = "a5000000-0000-4000-8000-000000000002"
	lagL3   = "a5000000-0000-4000-8000-000000000003"
	polP1   = "a6000000-0000-4000-8000-000000000001"
	ruleR1  = "a7000000-0000-4000-8000-000000000001"
	wifiW1  = "a8000000-0000-4000-8000-000000000001"
	wifiW2  = "a8000000-0000-4000-8000-000000000002"
	tagT1   = "a9000000-0000-4000-8000-000000000001"
)

type routes = map[string]mockconsole.Reply

func list(items ...string) mockconsole.Reply {
	return mockconsole.Reply{Items: append([]string{}, items...)}
}
func obj(body string) mockconsole.Reply { return mockconsole.Reply{Body: body} }

func gatewayNet(id, zone string, vlan, ipv4 string) string {
	return `{"management":"GATEWAY","id":"` + id + `","name":"net","enabled":true,"vlanId":` + vlan + `,"default":false,
		"metadata":{"origin":"USER_DEFINED"},"isolationEnabled":false,"cellularBackupEnabled":false,
		"internetAccessEnabled":true,"mdnsForwardingEnabled":true,"zoneId":"` + zone + `","ipv4Configuration":` + ipv4 + `}`
}

// fixture returns a complete site-A scenario plus a minimal site B. edit may override routes.
func fixture(edit func(routes)) routes {
	s := "GET /v1/sites/" + siteA
	n1 := gatewayNet(
		netA1,
		zoneZ1,
		"10",
		`{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24,"additionalHostIpSubnets":["10.0.9.1/24","bad sentinel-prefix"]}`,
	)
	n2 := gatewayNet(netA2, zoneZB, "10", `{"autoScaleEnabled":false,"hostIpAddress":"10.0.9.5","prefixLength":24}`)
	n3 := `{"management":"SWITCH","id":"` + netA3 + `","name":"sw","enabled":true,"vlanId":30,"default":false,"metadata":{"origin":"USER_DEFINED"},
		"isolationEnabled":false,"cellularBackupEnabled":false,"deviceId":"` + devD1 + `","ipv4Configuration":{"autoScaleEnabled":false,"hostIpAddress":"10.0.30.1","prefixLength":24}}`
	dev := func(id, uplink string) string {
		up := ""
		if uplink != "" {
			up = `"uplink":{"deviceId":"` + uplink + `"},`
		}
		return `{"id":"` + id + `","macAddress":"aa:bb:cc:dd:ee:0` + id[len(id)-1:] + `","ipAddress":"10.0.1.` + id[len(id)-1:] + `","name":"d","model":"m",
			"supported":true,"state":"ONLINE","firmwareUpdatable":false,"configurationId":"c",` + up + `"features":{},"interfaces":{}}`
	}
	w1 := `{"type":"STANDARD","id":"` + wifiW1 + `","name":"home","enabled":true,"metadata":{"origin":"USER_DEFINED"},
		"network":{"type":"SPECIFIC","networkId":"` + netA1 + `"},"broadcastingDeviceFilter":{"type":"DEVICES","deviceIds":["` + devD2 + `"]},
		"securityConfiguration":{"type":"WPA2_PERSONAL","passphrase":"sentinel-passphrase"}}`
	w2 := `{"type":"STANDARD","id":"` + wifiW2 + `","name":"guest","enabled":true,"metadata":{"origin":"USER_DEFINED"},"network":{"type":"NATIVE"},
		"securityConfiguration":{"type":"OPEN"}}`
	stack := `{"id":"` + stackS1 + `","name":"stack","metadata":{"origin":"USER_DEFINED"},"units":[{"id":1,"macAddress":"aa:bb:cc:00:00:01"}],
		"lags":[{"id":"` + lagL2 + `","metadata":{"origin":"USER_DEFINED"},"members":[{"unitId":1,"unitMacAddress":"aa:bb:cc:00:00:01","portIdxs":[1]}]}]}`
	l1 := `{"type":"LOCAL","id":"` + lagL1 + `","metadata":{"origin":"USER_DEFINED"},"members":[{"deviceId":"` + devD1 + `","portIdxs":[1,2]}]}`
	l3 := `{"type":"SWITCH_STACK","id":"` + lagL3 + `","metadata":{"origin":"USER_DEFINED"},"switchStackId":"` + stackS1 + `",
		"members":[{"unitId":9,"unitMacAddress":"aa:bb:cc:00:00:09","portIdxs":[2]}]}`
	r := routes{
		"GET /v1/info": obj(`{"applicationVersion":"11.0.104"}`),
		"GET /v1/sites": list(
			`{"id":"`+siteA+`","internalReference":"a","name":"A"}`,
			`{"id":"`+siteB+`","internalReference":"b","name":"B"}`,
		),
		"GET /v1/pending-devices": list(
			`{"macAddress":"AA-BB-CC-00-00-AA","ipAddress":"10.0.0.9","model":"m","state":"PENDING_ADOPTION","supported":true,"firmwareUpdatable":false,"features":[],"adoptionTargetSiteIds":["`+siteB+`"]}`,
			`{"macAddress":"aa:bb:cc:00:00:bb","ipAddress":"10.0.0.8","model":"m","state":"PENDING_ADOPTION","supported":true,"firmwareUpdatable":false,"features":[],"adoptionTargetSiteIds":[]}`,
		),
		s + "/networks":          list(n1, n2, n3),
		s + "/networks/" + netA1: obj(n1),
		s + "/networks/" + netA2: obj(n2),
		s + "/networks/" + netA3: obj(n3),
		s + "/networks/" + netA1 + "/references": obj(
			`{"referenceResources":[{"resourceType":"DEVICE","referenceCount":1,"references":[{"referenceId":"` + devD1 + `"}]},{"resourceType":"STATIC_ROUTE","referenceCount":2}]}`,
		),
		s + "/networks/" + netA2 + "/references": obj(`{"referenceResources":[]}`),
		s + "/networks/" + netA3 + "/references": obj(`{"referenceResources":[]}`),
		s + "/wans": list(
			`{"id":"a0100000-0000-4000-8000-000000000001","name":"WAN"}`,
		),
		s + "/devices":                                 list(dev(devD1, devD2), dev(devD2, "")),
		s + "/devices/" + devD1:                        obj(dev(devD1, devD2)),
		s + "/devices/" + devD2:                        obj(dev(devD2, "")),
		s + "/devices/" + devD1 + "/statistics/latest": obj(`{"uptimeSec":10,"interfaces":{}}`),
		s + "/devices/" + devD2 + "/statistics/latest": obj(`{"uptimeSec":20,"interfaces":{}}`),
		s + "/clients": list(
			`{"type":"WIRED","id":"a0200000-0000-4000-8000-000000000001","name":"pc","macAddress":"aa:aa:aa:aa:aa:01","uplinkDeviceId":"`+devD1+`","access":{"type":"DEFAULT"}}`,
			`{"type":"VPN","id":"a0200000-0000-4000-8000-000000000002","name":"vpn","access":{"type":"DEFAULT"}}`,
		),
		s + "/wifi/broadcasts":           list(w1, w2),
		s + "/wifi/broadcasts/" + wifiW1: obj(w1),
		s + "/wifi/broadcasts/" + wifiW2: obj(w2),
		s + "/firewall/zones": list(
			`{"id":"`+zoneZ1+`","name":"z1","networkIds":["`+netA1+`"],"metadata":{"origin":"USER_DEFINED"}}`,
			`{"id":"`+zoneZ2+`","name":"z2","networkIds":[],"metadata":{"origin":"USER_DEFINED"}}`,
		),
		s + "/firewall/policies": list(
			`{"id":"` + polP1 + `","enabled":true,"name":"p","index":1,"action":{"type":"ALLOW"},"source":{"zoneId":"` + zoneZ1 + `"},"destination":{"zoneId":"` + zoneZ2 + `"},"ipProtocolScope":{"ipVersion":"IPV4"},"loggingEnabled":false,"reportFlowEnabled":false,"metadata":{"origin":"USER_DEFINED"}}`,
		),
		s + "/firewall/policies/ordering?destinationFirewallZoneId=" + zoneZ2 + "&sourceFirewallZoneId=" + zoneZ1: obj(
			`{"orderedFirewallPolicyIds":{"beforeSystemDefined":["` + polP1 + `"],"afterSystemDefined":[]}}`,
		),
		s + "/acl-rules": list(
			`{"type":"IPV4","id":"` + ruleR1 + `","enabled":true,"name":"r","action":"ALLOW","index":1,"metadata":{"origin":"USER_DEFINED"}}`,
		),
		s + "/acl-rules/ordering":                 obj(`{"orderedAclRuleIds":["` + ruleR1 + `"]}`),
		s + "/dns/policies":                       list(),
		s + "/traffic-matching-lists":             list(),
		s + "/switching/switch-stacks":            list(stack),
		s + "/switching/switch-stacks/" + stackS1: obj(stack),
		s + "/switching/mc-lag-domains":           list(),
		s + "/switching/lags":                     list(l1, l3),
		s + "/switching/lags/" + lagL1:            obj(l1),
		s + "/switching/lags/" + lagL3:            obj(l3),
		s + "/vpn/servers":                        list(),
		s + "/vpn/site-to-site-tunnels":           list(),
		s + "/radius/profiles":                    list(),
		s + "/device-tags": list(
			`{"id":"` + tagT1 + `","name":"t","deviceIds":["` + devD1 + `"],"metadata":{"origin":"USER_DEFINED"}}`,
		),
		"GET /v1/dpi/categories":   list(`{"id":3,"name":"c"}`),
		"GET /v1/dpi/applications": list(`{"id":7,"name":"a"}`),
		"GET /v1/countries":        list(`{"code":"TW","name":"Taiwan"}`),
	}
	if edit != nil {
		edit(r)
	}
	return r
}

// client starts the scenario and returns a verified-TLS client trusting only its certificate.
func client(t *testing.T, r routes) (*unifi.Client, *mockconsole.Scenario) {
	t.Helper()
	return clientKey(t, r, testKey)
}

// clientKey is client with a caller-chosen synthetic API key.
func clientKey(t *testing.T, r routes, testKey string) (*unifi.Client, *mockconsole.Scenario) {
	t.Helper()
	console, err := mockconsole.NewScenario(testKey, r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(console.Close)
	key, err := unifi.NewSecret(testKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := unifi.New(unifi.Config{ConsoleID: mockconsole.ConsoleID, APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return c, console
}

// scenarioContext binds each baseline run to its own offline console.
func scenarioContext(t *testing.T, console *mockconsole.Scenario) context.Context {
	t.Helper()
	ctx, err := console.Context(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func fixedNow() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }

func collect(t *testing.T, r routes, opts baseline.CollectOptions) (baseline.Snapshot, *mockconsole.Scenario) {
	t.Helper()
	c, console := client(t, r)
	if opts.Now == nil {
		opts.Now = fixedNow
	}
	s, err := baseline.Collect(scenarioContext(t, console), c, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s, console
}

func findItem(t *testing.T, sec baseline.Section, key string) baseline.SectionItem {
	t.Helper()
	for _, item := range sec.Items {
		if item.Key == key {
			return item
		}
	}
	t.Fatalf("no item %s in section (status %s, error %+v, %d items)", key, sec.Status, sec.Error, len(sec.Items))
	return baseline.SectionItem{}
}

func hasRelationship(rels []baseline.Relationship, from, to, basis string) bool {
	return slices.ContainsFunc(rels, func(r baseline.Relationship) bool {
		return r.From.Key == from && r.To.Key == to && r.Basis == basis
	})
}

func hasObservation(obs []baseline.Observation, code, key string) bool {
	return slices.ContainsFunc(
		obs,
		func(o baseline.Observation) bool { return o.Code == code && strings.Contains(o.Key, key) },
	)
}

// TestCollectSnapshot covers complete default run.
func TestCollectSnapshot(t *testing.T) {
	t.Parallel()

	s, console := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA})
	if s.Schema != "unifi-baseline/v1" || s.VersionMatch != "exact" || len(s.Sites) != 1 || s.Incomplete() {
		t.Fatalf("header %+v incomplete=%v", s.SiteScope, s.Incomplete())
	}
	site := s.Sites[0]
	for name, sec := range site.Sections {
		if sec.Status != "ok" {
			t.Errorf("section %s status %s %+v", name, sec.Status, sec.Error)
		}
	}
	for _, name := range []string{"dpiCategories", "dpiApplications", "countries"} {
		if sec := s.ReferenceData[name]; sec.Status != "skipped" || sec.Reason != "option_off" {
			t.Errorf("reference %s = %+v", name, sec)
		}
	}
	if dns := site.Sections["dnsPolicies"]; dns.Count != 0 || dns.Items == nil {
		t.Errorf("empty list must be ok with zero items: %+v", dns)
	}
	stats := findItem(t, site.Sections["deviceStatistics"], devD1)
	order := findItem(t, site.Sections["firewallPolicyOrdering"], zoneZ1+","+zoneZ2)
	acl := findItem(t, site.Sections["aclRuleOrdering"], siteA)
	if stats.KeySource != "request" || order.KeySource != "request" || acl.KeySource != "request" ||
		!site.Sections["deviceStatistics"].Volatile {
		t.Errorf("request provenance: %+v %+v %+v", stats, order, acl)
	}
	if ref := findItem(
		t,
		site.Sections["networkReferences"],
		netA1+",DEVICE",
	); ref.Projection.Schema != "Network reference resource" {
		t.Errorf("network reference item %+v", ref)
	}
	for _, req := range console.Requests() {
		if !strings.HasPrefix(req, "GET ") || strings.Contains(req, "voucher") {
			t.Fatalf("forbidden request %s", req)
		}
	}
}

// TestCollectSnapshotRepeatable covers repeat runs are identical except generatedat.
func TestCollectSnapshotRepeatable(t *testing.T) {
	t.Parallel()

	a, _ := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA})
	b, _ := collect(
		t,
		fixture(nil),
		baseline.CollectOptions{SiteID: siteA, Now: func() time.Time { return fixedNow().Add(time.Hour) }},
	)
	a.GeneratedAt, b.GeneratedAt = "", ""
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatal("snapshots differ beyond generatedAt")
	}
}

// TestCollectSnapshotIncompleteSections covers partial and unavailable are distinct from empty.
func TestCollectSnapshotIncompleteSections(t *testing.T) {
	t.Parallel()

	s, _ := collect(t, fixture(func(r routes) {
		r["GET /v1/sites/"+siteA+"/networks/"+netA2] = mockconsole.Reply{
			Status: 500,
			Body:   `{"message":"sentinel-server-text"}`,
		}
		delete(r, "GET /v1/sites/"+siteA+"/wans")
	}), baseline.CollectOptions{SiteID: siteA})
	site := s.Sites[0]
	nets, wans := site.Sections["networks"], site.Sections["wans"]
	if nets.Status != "partial" || len(nets.Items) != 3 || wans.Status != "unavailable" || wans.Error == nil ||
		wans.Error.Status != 404 {
		t.Fatalf("networks %s/%d wans %+v", nets.Status, len(nets.Items), wans)
	}
	if text, _ := json.Marshal(s); strings.Contains(string(text), "sentinel-server-text") || !s.Incomplete() {
		t.Fatal("server text persisted or incompleteness missed")
	}
}

// TestCollectSnapshotReferenceData covers reference data enabled.
func TestCollectSnapshotReferenceData(t *testing.T) {
	t.Parallel()

	s, _ := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA, ReferenceData: true})
	if findItem(t, s.ReferenceData["dpiApplications"], "7").Key != "7" ||
		findItem(t, s.ReferenceData["countries"], "TW").Key != "TW" {
		t.Fatal("reference keys")
	}
	if s.ReferenceData["dpiCategories"].Status != "ok" || s.Incomplete() {
		t.Fatal("reference data must be ok")
	}
}

func TestBaselineScopes(t *testing.T) {
	t.Parallel()

	t.Run("selected site keeps complete inventory and global pending devices", func(t *testing.T) {
		t.Parallel()

		s, _ := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA})
		if len(s.SiteInventory.Items) != 2 || s.SiteScope.Mode != "explicit" ||
			!slices.Equal(s.SiteScope.RequestedSiteIDs, []string{siteA}) ||
			len(s.Sites) != 1 ||
			s.Sites[0].SiteID != siteA {
			t.Fatalf("inventory %d scope %+v sites %d", len(s.SiteInventory.Items), s.SiteScope, len(s.Sites))
		}
		if len(s.PendingDevices.Items) != 2 || !hasRelationship(s.Relationships, "aa:bb:cc:00:00:aa", siteB, "formal") {
			t.Fatalf("pending %+v rels %+v", s.PendingDevices.Items, s.Relationships)
		}
		if hasObservation(s.Observations, "dangling", siteB) ||
			!hasObservation(s.Observations, "unassigned", "aa:bb:cc:00:00:bb") {
			t.Fatalf("observations %+v", s.Observations)
		}
	})

	t.Run("absent requested site still records inventory", func(t *testing.T) {
		t.Parallel()

		s, console := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteC})
		if len(s.Sites) != 0 || len(s.SiteInventory.Items) != 2 ||
			!slices.Equal(s.SiteScope.RequestedSiteIDs, []string{siteC}) ||
			!s.Incomplete() {
			t.Fatalf("sites %d inventory %d scope %+v", len(s.Sites), len(s.SiteInventory.Items), s.SiteScope)
		}
		for _, req := range console.Requests() {
			if strings.Contains(req, siteC) {
				t.Fatalf("requested resources for an absent site: %s", req)
			}
		}
	})

	t.Run("all sites mode", func(t *testing.T) {
		t.Parallel()

		s, _ := collect(t, fixture(nil), baseline.CollectOptions{})
		if s.SiteScope.Mode != "all" || len(s.SiteScope.RequestedSiteIDs) != 2 || len(s.Sites) != 2 {
			t.Fatalf("scope %+v sites %d", s.SiteScope, len(s.Sites))
		}
	})
}

func TestBaselineRelationships(t *testing.T) {
	t.Parallel()

	s, _ := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA})
	site := s.Sites[0]
	rels, obs := site.Relationships, site.Observations
	checks := []struct {
		from, to, basis string
	}{
		{netA1, zoneZ1, "formal"}, {zoneZ1, netA1, "formal"}, {wifiW1, netA1, "formal"}, {wifiW1, devD2, "advisory"},
		{netA3, devD1, "formal"}, {devD1, devD2, "formal"}, {polP1, zoneZ1, "formal"}, {polP1, zoneZ2, "formal"},
		{zoneZ1 + "," + zoneZ2, polP1, "formal"}, {siteA, ruleR1, "formal"}, {tagT1, devD1, "formal"},
		{lagL1, devD1, "formal"}, {lagL3, stackS1, "formal"}, {lagL2, stackS1 + ",1", "formal"},
		{"a0200000-0000-4000-8000-000000000001", devD1, "formal"}, {netA1 + ",DEVICE", devD1, "formal"},
	}
	for _, c := range checks {
		if !hasRelationship(rels, c.from, c.to, c.basis) {
			t.Errorf("missing %s -> %s (%s)", c.from, c.to, c.basis)
		}
	}
	if !hasRelationship(rels, wifiW2, "", "advisory") || !hasRelationship(rels, devD2, "", "unknown") {
		t.Error("NATIVE network must be advisory and a missing uplink unknown")
	}
	for _, want := range []struct{ code, key string }{
		{"dangling", netA2},       // zone only in site B: no cross-site join
		{"dangling", lagL3},       // stack LAG member unit 9 does not exist
		{"duplicate_vlan", netA1}, // netA1 and netA2 share VLAN 10
		{"prefix_overlap", netA2}, // overlap only through netA1's additional prefix
	} {
		if !hasObservation(obs, want.code, want.key) {
			t.Errorf("missing observation %s %s in %+v", want.code, want.key, obs)
		}
	}
	for _, o := range obs {
		if o.Code == "prefix_overlap" && len(o.Sources) != 2 {
			t.Errorf("overlap must cite both sources: %+v", o)
		}
	}
	for _, r := range rels {
		for _, field := range []string{"/ipAddress", "/macAddress", "/vlanId"} {
			if strings.HasSuffix(r.Source.Pointer, field) {
				t.Fatalf("relationship inferred from %s: %+v", field, r)
			}
		}
	}
}

func TestSnapshotRedaction(t *testing.T) {
	t.Parallel()

	s, _ := collect(t, fixture(func(r routes) {
		r["GET /v1/sites"] = list(
			`{"id":"` + siteA + `","internalReference":"a","name":"` + testKey + `","futureSecret":"sentinel-unknown"}`,
		)
	}), baseline.CollectOptions{SiteID: siteA})
	dir := filepath.Join(t.TempDir(), "private", "baseline")
	path := filepath.Join(dir, "snap.json")
	c, _ := client(t, routes{})
	if err := baseline.WriteSnapshot(path, s, c.Scrub); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{testKey, "sentinel-unknown", "sentinel-passphrase", "sentinel-prefix"} {
		if strings.Contains(string(data), leak) {
			t.Fatalf("snapshot leaked %q", leak)
		}
	}
	if !strings.Contains(string(data), "/futureSecret") || !strings.Contains(string(data), `"invalid": "not_cidr"`) {
		t.Fatal("unknown pointer or invalid-prefix reason missing")
	}
	fi, _ := os.Stat(path)
	di, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes file %v dir %v", fi.Mode().Perm(), di.Mode().Perm())
	}
}

// TestSnapshotRejectsSharedDirectory covers existing group-readable parent is rejected unchanged.
func TestSnapshotRejectsSharedDirectory(t *testing.T) {
	t.Parallel()
	s, _ := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA})
	c, _ := client(t, routes{})

	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o755); err != nil || os.Chmod(dir, 0o755) != nil {
		t.Fatal(err)
	}
	err := baseline.WriteSnapshot(filepath.Join(dir, "s.json"), s, c.Scrub)
	fi, _ := os.Stat(dir)
	entries, _ := os.ReadDir(dir)
	if err == nil || fi.Mode().Perm() != 0o755 || len(entries) != 0 {
		t.Fatalf("err=%v mode=%v entries=%d", err, fi.Mode().Perm(), len(entries))
	}
}

// TestSnapshotUsesPrivateDirectory covers existing private parent is kept.
func TestSnapshotUsesPrivateDirectory(t *testing.T) {
	t.Parallel()
	s, _ := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA})
	c, _ := client(t, routes{})

	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "s.json")
	if err := baseline.WriteSnapshot(path, s, c.Scrub); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(dir)
	fi, _ := os.Stat(path)
	if di.Mode().Perm() != 0o700 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("dir %v file %v", di.Mode().Perm(), fi.Mode().Perm())
	}
}

// TestSnapshotScrubsEscapedCredential covers escaped key never survives.
func TestSnapshotScrubsEscapedCredential(t *testing.T) {
	t.Parallel()

	key := `syn&th"etic<key>\x`
	r := fixture(func(r routes) {
		r["GET /v1/sites"] = list(
			`{"id":"` + siteA + `","internalReference":"a","name":"pre ` + strings.ReplaceAll(
				strings.ReplaceAll(key, `\`, `\\`),
				`"`,
				`\"`,
			) + ` post"}`,
		)
	})
	kc, console := clientKey(t, r, key)
	snap, err := baseline.Collect(
		scenarioContext(t, console),
		kc,
		baseline.CollectOptions{SiteID: siteA, Now: fixedNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "out", "s.json")
	if writeErr := baseline.WriteSnapshot(path, snap, kc.Scrub); writeErr != nil {
		t.Fatal(writeErr)
	}
	data, _ := os.ReadFile(path)
	var tree any
	if decodeErr := json.Unmarshal(data, &tree); decodeErr != nil {
		t.Fatalf("invalid JSON: %v", decodeErr)
	}
	var walk func(any)
	walk = func(v any) {
		switch n := v.(type) {
		case string:
			if strings.Contains(n, key) {
				t.Fatalf("decoded snapshot leaked the key in %q", n)
			}
		case []any:
			for _, x := range n {
				walk(x)
			}
		case map[string]any:
			for k, x := range n {
				walk(k)
				walk(x)
			}
		}
	}
	walk(tree)
	if !strings.Contains(string(data), "[REDACTED]") {
		t.Fatal("expected the redaction marker")
	}
}

func hit(r baseline.Readiness, rule, section string) bool {
	return slices.ContainsFunc(
		r.Rules,
		func(e baseline.RuleEvidence) bool { return e.Rule == rule && e.Section == section },
	)
}

func evaluate(t *testing.T, s baseline.Snapshot) baseline.Readiness {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return baseline.Evaluate(data, nil, fixedNow())
}

// TestRepairEvidenceThroughReadiness covers repair item 4 end to end.
func TestRepairEvidenceThroughReadiness(t *testing.T) {
	t.Parallel()

	site := "GET /v1/sites/" + siteA
	t.Run("invalid configured prefix is a core deviation", func(t *testing.T) {
		t.Parallel()

		r := readinessRoutes()
		bad := gatewayNet(
			netA1,
			zoneZ1,
			"10",
			`{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24,"additionalHostIpSubnets":["not-a-prefix"]}`,
		)
		r[site+"/networks/"+netA1] = obj(bad)
		s, _ := collect(t, r, baseline.CollectOptions{SiteID: siteA})
		item := findItem(t, s.Sites[0].Sections["networks"], netA1)
		if !slices.Contains(item.Projection.Deviations, "invalid_prefix:/ipv4Configuration/additionalHostIpSubnets/0") {
			t.Fatalf("deviations %v", item.Projection.Deviations)
		}
		if got := evaluate(t, s); got.State != "not_ready" || !hit(got, "N7", "networks") {
			t.Fatalf("readiness %+v", got)
		}
	})
	t.Run("nested reference deviation survives flattening", func(t *testing.T) {
		t.Parallel()

		r := readinessRoutes()
		r[site+"/networks/"+netA1+"/references"] = obj(`{"referenceResources":[{"resourceType":"STATIC_ROUTE"}]}`)
		s, _ := collect(t, r, baseline.CollectOptions{SiteID: siteA})
		item := findItem(t, s.Sites[0].Sections["networkReferences"], netA1+",STATIC_ROUTE")
		if !slices.Contains(item.Projection.Deviations, "missing_required:/referenceCount") {
			t.Fatalf("deviations %v", item.Projection.Deviations)
		}
		if got := evaluate(t, s); !hit(got, "G2", "networkReferences") {
			t.Fatalf("readiness %+v", got)
		}
	})
	t.Run("mixed-case explicit site uses the inventory site", func(t *testing.T) {
		t.Parallel()

		upper := strings.ToUpper(siteA)
		s, console := collect(t, readinessRoutes(), baseline.CollectOptions{SiteID: upper})
		if len(s.Sites) != 1 || s.Sites[0].SiteID != siteA ||
			!slices.Equal(s.SiteScope.RequestedSiteIDs, []string{upper}) ||
			s.Incomplete() {
			t.Fatalf("sites %d scope %+v incomplete %v", len(s.Sites), s.SiteScope, s.Incomplete())
		}
		for _, req := range console.Requests() {
			if strings.Contains(req, upper) {
				t.Fatalf("request used the requested casing: %s", req)
			}
		}
		if got := evaluate(t, s); hit(got, "N3", "siteInventory") {
			t.Fatalf("readiness %+v", got)
		}
	})
}

// TestRepairOverlapAndReferenceOrder covers repair item 6.
func TestRepairOverlapAndReferenceOrder(t *testing.T) {
	t.Parallel()

	t.Run("same-network primary and additional overlap", func(t *testing.T) {
		t.Parallel()

		r := fixture(func(r routes) {
			n := gatewayNet(
				netA1,
				zoneZ1,
				"10",
				`{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24,"additionalHostIpSubnets":["10.0.1.129/25"]}`,
			)
			r["GET /v1/sites/"+siteA+"/networks/"+netA1] = obj(n)
		})
		s, _ := collect(t, r, baseline.CollectOptions{SiteID: siteA})
		found := slices.ContainsFunc(s.Sites[0].Observations, func(o baseline.Observation) bool {
			return o.Code == "prefix_overlap" && o.Key == netA1+","+netA1 && len(o.Sources) == 2 &&
				o.Sources[0].Pointer != o.Sources[1].Pointer
		})
		if !found {
			t.Fatalf("observations %+v", s.Sites[0].Observations)
		}
	})
	t.Run("reference data is read after sites in spec order", func(t *testing.T) {
		t.Parallel()

		_, console := collect(t, fixture(nil), baseline.CollectOptions{SiteID: siteA, ReferenceData: true})
		reqs := console.Requests()
		lastSite, order := -1, []int{}
		for i, req := range reqs {
			if strings.Contains(req, "/v1/sites/") {
				lastSite = i
			}
		}
		for _, want := range []string{"GET /v1/dpi/categories", "GET /v1/dpi/applications", "GET /v1/countries"} {
			order = append(order, slices.Index(reqs, want))
		}
		if lastSite >= order[0] || order[0] >= order[1] || order[1] >= order[2] {
			t.Fatalf("order last site %d reference %v", lastSite, order)
		}
	})
}

// TestRepairR2References: network-reference evidence keeps envelope and rejected-child
// deviations as section diagnostics (G2) and attributes nested deviations by wire position.
func TestRepairR2References(t *testing.T) {
	t.Parallel()

	refs := "GET /v1/sites/" + siteA + "/networks/" + netA1 + "/references"
	run := func(body string) (baseline.Section, baseline.Readiness) {
		r := readinessRoutes()
		r[refs] = obj(body)
		s, _ := collect(t, r, baseline.CollectOptions{SiteID: siteA})
		return s.Sites[0].Sections["networkReferences"], evaluate(t, s)
	}
	for name, body := range map[string]string{"absent": `{}`, "wrong type": `{"referenceResources":{}}`} {
		sec, got := run(body)
		if len(sec.Warnings) == 0 || !hit(got, "G2", "networkReferences") {
			t.Errorf("%s: warnings %v readiness %+v", name, sec.Warnings, got.Rules)
		}
	}
	sec, got := run(
		`{"referenceResources":[7,{"resourceType":"DEVICE","referenceCount":1,"references":[{"referenceId":"` + devD1 + `"}]},{"resourceType":"WIFI"}]}`,
	)
	device := findItem(t, sec, netA1+",DEVICE")
	wifi := findItem(t, sec, netA1+",WIFI")
	if len(device.Projection.Deviations) != 0 ||
		!slices.Contains(wifi.Projection.Deviations, "missing_required:/referenceCount") ||
		!slices.ContainsFunc(
			sec.Warnings,
			func(w string) bool { return strings.Contains(w, "/referenceResources/0") },
		) ||
		!hit(got, "G2", "networkReferences") {
		t.Fatalf(
			"device %v wifi %v warnings %v",
			device.Projection.Deviations,
			wifi.Projection.Deviations,
			sec.Warnings,
		)
	}
	sec, got = run(`{"referenceResources":[]}`)
	if len(sec.Warnings) != 0 || hit(got, "G2", "networkReferences") {
		t.Fatalf("valid empty: warnings %v rules %+v", sec.Warnings, got.Rules)
	}
}

// TestCloudSnapshotCompatibility checks collection and the backward-compatible v1 JSON shape.
func TestCloudSnapshotCompatibility(t *testing.T) {
	t.Parallel()

	snapshot, _ := collect(t, fixture(nil), baseline.CollectOptions{
		SiteID: siteC, ConnectorConsoleID: "fixture:" + testKey,
	})
	if snapshot.Schema != baseline.SchemaVersion || snapshot.ConsoleOrigin != unifi.CloudOrigin ||
		snapshot.ConnectorConsoleID != "fixture:[REDACTED]" {
		t.Fatal("wrong cloud provenance or schema")
	}
	var old baseline.Snapshot
	if err := json.Unmarshal(
		[]byte(`{"schema":"unifi-baseline/v1","consoleOrigin":"https://old-console.test"}`),
		&old,
	); err != nil ||
		old.ConsoleOrigin != "https://old-console.test" ||
		old.ConnectorConsoleID != "" {
		t.Fatal("old v1 provenance did not load")
	}
}
