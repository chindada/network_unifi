package baseline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// readyDocument starts with a complete empty site and the required ACL singleton.
func readyDocument() Snapshot {
	sections := map[string]Section{}
	for _, name := range []string{"networks", "wans", "devices", "wifiBroadcasts", "firewallZones", "firewallPolicies", "firewallPolicyOrdering", "aclRules", "aclRuleOrdering", "dnsPolicies", "networkReferences", "deviceStatistics", "clients", "trafficMatchingLists", "switchStacks", "mcLagDomains", "lags", "vpnServers", "siteToSiteVpnTunnels", "radiusProfiles", "deviceTags"} {
		sections[name] = Section{Status: "ok", Items: []SectionItem{}}
	}
	sections["aclRuleOrdering"] = present(item(siteA, "request", map[string]any{"orderedAclRuleIds": []string{}}))
	ref := map[string]Section{}
	for _, name := range []string{"dpiCategories", "dpiApplications", "countries"} {
		ref[name] = Section{Status: "skipped", Reason: "option_off", Items: []SectionItem{}}
	}
	return Snapshot{
		Schema: SchemaVersion, SpecSHA256: catalog.SpecSHA256, VersionMatch: "exact", ApplicationVersion: catalog.SpecVersion,
		SiteInventory: present(item(siteA, "body", map[string]any{"id": siteA}), item(siteB, "body", map[string]any{"id": siteB})),
		SiteScope:     SiteScope{Mode: "explicit", RequestedSiteIDs: []string{siteA}}, PendingDevices: present(),
		ReferenceData: ref, Sites: []SiteSnapshot{{SiteID: siteA, Sections: sections}},
	}
}

func item(key, source string, fields map[string]any) SectionItem {
	return SectionItem{Key: key, KeySource: source, Projection: inventory.Projection{Fields: fields}}
}
func present(items ...SectionItem) Section {
	return Section{Status: "ok", Items: append([]SectionItem{}, items...), Count: len(items)}
}
func documentBytes(t *testing.T, s Snapshot) []byte {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func assertReadiness(t *testing.T, got Readiness, state string, codes ...string) {
	t.Helper()
	seen := map[string]bool{}
	for _, rule := range got.Rules {
		if rule.Section == "" || rule.Pointer == "" {
			t.Fatalf("incomplete evidence: %+v", rule)
		}
		seen[rule.Rule] = true
	}
	result := make([]string, 0, len(seen))
	for code := range seen {
		result = append(result, code)
	}
	sort.Strings(result)
	want := append([]string{}, codes...)
	sort.Strings(want)
	if got.State != state || !reflect.DeepEqual(result, want) || len(got.Unknowns) == 0 {
		t.Fatalf("state=%s rules=%+v; want %s %v", got.State, got.Rules, state, want)
	}
}

func TestReadinessRules(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		change      func(*Snapshot)
		codes       []string
	}{
		{"ready", "ready", func(*Snapshot) {}, nil},
		{"N1", "not_ready", func(s *Snapshot) { s.SpecSHA256 = "wrong" }, []string{"N1"}},
		{"N2", "not_ready", func(s *Snapshot) { s.VersionMatch = "mismatch" }, []string{"N2"}},
		{"N3 absent requested", "not_ready", func(s *Snapshot) { s.SiteScope.RequestedSiteIDs = []string{siteC}; s.Sites = nil }, []string{"N3"}},
		{"N4 failed section", "not_ready", func(s *Snapshot) { s.Sites[0].Sections["wans"] = Section{Status: "partial"} }, []string{"N4"}},
		{"N4 missing selected site", "not_ready", func(s *Snapshot) { s.Sites = nil }, []string{"N4"}},
		{"N5 duplicate page", "not_ready", func(s *Snapshot) {
			s.Sites[0].Sections["wans"] = Section{Status: "ok", Warnings: []string{"duplicate_id"}}
		}, []string{"N5"}},
		{"N6 ordered member", "not_ready", func(s *Snapshot) {
			s.Sites[0].Sections["aclRuleOrdering"] = present(item(siteA, "request", map[string]any{"orderedAclRuleIds": []string{ruleR1, "invalid"}}))
		}, []string{"N6"}},
		{"N7", "not_ready", func(s *Snapshot) {
			rule := item(ruleR1, "body", map[string]any{"id": ruleR1})
			rule.Projection.Unknown = true
			rule.Projection.Deviations = []string{"missing_required:/name"}
			s.Sites[0].Sections["aclRules"] = present(rule)
		}, []string{"N7"}},
		{"G1", "ready_with_gaps", func(s *Snapshot) { s.PendingDevices.Status = "unavailable" }, []string{"G1"}},
		{"G2 absent pending site", "ready_with_gaps", func(s *Snapshot) {
			s.PendingDevices = present(item("aa:bb:cc:00:00:aa", "body", map[string]any{"macAddress": "AA-BB-CC-00-00-AA", "adoptionTargetSiteIds": []string{siteC}}))
		}, []string{"G2"}},
		{"G3", "ready_with_gaps", func(s *Snapshot) {
			s.Sites[0].Sections["clients"] = Section{Status: "ok", Warnings: []string{"total_changed"}}
		}, []string{"G3"}},
		{"combined rules", "not_ready", func(s *Snapshot) {
			s.Schema = "other"
			s.VersionMatch = "unavailable"
			s.PendingDevices.Status = "partial"
			s.Sites[0].Sections["clients"] = Section{Status: "ok", Warnings: []string{"total_changed"}}
		}, []string{"N1", "N2", "G1", "G3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := readyDocument()
			tc.change(&s)
			assertReadiness(t, Evaluate(documentBytes(t, s), nil, fixedNow()), tc.state, tc.codes...)
		})
	}
	for _, data := range []string{"{", "null", "[]", "{} {}"} {
		assertReadiness(t, Evaluate([]byte(data), nil, fixedNow()), "not_ready", "unclassifiable")
	}
}

func TestReadinessDecision(t *testing.T) {
	s := readyDocument()
	s.ApplicationVersion, s.VersionMatch = "11.1.0", "compatible_unverified"
	data := documentBytes(t, s)
	decision := &VersionDecision{Version: "11.1.0", Note: "Approved synthetic comparison"}
	r := Evaluate(data, decision, fixedNow())
	assertReadiness(t, r, "ready_with_gaps", "G4")
	if r.Decision == nil || r.Decision.Version != decision.Version || r.Decision.Note != decision.Note ||
		r.Decision.SnapshotSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) || !r.Decision.EvaluatedAt.Equal(fixedNow()) {
		t.Fatalf("decision record: %+v", r.Decision)
	}
	for _, d := range []*VersionDecision{nil, {Version: "11.2.0", Note: "wrong"}, {Version: "11.1.0", Note: " "}} {
		r = Evaluate(data, d, fixedNow())
		assertReadiness(t, r, "not_ready", "N2")
		if r.Decision != nil {
			t.Fatal("invalid decision accepted")
		}
	}
}

// readinessRoutes cleans the intentional invalid entities in the Phase B fixture.
func readinessRoutes() routes {
	return fixture(func(r routes) {
		s := "GET /v1/sites/" + siteA
		net1 := gatewayNet(netA1, zoneZ1, "10", `{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24}`)
		net2 := gatewayNet(netA2, zoneZ2, "20", `{"autoScaleEnabled":false,"hostIpAddress":"10.0.9.5","prefixLength":24}`)
		r[s+"/networks"] = list(net1, net2, r[s+"/networks/"+netA3].Body)
		r[s+"/networks/"+netA1] = obj(net1)
		r[s+"/networks/"+netA2] = obj(net2)
		wifi := `{"type":"IOT_OPTIMIZED","id":"` + wifiW1 + `","name":"wifi","enabled":true,"metadata":{"origin":"USER_DEFINED"},
			"channel2gLockedTo6":false,"clientIsolationEnabled":false,"dtimPeriod2gLockedTo3":false,"hideName":false,
			"multicastToUnicastConversionEnabled":false,"uapsdEnabled":false,"securityConfiguration":{"type":"OPEN"}}`
		r[s+"/wifi/broadcasts"] = list(wifi)
		r[s+"/wifi/broadcasts/"+wifiW1] = obj(wifi)
		r[s+"/switching/lags"] = list(r[s+"/switching/lags/"+lagL1].Body)
		policy := r[s+"/firewall/policies"].Items[0]
		r[s+"/firewall/policies"] = list(strings.Replace(policy, `"type":"ALLOW"`, `"type":"ALLOW","allowReturnTraffic":false`, 1))
	})
}

// TestReadinessStableKeyRegimes removes actual source keys, not just warning labels.
func TestReadinessStableKeyRegimes(t *testing.T) {
	for _, name := range []string{"networks", "wans", "devices", "wifiBroadcasts", "firewallZones", "firewallPolicies", "firewallPolicyOrdering", "aclRules", "aclRuleOrdering", "dnsPolicies", "networkReferences", "deviceStatistics", "clients", "trafficMatchingLists", "switchStacks", "mcLagDomains", "lags", "vpnServers", "siteToSiteVpnTunnels", "radiusProfiles", "deviceTags", "siteInventory", "pendingDevices", "dpiCategories", "dpiApplications", "countries"} {
		t.Run(name, func(t *testing.T) {
			for _, duplicate := range []bool{false, true} {
				s := readyDocument()
				sections := s.Sites[0].Sections
				sections["devices"] = present(item(devD1, "body", map[string]any{"id": devD1}))
				sections["networks"] = present(item(netA1, "body", map[string]any{"id": netA1}))
				for section, schema := range map[string]string{"networks": "Network details", "devices": "Adopted device details"} {
					sections[section].Items[0].Projection.Schema = schema
				}
				value := item(netA1, "body", map[string]any{"id": netA1})
				field := "id"
				switch name {
				case "siteInventory":
					value = s.SiteInventory.Items[1]
				case "firewallPolicyOrdering":
					value = item(zoneZ1+","+zoneZ2, "request", nil)
					field = ""
				case "aclRuleOrdering":
					value = sections[name].Items[0]
					field = ""
				case "deviceStatistics":
					value = item(devD1, "request", nil)
					field = ""
				case "networkReferences":
					value = item(netA1+",DEVICE", "request", map[string]any{"resourceType": "DEVICE"})
					field = "resourceType"
				case "pendingDevices":
					value = item("aa:bb:cc:00:00:aa", "body", map[string]any{"macAddress": "aa:bb:cc:00:00:aa"})
					field = "macAddress"
				case "dpiCategories", "dpiApplications":
					value = item("7", "body", map[string]any{"id": 7})
				case "countries":
					value = item("TW", "body", map[string]any{"code": "TW"})
					field = "code"
				}
				value.Projection.Schema = map[string]string{"networks": "Network details", "devices": "Adopted device details", "wifiBroadcasts": "Wifi broadcast details"}[name]
				var sec Section
				if duplicate {
					sec = present(value, value)
				} else {
					if field == "" {
						value.Key = ""
					} else {
						delete(value.Projection.Fields, field)
					}
					sec = present(value)
				}
				switch name {
				case "siteInventory":
					s.SiteInventory = present(append(s.SiteInventory.Items[:1], sec.Items...)...)
				case "pendingDevices":
					s.PendingDevices = sec
				case "dpiCategories", "dpiApplications", "countries":
					s.ReferenceData[name] = sec
				default:
					sections[name] = sec
				}
				code, state := "G2", "ready_with_gaps"
				switch name {
				case "networks", "wans", "devices", "wifiBroadcasts", "firewallZones", "firewallPolicies",
					"firewallPolicyOrdering", "aclRules", "aclRuleOrdering", "dnsPolicies", "siteInventory":
					code, state = "N5", "not_ready"
				}
				got := Evaluate(documentBytes(t, s), nil, fixedNow())
				assertReadiness(t, got, state, code)
				reason := "missing_or_invalid_key"
				if duplicate {
					reason = "duplicate_key"
				}
				found := false
				for _, proof := range got.Rules {
					found = found || proof.Section == name && proof.Reason == reason && strings.HasSuffix(proof.Pointer, "/key")
				}
				if !found {
					t.Fatalf("key evidence missing: %+v", got.Rules)
				}
			}
		})
	}
}

func TestReadinessStackUnitAndCrossSite(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		units        []map[string]any
		member       int
	}{
		{"missing unit id", "invalid_unit_key", []map[string]any{{"macAddress": "aa:aa:aa:aa:aa:aa"}}, 1},
		{"duplicate unit id", "duplicate_unit_key", []map[string]any{{"id": 1}, {"id": 1}}, 1},
		{"dangling member", "invalid_or_dangling_unit_join", []map[string]any{{"id": 1}}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := readyDocument()
			s.Sites[0].Sections["switchStacks"] = present(item(stackS1, "body", map[string]any{
				"id": stackS1, "units": tc.units, "lags": []any{map[string]any{"members": []any{map[string]any{"unitId": tc.member}}}},
			}))
			got := Evaluate(documentBytes(t, s), nil, fixedNow())
			assertReadiness(t, got, "ready_with_gaps", "G2")
			for _, r := range got.Rules {
				if r.Reason == tc.reason {
					return
				}
			}
			t.Fatalf("missing proof %+v", got.Rules)
		})
	}
	s := readyDocument()
	net := item(netA1, "body", map[string]any{"id": netA1, "zoneId": zoneZB})
	net.Projection.Schema = "Network details"
	s.Sites[0].Sections["networks"] = present(net)
	other := readyDocument().Sites[0]
	other.SiteID = siteB
	other.Sections["firewallZones"] = present(item(zoneZB, "body", map[string]any{"id": zoneZB}))
	s.Sites = append(s.Sites, other)
	assertReadiness(t, Evaluate(documentBytes(t, s), nil, fixedNow()), "not_ready", "N6")
}

func TestCollectedSnapshotReadiness(t *testing.T) {
	for _, reference := range []bool{false, true} {
		t.Run(fmt.Sprint(reference), func(t *testing.T) {
			s, _ := collect(t, readinessRoutes(), CollectOptions{SiteID: siteA, ReferenceData: reference})
			assertReadiness(t, Evaluate(documentBytes(t, s), nil, fixedNow()), "ready")
		})
	}
	s, _ := collect(t, readinessRoutes(), CollectOptions{SiteID: siteC})
	assertReadiness(t, Evaluate(documentBytes(t, s), nil, fixedNow()), "not_ready", "N3")
}
