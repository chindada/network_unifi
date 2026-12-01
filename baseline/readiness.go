package baseline

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// VersionDecision is the explicit user waiver for one observed application version.
type VersionDecision struct {
	Version string `json:"version"`
	Note    string `json:"note"`
}

// VersionDecisionRecord binds the accepted version and note to one exact snapshot.
type VersionDecisionRecord struct {
	VersionDecision
	SnapshotSHA256 string    `json:"snapshotSha256"`
	EvaluatedAt    time.Time `json:"evaluatedAt"`
}

// RuleEvidence points to one cause for a readiness rule, using a snapshot JSON pointer.
type RuleEvidence struct {
	Rule      string `json:"rule"`
	Section   string `json:"section"`
	EntityKey string `json:"entityKey"`
	Pointer   string `json:"pointer"`
	Reason    string `json:"reason"`
}

// Readiness is the offline verdict for the current state, with every applicable rule.
type Readiness struct {
	State    string                 `json:"state"`
	Rules    []RuleEvidence         `json:"rules"`
	Unknowns []string               `json:"unknowns"`
	Decision *VersionDecisionRecord `json:"decision,omitempty"`
}

var coreSections = []string{"networks", "wans", "devices", "wifiBroadcasts", "firewallZones", "firewallPolicies", "firewallPolicyOrdering", "aclRules", "aclRuleOrdering", "dnsPolicies"}
var supportSections = []string{"networkReferences", "deviceStatistics", "clients", "trafficMatchingLists", "switchStacks", "mcLagDomains", "lags", "vpnServers", "siteToSiteVpnTunnels", "radiusProfiles", "deviceTags"}
var detailSchemas = map[string]string{"networks": "Network details", "devices": "Adopted device details", "wifiBroadcasts": "Wifi broadcast details"}

var inherentUnknowns = []string{
	"Site-wide settings including the mDNS default",
	"DHCP leases and reservations",
	"Received IPv6 delegated prefixes",
	"WAN addresses, ISP, physical attachment, and upstream DNS resolvers",
	"Per-client network UUID, SSID, BSSID, and port index",
	"Port VLAN and profile assignments, uplink peer ports, cabling, and discovered neighbors",
	"Contents of static routes, NAT rules, and SD-WAN configuration",
}

// Evaluate reads a saved snapshot without I/O. For example, Evaluate(data, nil, now)
// reports all N and G rule evidence without applying a version waiver.
func Evaluate(snapshotJSON []byte, decision *VersionDecision, evaluatedAt time.Time) Readiness {
	check := readinessCheck{report: Readiness{State: "ready", Rules: []RuleEvidence{}, Unknowns: append([]string(nil), inherentUnknowns...)}}
	var s Snapshot
	trimmed := bytes.TrimSpace(snapshotJSON)
	decoder := json.NewDecoder(bytes.NewReader(snapshotJSON))
	decoder.UseNumber()
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) || decoder.Decode(&s) != nil {
		check.add("unclassifiable", "snapshot", "", "/", "snapshot_decode")
		return check.report
	}

	if s.Schema != SchemaVersion {
		check.add("N1", "snapshot", "", "/schema", "schema")
	}
	if s.SpecSHA256 != catalog.SpecSHA256 {
		check.add("N1", "snapshot", "", "/specSha256", "spec_digest")
	}
	if s.VersionMatch != "exact" {
		if decision != nil && s.ApplicationVersion != "" && decision.Version == s.ApplicationVersion && strings.TrimSpace(decision.Note) != "" {
			check.report.Decision = &VersionDecisionRecord{VersionDecision: *decision, SnapshotSHA256: fmt.Sprintf("%x", sha256.Sum256(snapshotJSON)), EvaluatedAt: evaluatedAt.UTC()}
			check.add("G4", "snapshot", "", "/applicationVersion", "version_accepted")
		} else {
			check.add("N2", "snapshot", "", "/versionMatch", "version_unverified")
		}
	}
	check.inventoryAndSites(s)
	check.referenceData(s.ReferenceData)
	sort.SliceStable(check.report.Rules, func(i, j int) bool {
		a, b := check.report.Rules[i], check.report.Rules[j]
		if a.Rule[0] != b.Rule[0] {
			return a.Rule[0] == 'N'
		}
		return a.Rule+"\x00"+a.Pointer+"\x00"+a.Reason < b.Rule+"\x00"+b.Pointer+"\x00"+b.Reason
	})
	return check.report
}

type readinessCheck struct{ report Readiness }

// add retains evidence across severities, even when a higher severity already applies.
func (c *readinessCheck) add(rule, section, key, pointer, reason string) {
	c.report.Rules = append(c.report.Rules, RuleEvidence{rule, section, key, pointer, reason})
	if rule[0] == 'N' || rule == "unclassifiable" {
		c.report.State = "not_ready"
	} else if c.report.State == "ready" {
		c.report.State = "ready_with_gaps"
	}
}

// inventoryAndSites uses complete inventory for scope and for global pending joins.
func (c *readinessCheck) inventoryAndSites(s Snapshot) {
	known := c.section("siteInventory", "/siteInventory", s.SiteInventory, "", true)
	if s.SiteInventory.Status != "ok" || len(s.SiteInventory.Items) == 0 {
		c.add("N3", "siteInventory", "", "/siteInventory", "inventory_unavailable_or_empty")
	}
	selected := map[string]bool{}
	for i, id := range s.SiteScope.RequestedSiteIDs {
		if !known[uuidKey(id)] {
			c.add("N3", "siteInventory", uuidKey(id), fmt.Sprintf("/siteScope/requestedSiteIds/%d", i), "requested_site_absent")
		} else {
			selected[uuidKey(id)] = true
		}
	}
	switch s.SiteScope.Mode {
	case "all":
		selected = known
	case "explicit":
		if len(s.SiteScope.RequestedSiteIDs) == 0 {
			c.add("unclassifiable", "siteScope", "", "/siteScope/requestedSiteIds", "empty_explicit_scope")
		}
	default:
		c.add("unclassifiable", "siteScope", "", "/siteScope/mode", "unknown_site_scope")
	}
	c.section("pendingDevices", "/pendingDevices", s.PendingDevices, "", false)
	for i, item := range s.PendingDevices.Items {
		c.uuidJoin("G2", "pendingDevices", item.Key, itemFields("/pendingDevices", i), item.Projection.Fields,
			"adoptionTargetSiteIds/*", known)
	}
	visited := map[string]bool{}
	for i, site := range s.Sites {
		id := uuidKey(site.SiteID)
		if !selected[id] {
			continue
		}
		if visited[id] {
			c.add("unclassifiable", "sites", id, fmt.Sprintf("/sites/%d/siteId", i), "duplicate_site_snapshot")
			continue
		}
		visited[id] = true
		c.site(site, fmt.Sprintf("/sites/%d/sections", i))
	}
	for id := range selected {
		if !visited[id] {
			c.add("N4", "sites", id, "/sites", "selected_site_missing")
		}
	}
}

// referenceData ignores option_off and checks all reference sections if enabled.
func (c *readinessCheck) referenceData(refs map[string]Section) {
	enabled := false
	for _, s := range refs {
		enabled = enabled || s.Status != "skipped" || s.Reason != "option_off"
	}
	if !enabled {
		return
	}
	for _, name := range []string{"dpiCategories", "dpiApplications", "countries"} {
		s := refs[name]
		if s.Status == "skipped" && s.Reason == "option_off" {
			continue
		}
		c.section(name, "/referenceData/"+name, s, "", false)
	}
}

// site validates section keys before resolving joins to resources of this site.
func (c *readinessCheck) site(site SiteSnapshot, prefix string) {
	index := map[string]map[string]bool{}
	for _, name := range coreSections {
		index[name] = c.section(name, prefix+"/"+name, site.Sections[name], site.SiteID, true)
	}
	for _, name := range supportSections {
		index[name] = c.section(name, prefix+"/"+name, site.Sections[name], site.SiteID, false)
	}
	for _, pair := range zonePairs(site.Sections["firewallPolicies"]) {
		key := strings.ToLower(pair[0] + "," + pair[1])
		if !index["firewallPolicyOrdering"][key] {
			c.add("N4", "firewallPolicyOrdering", key, prefix+"/firewallPolicyOrdering", "required_ordering_missing")
		}
	}
	units := c.stackUnits(site.Sections["switchStacks"], prefix+"/switchStacks")
	for _, join := range siteJoins {
		for i, item := range site.Sections[join.from].Items {
			fields := item.Projection.Fields
			if join.variant != "" && item.Projection.Variant != join.variant && fields["management"] != join.variant {
				continue
			}
			if join.path == "network/networkId" && nested(fields, "network", "type") != "SPECIFIC" {
				continue
			}
			c.uuidJoin(join.rule, join.from, item.Key, itemFields(prefix+"/"+join.from, i), fields, join.path, index[join.to])
		}
	}
	c.supportJoins(site.Sections, prefix, index, units)
}

// section reports state, duplicate warnings, malformed keys, and schema deviations.
func (c *readinessCheck) section(name, pointer string, s Section, siteID string, core bool) map[string]bool {
	statusRule, keyRule, schemaRule := "G1", "G2", "G2"
	if core {
		statusRule, keyRule, schemaRule = "N4", "N5", "N7"
	}
	if s.Status != "ok" && name != "siteInventory" {
		c.add(statusRule, name, "", pointer+"/status", "section_not_ok")
	}
	for i, w := range s.Warnings {
		wp := fmt.Sprintf("%s/warnings/%d", pointer, i)
		switch w {
		case "duplicate_id":
			c.add(keyRule, name, "", wp, "duplicate_id")
		case "total_changed":
			c.add("G3", name, "", wp, "total_changed")
		default:
			// Collector diagnostics for envelope or rejected-child schema deviations that
			// no stable-key item can carry (for example network references).
			if strings.HasPrefix(w, "schema_deviation:") {
				c.add(schemaRule, name, "", wp, "schema_deviation")
			}
		}
	}
	if name == "aclRuleOrdering" && s.Status == "ok" && len(s.Items) != 1 {
		c.add(keyRule, name, siteID, pointer+"/items", "expected_site_singleton")
	}
	keys := map[string]bool{}
	for i, item := range s.Items {
		p := fmt.Sprintf("%s/items/%d", pointer, i)
		key := stableKey(name, siteID, item)
		if key == "" {
			c.add(keyRule, name, "", p+"/key", "missing_or_invalid_key")
		} else if keys[key] {
			c.add(keyRule, name, key, p+"/key", "duplicate_key")
		} else {
			keys[key] = true
		}
		if expected := detailSchemas[name]; expected != "" && item.Projection.Schema != expected {
			c.add("N4", name, key, p+"/projection/schema", "detail_missing")
		}
		if item.Projection.Unknown {
			c.add(schemaRule, name, key, p+"/projection/unknownVariant", "unknown_variant")
		}
		for i, dev := range item.Projection.Deviations {
			code, path, _ := strings.Cut(dev, ":")
			if strings.HasPrefix(path, "/") && code != "" {
				c.add(schemaRule, name, key, p+"/projection/fields"+path, "schema_deviation")
			} else {
				c.add(schemaRule, name, key, fmt.Sprintf("%s/projection/schemaDeviations/%d", p, i), "schema_deviation")
			}
		}
	}
	return keys
}

// stableKey checks the actual body value for body-derived keys and the recorded
// request identity for request-derived keys. It normalizes UUIDs for comparisons.
func stableKey(name, siteID string, item SectionItem) string {
	f := item.Projection.Fields
	switch name {
	case "aclRuleOrdering":
		if key := uuidKey(item.Key); key == uuidKey(siteID) && item.KeySource == "request" {
			return key
		}
	case "deviceStatistics":
		if item.KeySource == "request" {
			return uuidKey(item.Key)
		}
	case "firewallPolicyOrdering":
		left, right, ok := strings.Cut(item.Key, ",")
		if a, b := uuidKey(left), uuidKey(right); ok && a != "" && b != "" && item.KeySource == "request" {
			return a + "," + b
		}
	case "pendingDevices":
		mac, _ := f["macAddress"].(string)
		if normalized, ok := inventory.NormalizeMAC(mac); ok && normalized == item.Key {
			return normalized
		}
	case "networkReferences":
		network, kind, ok := strings.Cut(item.Key, ",")
		switch kind {
		case "CLIENT", "DEVICE", "STATIC_ROUTE", "OSPF_ROUTE", "NEXT_AI", "WIFI", "NAT_RULE", "SD_WAN":
			if id := uuidKey(network); ok && id != "" && f["resourceType"] == kind && item.KeySource == "request" {
				return id + "," + kind
			}
		}
	case "dpiCategories", "dpiApplications":
		if id := int32Key(f["id"]); id == item.Key {
			return id
		}
	case "countries":
		if code, _ := f["code"].(string); strings.TrimSpace(code) != "" && code == item.Key {
			return code
		}
	default:
		if id := uuidKey(f["id"]); id == uuidKey(item.Key) {
			return id
		}
	}
	return ""
}

type readinessJoin struct{ rule, from, path, to, variant string }

var siteJoins = []readinessJoin{
	{"N6", "networks", "zoneId", "firewallZones", ""},
	{"N6", "networks", "deviceId", "devices", "SWITCH"},
	{"N6", "networks", "ipv6Configuration/prefixDelegationWanInterfaceId", "wans", ""},
	{"N6", "firewallZones", "networkIds/*", "networks", ""},
	{"N6", "wifiBroadcasts", "network/networkId", "networks", ""},
	{"N6", "firewallPolicies", "source/zoneId", "firewallZones", ""},
	{"N6", "firewallPolicies", "destination/zoneId", "firewallZones", ""},
	{"N6", "firewallPolicyOrdering", "orderedFirewallPolicyIds/beforeSystemDefined/*", "firewallPolicies", ""},
	{"N6", "firewallPolicyOrdering", "orderedFirewallPolicyIds/afterSystemDefined/*", "firewallPolicies", ""},
	{"N6", "aclRuleOrdering", "orderedAclRuleIds/*", "aclRules", ""},
	{"N6", "devices", "uplink/deviceId", "devices", ""},
	{"G2", "clients", "uplinkDeviceId", "devices", ""},
	{"G2", "deviceTags", "deviceIds/*", "devices", ""},
	{"G2", "switchStacks", "deviceId", "devices", ""},
	{"G2", "switchStacks", "lags/*/members/*/deviceId", "devices", ""},
	{"G2", "mcLagDomains", "peers/*/deviceId", "devices", ""},
	{"G2", "mcLagDomains", "lags/*/members/*/deviceId", "devices", ""},
	{"G2", "lags", "switchStackId", "switchStacks", ""},
	{"G2", "lags", "mcLagDomainId", "mcLagDomains", ""},
	{"G2", "lags", "members/*/deviceId", "devices", ""},
}

// stackUnits indexes numeric IDs under each parent stack and checks pair uniqueness.
func (c *readinessCheck) stackUnits(s Section, prefix string) map[string]bool {
	keys := map[string]bool{}
	for i, item := range s.Items {
		parent := stableKey("switchStacks", "", item)
		walkField(item.Projection.Fields, []string{"units", "*"}, itemFields(prefix, i), func(v any, p string) {
			id := int32Key(nested(v, "id"))
			switch {
			case parent == "" || id == "":
				c.add("G2", "switchStacks", parent, p+"/id", "invalid_unit_key")
			case keys[parent+","+id]:
				c.add("G2", "switchStacks", parent, p+"/id", "duplicate_unit_key")
			default:
				keys[parent+","+id] = true
			}
		})
	}
	return keys
}

// supportJoins resolves keys supplied by request context and numeric stack units.
func (c *readinessCheck) supportJoins(sections map[string]Section, prefix string, index map[string]map[string]bool, units map[string]bool) {
	for i, item := range sections["deviceStatistics"].Items {
		if id := uuidKey(item.Key); id != "" && !index["devices"][id] {
			c.add("G2", "deviceStatistics", id, fmt.Sprintf("%s/deviceStatistics/items/%d/key", prefix, i), "dangling_join")
		}
	}
	for i, item := range sections["networkReferences"].Items {
		f := item.Projection.Fields
		p := itemFields(prefix+"/networkReferences", i)
		if key := stableKey("networkReferences", "", item); key != "" {
			network, _, _ := strings.Cut(key, ",")
			if !index["networks"][network] {
				c.add("G2", "networkReferences", key, fmt.Sprintf("%s/networkReferences/items/%d/key", prefix, i), "dangling_join")
			}
		}
		kind, _ := f["resourceType"].(string)
		target := map[string]string{"CLIENT": "clients", "DEVICE": "devices", "WIFI": "wifiBroadcasts"}[kind]
		var available map[string]bool
		if target != "" {
			available = index[target]
		}
		c.uuidJoin("G2", "networkReferences", item.Key, p, f, "references/*/referenceId", available)
	}
	for _, name := range []string{"switchStacks", "lags", "mcLagDomains"} {
		for i, item := range sections[name].Items {
			f := item.Projection.Fields
			p := itemFields(prefix+"/"+name, i)
			stack := uuidKey(f["switchStackId"])
			path := "members/*/unitId"
			if name != "lags" {
				path = "lags/*/members/*/unitId"
			}
			if name == "switchStacks" {
				stack = uuidKey(item.Key)
			}
			walkField(f, strings.Split(path, "/"), p, func(v any, p string) {
				id := int32Key(v)
				if id == "" || stack == "" || !units[stack+","+id] {
					c.add("G2", name, item.Key, p, "invalid_or_dangling_unit_join")
				}
			})
		}
	}
}

// uuidJoin looks up present UUIDs. A nil index validates an external UUID without
// implying the referenced resource family was collected.
func (c *readinessCheck) uuidJoin(rule, section, key, pointer string, fields map[string]any, path string, index map[string]bool) {
	walkField(fields, strings.Split(path, "/"), pointer, func(v any, p string) {
		id := uuidKey(v)
		if id == "" {
			c.add(rule, section, key, p, "invalid_join")
		} else if index != nil && !index[id] {
			c.add(rule, section, key, p, "dangling_join")
		}
	})
}

// walkField expands an array step and supplies exact pointers for observed values.
// An absent property contributes no relationship evidence.
func walkField(v any, path []string, pointer string, visit func(any, string)) {
	if len(path) == 0 {
		visit(v, pointer)
		return
	}
	if path[0] == "*" {
		list, ok := v.([]any)
		if !ok {
			visit(nil, pointer)
			return
		}
		for i, item := range list {
			walkField(item, path[1:], pointer+"/"+strconv.Itoa(i), visit)
		}
		return
	}
	object, ok := v.(map[string]any)
	if !ok {
		return
	}
	if child, present := object[path[0]]; present {
		walkField(child, path[1:], pointer+"/"+path[0], visit)
	}
}

// itemFields addresses the stored allowlisted fields rather than the raw response.
func itemFields(pointer string, i int) string {
	return fmt.Sprintf("%s/items/%d/projection/fields", pointer, i)
}

func uuidKey(value any) string {
	text, _ := value.(string)
	if !inventory.ValidUUID(text) {
		return ""
	}
	return strings.ToLower(text)
}

func int32Key(value any) string {
	number, ok := value.(json.Number)
	if !ok {
		return ""
	}
	id, err := strconv.ParseInt(number.String(), 10, 32)
	if err != nil {
		return ""
	}
	return strconv.FormatInt(id, 10)
}
