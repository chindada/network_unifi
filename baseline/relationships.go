package baseline

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/chindada/network_unifi/unifi/inventory"
)

// graph builds one site's evidence graph (spec Section 13.3).
//
// Design: every join resolves only against the same site's sections; a present but
// unresolved or malformed ID yields a "dangling" observation and an unknown edge. No edge
// is ever derived from IP, MAC or VLAN values: VLAN and prefix facts become observations.
type graph struct {
	index map[string]map[string]bool
	rels  []Relationship
	obs   []Observation
}

// relate returns the sorted relationships and observations for one site.
func relate(sections map[string]Section) ([]Relationship, []Observation) {
	g := indexGraph(sections)
	g.logicalLinks(sections)
	g.physicalLinks(sections)
	g.vlanAndPrefixObservations(sections[sectionNetworks])
	return g.sorted()
}

// indexGraph builds the site-local lookup for resources and stack units.
func indexGraph(sections map[string]Section) *graph {
	g := &graph{index: map[string]map[string]bool{}}
	for name, sec := range sections {
		g.index[name] = map[string]bool{}
		for _, item := range sec.Items {
			g.index[name][item.Key] = true
		}
	}
	g.index["switchStackUnits"] = map[string]bool{}
	for _, stack := range sections[sectionStacks].Items {
		for _, unit := range objects(stack.Projection.Fields["units"]) {
			if id, ok := unit["id"].(json.Number); ok {
				g.index["switchStackUnits"][stack.Key+","+id.String()] = true
			}
		}
	}
	return g
}

func eachItem(sections map[string]Section, name string, fn func(item SectionItem, f map[string]any, op string)) {
	sec := sections[name]
	op := ""
	if len(sec.Sources) > 0 {
		op = sec.Sources[len(sec.Sources)-1]
	}
	for _, item := range sec.Items {
		fn(item, item.Projection.Fields, op)
	}
}

func (g *graph) logicalLinks(sections map[string]Section) {
	eachItem(sections, sectionNetworks, func(item SectionItem, f map[string]any, op string) {
		g.ref("logical", sectionNetworks, item.Key, sectionFirewallZones, f["zoneId"], op, "/zoneId")
		if item.Projection.Variant == "SWITCH" {
			g.ref("logical", sectionNetworks, item.Key, sectionDevices, f["deviceId"], op, "/deviceId")
		}
		g.ref(
			"logical",
			sectionNetworks,
			item.Key,
			"wans",
			nested(f, "ipv6Configuration", "prefixDelegationWanInterfaceId"),
			op,
			"/ipv6Configuration/prefixDelegationWanInterfaceId",
		)
	})
	eachItem(sections, sectionFirewallZones, func(item SectionItem, f map[string]any, op string) {
		g.refs(sectionFirewallZones, item.Key, sectionNetworks, f["networkIds"], op, "/networkIds")
	})
	eachItem(sections, sectionWiFi, func(item SectionItem, f map[string]any, op string) {
		network, _ := f["network"].(map[string]any)
		switch network["type"] {
		case "SPECIFIC":
			g.ref("logical", sectionWiFi, item.Key, sectionNetworks, network["networkId"], op, "/network/networkId")
		case "NATIVE":
			g.edge("logical", "advisory", sectionWiFi, item.Key, sectionNetworks, "", "native_network", op, "/network")
		default:
			g.edge(
				"logical",
				"unknown",
				sectionWiFi,
				item.Key,
				sectionNetworks,
				"",
				"network_not_reported",
				op,
				"/network",
			)
		}
		filter, _ := f["broadcastingDeviceFilter"].(map[string]any)
		g.advisory(
			sectionWiFi,
			item.Key,
			sectionDevices,
			filter["deviceIds"],
			op,
			"/broadcastingDeviceFilter/deviceIds",
		)
		g.advisory(
			sectionWiFi,
			item.Key,
			"deviceTags",
			filter["deviceTagIds"],
			op,
			"/broadcastingDeviceFilter/deviceTagIds",
		)
	})
	eachItem(sections, sectionFirewallPolicies, func(item SectionItem, f map[string]any, op string) {
		g.ref(
			"logical",
			sectionFirewallPolicies,
			item.Key,
			sectionFirewallZones,
			nested(f, "source", "zoneId"),
			op,
			"/source/zoneId",
		)
		g.ref(
			"logical",
			sectionFirewallPolicies,
			item.Key,
			sectionFirewallZones,
			nested(f, "destination", "zoneId"),
			op,
			"/destination/zoneId",
		)
	})
	eachItem(sections, sectionFirewallOrdering, func(item SectionItem, f map[string]any, op string) {
		for _, side := range []string{"beforeSystemDefined", "afterSystemDefined"} {
			g.refs(
				sectionFirewallOrdering,
				item.Key,
				sectionFirewallPolicies,
				nested(f, "orderedFirewallPolicyIds", side),
				op,
				"/orderedFirewallPolicyIds/"+side,
			)
		}
	})
	eachItem(sections, sectionACLOrdering, func(item SectionItem, f map[string]any, op string) {
		g.refs(sectionACLOrdering, item.Key, "aclRules", f["orderedAclRuleIds"], op, "/orderedAclRuleIds")
	})
	eachItem(sections, "deviceTags", func(item SectionItem, f map[string]any, op string) {
		g.refs("deviceTags", item.Key, sectionDevices, f["deviceIds"], op, "/deviceIds")
	})
	eachItem(sections, sectionNetworkReferences, g.networkReferences)
}

func (g *graph) networkReferences(item SectionItem, f map[string]any, op string) {
	kind, _ := f["resourceType"].(string)
	target := networkReferenceSection(kind)
	refs := objects(f["references"])
	if len(refs) == 0 {
		g.edge(
			"logical",
			"advisory",
			sectionNetworkReferences,
			item.Key,
			"external:"+kind,
			"",
			"count_only",
			op,
			"/referenceCount",
		)
	}
	for i, ref := range refs {
		pointer := "/references/" + strconv.Itoa(i) + "/referenceId"
		if target == "" {
			id, _ := ref["referenceId"].(string)
			g.edge(
				"logical",
				"formal",
				sectionNetworkReferences,
				item.Key,
				"external:"+kind,
				id,
				"not_collected",
				op,
				pointer,
			)
			continue
		}
		g.ref("logical", sectionNetworkReferences, item.Key, target, ref["referenceId"], op, pointer)
	}
}

func (g *graph) physicalLinks(sections map[string]Section) {
	eachItem(sections, sectionDevices, func(item SectionItem, f map[string]any, op string) {
		if uplink := nested(f, "uplink", "deviceId"); uplink != nil {
			g.ref("physical", sectionDevices, item.Key, sectionDevices, uplink, op, "/uplink/deviceId")
		} else {
			g.edge(
				"physical",
				"unknown",
				sectionDevices,
				item.Key,
				sectionDevices,
				"",
				"uplink_not_reported",
				op,
				"/uplink",
			)
		}
	})
	eachItem(sections, sectionClients, func(item SectionItem, f map[string]any, op string) {
		g.ref("physical", sectionClients, item.Key, sectionDevices, f["uplinkDeviceId"], op, "/uplinkDeviceId")
	})
	eachItem(sections, sectionLAGs, func(item SectionItem, f map[string]any, op string) {
		g.ref("physical", sectionLAGs, item.Key, sectionStacks, f["switchStackId"], op, "/switchStackId")
		g.ref("physical", sectionLAGs, item.Key, sectionMLAG, f["mcLagDomainId"], op, "/mcLagDomainId")
		stack, _ := f["switchStackId"].(string)
		g.members(sectionLAGs, item.Key, stack, f["members"], op, "/members")
	})
	eachItem(sections, sectionStacks, func(item SectionItem, f map[string]any, op string) {
		g.ref("physical", sectionStacks, item.Key, sectionDevices, f["deviceId"], op, "/deviceId")
		for i, lag := range objects(f[sectionLAGs]) {
			id, _ := lag["id"].(string)
			g.members(sectionLAGs, id, item.Key, lag["members"], op, "/lags/"+strconv.Itoa(i)+"/members")
		}
	})
	eachItem(sections, sectionMLAG, func(item SectionItem, f map[string]any, op string) {
		for i, peer := range objects(f["peers"]) {
			g.ref(
				"physical",
				sectionMLAG,
				item.Key,
				sectionDevices,
				peer["deviceId"],
				op,
				"/peers/"+strconv.Itoa(i)+"/deviceId",
			)
		}
		for i, lag := range objects(f[sectionLAGs]) {
			id, _ := lag["id"].(string)
			g.members(sectionLAGs, id, "", lag["members"], op, "/lags/"+strconv.Itoa(i)+"/members")
		}
	})
}

// members links LAG members: deviceId members to devices, unitId members to the units of
// stack (the LAG's own switchStackId or its parent stack). A unitId is a join, never a key.
func (g *graph) members(from, key, stack string, value any, op, pointer string) {
	for i, m := range objects(value) {
		p := pointer + "/" + strconv.Itoa(i)
		if m["deviceId"] != nil {
			g.ref("physical", from, key, sectionDevices, m["deviceId"], op, p+"/deviceId")
		}
		if unit, ok := m["unitId"].(json.Number); ok {
			g.resolve("physical", "formal", from, key, "switchStackUnits", stack+","+unit.String(), op, p+"/unitId")
		}
	}
}

// ref adds a formal edge for a single UUID value; absent values add nothing.
func (g *graph) ref(layer, from, key, to string, value any, op, pointer string) {
	if value == nil {
		return
	}
	id, _ := value.(string)
	if !inventory.ValidUUID(id) {
		g.dangling(layer, from, key, to, op, pointer)
		return
	}
	g.resolve(layer, "formal", from, key, to, id, op, pointer)
}

// refs adds formal edges for an array of UUIDs.
func (g *graph) refs(from, key, to string, value any, op, pointer string) {
	list, _ := value.([]any)
	for i, v := range list {
		g.ref("logical", from, key, to, v, op, pointer+"/"+strconv.Itoa(i))
	}
}

// advisory adds advisory edges (configured scope, not proof of a link) for UUID arrays.
func (g *graph) advisory(from, key, to string, value any, op, pointer string) {
	list, _ := value.([]any)
	for i, v := range list {
		id, _ := v.(string)
		p := pointer + "/" + strconv.Itoa(i)
		if !inventory.ValidUUID(id) {
			g.dangling("logical", from, key, to, op, p)
			continue
		}
		g.resolve("logical", "advisory", from, key, to, id, op, p)
	}
}

// resolve adds the edge when target exists in the same site, otherwise a dangling finding.
func (g *graph) resolve(layer, basis, from, key, to, target, op, pointer string) {
	if g.index[to][target] {
		g.edge(layer, basis, from, key, to, target, "", op, pointer)
		return
	}
	g.dangling(layer, from, key, to, op, pointer)
}

func (g *graph) dangling(layer, from, key, to, op, pointer string) {
	g.obs = append(g.obs, Observation{Code: "dangling", Section: from, Key: key, Pointer: pointer})
	g.edge(layer, "unknown", from, key, to, "", "dangling", op, pointer)
}

func (g *graph) edge(layer, basis, from, key, to, target, reason, op, pointer string) {
	g.rels = append(
		g.rels,
		Relationship{Layer: layer, Basis: basis, From: Endpoint{from, key}, To: Endpoint{to, target},
			Reason: reason, Source: inventory.Source{OperationID: op, Pointer: pointer}},
	)
}

// vlanAndPrefixObservations reports duplicate VLAN IDs and overlapping configured prefixes
// (primary and additional, per family) for every pair in the site, including two prefixes
// of the same network, citing both sources.
func (g *graph) vlanAndPrefixObservations(networks Section) {
	vlans := map[string][]string{}
	var records []networkPrefix
	for _, item := range networks.Items {
		if vlan, ok := item.Projection.Fields["vlanId"].(json.Number); ok {
			vlans[vlan.String()] = append(vlans[vlan.String()], item.Key)
		}
		for _, a := range item.Projection.Addressing {
			if p, err := netip.ParsePrefix(a.Prefix); err == nil && a.Evidence == "configured" {
				records = append(records, networkPrefix{item.Key, p, a.Source})
			}
		}
	}
	for vlan, keys := range vlans {
		if len(keys) > 1 {
			sort.Strings(keys)
			g.obs = append(
				g.obs,
				Observation{
					Code:    "duplicate_vlan",
					Section: sectionNetworks,
					Key:     vlan + ":" + strings.Join(keys, ","),
				},
			)
		}
	}
	g.prefixOverlaps(records)
}

type networkPrefix struct {
	key    string
	prefix netip.Prefix
	source inventory.Source
}

// prefixOverlaps compares pairs by address family and retains both evidence sources.
func (g *graph) prefixOverlaps(records []networkPrefix) {
	for i := range records {
		for j := i + 1; j < len(records); j++ {
			a, b := records[i], records[j]
			if a.prefix.Addr().Is4() != b.prefix.Addr().Is4() || !a.prefix.Overlaps(b.prefix) {
				continue
			}
			if b.key < a.key {
				a, b = b, a
			}
			g.obs = append(
				g.obs,
				Observation{Code: "prefix_overlap", Section: sectionNetworks, Key: a.key + "," + b.key,
					Sources: []inventory.Source{a.source, b.source}},
			)
		}
	}
}

// sorted returns deterministic, non-nil relationship and observation lists.
func (g *graph) sorted() ([]Relationship, []Observation) {
	rels := append([]Relationship{}, g.rels...)
	obs := append([]Observation{}, g.obs...)
	sort.SliceStable(rels, func(i, j int) bool { return relKey(rels[i]) < relKey(rels[j]) })
	sort.SliceStable(obs, func(i, j int) bool {
		x, y := obs[i], obs[j]
		return x.Code+"\x00"+x.Key+"\x00"+x.Pointer+"\x00"+sourcesKey(
			x.Sources,
		) < y.Code+"\x00"+y.Key+"\x00"+y.Pointer+"\x00"+sourcesKey(
			y.Sources,
		)
	})
	return rels, obs
}

func relKey(r Relationship) string {
	return strings.Join([]string{r.From.Section, r.From.Key, r.Source.Pointer, r.To.Section, r.To.Key, r.Basis}, "\x00")
}

func sourcesKey(s []inventory.Source) string {
	parts := make([]string, len(s))
	for i, src := range s {
		parts[i] = src.Pointer
	}
	return strings.Join(parts, ",")
}

// pendingLinks links global pending devices to sites by explicit adoptionTargetSiteIds,
// checked against the complete site inventory. An empty list is recorded as unassigned.
func pendingLinks(pending Section, known map[string]bool) ([]Relationship, []Observation) {
	g := &graph{index: map[string]map[string]bool{"siteInventory": known}}
	for _, item := range pending.Items {
		targets, ok := item.Projection.Fields["adoptionTargetSiteIds"].([]any)
		if ok && len(targets) == 0 {
			g.obs = append(
				g.obs,
				Observation{
					Code:    "unassigned",
					Section: "pendingDevices",
					Key:     item.Key,
					Pointer: "/adoptionTargetSiteIds",
				},
			)
		}
		g.refs(
			"pendingDevices",
			item.Key,
			"siteInventory",
			targets,
			"getPendingDevicePage",
			"/adoptionTargetSiteIds",
		)
	}
	return g.sorted()
}

// nested walks string keys through decoded projection objects.
func nested(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// objects returns the object elements of a decoded array.
func objects(v any) []map[string]any {
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
