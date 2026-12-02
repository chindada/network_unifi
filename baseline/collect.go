package baseline

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// CollectOptions selects the scope of one baseline run.
// SiteID empty means every inventory site; ReferenceData adds the DPI and country lists.
// ConnectorConsoleID is scrubbed provenance. ToolVersion is recorded verbatim; Now defaults to [time.Now].
type CollectOptions struct {
	SiteID             string
	ReferenceData      bool
	ConnectorConsoleID string
	ToolVersion        string
	Now                func() time.Time
}

// Collect runs the spec Section 13 read-only GET sequence and returns the snapshot.
// Failures are recorded per section; the error is non-nil only when ctx ends.
// Example: Collect(ctx, c, CollectOptions{SiteID: siteID}).
func Collect(ctx context.Context, c *unifi.Client, opts CollectOptions) (Snapshot, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	s := Snapshot{Schema: SchemaVersion, GeneratedAt: now().UTC().Format(time.RFC3339), ToolVersion: opts.ToolVersion,
		SpecSHA256: catalog.SpecSHA256, ConsoleOrigin: unifi.CloudOrigin, VersionMatch: "unavailable",
		ConnectorConsoleID: c.Scrub(opts.ConnectorConsoleID),
		ReferenceData:      map[string]Section{}}
	if info, err := c.Info(ctx); err == nil {
		s.ApplicationVersion, s.VersionMatch = info.ApplicationVersion, info.VersionMatch
	}
	inv := newAcc(false)
	inv.read(ctx, c, "getSiteOverviewPage", unifi.CallInput{}, "body")
	s.SiteInventory = inv.done()
	known := map[string]bool{}
	canonical := map[string]string{} // lowercase UUID -> inventory key, for case-insensitive selection
	for _, item := range s.SiteInventory.Items {
		known[item.Key] = true
		canonical[strings.ToLower(item.Key)] = item.Key
	}
	if opts.SiteID != "" {
		s.SiteScope = SiteScope{Mode: "explicit", RequestedSiteIDs: []string{opts.SiteID}}
	} else {
		s.SiteScope = SiteScope{Mode: "all", RequestedSiteIDs: []string{}}
		for _, item := range s.SiteInventory.Items {
			s.SiteScope.RequestedSiteIDs = append(s.SiteScope.RequestedSiteIDs, item.Key)
		}
	}
	pending := newAcc(false)
	pending.read(ctx, c, "getPendingDevicePage", unifi.CallInput{}, "body")
	s.PendingDevices = pending.done()
	s.Relationships, s.Observations = pendingLinks(s.PendingDevices, known)
	s.Sites = []SiteSnapshot{}
	for _, id := range s.SiteScope.RequestedSiteIDs {
		if key, ok := canonical[strings.ToLower(id)]; ok {
			s.Sites = append(s.Sites, collectSite(ctx, c, key))
		}
	}
	// Reference data is global and read last, in deterministic spec order.
	for _, ref := range []struct{ name, op string }{
		{sectionDPICategories, catalog.GetDpiApplicationCategories},
		{sectionDPIApplications, catalog.GetDpiApplications},
		{sectionCountries, catalog.GetCountries},
	} {
		if !opts.ReferenceData {
			s.ReferenceData[ref.name] = Section{
				Status:  statusSkipped,
				Reason:  reasonOptionOff,
				Sources: []string{ref.op},
				Items:   []SectionItem{},
			}
			continue
		}
		a := newAcc(false)
		a.pages(ctx, c, ref.op)
		s.ReferenceData[ref.name] = a.done()
	}
	return s, ctx.Err()
}

// collectSite reads one site's sections in spec Section 13 order and builds its graph.
func collectSite(ctx context.Context, c *unifi.Client, site string) SiteSnapshot {
	in := unifi.CallInput{Path: sitePath(site)}
	list := func(op string, volatile bool, detailOp, idParam string) Section {
		a := newAcc(volatile)
		a.read(ctx, c, op, in, "body")
		if detailOp != "" {
			a.details(
				ctx,
				c,
				detailOp,
				func(key string) map[string]string { return siteResourcePath(site, idParam, key) },
			)
		}
		return a.done()
	}
	sec := map[string]Section{}
	sec[sectionNetworks] = list("getNetworksOverviewPage", false, "getNetworkDetails", "networkId")
	sec[sectionNetworkReferences] = collectNetworkReferences(ctx, c, site, sec[sectionNetworks])
	sec["wans"] = list("getWansOverviewPage", false, "", "")
	sec[sectionDevices] = list("getAdoptedDeviceOverviewPage", false, "getAdoptedDeviceDetails", "deviceId")
	stats := newAcc(true)
	stats.sec.Sources = []string{"getAdoptedDeviceLatestStatistics"}
	for _, device := range sec[sectionDevices].Items {
		stats.read(
			ctx,
			c,
			"getAdoptedDeviceLatestStatistics",
			unifi.CallInput{Path: siteResourcePath(site, "deviceId", device.Key)},
			keyFromRequest,
		)
	}
	sec[sectionDeviceStats] = stats.done()
	sec[sectionClients] = list("getConnectedClientOverviewPage", true, "", "")
	sec[sectionWiFi] = list("getWifiBroadcastPage", false, "getWifiBroadcastDetails", "wifiBroadcastId")
	sec[sectionFirewallZones] = list("getFirewallZones", false, "", "")
	sec[sectionFirewallPolicies] = list("getFirewallPolicies", false, "", "")
	ordering := newAcc(false)
	ordering.sec.Sources = []string{"getFirewallPolicyOrdering"}
	for _, pair := range zonePairs(sec[sectionFirewallPolicies]) {
		q := url.Values{"sourceFirewallZoneId": {pair[0]}, "destinationFirewallZoneId": {pair[1]}}
		ordering.read(
			ctx,
			c,
			"getFirewallPolicyOrdering",
			unifi.CallInput{Path: sitePath(site), Query: q},
			keyFromRequest,
		)
	}
	sec[sectionFirewallOrdering] = ordering.done()
	sec["aclRules"] = list("getAclRulePage", false, "", "")
	aclOrder := newAcc(false)
	aclOrder.read(ctx, c, "getAclRuleOrdering", in, keyFromRequest)
	sec[sectionACLOrdering] = aclOrder.done()
	sec["dnsPolicies"] = list("getDnsPolicyPage", false, "", "")
	sec["trafficMatchingLists"] = list("getTrafficMatchingLists", false, "", "")
	sec[sectionStacks] = list("getSwitchStackPage", false, "getSwitchStack", "switchStackId")
	sec[sectionMLAG] = list("getMcLagDomainPage", false, "getMcLagDomain", "mcLagDomainId")
	sec[sectionLAGs] = list("getLagPage", false, "getLag", "lagId")
	sec["vpnServers"] = list("getVpnServerPage", false, "", "")
	sec["siteToSiteVpnTunnels"] = list("getSiteToSiteVpnTunnelPage", false, "", "")
	sec["radiusProfiles"] = list("getRadiusProfileOverviewPage", false, "", "")
	sec["deviceTags"] = list("getDeviceTagPage", false, "", "")
	rels, obs := relate(sec)
	return SiteSnapshot{SiteID: site, Sections: sec, Relationships: rels, Observations: obs}
}

func sitePath(site string) map[string]string {
	return map[string]string{"siteId": site}
}

func siteResourcePath(site, parameter, key string) map[string]string {
	return map[string]string{"siteId": site, parameter: key}
}

// collectNetworkReferences gathers the independently fetched references of each network.
func collectNetworkReferences(ctx context.Context, c *unifi.Client, site string, networks Section) Section {
	refs := newAcc(false)
	refs.sec.Sources = []string{"getNetworkReferences"}
	for _, network := range networks.Items {
		col, err := c.Read(
			ctx,
			"getNetworkReferences",
			unifi.CallInput{Path: siteResourcePath(site, "networkId", network.Key)},
		)
		if err != nil {
			refs.fail(err)
			continue
		}
		parent := col.Items[0].Projection
		resources, _ := parent.Fields["referenceResources"].([]any)
		positions := objectPositions(col.Items[0].Raw())
		var claimed []string
		for i, r := range resources {
			fields, _ := r.(map[string]any)
			kind, _ := fields["resourceType"].(string)
			wire := i // projected resources keep wire order but skip rejected (non-object) entries
			if i < len(positions) {
				wire = positions[i]
			}
			prefix := "/referenceResources/" + strconv.Itoa(wire)
			claimed = append(claimed, prefix+"/")
			refs.sec.Items = append(
				refs.sec.Items,
				SectionItem{Key: network.Key + "," + kind, KeySource: keyFromRequest,
					Projection: inventory.Projection{
						Schema: "Network reference resource",
						Fields: fields,
						Deviations: rebase(
							parent.Deviations,
							prefix,
							true,
						),
						UnknownFields: rebase(parent.UnknownFields, prefix, false),
					}},
			)
		}
		// Envelope and rejected-child deviations have no surviving item: keep them as fixed
		// section diagnostics ("schema_deviation:<code>:<networkId><pointer>"), evaluated as G2.
		for _, d := range parent.Deviations {
			code, pointer, _ := strings.Cut(d, ":")
			if !slices.ContainsFunc(claimed, func(p string) bool { return strings.HasPrefix(pointer, p) }) {
				refs.sec.Warnings = append(refs.sec.Warnings, "schema_deviation:"+code+":"+network.Key+pointer)
			}
		}
	}
	return refs.done()
}

// objectPositions returns the wire indexes of the object elements of referenceResources,
// so a projected resource (non-objects are rejected) maps back to its original position.
func objectPositions(raw []byte) []int {
	var body struct {
		Resources []json.RawMessage `json:"referenceResources"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return nil
	}
	var out []int
	for i, r := range body.Resources {
		if trimmed := bytes.TrimSpace(r); len(trimmed) > 0 && trimmed[0] == '{' {
			out = append(out, i)
		}
	}
	return out
}

// rebase keeps the entries under prefix and makes their pointers relative to it, so a
// flattened network-reference resource keeps its own deviations ("code:/pointer") and
// unknown-field pointers. coded marks "code:pointer" entries.
func rebase(entries []string, prefix string, coded bool) []string {
	var out []string
	for _, entry := range entries {
		code, pointer := "", entry
		if coded {
			code, pointer, _ = strings.Cut(entry, ":")
			code += ":"
		}
		if rest, ok := strings.CutPrefix(pointer, prefix); ok && strings.HasPrefix(rest, "/") {
			out = append(out, code+rest)
		}
	}
	return out
}

// zonePairs returns the distinct, valid (source, destination) zone pairs of the policies.
func zonePairs(policies Section) [][2]string {
	seen := map[[2]string]bool{}
	var pairs [][2]string
	for _, item := range policies.Items {
		src, _ := nested(item.Projection.Fields, "source", "zoneId").(string)
		dst, _ := nested(item.Projection.Fields, "destination", "zoneId").(string)
		pair := [2]string{src, dst}
		if inventory.ValidUUID(src) && inventory.ValidUUID(dst) && !seen[pair] {
			seen[pair] = true
			pairs = append(pairs, pair)
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i][0]+pairs[i][1] < pairs[j][0]+pairs[j][1] })
	return pairs
}

// acc accumulates one section across reads and records its first failure.
type acc struct {
	sec    Section
	failed bool
}

func newAcc(volatile bool) *acc {
	return &acc{sec: Section{Volatile: volatile, Items: []SectionItem{}}}
}

// read appends a typed read's items with the given key source.
func (a *acc) read(ctx context.Context, c *unifi.Client, op string, in unifi.CallInput, keySource string) {
	if len(a.sec.Sources) == 0 || a.sec.Sources[len(a.sec.Sources)-1] != op {
		a.sec.Sources = append(a.sec.Sources, op)
	}
	col, err := c.Read(ctx, op, in)
	for _, item := range col.Items {
		a.sec.Items = append(a.sec.Items, SectionItem{Key: item.Key, KeySource: keySource, Projection: item.Projection})
	}
	a.sec.Warnings = append(a.sec.Warnings, col.Warnings...)
	if err != nil {
		a.fail(err)
	}
}

// pages reads a global reference list (spec Section 13 step 12), which is not a typed
// adapter: it pages through Client.Pages and keeps only the item schema's projection.
func (a *acc) pages(ctx context.Context, c *unifi.Client, op string) {
	a.sec.Sources = append(a.sec.Sources, op)
	spec, _ := inventory.PageItem(op)
	for page, err := range c.Pages(ctx, op, unifi.CallInput{}, 0) {
		if err != nil {
			a.fail(err)
			return
		}
		a.sec.Warnings = append(a.sec.Warnings, page.Warnings...)
		for i, raw := range page.Items {
			projection, _, perr := inventory.Project(spec.Schema, raw)
			if perr != nil {
				a.fail(&unifi.Error{Kind: unifi.Decode, Classification: "projection", OperationID: op})
				continue
			}
			a.sec.Items = append(a.sec.Items, SectionItem{Key: page.Keys[i], KeySource: "body", Projection: projection})
		}
	}
}

// details replaces each listed item's overview projection with its detail projection.
// A failed detail read keeps the overview item and marks the section partial.
func (a *acc) details(ctx context.Context, c *unifi.Client, op string, path func(string) map[string]string) {
	a.sec.Sources = append(a.sec.Sources, op)
	for i, item := range a.sec.Items {
		if item.Key == "" {
			continue
		}
		col, err := c.Read(ctx, op, unifi.CallInput{Path: path(item.Key)})
		if err != nil {
			a.fail(err)
			continue
		}
		a.sec.Items[i].Projection = col.Items[0].Projection
	}
}

func (a *acc) fail(err error) {
	if !a.failed {
		a.sec.Error = sectionError(err)
	}
	a.failed = true
}

// done fixes the status, sorts items by key and sets the count.
func (a *acc) done() Section {
	switch {
	case !a.failed:
		a.sec.Status = "ok"
	case len(a.sec.Items) > 0:
		a.sec.Status = "partial"
	default:
		a.sec.Status = "unavailable"
	}
	sort.SliceStable(a.sec.Items, func(i, j int) bool { return a.sec.Items[i].Key < a.sec.Items[j].Key })
	a.sec.Count = len(a.sec.Items)
	return a.sec
}
