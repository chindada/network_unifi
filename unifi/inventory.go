package unifi

import (
	"context"
	"slices"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// adapterOperations is the spec Section 9 list of the 30 typed baseline GET operations.
var adapterOperations = []string{
	"getInfo", "getSiteOverviewPage", "getNetworksOverviewPage", "getNetworkDetails",
	"getNetworkReferences", "getWansOverviewPage", "getAdoptedDeviceOverviewPage",
	"getAdoptedDeviceDetails", "getAdoptedDeviceLatestStatistics", "getPendingDevicePage",
	"getConnectedClientOverviewPage", "getWifiBroadcastPage", "getWifiBroadcastDetails",
	"getFirewallZones", "getFirewallPolicies", "getFirewallPolicyOrdering", "getAclRulePage",
	"getAclRuleOrdering", "getDnsPolicyPage", "getTrafficMatchingLists", "getSwitchStackPage",
	"getSwitchStack", "getMcLagDomainPage", "getMcLagDomain", "getLagPage", "getLag",
	"getVpnServerPage", "getSiteToSiteVpnTunnelPage", "getRadiusProfileOverviewPage", "getDeviceTagPage",
}

// requestKeys derive the stable key of single-object reads from the request, because
// their response bodies carry no key (spec Section 13.1: statistics, references, ordering).
var requestKeys = map[string]func(CallInput) string{
	"getNetworkDetails":                func(in CallInput) string { return in.Path["networkId"] },
	"getNetworkReferences":             func(in CallInput) string { return in.Path["networkId"] },
	"getAdoptedDeviceDetails":          func(in CallInput) string { return in.Path["deviceId"] },
	"getAdoptedDeviceLatestStatistics": func(in CallInput) string { return in.Path["deviceId"] },
	"getWifiBroadcastDetails":          func(in CallInput) string { return in.Path["wifiBroadcastId"] },
	"getSwitchStack":                   func(in CallInput) string { return in.Path["switchStackId"] },
	"getMcLagDomain":                   func(in CallInput) string { return in.Path["mcLagDomainId"] },
	"getLag":                           func(in CallInput) string { return in.Path["lagId"] },
	"getAclRuleOrdering":               func(in CallInput) string { return in.Path["siteId"] },
	"getFirewallPolicyOrdering": func(in CallInput) string {
		return in.Query.Get("sourceFirewallZoneId") + "," + in.Query.Get("destinationFirewallZoneId")
	},
}

// AdapterOperations lists the typed baseline operations that Read accepts.
func AdapterOperations() []string { return slices.Clone(adapterOperations) }

// Collection is the typed result of Read: keyed projections plus fixed paging warnings.
// Items keep raw bytes in memory only (inventory.Item.Raw); JSON shows projections.
type Collection struct {
	OperationID string           `json:"operationId"`
	Schema      string           `json:"schema"`
	Items       []inventory.Item `json:"items"`
	Warnings    []string         `json:"warnings,omitempty"`
	Requests    int              `json:"requests"`
}

// Read performs one typed adapter read: paged operations are fully traversed with the
// documented default page size, single-object operations are fetched once. Each object is
// projected with its exact archived schema name and keyed per spec Section 13.1.
// On a paging failure the items read so far are returned together with the error.
// Example: c.Read(ctx, "getNetworkDetails", CallInput{Path: map[string]string{"siteId": s, "networkId": n}}).
func (c *Client) Read(ctx context.Context, id string, in CallInput) (Collection, error) {
	op, found := catalog.Lookup(id)
	if !found {
		return Collection{OperationID: id}, &Error{Kind: UnknownOperation}
	}
	col := Collection{OperationID: id}
	if !slices.Contains(adapterOperations, id) {
		e := c.operationError(InvalidParameter, op)
		e.Message = "not a typed adapter operation"
		return col, e
	}
	decodeErr := func() error {
		e := c.operationError(Decode, op)
		e.Classification = "projection"
		return e
	}
	if spec, paged := inventory.PageItem(id); paged {
		col.Schema = spec.Schema
		for page, err := range c.Pages(ctx, id, in, 0) {
			if err != nil {
				return col, err
			}
			col.Requests++
			col.Warnings = append(col.Warnings, page.Warnings...)
			for i, raw := range page.Items {
				projection, _, err := inventory.Project(spec.Schema, raw)
				if err != nil {
					return col, decodeErr()
				}
				col.Items = append(col.Items, inventory.NewItem(page.Keys[i], projection, raw))
			}
		}
		return col, nil
	}
	col.Schema = op.ResponseSchema
	resp, err := c.Call(ctx, id, in)
	if err != nil {
		return col, err
	}
	col.Requests = 1
	body := resp.RawBody()
	projection, ok, err := inventory.Project(op.ResponseSchema, body)
	if err != nil || !ok {
		return col, decodeErr()
	}
	key := ""
	if derive, ok := requestKeys[id]; ok {
		key = derive(in)
	}
	col.Items = []inventory.Item{inventory.NewItem(key, projection, body)}
	return col, nil
}

// AppInfo is the getInfo result and its spec Section 12 version classification.
// It is the inventory type, so Info returns inventory.AppInfo as spec Section 9 requires.
type AppInfo = inventory.AppInfo

// Info reads getInfo and classifies applicationVersion against the pinned archive.
func (c *Client) Info(ctx context.Context) (AppInfo, error) {
	col, err := c.Read(ctx, catalog.GetInfo, CallInput{})
	if err != nil {
		return AppInfo{}, err
	}
	version, _ := col.Items[0].Projection.Fields["applicationVersion"].(string)
	// The match uses the received text; the returned text is scrubbed of the configured key.
	return AppInfo{ApplicationVersion: c.Scrub(version), VersionMatch: inventory.VersionMatch(version)}, nil
}
