package unifi

import (
	"context"
	"slices"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// AdapterOperations lists the typed baseline operations that Read accepts (spec Section 9).
func AdapterOperations() []string {
	return []string{
		catalog.GetInfo,
		catalog.GetSiteOverviewPage,
		catalog.GetNetworksOverviewPage,
		catalog.GetNetworkDetails,
		catalog.GetNetworkReferences,
		catalog.GetWansOverviewPage,
		catalog.GetAdoptedDeviceOverviewPage,
		catalog.GetAdoptedDeviceDetails,
		catalog.GetAdoptedDeviceLatestStatistics,
		catalog.GetPendingDevicePage,
		catalog.GetConnectedClientOverviewPage,
		catalog.GetWifiBroadcastPage,
		catalog.GetWifiBroadcastDetails,
		catalog.GetFirewallZones,
		catalog.GetFirewallPolicies,
		catalog.GetFirewallPolicyOrdering,
		catalog.GetAclRulePage,
		catalog.GetAclRuleOrdering,
		catalog.GetDnsPolicyPage,
		catalog.GetTrafficMatchingLists,
		catalog.GetSwitchStackPage,
		catalog.GetSwitchStack,
		catalog.GetMcLagDomainPage,
		catalog.GetMcLagDomain,
		catalog.GetLagPage,
		catalog.GetLag,
		catalog.GetVpnServerPage,
		catalog.GetSiteToSiteVpnTunnelPage,
		catalog.GetRadiusProfileOverviewPage,
		catalog.GetDeviceTagPage,
	}
}

// requestKey derives the stable key of a single-object read when it is request-scoped.
func requestKey(id string, in CallInput) string {
	switch id {
	case catalog.GetNetworkDetails, catalog.GetNetworkReferences:
		return in.Path["networkId"]
	case catalog.GetAdoptedDeviceDetails, catalog.GetAdoptedDeviceLatestStatistics:
		return in.Path["deviceId"]
	case catalog.GetWifiBroadcastDetails:
		return in.Path["wifiBroadcastId"]
	case catalog.GetSwitchStack:
		return in.Path["switchStackId"]
	case catalog.GetMcLagDomain:
		return in.Path["mcLagDomainId"]
	case catalog.GetLag:
		return in.Path["lagId"]
	case catalog.GetAclRuleOrdering:
		return in.Path["siteId"]
	case catalog.GetFirewallPolicyOrdering:
		return in.Query.Get("sourceFirewallZoneId") + "," + in.Query.Get("destinationFirewallZoneId")
	default:
		return ""
	}
}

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
	if !slices.Contains(AdapterOperations(), id) {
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
				projection, _, projectErr := inventory.Project(spec.Schema, raw)
				if projectErr != nil {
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
	key := requestKey(id, in)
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
