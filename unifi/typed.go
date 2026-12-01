package unifi

import (
	"context"
	"net/url"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// readTyped runs the projection Read and decodes each allowlisted item into the
// generated model T with inventory.Typed. It adds no second raw decoding path: raw bytes
// stay behind Read's Item.Raw, and a model that cannot hold a projected value is a
// decode error. Items read before a paging failure are returned with that error.
func readTyped[T any](ctx context.Context, c *Client, id string, in CallInput) ([]T, error) {
	col, err := c.Read(ctx, id, in)
	out := make([]T, 0, len(col.Items))
	for _, item := range col.Items {
		// TypedScrubbed removes the configured key from the complete typed field tree,
		// after addressing is rebuilt and before decoding; Item.Raw keeps the raw boundary.
		value, decodeErr := inventory.TypedScrubbed[T](item.Projection, c.Scrub)
		if decodeErr != nil {
			op, _ := catalog.Lookup(id)
			e := c.operationError(Decode, op)
			e.Classification = "typed_model"
			return out, e
		}
		out = append(out, value)
	}
	return out, err
}

// readOne returns the single typed object of a non-paged adapter.
func readOne[T any](ctx context.Context, c *Client, id string, in CallInput) (T, error) {
	items, err := readTyped[T](ctx, c, id, in)
	if err != nil || len(items) == 0 {
		var zero T
		return zero, err
	}
	return items[0], nil
}

func site(siteID string, kv ...string) CallInput {
	path := map[string]string{"siteId": siteID}
	for i := 0; i+1 < len(kv); i += 2 {
		path[kv[i]] = kv[i+1]
	}
	return CallInput{Path: path}
}

// The typed adapters below cover the 30 spec Section 9 operations (Info is in inventory.go).
// Paged operations return every item; each method's model is generated in typed_gen.go.

// Sites lists sites (getSiteOverviewPage).
func (c *Client) Sites(ctx context.Context) ([]inventory.SiteOverview, error) {
	return readTyped[inventory.SiteOverview](ctx, c, "getSiteOverviewPage", CallInput{})
}

// Networks lists a site's networks as the "Network overview" union (getNetworksOverviewPage).
func (c *Client) Networks(ctx context.Context, siteID string) ([]inventory.Network, error) {
	return readTyped[inventory.Network](ctx, c, "getNetworksOverviewPage", site(siteID))
}

// NetworkDetails reads one network as the "Network details" union (getNetworkDetails).
func (c *Client) NetworkDetails(ctx context.Context, siteID, networkID string) (inventory.NetworkDetails, error) {
	return readOne[inventory.NetworkDetails](ctx, c, "getNetworkDetails", site(siteID, "networkId", networkID))
}

// NetworkReferences reads what references a network (getNetworkReferences).
func (c *Client) NetworkReferences(ctx context.Context, siteID, networkID string) (inventory.NetworkReferences, error) {
	return readOne[inventory.NetworkReferences](ctx, c, "getNetworkReferences", site(siteID, "networkId", networkID))
}

// WANs lists WAN interfaces (getWansOverviewPage).
func (c *Client) WANs(ctx context.Context, siteID string) ([]inventory.WANOverview, error) {
	return readTyped[inventory.WANOverview](ctx, c, "getWansOverviewPage", site(siteID))
}

// Devices lists adopted devices (getAdoptedDeviceOverviewPage).
func (c *Client) Devices(ctx context.Context, siteID string) ([]inventory.AdoptedDeviceOverview, error) {
	return readTyped[inventory.AdoptedDeviceOverview](ctx, c, "getAdoptedDeviceOverviewPage", site(siteID))
}

// DeviceDetails reads one adopted device (getAdoptedDeviceDetails).
func (c *Client) DeviceDetails(ctx context.Context, siteID, deviceID string) (inventory.AdoptedDeviceDetails, error) {
	return readOne[inventory.AdoptedDeviceDetails](
		ctx,
		c,
		"getAdoptedDeviceDetails",
		site(siteID, "deviceId", deviceID),
	)
}

// DeviceLatestStatistics reads a device's latest statistics (getAdoptedDeviceLatestStatistics).
func (c *Client) DeviceLatestStatistics(
	ctx context.Context,
	siteID, deviceID string,
) (inventory.LatestStatisticsForADevice, error) {
	return readOne[inventory.LatestStatisticsForADevice](
		ctx,
		c,
		"getAdoptedDeviceLatestStatistics",
		site(siteID, "deviceId", deviceID),
	)
}

// PendingDevices lists devices pending adoption across sites (getPendingDevicePage).
func (c *Client) PendingDevices(ctx context.Context) ([]inventory.DevicePendingAdoption, error) {
	return readTyped[inventory.DevicePendingAdoption](ctx, c, "getPendingDevicePage", CallInput{})
}

// Clients lists connected clients as the "Client overview" union (getConnectedClientOverviewPage).
func (c *Client) Clients(ctx context.Context, siteID string) ([]inventory.ClientOverview, error) {
	return readTyped[inventory.ClientOverview](ctx, c, "getConnectedClientOverviewPage", site(siteID))
}

// WifiBroadcasts lists Wi-Fi broadcasts (getWifiBroadcastPage).
func (c *Client) WifiBroadcasts(ctx context.Context, siteID string) ([]inventory.WifiBroadcastOverview, error) {
	return readTyped[inventory.WifiBroadcastOverview](ctx, c, "getWifiBroadcastPage", site(siteID))
}

// WifiBroadcastDetails reads one Wi-Fi broadcast; passphrases are redaction markers (getWifiBroadcastDetails).
func (c *Client) WifiBroadcastDetails(
	ctx context.Context,
	siteID, wifiBroadcastID string,
) (inventory.WifiBroadcastDetails, error) {
	return readOne[inventory.WifiBroadcastDetails](
		ctx,
		c,
		"getWifiBroadcastDetails",
		site(siteID, "wifiBroadcastId", wifiBroadcastID),
	)
}

// FirewallZones lists firewall zones (getFirewallZones).
func (c *Client) FirewallZones(ctx context.Context, siteID string) ([]inventory.FirewallZone, error) {
	return readTyped[inventory.FirewallZone](ctx, c, "getFirewallZones", site(siteID))
}

// FirewallPolicies lists firewall policies (getFirewallPolicies).
func (c *Client) FirewallPolicies(ctx context.Context, siteID string) ([]inventory.FirewallPolicy, error) {
	return readTyped[inventory.FirewallPolicy](ctx, c, "getFirewallPolicies", site(siteID))
}

// FirewallPolicyOrdering reads the ordering for one zone pair (getFirewallPolicyOrdering).
func (c *Client) FirewallPolicyOrdering(
	ctx context.Context,
	siteID, sourceZoneID, destinationZoneID string,
) (inventory.IntegrationFirewallPolicyOrderingDto, error) {
	in := site(siteID)
	in.Query = url.Values{"sourceFirewallZoneId": {sourceZoneID}, "destinationFirewallZoneId": {destinationZoneID}}
	return readOne[inventory.IntegrationFirewallPolicyOrderingDto](ctx, c, "getFirewallPolicyOrdering", in)
}

// ACLRules lists ACL rules (getAclRulePage).
func (c *Client) ACLRules(ctx context.Context, siteID string) ([]inventory.ACLRuleObject, error) {
	return readTyped[inventory.ACLRuleObject](ctx, c, "getAclRulePage", site(siteID))
}

// ACLRuleOrdering reads the site's ACL rule ordering (getAclRuleOrdering).
func (c *Client) ACLRuleOrdering(ctx context.Context, siteID string) (inventory.ACLRuleOrdering, error) {
	return readOne[inventory.ACLRuleOrdering](ctx, c, "getAclRuleOrdering", site(siteID))
}

// DNSPolicies lists DNS policies (getDnsPolicyPage).
func (c *Client) DNSPolicies(ctx context.Context, siteID string) ([]inventory.DNSPolicy, error) {
	return readTyped[inventory.DNSPolicy](ctx, c, "getDnsPolicyPage", site(siteID))
}

// TrafficMatchingLists lists traffic matching lists (getTrafficMatchingLists).
func (c *Client) TrafficMatchingLists(ctx context.Context, siteID string) ([]inventory.TrafficMatchingList, error) {
	return readTyped[inventory.TrafficMatchingList](ctx, c, "getTrafficMatchingLists", site(siteID))
}

// SwitchStacks lists switch stacks (getSwitchStackPage).
func (c *Client) SwitchStacks(ctx context.Context, siteID string) ([]inventory.IntegrationSwitchStackDto, error) {
	return readTyped[inventory.IntegrationSwitchStackDto](ctx, c, "getSwitchStackPage", site(siteID))
}

// SwitchStack reads one switch stack (getSwitchStack).
func (c *Client) SwitchStack(
	ctx context.Context,
	siteID, switchStackID string,
) (inventory.IntegrationSwitchStackDto, error) {
	return readOne[inventory.IntegrationSwitchStackDto](
		ctx,
		c,
		"getSwitchStack",
		site(siteID, "switchStackId", switchStackID),
	)
}

// MCLagDomains lists MC-LAG domains (getMcLagDomainPage).
func (c *Client) MCLagDomains(ctx context.Context, siteID string) ([]inventory.IntegrationMcLagDomainDto, error) {
	return readTyped[inventory.IntegrationMcLagDomainDto](ctx, c, "getMcLagDomainPage", site(siteID))
}

// MCLagDomain reads one MC-LAG domain (getMcLagDomain).
func (c *Client) MCLagDomain(
	ctx context.Context,
	siteID, mcLagDomainID string,
) (inventory.IntegrationMcLagDomainDto, error) {
	return readOne[inventory.IntegrationMcLagDomainDto](
		ctx,
		c,
		"getMcLagDomain",
		site(siteID, "mcLagDomainId", mcLagDomainID),
	)
}

// LAGs lists LAGs as the "LAG details" union (getLagPage).
func (c *Client) LAGs(ctx context.Context, siteID string) ([]inventory.LAGDetails, error) {
	return readTyped[inventory.LAGDetails](ctx, c, "getLagPage", site(siteID))
}

// LAG reads one LAG (getLag).
func (c *Client) LAG(ctx context.Context, siteID, lagID string) (inventory.LAGDetails, error) {
	return readOne[inventory.LAGDetails](ctx, c, "getLag", site(siteID, "lagId", lagID))
}

// VPNServers lists VPN servers (getVpnServerPage).
func (c *Client) VPNServers(ctx context.Context, siteID string) ([]inventory.VPNServerOverview, error) {
	return readTyped[inventory.VPNServerOverview](ctx, c, "getVpnServerPage", site(siteID))
}

// SiteToSiteVPNTunnels lists site-to-site VPN tunnels (getSiteToSiteVpnTunnelPage).
func (c *Client) SiteToSiteVPNTunnels(
	ctx context.Context,
	siteID string,
) ([]inventory.SiteToSiteVPNTunnelOverview, error) {
	return readTyped[inventory.SiteToSiteVPNTunnelOverview](ctx, c, "getSiteToSiteVpnTunnelPage", site(siteID))
}

// RadiusProfiles lists RADIUS profile identities (getRadiusProfileOverviewPage).
func (c *Client) RadiusProfiles(ctx context.Context, siteID string) ([]inventory.RadiusProfileOverview, error) {
	return readTyped[inventory.RadiusProfileOverview](ctx, c, "getRadiusProfileOverviewPage", site(siteID))
}

// DeviceTags lists device tags (getDeviceTagPage).
func (c *Client) DeviceTags(ctx context.Context, siteID string) ([]inventory.DeviceTag, error) {
	return readTyped[inventory.DeviceTag](ctx, c, "getDeviceTagPage", site(siteID))
}
