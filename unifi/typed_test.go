package unifi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/unifi"

	"github.com/chindada/network_unifi/unifi/inventory"
)

// TestTypedAdapters is a consumer-side check of the spec Section 9 typed API.
func TestTypedAdapters(t *testing.T) {
	t.Parallel()

	c, _, _ := pageServer(t, func(_, _ int, q url.Values) (int, string) {
		if q.Has("offset") {
			item := func(i int) string {
				return `{"management":"UNMANAGED","id":"` + itemID(
					i,
				) + `","name":"v","enabled":true,"vlanId":3,"default":false,"metadata":{"origin":"USER_DEFINED"}}`
			}
			return 200, `{"offset":0,"limit":25,"count":2,"totalCount":2,"data":[` + item(1) + `,` + item(2) + `]}`
		}
		return 200, `{"applicationVersion":"11.0.104","uptimeSec":7,"interfaces":{}}`
	})
	ctx := context.Background()
	networks, err := c.Networks(ctx, testSite)
	var _ = networks
	if err != nil || len(networks) != 2 || networks[0].Variant != "UNMANAGED" ||
		networks[0].UnmanagedNetworkOverview == nil {
		t.Fatalf("networks %+v err %v", networks, err)
	}
	var info inventory.AppInfo
	info, err = c.Info(ctx)
	if err != nil || info.VersionMatch != "exact" {
		t.Fatalf("info %+v err %v", info, err)
	}
	stats, err := c.DeviceLatestStatistics(ctx, testSite, itemID(9))
	if err != nil || stats.UptimeSec.String() != "7" {
		t.Fatalf("stats %+v err %v", stats, err)
	}
	adapters := []any{
		c.Info,
		c.Sites,
		c.Networks,
		c.NetworkDetails,
		c.NetworkReferences,
		c.WANs,
		c.Devices,
		c.DeviceDetails,
		c.DeviceLatestStatistics,
		c.PendingDevices,
		c.Clients,
		c.WifiBroadcasts,
		c.WifiBroadcastDetails,
		c.FirewallZones,
		c.FirewallPolicies,
		c.FirewallPolicyOrdering,
		c.ACLRules,
		c.ACLRuleOrdering,
		c.DNSPolicies,
		c.TrafficMatchingLists,
		c.SwitchStacks,
		c.SwitchStack,
		c.MCLagDomains,
		c.MCLagDomain,
		c.LAGs,
		c.LAG,
		c.VPNServers,
		c.SiteToSiteVPNTunnels,
		c.RadiusProfiles,
		c.DeviceTags,
	}
	if len(adapters) != len(unifi.AdapterOperations()) {
		t.Fatalf("%d typed adapters for %d operations", len(adapters), len(unifi.AdapterOperations()))
	}
}

// TestRepairR2TypedRedaction: typed results and Info scrub an echoed configured key,
// including a key with quote, backslash and ampersand, before callers format or marshal.
func TestRepairR2TypedRedaction(t *testing.T) {
	t.Parallel()

	const key = `syn"th\etic&key`
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(key)
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/info") {
			_, _ = w.Write([]byte(`{"applicationVersion":"11.0.104 ` + escaped + `"}`))
			return
		}
		_, _ = w.Write(
			[]byte(
				`{"offset":0,"limit":25,"count":1,"totalCount":1,"data":[{"id":"` + itemID(
					1,
				) + `","internalReference":"r","name":"pre ` + escaped + ` post"}]}`,
			),
		)
	}))
	cfg := mockConfig(t, server)
	secret, err := unifi.NewSecret(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg.APIKey = secret
	c, err := unifi.New(cfg, unifi.WithRPS(10000))
	if err != nil {
		t.Fatal(err)
	}
	useFixture(t, c, server)
	sites, err := c.Sites(context.Background())
	if err != nil || len(sites) != 1 || sites[0].Name == nil {
		t.Fatalf("sites %+v err %v", sites, err)
	}
	info, err := c.Info(context.Background())
	data, _ := json.Marshal(struct {
		S []inventory.SiteOverview `json:"sites"`
		I inventory.AppInfo        `json:"info"`
	}{sites, info})
	for _, out := range []string{*sites[0].Name, info.ApplicationVersion, string(data), fmt.Sprintf("%+v", info)} {
		if strings.Contains(out, key) || strings.Contains(out, escaped) {
			t.Fatalf("typed result leaked the key: %s (err %v)", out, err)
		}
	}
}

// TestRepairR2TypedAddressing: typed NetworkDetails exposes valid configured addressing
// from normalized evidence, and tagged unions marshal their selected branch.
func TestRepairR2TypedAddressing(t *testing.T) {
	t.Parallel()

	body := `{"management":"GATEWAY","id":"` + itemID(1) + `","name":"LAN","enabled":true,"vlanId":10,"default":false,
		"metadata":{"origin":"USER_DEFINED"},"isolationEnabled":false,"cellularBackupEnabled":false,"internetAccessEnabled":true,
		"mdnsForwardingEnabled":true,"ipv4Configuration":{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24,
		"additionalHostIpSubnets":["10.0.2.1/24","bad-sentinel"]},
		"ipv6Configuration":{"interfaceType":"STATIC","hostIpAddress":"fd00:1::1","prefixLength":64,"clientAddressAssignment":{"slaacEnabled":true}}}`
	c, _, _ := pageServer(t, func(int, int, url.Values) (int, string) { return 200, body })
	n, err := c.NetworkDetails(context.Background(), testSite, itemID(1))
	g := n.GatewayManagedNetworkDetails
	if err != nil || g == nil || g.Ipv4Configuration == nil || g.Ipv4Configuration.HostIpAddress == nil {
		t.Fatalf("typed %+v err %v", n, err)
	}
	v4 := g.Ipv4Configuration
	if *v4.HostIpAddress != "10.0.1.1" || v4.PrefixLength.String() != "24" || len(v4.AdditionalHostIpSubnets) != 1 ||
		v4.AdditionalHostIpSubnets[0] != "10.0.2.1/24" {
		t.Fatalf("ipv4 %+v", v4)
	}
	if g.Ipv6Configuration == nil || g.Ipv6Configuration.IPv6StaticConfiguration == nil ||
		*g.Ipv6Configuration.IPv6StaticConfiguration.HostIpAddress != "fd00:1::1" {
		t.Fatalf("ipv6 %+v", g.Ipv6Configuration)
	}
	data, _ := json.Marshal(n)
	for _, want := range []string{`"management":"GATEWAY"`, `"hostIpAddress":"10.0.1.1"`, `"interfaceType":"STATIC"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("union JSON missing %s: %s", want, data)
		}
	}
	if strings.Contains(string(data), "bad-sentinel") {
		t.Fatalf("invalid source text emitted: %s", data)
	}
}

// TestRepairR3AddressRedactionOrdering: a valid key shaped like a configured host or
// subnet must not reappear through addressing that Typed rebuilds after projection.
func TestRepairR3AddressRedactionOrdering(t *testing.T) {
	t.Parallel()

	const key = "10.0.7.7"
	body := `{"management":"GATEWAY","id":"` + itemID(1) + `","name":"LAN","enabled":true,"vlanId":10,"default":false,
		"metadata":{"origin":"USER_DEFINED"},"isolationEnabled":false,"cellularBackupEnabled":false,"internetAccessEnabled":true,
		"mdnsForwardingEnabled":true,"ipv4Configuration":{"autoScaleEnabled":false,"hostIpAddress":"` + key + `","prefixLength":24,
		"additionalHostIpSubnets":["` + key + `/25","10.0.9.1/24"]}}`
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	cfg := mockConfig(t, server)
	secret, err := unifi.NewSecret(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg.APIKey = secret
	c, err := unifi.New(cfg, unifi.WithRPS(10000))
	if err != nil {
		t.Fatal(err)
	}
	useFixture(t, c, server)
	n, err := c.NetworkDetails(context.Background(), testSite, itemID(1))
	if err != nil || n.GatewayManagedNetworkDetails == nil || n.GatewayManagedNetworkDetails.Ipv4Configuration == nil {
		t.Fatalf("typed %+v err %v", n, err)
	}
	v4 := n.GatewayManagedNetworkDetails.Ipv4Configuration
	data, _ := json.Marshal(n)
	if strings.Contains(string(data), key) || (v4.HostIpAddress != nil && strings.Contains(*v4.HostIpAddress, key)) {
		t.Fatalf("rebuilt addressing leaked the key: %s", data)
	}
	if v4.PrefixLength.String() != "24" || !slices.Contains(v4.AdditionalHostIpSubnets, "10.0.9.1/24") {
		t.Fatalf("ordinary addressing lost: %s", data)
	}
}
