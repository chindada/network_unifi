package unifi

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// specAdapterOperations is the accepted spec Section 9 list of typed GET operations.
var specAdapterOperations = []string{
	"getInfo", "getSiteOverviewPage", "getNetworksOverviewPage", "getNetworkDetails",
	"getNetworkReferences", "getWansOverviewPage", "getAdoptedDeviceOverviewPage",
	"getAdoptedDeviceDetails", "getAdoptedDeviceLatestStatistics", "getPendingDevicePage",
	"getConnectedClientOverviewPage", "getWifiBroadcastPage", "getWifiBroadcastDetails",
	"getFirewallZones", "getFirewallPolicies", "getFirewallPolicyOrdering", "getAclRulePage",
	"getAclRuleOrdering", "getDnsPolicyPage", "getTrafficMatchingLists", "getSwitchStackPage",
	"getSwitchStack", "getMcLagDomainPage", "getMcLagDomain", "getLagPage", "getLag",
	"getVpnServerPage", "getSiteToSiteVpnTunnelPage", "getRadiusProfileOverviewPage", "getDeviceTagPage",
}

func TestTypedReadProjection(t *testing.T) {
	t.Run("adapter list matches spec", func(t *testing.T) {
		want := append([]string(nil), specAdapterOperations...)
		got := AdapterOperations()
		if len(got) != 30 || !reflect.DeepEqual(sorted(got), sorted(want)) {
			t.Fatalf("adapters %v", got)
		}
	})

	t.Run("paged read keys projections and keeps raw in memory", func(t *testing.T) {
		c, _, _ := pageServer(t, func(offset, limit int, _ url.Values) (int, string) {
			item := func(i int) string {
				return `{"management":"UNMANAGED","id":"` + itemID(i) + `","name":"v","enabled":true,"vlanId":` +
					string(rune('2'+i)) + `,"default":false,"metadata":{"origin":"USER_DEFINED"},"futureField":"sentinel-raw"}`
			}
			if offset == 0 {
				return 200, `{"offset":0,"limit":1,"count":1,"totalCount":2,"data":[` + item(0) + `]}`
			}
			return 200, `{"offset":1,"limit":1,"count":1,"totalCount":2,"data":[` + item(1) + `]}`
		})
		col, err := c.Read(context.Background(), "getNetworksOverviewPage", siteInput())
		if err != nil || len(col.Items) != 2 || col.Items[1].Key != itemID(1) || col.Schema != "Network overview" {
			t.Fatalf("collection %+v err %v", col, err)
		}
		text, _ := json.Marshal(col)
		if strings.Contains(string(text), "sentinel-raw") || !strings.Contains(string(col.Items[0].Raw()), "sentinel-raw") {
			t.Fatal("raw bytes must stay out of JSON and in memory")
		}
		if col.Items[0].Projection.Variant != "UNMANAGED" || !reflect.DeepEqual(col.Items[0].Projection.UnknownFields, []string{"/futureField"}) {
			t.Fatalf("projection %+v", col.Items[0].Projection)
		}
	})

	t.Run("single reads take keys from the request", func(t *testing.T) {
		const device = "00000000-0000-4000-8000-0000000000dd"
		const zoneA, zoneB = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b2"
		c, _, _ := pageServer(t, func(_, _ int, q url.Values) (int, string) {
			if q.Has("sourceFirewallZoneId") {
				return 200, `{"orderedFirewallPolicyIds":{"beforeSystemDefined":[],"afterSystemDefined":[]}}`
			}
			return 200, `{"uptimeSec":5,"interfaces":{}}`
		})
		stats, err := c.Read(context.Background(), "getAdoptedDeviceLatestStatistics",
			CallInput{Path: map[string]string{"siteId": testSite, "deviceId": device}})
		if err != nil || len(stats.Items) != 1 || stats.Items[0].Key != device {
			t.Fatalf("stats %+v err %v", stats, err)
		}
		ordering, err := c.Read(context.Background(), "getFirewallPolicyOrdering", CallInput{Path: map[string]string{"siteId": testSite},
			Query: url.Values{"sourceFirewallZoneId": {zoneA}, "destinationFirewallZoneId": {zoneB}}})
		if err != nil || ordering.Items[0].Key != zoneA+","+zoneB {
			t.Fatalf("ordering %+v err %v", ordering, err)
		}
	})

	t.Run("non-adapter operations are refused before I/O", func(t *testing.T) {
		c, count, _ := pageServer(t, func(int, int, url.Values) (int, string) { return 200, "{}" })
		in := CallInput{Path: map[string]string{"siteId": testSite, "aclRuleId": itemID(1)}}
		_, err := c.Read(context.Background(), "getAclRule", in)
		var e *Error
		if !errors.As(err, &e) || e.Kind != InvalidParameter || count.Load() != 0 {
			t.Fatalf("err %v requests %d", err, count.Load())
		}
	})

	t.Run("info reports the three version states", func(t *testing.T) {
		for version, want := range map[string]string{"11.0.104": "exact", "11.1.0": "compatible_unverified", "12.0.0": "mismatch"} {
			c, _, _ := pageServer(t, func(int, int, url.Values) (int, string) {
				return 200, `{"applicationVersion":"` + version + `"}`
			})
			info, err := c.Info(context.Background())
			if err != nil || info.ApplicationVersion != version || info.VersionMatch != want {
				t.Fatalf("%s: %+v %v", version, info, err)
			}
		}
	})

	t.Run("non-object body is a decode error", func(t *testing.T) {
		c, _, _ := pageServer(t, func(int, int, url.Values) (int, string) { return 200, `[1]` })
		_, err := c.Info(context.Background())
		var e *Error
		if !errors.As(err, &e) || e.Kind != Decode {
			t.Fatalf("err %v", err)
		}
	})
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
