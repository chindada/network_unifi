package unifi

import (
	"encoding/json"
	"testing"

	"github.com/chindada/network_unifi/catalog"
)

// gatewayNetwork returns a valid 172.16.72.1/21 gateway body with a DHCP server range in 172.16.73.0/24.
// The edit callback can change the root, IPv4 and DHCP objects before encoding.
func gatewayNetwork(t *testing.T, change func(root, ipv4, dhcp map[string]any)) []byte {
	t.Helper()
	dhcp := map[string]any{
		"mode":                         "SERVER",
		"ipAddressRange":               map[string]any{"start": "172.16.73.0", "stop": "172.16.73.255"},
		"leaseTimeSeconds":             86400,
		"pingConflictDetectionEnabled": true,
	}
	ipv4 := map[string]any{
		"autoScaleEnabled": false, "hostIpAddress": "172.16.72.1", "prefixLength": 21, "dhcpConfiguration": dhcp,
	}
	root := map[string]any{
		"management": "GATEWAY", "name": "Default", "enabled": true, "vlanId": 20, "isolationEnabled": false,
		"cellularBackupEnabled": false, "internetAccessEnabled": true, "ipv4Configuration": ipv4,
	}
	if change != nil {
		change(root, ipv4, dhcp)
	}
	data, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type networkEdit func(root, ipv4, dhcp map[string]any)

func setRange(start, stop string) networkEdit {
	return func(_, _, dhcp map[string]any) { dhcp["ipAddressRange"] = map[string]any{"start": start, "stop": stop} }
}

func setHost(host string, prefix any) networkEdit {
	return func(_, ipv4, _ map[string]any) { ipv4["hostIpAddress"], ipv4["prefixLength"] = host, prefix }
}

func setDHCP(key string, value any) networkEdit {
	return func(_, _, dhcp map[string]any) { dhcp[key] = value }
}

func dropDHCP(key string) networkEdit {
	return func(_, _, dhcp map[string]any) { delete(dhcp, key) }
}

func setIPv4(key string, value any) networkEdit {
	return func(_, ipv4, _ map[string]any) { ipv4[key] = value }
}

func TestNetworkBodyIPv4GuardAccepts(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		id     string
		change networkEdit
	}{
		"interior .0 and .255 range": {catalog.CreateNetwork, nil},
		"update keeps vlan 1": {catalog.UpdateNetwork, func(root, _, _ map[string]any) {
			root["vlanId"] = 1
		}},
		"dhcp null":   {catalog.UpdateNetwork, setIPv4("dhcpConfiguration", nil)},
		"dhcp absent": {catalog.UpdateNetwork, func(_, ipv4, _ map[string]any) { delete(ipv4, "dhcpConfiguration") }},
		"relay": {catalog.UpdateNetwork, setIPv4("dhcpConfiguration", map[string]any{
			"mode": "RELAY", "dhcpServerIpAddresses": []any{"172.16.72.5"},
		})},
		"gateway override outside range": {catalog.UpdateNetwork, setDHCP("gatewayIpAddressOverride", "172.16.72.254")},
		"gateway override null":          {catalog.UpdateNetwork, setDHCP("gatewayIpAddressOverride", nil)},
		"override counts at limit": {catalog.UpdateNetwork, func(_, _, dhcp map[string]any) {
			dhcp["dnsServerIpAddressesOverride"] = []any{"1.1.1.1", "1.0.0.1", "9.9.9.9", "172.16.72.1"}
			dhcp["ntpServerIpAddresses"] = []any{"172.16.72.1", "time.example"}
			dhcp["winsServerIpAddresses"] = []any{"172.16.72.2", "172.16.72.3"}
		}},
		"prefix 30 edge": {catalog.CreateNetwork, func(root, ipv4, dhcp map[string]any) {
			setHost("172.16.72.1", 30)(root, ipv4, dhcp)
			setRange("172.16.72.2", "172.16.72.2")(root, ipv4, dhcp)
		}},
		"prefix 8 edge": {catalog.CreateNetwork, func(root, ipv4, dhcp map[string]any) {
			setHost("10.0.0.1", 8)(root, ipv4, dhcp)
			setRange("10.0.1.0", "10.255.255.254")(root, ipv4, dhcp)
		}},
		"lease zero":    {catalog.UpdateNetwork, setDHCP("leaseTimeSeconds", 0)},
		"lease maximum": {catalog.UpdateNetwork, setDHCP("leaseTimeSeconds", 31536000)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if err := validateWriteBody(lookupOp(t, tc.id), gatewayNetwork(t, tc.change)); err != nil {
				t.Fatalf("validateWriteBody: %v", err)
			}
		})
	}
}

func TestNetworkBodyIPv4GuardRefuses(t *testing.T) {
	t.Parallel()

	cases := map[string]networkEdit{
		"host network address":    setHost("172.16.72.0", 21),
		"host broadcast address":  setHost("172.16.79.255", 21),
		"host IPv6":               setHost("fd00::1", 64),
		"host IPv4-mapped":        setHost("::ffff:172.16.72.1", 21),
		"host zone":               setHost("172.16.72.1%en0", 21),
		"host leading zero":       setHost("172.016.72.1", 21),
		"host name":               setHost("gateway.lan", 21),
		"host number":             setHost("1", 21),
		"host type":               func(_, ipv4, _ map[string]any) { ipv4["hostIpAddress"] = 1 },
		"host missing":            func(_, ipv4, _ map[string]any) { delete(ipv4, "hostIpAddress") },
		"prefix 7":                setHost("10.0.0.1", 7),
		"prefix 31":               setHost("172.16.72.1", 31),
		"prefix fraction":         setHost("172.16.72.1", 21.5),
		"prefix string":           setHost("172.16.72.1", "21"),
		"prefix missing":          func(_, ipv4, _ map[string]any) { delete(ipv4, "prefixLength") },
		"start outside subnet":    setRange("172.16.80.10", "172.16.80.20"),
		"stop outside subnet":     setRange("172.16.73.10", "172.16.80.20"),
		"start after stop":        setRange("172.16.73.20", "172.16.73.10"),
		"start network address":   setRange("172.16.72.0", "172.16.73.10"),
		"stop broadcast address":  setRange("172.16.73.10", "172.16.79.255"),
		"range starts at host":    setRange("172.16.72.1", "172.16.72.50"),
		"range contains host":     setHost("172.16.73.50", 21),
		"range start not IPv4":    setRange("fd00::10", "172.16.73.10"),
		"range stop missing":      setDHCP("ipAddressRange", map[string]any{"start": "172.16.73.10"}),
		"range missing":           dropDHCP("ipAddressRange"),
		"range null":              setDHCP("ipAddressRange", nil),
		"range type":              setDHCP("ipAddressRange", "172.16.73.0-172.16.73.255"),
		"range contains gateway":  setDHCP("gatewayIpAddressOverride", "172.16.73.1"),
		"gateway outside subnet":  setDHCP("gatewayIpAddressOverride", "172.16.80.1"),
		"gateway network address": setDHCP("gatewayIpAddressOverride", "172.16.72.0"),
		"gateway broadcast":       setDHCP("gatewayIpAddressOverride", "172.16.79.255"),
		"gateway not IPv4":        setDHCP("gatewayIpAddressOverride", "router.lan"),
		"lease negative":          setDHCP("leaseTimeSeconds", -1),
		"lease above maximum":     setDHCP("leaseTimeSeconds", 31536001),
		"lease string":            setDHCP("leaseTimeSeconds", "86400"),
		"lease missing":           dropDHCP("leaseTimeSeconds"),
		"five DNS overrides": setDHCP(
			"dnsServerIpAddressesOverride",
			[]any{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"},
		),
		"three NTP servers":     setDHCP("ntpServerIpAddresses", []any{"172.16.72.1", "172.16.72.2", "172.16.72.3"}),
		"three WINS servers":    setDHCP("winsServerIpAddresses", []any{"172.16.72.1", "172.16.72.2", "172.16.72.3"}),
		"DNS overrides type":    setDHCP("dnsServerIpAddressesOverride", "1.1.1.1"),
		"unknown dhcp mode":     setDHCP("mode", "NONE"),
		"dhcp mode missing":     dropDHCP("mode"),
		"dhcp type":             setIPv4("dhcpConfiguration", "SERVER"),
		"create refuses vlan 1": func(root, _, _ map[string]any) { root["vlanId"] = 1 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requireInvalid(t, validateWriteBody(lookupOp(t, catalog.CreateNetwork), gatewayNetwork(t, change)))
		})
	}
	t.Run("update is guarded", func(t *testing.T) {
		t.Parallel()

		body := gatewayNetwork(t, setHost("172.16.72.0", 21))
		requireInvalid(t, validateWriteBody(lookupOp(t, catalog.UpdateNetwork), body))
	})
}
