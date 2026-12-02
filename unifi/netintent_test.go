package unifi_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/chindada/network_unifi/unifi"
)

const (
	intentSite    = "88f7af54-98f8-306a-a1c7-c9349722b1f6"
	intentNetwork = "2d7c7f5e-1b0a-4c4e-9a63-0f6f1d2b3c4d"
	intentZone    = "5a8c1d2e-3f40-4b5c-8d6e-7f8091a2b3c4"
	intentWAN     = "9b1e2d3c-4f5a-4b6c-8d7e-0f1a2b3c4d5e"
	intentKey     = "SENTINEL-intent-key-0001"
	intentConsole = "fixture:console"
)

func intentConfig(t *testing.T, key string) unifi.Config {
	t.Helper()
	secret, err := unifi.NewSecret(key)
	if err != nil {
		t.Fatal(err)
	}
	return unifi.Config{ConsoleID: intentConsole, APIKey: secret}
}

// intentGET returns a getNetworkDetails fixture for 192.168.1.1/24 with static IPv6 and RA, DHCP guarding, NTP,
// a domain, PXE, option 43, NAT, a zone and an mDNS boolean. The callback edits root, IPv4 and DHCP objects.
func intentGET(t *testing.T, change func(root, ipv4, dhcp map[string]any)) []byte {
	t.Helper()
	dhcp := map[string]any{
		"mode": "SERVER", "ipAddressRange": map[string]any{"start": "192.168.1.100", "stop": "192.168.1.199"},
		"leaseTimeSeconds": 86400, "pingConflictDetectionEnabled": true, "domainName": "lan",
		"ntpServerIpAddresses": []any{"10.0.0.123"}, "option43Value": "10.0.0.2",
		"pxeConfiguration": map[string]any{"serverIpAddress": "10.0.0.5", "filename": "boot.ipxe"},
	}
	ipv4 := map[string]any{
		"autoScaleEnabled": false, "hostIpAddress": "192.168.1.1", "prefixLength": 24, "dhcpConfiguration": dhcp,
		"natOutboundIpAddressConfiguration": []any{
			map[string]any{"type": "AUTO", "wanInterfaceId": intentWAN, "ipAddressSelectionMode": "MAIN"},
		},
	}
	root := map[string]any{
		"id": intentNetwork, "default": true, "metadata": map[string]any{"origin": "SYSTEM"},
		"management": "GATEWAY", "name": "Default", "enabled": true, "vlanId": 1, "isolationEnabled": false,
		"cellularBackupEnabled": false, "internetAccessEnabled": true, "mdnsForwardingEnabled": true,
		"zoneId": intentZone, "ipv4Configuration": ipv4,
		"dhcpGuarding": map[string]any{"trustedDhcpServerIpAddresses": []any{"192.168.1.1"}},
		"ipv6Configuration": map[string]any{
			"interfaceType": "STATIC", "staticConfiguration": map[string]any{"hostIpAddress": "fd00:1::1",
				"prefixLength": 64}, "routerAdvertisement": map[string]any{"enabled": true, "priority": "HIGH"},
		},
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

// stripped is the fixture without the GET-only roots, decoded for semantic comparison.
func stripped(t *testing.T, get []byte, change func(map[string]any)) any {
	t.Helper()
	value := decodeIntent(t, get).(map[string]any)
	delete(value, "id")
	delete(value, "default")
	delete(value, "metadata")
	if change != nil {
		change(value)
	}
	return value
}

func decodeIntent(t *testing.T, data []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func dhcpOf(value any) map[string]any {
	return value.(map[string]any)["ipv4Configuration"].(map[string]any)["dhcpConfiguration"].(map[string]any)
}

func requireKind(t *testing.T, err error, kind unifi.Kind) {
	t.Helper()
	target, ok := errors.AsType[*unifi.Error](err)
	if !ok || target.Kind != kind {
		t.Fatalf("got %v, want %s", err, kind)
	}
	if strings.Contains(target.Error(), "SENTINEL") || strings.Contains(target.Error(), intentZone) {
		t.Fatalf("diagnostic repeats caller data: %s", target.Error())
	}
}

func baseSet(mode unifi.MDNSMode) unifi.NetworkSet {
	return unifi.NetworkSet{SiteID: intentSite, NetworkID: intentNetwork, MDNSCurrent: mode}
}

// priorPlan plans a --lease 60 set for mode against get.
func priorPlan(t *testing.T, cfg unifi.Config, get []byte, mode unifi.MDNSMode) unifi.NetworkPlan {
	t.Helper()
	in := baseSet(mode)
	in.LeaseSeconds = new(int64(60))
	plan, err := unifi.PlanNetworkSet(cfg, get, in)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// savedRecord saves the prior record of priorPlan under a new private directory.
func savedRecord(t *testing.T, cfg unifi.Config, get []byte, mode unifi.MDNSMode) (string, unifi.PriorRecord) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "private", "rollback", "default-1.json")
	record, err := unifi.SavePriorRecord(cfg, path, priorPlan(t, cfg, get, mode).Prior)
	if err != nil {
		t.Fatal(err)
	}
	return path, record
}

func TestNetworkCreateBody(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	in := unifi.NetworkCreate{
		Name:         "IoT",
		VLAN:         30,
		IPv4:         netip.MustParsePrefix("172.16.75.1/24"),
		LeaseSeconds: 86400,
		Range: unifi.AddressRange{
			Start: netip.MustParseAddr("172.16.75.50"),
			Stop:  netip.MustParseAddr("172.16.75.199"),
		},
		DNS:            []netip.Addr{netip.MustParseAddr("172.16.75.1")},
		ZoneID:         intentZone,
		NoPingConflict: true,
	}
	body, err := unifi.BuildNetworkCreate(cfg, in)
	if err != nil {
		t.Fatal(err)
	}
	got := decodeIntent(t, body).(map[string]any)
	want := map[string]any{
		"management": "GATEWAY", "name": "IoT", "enabled": true, "vlanId": json.Number("30"),
		"isolationEnabled": false, "cellularBackupEnabled": false, "internetAccessEnabled": true, "zoneId": intentZone,
		"ipv4Configuration": map[string]any{
			"autoScaleEnabled": false, "hostIpAddress": "172.16.75.1", "prefixLength": json.Number("24"),
			"dhcpConfiguration": map[string]any{
				"mode": "SERVER", "ipAddressRange": map[string]any{"start": "172.16.75.50", "stop": "172.16.75.199"},
				"leaseTimeSeconds": json.Number("86400"), "pingConflictDetectionEnabled": false,
				"dnsServerIpAddressesOverride": []any{"172.16.75.1"},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("create body\n got %v\nwant %v", got, want)
	}
	for _, vlan := range []int64{2, 4009} {
		in.VLAN = vlan
		if _, err = unifi.BuildNetworkCreate(cfg, in); err != nil {
			t.Fatalf("VLAN %d: %v", vlan, err)
		}
	}
	for _, vlan := range []int64{1, 0, 4010} {
		in.VLAN = vlan
		_, err = unifi.BuildNetworkCreate(cfg, in)
		requireKind(t, err, unifi.InvalidParameter)
	}
	in.VLAN = 30
	keyZone := intentConfig(t, intentZone)
	_, err = unifi.BuildNetworkCreate(keyZone, in)
	requireKind(t, err, unifi.CredentialInBody)
}

func TestNetworkIntentPreserve(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	in := baseSet(unifi.MDNSExplicit)
	in.LeaseSeconds = new(int64(60))
	plan, err := unifi.PlanNetworkSet(cfg, get, in)
	if err != nil {
		t.Fatal(err)
	}
	want := stripped(t, get, func(v map[string]any) { dhcpOf(v)["leaseTimeSeconds"] = json.Number("60") })
	if got := decodeIntent(t, plan.Body); !reflect.DeepEqual(got, want) {
		t.Fatalf("PUT body\n got %v\nwant %v", got, want)
	}
	if got := decodeIntent(t, plan.Prior.Body); !reflect.DeepEqual(got, stripped(t, get, nil)) {
		t.Fatalf("prior body changed: %v", got)
	}
	wantChanges := []unifi.NetworkChange{{
		Pointer: "/ipv4Configuration/dhcpConfiguration/leaseTimeSeconds",
		Old:     json.RawMessage("86400"), New: json.RawMessage("60"),
	}}
	if !reflect.DeepEqual(plan.Changes, wantChanges) || plan.Prior.MDNSCurrent != unifi.MDNSExplicit ||
		plan.Prior.ConsoleID != intentConsole || plan.SiteID != intentSite {
		t.Fatalf("plan metadata %+v", plan)
	}
}

func TestNetworkIntentInheritNull(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	in := baseSet(unifi.MDNSInherit)
	in.LeaseSeconds = new(int64(60))
	plan, err := unifi.PlanNetworkSet(cfg, get, in)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]json.RawMessage{"body": plan.Body, "prior": plan.Prior.Body} {
		if value, ok := decodeIntent(t, body).(map[string]any)["mdnsForwardingEnabled"]; !ok || value != nil {
			t.Fatalf("%s mdnsForwardingEnabled = %v, want null", name, value)
		}
	}
	if len(plan.Changes) != 1 {
		t.Fatalf("changes %+v", plan.Changes)
	}
}

func TestNetworkFingerprint(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	var indented bytes.Buffer
	if err := json.Indent(&indented, get, "", "  "); err != nil {
		t.Fatal(err)
	}
	first, err := unifi.PlanNetworkSet(cfg, get, baseSet(unifi.MDNSInherit))
	if err != nil {
		t.Fatal(err)
	}
	second, err := unifi.PlanNetworkSet(cfg, indented.Bytes(), baseSet(unifi.MDNSInherit))
	if err != nil || second.CurrentSHA256 != first.CurrentSHA256 || len(first.CurrentSHA256) != 64 {
		t.Fatalf("layout changed fingerprint: %v", err)
	}
	flipped := intentGET(t, func(root, _, _ map[string]any) { root["mdnsForwardingEnabled"] = false })
	third, err := unifi.PlanNetworkSet(cfg, flipped, baseSet(unifi.MDNSInherit))
	if err != nil || third.CurrentSHA256 == first.CurrentSHA256 {
		t.Fatalf("mDNS boolean change kept fingerprint: %v", err)
	}
}

func TestNetworkDHCPOff(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	in := baseSet(unifi.MDNSExplicit)
	in.DHCPOff = true
	plan, err := unifi.PlanNetworkSet(cfg, get, in)
	if err != nil {
		t.Fatal(err)
	}
	ipv4 := decodeIntent(t, plan.Body).(map[string]any)["ipv4Configuration"].(map[string]any)
	if _, ok := ipv4["dhcpConfiguration"]; ok {
		t.Fatal("dhcp off kept dhcpConfiguration")
	}
}

func TestNetworkDHCPFrom(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	source, err := unifi.PlanNetworkSet(cfg, get, baseSet(unifi.MDNSExplicit))
	if err != nil {
		t.Fatal(err)
	}
	off := intentGET(t, func(_, ipv4, _ map[string]any) { ipv4["dhcpConfiguration"] = nil })
	in := baseSet(unifi.MDNSExplicit)
	in.DHCPFrom = &source.Prior
	in.Range = &unifi.AddressRange{Start: netip.MustParseAddr("192.168.1.80"),
		Stop: netip.MustParseAddr("192.168.1.199")}
	plan, err := unifi.PlanNetworkSet(cfg, off, in)
	if err != nil {
		t.Fatal(err)
	}
	want := dhcpOf(stripped(t, get, nil))
	want["ipAddressRange"] = map[string]any{"start": "192.168.1.80", "stop": "192.168.1.199"}
	if got := dhcpOf(decodeIntent(t, plan.Body)); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored dhcp\n got %v\nwant %v", got, want)
	}
}

func TestNetworkIntentCredentials(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	reflected := intentGET(t, func(_, _, dhcp map[string]any) { dhcp["domainName"] = intentKey })
	_, err := unifi.PlanNetworkSet(cfg, reflected, baseSet(unifi.MDNSExplicit))
	requireKind(t, err, unifi.CredentialInBody)
	in := baseSet(unifi.MDNSExplicit)
	zone := intentZone
	in.ZoneID = &zone
	requireKind(t, unifi.ValidateNetworkSet(intentConfig(t, intentZone), in), unifi.CredentialInBody)
	requireKind(t, unifi.ValidateNetworkSet(cfg, baseSet("")), unifi.InvalidParameter)
}

func TestNetworkRenumberGuards(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	renumberGET := func(change func(root, ipv4, dhcp map[string]any)) []byte {
		return intentGET(t, func(root, ipv4, dhcp map[string]any) {
			dhcp["gatewayIpAddressOverride"] = "192.168.1.254"
			dhcp["dnsServerIpAddressesOverride"] = []any{"192.168.1.1"}
			dhcp["ntpServerIpAddresses"] = []any{"192.168.1.1"}
			dhcp["option43Value"] = "192.168.1.1"
			delete(dhcp, "pxeConfiguration")
			if change != nil {
				change(root, ipv4, dhcp)
			}
		})
	}
	renumber := func(replace bool) unifi.NetworkSet {
		in := baseSet(unifi.MDNSExplicit)
		prefix := netip.MustParsePrefix("172.16.72.1/24")
		in.IPv4 = &prefix
		in.Range = &unifi.AddressRange{Start: netip.MustParseAddr("172.16.72.100"),
			Stop: netip.MustParseAddr("172.16.72.199")}
		if replace {
			in.DNS = &unifi.AddressOverride{Addrs: []netip.Addr{netip.MustParseAddr("172.16.72.1")}}
			in.Gateway = &unifi.AddressOverride{Auto: true}
			in.NTP = &unifi.AddressOverride{Auto: true}
		}
		return in
	}
	withoutOption43 := renumberGET(func(_, _, dhcp map[string]any) { delete(dhcp, "option43Value") })

	_, err := unifi.PlanNetworkSet(cfg, renumberGET(nil), renumber(false))
	requireKind(t, err, unifi.StaleAddress)
	_, err = unifi.PlanNetworkSet(cfg, renumberGET(nil), renumber(true))
	requireKind(t, err, unifi.StaleAddress)
	plan, err := unifi.PlanNetworkSet(cfg, withoutOption43, renumber(true))
	if err != nil {
		t.Fatal(err)
	}
	body := decodeIntent(t, plan.Body).(map[string]any)
	dhcp := dhcpOf(body)
	_, gateway := dhcp["gatewayIpAddressOverride"]
	_, ntp := dhcp["ntpServerIpAddresses"]
	original := stripped(t, withoutOption43, nil).(map[string]any)
	if gateway || ntp || !reflect.DeepEqual(dhcp["dnsServerIpAddressesOverride"], []any{"172.16.72.1"}) ||
		!reflect.DeepEqual(body["ipv6Configuration"], original["ipv6Configuration"]) {
		t.Fatalf("renumber body %v", body)
	}

	stale := map[string]func(root, ipv4, dhcp map[string]any){
		"WINS": func(_, _, dhcp map[string]any) { dhcp["winsServerIpAddresses"] = []any{"192.168.1.9"} },
		"PXE": func(_, _, dhcp map[string]any) {
			dhcp["pxeConfiguration"] = map[string]any{"serverIpAddress": "192.168.1.5", "filename": "x"}
		},
		"TFTP":         func(_, _, dhcp map[string]any) { dhcp["tftpServerAddress"] = "192.168.1.6" },
		"aux subnet":   func(_, ipv4, _ map[string]any) { ipv4["additionalHostIpSubnets"] = []any{"192.168.1.128/25"} },
		"kept gateway": func(_, _, _ map[string]any) {},
	}
	for name, change := range stale {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := renumber(true)
			if name == "kept gateway" {
				in.Gateway = nil
			}
			get := renumberGET(func(root, ipv4, dhcp map[string]any) {
				delete(dhcp, "option43Value")
				change(root, ipv4, dhcp)
			})
			_, staleErr := unifi.PlanNetworkSet(cfg, get, in)
			requireKind(t, staleErr, unifi.StaleAddress)
		})
	}

	invalid := map[string]*unifi.AddressRange{
		"pool network address": {
			Start: netip.MustParseAddr("172.16.72.0"),
			Stop:  netip.MustParseAddr("172.16.72.50"),
		},
		"pool broadcast address": {
			Start: netip.MustParseAddr("172.16.72.100"),
			Stop:  netip.MustParseAddr("172.16.72.255"),
		},
		"pool contains host": {
			Start: netip.MustParseAddr("172.16.72.1"),
			Stop:  netip.MustParseAddr("172.16.72.50"),
		},
	}
	for name, span := range invalid {
		in := renumber(true)
		in.Range = span
		_, err = unifi.PlanNetworkSet(cfg, withoutOption43, in)
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		requireKind(t, err, unifi.InvalidParameter)
	}
	in := renumber(true)
	in.Gateway = &unifi.AddressOverride{Addrs: []netip.Addr{netip.MustParseAddr("172.16.72.150")}}
	_, err = unifi.PlanNetworkSet(cfg, withoutOption43, in)
	requireKind(t, err, unifi.InvalidParameter)
}

func TestNetworkReadGuards(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	leaseOnly := baseSet(unifi.MDNSExplicit)
	leaseOnly.LeaseSeconds = new(int64(60))
	cases := map[string]struct {
		get  []byte
		in   unifi.NetworkSet
		kind unifi.Kind
	}{
		"id mismatch": {intentGET(t, func(root, _, _ map[string]any) { root["id"] = intentZone }), leaseOnly,
			unifi.IDMismatch},
		"switch": {intentGET(t, func(root, _, _ map[string]any) { root["management"] = "SWITCH" }), leaseOnly,
			unifi.WriteNotPermitted},
		"unmanaged": {intentGET(t, func(root, _, _ map[string]any) { root["management"] = "UNMANAGED" }),
			leaseOnly, unifi.WriteNotPermitted},
		"schema drift": {intentGET(t, func(root, _, _ map[string]any) { root["newSetting"] = true }), leaseOnly,
			unifi.SchemaDrift},
		"flags on relay": {intentGET(t, func(_, ipv4, _ map[string]any) {
			ipv4["dhcpConfiguration"] = map[string]any{"mode": "RELAY", "dhcpServerIpAddresses": []any{"10.0.0.1"}}
		}), leaseOnly, unifi.InvalidParameter},
		"flags on null dhcp": {intentGET(t, func(_, ipv4, _ map[string]any) { ipv4["dhcpConfiguration"] = nil }),
			leaseOnly, unifi.InvalidParameter},
		"flags on absent dhcp": {intentGET(t, func(_, ipv4, _ map[string]any) {
			delete(ipv4, "dhcpConfiguration")
		}), leaseOnly, unifi.InvalidParameter},
		"off with flags": {
			intentGET(t, nil),
			func() unifi.NetworkSet { in := leaseOnly; in.DHCPOff = true; return in }(),
			unifi.InvalidParameter,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := unifi.PlanNetworkSet(cfg, tc.get, tc.in)
			requireKind(t, err, tc.kind)
		})
	}
}

func TestNetworkPriorRecord(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	path, record := savedRecord(t, cfg, get, unifi.MDNSInherit)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %v, %v", info.Mode(), err)
	}
	if dir, _ := os.Stat(filepath.Dir(path)); dir.Mode().Perm() != 0o700 {
		t.Fatalf("record directory mode %v", dir.Mode())
	}
	first, _ := os.ReadFile(path)
	changed := priorPlan(
		t,
		cfg,
		intentGET(t, func(root, _, _ map[string]any) { root["name"] = "LAN" }),
		unifi.MDNSInherit,
	)
	reused, err := unifi.SavePriorRecord(cfg, path, changed.Prior)
	after, _ := os.ReadFile(path)
	if err != nil || !bytes.Equal(first, after) || reused.FirstCurrentSHA256 != record.FirstCurrentSHA256 {
		t.Fatalf("reuse changed the record: %v", err)
	}
	_, err = unifi.SavePriorRecord(cfg, path, priorPlan(t, cfg, get, unifi.MDNSExplicit).Prior)
	requireKind(t, err, unifi.InvalidParameter)
	other := record
	other.NetworkID = intentZone
	_, err = unifi.SavePriorRecord(cfg, path, other)
	requireKind(t, err, unifi.InvalidParameter)
	loaded, err := unifi.LoadPriorRecord(cfg, path, intentSite, intentNetwork)
	if err != nil || !bytes.Equal(loaded.Body, record.Body) || loaded.MDNSCurrent != unifi.MDNSInherit {
		t.Fatalf("load: %+v, %v", loaded, err)
	}
}

func TestNetworkPriorRecordPrivate(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	record := priorPlan(t, cfg, get, unifi.MDNSExplicit).Prior
	_, err := unifi.SavePriorRecord(cfg, filepath.Join(open, "r.json"), record)
	requireKind(t, err, unifi.InvalidParameter)
	leaked := record
	leaked.Body = bytes.Replace(record.Body, []byte(`"lan"`), []byte(`"`+intentKey+`"`), 1)
	path := filepath.Join(t.TempDir(), "p", "r.json")
	_, err = unifi.SavePriorRecord(cfg, path, leaked)
	requireKind(t, err, unifi.CredentialInBody)
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("credential record created a file")
	}
}

func TestNetworkPriorRecordLoad(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	path, _ := savedRecord(t, cfg, get, unifi.MDNSExplicit)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	escaped := strings.ReplaceAll(intentKey, "S", `S`)
	edits := map[string]struct {
		old, new string
		kind     unifi.Kind
	}{
		"legacy v1":      {`unifi-network-prior/v2`, `unifi-network-prior/v1`, unifi.InvalidParameter},
		"archive":        {`"11.0.104"`, `"11.0.103"`, unifi.InvalidParameter},
		"mdns value":     {`"explicit"`, `"auto"`, unifi.InvalidParameter},
		"mdns body":      {`"mdnsForwardingEnabled":true`, `"mdnsForwardingEnabled":null`, unifi.InvalidParameter},
		"other console":  {`"` + intentConsole + `"`, `"other:console"`, unifi.InvalidParameter},
		"escaped key":    {`"lan"`, `"` + escaped + `"`, unifi.CredentialInBody},
		"key as console": {`"` + intentConsole + `"`, `"` + intentKey + `"`, unifi.CredentialInBody},
		"duplicate key":  {`"archive":`, `"archive":"11.0.104","archive":`, unifi.InvalidParameter},
		"unknown field":  {`"archive":`, `"extra":1,"archive":`, unifi.InvalidParameter},
		"GET-only root":  {`"body":{`, `"body":{"id":"` + intentNetwork + `",`, unifi.InvalidParameter},
	}
	for name, edit := range edits {
		if !bytes.Contains(data, []byte(edit.old)) {
			t.Fatalf("%s: fixture text missing", name)
		}
		target := filepath.Join(filepath.Dir(path), strings.ReplaceAll(name, " ", "-")+".json")
		if err = os.WriteFile(target, bytes.Replace(data, []byte(edit.old), []byte(edit.new), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = unifi.LoadPriorRecord(cfg, target, intentSite, intentNetwork)
		requireKind(t, err, edit.kind)
	}
	for name, binding := range map[string][2]string{
		"site": {intentZone, intentNetwork}, "network": {intentSite, intentZone},
	} {
		_, err = unifi.LoadPriorRecord(cfg, path, binding[0], binding[1])
		if err == nil {
			t.Fatalf("%s binding accepted", name)
		}
	}
	if err = os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = unifi.LoadPriorRecord(cfg, path, intentSite, intentNetwork)
	requireKind(t, err, unifi.InvalidParameter)
}

func TestNetworkSetApply(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	for _, mode := range []unifi.MDNSMode{unifi.MDNSInherit, unifi.MDNSExplicit} {
		_, record := savedRecord(t, cfg, get, mode)
		in := baseSet(mode)
		in.LeaseSeconds = new(int64(60))
		var indented bytes.Buffer
		_ = json.Indent(&indented, get, "", " ")
		plan, err := unifi.PlanNetworkSetApply(cfg, record, indented.Bytes(), in)
		if err != nil || !bytes.Equal(plan.Body, priorPlan(t, cfg, get, mode).Body) {
			t.Fatalf("%s apply without change: %v", mode, err)
		}
		for name, change := range map[string]func(root, ipv4, dhcp map[string]any){
			"mdns boolean": func(root, _, _ map[string]any) { root["mdnsForwardingEnabled"] = false },
			"ipv6":         func(root, _, _ map[string]any) { root["ipv6Configuration"] = nil },
		} {
			_, err = unifi.PlanNetworkSetApply(cfg, record, intentGET(t, change), in)
			if err == nil {
				t.Fatalf("%s %s change accepted", mode, name)
			}
			requireKind(t, err, unifi.ConcurrentChange)
		}
		other := in
		other.MDNSCurrent = map[unifi.MDNSMode]unifi.MDNSMode{
			unifi.MDNSInherit: unifi.MDNSExplicit, unifi.MDNSExplicit: unifi.MDNSInherit,
		}[mode]
		_, err = unifi.PlanNetworkSetApply(cfg, record, get, other)
		requireKind(t, err, unifi.InvalidParameter)
	}
}

func TestNetworkRestore(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	get := intentGET(t, nil)
	_, record := savedRecord(t, cfg, get, unifi.MDNSInherit)
	current := intentGET(t, func(_, _, dhcp map[string]any) { dhcp["leaseTimeSeconds"] = 60 })
	plan, err := unifi.PlanNetworkRestore(cfg, record, current)
	if err != nil || !bytes.Equal(plan.Body, record.Body) || len(plan.Changes) == 0 {
		t.Fatalf("restore plan: %v", err)
	}
	if _, err = unifi.PlanNetworkRestoreApply(cfg, record, current, current); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(root, ipv4, dhcp map[string]any){
		"ipv6": func(root, _, _ map[string]any) { root["ipv6Configuration"] = nil },
		"zone": func(root, _, _ map[string]any) { delete(root, "zoneId") },
	} {
		latest := intentGET(t, func(root, ipv4, dhcp map[string]any) {
			dhcp["leaseTimeSeconds"] = 60
			change(root, ipv4, dhcp)
		})
		_, err = unifi.PlanNetworkRestoreApply(cfg, record, current, latest)
		if err == nil {
			t.Fatalf("%s change accepted", name)
		}
		requireKind(t, err, unifi.ConcurrentChange)
	}
	vlan := intentGET(t, func(root, _, _ map[string]any) { root["vlanId"] = 2 })
	_, err = unifi.PlanNetworkRestore(cfg, record, vlan)
	requireKind(t, err, unifi.InvalidParameter)
	switched := intentGET(t, func(root, _, _ map[string]any) { root["management"] = "SWITCH" })
	_, err = unifi.PlanNetworkRestore(cfg, record, switched)
	requireKind(t, err, unifi.WriteNotPermitted)
	foreign := record
	foreign.ConsoleID = "other:console"
	_, err = unifi.PlanNetworkRestore(cfg, foreign, current)
	requireKind(t, err, unifi.InvalidParameter)
	in := baseSet(unifi.MDNSInherit)
	in.DHCPFrom = &foreign
	requireKind(t, unifi.ValidateNetworkSet(cfg, in), unifi.InvalidParameter)
}

// TestNetworkGatewayAutoNoOpPreview re-previews the PLAN renumber after it converged. The GET reports the
// documented gatewayIpAddressOverride null for the default gateway, which --dhcp-gateway auto omits.
func TestNetworkGatewayAutoNoOpPreview(t *testing.T) {
	t.Parallel()

	cfg := intentConfig(t, intentKey)
	converged := intentGET(t, func(_, ipv4, dhcp map[string]any) {
		ipv4["hostIpAddress"] = "172.16.72.1"
		dhcp["ipAddressRange"] = map[string]any{"start": "172.16.72.100", "stop": "172.16.72.199"}
		dhcp["leaseTimeSeconds"] = 60
		dhcp["dnsServerIpAddressesOverride"] = []any{"172.16.72.1"}
		dhcp["gatewayIpAddressOverride"] = nil
	})
	in := baseSet(unifi.MDNSInherit)
	prefix := netip.MustParsePrefix("172.16.72.1/24")
	in.IPv4 = &prefix
	in.Range = &unifi.AddressRange{
		Start: netip.MustParseAddr("172.16.72.100"),
		Stop:  netip.MustParseAddr("172.16.72.199"),
	}
	in.LeaseSeconds = new(int64(60))
	in.DNS = &unifi.AddressOverride{Addrs: []netip.Addr{netip.MustParseAddr("172.16.72.1")}}
	in.Gateway = &unifi.AddressOverride{Auto: true}

	plan, err := unifi.PlanNetworkSet(cfg, converged, in)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Changes) != 0 {
		t.Fatalf("no-op preview changes %+v", plan.Changes)
	}
	if _, kept := dhcpOf(decodeIntent(t, plan.Body))["gatewayIpAddressOverride"]; kept {
		t.Fatal("PUT body kept the gateway override")
	}
	if value, kept := dhcpOf(decodeIntent(t, plan.Prior.Body))["gatewayIpAddressOverride"]; !kept || value != nil {
		t.Fatal("prior record lost the exact gateway null")
	}
	absent := intentGET(t, func(_, ipv4, dhcp map[string]any) {
		ipv4["hostIpAddress"] = "172.16.72.1"
		dhcp["ipAddressRange"] = map[string]any{"start": "172.16.72.100", "stop": "172.16.72.199"}
		dhcp["leaseTimeSeconds"] = 60
		dhcp["dnsServerIpAddressesOverride"] = []any{"172.16.72.1"}
	})
	other, err := unifi.PlanNetworkSet(cfg, absent, in)
	if err != nil || other.CurrentSHA256 == plan.CurrentSHA256 {
		t.Fatalf("fingerprint ignored the gateway null: %v", err)
	}

	restore, err := unifi.PlanNetworkRestore(cfg, plan.Prior, absent)
	if err != nil || len(restore.Changes) != 1 || restore.Changes[0].Pointer != "/mdnsForwardingEnabled" {
		t.Fatalf("inherited restore preview %+v, %v", restore.Changes, err)
	}

	in.Gateway = &unifi.AddressOverride{Addrs: []netip.Addr{netip.MustParseAddr("172.16.72.254")}}
	explicit, err := unifi.PlanNetworkSet(cfg, converged, in)
	want := []unifi.NetworkChange{{
		Pointer: "/ipv4Configuration/dhcpConfiguration/gatewayIpAddressOverride",
		Old:     json.RawMessage("null"), New: json.RawMessage(`"172.16.72.254"`),
	}}
	if err != nil || !reflect.DeepEqual(explicit.Changes, want) {
		t.Fatalf("explicit gateway change %+v, %v", explicit.Changes, err)
	}
}
