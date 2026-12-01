package inventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestTypedDecode decodes fixtures into generated models through the allowlisted projection.
func TestTypedDecode(t *testing.T) {
	gateway := `{"management":"GATEWAY","id":"` + uuidA + `","name":"LAN","enabled":true,"vlanId":10,"default":false,
		"metadata":{"origin":"USER_DEFINED"},"isolationEnabled":false,"cellularBackupEnabled":false,"internetAccessEnabled":true,
		"mdnsForwardingEnabled":true,"zoneId":"` + uuidB + `","ipv4Configuration":{"autoScaleEnabled":false,"hostIpAddress":"10.0.1.1","prefixLength":24}}`
	t.Run("known union variant", func(t *testing.T) {
		n, err := Typed[NetworkDetails](mustProject(t, "Network details", gateway))
		if err != nil || n.Variant != "GATEWAY" || n.GatewayManagedNetworkDetails == nil || *n.GatewayManagedNetworkDetails.ZoneId != uuidB ||
			n.GatewayManagedNetworkDetails.VlanId.String() != "10" || n.SwitchManagedNetworkDetails != nil {
			t.Fatalf("typed %+v err %v", n, err)
		}
	})
	t.Run("unknown variant keeps the safe projection", func(t *testing.T) {
		n, err := Typed[NetworkDetails](mustProject(t, "Network details", strings.Replace(gateway, "GATEWAY", "FUTURE", 1)))
		if err != nil || n.Variant != "FUTURE" || len(n.Unknown) == 0 || n.GatewayManagedNetworkDetails != nil {
			t.Fatalf("typed %+v err %v", n, err)
		}
	})
	t.Run("secret markers and lenient numbers decode", func(t *testing.T) {
		wifi := `{"type":"STANDARD","id":"` + uuidA + `","name":"w","enabled":true,"metadata":{"origin":"USER_DEFINED"},
			"securityConfiguration":{"type":"WPA2_PERSONAL","passphrase":"sentinel-pass","saeConfiguration":{"x":1},"radiusConfiguration":{"profileId":"` + uuidB + `"}}}`
		w, err := Typed[WifiBroadcastDetails](mustProject(t, "Wifi broadcast details", wifi))
		if err != nil || w.Variant != "STANDARD" || strings.Contains(fmt.Sprintf("%+v", w), "sentinel-pass") {
			t.Fatalf("wifi %+v err %v", w, err)
		}
		dev := `{"id":"` + uuidA + `","interfaces":{"ports":[{"idx":1,"poe":{"type":"3"}},{"idx":2,"poe":{"type":3}}]}}`
		d, err := Typed[AdoptedDeviceDetails](mustProject(t, "Adopted device details", dev))
		if err != nil || d.Interfaces.Ports[0].Poe.Type.String() != "3" || d.Interfaces.Ports[1].Poe.Type.String() != "3" {
			t.Fatalf("device %+v err %v", d, err)
		}
	})
	t.Run("version classification type", func(t *testing.T) {
		info := AppInfo{ApplicationVersion: "11.0.104", VersionMatch: VersionMatch("11.0.104")}
		if data, _ := json.Marshal(info); !strings.Contains(string(data), `"versionMatch":"exact"`) {
			t.Fatalf("app info %s", data)
		}
	})
}

// TestTypedUnionReplacement verifies that a reused union contains and emits only the
// newly decoded branch, including transitions to and from an unknown discriminator.
func TestTypedUnionReplacement(t *testing.T) {
	var network NetworkDetails
	for _, variant := range []string{"GATEWAY", "UNMANAGED", "FUTURE", "SWITCH"} {
		body := fmt.Sprintf(`{"management":%q,"name":%q}`, variant, variant)
		if err := json.Unmarshal([]byte(body), &network); err != nil {
			t.Fatalf("decode %s: %v", variant, err)
		}
		if network.Variant != variant ||
			(network.GatewayManagedNetworkDetails != nil) != (variant == "GATEWAY") ||
			(network.UnmanagedNetworkDetails != nil) != (variant == "UNMANAGED") ||
			(network.SwitchManagedNetworkDetails != nil) != (variant == "SWITCH") ||
			(len(network.Unknown) != 0) != (variant == "FUTURE") {
			t.Errorf("after decoding %s, union retains another branch: %+v", variant, network)
		}
		encoded, err := json.Marshal(network)
		if err != nil {
			t.Fatalf("encode %s: %v", variant, err)
		}
		var result map[string]string
		if err := json.Unmarshal(encoded, &result); err != nil {
			t.Fatalf("decode encoded %s: %v", variant, err)
		}
		if result["management"] != variant || result["name"] != variant {
			t.Errorf("selected %s, encoded %s", variant, encoded)
		}
	}
}
