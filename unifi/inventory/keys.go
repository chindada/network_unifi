package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/chindada/network_unifi/catalog"
)

// KeyKind names how a page item's stable key is validated and normalized (spec Section 13.1).
type KeyKind string

const (
	KeyUUID KeyKind = "uuid" // API id, UUID text
	KeyInt  KeyKind = "int"  // API id, int32 (DPI lists)
	KeyMAC  KeyKind = "mac"  // macAddress, normalized lowercase colon form (pending devices)
	KeyCode KeyKind = "code" // code, nonempty text (countries)
)

// PageItemSpec pairs a paged operation's item schema with its stable-key field.
// It keeps item metadata and key extraction together, as ruled for Task 4.
type PageItemSpec struct {
	Schema   string
	KeyField string
	KeyKind  KeyKind
}

const (
	codeKeyField    = "code"
	macAddressField = "macAddress"
)

// These names match the archived OpenAPI item schemas, including its capitalization.
const (
	schemaACLRule                  = "ACL ruleObject"
	schemaAdoptedDeviceOverview    = "Adopted device overview"
	schemaConnectedClientOverview  = "Client overview"
	schemaCountries                = "Country Definition"
	schemaDeviceTag                = "Device tag"
	schemaDNSPolicy                = "DNS policy"
	schemaDpiApplicationCategories = "DPI category"
	schemaDpiApplications          = "DPI application"
	schemaFirewallPolicies         = "Firewall policy"
	schemaFirewallZones            = "Firewall zone"
	schemaLag                      = "LAG details"
	schemaMcLagDomain              = "IntegrationMcLagDomainDto"
	schemaNetworksOverview         = "Network overview"
	schemaPendingDevice            = "Device pending adoption"
	schemaRadiusProfileOverview    = "Radius Profile Overview"
	schemaSiteOverview             = "Site overview"
	schemaSiteToSiteVpnTunnel      = "Site-to-site VPN tunnel overview"
	schemaSwitchStack              = "IntegrationSwitchStackDto"
	schemaTrafficMatchingLists     = "Traffic matching list"
	schemaVpnServer                = "VPN server overview"
	schemaWansOverview             = "WAN overview"
	schemaWifiBroadcast            = "Wifi broadcast overview"
)

// PageItem returns the archived item schema and stable key rule for a paged operation.
func PageItem(operationID string) (PageItemSpec, bool) {
	switch operationID {
	case catalog.GetAclRulePage:
		return PageItemSpec{schemaACLRule, "id", KeyUUID}, true
	case catalog.GetAdoptedDeviceOverviewPage:
		return PageItemSpec{schemaAdoptedDeviceOverview, "id", KeyUUID}, true
	case catalog.GetConnectedClientOverviewPage:
		return PageItemSpec{schemaConnectedClientOverview, "id", KeyUUID}, true
	case catalog.GetCountries:
		return PageItemSpec{schemaCountries, codeKeyField, KeyCode}, true
	case catalog.GetDeviceTagPage:
		return PageItemSpec{schemaDeviceTag, "id", KeyUUID}, true
	case catalog.GetDnsPolicyPage:
		return PageItemSpec{schemaDNSPolicy, "id", KeyUUID}, true
	case catalog.GetDpiApplicationCategories:
		return PageItemSpec{schemaDpiApplicationCategories, "id", KeyInt}, true
	case catalog.GetDpiApplications:
		return PageItemSpec{schemaDpiApplications, "id", KeyInt}, true
	case catalog.GetFirewallPolicies:
		return PageItemSpec{schemaFirewallPolicies, "id", KeyUUID}, true
	case catalog.GetFirewallZones:
		return PageItemSpec{schemaFirewallZones, "id", KeyUUID}, true
	case catalog.GetLagPage:
		return PageItemSpec{schemaLag, "id", KeyUUID}, true
	case catalog.GetMcLagDomainPage:
		return PageItemSpec{schemaMcLagDomain, "id", KeyUUID}, true
	case catalog.GetNetworksOverviewPage:
		return PageItemSpec{schemaNetworksOverview, "id", KeyUUID}, true
	case catalog.GetPendingDevicePage:
		return PageItemSpec{schemaPendingDevice, macAddressField, KeyMAC}, true
	case catalog.GetRadiusProfileOverviewPage:
		return PageItemSpec{schemaRadiusProfileOverview, "id", KeyUUID}, true
	case catalog.GetSiteOverviewPage:
		return PageItemSpec{schemaSiteOverview, "id", KeyUUID}, true
	case catalog.GetSiteToSiteVpnTunnelPage:
		return PageItemSpec{schemaSiteToSiteVpnTunnel, "id", KeyUUID}, true
	case catalog.GetSwitchStackPage:
		return PageItemSpec{schemaSwitchStack, "id", KeyUUID}, true
	case catalog.GetTrafficMatchingLists:
		return PageItemSpec{schemaTrafficMatchingLists, "id", KeyUUID}, true
	case catalog.GetVouchers:
		return PageItemSpec{"Hotspot voucher details", "id", KeyUUID}, true
	case catalog.GetVpnServerPage:
		return PageItemSpec{schemaVpnServer, "id", KeyUUID}, true
	case catalog.GetWansOverviewPage:
		return PageItemSpec{schemaWansOverview, "id", KeyUUID}, true
	case catalog.GetWifiBroadcastPage:
		return PageItemSpec{schemaWifiBroadcast, "id", KeyUUID}, true
	default:
		return PageItemSpec{}, false
	}
}

// PageOperations lists the paged operation IDs, sorted in catalog order.
func PageOperations() []string {
	var ids []string
	for _, op := range catalog.All() {
		if _, ok := PageItem(op.ID); ok {
			ids = append(ids, op.ID)
		}
	}
	return ids
}

// ItemKey extracts and normalizes the stable key of one page item.
// ok is false when the operation is not paged or the key is missing or malformed.
// Example: ItemKey("getPendingDevicePage", item) yields "aa:bb:cc:dd:ee:ff".
func ItemKey(operationID string, item json.RawMessage) (string, bool) {
	spec, ok := PageItem(operationID)
	if !ok {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(item))
	dec.UseNumber()
	var obj map[string]any
	if dec.Decode(&obj) != nil {
		return "", false
	}
	return keyValue(spec.KeyKind, obj[spec.KeyField])
}

// keyValue validates one decoded key value for kind.
func keyValue(kind KeyKind, value any) (string, bool) {
	switch kind {
	case KeyUUID:
		if text, _ := value.(string); uuidPattern.MatchString(text) {
			return text, true
		}
		return "", false
	case KeyInt:
		number, _ := value.(json.Number)
		if n, err := strconv.ParseInt(string(number), 10, 32); err == nil {
			return strconv.FormatInt(n, 10), true
		}
		return "", false
	case KeyMAC:
		text, _ := value.(string)
		return NormalizeMAC(text)
	case KeyCode:
		text, _ := value.(string)
		return text, text != ""
	}
	return "", false
}

// NormalizeMAC accepts colon, dash, dot or bare hexadecimal 48-bit MAC text and
// returns the lowercase colon form. It is used only as an item key, never for joins.
func NormalizeMAC(text string) (string, bool) {
	hex := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(text))
	if len(hex) != 12 || strings.Trim(hex, "0123456789abcdef") != "" {
		return "", false
	}
	const octets = 6
	parts := make([]string, octets)
	for i := range parts {
		parts[i] = hex[2*i : 2*i+2]
	}
	return strings.Join(parts, ":"), true
}

// ValidUUID reports whether text is UUID-formatted, as join IDs must be.
func ValidUUID(text string) bool { return uuidPattern.MatchString(text) }

// VersionMatch classifies a reported applicationVersion against the pinned archive
// (spec Section 12): "exact", "compatible_unverified" (same major), or "mismatch".
func VersionMatch(applicationVersion string) string {
	if applicationVersion == catalog.SpecVersion {
		return "exact"
	}
	major := func(v string) string {
		head, _, found := strings.Cut(v, ".")
		if !found || head == "" || strings.Trim(head, "0123456789") != "" {
			return ""
		}
		return head
	}
	if m := major(applicationVersion); m != "" && m == major(catalog.SpecVersion) {
		return "compatible_unverified"
	}
	return "mismatch"
}

// Item is one keyed projection plus the original object bytes, which stay in memory.
// JSON, fmt and %#v output show only Key and Projection; use Raw for SDK fidelity.
type Item struct {
	Key        string     `json:"key,omitempty"`
	Projection Projection `json:"projection"`
	raw        json.RawMessage
}

// NewItem copies raw so later caller mutation cannot change the retained bytes.
func NewItem(key string, projection Projection, raw json.RawMessage) Item {
	return Item{Key: key, Projection: projection, raw: bytes.Clone(raw)}
}

// Raw returns a defensive copy of the original object bytes.
func (i Item) Raw() json.RawMessage { return bytes.Clone(i.raw) }

// String renders the safe JSON form.
func (i Item) String() string {
	data, _ := json.Marshal(struct {
		Key        string     `json:"key,omitempty"`
		Projection Projection `json:"projection"`
	}{i.Key, i.Projection})
	return string(data)
}

// GoString keeps %#v from printing the in-memory raw bytes.
func (i Item) GoString() string { return i.String() }

// Format keeps every fmt verb on the safe JSON form.
func (i Item) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, i.String()) }
