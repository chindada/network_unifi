package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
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

// pageItems covers the 23 archived operations that accept offset/limit.
// TestTypedReadProjection checks every row against the archive's data.items schema.
var pageItems = map[string]PageItemSpec{
	"getAclRulePage":                 {"ACL ruleObject", "id", KeyUUID},
	"getAdoptedDeviceOverviewPage":   {"Adopted device overview", "id", KeyUUID},
	"getConnectedClientOverviewPage": {"Client overview", "id", KeyUUID},
	"getCountries":                   {"Country Definition", "code", KeyCode},
	"getDeviceTagPage":               {"Device tag", "id", KeyUUID},
	"getDnsPolicyPage":               {"DNS policy", "id", KeyUUID},
	"getDpiApplicationCategories":    {"DPI category", "id", KeyInt},
	"getDpiApplications":             {"DPI application", "id", KeyInt},
	"getFirewallPolicies":            {"Firewall policy", "id", KeyUUID},
	"getFirewallZones":               {"Firewall zone", "id", KeyUUID},
	"getLagPage":                     {"LAG details", "id", KeyUUID},
	"getMcLagDomainPage":             {"IntegrationMcLagDomainDto", "id", KeyUUID},
	"getNetworksOverviewPage":        {"Network overview", "id", KeyUUID},
	"getPendingDevicePage":           {"Device pending adoption", "macAddress", KeyMAC},
	"getRadiusProfileOverviewPage":   {"Radius Profile Overview", "id", KeyUUID},
	"getSiteOverviewPage":            {"Site overview", "id", KeyUUID},
	"getSiteToSiteVpnTunnelPage":     {"Site-to-site VPN tunnel overview", "id", KeyUUID},
	"getSwitchStackPage":             {"IntegrationSwitchStackDto", "id", KeyUUID},
	"getTrafficMatchingLists":        {"Traffic matching list", "id", KeyUUID},
	"getVouchers":                    {"Hotspot voucher details", "id", KeyUUID},
	"getVpnServerPage":               {"VPN server overview", "id", KeyUUID},
	"getWansOverviewPage":            {"WAN overview", "id", KeyUUID},
	"getWifiBroadcastPage":           {"Wifi broadcast overview", "id", KeyUUID},
}

// PageItem returns the item schema and key rule for a paged operation.
func PageItem(operationID string) (PageItemSpec, bool) {
	spec, ok := pageItems[operationID]
	return spec, ok
}

// PageOperations lists the paged operation IDs, sorted.
func PageOperations() []string {
	ids := make([]string, 0, len(pageItems))
	for id := range pageItems {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// ItemKey extracts and normalizes the stable key of one page item.
// ok is false when the operation is not paged or the key is missing or malformed.
// Example: ItemKey("getPendingDevicePage", item) yields "aa:bb:cc:dd:ee:ff".
func ItemKey(operationID string, item json.RawMessage) (string, bool) {
	spec, ok := pageItems[operationID]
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
	parts := make([]string, 6)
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
