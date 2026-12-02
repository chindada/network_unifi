package unifi

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chindada/network_unifi/catalog"
)

// Body-only IPv4 limits from 0002 section 6.4.
const (
	minNetworkPrefix   = 8
	maxNetworkPrefix   = 30
	maxLeaseSeconds    = 31536000
	defaultNetworkVLAN = 1
	ipv4Bits           = 32
)

// ipv4Subnet holds the network and broadcast addresses of a gateway host prefix as integers.
type ipv4Subnet struct{ network, broadcast uint32 }

// usable reports whether addr lies inside the subnet and is neither its network nor broadcast address.
func (s ipv4Subnet) usable(addr uint32) bool { return addr > s.network && addr < s.broadcast }

// guardNetworkIPv4 applies the body-only section 6.4 checks to gateway network create and update
// bodies: the create VLAN, host and prefix, the DHCP server range, gateway override, lease time and
// override counts. A null or absent dhcpConfiguration means DHCP is off. B3 adds the stale-address
// comparison with the current network. For example, host 172.16.72.0/21 is refused.
func guardNetworkIPv4(op catalog.Operation, roots map[string]json.RawMessage) error {
	if vlan, _ := integerValue(roots["vlanId"]); op.ID == catalog.CreateNetwork && vlan == defaultNetworkVLAN {
		return errors.New("vlanId 1 is reserved for the default network")
	}
	ipv4, _ := objectFields(roots["ipv4Configuration"])
	host, ok := ipv4Literal(ipv4["hostIpAddress"])
	prefix, isInteger := integerValue(ipv4["prefixLength"])
	if !ok || !isInteger || prefix < minNetworkPrefix || prefix > maxNetworkPrefix {
		return errors.New("ipv4Configuration host or prefix is invalid")
	}
	mask := ^uint32(0) << (ipv4Bits - uint(prefix))
	subnet := ipv4Subnet{network: host & mask, broadcast: host&mask | ^mask}
	if !subnet.usable(host) {
		return errors.New("ipv4Configuration host is not usable in its prefix")
	}
	dhcp, present := ipv4["dhcpConfiguration"]
	if !present || kindOf(dhcp) == jsonNull {
		return nil
	}
	return guardDHCP(subnet, host, dhcp)
}

// guardDHCP checks a SERVER configuration. A RELAY configuration has no range to check.
func guardDHCP(subnet ipv4Subnet, host uint32, raw json.RawMessage) error {
	dhcp, ok := objectFields(raw)
	mode, isString := stringValue(dhcp["mode"])
	switch {
	case !ok || !isString:
		return errors.New("dhcpConfiguration mode is invalid")
	case mode == "RELAY":
		return nil
	case mode != dhcpServerMode:
		return errors.New("dhcpConfiguration mode is invalid")
	}
	span, _ := objectFields(dhcp["ipAddressRange"])
	start, startOK := ipv4Literal(span["start"])
	stop, stopOK := ipv4Literal(span["stop"])
	if !startOK || !stopOK || !subnet.usable(start) || !subnet.usable(stop) || start > stop ||
		start <= host && host <= stop {
		return errors.New("dhcpConfiguration ipAddressRange is invalid for the host prefix")
	}
	if gateway, set := dhcp["gatewayIpAddressOverride"]; set && kindOf(gateway) != jsonNull {
		addr, valid := ipv4Literal(gateway)
		if !valid || !subnet.usable(addr) || start <= addr && addr <= stop {
			return errors.New("dhcpConfiguration gatewayIpAddressOverride is invalid for the host prefix")
		}
	}
	if lease, valid := integerValue(dhcp["leaseTimeSeconds"]); !valid || lease < 0 || lease > maxLeaseSeconds {
		return errors.New("dhcpConfiguration leaseTimeSeconds is out of range")
	}
	for _, limit := range []struct {
		name string
		max  int
	}{{"dnsServerIpAddressesOverride", 4}, {"ntpServerIpAddresses", 2}, {"winsServerIpAddresses", 2}} {
		var items []json.RawMessage
		value, set := dhcp[limit.name]
		if set && kindOf(value) != jsonNull &&
			(kindOf(value) != jsonArray || json.Unmarshal(value, &items) != nil || len(items) > limit.max) {
			return errors.New("dhcpConfiguration " + limit.name + " has too many or invalid entries")
		}
	}
	return nil
}

// ipv4Literal parses a JSON string holding a dotted-quad IPv4 address. IPv6, IPv4-mapped IPv6,
// zones, names and leading zeros are refused.
func ipv4Literal(raw json.RawMessage) (uint32, bool) {
	text, ok := stringValue(raw)
	if !ok {
		return 0, false
	}
	addr, err := netip.ParseAddr(text)
	if err != nil || !addr.Is4() {
		return 0, false
	}
	octets := addr.As4()
	return binary.BigEndian.Uint32(octets[:]), true
}

// Kinds for typed network intent and prior records (0002 sections 5.6, 6.2 and 6.4).
const (
	StaleAddress     Kind = "stale_address"
	ConcurrentChange Kind = "concurrent_change"
	IDMismatch       Kind = "id_mismatch"
	SchemaDrift      Kind = "schema_drift"
)

// Prior-record format and file rules (0002 section 6.5 with the 0003 console binding).
const (
	priorFormat         = "unifi-network-prior/v2"
	maxPriorRecordBytes = 128 << 10
	privateDirMode      = 0o700
	privateFileMode     = 0o600
	groupOtherBits      = 0o077
	maxDNSOverrides     = 4
	maxNTPOverrides     = 2
	gatewayManagement   = "GATEWAY"
	dhcpServerMode      = "SERVER"
	mdnsRoot            = "mdnsForwardingEnabled"
	ipv4Root            = "ipv4Configuration"
	dhcpRoot            = "dhcpConfiguration"
)

// MDNSMode is the operator's statement of the current mDNS mode. The GET always reports the effective
// boolean, so the tool cannot see inheritance itself and never changes the mode.
type MDNSMode string

const (
	// MDNSInherit sends mdnsForwardingEnabled null in the candidate and the prior record.
	MDNSInherit MDNSMode = "inherit"
	// MDNSExplicit copies the fetched boolean into both.
	MDNSExplicit MDNSMode = "explicit"
)

// AddressRange is an inclusive DHCP pool, such as 172.16.72.100-172.16.72.199.
type AddressRange struct{ Start, Stop netip.Addr }

// AddressOverride is a DHCP override flag. Auto removes the field; otherwise Addrs replaces it.
// For example, --dhcp-gateway auto is AddressOverride{Auto: true}.
type AddressOverride struct {
	Auto  bool
	Addrs []netip.Addr
}

// NetworkCreate is the typed intent of unifi network create. A zero Gateway and empty DNS, NTP and
// ZoneID omit those optional fields.
type NetworkCreate struct {
	Name                                  string
	VLAN                                  int64
	IPv4                                  netip.Prefix // host and prefix, such as 172.16.75.1/24
	Range                                 AddressRange
	LeaseSeconds                          int64
	DNS, NTP                              []netip.Addr
	Gateway                               netip.Addr
	ZoneID                                string
	Isolation, NoInternet, NoPingConflict bool
}

// NetworkSet is the typed partial intent of unifi network set. Nil fields keep the current value.
// DHCPFrom is a record from LoadPriorRecord bound to the same console, site and network.
type NetworkSet struct {
	SiteID, NetworkID string
	MDNSCurrent       MDNSMode
	IPv4              *netip.Prefix
	Range             *AddressRange
	LeaseSeconds      *int64
	DNS, Gateway, NTP *AddressOverride
	ZoneID            *string
	DHCPOff           bool
	DHCPFrom          *PriorRecord
}

// PriorRecord is the exact stripped network body saved before a set, bound to one console, site and
// network. Body keeps null distinct from absent and is never scrubbed.
type PriorRecord struct {
	ConsoleID, SiteID, NetworkID string
	MDNSCurrent                  MDNSMode
	FirstCurrentSHA256           string
	SavedAt                      time.Time
	Body                         json.RawMessage
}

// NetworkChange is one changed JSON pointer. A nil Old or New means the value is absent.
type NetworkChange struct {
	Pointer  string
	Old, New json.RawMessage
}

// NetworkPlan is a validated updateNetwork candidate for preview and one PUT. It holds raw console
// values, so callers scrub before rendering. Prior is the would-be record for a set, or the record in use.
type NetworkPlan struct {
	SiteID, NetworkID string
	Body              json.RawMessage
	Prior             PriorRecord
	CurrentSHA256     string
	Changes           []NetworkChange
}

// createBody is the createNetwork body. Every archived required field is always encoded; optional
// overrides and the zone are omitted when empty.
type createBody struct {
	Management            string     `json:"management"`
	Name                  string     `json:"name"`
	Enabled               bool       `json:"enabled"`
	VLANID                int64      `json:"vlanId"`
	IsolationEnabled      bool       `json:"isolationEnabled"`
	CellularBackupEnabled bool       `json:"cellularBackupEnabled"`
	InternetAccessEnabled bool       `json:"internetAccessEnabled"`
	IPv4                  createIPv4 `json:"ipv4Configuration"`
	ZoneID                string     `json:"zoneId,omitempty"`
}

type createIPv4 struct {
	AutoScaleEnabled bool       `json:"autoScaleEnabled"`
	HostIPAddress    string     `json:"hostIpAddress"`
	PrefixLength     int        `json:"prefixLength"`
	DHCP             createDHCP `json:"dhcpConfiguration"`
}

type createDHCP struct {
	Mode                         string    `json:"mode"`
	Range                        rangeJSON `json:"ipAddressRange"`
	LeaseTimeSeconds             int64     `json:"leaseTimeSeconds"`
	PingConflictDetectionEnabled bool      `json:"pingConflictDetectionEnabled"`
	DNS                          []string  `json:"dnsServerIpAddressesOverride,omitempty"`
	Gateway                      string    `json:"gatewayIpAddressOverride,omitempty"`
	NTP                          []string  `json:"ntpServerIpAddresses,omitempty"`
}

type rangeJSON struct {
	Start string `json:"start"`
	Stop  string `json:"stop"`
}

// priorEnvelope is the on-disk record shape. Field order is fixed by the struct.
type priorEnvelope struct {
	Format             string          `json:"format"`
	Archive            string          `json:"archive"`
	ConsoleID          string          `json:"consoleId"`
	SiteID             string          `json:"siteId"`
	NetworkID          string          `json:"networkId"`
	MDNSCurrent        MDNSMode        `json:"mdnsCurrent"`
	FirstCurrentSHA256 string          `json:"firstCurrentSha256"`
	SavedAt            string          `json:"savedAt"`
	Body               json.RawMessage `json:"body"`
}

// BuildNetworkCreate returns a createNetwork body with every archived required field set explicitly.
// It has no ipv6Configuration, mdnsForwardingEnabled or option43Value. It performs no I/O.
// Example: BuildNetworkCreate(cfg, NetworkCreate{Name: "IoT", VLAN: 30, ...}).
func BuildNetworkCreate(cfg Config, in NetworkCreate) (json.RawMessage, error) {
	const op = catalog.CreateNetwork
	if cfg.APIKey.contains(in.ZoneID) || cfg.APIKey.contains(in.Name) {
		return nil, intentError(op, CredentialInBody, "network intent contains credential material")
	}
	if !in.IPv4.Addr().Is4() || in.ZoneID != "" && !validUUID(in.ZoneID) ||
		!ipv4List(in.DNS, maxDNSOverrides) || !ipv4List(in.NTP, maxNTPOverrides) ||
		in.Gateway.IsValid() && !in.Gateway.Is4() {
		return nil, intentError(op, InvalidParameter, "network intent has an invalid address or zone")
	}
	root := createBody{
		Management: gatewayManagement, Name: in.Name, Enabled: true, VLANID: in.VLAN, IsolationEnabled: in.Isolation,
		InternetAccessEnabled: !in.NoInternet, ZoneID: in.ZoneID,
		IPv4: createIPv4{
			HostIPAddress: in.IPv4.Addr().String(), PrefixLength: in.IPv4.Bits(),
			DHCP: createDHCP{
				Mode: dhcpServerMode, Range: rangeJSON{Start: in.Range.Start.String(), Stop: in.Range.Stop.String()},
				LeaseTimeSeconds: in.LeaseSeconds, PingConflictDetectionEnabled: !in.NoPingConflict,
				DNS: addressStrings(in.DNS), NTP: addressStrings(in.NTP),
			},
		},
	}
	if in.Gateway.IsValid() {
		root.IPv4.DHCP.Gateway = in.Gateway.String()
	}
	body, err := marshalJSON(root)
	if err != nil {
		return nil, intentError(op, InvalidParameter, "network intent cannot be encoded")
	}
	return body, checkCandidate(cfg, op, body)
}

// ValidateNetworkSet checks the local set intent before any dial: UUIDs, credential material, the
// mDNS mode, IPv4 literals and counts, conflicting DHCP flags, and the --dhcp-from record binding.
func ValidateNetworkSet(cfg Config, in NetworkSet) error {
	const op = catalog.UpdateNetwork
	zone := ""
	if in.ZoneID != nil {
		zone = *in.ZoneID
	}
	if slices.ContainsFunc([]string{in.SiteID, in.NetworkID, zone}, cfg.APIKey.contains) {
		return intentError(op, CredentialInBody, "network intent contains credential material")
	}
	switch {
	case !validUUID(in.SiteID) || !validUUID(in.NetworkID) || in.ZoneID != nil && !validUUID(zone):
		return intentError(op, InvalidParameter, "site, network and zone must be UUIDs")
	case in.MDNSCurrent != MDNSInherit && in.MDNSCurrent != MDNSExplicit:
		return intentError(op, InvalidParameter, "mdns-current must be inherit or explicit")
	case !setAddressesValid(in):
		return intentError(op, InvalidParameter, "network intent has an invalid IPv4 address or override")
	case in.DHCPOff && (dhcpFlags(in) || in.DHCPFrom != nil):
		return intentError(op, InvalidParameter, "dhcp off cannot be combined with other DHCP flags")
	case in.DHCPFrom != nil && !boundTo(cfg, *in.DHCPFrom, in.SiteID, in.NetworkID):
		return intentError(op, InvalidParameter, "dhcp-from record is bound to another console, site or network")
	}
	return nil
}

// PlanNetworkSet guards one getNetworkDetails body, strips id, default and metadata, overlays only the
// requested values, and validates the candidate and the would-be prior record. It performs no I/O.
func PlanNetworkSet(cfg Config, current json.RawMessage, in NetworkSet) (NetworkPlan, error) {
	return planSet(cfg, current, in, nil)
}

// PlanNetworkSetApply repeats PlanNetworkSet for the apply re-fetch. Before any mDNS transform it compares
// the canonical stripped latest GET with record.FirstCurrentSHA256 and returns concurrent_change on any
// difference, so a saved null is never compared with the fetched boolean.
func PlanNetworkSetApply(cfg Config, record PriorRecord, latest json.RawMessage, in NetworkSet) (NetworkPlan, error) {
	return planSet(cfg, latest, in, &record)
}

// PlanNetworkRestore guards the current object, requires the record's vlanId and management, and returns
// the exact record body. The stale-address check does not apply to an exact prior state.
func PlanNetworkRestore(cfg Config, record PriorRecord, current json.RawMessage) (NetworkPlan, error) {
	if err := checkRecord(cfg, record); err != nil {
		return NetworkPlan{}, err
	}
	roots, digest, err := guardRestoreCurrent(cfg, record.NetworkID, current)
	if err != nil {
		return NetworkPlan{}, err
	}
	saved, _ := objectFields(record.Body)
	if !sameJSON(roots["vlanId"], saved["vlanId"]) || !sameJSON(roots["management"], saved["management"]) {
		return NetworkPlan{}, intentError(catalog.UpdateNetwork, InvalidParameter,
			"prior record vlanId or management differs from the current network")
	}
	stripped, err := marshalJSON(roots)
	if err != nil {
		return NetworkPlan{}, intentError(catalog.UpdateNetwork, InvalidParameter, "current network cannot be encoded")
	}
	return NetworkPlan{
		SiteID: record.SiteID, NetworkID: record.NetworkID, Body: bytes.Clone(record.Body), Prior: record,
		CurrentSHA256: digest, Changes: diffJSON(stripped, record.Body),
	}, nil
}

// PlanNetworkRestoreApply compares the two current reads with each other, since a rollback expects the
// record to differ from both, and returns concurrent_change when they differ.
func PlanNetworkRestoreApply(cfg Config, record PriorRecord, first, latest json.RawMessage) (NetworkPlan, error) {
	_, firstDigest, err := guardRestoreCurrent(cfg, record.NetworkID, first)
	if err != nil {
		return NetworkPlan{}, err
	}
	_, latestDigest, err := guardRestoreCurrent(cfg, record.NetworkID, latest)
	if err != nil {
		return NetworkPlan{}, err
	}
	if firstDigest != latestDigest {
		return NetworkPlan{}, intentError(catalog.UpdateNetwork, ConcurrentChange, "network changed between reads")
	}
	return PlanNetworkRestore(cfg, record, latest)
}

// guardRestoreCurrent rejects reflected credentials before state can enter a restore diff.
func guardRestoreCurrent(
	cfg Config,
	networkID string,
	current json.RawMessage,
) (map[string]json.RawMessage, string, error) {
	if err := credentialError(cfg, catalog.UpdateNetwork, current); err != nil {
		return nil, "", err
	}
	return guardCurrent(networkID, current)
}

// SavePriorRecord creates the record with O_EXCL and mode 0600 under a private directory, after the
// credential check on the complete envelope. An existing record with the same bindings and mDNS mode is
// reused unchanged and returned; any other existing record is refused.
func SavePriorRecord(cfg Config, path string, record PriorRecord) (PriorRecord, error) {
	const op = catalog.UpdateNetwork
	if record.SavedAt.IsZero() {
		record.SavedAt = time.Now().UTC().Truncate(time.Second)
	}
	if err := checkRecord(cfg, record); err != nil {
		return PriorRecord{}, err
	}
	data, err := encodePrior(record)
	if err == nil {
		err = credentialError(cfg, op, data)
	}
	if err != nil {
		return PriorRecord{}, err
	}
	if privateParent(filepath.Dir(path)) != nil {
		return PriorRecord{}, intentError(op, InvalidParameter, "prior record directory must be private")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateFileMode)
	if errors.Is(err, fs.ErrExist) {
		existing, loadErr := LoadPriorRecord(cfg, path, record.SiteID, record.NetworkID)
		if loadErr != nil {
			return PriorRecord{}, loadErr
		}
		if existing.MDNSCurrent != record.MDNSCurrent {
			return PriorRecord{}, intentError(op, InvalidParameter, "existing prior record has another mdns-current")
		}
		return existing, nil
	}
	if err != nil {
		return PriorRecord{}, intentError(op, InvalidParameter, "prior record cannot be created")
	}
	_, writeErr := file.Write(data)
	if closeErr := file.Close(); writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return PriorRecord{}, intentError(op, InvalidParameter, "prior record cannot be written")
	}
	return decodePrior(data)
}

// LoadPriorRecord reads a private record for restore or --dhcp-from. Before any matching it checks the
// decoded envelope for credential material, then the format, archive, Console ID, mDNS mode, body, and
// the console, site and network bindings. Legacy v1 records without a console binding are refused.
func LoadPriorRecord(cfg Config, path, siteID, networkID string) (PriorRecord, error) {
	const op = catalog.UpdateNetwork
	data, err := readPrivateFile(path)
	if err != nil {
		return PriorRecord{}, intentError(op, InvalidParameter, "prior record is not a private regular file")
	}
	if err = credentialError(cfg, op, data); err != nil {
		return PriorRecord{}, err
	}
	record, err := decodePrior(data)
	if err != nil {
		return PriorRecord{}, err
	}
	if err = checkRecord(cfg, record); err != nil {
		return PriorRecord{}, err
	}
	if !boundTo(cfg, record, siteID, networkID) {
		return PriorRecord{}, intentError(op, InvalidParameter, "prior record is bound to another site or network")
	}
	return record, nil
}

// planSet implements both set entry points. A non-nil record selects the apply path.
func planSet(cfg Config, current json.RawMessage, in NetworkSet, record *PriorRecord) (NetworkPlan, error) {
	const op = catalog.UpdateNetwork
	if err := ValidateNetworkSet(cfg, in); err != nil {
		return NetworkPlan{}, err
	}
	if record != nil && (!boundTo(cfg, *record, in.SiteID, in.NetworkID) || record.MDNSCurrent != in.MDNSCurrent) {
		return NetworkPlan{}, intentError(op, InvalidParameter, "prior record does not match this command")
	}
	roots, digest, err := guardCurrent(in.NetworkID, current)
	if err != nil {
		return NetworkPlan{}, err
	}
	if record != nil && digest != record.FirstCurrentSHA256 {
		return NetworkPlan{}, intentError(op, ConcurrentChange, "network changed since the prior record")
	}
	oldIPv4, _ := objectFields(roots[ipv4Root])
	if err = applyMDNS(roots, in.MDNSCurrent); err != nil {
		return NetworkPlan{}, err
	}
	prior, err := marshalJSON(roots)
	if err != nil {
		return NetworkPlan{}, intentError(op, InvalidParameter, "current network cannot be encoded")
	}
	body, err := overlay(roots, in)
	if err == nil {
		err = checkSetCandidate(cfg, oldIPv4, body, in)
	}
	if err != nil {
		return NetworkPlan{}, err
	}
	saved := PriorRecord{
		ConsoleID: cfg.ConsoleID, SiteID: in.SiteID, NetworkID: in.NetworkID, MDNSCurrent: in.MDNSCurrent,
		FirstCurrentSHA256: digest, Body: prior,
	}
	if record != nil {
		saved = *record
	} else if err = checkRecord(cfg, saved); err == nil {
		err = checkEnvelope(cfg, saved)
	}
	if err != nil {
		return NetworkPlan{}, err
	}
	return NetworkPlan{
		SiteID: in.SiteID, NetworkID: in.NetworkID, Body: body, Prior: saved, CurrentSHA256: digest,
		Changes: diffJSON(prior, body),
	}, nil
}

// checkSetCandidate runs the credential, stale-address, root and body-only IPv4 checks, in that order, so
// a renumber reports stale_address before the gateway-in-subnet check.
func checkSetCandidate(cfg Config, oldIPv4 map[string]json.RawMessage, body json.RawMessage, in NetworkSet) error {
	const op = catalog.UpdateNetwork
	if err := credentialError(cfg, op, body); err != nil {
		return err
	}
	roots, _ := objectFields(body)
	newIPv4, _ := objectFields(roots[ipv4Root])
	if field := staleField(oldIPv4, newIPv4, in); field != "" {
		return intentError(op, StaleAddress, field+" keeps an address from the old subnet")
	}
	return checkCandidate(cfg, op, body)
}

// checkCandidate applies the credential check and the section 5.5 and 6.4 body checks.
func checkCandidate(cfg Config, op string, body json.RawMessage) error {
	if err := credentialError(cfg, op, body); err != nil {
		return err
	}
	operation, _ := catalog.Lookup(op)
	return validateWriteBody(operation, body)
}

// guardCurrent applies the section 6.2 step 2 guards, strips the GET-only roots, and returns the
// canonical SHA-256 of the stripped, untransformed object.
func guardCurrent(networkID string, current json.RawMessage) (map[string]json.RawMessage, string, error) {
	const op = catalog.UpdateNetwork
	roots, ok := objectFields(current)
	if !ok || scanUniqueKeys(current) != nil {
		return nil, "", intentError(op, InvalidParameter, "current network is not one JSON object")
	}
	if id, _ := stringValue(roots["id"]); !strings.EqualFold(id, networkID) {
		return nil, "", intentError(op, IDMismatch, "current network id differs from the requested UUID")
	}
	if management, _ := stringValue(roots["management"]); management != gatewayManagement {
		return nil, "", intentError(op, WriteNotPermitted, "only GATEWAY networks can be changed")
	}
	schema, _ := lookupWriteSchema(networkSchema)
	for key := range roots {
		known := slices.ContainsFunc(schema.variants[0].roots, func(root writeRoot) bool { return root.name == key })
		if !known && key != "id" && key != "default" && key != "metadata" {
			return nil, "", intentError(op, SchemaDrift, "current network has a root outside the gateway schema")
		}
	}
	delete(roots, "id")
	delete(roots, "default")
	delete(roots, "metadata")
	stripped, err := marshalJSON(roots)
	if err != nil {
		return nil, "", intentError(op, InvalidParameter, "current network cannot be encoded")
	}
	canonical, err := canonicalBytes(stripped)
	if err != nil {
		return nil, "", intentError(op, InvalidParameter, "current network cannot be encoded")
	}
	sum := sha256.Sum256(canonical)
	return roots, hex.EncodeToString(sum[:]), nil
}

// applyMDNS sets null for inherit, or requires the fetched boolean for explicit.
func applyMDNS(roots map[string]json.RawMessage, mode MDNSMode) error {
	if mode == MDNSInherit {
		roots[mdnsRoot] = json.RawMessage("null")
		return nil
	}
	if kindOf(roots[mdnsRoot]) != jsonBoolean {
		return intentError(catalog.UpdateNetwork, InvalidParameter, "explicit mDNS needs the fetched boolean")
	}
	return nil
}

// overlay changes only the requested values of the stripped object and returns the candidate body.
func overlay(roots map[string]json.RawMessage, in NetworkSet) (json.RawMessage, error) {
	const op = catalog.UpdateNetwork
	ipv4, ok := objectFields(roots[ipv4Root])
	if !ok {
		return nil, intentError(op, InvalidParameter, "current network has no IPv4 configuration")
	}
	if in.IPv4 != nil {
		ipv4["hostIpAddress"] = quoted(in.IPv4.Addr().String())
		ipv4["prefixLength"] = json.RawMessage(strconv.Itoa(in.IPv4.Bits()))
	}
	source, hasSource := ipv4[dhcpRoot]
	if in.DHCPFrom != nil {
		saved, _ := objectFields(in.DHCPFrom.Body)
		savedIPv4, _ := objectFields(saved[ipv4Root])
		source, hasSource = savedIPv4[dhcpRoot]
		if !hasSource || kindOf(source) != jsonObject {
			return nil, intentError(op, InvalidParameter, "dhcp-from record has no DHCP configuration")
		}
	}
	if dhcpFlags(in) {
		updated, err := overlayDHCP(source, in)
		if err != nil {
			return nil, err
		}
		source = updated
	}
	switch {
	case in.DHCPOff:
		delete(ipv4, dhcpRoot)
	case hasSource:
		ipv4[dhcpRoot] = source
	}
	encoded, err := marshalJSON(ipv4)
	if err != nil {
		return nil, intentError(op, InvalidParameter, "candidate cannot be encoded")
	}
	roots[ipv4Root] = encoded
	if in.ZoneID != nil {
		roots["zoneId"] = quoted(*in.ZoneID)
	}
	body, err := marshalJSON(roots)
	if err != nil {
		return nil, intentError(op, InvalidParameter, "candidate cannot be encoded")
	}
	return body, nil
}

// overlayDHCP applies range, lease and override flags to a SERVER configuration only.
func overlayDHCP(source json.RawMessage, in NetworkSet) (json.RawMessage, error) {
	dhcp, ok := objectFields(source)
	if mode, _ := stringValue(dhcp["mode"]); !ok || mode != dhcpServerMode {
		return nil, intentError(catalog.UpdateNetwork, InvalidParameter, "DHCP flags need a SERVER configuration")
	}
	if in.Range != nil {
		dhcp["ipAddressRange"], _ = marshalJSON(rangeJSON{Start: in.Range.Start.String(), Stop: in.Range.Stop.String()})
	}
	if in.LeaseSeconds != nil {
		dhcp["leaseTimeSeconds"] = json.RawMessage(strconv.FormatInt(*in.LeaseSeconds, 10))
	}
	setOverride(dhcp, "dnsServerIpAddressesOverride", in.DNS, true)
	setOverride(dhcp, "ntpServerIpAddresses", in.NTP, true)
	setOverride(dhcp, "gatewayIpAddressOverride", in.Gateway, false)
	return marshalJSON(dhcp)
}

// setOverride removes the field for Auto, or writes a list or a single address.
func setOverride(dhcp map[string]json.RawMessage, field string, value *AddressOverride, list bool) {
	switch {
	case value == nil:
	case value.Auto:
		delete(dhcp, field)
	case list:
		dhcp[field], _ = marshalJSON(addressStrings(value.Addrs))
	default:
		dhcp[field] = quoted(value.Addrs[0].String())
	}
}

// staleField names the first retained field that still holds an address from the old subnet after the
// host or prefix moves the subnet (section 6.4), or returns "" when there is none.
func staleField(oldIPv4, newIPv4 map[string]json.RawMessage, in NetworkSet) string {
	oldPrefix, oldOK := hostPrefix(oldIPv4)
	newPrefix, newOK := hostPrefix(newIPv4)
	if !oldOK || !newOK || oldPrefix == newPrefix {
		return ""
	}
	inOld := func(raw json.RawMessage) bool {
		text, _ := stringValue(raw)
		addr, err := netip.ParseAddr(text)
		return err == nil && addr.Is4() && oldPrefix.Contains(addr)
	}
	anyInOld := func(raw json.RawMessage) bool {
		var items []json.RawMessage
		return json.Unmarshal(raw, &items) == nil && slices.ContainsFunc(items, inOld)
	}
	dhcp, _ := objectFields(newIPv4[dhcpRoot])
	pxe, _ := objectFields(dhcp["pxeConfiguration"])
	for _, check := range []struct {
		field         string
		replaced, old bool
	}{
		{"gatewayIpAddressOverride", in.Gateway != nil, inOld(dhcp["gatewayIpAddressOverride"])},
		{"dnsServerIpAddressesOverride", in.DNS != nil, anyInOld(dhcp["dnsServerIpAddressesOverride"])},
		{"ntpServerIpAddresses", in.NTP != nil, anyInOld(dhcp["ntpServerIpAddresses"])},
		{"winsServerIpAddresses", false, anyInOld(dhcp["winsServerIpAddresses"])},
		{"pxeConfiguration.serverIpAddress", false, inOld(pxe["serverIpAddress"])},
		{"tftpServerAddress", false, inOld(dhcp["tftpServerAddress"])},
		{"option43Value", false, inOld(dhcp["option43Value"])},
		{"additionalHostIpSubnets", false, subnetsOverlap(newIPv4["additionalHostIpSubnets"], oldPrefix)},
	} {
		if check.old && !check.replaced {
			return check.field
		}
	}
	return ""
}

// hostPrefix returns the masked IPv4 subnet of an ipv4Configuration object.
func hostPrefix(ipv4 map[string]json.RawMessage) (netip.Prefix, bool) {
	text, _ := stringValue(ipv4["hostIpAddress"])
	addr, err := netip.ParseAddr(text)
	bits, ok := integerValue(ipv4["prefixLength"])
	if err != nil || !ok || !addr.Is4() || bits < 0 || bits > ipv4Bits {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, int(bits)).Masked(), true
}

// subnetsOverlap reports whether any CIDR or address entry overlaps old. Unparsable entries are left to the console.
func subnetsOverlap(raw json.RawMessage, old netip.Prefix) bool {
	var items []string
	if json.Unmarshal(raw, &items) != nil {
		return false
	}
	for _, item := range items {
		if prefix, err := netip.ParsePrefix(item); err == nil && prefix.Overlaps(old) {
			return true
		}
		if addr, err := netip.ParseAddr(item); err == nil && old.Contains(addr) {
			return true
		}
	}
	return false
}

// checkRecord validates a record's console binding, identifiers, mode, digest and body before use.
func checkRecord(cfg Config, record PriorRecord) error {
	const op = catalog.UpdateNetwork
	if cfg.APIKey.contains(record.ConsoleID) {
		return intentError(op, CredentialInBody, "prior record contains credential material")
	}
	digest, err := hex.DecodeString(record.FirstCurrentSHA256)
	switch {
	case validateConsoleID(record.ConsoleID, cfg.APIKey) != nil || record.ConsoleID != cfg.ConsoleID:
		return intentError(op, InvalidParameter, "prior record is bound to another console")
	case !validUUID(record.SiteID) || !validUUID(record.NetworkID) || err != nil || len(digest) != sha256.Size:
		return intentError(op, InvalidParameter, "prior record identifiers are invalid")
	}
	if err = credentialError(cfg, op, record.Body); err != nil {
		return err
	}
	roots, _ := objectFields(record.Body)
	mdns := kindOf(roots[mdnsRoot])
	if record.MDNSCurrent == MDNSInherit && mdns != jsonNull ||
		record.MDNSCurrent == MDNSExplicit && mdns != jsonBoolean ||
		record.MDNSCurrent != MDNSInherit && record.MDNSCurrent != MDNSExplicit {
		return intentError(op, InvalidParameter, "prior record mdns-current does not match its body")
	}
	return checkCandidate(cfg, op, record.Body)
}

// checkEnvelope runs the credential check on the complete would-be envelope, including its metadata.
func checkEnvelope(cfg Config, record PriorRecord) error {
	data, err := encodePrior(record)
	if err != nil {
		return err
	}
	return credentialError(cfg, catalog.UpdateNetwork, data)
}

// boundTo reports whether a record belongs to the configured console and the given site and network.
func boundTo(cfg Config, record PriorRecord, siteID, networkID string) bool {
	return record.ConsoleID == cfg.ConsoleID && strings.EqualFold(record.SiteID, siteID) &&
		strings.EqualFold(record.NetworkID, networkID)
}

func encodePrior(record PriorRecord) ([]byte, error) {
	data, err := marshalJSON(priorEnvelope{
		Format: priorFormat, Archive: catalog.SpecVersion, ConsoleID: record.ConsoleID, SiteID: record.SiteID,
		NetworkID: record.NetworkID, MDNSCurrent: record.MDNSCurrent, FirstCurrentSHA256: record.FirstCurrentSHA256,
		SavedAt: record.SavedAt.UTC().Format(time.RFC3339), Body: record.Body,
	})
	if err != nil {
		return nil, intentError(catalog.UpdateNetwork, InvalidParameter, "prior record cannot be encoded")
	}
	return data, nil
}

// decodePrior strictly decodes a v2 envelope: no duplicate or unknown keys, the pinned archive, and an
// RFC 3339 time. Body keeps the exact bytes from the file.
func decodePrior(data []byte) (PriorRecord, error) {
	invalid := intentError(catalog.UpdateNetwork, InvalidParameter, "prior record format is invalid")
	var envelope priorEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if scanUniqueKeys(data) != nil || decoder.Decode(&envelope) != nil || envelope.Format != priorFormat ||
		envelope.Archive != catalog.SpecVersion || kindOf(envelope.Body) != jsonObject {
		return PriorRecord{}, invalid
	}
	saved, err := time.Parse(time.RFC3339, envelope.SavedAt)
	if err != nil {
		return PriorRecord{}, invalid
	}
	return PriorRecord{
		ConsoleID: envelope.ConsoleID, SiteID: envelope.SiteID, NetworkID: envelope.NetworkID,
		MDNSCurrent: envelope.MDNSCurrent, FirstCurrentSHA256: envelope.FirstCurrentSHA256, SavedAt: saved,
		Body: envelope.Body,
	}, nil
}

// credentialError returns credential_in_body when any decoded key or string contains the configured key in
// raw or URL-encoded form. Decoding first also catches JSON-escaped forms such as S.
func credentialError(cfg Config, op string, doc []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(doc))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return intentError(op, InvalidParameter, "document is not valid JSON")
		}
		if text, ok := token.(string); ok && cfg.APIKey.contains(text) {
			return intentError(op, CredentialInBody, "document contains credential material")
		}
	}
}

// readPrivateFile reads a bounded regular file that grants no group or other access, in a private directory.
func readPrivateFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&groupOtherBits != 0 ||
		info.Size() > maxPriorRecordBytes {
		return nil, errors.New("not a private record")
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil || parent.Mode().Perm()&groupOtherBits != 0 {
		return nil, errors.New("not a private directory")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, maxPriorRecordBytes+1))
}

// privateParent creates a missing directory with mode 0700, or requires an existing one to grant no
// group or other access, following the 0001 privateDir rules.
func privateParent(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return os.MkdirAll(dir, privateDirMode)
	case err != nil:
		return err
	case !info.IsDir() || info.Mode().Perm()&groupOtherBits != 0:
		return errors.New("not a private directory")
	}
	return nil
}

// gatewayOverridePointer is the one field whose documented null and absence both mean the default
// gateway (--dhcp-gateway auto), so the displayed change list treats them as equal.
const gatewayOverridePointer = "/ipv4Configuration/dhcpConfiguration/gatewayIpAddressOverride"

// diffJSON lists changed pointers between two objects, recursing into objects and comparing other values
// canonically. Absent and null stay distinct, except at gatewayOverridePointer. It only shapes the
// user-visible change list; record bytes, PUT bodies and fingerprints are never normalized.
func diffJSON(old, next json.RawMessage) []NetworkChange {
	var out []NetworkChange
	var walk func(pointer string, a, b json.RawMessage)
	walk = func(pointer string, a, b json.RawMessage) {
		left, leftOK := objectFields(a)
		right, rightOK := objectFields(b)
		if leftOK && rightOK {
			keys := slices.Collect(maps.Keys(left))
			for key := range right {
				if _, dup := left[key]; !dup {
					keys = append(keys, key)
				}
			}
			slices.Sort(keys)
			for _, key := range keys {
				escaped := strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
				walk(pointer+"/"+escaped, left[key], right[key])
			}
			return
		}
		if !sameChange(pointer, a, b) {
			out = append(out, NetworkChange{Pointer: pointer, Old: canonicalOrNil(a), New: canonicalOrNil(b)})
		}
	}
	walk("", old, next)
	return out
}

// sameChange reports whether a pointer is unchanged for display: canonically equal, or null and absent at
// gatewayOverridePointer.
func sameChange(pointer string, a, b json.RawMessage) bool {
	return sameJSON(a, b) || pointer == gatewayOverridePointer && defaultGateway(a) && defaultGateway(b)
}

// defaultGateway reports whether a gateway override value is absent or JSON null.
func defaultGateway(raw json.RawMessage) bool { return raw == nil || kindOf(raw) == jsonNull }

// sameJSON compares two optional values canonically; nil means absent.
func sameJSON(a, b json.RawMessage) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	left, leftErr := canonicalBytes(a)
	right, rightErr := canonicalBytes(b)
	return leftErr == nil && rightErr == nil && bytes.Equal(left, right)
}

func canonicalOrNil(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	canonical, err := canonicalBytes(raw)
	if err != nil {
		return bytes.Clone(raw)
	}
	return canonical
}

// canonicalBytes renders sorted keys, compact form and exact number text, keeping null distinct from absent.
func canonicalBytes(raw json.RawMessage) (json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return marshalJSON(value)
}

// marshalJSON encodes without HTML escaping and without the trailing newline.
func marshalJSON(value any) (json.RawMessage, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

func quoted(text string) json.RawMessage {
	data, _ := marshalJSON(text)
	return data
}

func addressStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, addr := range addrs {
		out[i] = addr.String()
	}
	return out
}

// ipv4List accepts up to limit IPv4 literals.
func ipv4List(addrs []netip.Addr, limit int) bool {
	return len(addrs) <= limit && !slices.ContainsFunc(addrs, func(addr netip.Addr) bool { return !addr.Is4() })
}

// setAddressesValid checks that every address a set writes is an IPv4 literal within the override counts.
func setAddressesValid(in NetworkSet) bool {
	valid := func(value *AddressOverride, limit int) bool {
		return value == nil || value.Auto && len(value.Addrs) == 0 ||
			!value.Auto && len(value.Addrs) > 0 && ipv4List(value.Addrs, limit)
	}
	return (in.IPv4 == nil || in.IPv4.Addr().Is4()) &&
		(in.Range == nil || in.Range.Start.Is4() && in.Range.Stop.Is4()) &&
		valid(in.DNS, maxDNSOverrides) && valid(in.NTP, maxNTPOverrides) && valid(in.Gateway, 1)
}

// dhcpFlags reports whether the intent changes any value inside the DHCP SERVER object.
func dhcpFlags(in NetworkSet) bool {
	return in.Range != nil || in.LeaseSeconds != nil || in.DNS != nil || in.Gateway != nil || in.NTP != nil
}

// intentError reports a typed-intent failure with fixed text and the catalogued operation identity.
func intentError(opID string, kind Kind, message string) *Error {
	op, _ := catalog.Lookup(opID)
	return &Error{Kind: kind, OperationID: op.ID, Method: op.Method, PathTemplate: op.PathTemplate, Message: message}
}
