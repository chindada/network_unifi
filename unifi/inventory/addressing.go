package inventory

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
)

// AddressRecord is one configured prefix of a network (spec Section 9).
// Prefix is canonical and masked; HostAddress is the configured address it came from.
// Evidence is "configured" (controller configuration, never live status) or "unknown"
// for an unreported delegated prefix. An unparseable value keeps only Invalid and Source.
type AddressRecord struct {
	Family      string `json:"family"`
	Role        string `json:"role"`
	Prefix      string `json:"prefix,omitempty"`
	HostAddress string `json:"hostAddress,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Invalid     string `json:"invalid,omitempty"`
	WanID       string `json:"wanId,omitempty"`
	Source      Source `json:"source"`
}

// Source names the operation and JSON pointer that produced a record.
type Source struct {
	OperationID string `json:"operationId"`
	Pointer     string `json:"pointer"`
}

const addressingOperation = "getNetworkDetails"

// addressing derives records from a GATEWAY or SWITCH network details object.
// Order: IPv4 primary, IPv4 additional, IPv6 primary, IPv6 additional.
func (w *walker) addressing(obj map[string]any, variant string) []AddressRecord {
	if variant != "GATEWAY" && variant != "SWITCH" {
		return nil
	}
	var records []AddressRecord
	if v4, ok := obj["ipv4Configuration"].(map[string]any); ok {
		records = append(records, w.primary("ipv4", v4, "/ipv4Configuration", 8, 30)...)
		records = append(records, w.additional("ipv4", v4, "/ipv4Configuration")...)
	}
	if v6, ok := obj["ipv6Configuration"].(map[string]any); ok && variant == "GATEWAY" {
		switch v6["interfaceType"] {
		case "STATIC":
			records = append(records, w.primary("ipv6", v6, "/ipv6Configuration", 64, 127)...)
		case "PREFIX_DELEGATION":
			wan, _ := v6["prefixDelegationWanInterfaceId"].(string)
			if !uuidPattern.MatchString(wan) {
				wan = ""
			}
			records = append(records, AddressRecord{Family: "ipv6", Role: "primary", Prefix: "unknown", Evidence: "unknown",
				WanID: wan, Source: Source{addressingOperation, "/ipv6Configuration/prefixDelegationWanInterfaceId"}})
		}
		records = append(records, w.additional("ipv6", v6, "/ipv6Configuration")...)
	}
	return records
}

// primary builds the record from hostIpAddress and prefixLength. A parseable prefix
// outside the archive's narrower bounds [lo, hi] is kept and adds a prefix_bound deviation.
func (w *walker) primary(family string, cfg map[string]any, base string, lo, hi int) []AddressRecord {
	host, hasHost := cfg["hostIpAddress"]
	length, hasLength := cfg["prefixLength"]
	if !hasHost || !hasLength || host == nil || length == nil {
		return nil
	}
	record := AddressRecord{Family: family, Role: "primary", Source: Source{addressingOperation, base + "/hostIpAddress"}}
	text, _ := host.(string)
	addr, err := netip.ParseAddr(text)
	number, isNumber := length.(json.Number)
	bits, intErr := strconv.Atoi(string(number))
	switch {
	case err != nil || addr.Zone() != "":
		record.Invalid = "not_cidr"
	case !familyMatches(family, addr):
		record.Invalid = "family_mismatch"
	case !isNumber || intErr != nil:
		record.Invalid = "not_cidr"
	case bits < 0 || bits > addr.BitLen():
		record.Invalid = "prefix_length_out_of_range"
	default:
		record.Prefix = netip.PrefixFrom(addr, bits).Masked().String()
		record.HostAddress = addr.String()
		record.Evidence = "configured"
		if bits < lo || bits > hi {
			w.deviate("prefix_bound", base+"/prefixLength")
		}
	}
	if record.Invalid != "" {
		w.deviate("invalid_prefix", record.Source.Pointer)
	}
	return []AddressRecord{record}
}

// additional builds one record per additionalHostIpSubnets entry ("addr/len" text).
// The archive requires at least one entry when the array is present.
func (w *walker) additional(family string, cfg map[string]any, base string) []AddressRecord {
	raw, ok := cfg["additionalHostIpSubnets"]
	if !ok || raw == nil {
		return nil
	}
	items, ok := raw.([]any)
	if !ok {
		w.deviate("type_mismatch", base+"/additionalHostIpSubnets")
		return nil
	}
	if len(items) == 0 {
		w.deviate("min_items", base+"/additionalHostIpSubnets")
		return nil
	}
	records := make([]AddressRecord, 0, len(items))
	for i, item := range items {
		record := AddressRecord{Family: family, Role: "additional",
			Source: Source{addressingOperation, base + "/additionalHostIpSubnets/" + strconv.Itoa(i)}}
		text, _ := item.(string)
		slash := strings.LastIndexByte(text, '/')
		var addr netip.Addr
		var err error
		bits := -1
		if slash > 0 {
			addr, err = netip.ParseAddr(text[:slash])
			if digits := text[slash+1:]; digits != "" && strings.Trim(digits, "0123456789") == "" && len(digits) <= 3 {
				bits, _ = strconv.Atoi(digits)
			}
		}
		switch {
		case slash <= 0 || err != nil || addr.Zone() != "" || bits < 0:
			record.Invalid = "not_cidr"
		case !familyMatches(family, addr):
			record.Invalid = "family_mismatch"
		case bits > addr.BitLen():
			record.Invalid = "prefix_length_out_of_range"
		default:
			record.Prefix = netip.PrefixFrom(addr, bits).Masked().String()
			record.HostAddress = addr.String()
			record.Evidence = "configured"
		}
		if record.Invalid != "" {
			w.deviate("invalid_prefix", record.Source.Pointer)
		}
		records = append(records, record)
	}
	return records
}

// familyMatches requires a native IPv4 address for ipv4 and a non-mapped IPv6 address for ipv6.
func familyMatches(family string, addr netip.Addr) bool {
	if family == "ipv4" {
		return addr.Is4()
	}
	return addr.Is6() && !addr.Is4In6()
}
