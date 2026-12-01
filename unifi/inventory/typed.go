package inventory

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"

	"github.com/chindada/network_unifi/internal/redact"
)

// Typed decodes an allowlisted projection into a generated model T (typed_gen.go).
//
// Design: typed models reuse the projection traversal instead of decoding raw bytes again,
// so secrets are already replaced by markers, unknown fields are already dropped, and
// discriminator unions resolve through each generated UnmarshalJSON. Raw bytes remain
// reachable only through Item.Raw. Usage: n, err := inventory.Typed[inventory.NetworkDetails](item.Projection).
func Typed[T any](p Projection) (T, error) { return TypedScrubbed[T](p, nil) }

// TypedScrubbed is Typed with credential redaction for SDK results. The order matters:
// it first rebuilds configured addressing strings, then runs the shared structured
// scrubber (internal/redact) over the complete field tree, and only then decodes into T,
// so no rebuilt host or subnet string can reintroduce a configured key. Numbers stay exact
// and p itself is not modified. A nil scrub behaves exactly like Typed.
// Usage: inventory.TypedScrubbed[inventory.NetworkDetails](item.Projection, client.Scrub).
func TypedScrubbed[T any](p Projection, scrub func(string) string) (T, error) {
	var value T
	fields := p.Fields
	if len(p.Addressing) > 0 {
		fields = withConfiguredAddressing(p.Fields, p.Addressing)
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return value, err
	}
	if scrub != nil {
		if data, err = redact.JSON(data, scrub); err != nil {
			return value, err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	err = dec.Decode(&value)
	return value, err
}

// withConfiguredAddressing returns a copy of fields whose ipv4Configuration and
// ipv6Configuration carry hostIpAddress, prefixLength and additionalHostIpSubnets rebuilt
// from normalized, valid "configured" AddressRecords. The persisted projection omits these
// source fields; invalid text and an unreported delegated prefix are never reconstructed.
func withConfiguredAddressing(fields map[string]any, records []AddressRecord) map[string]any {
	data, err := json.Marshal(fields)
	if err != nil {
		return fields
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&out) != nil {
		return fields
	}
	for _, r := range records {
		prefix, prefixErr := netip.ParsePrefix(r.Prefix)
		cfg, ok := out[r.Family+"Configuration"].(map[string]any)
		if r.Evidence != evidenceConfigured || r.Invalid != "" || prefixErr != nil || !ok {
			continue
		}
		bits := strconv.Itoa(prefix.Bits())
		switch r.Role {
		case addressRolePrimary:
			cfg[hostAddressField], cfg[prefixLengthField] = r.HostAddress, json.Number(bits)
		case "additional":
			list, _ := cfg[additionalSubnets].([]any)
			cfg[additionalSubnets] = append(list, r.HostAddress+"/"+bits)
		}
	}
	return out
}

// decodeUnion is used by generated unions: it records the discriminator value, decodes a
// known variant into the pointer returned by its allocator, or keeps the (already
// allowlisted) object in unknown for any other value.
func decodeUnion(
	data []byte,
	discriminator string,
	variant *string,
	unknown *json.RawMessage,
	targets map[string]func() any,
) error {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	var value string
	_ = json.Unmarshal(probe[discriminator], &value)
	*variant = value
	if alloc, ok := targets[value]; ok {
		return json.Unmarshal(data, alloc())
	}
	*unknown = append(json.RawMessage(nil), data...)
	return nil
}

// RedactedSecret is the typed form of a projected secret such as a Wi-Fi passphrase:
// it reports only that a value was redacted and whether one was present.
type RedactedSecret struct {
	Redacted bool `json:"redacted"`
	Present  bool `json:"present"`
}

// Presence is the typed form of a member persisted as presence only (saeConfiguration).
type Presence struct {
	Present bool `json:"present"`
}

// RadiusReference is the typed form of radiusConfiguration: only a UUID profileId survives.
type RadiusReference struct {
	ProfileID string `json:"profileId,omitempty"`
}

// AppInfo is the typed getInfo result plus its spec Section 12 version classification.
type AppInfo struct {
	ApplicationVersion string `json:"applicationVersion"`
	VersionMatch       string `json:"versionMatch"`
}

// Network is the typed item of Client.Networks: the archived "Network overview" union.
type Network = NetworkOverview
