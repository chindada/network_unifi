// Package baseline collects a read-only, allowlisted snapshot of a UniFi console and its
// evidence graph (spec Section 13). The snapshot is the only input to offline readiness
// evaluation (Task 6) and the CLI (Task 7).
package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/chindada/network_unifi/internal/redact"
	"github.com/chindada/network_unifi/unifi"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// SchemaVersion identifies the snapshot document format.
const SchemaVersion = "unifi-baseline/v1"

// Snapshot is the persisted baseline document (spec Section 13.1).
//
// Design: global facts sit at the top level (complete site inventory, explicit site scope,
// pending devices, optional reference data and their relationships); per-site resource
// sections exist only for selected sites present in the inventory. Every section holds
// keyed allowlisted projections and never raw replies.
// Usage: s, _ := Collect(ctx, client, opts); WriteSnapshot(path, s, client.Scrub).
type Snapshot struct {
	Schema             string             `json:"schema"`
	GeneratedAt        string             `json:"generatedAt"`
	ToolVersion        string             `json:"toolVersion"`
	SpecSHA256         string             `json:"specSha256"`
	ConsoleOrigin      string             `json:"consoleOrigin"`
	ConnectorConsoleID string             `json:"connectorConsoleId,omitempty"`
	ApplicationVersion string             `json:"applicationVersion"`
	VersionMatch       string             `json:"versionMatch"`
	SiteInventory      Section            `json:"siteInventory"`
	SiteScope          SiteScope          `json:"siteScope"`
	PendingDevices     Section            `json:"pendingDevices"`
	ReferenceData      map[string]Section `json:"referenceData"`
	Relationships      []Relationship     `json:"relationships"`
	Observations       []Observation      `json:"observations"`
	Sites              []SiteSnapshot     `json:"sites"`
}

// SiteScope records the requested selection independently of the inventory.
// Mode is "all" or "explicit"; RequestedSiteIDs keeps an absent requested ID.
type SiteScope struct {
	Mode             string   `json:"mode"`
	RequestedSiteIDs []string `json:"requestedSiteIds"`
}

// Section is one resource family. Status is ok, partial, unavailable or skipped;
// an empty ok section has Count 0 and an empty (non-null) Items list.
type Section struct {
	Status   string        `json:"status"`
	Reason   string        `json:"reason,omitempty"`
	Error    *SectionError `json:"error,omitempty"`
	Count    int           `json:"count"`
	Sources  []string      `json:"sources"`
	Volatile bool          `json:"volatile,omitempty"`
	Items    []SectionItem `json:"items"`
	Warnings []string      `json:"warnings,omitempty"`
}

// SectionError keeps only the fixed error classification of the first failure.
type SectionError struct {
	Kind           string `json:"kind"`
	Status         int    `json:"status,omitempty"`
	Classification string `json:"classification,omitempty"`
	OperationID    string `json:"operationId,omitempty"`
}

// SectionItem is one keyed projection. KeySource is "body" or "request" (the key came
// from the request path or query because the response carries none).
type SectionItem struct {
	Key        string               `json:"key"`
	KeySource  string               `json:"keySource"`
	Projection inventory.Projection `json:"projection"`
}

// SiteSnapshot holds one selected site's sections and same-site evidence graph.
type SiteSnapshot struct {
	SiteID        string             `json:"siteId"`
	Sections      map[string]Section `json:"sections"`
	Relationships []Relationship     `json:"relationships"`
	Observations  []Observation      `json:"observations"`
}

// Endpoint addresses a section item by stable key. Key is empty for an unresolved end.
type Endpoint struct {
	Section string `json:"section"`
	Key     string `json:"key,omitempty"`
}

// Relationship is one edge with its layer (logical or physical), basis (formal, advisory
// or unknown) and provenance. Reason explains advisory and unknown edges with a fixed code.
type Relationship struct {
	Layer  string           `json:"layer"`
	Basis  string           `json:"basis"`
	From   Endpoint         `json:"from"`
	To     Endpoint         `json:"to"`
	Reason string           `json:"reason,omitempty"`
	Source inventory.Source `json:"source"`
}

// Observation is a fixed-code finding such as dangling, unassigned, duplicate_vlan or
// prefix_overlap. Sources cite the evidence records for multi-source findings.
type Observation struct {
	Code    string             `json:"code"`
	Section string             `json:"section"`
	Key     string             `json:"key"`
	Pointer string             `json:"pointer,omitempty"`
	Sources []inventory.Source `json:"sources,omitempty"`
}

const (
	sectionDeviceStats       = "deviceStatistics"
	sectionNetworkReferences = "networkReferences"
	sectionNetworks          = "networks"
	sectionDevices           = "devices"
	sectionWiFi              = "wifiBroadcasts"
	sectionFirewallZones     = "firewallZones"
	sectionFirewallPolicies  = "firewallPolicies"
	sectionFirewallOrdering  = "firewallPolicyOrdering"
	sectionACLOrdering       = "aclRuleOrdering"
	sectionClients           = "clients"
	sectionStacks            = "switchStacks"
	sectionMLAG              = "mcLagDomains"
	sectionLAGs              = "lags"
	sectionDPICategories     = "dpiCategories"
	sectionDPIApplications   = "dpiApplications"
	sectionCountries         = "countries"
	statusSkipped            = "skipped"
	reasonOptionOff          = "option_off"
	keyFromRequest           = "request"
	referenceClient          = "CLIENT"
)

// Incomplete reports whether any evaluated section is not ok (reference data skipped as
// option_off is ignored) or a requested site is absent; the CLI maps it to exit code 3.
func (s Snapshot) Incomplete() bool {
	bad := func(sec Section) bool {
		return sec.Status != "ok" && (sec.Status != statusSkipped || sec.Reason != reasonOptionOff)
	}
	if bad(s.SiteInventory) || bad(s.PendingDevices) {
		return true
	}
	for _, sec := range s.ReferenceData {
		if bad(sec) {
			return true
		}
	}
	known := map[string]bool{}
	for _, item := range s.SiteInventory.Items {
		known[strings.ToLower(item.Key)] = true
	}
	for _, id := range s.SiteScope.RequestedSiteIDs {
		if !known[strings.ToLower(id)] {
			return true
		}
	}
	for _, site := range s.Sites {
		for _, sec := range site.Sections {
			if bad(sec) {
				return true
			}
		}
	}
	return false
}

// WriteSnapshot writes canonical indented JSON to path with mode 0600, atomically.
//
// Design: every decoded string (keys and values) passes through scrub before encoding, so
// JSON escaping cannot hide a configured key (see RedactJSON). Missing directories are
// created with mode 0700; an existing parent is never chmodded and must already be private
// (no group or other permission bits), otherwise a fixed error is returned and nothing is
// written. Usage: WriteSnapshot("private/baseline/s.json", s, client.Scrub).
func WriteSnapshot(path string, s Snapshot, scrub func(string) string) error {
	if scrub == nil {
		return errors.New("baseline: a scrubber is required")
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		return err
	}
	safe, err := RedactJSON(encoded, scrub)
	if err != nil {
		return err
	}
	var data bytes.Buffer
	if err = json.Indent(&data, safe, "", "  "); err != nil {
		return err
	}
	return writePrivateSnapshot(path, append(data.Bytes(), '\n'))
}

func writePrivateSnapshot(path string, data []byte) error {
	const privateFileMode = 0o600
	dir := filepath.Dir(path)
	if err := privateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".snapshot-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, writeErr := tmp.Write(data)
	if writeErr == nil {
		writeErr = tmp.Chmod(privateFileMode)
	}
	closeErr := tmp.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

// privateDir creates a missing directory (and parents) with mode 0700, or checks that an
// existing one has no group or other permissions. It never changes an existing directory.
func privateDir(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return os.MkdirAll(dir, 0o700)
	case err != nil:
		return err
	case !info.IsDir():
		return errors.New("baseline: snapshot parent is not a directory")
	case info.Mode().Perm()&0o077 != 0:
		return errors.New("baseline: snapshot directory must not grant group or other access")
	}
	return nil
}

// RedactJSON decodes data, passes every string and object key through scrub, and
// re-encodes it with exact numbers. It delegates to internal/redact, which the typed SDK
// also uses; the CLI and WriteSnapshot call it here.
func RedactJSON(data []byte, scrub func(string) string) ([]byte, error) {
	return redact.JSON(data, scrub)
}

// sectionError keeps only fixed fields of a unifi error.
func sectionError(err error) *SectionError {
	if e, ok := errors.AsType[*unifi.Error](err); ok {
		return &SectionError{
			Kind:           string(e.Kind),
			Status:         e.Status,
			Classification: e.Classification,
			OperationID:    e.OperationID,
		}
	}
	return &SectionError{Kind: "unknown"}
}
