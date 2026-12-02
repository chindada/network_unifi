package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi"
	"github.com/chindada/network_unifi/unifi/inventory"
)

const (
	sourceZoneParameter      = "sourceFirewallZoneId"
	destinationZoneParameter = "destinationFirewallZoneId"
	orderRoot                = "orderedFirewallPolicyIds"
	orderBefore              = "beforeSystemDefined"
	orderAfter               = "afterSystemDefined"
	maxCollectionReads       = 1000
)

// writeRoute maps a mutation family to the exact archived detail and collection GETs.
type writeRoute struct {
	detail, collection, param string
}

func routeForWrite(id string) writeRoute {
	switch id {
	case catalog.CreateNetwork, catalog.UpdateNetwork, catalog.DeleteNetwork:
		return writeRoute{catalog.GetNetworkDetails, catalog.GetNetworksOverviewPage, "networkId"}
	case catalog.CreateFirewallZone, catalog.UpdateFirewallZone, catalog.DeleteFirewallZone:
		return writeRoute{catalog.GetFirewallZone, catalog.GetFirewallZones, "firewallZoneId"}
	case catalog.CreateFirewallPolicy, catalog.UpdateFirewallPolicy, catalog.DeleteFirewallPolicy:
		return writeRoute{catalog.GetFirewallPolicy, catalog.GetFirewallPolicies, "firewallPolicyId"}
	case catalog.UpdateFirewallPolicyOrdering:
		return writeRoute{detail: catalog.GetFirewallPolicyOrdering}
	case catalog.UpdateDnsPolicy:
		return writeRoute{catalog.GetDnsPolicy, catalog.GetDnsPolicyPage, "dnsPolicyId"}
	case catalog.UpdateTrafficMatchingList:
		return writeRoute{catalog.GetTrafficMatchingList, catalog.GetTrafficMatchingLists, "trafficMatchingListId"}
	default:
		return writeRoute{}
	}
}

// writeDocument keeps response fields private and preserves JSON number precision.
type writeDocument map[string]any

func decodeWriteDocument(raw []byte) (writeDocument, bool) {
	var document writeDocument
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&document) != nil || document == nil {
		return nil, false
	}
	return document, true
}

func equalWriteState(first, latest writeDocument) bool {
	return reflect.DeepEqual(first, latest)
}

// writeComparison records disagreement separately from unavailable evidence.
type writeComparison struct {
	mismatched, unobservable []string
	effectiveMDNS            *bool
}

func (c writeComparison) paths() []string {
	return sortedPointers(append(slices.Clone(c.mismatched), c.unobservable...))
}

func (c writeComparison) state() unifi.WriteVerification {
	if len(c.mismatched) != 0 {
		return unifi.WriteMismatch
	}
	if len(c.unobservable) != 0 {
		return unifi.WriteUnverified
	}
	return unifi.WriteVerified
}

// compareWriteFields compares each submitted root as a value. Nested policy
// actions, zones and filters must match fully, including their array order.
func compareWriteFields(expected, current writeDocument) writeComparison {
	var result writeComparison
	for key, value := range expected {
		actual, present := current[key]
		switch {
		case !present:
			result.unobservable = append(result.unobservable, escapedPointer(key))
		case !reflect.DeepEqual(value, actual):
			result.mismatched = append(result.mismatched, escapedPointer(key))
		}
	}
	return result
}

// comparePolicyCreate rules out a same-name candidate with observed restrictions
// left out of the request. Explicit filters are already compared as full values.
func comparePolicyCreate(expected, current writeDocument) writeComparison {
	result := compareWriteFields(expected, current)
	for _, field := range []string{"connectionStateFilter", "ipsecFilter", "schedule"} {
		if _, supplied := expected[field]; !supplied && current[field] != nil {
			result.mismatched = append(result.mismatched, escapedPointer(field))
		}
	}
	return result
}

// writeOrder decodes the two ordered buckets and a unique normalized ID set.
type writeOrder struct {
	before, after []string
	ids           map[string]struct{}
}

func decodeWriteOrder(doc writeDocument) (writeOrder, bool) {
	fields, ok := doc[orderRoot].(map[string]any)
	if !ok || len(fields) != 2 {
		return writeOrder{}, false
	}
	ids := make(map[string]struct{})
	before, beforeOK := readWriteBucket(fields[orderBefore], ids)
	after, afterOK := readWriteBucket(fields[orderAfter], ids)
	return writeOrder{before: before, after: after, ids: ids}, beforeOK && afterOK
}

func readWriteBucket(raw any, ids map[string]struct{}) ([]string, bool) {
	items, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	bucket := make([]string, 0, len(items))
	for _, item := range items {
		id, valid := readableID(item)
		if !valid {
			return nil, false
		}
		if _, exists := ids[id]; exists {
			return nil, false
		}
		ids[id] = struct{}{}
		bucket = append(bucket, id)
	}
	return bucket, true
}

func compareWriteOrder(expected, current writeDocument) writeComparison {
	want, _ := decodeWriteOrder(expected)
	got, ok := decodeWriteOrder(current)
	result := writeComparison{}
	if !ok {
		result.unobservable = []string{escapedPointer(orderRoot)}
		return result
	}
	if !slices.Equal(want.before, got.before) {
		result.mismatched = append(result.mismatched, escapedPointer(orderRoot)+escapedPointer(orderBefore))
	}
	if !slices.Equal(want.after, got.after) {
		result.mismatched = append(result.mismatched, escapedPointer(orderRoot)+escapedPointer(orderAfter))
	}
	return result
}

func readableID(value any) (string, bool) {
	id, _ := value.(string)
	return strings.ToLower(id), inventory.ValidUUID(id)
}

// detail reads the selected resource on the same client and site used for apply.
func (p *writePlan) detail(ctx context.Context, c *unifi.Client, id string) (writeDocument, error) {
	in := unifi.CallInput{Path: map[string]string{siteParameter: p.in.Path[siteParameter]}}
	if p.route.param != "" {
		in.Path[p.route.param] = id
	} else {
		in.Query = p.in.Query
	}
	response, err := c.Call(ctx, p.route.detail, in)
	if err != nil {
		return nil, err
	}
	doc, ok := decodeWriteDocument(response.RawBody())
	if response.Status != http.StatusOK || !ok {
		return nil, errors.New("detail GET did not return an authoritative object")
	}
	if p.route.param != "" {
		got, valid := readableID(doc["id"])
		if !valid || !strings.EqualFold(got, id) {
			return nil, errors.New("detail GET returned a different or invalid object ID")
		}
	}
	return doc, nil
}

// guardCurrent checks the observed target before preview and immediately before apply.
func (p *writePlan) guardCurrent(doc writeDocument) error {
	switch p.op.ID {
	case catalog.DeleteNetwork:
		isDefault, known := doc["default"].(bool)
		management, _ := doc["management"].(string)
		if !known || isDefault || management != "GATEWAY" && management != "SWITCH" {
			return errors.New("network delete refused for Default, unmanaged or unconfirmed network")
		}
	case catalog.UpdateFirewallPolicyOrdering:
		wantBody, _ := decodeWriteDocument(p.in.Body)
		want, _ := decodeWriteOrder(wantBody)
		current, ok := decodeWriteOrder(doc)
		if !ok || !reflect.DeepEqual(want.ids, current.ids) {
			return errors.New("ordering policy ID set differs from the current zone pair")
		}
	}
	return nil
}

// collectionPage is the bounded evidence envelope. Pointers preserve required field presence.
type collectionPage struct {
	Offset *int64             `json:"offset"`
	Limit  *int64             `json:"limit"`
	Count  *int64             `json:"count"`
	Total  *int64             `json:"totalCount"`
	Items  *[]json.RawMessage `json:"data"`
}

func (p collectionPage) valid(offset, limit, previousTotal int64) bool {
	if p.Offset == nil || p.Limit == nil || p.Count == nil || p.Total == nil || p.Items == nil {
		return false
	}
	return *p.Offset == offset && *p.Limit > 0 && *p.Limit <= limit &&
		*p.Count == int64(len(*p.Items)) && *p.Count <= *p.Limit &&
		*p.Total >= offset+*p.Count && (previousTotal < 0 || *p.Total == previousTotal)
}

// collectionIDs demands stronger evidence than a presentation list. It exhausts
// exact 200 pages with a stable total and rejects malformed or repeated identities.
func (p *writePlan) collectionIDs(ctx context.Context, c *unifi.Client) (map[string]struct{}, error) {
	fail := errors.New("could not establish a complete Network collection")
	op, ok := catalog.Lookup(p.route.collection)
	if !ok || op.Paging == nil {
		return nil, fail
	}
	in := unifi.CallInput{Path: map[string]string{siteParameter: p.in.Path[siteParameter]}, Query: url.Values{}}
	limit := op.Paging.DefaultLimit
	in.Query.Set("limit", strconv.Itoa(limit))
	ids := make(map[string]struct{})
	var offset int64
	total := int64(-1)
	for range maxCollectionReads {
		in.Query.Set("offset", strconv.FormatInt(offset, 10))
		response, err := c.Call(ctx, op.ID, in)
		if err != nil || response.Status != http.StatusOK {
			return nil, fail
		}
		var page collectionPage
		if json.Unmarshal(response.RawBody(), &page) != nil || !page.valid(offset, int64(limit), total) ||
			!addCollectionIDs(ids, *page.Items) {
			return nil, fail
		}
		total = *page.Total
		offset += *page.Count
		if offset == total {
			return ids, nil
		}
		if *page.Count == 0 || offset > math.MaxInt32 {
			return nil, fail
		}
	}
	return nil, fail
}

func addCollectionIDs(ids map[string]struct{}, items []json.RawMessage) bool {
	for _, item := range items {
		doc, _ := decodeWriteDocument(item)
		id, ok := readableID(doc["id"])
		if !ok {
			return false
		}
		if _, exists := ids[id]; exists {
			return false
		}
		ids[id] = struct{}{}
	}
	return true
}

// reconcile only adjusts verification metadata. Connector disposition is immutable.
func (p *writePlan) reconcile(ctx context.Context, c *unifi.Client, result unifi.WriteResult, summary *writeSummary) {
	switch p.op.Method {
	case http.MethodDelete:
		summary.Verification = p.verifyDelete(ctx, c)
	case http.MethodPost:
		p.verifyCreate(ctx, c, result, summary)
	default:
		p.verifyUpdate(ctx, c, result, summary)
	}
}

func (p *writePlan) verifyDelete(ctx context.Context, c *unifi.Client) unifi.WriteVerification {
	target := p.in.Path[p.route.param]
	_, err := p.detail(ctx, c, target)
	if err == nil {
		return unifi.WriteMismatch
	}
	status, ok := errors.AsType[*unifi.Error](err)
	if !ok || status.Status != http.StatusNotFound {
		return unifi.WriteUnverified
	}
	// A Connector 404 has ambiguous provenance. Confirm absence on the Network collection.
	ids, err := p.collectionIDs(ctx, c)
	if err != nil {
		return unifi.WriteUnverified
	}
	if _, present := ids[strings.ToLower(target)]; present {
		return unifi.WriteMismatch
	}
	return unifi.WriteVerified
}

func (p *writePlan) verifyUpdate(
	ctx context.Context,
	c *unifi.Client,
	result unifi.WriteResult,
	summary *writeSummary,
) {
	doc, err := p.detail(ctx, c, p.in.Path[p.route.param])
	if err != nil {
		return
	}
	comparison := p.compare(doc)
	summary.mismatchedAndUnknown(comparison)
	if result.Receipt == unifi.ReceiptMismatch || comparison.state() == unifi.WriteMismatch {
		summary.Verification = unifi.WriteMismatch
	} else if result.Receipt == unifi.ReceiptMatched || result.Disposition == unifi.WriteUnknown {
		summary.Verification = comparison.state()
	}
}

func (p *writePlan) verifyCreate(
	ctx context.Context,
	c *unifi.Client,
	result unifi.WriteResult,
	summary *writeSummary,
) {
	if result.Disposition == unifi.WriteUnknown {
		if id := p.resolveLostCreate(ctx, c); id != "" {
			summary.ResourceID, summary.Verification = id, unifi.WriteVerified
		}
		return
	}
	if result.Status == http.StatusCreated && result.Receipt == unifi.ReceiptMatched && result.ResourceID != "" {
		if _, existed := p.before[strings.ToLower(result.ResourceID)]; existed {
			summary.Verification = unifi.WriteMismatch
			summary.Mismatched = []string{"/id"}
			return
		}
		doc, err := p.detail(ctx, c, result.ResourceID)
		if err == nil {
			comparison := p.compare(doc)
			summary.mismatchedAndUnknown(comparison)
			summary.Verification = comparison.state()
		}
	}
}

// resolveLostCreate verifies only a unique exact observable match among new IDs.
func (p *writePlan) resolveLostCreate(ctx context.Context, c *unifi.Client) string {
	ids, err := p.collectionIDs(ctx, c)
	if err != nil || p.before == nil {
		return ""
	}
	match := ""
	for id := range ids {
		if _, existed := p.before[id]; existed {
			continue
		}
		doc, readErr := p.detail(ctx, c, id)
		if readErr != nil {
			return ""
		}
		comparison := p.compare(doc)
		if len(comparison.unobservable) != 0 {
			return ""
		}
		if comparison.state() == unifi.WriteVerified {
			if match != "" {
				return ""
			}
			match = id
		}
	}
	return match
}

func (s *writeSummary) mismatchedAndUnknown(compare writeComparison) {
	s.Mismatched = sortedPointers(compare.mismatched)
	s.Unobservable = sortedPointers(compare.unobservable)
	s.EffectiveMDNS = compare.effectiveMDNS
}
