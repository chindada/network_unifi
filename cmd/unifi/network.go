package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// networkCommand keeps a validated cloud target and its selected command flags.
// For example, set uses a site and network UUID and a private prior path.
type networkCommand struct {
	client *unifi.Client
	cfg    unifi.Config
	args   networkFlags
	out    output
}

// runNetwork handles typed Network create, set and restore commands.
func runNetwork(ctx context.Context, s settings, tokens []string, o output) int {
	if len(tokens) == 0 ||
		tokens[0] != networkCreateVerb && tokens[0] != networkSetVerb && tokens[0] != networkRestoreVerb {
		return o.fail(usage, "network requires create, set or restore")
	}
	verb := tokens[0]
	args, fs, valid := parseNetworkFlags(&s, verb, tokens[1:])
	if !valid {
		return o.fail(usage, "invalid network arguments")
	}
	cfg, c, err := s.client()
	if err != nil {
		return o.fail(usage, err.Error())
	}
	o.scrub = c.Scrub
	if args.site == "" {
		args.site = cfg.SiteID
	}
	if !inventory.ValidUUID(args.site) {
		return o.fail(usage, "specify a valid --site UUID or UNIFI_SITE_ID")
	}
	cmd := networkCommand{client: c, cfg: cfg, args: args, out: o}
	switch verb {
	case networkCreateVerb:
		return cmd.create(ctx)
	case networkSetVerb:
		input, ok := cmd.args.setIntent(fs)
		if !ok {
			return o.fail(usage, "invalid network intent")
		}
		return cmd.set(ctx, input)
	default:
		return cmd.restore(ctx)
	}
}

// create validates and previews a gateway-managed network before any mutation.
func (cmd networkCommand) create(ctx context.Context) int {
	intent, valid := cmd.args.createIntent()
	if !valid {
		return cmd.out.fail(usage, "invalid network intent")
	}
	body, err := unifi.BuildNetworkCreate(cmd.cfg, intent)
	if err != nil {
		return cmd.out.fail(usage, err.Error())
	}
	mutation, err := prepareWrite(cmd.client, catalog.CreateNetwork, cmd.request(body))
	if err != nil {
		return cmd.out.fail(usage, err.Error())
	}
	mutation.compare = networkCreateComparison(body)
	return mutation.runGeneric(ctx, cmd.client, cmd.args.apply, cmd.out)
}

// set builds a guarded change and persists its exact rollback record before sending.
func (cmd networkCommand) set(ctx context.Context, input unifi.NetworkSet) int {
	if cmd.args.priorPath == "" {
		return cmd.out.fail(usage, "network set requires --save-prior")
	}
	if cmd.args.dhcpFrom != "" {
		record, err := unifi.LoadPriorRecord(cmd.cfg, cmd.args.dhcpFrom, input.SiteID, input.NetworkID)
		if err != nil {
			return cmd.out.fail(usage, err.Error())
		}
		input.DHCPFrom = &record
	}
	if err := unifi.ValidateNetworkSet(cmd.cfg, input); err != nil {
		return cmd.out.fail(usage, err.Error())
	}
	current, err := cmd.read(ctx)
	if err != nil {
		return cmd.out.fail(failure, err.Error())
	}
	plan, err := unifi.PlanNetworkSet(cmd.cfg, current, input)
	if err != nil {
		return cmd.out.fail(failure, err.Error())
	}
	if validationErr := cmd.client.ValidateWrite(catalog.UpdateNetwork, cmd.request(plan.Body)); validationErr != nil {
		return cmd.out.fail(usage, validationErr.Error())
	}
	record, err := unifi.SavePriorRecord(cmd.cfg, cmd.args.priorPath, plan.Prior)
	if err != nil {
		return cmd.out.fail(failure, err.Error())
	}
	if cmd.args.apply {
		latest, readErr := cmd.read(ctx)
		if readErr != nil {
			return cmd.out.fail(failure, readErr.Error())
		}
		plan, err = unifi.PlanNetworkSetApply(cmd.cfg, record, latest, input)
		if err != nil {
			return cmd.out.fail(failure, err.Error())
		}
	}
	return cmd.execute(ctx, plan)
}

// restore validates the saved target and refuses changes between the two current reads.
func (cmd networkCommand) restore(ctx context.Context) int {
	record, err := unifi.LoadPriorRecord(cmd.cfg, cmd.args.priorPath, cmd.args.site, cmd.args.network)
	if err != nil {
		return cmd.out.fail(usage, err.Error())
	}
	first, err := cmd.read(ctx)
	if err != nil {
		return cmd.out.fail(failure, err.Error())
	}
	plan, err := unifi.PlanNetworkRestore(cmd.cfg, record, first)
	if err != nil {
		return cmd.out.fail(failure, err.Error())
	}
	if cmd.args.apply {
		latest, readErr := cmd.read(ctx)
		if readErr != nil {
			return cmd.out.fail(failure, readErr.Error())
		}
		plan, err = unifi.PlanNetworkRestoreApply(cmd.cfg, record, first, latest)
		if err != nil {
			return cmd.out.fail(failure, err.Error())
		}
	}
	return cmd.execute(ctx, plan)
}

// request pins the SDK inputs to the selected site and optional network UUID.
func (cmd networkCommand) request(body json.RawMessage) unifi.CallInput {
	in := unifi.CallInput{Path: map[string]string{siteParameter: cmd.args.site}, Body: body}
	if cmd.args.network != "" {
		in.Path["networkId"] = cmd.args.network
	}
	return in
}

func (cmd networkCommand) read(ctx context.Context) (json.RawMessage, error) {
	response, err := cmd.client.Call(ctx, catalog.GetNetworkDetails, cmd.request(nil))
	if err != nil {
		return nil, err
	}
	if response.Status != http.StatusOK {
		return nil, errors.New("network detail did not return HTTP 200")
	}
	return response.RawBody(), nil
}

// execute connects the guarded typed candidate to the common one-attempt sender.
func (cmd networkCommand) execute(ctx context.Context, plan unifi.NetworkPlan) int {
	mutation, err := prepareWrite(cmd.client, catalog.UpdateNetwork, cmd.request(plan.Body))
	if err != nil {
		return cmd.out.fail(usage, err.Error())
	}
	if cmd.args.apply {
		mutation.compare = networkUpdateComparison(plan)
		return mutation.apply(ctx, cmd.client, cmd.out)
	}
	return previewNetwork(&mutation, plan, cmd.out)
}

// previewNetwork shows the exact scrubbed candidate and presence-aware pointer changes.
func previewNetwork(mutation *writePlan, plan unifi.NetworkPlan, o output) int {
	type networkDiff struct {
		Pointer string          `json:"pointer"`
		Old     json.RawMessage `json:"old,omitempty"`
		New     json.RawMessage `json:"new,omitempty"`
	}
	diff := make([]networkDiff, 0, len(plan.Changes))
	for _, change := range plan.Changes {
		diff = append(diff, networkDiff{change.Pointer, change.Old, change.New})
	}
	body, _ := decodeWriteDocument(plan.Body)
	name, _ := body["name"].(string)
	return o.write(struct {
		writeIdentity

		Name        string          `json:"name"`
		Body        json.RawMessage `json:"body"`
		Changes     []networkDiff   `json:"changes"`
		MDNSCurrent unifi.MDNSMode  `json:"mdnsCurrent"`
	}{mutation.identity(), name, plan.Body, diff, plan.Prior.MDNSCurrent}, false)
}

const (
	mdnsPointer       = "/mdnsForwardingEnabled"
	dhcpConfigPointer = "/ipv4Configuration/dhcpConfiguration"
)

// networkCreateComparison checks every observable field submitted in a create.
// Extra device-derived fields in a returned nested object are not operator intent.
func networkCreateComparison(body json.RawMessage) func(writeDocument) writeComparison {
	const ipv6Root = "ipv6Configuration"
	expected, _ := decodeWriteDocument(body)
	ipv4Only := expected[ipv6Root] == nil
	if ipv4Only {
		delete(expected, ipv6Root)
	}
	paths := networkLeaves(map[string]any(expected), "")
	return func(current writeDocument) writeComparison {
		result := compareNetworkPaths(expected, current, paths, false)
		if ipv4Only && current[ipv6Root] != nil {
			result.mismatched = append(result.mismatched, escapedPointer(ipv6Root))
		}
		return result
	}
}

func networkLeaves(fields map[string]any, parent string) []string {
	var paths []string
	for key, value := range fields {
		pointer := parent + escapedPointer(key)
		if nested, ok := value.(map[string]any); ok && len(nested) != 0 {
			paths = append(paths, networkLeaves(nested, pointer)...)
		} else {
			paths = append(paths, pointer)
		}
	}
	return paths
}

// networkUpdateComparison limits readback to changed pointers and the declared mDNS mode.
func networkUpdateComparison(plan unifi.NetworkPlan) func(writeDocument) writeComparison {
	expected, _ := decodeWriteDocument(plan.Body)
	paths := make([]string, 0, len(plan.Changes)+1)
	for _, change := range plan.Changes {
		paths = append(paths, change.Pointer)
	}
	if !slices.Contains(paths, mdnsPointer) {
		paths = append(paths, mdnsPointer)
	}
	inherit := plan.Prior.MDNSCurrent == unifi.MDNSInherit
	return func(current writeDocument) writeComparison {
		return compareNetworkPaths(expected, current, paths, inherit)
	}
}

func compareNetworkPaths(expected, current writeDocument, paths []string, inherit bool) writeComparison {
	expected, current = normalizeNetworkDefaults(expected), normalizeNetworkDefaults(current)
	var result writeComparison
	for _, path := range paths {
		want, wantOK := networkPointer(expected, path)
		got, gotOK := networkPointer(current, path)
		switch {
		case path == mdnsPointer && inherit:
			result.unobservable = append(result.unobservable, path)
			if effective, known := got.(bool); known {
				result.effectiveMDNS = &effective
			}
		case wantOK && !gotOK:
			result.unobservable = append(result.unobservable, path)
		case wantOK != gotOK || !reflect.DeepEqual(want, got):
			result.mismatched = append(result.mismatched, path)
		}
	}
	return result
}

// normalizeNetworkDefaults gives the two documented null/absent pairs one
// comparison shape, even when a diff pointer covers an entire parent object.
func normalizeNetworkDefaults(doc writeDocument) writeDocument {
	ipv4, ok := doc["ipv4Configuration"].(map[string]any)
	if !ok {
		return doc
	}
	doc, ipv4 = maps.Clone(doc), maps.Clone(ipv4)
	doc["ipv4Configuration"] = ipv4
	if ipv4["dhcpConfiguration"] == nil {
		delete(ipv4, "dhcpConfiguration")
	}
	if dhcp, found := ipv4["dhcpConfiguration"].(map[string]any); found && dhcp["gatewayIpAddressOverride"] == nil {
		dhcp = maps.Clone(dhcp)
		delete(dhcp, "gatewayIpAddressOverride")
		ipv4["dhcpConfiguration"] = dhcp
	}
	return doc
}

func networkPointer(doc writeDocument, pointer string) (any, bool) {
	var value any = map[string]any(doc)
	unescape := strings.NewReplacer("~1", "/", "~0", "~")
	for segment := range strings.SplitSeq(strings.TrimPrefix(pointer, "/"), "/") {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		value, ok = object[unescape.Replace(segment)]
		if !ok {
			return nil, false
		}
	}
	return value, true
}
