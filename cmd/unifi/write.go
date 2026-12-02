package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi"
)

const (
	unknownWriteExit = 4
	maxWriteInput    = 64 << 10
	siteParameter    = "siteId"
)

// writeOptions keeps parsed CLI input separate from the validated mutation.
type writeOptions struct {
	input    unifi.CallInput
	bodyFile string
	apply    bool
}

// runWrite dispatches supported generic writes. Network create and update use typed commands.
func runWrite(ctx context.Context, s settings, args []string, o output) int {
	if len(args) == 0 || !slices.Contains(unifi.WriteOperations(), args[0]) ||
		args[0] == catalog.CreateNetwork || args[0] == catalog.UpdateNetwork {
		return o.fail(usage, "operation is unavailable in generic write")
	}
	options, err := parseWriteOptions(&s, args[1:])
	if err != nil {
		return o.fail(usage, err.Error())
	}
	cfg, client, err := s.client()
	if err != nil {
		return o.fail(usage, err.Error())
	}
	o.scrub = client.Scrub
	if _, explicit := options.input.Path[siteParameter]; !explicit && cfg.SiteID != "" {
		options.input.Path[siteParameter] = cfg.SiteID
	}
	plan, err := prepareWrite(client, args[0], options.input)
	if err != nil {
		return o.fail(usage, err.Error())
	}
	return plan.runGeneric(ctx, client, options.apply, o)
}

// parseWriteOptions reads bounded file or stdin input without constructing a client.
func parseWriteOptions(s *settings, args []string) (writeOptions, error) {
	options := writeOptions{}
	paths, query := map[string]string{}, map[string]string{}
	fs := s.flags("write")
	fs.Func("path", "path parameter k=v", assign(paths))
	fs.Func("query", "query parameter k=v", assign(query))
	fs.StringVar(&options.bodyFile, "body-file", "", "JSON request file or - for stdin")
	fs.BoolVar(&options.apply, "apply", false, "send one mutation")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return options, errors.New("invalid write arguments")
	}
	options.input = unifi.CallInput{Path: paths, Query: make(url.Values, len(query))}
	for key, value := range query {
		options.input.Query.Set(key, value)
	}
	body, err := loadWriteBody(options.bodyFile, s.stdin)
	options.input.Body = body
	return options, err
}

// loadWriteBody limits memory before the SDK checks the complete JSON body.
func loadWriteBody(path string, input io.Reader) (json.RawMessage, error) {
	if path == "" {
		return nil, nil
	}
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, errors.New("could not open write body")
		}
		defer file.Close()
		input = file
	}
	if input == nil {
		return nil, errors.New("write body reader is unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(input, maxWriteInput+1))
	if err != nil || len(data) > maxWriteInput {
		return nil, errors.New("write body could not be read within the 64 KiB limit")
	}
	return data, nil
}

// writePlan binds validated intent to its authoritative read routes. A typed
// network caller can substitute its own comparison and perform its drift check
// before calling preview or apply.
type writePlan struct {
	op      catalog.Operation
	in      unifi.CallInput
	route   writeRoute
	before  map[string]struct{}
	compare func(writeDocument) writeComparison
}

// prepareWrite is a no-I/O preflight shared with typed network commands.
func prepareWrite(c *unifi.Client, id string, in unifi.CallInput) (writePlan, error) {
	if err := c.ValidateWrite(id, in); err != nil {
		return writePlan{}, err
	}
	op, _ := catalog.Lookup(id)
	route := routeForWrite(id)
	expected, _ := decodeWriteDocument(in.Body)
	compare := func(current writeDocument) writeComparison { return compareWriteFields(expected, current) }
	switch id {
	case catalog.UpdateFirewallPolicyOrdering:
		compare = func(current writeDocument) writeComparison { return compareWriteOrder(expected, current) }
	case catalog.CreateFirewallPolicy:
		compare = func(current writeDocument) writeComparison { return comparePolicyCreate(expected, current) }
	}
	return writePlan{op: op, in: in, route: route, compare: compare}, nil
}

// runGeneric takes the preview observation and rechecks guarded targets before apply.
func (p *writePlan) runGeneric(ctx context.Context, c *unifi.Client, apply bool, o output) int {
	if p.op.Method == http.MethodPost {
		if err := p.captureCreateIDs(ctx, c); err != nil {
			return o.fail(failure, err.Error())
		}
		if !apply {
			return p.preview(p.compare(nil).paths(), o)
		}
		return p.apply(ctx, c, o)
	}
	current, err := p.detail(ctx, c, p.in.Path[p.route.param])
	if err != nil {
		return o.fail(failure, err.Error())
	}
	if guardErr := p.guardCurrent(current); guardErr != nil {
		return o.fail(failure, guardErr.Error())
	}
	if !apply {
		if p.op.Method == http.MethodDelete {
			return p.preview([]string{""}, o)
		}
		return p.preview(p.compare(current).paths(), o)
	}
	latest, err := p.detail(ctx, c, p.in.Path[p.route.param])
	if err != nil {
		return o.fail(failure, err.Error())
	}
	if !equalWriteState(current, latest) {
		return o.fail(failure, "concurrent_change")
	}
	if guardErr := p.guardCurrent(latest); guardErr != nil {
		return o.fail(failure, guardErr.Error())
	}
	return p.apply(ctx, c, o)
}

// captureCreateIDs records the full pre-mutation candidate set for lost POST recovery.
func (p *writePlan) captureCreateIDs(ctx context.Context, c *unifi.Client) error {
	ids, err := p.collectionIDs(ctx, c)
	p.before = ids
	return err
}

// writeIdentity exposes site and target keys without an expanded request URI.
type writeIdentity struct {
	OperationID       string `json:"operationId"`
	Method            string `json:"method"`
	SiteID            string `json:"siteId"`
	TargetID          string `json:"targetId,omitempty"`
	SourceZoneID      string `json:"sourceFirewallZoneId,omitempty"`
	DestinationZoneID string `json:"destinationFirewallZoneId,omitempty"`
}

func (p *writePlan) identity() writeIdentity {
	return writeIdentity{
		OperationID:       p.op.ID,
		Method:            p.op.Method,
		SiteID:            p.in.Path[siteParameter],
		TargetID:          p.in.Path[p.route.param],
		SourceZoneID:      p.in.Query.Get(sourceZoneParameter),
		DestinationZoneID: p.in.Query.Get(destinationZoneParameter),
	}
}

// preview renders only operator input, target metadata and changed pointers.
func (p *writePlan) preview(changed []string, o output) int {
	return o.write(struct {
		writeIdentity

		Body            json.RawMessage `json:"body,omitempty"`
		ChangedPointers []string        `json:"changedPointers"`
	}{p.identity(), p.in.Body, changed}, false)
}

// writeSummary keeps raw responses and prepared body values out of apply output.
type writeSummary struct {
	writeIdentity

	Kind          unifi.Kind              `json:"kind,omitempty"`
	Status        int                     `json:"status,omitempty"`
	ResourceID    string                  `json:"resourceId,omitempty"`
	Disposition   unifi.WriteDisposition  `json:"disposition"`
	Verification  unifi.WriteVerification `json:"verification"`
	Mismatched    []string                `json:"mismatchedPointers,omitempty"`
	Unobservable  []string                `json:"unobservablePointers,omitempty"`
	EffectiveMDNS *bool                   `json:"effectiveMdns,omitempty"`
}

// apply sends once and verifies exclusively through reads on the same client.
func (p *writePlan) apply(ctx context.Context, c *unifi.Client, o output) int {
	result, err := c.Write(ctx, p.op.ID, p.in)
	summary := writeSummary{
		writeIdentity: p.identity(), Status: result.Status, ResourceID: result.ResourceID,
		Disposition: result.Disposition, Verification: result.Verification,
	}
	if rejected, ok := errors.AsType[*unifi.Error](err); ok {
		summary.Kind = rejected.Kind
	}
	if err == nil || result.Disposition == unifi.WriteUnknown {
		p.reconcile(ctx, c, result, &summary)
	}
	outputCode := o.write(summary, false)
	switch {
	case result.Disposition == unifi.WriteUnknown:
		return unknownWriteExit
	case err != nil || summary.Verification != unifi.WriteVerified:
		return failure
	default:
		return outputCode
	}
}

// sortedPointers yields a stable copy, including an empty list for a no-op preview.
func sortedPointers(paths []string) []string {
	result := append([]string{}, paths...)
	slices.Sort(result)
	return result
}

// escapedPointer keeps intent field names valid as JSON Pointer segments.
func escapedPointer(root string) string {
	return "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(root)
}
