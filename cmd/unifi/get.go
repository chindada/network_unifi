package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// assign takes repeatable k=v inputs and rejects duplicate scalar names.
func assign(values map[string]string) func(string) error {
	return func(input string) error {
		key, value, ok := strings.Cut(input, "=")
		if !ok || key == "" {
			return errors.New("expected k=v")
		}
		if _, exists := values[key]; exists {
			return errors.New("duplicate argument")
		}
		values[key] = value
		return nil
	}
}

// runGet validates the GET-only command before loading configuration.
func runGet(ctx context.Context, s settings, args []string, o output) int {
	if len(args) == 0 {
		return o.fail(usage, "get requires an operation ID")
	}
	op, ok := catalog.Lookup(args[0])
	if !ok {
		return o.fail(usage, "unknown operation")
	}
	if op.Method != http.MethodGet || op.ID == catalog.GetVouchers || op.ID == catalog.GetVoucher {
		return o.fail(usage, "operation is unavailable in this CLI")
	}
	fs := s.flags("get")
	paths, queries := map[string]string{}, map[string]string{}
	fs.Func("path", "path parameter k=v", assign(paths))
	fs.Func("query", "query parameter k=v", assign(queries))
	allPages := fs.Bool("all-pages", false, "collect all pages")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *allPages && op.Paging == nil {
		return o.fail(usage, "invalid get arguments")
	}
	in := unifi.CallInput{Path: paths, Query: make(url.Values, len(queries))}
	for k, v := range queries {
		in.Query.Set(k, v)
	}
	cfg, c, err := s.client()
	if err != nil {
		return o.fail(usage, err.Error())
	}
	o.scrub = c.Scrub
	if needsSite(op, in) {
		if cfg.SiteID == "" {
			return reportAvailableSites(ctx, c, o)
		}
		in.Path["siteId"] = cfg.SiteID
	}
	result, err := get(ctx, c, op, in, *allPages)
	if err != nil {
		var e *unifi.Error
		if errors.As(err, &e) && (e.Kind == unifi.InvalidParameter || e.Kind == unifi.MissingRequiredParameter) {
			return o.fail(usage, err.Error())
		}
		return o.fail(failure, err.Error())
	}
	return o.write(result, false)
}

func needsSite(op catalog.Operation, in unifi.CallInput) bool {
	return in.Path["siteId"] == "" &&
		slices.ContainsFunc(op.PathParams, func(p catalog.Parameter) bool { return p.Name == "siteId" })
}

func reportAvailableSites(ctx context.Context, c *unifi.Client, o output) int {
	sites, err := listSites(ctx, c)
	if err != nil {
		return o.fail(failure, err.Error())
	}
	names := []string{"specify --path siteId=<UUID> or UNIFI_SITE_ID. Available sites:"}
	for _, site := range sites {
		names = append(names, site.ID+" "+site.Name)
	}
	return o.fail(usage, strings.Join(names, "\n"))
}

// pageView records validated paging fields and projected items only.
type pageView struct {
	Offset     int64                  `json:"offset"`
	Limit      int                    `json:"limit"`
	Count      int                    `json:"count"`
	TotalCount int64                  `json:"totalCount"`
	Items      []inventory.Projection `json:"items,omitempty"`
	Warnings   []string               `json:"warnings,omitempty"`
}

// get selects projections by exact archived response/item schema. Without a
// registered projection the response object itself serializes only metadata.
func get(ctx context.Context, c *unifi.Client, op catalog.Operation, in unifi.CallInput, allPages bool) (any, error) {
	pageSpec, paged := inventory.PageItem(op.ID)
	if allPages {
		return getAllPages(ctx, c, op.ID, in, pageSpec)
	}
	resp, err := c.Call(ctx, op.ID, in)
	if err != nil {
		return nil, err
	}
	reply := resp.RawBody()
	if !paged {
		projected, ok, projectErr := inventory.Project(op.ResponseSchema, reply)
		if projectErr != nil {
			return nil, projectErr
		}
		if !ok {
			return resp, nil
		}
		return projected, nil
	}
	return projectPage(resp, reply, pageSpec.Schema)
}

func getAllPages(
	ctx context.Context,
	c *unifi.Client,
	id string,
	in unifi.CallInput,
	spec inventory.PageItemSpec,
) (any, error) {
	views := []pageView{}
	for page, err := range c.Pages(ctx, id, in, 0) {
		if err != nil {
			return nil, err
		}
		items, projectErr := projectItems(spec.Schema, page.Items)
		if projectErr != nil {
			return nil, projectErr
		}
		views = append(views, pageView{page.Offset, page.Limit, page.Count, page.TotalCount, items, page.Warnings})
	}
	return struct {
		OperationID string     `json:"operationId"`
		Pages       []pageView `json:"pages"`
	}{id, views}, nil
}

// responseMetadata holds the same four fields as the single-page CLI response.
type responseMetadata struct {
	Status         int    `json:"status"`
	OperationID    string `json:"operationId"`
	Classification string `json:"classification"`
	BodyBytes      int    `json:"bodyBytes"`
}

func projectPage(resp *unifi.RawResponse, reply []byte, schema string) (any, error) {
	var envelope struct {
		Offset     *int64             `json:"offset"`
		Limit      *int               `json:"limit"`
		Count      *int               `json:"count"`
		TotalCount *int64             `json:"totalCount"`
		Data       *[]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(reply, &envelope) != nil || envelope.Offset == nil || envelope.Limit == nil ||
		envelope.Count == nil || envelope.TotalCount == nil || envelope.Data == nil {
		return nil, errors.New("invalid page envelope")
	}
	items, err := projectItems(schema, *envelope.Data)
	if err != nil {
		return nil, err
	}
	return struct {
		responseMetadata
		pageView
	}{
		responseMetadata{resp.Status, resp.OperationID, resp.Classification, resp.BodyBytes},
		pageView{*envelope.Offset, *envelope.Limit, *envelope.Count, *envelope.TotalCount, items, nil},
	}, nil
}

// projectItems copies only projections and allows a metadata-only page for an unknown schema.
func projectItems(schema string, raw []json.RawMessage) ([]inventory.Projection, error) {
	items := make([]inventory.Projection, 0, len(raw))
	for _, body := range raw {
		p, ok, err := inventory.Project(schema, body)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
		items = append(items, p)
	}
	return items, nil
}
