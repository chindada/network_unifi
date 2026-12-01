package unifi

import (
	"context"
	"encoding/json"
	"iter"
	"math"
	"net/url"
	"strconv"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi/inventory"
)

// RawPage is one validated page of a paged GET (spec Section 10).
// Items keep the original item bytes in memory only; Keys holds each item's normalized
// stable key ("" when missing or malformed) at the same index. Warnings carry fixed codes.
type RawPage struct {
	Offset     int64             `json:"offset"`
	Limit      int               `json:"limit"`
	Count      int               `json:"count"`
	TotalCount int64             `json:"totalCount"`
	Items      []json.RawMessage `json:"-"`
	Keys       []string          `json:"keys"`
	Warnings   []string          `json:"warnings,omitempty"`
}

// envelope mirrors the archived page schema; pointers detect missing required fields.
type envelope struct {
	Offset     *int64             `json:"offset"`
	Limit      *int64             `json:"limit"`
	Count      *int64             `json:"count"`
	TotalCount *int64             `json:"totalCount"`
	Data       *[]json.RawMessage `json:"data"`
}

// Pages iterates a paged GET from offset 0 until totalCount is reached.
//
// Design: inputs are validated before any I/O (paged operation only; limit 0 selects the
// documented default, negative or above-maximum values fail; offset/limit may not appear in
// in.Query). Every response is checked for its offset, count and totalCount, duplicates are
// dropped by stable key, and a fixed request budget bounds the walk regardless of page size.
// A failure is yielded once as (RawPage{}, err) after every page already yielded.
//
// Usage:
//
//	for page, err := range c.Pages(ctx, catalog.GetSiteOverviewPage, CallInput{}, 0) {
//		if err != nil { … }
//		… page.Items …
//	}
//
// Breaking out of the loop sends no further request.
func (c *Client) Pages(ctx context.Context, id string, in CallInput, limit int) iter.Seq2[RawPage, error] {
	return func(yield func(RawPage, error) bool) {
		op, found := catalog.Lookup(id)
		if !found {
			yield(RawPage{}, &Error{Kind: UnknownOperation})
			return
		}
		fail := func(kind Kind, class, message string) {
			e := c.operationError(kind, op)
			e.Classification, e.Message = class, message
			yield(RawPage{}, e)
		}
		switch {
		case op.Paging == nil:
			fail(InvalidParameter, "", "operation is not paged")
			return
		case limit < 0 || limit > op.Paging.MaxLimit:
			fail(InvalidParameter, "", "limit")
			return
		case in.Body != nil:
			fail(InvalidParameter, "", "request body")
			return
		case in.Query.Has("offset") || in.Query.Has("limit"):
			fail(InvalidParameter, "", "offset and limit belong to Pages")
			return
		}
		pageLimit := limit
		if pageLimit == 0 {
			pageLimit = op.Paging.DefaultLimit
		}
		c.walkPages(ctx, op, in, pageLimit, yield)
	}
}

// walkPages advances by the server's original count, before dropping duplicates.
func (c *Client) walkPages(
	ctx context.Context, op catalog.Operation, in CallInput, limit int, yield func(RawPage, error) bool,
) {
	var offset int64
	total := int64(-1)
	seen := map[string]bool{}
	fail := func(class string) {
		e := c.operationError(PagingInconsistent, op)
		e.Classification = class
		yield(RawPage{}, e)
	}
	for range c.options.maxPageRequests {
		resp, err := c.Call(ctx, op.ID, pageInput(in, offset, limit))
		if err != nil {
			yield(RawPage{}, err)
			return
		}
		env, class := decodePage(resp.RawBody(), offset, limit)
		if class != "" {
			fail(class)
			return
		}
		page := RawPage{Offset: offset, Limit: limit, Count: int(*env.Count), TotalCount: *env.TotalCount}
		if total >= 0 && page.TotalCount != total {
			page.Warnings = append(page.Warnings, "total_changed")
		}
		total = page.TotalCount
		page.addItems(op.ID, *env.Data, seen)
		next, inRange := nextOffset(offset, *env.Count)
		if !yield(page, nil) || next >= total {
			return
		}
		switch {
		case page.Count == 0:
			fail("no_progress")
			return
		case !inRange:
			fail("overflow")
			return
		}
		offset = next
	}
	fail("budget_exhausted")
}

func pageInput(in CallInput, offset int64, limit int) CallInput {
	query := url.Values{}
	for k, v := range in.Query {
		query[k] = append([]string(nil), v...)
	}
	query.Set("offset", strconv.FormatInt(offset, 10))
	query.Set("limit", strconv.Itoa(limit))
	return CallInput{Path: in.Path, Query: query}
}

func decodePage(body []byte, offset int64, limit int) (envelope, string) {
	var env envelope
	switch {
	case json.Unmarshal(body, &env) != nil || env.Offset == nil || env.Limit == nil ||
		env.Count == nil || env.TotalCount == nil || env.Data == nil:
		return env, "envelope"
	case *env.Offset != offset:
		return env, "offset_mismatch"
	case *env.Count != int64(len(*env.Data)):
		return env, "count_mismatch"
	case *env.Count > int64(limit):
		return env, "count_exceeds_limit"
	case *env.TotalCount < 0:
		return env, "negative_total"
	default:
		return env, ""
	}
}

func (p *RawPage) addItems(id string, items []json.RawMessage, seen map[string]bool) {
	duplicate := false
	for _, item := range items {
		key, ok := inventory.ItemKey(id, item)
		if ok && seen[key] {
			duplicate = true
			continue
		}
		if ok {
			seen[key] = true
		} else {
			key = ""
		}
		p.Items = append(p.Items, item)
		p.Keys = append(p.Keys, key)
	}
	if duplicate {
		p.Warnings = append(p.Warnings, "duplicate_id")
	}
}

// nextOffset adds count in int64 and reports whether the result still fits the
// archive's int32 offset query parameter.
func nextOffset(offset, count int64) (int64, bool) {
	next := offset + count
	return next, next <= math.MaxInt32
}
