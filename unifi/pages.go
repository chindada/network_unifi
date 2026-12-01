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
		if limit == 0 {
			limit = op.Paging.DefaultLimit
		}
		var offset int64
		total := int64(-1)
		seen := map[string]bool{}
		for requests := 0; ; requests++ {
			if requests == c.options.maxPageRequests {
				fail(PagingInconsistent, "budget_exhausted", "")
				return
			}
			query := url.Values{}
			for k, v := range in.Query {
				query[k] = append([]string(nil), v...)
			}
			query.Set("offset", strconv.FormatInt(offset, 10))
			query.Set("limit", strconv.Itoa(limit))
			resp, err := c.Call(ctx, id, CallInput{Path: in.Path, Query: query})
			if err != nil {
				yield(RawPage{}, err)
				return
			}
			var env envelope
			if json.Unmarshal(resp.RawBody(), &env) != nil || env.Offset == nil || env.Limit == nil ||
				env.Count == nil || env.TotalCount == nil || env.Data == nil {
				fail(PagingInconsistent, "envelope", "")
				return
			}
			count := *env.Count
			switch {
			case *env.Offset != offset:
				fail(PagingInconsistent, "offset_mismatch", "")
				return
			case count != int64(len(*env.Data)):
				fail(PagingInconsistent, "count_mismatch", "")
				return
			case count > int64(limit):
				fail(PagingInconsistent, "count_exceeds_limit", "")
				return
			case *env.TotalCount < 0:
				fail(PagingInconsistent, "negative_total", "")
				return
			}
			page := RawPage{Offset: offset, Limit: limit, Count: int(count), TotalCount: *env.TotalCount}
			if total >= 0 && *env.TotalCount != total {
				page.Warnings = append(page.Warnings, "total_changed")
			}
			total = *env.TotalCount
			duplicate := false
			for _, item := range *env.Data {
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
				page.Items = append(page.Items, item)
				page.Keys = append(page.Keys, key)
			}
			if duplicate {
				page.Warnings = append(page.Warnings, "duplicate_id")
			}
			next, inRange := nextOffset(offset, count)
			if !yield(page, nil) {
				return
			}
			if next >= total {
				return
			}
			switch {
			case count == 0:
				fail(PagingInconsistent, "no_progress", "")
				return
			case !inRange:
				fail(PagingInconsistent, "overflow", "")
				return
			}
			offset = next
		}
	}
}

// nextOffset adds count in int64 and reports whether the result still fits the
// archive's int32 offset query parameter.
func nextOffset(offset, count int64) (int64, bool) {
	next := offset + count
	return next, next <= math.MaxInt32
}
