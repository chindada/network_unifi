package unifi_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chindada/network_unifi/unifi"
)

const testSite = "00000000-0000-4000-8000-0000000000aa"

// pageFn answers one page request: it receives the requested offset and limit and
// returns the HTTP status and body. Tests build envelopes with pageBody.
type pageFn func(offset, limit int, q url.Values) (int, string)

// pageServer serves page responses on a loopback TLS fixture and counts requests.
func pageServer(t *testing.T, fn pageFn) (*unifi.Client, *atomic.Int64, func(opts ...unifi.Option) *unifi.Client) {
	t.Helper()
	var count atomic.Int64
	server := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		q := r.URL.Query()
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		status, body := fn(offset, limit, q)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	build := func(opts ...unifi.Option) *unifi.Client { return newMockClient(t, server, opts...) }
	return build(), &count, build
}

func itemID(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", i) }

// pageBody renders an envelope whose items carry sequential UUID ids from start.
func pageBody(offset, limit, count int, total int64, start int) string {
	items := make([]string, count)
	for i := range items {
		items[i] = `{"id":"` + itemID(start+i) + `","name":"n"}`
	}
	return fmt.Sprintf(`{"offset":%d,"limit":%d,"count":%d,"totalCount":%d,"data":[%s]}`,
		offset, limit, count, total, strings.Join(items, ","))
}

func siteInput() unifi.CallInput { return unifi.CallInput{Path: map[string]string{"siteId": testSite}} }

// drain consumes a page iterator and returns items, warnings, and the terminal error.
func drain(c *unifi.Client, id string, in unifi.CallInput, limit int) ([]string, []string, error) {
	var keys, warnings []string
	for page, pageErr := range c.Pages(context.Background(), id, in, limit) {
		if pageErr != nil {
			return keys, warnings, pageErr
		}
		keys = append(keys, page.Keys...)
		warnings = append(warnings, page.Warnings...)
	}
	return keys, warnings, nil
}

func pagingClass(t *testing.T, err error, want string) {
	t.Helper()
	var e *unifi.Error
	if !errors.As(err, &e) || e.Kind != unifi.PagingInconsistent || e.Classification != want {
		t.Fatalf("want paging_inconsistent/%s, got %v", want, err)
	}
}

// TestPagesServerLimit covers server capped pages complete in exact request count.
func TestPagesServerLimit(t *testing.T) {
	t.Parallel()

	c, count, _ := pageServer(t, func(offset, limit int, _ url.Values) (int, string) {
		n := min(25, limit, 1000-offset)
		return 200, pageBody(offset, 25, n, 1000, offset)
	})
	keys, warnings, err := drain(c, "getNetworksOverviewPage", siteInput(), 200)
	if err != nil || len(keys) != 1000 || len(warnings) != 0 || count.Load() != 40 {
		t.Fatalf("keys=%d warnings=%v err=%v requests=%d", len(keys), warnings, err, count.Load())
	}
}

// TestPagesDefaultLimit covers limit zero sends the documented default.
func TestPagesDefaultLimit(t *testing.T) {
	t.Parallel()

	var seen []string
	c, _, _ := pageServer(t, func(offset, limit int, q url.Values) (int, string) {
		seen = append(seen, q.Get("limit")+"@"+q.Get("offset"))
		return 200, pageBody(offset, limit, 0, 0, 0)
	})
	if _, _, err := drain(c, "getNetworksOverviewPage", siteInput(), 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := drain(c, "getVouchers", siteInput(), 0); err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, " ") != "25@0 100@0" {
		t.Fatalf("wire limits %v", seen)
	}
}

// TestPagesRejectInvalidInput covers invalid inputs fail before any request.
func TestPagesRejectInvalidInput(t *testing.T) {
	t.Parallel()

	c, count, _ := pageServer(t, func(int, int, url.Values) (int, string) { return 200, pageBody(0, 25, 0, 0, 0) })
	withQuery := func(k, v string) unifi.CallInput {
		in := siteInput()
		in.Query = url.Values{k: {v}}
		return in
	}
	cases := []struct {
		id    string
		in    unifi.CallInput
		limit int
	}{
		{"getNetworksOverviewPage", siteInput(), -1},
		{"getNetworksOverviewPage", siteInput(), 201},
		{"getVouchers", siteInput(), 1001},
		{"getNetworksOverviewPage", withQuery("offset", "0"), 0},
		{"getNetworksOverviewPage", withQuery("limit", "5"), 0},
		{"getInfo", unifi.CallInput{}, 0},
		{"getWansOverviewPage", withQuery("filter", "name.eq('x')"), 0},
	}
	for _, tc := range cases {
		_, _, err := drain(c, tc.id, tc.in, tc.limit)
		var e *unifi.Error
		if !errors.As(err, &e) || e.Kind != unifi.InvalidParameter {
			t.Errorf("%s limit=%d: want invalid_parameter, got %v", tc.id, tc.limit, err)
		}
	}
	if count.Load() != 0 {
		t.Fatalf("invalid inputs reached the server %d times", count.Load())
	}
}

// TestPagesNoProgress covers zero count below total is no progress.
func TestPagesNoProgress(t *testing.T) {
	t.Parallel()

	c, count, _ := pageServer(t, func(offset, limit int, _ url.Values) (int, string) {
		if offset == 0 {
			return 200, pageBody(0, limit, 2, 5, 0)
		}
		return 200, pageBody(offset, limit, 0, 5, 0)
	})
	keys, _, err := drain(c, "getNetworksOverviewPage", siteInput(), 2)
	pagingClass(t, err, "no_progress")
	if len(keys) != 2 || count.Load() != 2 {
		t.Fatalf("keys=%d requests=%d", len(keys), count.Load())
	}
}

// TestPagesDefaultBudget covers default budget stops after one thousand requests.
func TestPagesDefaultBudget(t *testing.T) {
	t.Parallel()

	c, count, _ := pageServer(t, func(offset, limit int, _ url.Values) (int, string) {
		return 200, pageBody(offset, limit, 1, 5000, offset)
	})
	keys, _, err := drain(c, "getNetworksOverviewPage", siteInput(), 25)
	pagingClass(t, err, "budget_exhausted")
	if len(keys) != 1000 || count.Load() != 1000 {
		t.Fatalf("keys=%d requests=%d", len(keys), count.Load())
	}
}

// TestPagesConfiguredBudget covers configured budget stops after exactly three requests.
func TestPagesConfiguredBudget(t *testing.T) {
	t.Parallel()

	_, count, build := pageServer(t, func(offset, limit int, _ url.Values) (int, string) {
		return 200, pageBody(offset, limit, 1, 10, offset)
	})
	keys, _, err := drain(build(unifi.WithMaxPageRequests(3)), "getNetworksOverviewPage", siteInput(), 25)
	pagingClass(t, err, "budget_exhausted")
	if len(keys) != 3 || count.Load() != 3 {
		t.Fatalf("keys=%d requests=%d", len(keys), count.Load())
	}
}

// TestPagesValidateBudgetOption covers budget option rejects zero and negative values.
func TestPagesValidateBudgetOption(t *testing.T) {
	t.Parallel()

	_, count, _ := pageServer(t, func(int, int, url.Values) (int, string) { return 200, "" })
	server := tlsFixture(t, http.NotFoundHandler())
	for _, n := range []int{0, -1} {
		if _, err := unifi.New(mockConfig(t, server), unifi.WithMaxPageRequests(n)); err == nil {
			t.Fatalf("WithMaxPageRequests(%d) accepted", n)
		}
	}
	if count.Load() != 0 {
		t.Fatal("option validation sent a request")
	}
}

// TestPagesValidateEnvelope covers envelope violations are inconsistent.
func TestPagesValidateEnvelope(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"offset_mismatch":     `{"offset":7,"limit":2,"count":0,"totalCount":0,"data":[]}`,
		"count_exceeds_limit": pageBody(0, 2, 3, 3, 0),
		"count_mismatch": `{"offset":0,"limit":2,"count":2,"totalCount":2,"data":[{"id":"` + itemID(
			1,
		) + `"}]}`,
		"negative_total": `{"offset":0,"limit":2,"count":0,"totalCount":-1,"data":[]}`,
		"envelope":       `{"offset":0,"limit":2,"count":0,"data":[]}`,
	}
	for class, body := range cases {
		c, _, _ := pageServer(t, func(int, int, url.Values) (int, string) { return 200, body })
		_, _, err := drain(c, "getNetworksOverviewPage", siteInput(), 2)
		pagingClass(t, err, class)
	}
}

// TestPagesOffsetOverflow covers next offset beyond int32 overflows.
func TestPagesOffsetOverflow(t *testing.T) {
	t.Parallel()

	if _, ok := unifi.ForTestNextOffset(math.MaxInt32-1, 1); !ok {
		t.Fatal("MaxInt32 itself is a valid offset")
	}
	if _, ok := unifi.ForTestNextOffset(math.MaxInt32-1, 2); ok {
		t.Fatal("offset beyond int32 accepted")
	}
}

// TestPagesEmptyFirstPage covers empty first page is ok.
func TestPagesEmptyFirstPage(t *testing.T) {
	t.Parallel()

	c, count, _ := pageServer(
		t,
		func(_, limit int, _ url.Values) (int, string) { return 200, pageBody(0, limit, 0, 0, 0) },
	)
	keys, warnings, err := drain(c, "getNetworksOverviewPage", siteInput(), 0)
	if err != nil || len(keys) != 0 || len(warnings) != 0 || count.Load() != 1 {
		t.Fatalf("keys=%d warnings=%v err=%v requests=%d", len(keys), warnings, err, count.Load())
	}
}

// TestPagesWarnAboutTotalAndDuplicates covers total changes and duplicate keys warn.
func TestPagesWarnAboutTotalAndDuplicates(t *testing.T) {
	t.Parallel()

	c, _, _ := pageServer(t, func(offset, _ int, _ url.Values) (int, string) {
		switch offset {
		case 0:
			return 200, pageBody(0, 2, 2, 4, 0)
		case 2:
			return 200, pageBody(2, 2, 2, 5, 1) // repeats item 1 and the total grows
		default:
			return 200, pageBody(offset, 2, 1, 5, 3)
		}
	})
	keys, warnings, err := drain(c, "getNetworksOverviewPage", siteInput(), 2)
	joined := strings.Join(warnings, ",")
	if err != nil || len(keys) != 4 || !strings.Contains(joined, "total_changed") ||
		!strings.Contains(joined, "duplicate_id") {
		t.Fatalf("keys=%v warnings=%v err=%v", keys, warnings, err)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k] {
			t.Fatalf("duplicate key %s yielded", k)
		}
		seen[k] = true
	}
}

// TestPagesEarlyExit covers early exit requests no further page.
func TestPagesEarlyExit(t *testing.T) {
	t.Parallel()

	c, count, _ := pageServer(t, func(offset, limit int, _ url.Values) (int, string) {
		return 200, pageBody(offset, limit, limit, 100, offset)
	})
	for range c.Pages(context.Background(), "getNetworksOverviewPage", siteInput(), 10) {
		break
	}
	if count.Load() != 1 {
		t.Fatalf("requests after early exit: %d", count.Load())
	}
}

// TestPagesRejectsBody covers repair item 5: a GET body is refused before any I/O.
func TestPagesRejectsBody(t *testing.T) {
	t.Parallel()

	c, count, _ := pageServer(t, func(int, int, url.Values) (int, string) { return 200, pageBody(0, 25, 0, 0, 0) })
	in := siteInput()
	in.Body = []byte(`{}`)
	_, _, err := drain(c, "getNetworksOverviewPage", in, 0)
	var e *unifi.Error
	if !errors.As(err, &e) || e.Kind != unifi.InvalidParameter || count.Load() != 0 {
		t.Fatalf("err %v requests %d", err, count.Load())
	}
}
