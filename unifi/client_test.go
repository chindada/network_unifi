package unifi_test

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// TestClientFormattingHidesCredential covers repair item 2: value and pointer formatting,
// including while requests run concurrently, never print the configured key.
func TestClientFormattingHidesCredential(t *testing.T) {
	t.Parallel()

	c, _, _ := pageServer(
		t,
		func(int, int, url.Values) (int, string) { return 200, `{"applicationVersion":"11.0.104"}` },
	)
	value := *c
	outputs := []string{
		fmt.Sprintf("%v", value), fmt.Sprintf("%+v", value), fmt.Sprintf("%#v", value),
		fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), c.String(), fmt.Sprintf("%q", c),
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = c.Info(context.Background())
		}()
		go func() {
			defer wg.Done()
			text := fmt.Sprintf("%v %#v %+v", c, c, c)
			mu.Lock()
			outputs = append(outputs, text)
			mu.Unlock()
		}()
	}
	wg.Wait()
	for _, out := range outputs {
		if strings.Contains(out, wireKey) {
			t.Fatalf("formatting leaked the key: %s", out)
		}
	}
}
