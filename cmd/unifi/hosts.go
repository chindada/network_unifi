package main

import (
	"context"

	"github.com/chindada/network_unifi/unifi"
)

// runHosts bootstraps console selection using only the Site Manager key.
func runHosts(ctx context.Context, s settings, args []string, o output) int {
	fs := s.flags("hosts")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return o.fail(usage, "usage: unifi hosts")
	}
	key, err := unifi.LoadAPIKey(s.envFile, s.environ)
	if err != nil {
		return o.fail(usage, err.Error())
	}
	o.scrub = (unifi.Config{APIKey: key}).Scrub
	hosts, err := unifi.ListHosts(
		ctx, key, unifi.WithTimeout(s.timeout), unifi.WithMaxResponseBytes(s.maxBytes), unifi.WithRPS(s.rps),
	)
	if err != nil {
		return o.fail(failure, err.Error())
	}
	return o.write(hosts, false)
}
