package main

import (
	"flag"
	"net/netip"
	"strings"

	"github.com/chindada/network_unifi/unifi"
)

const (
	networkCreateVerb   = "create"
	networkSetVerb      = "set"
	networkRestoreVerb  = "restore"
	defaultLeaseSeconds = 86400
)

// networkFlags holds the raw options shared by the network create and set commands.
// Its empty strings denote absent optional flags, for example an unchanged IPv4 prefix.
type networkFlags struct {
	site, network, name, prefix, pool, dns, gateway, ntp, zone string
	currentMDNS, priorPath, dhcp, dhcpFrom                     string
	lease, vlan                                                int64
	apply, isolation, noInternet, noPingConflict               bool
}

// addNetworkFlags registers the operator options for one network command.
// Restore uses a private prior record and accepts no replacement settings.
func addNetworkFlags(fs *flag.FlagSet, command string, args *networkFlags) {
	fs.StringVar(&args.site, "site", "", "Network site UUID")
	fs.BoolVar(&args.apply, "apply", false, "send one write")
	switch command {
	case networkCreateVerb:
		fs.StringVar(&args.name, "name", "", "network name")
		fs.Int64Var(&args.vlan, "vlan", 0, "VLAN number")
		fs.BoolVar(&args.isolation, "isolation", false, "isolate the network")
		fs.BoolVar(&args.noInternet, "no-internet", false, "disable internet access")
		fs.BoolVar(&args.noPingConflict, "no-ping-conflict", false, "disable DHCP conflict checks")
	case networkSetVerb:
		fs.StringVar(&args.network, "network", "", "Network UUID")
		fs.StringVar(&args.currentMDNS, "mdns-current", "", "current mDNS mode: inherit or explicit")
		fs.StringVar(&args.priorPath, "save-prior", "", "private prior record path")
		fs.StringVar(&args.dhcp, "dhcp", "", "DHCP state: off")
		fs.StringVar(&args.dhcpFrom, "dhcp-from", "", "private prior record supplying DHCP settings")
	case networkRestoreVerb:
		fs.StringVar(&args.network, "network", "", "Network UUID")
		fs.StringVar(&args.priorPath, "record", "", "private prior record path")
		return
	}
	fs.StringVar(&args.prefix, "ipv4", "", "gateway IPv4 address and prefix")
	fs.StringVar(&args.pool, "dhcp-range", "", "DHCP range START-STOP")
	fs.Int64Var(&args.lease, "lease", defaultLeaseSeconds, "DHCP lease seconds")
	fs.StringVar(&args.dns, "dhcp-dns", "", "IPv4 DNS addresses, or auto")
	fs.StringVar(&args.gateway, "dhcp-gateway", "", "IPv4 gateway override, or auto")
	fs.StringVar(&args.ntp, "dhcp-ntp", "", "IPv4 NTP addresses, or auto")
	fs.StringVar(&args.zone, "zone", "", "Firewall zone UUID")
}

// parseNetworkFlags rejects extra arguments and ambiguous empty overrides before a console call.
// The returned set records which optional values were explicitly supplied.
func parseNetworkFlags(s *settings, command string, tokens []string) (networkFlags, *flag.FlagSet, bool) {
	var args networkFlags
	fs := s.flags("network " + command)
	addNetworkFlags(fs, command, &args)
	if fs.Parse(tokens) != nil || fs.NArg() != 0 {
		return args, fs, false
	}
	valid := true
	fs.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "dhcp-") || f.Name == "ipv4" || f.Name == "zone" {
			valid = valid && f.Value.String() != ""
		}
	})
	return args, fs, valid
}

// addressOverride translates the CLI's comma-separated IPv4 list or auto marker.
// A nil result represents an option that was not supplied.
func addressOverride(value string) (*unifi.AddressOverride, bool) {
	switch value {
	case "":
		return nil, true
	case "auto":
		return &unifi.AddressOverride{Auto: true}, true
	}
	var addresses []netip.Addr
	for address := range strings.SplitSeq(value, ",") {
		ip, err := netip.ParseAddr(address)
		if err != nil || !ip.Is4() {
			return nil, false
		}
		addresses = append(addresses, ip)
	}
	return &unifi.AddressOverride{Addrs: addresses}, true
}

// poolRange parses an explicitly supplied START-STOP range.
// The builder checks ordering and whether both endpoints are usable in the intended subnet.
func poolRange(text string) (*unifi.AddressRange, bool) {
	if text == "" {
		return nil, true
	}
	start, stop, found := strings.Cut(text, "-")
	first, firstErr := netip.ParseAddr(start)
	last, lastErr := netip.ParseAddr(stop)
	if !found || firstErr != nil || lastErr != nil || !first.Is4() || !last.Is4() {
		return nil, false
	}
	return &unifi.AddressRange{Start: first, Stop: last}, true
}

// ipv4Options parses syntax common to network create and set.
// The SDK applies the value and preservation rules against its intended body.
type ipv4Options struct {
	prefix            *netip.Prefix
	pool              *unifi.AddressRange
	dns, gateway, ntp *unifi.AddressOverride
}

func (args networkFlags) ipv4Options() (ipv4Options, bool) {
	var opts ipv4Options
	var valid bool
	if args.prefix != "" {
		prefix, err := netip.ParsePrefix(args.prefix)
		if err != nil || !prefix.Addr().Is4() {
			return opts, false
		}
		opts.prefix = &prefix
	}
	if opts.pool, valid = poolRange(args.pool); !valid {
		return opts, false
	}
	if opts.dns, valid = addressOverride(args.dns); !valid {
		return opts, false
	}
	if opts.gateway, valid = addressOverride(args.gateway); !valid || hasMultipleAddresses(opts.gateway) {
		return opts, false
	}
	opts.ntp, valid = addressOverride(args.ntp)
	return opts, valid
}

func hasMultipleAddresses(value *unifi.AddressOverride) bool {
	return value != nil && len(value.Addrs) > 1
}

// createIntent builds an explicit gateway-network intent from the parsed flags.
// For a new network, auto uses the default and does not need an override field.
func (args networkFlags) createIntent() (unifi.NetworkCreate, bool) {
	options, valid := args.ipv4Options()
	if !valid || options.pool == nil || options.prefix == nil {
		return unifi.NetworkCreate{}, false
	}
	intent := unifi.NetworkCreate{
		Name: args.name, VLAN: args.vlan, IPv4: *options.prefix, Range: *options.pool, LeaseSeconds: args.lease,
		DNS: addresses(options.dns), NTP: addresses(options.ntp), ZoneID: args.zone,
		Isolation: args.isolation, NoInternet: args.noInternet, NoPingConflict: args.noPingConflict,
	}
	if gateway := addresses(options.gateway); len(gateway) == 1 {
		intent.Gateway = gateway[0]
	}
	return intent, true
}

// setIntent keeps absence distinct from explicit lease zero and auto.
// Prior DHCP is loaded separately, using the selected console, site and network.
func (args networkFlags) setIntent(fs *flag.FlagSet) (unifi.NetworkSet, bool) {
	options, valid := args.ipv4Options()
	if !valid || args.dhcp != "" && args.dhcp != "off" {
		return unifi.NetworkSet{}, false
	}
	intent := unifi.NetworkSet{
		SiteID: args.site, NetworkID: args.network, MDNSCurrent: unifi.MDNSMode(args.currentMDNS),
		IPv4: options.prefix, Range: options.pool, DNS: options.dns, Gateway: options.gateway, NTP: options.ntp,
		DHCPOff: args.dhcp == "off",
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "lease":
			intent.LeaseSeconds = &args.lease
		case "zone":
			intent.ZoneID = &args.zone
		}
	})
	return intent, true
}

func addresses(value *unifi.AddressOverride) []netip.Addr {
	if value == nil {
		return nil
	}
	return value.Addrs
}
