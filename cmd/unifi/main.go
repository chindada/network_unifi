// Command unifi uses Cloud Connector for inventory and guarded mutations.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/chindada/network_unifi/baseline"
	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/unifi"
	"github.com/chindada/network_unifi/unifi/inventory"
)

const (
	success         = 0
	failure         = 1
	usage           = 2
	incomplete      = 3
	defaultTimeout  = 25 * time.Second
	defaultMaxBytes = 10_000_000
	defaultRPS      = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// settings binds global flags before the command or alongside command flags.
type settings struct {
	stdin    io.Reader
	environ  []string
	envFile  string
	timeout  time.Duration
	maxBytes int64
	rps      int
}

func (s *settings) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&s.envFile, "env-file", s.envFile, "dotenv path")
	fs.DurationVar(&s.timeout, "timeout", s.timeout, "request deadline")
	fs.Int64Var(&s.maxBytes, "max-response-bytes", s.maxBytes, "maximum response size")
	fs.IntVar(&s.rps, "rps", s.rps, "requests per second")
	return fs
}

// output centralizes safe writes. A configured scrubber removes echoed API keys.
type output struct {
	stdout, stderr io.Writer
	scrub          func(string) string
}

func (o output) fail(code int, message string) int {
	if o.scrub != nil {
		message = o.scrub(message)
	}
	fmt.Fprintln(o.stderr, message)
	return code
}

func (o output) write(value any, pretty bool) int {
	data, err := json.Marshal(value)
	if err == nil && o.scrub != nil {
		data, err = baseline.RedactJSON(data, o.scrub)
	}
	if err == nil && pretty {
		var formatted bytes.Buffer
		err = json.Indent(&formatted, data, "", "  ")
		data = formatted.Bytes()
	}
	if err != nil {
		return o.fail(failure, "could not encode output")
	}
	if _, err = fmt.Fprintln(o.stdout, string(data)); err != nil {
		return o.fail(failure, "could not write output")
	}
	return success
}

// run uses the process environment for production invocations.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithEnv(ctx, args, stdout, stderr, os.Environ())
}

// runWithEnv dispatches offline commands independently of configuration and
// gives config-reading commands the supplied environment overlay.
func runWithEnv(ctx context.Context, args []string, stdout, stderr io.Writer, environ []string) int {
	o := output{stdout: stdout, stderr: stderr}
	s := settings{
		stdin:    os.Stdin,
		environ:  environ,
		timeout:  defaultTimeout,
		maxBytes: defaultMaxBytes,
		rps:      defaultRPS,
	}
	global := s.flags("unifi")
	if err := global.Parse(args); err != nil {
		return o.fail(
			usage,
			"usage: unifi [global flags] <catalog|config|hosts|info|sites|get|write|network|baseline|topology>",
		)
	}
	args = global.Args()
	if len(args) == 0 {
		return o.fail(usage, "a command is required")
	}
	command, args := args[0], args[1:]
	switch command {
	case "catalog":
		fs := s.flags(command)
		asJSON := fs.Bool("json", false, "compact JSON")
		if fs.Parse(args) != nil || fs.NArg() != 0 {
			return o.fail(usage, "usage: unifi catalog [--json]")
		}
		return o.write(catalog.All(), !*asJSON)
	case "topology":
		return topology(s, args, o)
	case "get":
		return runGet(ctx, s, args, o)
	case "write":
		return runWrite(ctx, s, args, o)
	case "network":
		return runNetwork(ctx, s, args, o)
	case "baseline":
		return runBaseline(ctx, s, args, o)
	case "config":
		return runConfigCheck(s, args, o)
	case "hosts":
		return runHosts(ctx, s, args, o)
	case "info", "sites":
		return runInfoOrSites(ctx, s, command, args, o)
	default:
		return o.fail(usage, "unknown command")
	}
}

func runConfigCheck(s settings, args []string, o output) int {
	if len(args) == 0 || args[0] != "check" {
		return o.fail(usage, "usage: unifi config check")
	}
	fs := s.flags("config")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return o.fail(usage, "usage: unifi config check")
	}
	cfg, err := unifi.LoadConfig(s.envFile, s.environ)
	if err != nil {
		return o.fail(usage, err.Error())
	}
	o.scrub = cfg.Scrub
	return o.write(cfg, true)
}

func runInfoOrSites(ctx context.Context, s settings, command string, args []string, o output) int {
	fs := s.flags(command)
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return o.fail(usage, "unexpected command arguments")
	}
	cfg, c, err := s.client()
	if err != nil {
		return o.fail(usage, err.Error())
	}
	o.scrub = cfg.Scrub
	if command == "info" {
		info, infoErr := c.Info(ctx)
		if infoErr != nil {
			return o.fail(failure, infoErr.Error())
		}
		if info.VersionMatch != "exact" {
			fmt.Fprintln(o.stderr, "application version differs from the pinned reference")
		}
		return o.write(info, false)
	}
	sites, err := listSites(ctx, c)
	if err != nil {
		return o.fail(failure, err.Error())
	}
	return o.write(sites, false)
}

// client loads configuration and validates network settings without sending a request.
func (s *settings) client() (unifi.Config, *unifi.Client, error) {
	cfg, err := unifi.LoadConfig(s.envFile, s.environ)
	if err != nil {
		return unifi.Config{}, nil, err
	}
	c, err := unifi.New(cfg, unifi.WithTimeout(s.timeout), unifi.WithMaxResponseBytes(s.maxBytes), unifi.WithRPS(s.rps))
	return cfg, c, err
}

// siteLabel is the short identity projection shown by sites and missing-site diagnostics.
type siteLabel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func listSites(ctx context.Context, c *unifi.Client) ([]siteLabel, error) {
	col, err := c.Read(ctx, catalog.GetSiteOverviewPage, unifi.CallInput{})
	if err != nil {
		return nil, err
	}
	sites := make([]siteLabel, 0, len(col.Items))
	for _, item := range col.Items {
		id, _ := item.Projection.Fields["id"].(string)
		name, _ := item.Projection.Fields["name"].(string)
		sites = append(sites, siteLabel{ID: id, Name: name})
	}
	return sites, nil
}

// runBaseline collects the selected sites and delegates to the private atomic writer.
func runBaseline(ctx context.Context, s settings, args []string, o output) int {
	fs := s.flags("baseline")
	site := fs.String("site", "", "site UUID")
	path := fs.String("out", "", "snapshot path")
	refs := fs.Bool("reference-data", false, "include supporting reference lists")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *site != "" && !inventory.ValidUUID(*site) {
		return o.fail(usage, "invalid baseline arguments")
	}
	now := time.Now().UTC()
	if *path == "" {
		*path = filepath.Join("private", "baseline", now.Format("20060102T150405.000000000Z")+".json")
	}
	cfg, c, err := s.client()
	if err != nil {
		return o.fail(usage, err.Error())
	}
	o.scrub = c.Scrub
	if *site == "" {
		*site = cfg.SiteID
	}
	snapshot, err := baseline.Collect(ctx, c, baseline.CollectOptions{
		SiteID:             *site,
		ReferenceData:      *refs,
		ConnectorConsoleID: cfg.ConsoleID,
		ToolVersion:        "0.1.0",
		Now:                func() time.Time { return now },
	})
	if err != nil {
		return o.fail(failure, err.Error())
	}
	// WriteSnapshot scrubs decoded strings itself (baseline.RedactJSON).
	err = baseline.WriteSnapshot(*path, snapshot, c.Scrub)
	if err != nil {
		return o.fail(failure, "could not write private snapshot")
	}
	if code := o.write(struct {
		Path string `json:"path"`
	}{*path}, false); code != 0 {
		return code
	}
	if snapshot.Incomplete() {
		return incomplete
	}
	return success
}

// topology evaluates a saved snapshot and displays its recorded relationship evidence.
func topology(s settings, args []string, o output) int {
	fs := s.flags("topology")
	from := fs.String("from", "", "snapshot path")
	asJSON := fs.Bool("json", false, "compact JSON")
	version := fs.String("accept-version", "", "explicit version waiver")
	note := fs.String("decision-note", "", "user decision note")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *from == "" {
		return o.fail(usage, "usage: unifi topology --from <snapshot> [--json]")
	}
	var hasVersion, hasNote bool
	fs.Visit(func(f *flag.Flag) {
		hasVersion = hasVersion || f.Name == "accept-version"
		hasNote = hasNote || f.Name == "decision-note"
	})
	if hasVersion != hasNote || hasVersion && (*version == "" || strings.TrimSpace(*note) == "") {
		return o.fail(usage, "accept-version and decision-note require values and must be supplied together")
	}
	data, err := os.ReadFile(*from)
	if err != nil {
		return o.fail(failure, "could not read snapshot")
	}
	var snapshot baseline.Snapshot
	parsed := json.Unmarshal(data, &snapshot) == nil
	var decision *baseline.VersionDecision
	if hasVersion {
		if !parsed || *version != snapshot.ApplicationVersion {
			return o.fail(usage, "accepted version differs from the snapshot application version")
		}
		decision = &baseline.VersionDecision{Version: *version, Note: *note}
	}
	type siteGraph struct {
		SiteID        string                  `json:"siteId"`
		Relationships []baseline.Relationship `json:"relationships"`
		Observations  []baseline.Observation  `json:"observations"`
	}
	sites := []siteGraph{}
	if parsed {
		for _, site := range snapshot.Sites {
			sites = append(sites, siteGraph{site.SiteID, site.Relationships, site.Observations})
		}
	} else {
		snapshot = baseline.Snapshot{}
	}
	return o.write(struct {
		baseline.Readiness

		Relationships []baseline.Relationship `json:"relationships"`
		Observations  []baseline.Observation  `json:"observations"`
		Sites         []siteGraph             `json:"sites"`
	}{baseline.Evaluate(data, decision, time.Now()), snapshot.Relationships, snapshot.Observations, sites}, !*asJSON)
}
