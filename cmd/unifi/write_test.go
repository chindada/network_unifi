package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chindada/network_unifi/unifi"

	"github.com/chindada/network_unifi/catalog"
	"github.com/chindada/network_unifi/internal/mockconsole"
)

const (
	fixtureTarget = "b0000000-0000-4000-8000-000000000001"
	fixtureOther  = "b0000000-0000-4000-8000-000000000002"
	fixtureZone   = `{"name":"intended","networkIds":[]}`
	zoneBefore    = `{"id":"` + fixtureTarget + `","name":"before","networkIds":[]}`
	zoneAfter     = `{"id":"` + fixtureTarget + `","name":"intended","networkIds":[]}`
)

func writeBodyFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "request.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func cliWriteFixture(t *testing.T, handler http.HandlerFunc) (*mockconsole.Cloud, context.Context, string) {
	t.Helper()
	peer, err := mockconsole.NewCloud(handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Close)
	return peer, cloudContext(t, peer), cliFile(t)
}

func writeFixtureJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeMethods(peer *mockconsole.Cloud) []string {
	var methods []string
	for _, call := range peer.WireRequests() {
		methods = append(methods, call.Method)
	}
	return methods
}

func TestCloudWriteCLI(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		apply   bool
		drift   bool
		code    int
		methods []string
		want    string
	}{
		{"preview", false, false, 0, []string{"GET"}, `"/name"`},
		{"apply", true, false, 0, []string{"GET", "GET", "PUT", "GET"}, `"verification":"verified"`},
		{"drift", true, true, 1, []string{"GET", "GET"}, "concurrent_change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var applied atomic.Bool
			var reads atomic.Int32
			peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPut:
					applied.Store(true)
					writeFixtureJSON(w, http.StatusOK, strings.Replace(zoneAfter, "intended", fixtureKey, 1))
				case applied.Load():
					writeFixtureJSON(w, http.StatusOK, zoneAfter)
				case tc.drift && reads.Add(1) == 2:
					writeFixtureJSON(w, http.StatusOK, zoneAfter)
				default:
					writeFixtureJSON(w, http.StatusOK, zoneBefore)
				}
			})
			args := []string{"--env-file", env, "write", catalog.UpdateFirewallZone,
				"--path", "siteId=" + fixtureSite, "--path", "firewallZoneId=" + fixtureTarget,
				"--body-file", writeBodyFile(t, fixtureZone)}
			if tc.apply {
				args = append(args, "--apply")
			}
			code, out, diag := invokeWithContext(ctx, args...)
			if code != tc.code || !strings.Contains(out+diag, tc.want) ||
				strings.Contains(out+diag, fixtureKey) || !slices.Equal(writeMethods(peer), tc.methods) {
				t.Fatalf("exit %d, methods %v, diagnostics %s %s", code, writeMethods(peer), out, diag)
			}
		})
	}
}

func TestCloudWriteLocalAndNetworkGuards(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, operation, path, tail, reply string
		code, calls                        int
	}{
		{"network route", catalog.CreateNetwork, "", "", "", 2, 0},
		{"force true", catalog.DeleteNetwork, "networkId", "force=true", "", 2, 0},
		{"force false", catalog.DeleteNetwork, "networkId", "force=false", "", 2, 0},
		{"default", catalog.DeleteNetwork, "networkId", "", `{"id":"` + fixtureTarget + `","default":true,"management":"GATEWAY"}`, 1, 1},
		{"unmanaged", catalog.DeleteNetwork, "networkId", "", `{"id":"` + fixtureTarget + `","default":false,"management":"UNMANAGED"}`, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("guard sent a mutation")
				}
				writeFixtureJSON(w, http.StatusOK, tc.reply)
			})
			args := []string{"--env-file", env, "write", tc.operation, "--path", "siteId=" + fixtureSite, "--apply"}
			if tc.path != "" {
				args = append(args, "--path", tc.path+"="+fixtureTarget)
			}
			if tc.tail != "" {
				args = append(args, "--query", tc.tail)
			}
			code, _, _ := invokeWithContext(ctx, args...)
			if code != tc.code || len(peer.WireRequests()) != tc.calls {
				t.Fatalf("exit %d, calls %v", code, peer.WireRequests())
			}
		})
	}
}

func TestCloudReconciliation(t *testing.T) {
	t.Parallel()

	t.Run("delete", testCloudDelete)
	t.Run("lost create", testCloudLostCreate)
	t.Run("ordering", testCloudOrdering)
}

func testCloudDelete(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, state, finalID string
		code, page           int
	}{
		{"complete", "verified", fixtureSite, 0, http.StatusOK},
		{"target in second page", "mismatch", fixtureTarget, 1, http.StatusOK},
		{"relay without complete collection", "unverified", "", 1, http.StatusPartialContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var applied atomic.Bool
			peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodDelete:
					applied.Store(true)
					w.WriteHeader(http.StatusOK)
				case r.URL.Query().Get("offset") == "0":
					writeFixtureJSON(w, http.StatusOK,
						`{"offset":0,"limit":25,"count":1,"totalCount":2,"data":[{"id":"`+fixtureOther+`"}]}`)
				case r.URL.Query().Get("offset") == "1":
					writeFixtureJSON(w, tc.page,
						`{"offset":1,"limit":25,"count":1,"totalCount":2,"data":[{"id":"`+tc.finalID+`"}]}`)
				case applied.Load():
					writeFixtureJSON(w, http.StatusNotFound, `{"message":"RELAY_SENTINEL"}`)
				default:
					writeFixtureJSON(w, http.StatusOK, zoneBefore)
				}
			})
			code, out, diag := invokeWithContext(ctx, "--env-file", env, "write", catalog.DeleteFirewallZone,
				"--path", "siteId="+fixtureSite, "--path", "firewallZoneId="+fixtureTarget, "--apply")
			if code != tc.code || !strings.Contains(out, `"verification":"`+tc.state+`"`) ||
				strings.Contains(out+diag, "RELAY_SENTINEL") ||
				!slices.Equal(writeMethods(peer), []string{"GET", "GET", "DELETE", "GET", "GET", "GET"}) {
				t.Fatalf("exit %d, sequence %v, %s %s", code, writeMethods(peer), out, diag)
			}
			for _, got := range peer.WireRequests() {
				if !strings.HasPrefix(got.URI, mockconsole.ConnectorMount+"/v1/sites/"+fixtureSite+"/") {
					t.Fatal("collection proof escaped the original target")
				}
			}
		})
	}
}

func testCloudLostCreate(t *testing.T) {
	t.Parallel()

	const policy = `{"name":"same name","enabled":true,"loggingEnabled":false,"ipProtocolScope":{"ipVersion":"IPV4"},"action":{"type":"BLOCK"},"source":{"zoneId":"` +
		fixtureTarget + `"},"destination":{"zoneId":"` + fixtureOther + `"}}`
	for _, tc := range []struct{ name, action, extra, state string }{
		{"exact new ID", "BLOCK", "", "verified"},
		{"different action", "ALLOW", "", "unverified"},
		{"additional policy filter", "BLOCK", `"ipsecFilter":"MATCH_ENCRYPTED",`, "unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var sent atomic.Bool
			peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost:
					sent.Store(true)
					w.WriteHeader(http.StatusBadGateway)
				case !sent.Load():
					writeFixtureJSON(w, http.StatusOK, `{"offset":0,"limit":25,"count":0,"totalCount":0,"data":[]}`)
				case r.URL.Query().Has("offset"):
					writeFixtureJSON(w, http.StatusOK,
						`{"offset":0,"limit":25,"count":1,"totalCount":1,"data":[{"id":"`+fixtureOther+`"}]}`)
				default:
					if !strings.HasSuffix(r.URL.Path, "/"+fixtureOther) {
						t.Error("reconciliation did not GET the exact new ID")
					}
					writeFixtureJSON(w, http.StatusOK,
						`{"id":"`+fixtureOther+`",`+tc.extra+strings.Replace(policy[1:], "BLOCK", tc.action, 1))
				}
			})
			code, out, _ := invokeWithContext(ctx, "--env-file", env, "write", catalog.CreateFirewallPolicy,
				"--path", "siteId="+fixtureSite, "--body-file", writeBodyFile(t, policy), "--apply")
			if code != 4 || !strings.Contains(out, `"disposition":"write_outcome_unknown"`) ||
				!strings.Contains(out, `"verification":"`+tc.state+`"`) ||
				!slices.Equal(writeMethods(peer), []string{"GET", "POST", "GET", "GET"}) {
				t.Fatalf("exit %d, methods %v, result %s", code, writeMethods(peer), out)
			}
		})
	}
}

func orderingFixture(before, after string) string {
	return `{"orderedFirewallPolicyIds":{"beforeSystemDefined":[` + before + `],"afterSystemDefined":[` + after + `]}}`
}

func testCloudOrdering(t *testing.T) {
	t.Parallel()

	before := orderingFixture(`"`+fixtureTarget+`"`, "")
	after := orderingFixture("", `"`+fixtureTarget+`"`)
	for _, tc := range []struct {
		name, body, receipt, state string
		code, calls                int
	}{
		{"matching no ID", after, after, "verified", 0, 4},
		{"mismatched receipt", after, before, "mismatch", 1, 4},
		{"added ID", orderingFixture(`"`+fixtureTarget+`"`, `"`+fixtureOther+`"`), "", "", 1, 1},
		{"dropped ID", orderingFixture("", ""), "", "", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var sent atomic.Bool
			peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("sourceFirewallZoneId") != fixtureTarget ||
					r.URL.Query().Get("destinationFirewallZoneId") != fixtureOther {
					t.Error("ordering used a different zone pair")
				}
				switch {
				case r.Method == http.MethodPut:
					sent.Store(true)
					writeFixtureJSON(w, http.StatusOK, tc.receipt)
				case sent.Load():
					writeFixtureJSON(w, http.StatusOK, after)
				default:
					writeFixtureJSON(w, http.StatusOK, before)
				}
			})
			code, out, _ := invokeWithContext(
				ctx,
				"--env-file",
				env,
				"write",
				catalog.UpdateFirewallPolicyOrdering,
				"--path",
				"siteId="+fixtureSite,
				"--query",
				"sourceFirewallZoneId="+fixtureTarget,
				"--query",
				"destinationFirewallZoneId="+fixtureOther,
				"--body-file",
				writeBodyFile(t, tc.body),
				"--apply",
			)
			if code != tc.code || len(peer.WireRequests()) != tc.calls ||
				tc.state != "" && !strings.Contains(out, `"verification":"`+tc.state+`"`) {
				t.Fatalf("exit %d, methods %v, result %s", code, writeMethods(peer), out)
			}
		})
	}
}

const fixtureNetwork = `{"id":"` + fixtureTarget + `","default":true,"management":"GATEWAY","name":"Default",` +
	`"enabled":true,"vlanId":1,"isolationEnabled":false,"cellularBackupEnabled":false,"internetAccessEnabled":true,` +
	`"mdnsForwardingEnabled":true,"ipv6Configuration":{"interfaceType":"STATIC","routerAdvertisement":{"enabled":true}},` +
	`"ipv4Configuration":{"autoScaleEnabled":false,"hostIpAddress":"192.168.1.1","prefixLength":24,` +
	`"dhcpConfiguration":{"mode":"SERVER","ipAddressRange":{"start":"192.168.1.100","stop":"192.168.1.199"},` +
	`"leaseTimeSeconds":86400,"pingConflictDetectionEnabled":true}}}`

func TestNetworkRestoreCLI(t *testing.T) {
	t.Parallel()

	var current atomic.Value
	current.Store(fixtureNetwork)
	var drift atomic.Bool
	var driftReads atomic.Int32
	peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, err := io.ReadAll(r.Body)
			if err != nil || !strings.Contains(string(body), `"routerAdvertisement":{"enabled":true}`) ||
				strings.Contains(string(body), `"default"`) {
				t.Error("PUT lost unchanged IPv6 or retained a GET-only root")
			}
			current.Store(`{"id":"` + fixtureTarget + `","default":true,` + string(body[1:]))
		}
		body := current.Load().(string)
		if drift.Load() && driftReads.Add(1) == 2 {
			body = strings.Replace(body, "enabled\":true", "enabled\":false", 1)
		}
		writeFixtureJSON(w, http.StatusOK, body)
	})
	record := filepath.Join(t.TempDir(), "private", "prior.json")
	base := []string{"--env-file", env, "network"}
	flagArgs := []string{"--site", fixtureSite, "--network", fixtureTarget}
	set := slices.Concat(base, []string{"set"}, flagArgs,
		[]string{"--save-prior", record, "--mdns-current", "explicit", "--lease", "60"})
	code, out, diag := invokeWithContext(ctx, set...)
	if code != 0 || !strings.Contains(out, `"mdnsCurrent":"explicit"`) ||
		!strings.Contains(out, `"new":60`) || !slices.Equal(writeMethods(peer), []string{"GET"}) {
		t.Fatalf("preview exit %d, methods %v, %s %s", code, writeMethods(peer), out, diag)
	}
	saved, err := os.ReadFile(record)
	if err != nil || !json.Valid(saved) {
		t.Fatalf("read saved prior: %v", err)
	}
	checkNetworkApply(ctx, t, append(set, "--apply"), peer)
	restore := slices.Concat(base, []string{"restore"}, flagArgs, []string{"--record", record, "--apply"})
	checkNetworkApply(ctx, t, restore, peer)
	previous := len(peer.WireRequests())
	drift.Store(true)
	code, _, diag = invokeWithContext(ctx, restore...)
	if code != 1 || !strings.Contains(diag, "concurrent_change") ||
		!slices.Equal(writeMethods(peer)[previous:], []string{"GET", "GET"}) {
		t.Fatalf("restore drift exit %d, methods %v, %s", code, writeMethods(peer), diag)
	}
	again, err := os.ReadFile(record)
	if err != nil || string(again) != string(saved) ||
		!strings.Contains(current.Load().(string), `"leaseTimeSeconds":86400`) {
		t.Fatal("restore modified the record or did not restore the lease")
	}
}

func checkNetworkApply(ctx context.Context, t *testing.T, args []string, peer *mockconsole.Cloud) {
	t.Helper()
	previous := len(peer.WireRequests())
	code, out, diag := invokeWithContext(ctx, args...)
	if code != 0 || !strings.Contains(out, `"verification":"verified"`) ||
		!slices.Equal(writeMethods(peer)[previous:], []string{"GET", "GET", "PUT", "GET"}) {
		t.Fatalf("apply exit %d, methods %v, %s %s", code, writeMethods(peer), out, diag)
	}
}

func TestNetworkCreateCLI(t *testing.T) {
	t.Parallel()

	peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("create preview tried to send a mutation")
		}
		writeFixtureJSON(w, http.StatusOK, `{"offset":0,"limit":25,"count":0,"totalCount":0,"data":[]}`)
	})
	code, out, diag := invokeWithContext(ctx, "--env-file", env, "network", "create", "--site", fixtureSite,
		"--name", "IoT", "--vlan", "30", "--ipv4", "172.16.75.1/24", "--dhcp-range", "172.16.75.50-172.16.75.199",
		"--lease", "86400", "--dhcp-dns", "172.16.75.1")
	if code != 0 || !strings.Contains(out, `"method":"POST"`) || !strings.Contains(out, `"vlanId":30`) ||
		strings.Contains(out, "ipv6Configuration") || !slices.Equal(writeMethods(peer), []string{"GET"}) {
		t.Fatalf("preview exit %d, methods %v, %s %s", code, writeMethods(peer), out, diag)
	}
}

func TestNetworkSetDriftCLI(t *testing.T) {
	t.Parallel()

	var reads atomic.Int32
	peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("network drift sent a mutation")
		}
		body := fixtureNetwork
		if reads.Add(1) > 1 {
			body = strings.Replace(body, "enabled\":true", "enabled\":false", 1)
		}
		writeFixtureJSON(w, http.StatusOK, body)
	})
	code, _, diag := invokeWithContext(ctx, "--env-file", env, "network", "set", "--site", fixtureSite,
		"--network", fixtureTarget, "--mdns-current", "inherit", "--save-prior",
		filepath.Join(t.TempDir(), "private", "prior.json"), "--lease", "60", "--apply")
	if code != 1 || !strings.Contains(diag, "concurrent_change") ||
		!slices.Equal(writeMethods(peer), []string{"GET", "GET"}) {
		t.Fatalf("drift exit %d, methods %v, %s", code, writeMethods(peer), diag)
	}
}

func TestNetworkReadbackNormalizesNestedGateway(t *testing.T) {
	t.Parallel()

	expected, _ := decodeWriteDocument([]byte(`{"ipv4Configuration":{"dhcpConfiguration":{"mode":"SERVER"}}}`))
	actual, _ := decodeWriteDocument([]byte(
		`{"mdnsForwardingEnabled":true,"ipv4Configuration":{"dhcpConfiguration":{"mode":"SERVER","gatewayIpAddressOverride":null}}}`,
	))
	got := compareNetworkPaths(expected, actual, []string{dhcpConfigPointer, mdnsPointer}, true)
	if len(got.mismatched) != 0 || !slices.Equal(got.unobservable, []string{mdnsPointer}) ||
		got.effectiveMDNS == nil || !*got.effectiveMDNS {
		t.Fatalf("network readback comparison = %+v", got)
	}
}

func TestCloudCreateReceiptMustIdentifyNewObject(t *testing.T) {
	t.Parallel()

	existing := `{"id":"` + fixtureOther + `",` + fixtureZone[1:]
	peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			writeFixtureJSON(w, http.StatusCreated, existing)
		case r.URL.Query().Has("offset"):
			writeFixtureJSON(w, http.StatusOK,
				`{"offset":0,"limit":25,"count":1,"totalCount":1,"data":[{"id":"`+fixtureOther+`"}]}`)
		default:
			writeFixtureJSON(w, http.StatusOK, existing)
		}
	})
	code, out, _ := invokeWithContext(ctx, "--env-file", env, "write", catalog.CreateFirewallZone,
		"--path", "siteId="+fixtureSite, "--body-file", writeBodyFile(t, fixtureZone), "--apply")
	if code != 1 || !strings.Contains(out, `"verification":"mismatch"`) ||
		!slices.Equal(writeMethods(peer), []string{"GET", "POST"}) {
		t.Fatalf("pre-existing receipt ID exit %d, methods %v, result %s", code, writeMethods(peer), out)
	}
}

func TestNetworkRestoreRejectsCredentialPointer(t *testing.T) {
	t.Parallel()

	const synthetic = "synthetic/~restore"
	const escaped = "synthetic~1~0restore"
	current := strings.Replace(fixtureNetwork, `"autoScaleEnabled":`, `"`+synthetic+`":true,"autoScaleEnabled":`, 1)
	peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		writeFixtureJSON(w, http.StatusOK, current)
	})
	key, err := unifi.NewSecret(synthetic)
	if err != nil {
		t.Fatal(err)
	}
	cfg := unifi.Config{ConsoleID: mockconsole.ConsoleID, APIKey: key}
	prior := unifi.PriorRecord{
		ConsoleID: cfg.ConsoleID, SiteID: fixtureSite, NetworkID: fixtureTarget,
		MDNSCurrent: unifi.MDNSExplicit, FirstCurrentSHA256: strings.Repeat("1", 64),
		Body: []byte(strings.TrimPrefix(fixtureNetwork, `{"id":"`+fixtureTarget+`","default":true,`)),
	}
	prior.Body = append([]byte("{"), prior.Body...)
	path := filepath.Join(t.TempDir(), "private", "prior.json")
	if _, saveErr := unifi.SavePriorRecord(cfg, path, prior); saveErr != nil {
		t.Fatal(saveErr)
	}
	var out, diag strings.Builder
	code := runWithEnv(ctx, []string{"--env-file", env, "network", "restore", "--site", fixtureSite,
		"--network", fixtureTarget, "--record", path}, &out, &diag, []string{"UNIFI_API_KEY=" + synthetic})
	rendered := out.String() + diag.String()
	if code != 1 || out.Len() != 0 || !strings.Contains(rendered, "credential_in_body") ||
		strings.Contains(rendered, synthetic) || strings.Contains(rendered, escaped) ||
		!slices.Equal(writeMethods(peer), []string{"GET"}) {
		t.Fatalf("restore credential boundary exit %d, methods %v", code, writeMethods(peer))
	}
}

func TestNetworkCreateReconcilesIPv6Absence(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, ipv6, known, lost string
	}{
		{"absent", "", "verified", "verified"},
		{"null", `"ipv6Configuration":null,`, "verified", "verified"},
		{"populated", `"ipv6Configuration":{"interfaceType":"STATIC"},`, "mismatch", "unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assertNetworkCreateIPv6(t, tc.ipv6, http.StatusCreated, tc.known)
			assertNetworkCreateIPv6(t, tc.ipv6, http.StatusBadGateway, tc.lost)
		})
	}
}

func assertNetworkCreateIPv6(t *testing.T, ipv6 string, status int, state string) {
	t.Helper()

	var receipt atomic.Value
	peer, ctx, env := cliWriteFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) == 0 || strings.Contains(string(body), "ipv6Configuration") {
				t.Error("fixture expected an IPv4-only create")
				return
			}
			ret := `{"id":"` + fixtureTarget + `",` + ipv6 + string(body[1:])
			receipt.Store(ret)
			writeFixtureJSON(w, status, ret)
		case !r.URL.Query().Has("offset"):
			writeFixtureJSON(w, http.StatusOK, receipt.Load().(string))
		case receipt.Load() == nil:
			writeFixtureJSON(w, http.StatusOK, `{"offset":0,"limit":25,"count":0,"totalCount":0,"data":[]}`)
		default:
			writeFixtureJSON(w, http.StatusOK,
				`{"offset":0,"limit":25,"count":1,"totalCount":1,"data":[{"id":"`+fixtureTarget+`"}]}`)
		}
	})
	code, out, diag := invokeWithContext(
		ctx,
		"--env-file",
		env,
		"network",
		"create",
		"--site",
		fixtureSite,
		"--name",
		"IoT",
		"--vlan",
		"30",
		"--ipv4",
		"172.16.75.1/24",
		"--dhcp-range",
		"172.16.75.50-172.16.75.199",
		"--apply",
	)
	wantCode, methods := 0, []string{"GET", "POST", "GET"}
	if status == http.StatusBadGateway {
		wantCode, methods = 4, []string{"GET", "POST", "GET", "GET"}
	} else if state == "mismatch" {
		wantCode = 1
	}
	if code != wantCode || !strings.Contains(out, `"verification":"`+state+`"`) ||
		!slices.Equal(writeMethods(peer), methods) {
		t.Fatalf("create exit %d, methods %v, %s %s", code, writeMethods(peer), out, diag)
	}
}
