# network_unifi

Go SDK and CLI for inspecting and configuring a UniFi Network console through UniFi Cloud Connector.
The SDK uses the archived [UniFi Network API 11.0.104](docs/unifi-network-api/v11.0.104/README.md).
The catalog covers all 73 operations. Read commands use GET. Explicit write commands cover supported configuration changes.

## Physical topology

Port labels reflect LLDP, operator confirmation, or the drawing as described below.

```mermaid
flowchart TB
    wan(("WAN")) ---|"9"| router["Ubiquiti Dream Machine Pro"]
    router ---|"1:enp2s0, 3:enp1s0"| ubuntu["Ubuntu server"]
    router ---|"SFP+ 2:SFP+ 1"| xg["Ubiquiti Pro XG 8 PoE"]
    modFeed(("MOD")) ---|"7"| xg

    xg ---|"5:8"| flex["Ubiquiti USW Flex 2.5G 5"]
    xg ---|"LACP 3:16, 4:15"| proMax["Ubiquiti USW Pro Max 16"]
    xg ---|"1"| zigbee["Zigbee Gateway"]
    xg ---|"5"| ap["Ubiquiti U7 Pro XGS"]
    xg ---|"6"| workMac["Work MAC"]

    flex ---|"1"| modEndpoint["MOD"]
    flex ---|"2"| appleTV["Apple TV"]
    flex ---|"3"| sonyTV["Sony TV"]
    flex ---|"4"| ps5["Sony PS5"]

    proMax ---|"9, 10, 11, 12"| esxi["ESXi"]
```

LLDP confirms the Dream Machine Pro to XG SFP+ port pairing, Flex port 5 to XG port 8, AP port 1 to XG port 5,
and both XG to Pro Max LAG member pairings shown. The operator-accepted interface comparison identifies Ubuntu
`enp2s0` on Dream Machine Pro port 1 and `enp1s0` on port 3.

The WAN upstream, MOD device identities, and direct attachment of the additional Apple TV record remain unverified.

The vSphere SDK reported zero registered VMs and showed `vmnic0` through `vmnic3` all linked at 1 Gb/s.
The forwarding record for the MAC shared by `vmk0` and `vmnic3` places `vmk0` management traffic on Pro Max port 12
at capture time. The exact physical `vmnic`-to-switch-port mapping remains unverified.

## Configure cloud access

Install Go 1.26 or later. Copy the template into the repository root and restrict its permissions.

```sh
cp -n .env.example .env
chmod 600 .env
```

Generate a Site Manager key and set `UNIFI_API_KEY` in the private `.env`. Single-quote values in `.env`.
A nonempty process environment value takes precedence over the corresponding file value. `--env-file` selects a
different file.

List hosts with the key. Put the selected UDM's complete host ID in `UNIFI_CONSOLE_ID`, including any colon.

```sh
go run ./cmd/unifi hosts
```

`UNIFI_SITE_ID` optionally selects a Network site UUID. Get it from `sites` after configuring the Console ID.
Remove `UNIFI_CONSOLE_URL`, `UNIFI_CA_FILE`, and `UNIFI_TLS_SERVER_NAME` from both dotenv and the process environment
when upgrading. Connector uses the system trust roots at `api.ui.com`.

The UDM needs working Remote Management and console firmware 5.0.3 or later. A personal key can proxy to consoles
owned by its account. An organization key can proxy to its organization's consoles. Confirm access through `info`
and `sites` after selecting the host.

[Site Manager API keys and host discovery][hosts-doc] · [Network Cloud Connector][connector-doc]

## Inspect the console

```sh
go run ./cmd/unifi config check
go run ./cmd/unifi info
go run ./cmd/unifi sites
go run ./cmd/unifi catalog --json
```

`config check` validates configuration locally and redacts the key.
`info` checks the console's Network version, and `sites` lists site IDs. `catalog` is available offline.
For example, query all pages of networks for a site with a UUID from `sites`.

```sh
SITE_ID='00000000-0000-0000-0000-000000000000' # Replace with a site UUID from the console.
go run ./cmd/unifi get getNetworksOverviewPage --path "siteId=$SITE_ID" --all-pages
```

The global flags `--timeout`, `--max-response-bytes`, and `--rps` can lower the request budgets.
Connector limits each console to 100 requests per minute, 25 seconds per request and 10 MB per response.

## Capture and analyze a baseline

```sh
go run ./cmd/unifi baseline --out private/baseline/current.json
go run ./cmd/unifi topology --from private/baseline/current.json
```

`baseline` uses the configured console and records networks, VLANs, IPv4 and IPv6 prefixes, device and client state,
and other site resources. Set `--site` to restrict the capture, or add `--reference-data` for DPI and country lists.
An incomplete capture exits with status `3` and still writes the snapshot. Treat snapshots as private network data.
The default output directory `private/baseline/` is ignored by Git.

`topology` reads the saved snapshot offline. It reports known relationships, gaps in the evidence, and whether the
snapshot is ready to support planning. The console API may leave some physical links and other topology details unknown.

If you explicitly accept a Network version mismatch for planning, pass `--accept-version` with the snapshot's exact
application version and `--decision-note` with the reason. Supply both flags together.

## Use the Go SDK

Import `github.com/chindada/network_unifi/unifi`. Load configuration with `unifi.LoadConfig("", os.Environ())` and
pass it to `unifi.New`. The client exposes typed calls such as `Sites(ctx)`, `Networks(ctx, siteID)`, and
`NetworkDetails(ctx, siteID, networkID)`. Use `Call` with an operation ID for other GET operations.

## Apply Network changes

The CLI previews changes. Add `--apply` to send an explicitly selected change. Use `network create`, `network set`,
and `network restore` for gateway-managed networks and their DHCP settings. Use `write` for the supported firewall,
DNS and traffic matching operations. Many Console settings, including switch port VLANs and MAC-based DHCP
reservations, remain operator actions in the Site Manager web UI.

The tool never retries a write. If a Connector failure leaves the result unknown, inspect current state through
the same Console ID before applying anything else. Keep saved prior records private, and restore only to the
console, site and network recorded in the file.

See [write operations and examples](docs/unifi-writes.md) and the [cloud network configuration plan](PLAN.md).

## Develop and verify

Use GNU Make from the repository root. Markdown lint requires Node.js 22 or later and npm.

```sh
make setup-tools    # install pinned Go and Markdown linters into .bin/
make fmt            # format Go sources using .golangci.yml
make lint-markdown  # lint Markdown using .markdownlint-cli2.jsonc
make lint           # check module tidiness, verify config, and lint Go and Markdown
go test ./...
go test -race ./...
```

Each target installs the pinned tools it needs into `.bin/` on first use and reuses them on subsequent runs.
Tests use synthetic data and loopback fixtures.

### Zed

Run `make setup-tools`, install the [golangci-lint extension](https://github.com/zed-extensions/golangci-lint), and
create `.zed/settings.json` in the repository root. Replace `<repo>` with the absolute checkout path.
On Windows, append `.exe` to the binary name.

```json
{
  "lsp": {
    "golangci-lint": {
      "initialization_options": {
        "command": [
          "<repo>/.bin/golangci-lint/v2.15.0/golangci-lint",
          "run",
          "--output.json.path",
          "stdout",
          "--show-stats=false",
          "--output.text.path="
        ]
      }
    }
  }
}
```

Restart the language servers after saving. `.zed/` is Git-ignored so each checkout can use its own absolute path.

[hosts-doc]: https://developer.ui.com/site-manager/v1.0.0/listhosts
[connector-doc]: https://developer.ui.com/network/v11.0.104/connectorget
