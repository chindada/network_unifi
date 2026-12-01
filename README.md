# network_unifi

Go SDK and CLI for inspecting a UniFi Network console before planning topology changes.
The SDK uses the archived [UniFi Network API 11.0.104](docs/unifi-network-api/v11.0.104/README.md).
The catalog covers all 73 operations. The production client sends only GET requests.

## Configure the console

Install Go 1.26 or later. Copy the template into the repository root and restrict its permissions.

```sh
cp -n .env.example .env
chmod 600 .env
```

Set `UNIFI_CONSOLE_URL` to the HTTPS origin of your console, such as `https://192.168.1.1`, and `UNIFI_API_KEY` to
a UniFi Network integration API key. Single-quote values in `.env`.
A nonempty environment variable takes precedence over the corresponding file value.
`--env-file` selects a different file.

`UNIFI_SITE_ID` optionally selects a site UUID. For a private CA, set `UNIFI_CA_FILE` to its PEM file.
When using a private CA, you can also set `UNIFI_TLS_SERVER_NAME` to the DNS name on the certificate if it differs from
the host in `UNIFI_CONSOLE_URL`. The client verifies TLS on every request.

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

The global flags `--timeout`, `--max-response-bytes`, and `--rps` limit live requests.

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
