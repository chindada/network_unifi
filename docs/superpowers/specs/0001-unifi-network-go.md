# 0001 UniFi Network Go framework

- Status: draft for specification review, revised after review round 1
  (`spec-r1`, repairs 1 to 7)
- Base commit: `28e9ddbdf6cbb9699cf0b1e2d0914ae142c0232f` (`main`)
- Primary source: `docs/unifi-network-api/v11.0.104/openapi.json`, SHA-256
  `a2056d4d6f30f7512dd434c2f6a2a7e3e6a59ac3611a2dc950ddeab5d933fcda`,
  OpenAPI `3.1.0`, `info.version` `11.0.104`
- Next step: an implementation plan written after this specification passes review

## 1. Outcome

Build a reusable Go SDK and a local CLI for the archived UniFi Network
integration API, using an API key from `.env`. The SDK catalogs all 73
operations, and request construction for all 73 is verified against a local
mock. In this phase the production transport sends only the 41 GET
operations. The first live use is a read-only baseline of the current sites, networks (VLANs
and subnets), addressing, DNS, Wi-Fi, WAN, devices, clients, switching,
firewall, and ACL state. That baseline tells the user what is configurable and
what is unknown. The user then plans the intended network in a separate,
later step. This phase does not change the live network.

## 2. Scope

In scope:

1. A deterministic operation catalog generated offline from the pinned
   specification.
2. One HTTP transport. Request construction, with validated path, query, and
   body inputs, covers all 73 catalog operations. Production clients send
   GET only.
3. Typed read adapters for the GET operations that the baseline uses.
4. GET pagination, bounded responses, timeouts, rate limiting, errors, and
   redaction.
5. Wire coverage of the 32 non-GET operations, exercised only through a
   test-only dispatch path against the local mock (Section 9). A shipped
   client cannot enable it.
6. A read-only baseline snapshot, its relationship graph, and a readiness
   report for planning a new network.
7. A contract test suite and mock console that run offline.

Out of scope for this phase:

- Desired-state models, diff/apply orchestration, and any live topology or
  configuration change.
- Any live write path in the SDK or CLI, including allowlists, flags, or
  version-gated writes. Designing live apply waits until the baseline exists
  and the user has a plan. It then needs a later specification and explicit
  user approval.
- New services, UIs, daemons, or datastores.
- Live smoke tests. No live call happens until the user approves the baseline
  run.
- Collecting hotspot voucher secrets.

## 3. Sources and their authority

| Source | Authority in this phase |
| --- | --- |
| `docs/unifi-network-api/v11.0.104/openapi.json` (pinned, unchanged) | Primary. Defines operations, parameters, bodies, statuses, and schemas. |
| `docs/unifi-network-api/v11.0.104/README.md` | Provenance. The file was captured from the console at `/proxy/network/api-docs/integration.json` on 2026-12-01. |
| Ubiquiti developer documentation, <https://developer.ui.com/> | Secondary. Gives the `X-API-Key` header, which the archive does not declare. Public pages may describe a newer or older Network version than 11.0.104, so they never override the archive. |
| Go, godotenv, ogen, and OpenAPI documentation (Section 18) | Library behavior and tradeoffs. |

Facts taken from the archive that drive this design:

- `servers` is `[{"url": "/integration"}]`, and every path starts with
  `/v1/`. The `Error Message.requestPath` example is
  `/integration/v1/sites/123`. The capture URL shows the application mounted
  under `/proxy/network`. The effective request URL is therefore
  `<origin>/proxy/network/integration` + `<spec path>`. Do not repeat
  `/integration`.
- `components` contains only `schemas`, so there are no `securitySchemes`.
  The `X-API-Key` header name comes from the Ubiquiti documentation and is a
  transport constant.
- There are 44 paths and 73 unique `operationId`s: 41 GET, 12 POST, 9 PUT,
  1 PATCH, and 10 DELETE.
- All 22 POST/PUT/PATCH operations require an `application/json` body. GET
  and DELETE operations declare no body.
- 65 operations declare success `200` and 8 `create*` operations declare
  `201`. No operation declares `204`. Ten `200` responses declare no body:
  seven single-resource deletes, `removeDevice`, `executePortAction`, and
  `executeAdoptedDeviceAction`. `deleteVoucher` and `deleteVouchers` return
  JSON `Voucher deletion results`.
- 23 GET operations accept `offset`/`limit`. `getVouchers` uses default 100
  and maximum 1000. The other 22 use default 25 and maximum 200. For every
  operation, `offset` defaults to 0 with minimum 0, and `limit` has minimum 0.
- 23 operations accept `filter`. It is required only on `deleteVouchers`.
  `getWansOverviewPage` is paged but has no `filter`. On `getDeviceTagPage`,
  `filter` is declared as a `$ref` to the object schema `FilterExpression`.
  Everywhere else it is a `string`.
- `getFirewallPolicyOrdering` and `updateFirewallPolicyOrdering` require both
  `sourceFirewallZoneId` and `destinationFirewallZoneId` (UUID query
  parameters).
- `deleteWifiBroadcast` and `deleteNetwork` accept optional boolean `force`
  (default `false`).
- Path parameters are `format: uuid`, except `portIdx`, which is `int32`.
- The error body schema is `Error Message`: `statusCode`, `statusName`,
  `code`, `message`, `timestamp`, `requestPath`, and `requestId`. No operation
  declares non-2xx responses.
- The 380 schemas use names containing spaces, 190 `allOf` uses, and 77
  `discriminator`s. Discriminators sit on base object schemas whose mapped
  variants `allOf` the base. There is no `oneOf` or `anyOf`.
- Type quirks exist. For example, `Port PoE overview.type` is declared
  `integer`/`int32` but its `enum` holds the strings `"1"` to `"4"`.
- The archive documents no API rate limit. Its "rate limit" text refers only
  to voucher bandwidth fields.
- Secret-bearing response fields include Wi-Fi `passphrase` on the WPA2/WPA3
  personal security variants and `IntegrationWifiPresharedKeyDto`, and
  `Hotspot voucher details.code`.

## 4. Approach

Three options were compared:

| Option | Strengths | Risks against this exact archive |
| --- | --- | --- |
| A. Fully generated client (ogen) | Typed models and requests for every operation. Generated JSON code. | ogen accepts OpenAPI 3.0 to 3.2. Its sum-type and discriminator inference targets `oneOf`/`anyOf`. This archive puts discriminators on `allOf` base schemas with circular mappings, has schema names with spaces, declares an object-typed `filter` query parameter, and has enum/type mismatches such as PoE `type`. Unsupported features can fail generation unless `ignore_not_implemented` is set, and that setting can silently drop operations, which breaks provable 73/73 coverage. Strict enum and type validation can also reject newer console values. Support for every operation would need a spike. |
| B. Hand-written typed wrappers for all 73 operations | Full control and readable API. | High effort. Coverage and drift can only be checked by hand. Write models would be shipped before any write is approved. |
| C. Generated operation catalog, one raw transport, and hand-written typed read adapters (selected) | Provable 73/73 coverage from metadata. Small dependency surface. Tolerant decoding on reads. Non-GET requests are built and mock-tested but never sent by a production client. | Request and response bodies for non-baseline operations remain raw JSON. Typed adapters cover only the baseline set (Section 9). |

Decision: adopt option C. ogen can be reconsidered in a later specification
if a spike generates all 73 operations without `ignore_not_implemented` and
tolerates unknown discriminator and enum values.

## 5. Module and layout

- Module path: `github.com/chindada/network_unifi`. This matches the
  `origin` remote `git@github.com:chindada/network_unifi.git`.
- Go version: set the `go` directive to `1.26.0`. Under the Go release policy,
  1.27 and 1.26 are the supported major releases on 2026-12-01. Nothing in
  this design needs a feature newer than Go 1.23 (`iter.Seq2`). The checkout
  is verified with the installed `go1.27.4`. Do not add a `toolchain`
  directive.
- Runtime dependency: `github.com/joho/godotenv` pinned at exactly `v1.5.1`.
  On 2026-12-01, proxy.golang.org `@latest` reported `v1.5.1` (tag commit
  `3fc4292b58a67b78e1dbb6e47b4879a6cc602ec4`, 2023-02-05). Its module hash
  in the local module cache is
  `h1:7eLL/+HRGLY0ldzfGMeQkb7vMd0as4CfYvUVzLqw0N0=`. `go.sum` must record
  that hash. The `v1.6.0-pre.*` prereleases are not used. Upgrading needs a
  reviewed change that re-runs AC-16. Everything else uses the standard
  library. Adding `golang.org/x/time/rate` would need review.

| Path | Purpose |
| --- | --- |
| `catalog/` | Exported catalog types, the tracked generated `operations_gen.go`, and the `//go:generate` directive |
| `internal/catalog-gen/` | Generator that reads the pinned archive and verifies its SHA-256 before emitting |
| `unifi/` | SDK: configuration, client, request construction, raw GET `Call`, pagination, errors, redaction, and the GET-only send guard. The non-GET wire test dispatcher lives only in this package's `_test.go` files. |
| `unifi/inventory/` | Typed read adapters and discriminated-union decoding |
| `baseline/` | Snapshot collection, relationship graph, and readiness evaluation |
| `internal/mockconsole/` | Catalog-driven `httptest` TLS mock used by tests |
| `cmd/unifi/` | CLI |
| `.env.example` | Tracked, with keys only and no values |
| `.gitignore` | Tracked, at the repository root. It already contains exactly `/.env` and `/docs/superpowers/plans/`. The implementation extends it and keeps both rules, adding `/.env.*` except `!/.env.example`, `/private/`, `*.har`, and `/captures/`. Ignore rules never go in Git metadata such as `.git/info/exclude`. |

Raw HTTP captures, snapshots, and other private inventory files are never
tracked. Snapshots default to `private/baseline/`.

## 6. Configuration and credentials

| Variable | Required | Contract |
| --- | --- | --- |
| `UNIFI_CONSOLE_URL` | yes | Absolute `https` origin, such as `https://unifi.lan` or `https://192.168.1.1:443`. Rejects userinfo, a query, a fragment, and any path other than empty or `/`. |
| `UNIFI_API_KEY` | yes | Nonempty. Rejects whitespace and control characters. Stored as a `Secret` type whose `String`, `GoString`, `Format`, and `MarshalJSON` all print `[REDACTED]`. |
| `UNIFI_SITE_ID` | no | UUID. Selects one site. When unset, the baseline covers every site, and single-site commands fail with the list of site IDs and names. |
| `UNIFI_CA_FILE` | no | PEM file with at least one certificate. When set, it becomes the only trust root (Section 7). |
| `UNIFI_TLS_SERVER_NAME` | no | A DNS name: no IP literal, wildcard, port, or trailing dot. Valid only together with `UNIFI_CA_FILE`; otherwise `config_invalid`. It sets `tls.Config.ServerName` while the TCP connection still dials the host in `UNIFI_CONSOLE_URL`, for example an IP. Use it only when the trusted certificate carries this name as a SAN (Section 7). |

Loading rules:

1. The env file path is `--env-file`, default `./.env`. The loader never
   searches parent directories. A missing default file is allowed. A missing
   explicit file is an error.
2. Read the file with `godotenv.Read(path)`. It returns a map and does not
   modify the process environment. Never call `Load`/`Overload`, and never
   source the file in a shell.
3. A process environment variable that is set and nonempty overrides the file
   value.
4. Do not rely on interpolation. Source inspection of `v1.5.1` `parser.go`
   (`expandVariables`) shows that unquoted and double-quoted values expand
   `$NAME` and `${NAME}`, where `NAME` matches `[A-Z0-9_]+`, only from keys
   parsed earlier in the same file. It does not read the process
   environment, and single-quoted values are literal. AC-16 pins this
   behavior for `v1.5.1` only. Other branches or releases are not assumed to
   behave the same. `.env.example` tells users to single-quote every value.
5. Warn without failing when the file mode allows group or world access
   (`mode & 0o077 != 0`).
6. Report validation errors by variable name only, never by value.
7. Parse failures are secret-safe. godotenv `v1.5.1` `parser.go` formats the
   offending raw text into its error (`unterminated quoted value %s`), so the
   loader never surfaces, wraps, logs, or prints the godotenv error text.
   - It returns `config_invalid` with only a fixed message,
     `env file <path>: parse error`. It has no `Unwrap`.
   - The loader does not compute line numbers or excerpts.

## 7. Transport contract

URL and request construction:

- Build the request URL as `origin + "/proxy/network/integration" +
  expandedPath`.
- Escape path parameters with `url.PathEscape`. Validate UUID path and query
  parameters, and the `int32` `portIdx`, on the client before any I/O.
- Encode query parameters with `url.Values.Encode`, which sorts keys.
  Reject unknown query names and missing required ones before any I/O.
  Enforce `limit` within the operation's declared minimum and maximum, and
  `offset >= 0`.
- Send `filter` as an opaque string on all 23 operations, including
  `getDeviceTagPage`. The catalog records that operation's declared `$ref` as
  a schema quirk. Building filter expressions is left to the caller.
- Headers: `X-API-Key`, `Accept: application/json`, and a fixed nonidentifying
  `User-Agent` such as `network_unifi-go`. Send
  `Content-Type: application/json` only when a body is present.
- For the 22 body operations, require a syntactically valid JSON body. For all
  other operations, reject any body.

Security:

- TLS 1.2 is the minimum. Hostname verification is always on. The code never
  sets `InsecureSkipVerify`, and no flag disables verification.
- Without `UNIFI_CA_FILE`, use the system roots. With it, `RootCAs` contains
  only that file's certificates. A self-signed leaf placed in the file is a
  valid root.
- Hostname verification uses the dial host, or `UNIFI_TLS_SERVER_NAME` when
  set (Section 6). Go ignores the certificate Common Name for hostname
  checks, so a certificate with no usable SAN fails closed.
- This design has no certificate pinning, no `VerifyPeerCertificate` or
  `VerifyConnection` override, and no verification bypass.
- Whether the console certificate carries any SAN the user can trust is a
  first-live-read unknown (Section 16).
- The transport sets `Proxy` to `nil`, so the API key is never sent through
  an environment proxy.
- Single-hop transport. Every request is one `http.Transport.RoundTrip`
  call; there is no `http.Client`, redirect parser, or `CheckRedirect` on
  this path. This matters because the round-3 review of the installed
  go1.27.4 `net/http/client.go` found that `Client` parses `Location` before
  it calls `CheckRedirect`, and on a parse failure it discards the response
  and returns an error that embeds the raw header.
- Never follow redirects. On any 3xx the runtime:
  1. keeps the original status;
  2. closes the response body;
  3. classifies `Location` by parsing it with `url.Parse` and resolving it
     against the request URL with `URL.ResolveReference`. The result is one
     of `location_absent`, `same_origin` (same scheme, host, and port),
     `other_origin`, or `invalid_location` (parse failure);
  4. returns `redirect_refused` with only the status and that
     classification.
- The `Location` text, any parse error text, the host, and the path are
  never recorded, retained, or emitted in error fields, logs, stdout, or
  snapshots. Refusing redirects is required because Go's redirect policy
  strips only `Authorization`, `WWW-Authenticate`, and `Cookie` on
  cross-domain redirects, so a custom `X-API-Key` header would be forwarded.

Limits and timing:

- The overall request context deadline is 30 s by default, set by
  `--timeout`. It covers the round trip and the body read. Within it, the
  `http.Transport` sets a dial timeout of 10 s (`DialContext`), a TLS
  handshake timeout of 10 s, and a response header timeout of 20 s. There is
  no `http.Client.Timeout`.
- Read success bodies through `io.LimitReader(limit+1)`. The default limit is
  16 MiB, set by `--max-response-bytes`. Exceeding it returns
  `response_too_large` and discards the body.
- Read at most 64 KiB of an error body. It stays in memory only, outside
  every diagnostic (see Errors below).
- Rate limiting uses a client-side token bucket, default 5 requests per
  second with burst 5. Requests run sequentially.

Retries:

- GET only. Retry at most twice on `429` or `503`, honoring a `Retry-After`
  of up to 30 s (default backoff 1 s, then 2 s), and on connection errors
  that occur before any response bytes arrive.
- Production clients never send POST, PUT, PATCH, or DELETE (Section 9). The
  test-only dispatch path never retries.

Success handling:

- Any 2xx counts as HTTP success. A 2xx that differs from the operation's
  declared success status is returned as success with a `StatusDeviation`
  note. The same response classifier serves production GETs and the
  test-only non-GET path.
- For the ten bodyless-200 operations, `200` or `204` with an empty body is
  success. Generic `204` support stays even though this archive declares
  none.
- When an operation declares a JSON success body, `204` or an empty body is
  an `unexpected_empty_body` error.
- Do not decode JSON unless `Content-Type` is `application/json` (parameters
  allowed). Otherwise return a `decode` error with only the fixed
  classification `non_json`, or `content_type_absent` when the header is
  missing. The media type, its tokens, and its parameters never appear in
  any error, log, stdout, or metadata. The body stays in memory under the
  existing rule.

Errors are a single `*unifi.Error` type with a `Kind`:

`config_invalid`, `unknown_operation`, `invalid_parameter`,
`missing_required_parameter`, `write_not_permitted`, `redirect_refused`,
`tls`, `timeout`, `network`, `response_too_large`, `api_status`,
`unexpected_empty_body`, `decode`, `paging_inconsistent`, `rate_limited`.

Diagnostics never carry server-controlled free text. Diagnostics here means
`Error()`, `String`, `Format`, `MarshalJSON`, logs, and CLI stderr.

- `api_status` diagnostics contain only:
  - the HTTP status, operation ID, method, and path template;
  - the `Error Message` `code` and `statusName`, each only if it matches
    `^[A-Za-z0-9._-]{1,128}$`;
  - `requestId`, only if it is a UUID;
  - `timestamp`, only if it is RFC 3339.
- `message`, `requestPath`, and every other body byte are excluded.
- The bounded error body (at most 64 KiB) and successful response bodies stay
  in memory for SDK callers. Error bodies are reachable only through an
  explicit accessor such as `(*Error).RawBody()`.
- Defense in depth: a final scrubber replaces the configured `UNIFI_API_KEY`
  value, raw and URL-encoded, with `[REDACTED]`. It runs on every diagnostic
  string and also on `unifi get` stdout and snapshot serialization.
- Diagnostics never include header values or request bodies. Redirect and
  content problems appear only as the fixed classifications above.
- External serialization of in-memory types follows the same rule.
  `RawResponse` and `*Error` implement `String`, `Format`, and `MarshalJSON`
  using only the safe fields and classifications; raw headers and bodies are
  reachable only through explicit accessors.
- Debug logs record the operation ID, method, path template, status,
  duration, and page offset.

## 8. Operation catalog contract

`internal/catalog-gen` reads the pinned archive. It fails unless the SHA-256
equals the constant above, `openapi` is `3.1.0`, `servers` is exactly
`[{"url":"/integration"}]`, every path starts with `/v1/`, and every
`operationId` is present and unique. It then emits `catalog/operations_gen.go`
with these properties:

- A `Code generated ... DO NOT EDIT.` header that includes the spec SHA-256
  and version.
- Entries sorted by `operationId` and formatted with `go/format`. Output is
  byte-identical across runs and machines.
- Constants `SpecSHA256`, `SpecVersion = "11.0.104"`, and an `ID` constant
  for each operation.

Each entry is exported as `catalog.Operation`:

| Field | Content |
| --- | --- |
| `ID`, `Method`, `PathTemplate`, `Tag` | From the operation, its key, its path, and its first tag |
| `PathParams` | Ordered by placeholder position in `PathTemplate`, not by the archive's `parameters` arrays, which list path parameters in a different order for 31 of the 73 operations. For example, `executePortAction` declares `portIdx, siteId, deviceId`, and the catalog orders them `siteId, deviceId, portIdx`. Each has a name and a kind (`uuid` or `int32`). The set must equal the declared path parameters. |
| `QueryParams` | Name, `Required`, kind (`uuid`, `int32`, `bool`, or `string`), default, minimum, maximum, and `DeclaredSchema` for quirks such as `getDeviceTagPage.filter` |
| `Body` | `nil`, or the media type (`application/json`), `Required`, and the schema name |
| `SuccessStatus`, `SuccessBody`, `ResponseSchema` | For example `201` / `true` / `Network details`, or `200` / `false` / `""` |
| `Paging` | `nil`, or `DefaultLimit`, `MaxLimit`, and `Filterable` |
| `Write` | `true` for every method other than GET. Production clients refuse these operations (Section 9). |

The generated file is tracked. Regenerating it is offline and never touches
the network.

## 9. SDK surface

The following signatures describe the contract and are not implementation
code:

```go
func LoadConfig(envFile string, environ []string) (Config, error)
func New(cfg Config, opts ...Option) (*Client, error)
func (c *Client) Call(ctx context.Context, id string, in CallInput) (*RawResponse, error) // GET only
func (c *Client) Pages(ctx context.Context, id string, in CallInput, limit int) iter.Seq2[RawPage, error]
func (c *Client) Info(ctx context.Context) (inventory.AppInfo, error)
// plus typed inventory adapters, for example:
func (c *Client) Networks(ctx context.Context, siteID string) ([]inventory.Network, error)
```

- `CallInput` holds the path parameters, query values, and an optional
  `json.RawMessage` body. `RawResponse` holds the status, an allowlisted
  subset of headers (`Content-Type`, `Retry-After`, `X-Request-Id` if
  present), the bounded body bytes in memory, and any deviations.
- Request construction is one unexported, I/O-free function that builds the
  `*http.Request` for any of the 73 operations: URL, query, headers, and
  body.
- GET-only send guard: the production send path checks
  `req.Method == http.MethodGet` unconditionally before dialing. For the 32
  non-GET operations, `Call` validates its input, then fails with
  `write_not_permitted` with zero network I/O. This holds regardless of
  configuration, reported version, or options. No exported option,
  environment variable, build tag, or CLI flag enables non-GET sending.
- Test-only dispatch: wire coverage of the non-GET operations is code that
  exists only in `_test.go` files of package `unifi`. It sends requests built
  by the production constructor to the `httptest` mock with the mock's own
  client. Because Go compiles `_test.go` files only for `go test`, no shipped
  library or binary contains this path.
- Live apply design is out of scope until the baseline exists and the user
  has a plan (Section 2).
- Typed adapters cover these 30 GET operations: `getInfo`,
  `getSiteOverviewPage`, `getNetworksOverviewPage`, `getNetworkDetails`,
  `getNetworkReferences`, `getWansOverviewPage`,
  `getAdoptedDeviceOverviewPage`, `getAdoptedDeviceDetails`,
  `getAdoptedDeviceLatestStatistics`, `getPendingDevicePage`,
  `getConnectedClientOverviewPage`, `getWifiBroadcastPage`,
  `getWifiBroadcastDetails`, `getFirewallZones`, `getFirewallPolicies`,
  `getFirewallPolicyOrdering`, `getAclRulePage`, `getAclRuleOrdering`,
  `getDnsPolicyPage`, `getTrafficMatchingLists`, `getSwitchStackPage`,
  `getSwitchStack`, `getMcLagDomainPage`, `getMcLagDomain`, `getLagPage`,
  `getLag`, `getVpnServerPage`, `getSiteToSiteVpnTunnelPage`,
  `getRadiusProfileOverviewPage`, and `getDeviceTagPage`. All other GET
  operations go through `Call`.

Decoding rules for typed adapters, applied across versions:

- Use `encoding/json` without `DisallowUnknownFields`. Each entity keeps its
  original object as `json.RawMessage` in memory only, for SDK fidelity.
  Raw objects are never written to a snapshot, a log, or any other file
  (Section 13.1).
- Decode each discriminated schema (for example `Network details.management`,
  `Client overview.type`, `Network IPv6 Configuration.interfaceType`,
  `Wifi network reference.type`, `LAG details.type`, and IPv4 DHCP `mode`)
  into a union struct. The struct holds the discriminator string, typed
  pointers for the known variants, and the raw JSON. An unknown
  discriminator value decodes to an `Unknown` variant and produces a warning,
  not an error.
- Unknown enum strings are kept as strings. Fields whose declared type
  conflicts with their enum, such as PoE `type`, are decoded leniently from a
  JSON number or string.
- A missing required field becomes a `SchemaDeviation` warning on that
  entity. It is never fatal.
- Each adapter defines an explicit allowlisted projection. Only the
  projection may be persisted, so a field added in a newer console version is
  dropped by default.
- The Wi-Fi security projection keeps:
  - `type`;
  - the variant's non-secret scalars (`encryption`, `pmfMode`,
    `fastRoamingEnabled`, `wpa3FastRoamingEnabled`,
    `groupRekeyIntervalSeconds`, `securityMode`, `coaEnabled`);
  - `saeConfiguration` as presence only;
  - `radiusConfiguration.profileId` only when it is a UUID (the base schema
    types `radiusConfiguration` as `{}`);
  - `passphrase` as `{"redacted": true, "present": <bool>}`;
  - each `presharedKeys[]` entry as its `network` reference plus the same
    redacted `passphrase` marker.
- The addressing projection persists one record per configured prefix of a
  network, using Go `net/netip`:
  - IPv4 primary: from `ipv4Configuration.hostIpAddress` and `prefixLength`,
    for `GATEWAY` and `SWITCH` networks.
  - IPv4 additional: each `ipv4Configuration.additionalHostIpSubnets[i]`.
  - IPv6 `STATIC` primary: from `ipv6Configuration.hostIpAddress` and
    `prefixLength`.
  - IPv6 additional: each `ipv6Configuration.additionalHostIpSubnets[i]`.
- Each addressing record has these fields:
  - `family` (`ipv4` or `ipv6`) and `role` (`primary` or `additional`);
  - `prefix`, the canonical masked CIDR (`netip.Prefix.Masked()`);
  - `hostAddress`, the original configured host address when the source
    carries one, such as `10.0.1.1` from `10.0.1.1/24`;
  - `source`, the operation ID (`getNetworkDetails`) and JSON pointer, such
    as `/ipv4Configuration/additionalHostIpSubnets/2`;
  - `evidence: "configured"`.
- A value that does not parse persists only
  `{"invalid": "<reason>", "source": <operation ID and JSON pointer>}` and a
  `SchemaDeviation`. The reason
  is one of `not_cidr`, `family_mismatch`, or `prefix_length_out_of_range`.
  The original string stays in memory only, because the archive types
  `additionalHostIpSubnets` items as unrestricted strings.
- `configured` evidence means the controller holds this interface or gateway
  address. It never means the gateway is live, reachable, or serving.
  Device state and statistics are the only live evidence and stay in their
  own sections.
- For `PREFIX_DELEGATION`, the primary IPv6 prefix is
  `{"prefix": "unknown", "evidence": "unknown", "wanId": "<prefixDelegationWanInterfaceId>"}`.
  It stays unknown unless an operation result explicitly reports the
  delegated prefix, and none does in 11.0.104.
- `UNMANAGED` networks have no addressing records.
- Overlap observations (Section 13.3) compare every pair of masked prefixes
  in the same family and site, primary and additional, with
  `netip.Prefix.Overlaps`. Each observation keeps both records' sources.

## 10. Pagination

Input rules, all checked before any I/O:

- `Pages` accepts only the 23 operations with catalog `Paging`. Anything else
  is `invalid_parameter`.
- The `limit` argument:
  - `0` selects the operation's documented default: 25, or 100 for
    `getVouchers`.
  - A negative value, or a value above the operation's maximum (200, or 1000
    for `getVouchers`), is `invalid_parameter`.
- `CallInput.Query` must not contain `offset` or `limit`; either is a
  conflict and returns `invalid_parameter`. `Pages` always starts at
  `offset=0` and sends the resolved `limit` on every request.
- A single `Call` sends `offset` and `limit` from `CallInput.Query` exactly
  as given after bounds validation. The archive's `limit` minimum of 0 is
  allowed there.

Traversal rules. Each response must decode to the envelope
`{offset, limit, count, totalCount, data}`; all five fields are required in
the archive.

1. Validate every page. The response `offset` must equal the requested
   offset. `count` must equal `len(data)`. `count` must be at most the
   requested `limit`. `totalCount` must be at least 0. Any violation returns
   the collected items with `paging_inconsistent`.
2. Compute `next = offset + count` in `int64`. If `next` exceeds the `int32`
   maximum of the `offset` parameter, return `paging_inconsistent`
   (overflow).
3. Continue while `count > 0` and `next` is below the latest `totalCount`.
   A short page, where `count` is less than the requested `limit`, does not
   end the traversal. This handles servers that cap `limit` below the
   request.
4. Positive progress is required. If `count == 0` while `next` is below
   `totalCount`, return the collected items with `paging_inconsistent`
   (`no_progress`).
5. A fixed request budget, independent of page size, bounds every traversal
   to 1,000 page requests. Exhausting it returns the collected items with
   `paging_inconsistent` (`budget_exhausted`). The bound covers, for example,
   1,000 items at a server cap of 1 per page and 25,000 items at 25 per
   page. The SDK option `WithMaxPageRequests(n)` can raise or lower it; the
   CLI has no flag for it.
6. If the first page is empty with `totalCount == 0`, return an empty result.
   This is `ok`, not `unavailable`.
7. If `totalCount` changes between pages, add a `total_changed` warning. If
   a stable key (Section 13.1) repeats, drop the duplicate and add a
   `duplicate_id` warning.

Non-GET operations are never paged.

## 11. CLI

The binary is `unifi`. Every live command is read-only, and in this phase the
CLI has no write path.

| Command | Network | Behavior |
| --- | --- | --- |
| `unifi catalog [--json]` | no | Lists the 73 operations with their metadata |
| `unifi config check` | no | Validates configuration and prints redacted values |
| `unifi info` | GET | Calls `getInfo` and checks the version |
| `unifi sites` | GET | Lists site IDs and names |
| `unifi get <operationId> [--path k=v] [--query k=v] [--all-pages]` | GET | Prints allowlisted projections only, never raw bodies. Refuses non-GET operations and `getVouchers`/`getVoucher`. It prints the Section 9 projection when the operation's response schema, or its page item schema, has the identical schema name as one with a defined projection. That covers the 30 typed baseline operations, the three reference lists, and `getFirewallZone`, `getFirewallPolicy`, `getDnsPolicy`, and `getTrafficMatchingList`. For the remaining GETs (`getAclRule`, whose schema is `ACL rule` rather than the page item's `ACL ruleObject`, and `getConnectedClientDetails`), it falls back to status and metadata only: HTTP status, operation ID, a content classification (`json`, `non_json`, or `empty`), body byte count, and for pages `offset`/`limit`/`count`/`totalCount`. Never writes files. |
| `unifi baseline [--site <uuid>] [--out <path>] [--reference-data]` | GET | Writes a snapshot (Section 13) |
| `unifi topology --from <snapshot> [--json]` | no | Prints relationships and the readiness report from a snapshot file |

Global flags: `--env-file`, `--timeout`, `--max-response-bytes`, and `--rps`.
Exit codes: `0` success, `1` runtime or API error, `2` usage or configuration
error, `3` baseline completed with unavailable or partial sections.

## 12. API version check

`getInfo.applicationVersion` is compared with `catalog.SpecVersion`
(`11.0.104`). This assumes the archive's `info.version` matches the Network
application version that served it. The first approved live read confirms
that assumption.

- Exact match gives `versionMatch: "exact"`.
- Same major version, different minor or patch, gives `"compatible_unverified"`.
  Reads continue with a warning.
- A different major version gives `"mismatch"`. Reads continue, and the
  snapshot records the result.
- For planning, any value other than `"exact"` makes the snapshot
  `not_ready` (Section 14, rule N2). That holds until a later reviewed
  specification pins an archive matching the console's `applicationVersion`,
  or the user records an explicit decision (Section 14).
- The version result never authorizes a write. Production clients are
  GET-only (Section 9).

## 13. Read-only baseline

The baseline runs these GETs in order. `getInfo` and `getSiteOverviewPage`
run first. The rest repeat for each selected site, and every list is fully
paged.

1. `getInfo`, `getSiteOverviewPage`, `getPendingDevicePage`. The pending
   device list is global. It is persisted once, in the top-level
   `pendingDevices` section keyed by normalized MAC, never copied under a
   site.
   - Each item keeps `adoptionTargetSiteIds` only as explicit target
     associations.
   - An empty list means `unassigned`, and no site is inferred or
     fabricated.
   - A target ID absent from `siteInventory` (Section 13.1) is a dangling
     join.
2. `getNetworksOverviewPage`, then `getNetworkDetails` and
   `getNetworkReferences` for each network.
3. `getWansOverviewPage`.
4. `getAdoptedDeviceOverviewPage`, then `getAdoptedDeviceDetails` and
   `getAdoptedDeviceLatestStatistics` for each device.
5. `getConnectedClientOverviewPage`. This is a point-in-time list.
6. `getWifiBroadcastPage`, then `getWifiBroadcastDetails` for each broadcast,
   with passphrases redacted.
7. `getFirewallZones` and `getFirewallPolicies`. Then
   `getFirewallPolicyOrdering` runs once for each distinct
   (`source.zoneId`, `destination.zoneId`) pair found in the policies. Both
   query parameters are always sent.
8. `getAclRulePage` and `getAclRuleOrdering`.
9. `getDnsPolicyPage` and `getTrafficMatchingLists`.
10. `getSwitchStackPage`, `getMcLagDomainPage`, and `getLagPage`, then
    `getSwitchStack`, `getMcLagDomain`, and `getLag` for each item.
11. `getVpnServerPage`, `getSiteToSiteVpnTunnelPage`,
    `getRadiusProfileOverviewPage`, and `getDeviceTagPage`.
12. Only with `--reference-data`: `getDpiApplicationCategories`,
    `getDpiApplications`, and `getCountries`. These are paged through `Pages`
    with the same rules as every other list (Section 10). They are persisted
    only as the allowlisted projections `DPI category {id, name}`,
    `DPI application {id, name}`, and `Country Definition {code, name}`.
    Without the option, these sections are recorded as `skipped` with reason
    `option_off`.

The baseline never calls `getVouchers`, `getVoucher`, or any non-GET
operation. The mock enforces this.

### 13.1 Snapshot format

- One JSON document with `schema: "unifi-baseline/v1"`, `generatedAt`, tool
  version, `catalog.SpecSHA256`, the console origin, `applicationVersion`,
  `versionMatch`, `siteInventory`, `siteScope`, the top-level
  `pendingDevices` section, and `sites[]`.
- `siteInventory` is the complete `getSiteOverviewPage` result (`id`,
  `name`, `internalReference`, plus a section `status`). It is persisted
  regardless of `--site` or `UNIFI_SITE_ID`.
- `siteScope` is `{mode: "all" | "explicit", requestedSiteIds: [...]}`. It
  records the requested ID even when that site is absent from the inventory.
- `sites[]` holds resource sections only for requested sites that exist in
  `siteInventory`, or for every inventory site when `mode` is `all`.
- If a requested site is absent, the baseline still writes the snapshot with
  the inventory and scope and no site sections, and it exits `3`.
- Each site has one section per resource family. Every section has
  `status: ok | partial | unavailable | skipped`, `count`, the source
  operation IDs, `items` sorted by stable key, and `warnings`.
- `items` hold only the allowlisted projections from Section 9, never raw
  replies. Unknown fields are never persisted by value. Only their JSON
  pointer paths are listed under `unknownFields`, so drift stays visible
  without leaking new credential-bearing fields into a shared snapshot.
- Empty and unavailable are distinct. Empty is `status: ok`, `count: 0`.
  Unavailable means the request failed, and the section records the error
  kind and HTTP status. `skipped` records why the section was not attempted,
  such as an option that was off.
- Every section item has a stable key from the table below. Names are never
  keys. Items sort by key. Key validation is separate from join validation:
  ordered member IDs inside ordering sections are join IDs (Section 14), not
  keys.

| Section | Stable key | Valid when |
| --- | --- | --- |
| Sites, networks, WANs, devices, clients, Wi-Fi broadcasts, firewall zones, firewall policies, ACL rules, DNS policies, traffic matching lists, LAGs, switch stacks, MC-LAG domains, VPN servers, site-to-site tunnels, RADIUS profiles, device tags | API `id` | UUID, unique within the section |
| Firewall policy ordering | (`sourceFirewallZoneId`, `destinationFirewallZoneId`), the request's query pair | Both UUIDs, pair unique within the site |
| ACL rule ordering | Site ID (singleton) | Exactly one item per site |
| Device latest statistics | The request path `deviceId` of `getAdoptedDeviceLatestStatistics`. The response (`Latest statistics for a device`) has no `id`. | UUID, unique. Resolving to a listed device is a join check. |
| Pending devices (top-level `pendingDevices` section, not per site) | Normalized MAC: lowercase, colon-separated, 6 octets | Valid 48-bit MAC, unique |
| Network references | (`networkId`, `resourceType`), with `networkId` taken from the request path | UUID plus a declared enum value, pair unique |
| Switch stack units (nested in switch stacks) | (parent stack `id`, `units[].id`). The unit's wire field is `IntegrationSwitchStackUnitDto.id` (`int32`). | UUID plus `int32`, pair unique. A stack LAG member's `unitId` (`IntegrationSwitchStackLagMemberDto`) is a separate join to a unit `id` in the same stack, never a key. A dangling one is a join failure. |
| DPI categories, DPI applications | API `id` | `int32`, unique within the section |
| Countries | `code` | Nonempty string, unique |

- Device statistics and client lists are marked `volatile: true`.
- Files are written with mode `0600` inside a `0700` directory. The default
  path is `private/baseline/<UTC timestamp>.json`, and `/private/` is
  ignored. Two runs against an unchanged mock must produce identical output
  apart from `generatedAt`.

### 13.2 What the baseline can establish

| Area | Established from the archive's schemas | Not available from this API |
| --- | --- | --- |
| Sites | `id`, `name`, legacy `internalReference` | Site-wide settings, including the site mDNS default |
| VLANs and networks | `id`, `name`, `vlanId`, `enabled`, `default`, `management` variant (`GATEWAY`, `SWITCH`, `UNMANAGED`), `metadata.origin` | — |
| IPv4 | Gateway and switch variants: `hostIpAddress`/`prefixLength` (configured interface address and subnet; not live gateway status), `additionalHostIpSubnets`, `autoScaleEnabled`. Primary and additional prefixes are persisted as addressing records (Section 9). DHCP `SERVER` gives range, lease, DNS/gateway overrides, and options. DHCP `RELAY` gives `dhcpServerIpAddresses`. Absent DHCP configuration is recorded as absent; external DHCP may still serve that network. `Network DHCP Guarding` trusted servers. `UNMANAGED` has no IP fields. | Leases and reservations |
| IPv6 | `interfaceType` `STATIC` (host IP and prefix) or `PREFIX_DELEGATION` (WAN UUID), `additionalHostIpSubnets` (up to 4), client address assignment (SLAAC/DHCPv6 range and lease), router advertisement, DNS overrides. Persisted as addressing records (Section 9). | Delegated prefix actually received. It stays `unknown` unless a result explicitly reports it. |
| DNS | `DNS policy` records and forward domains, DHCP and IPv6 DNS overrides | WAN or upstream resolvers |
| mDNS | Each gateway network's `mdnsForwardingEnabled` | Site default. A null value in create/update inherits it, and this API cannot read it. |
| Wi-Fi | Broadcast type, `network` reference, security type (passphrase redacted), `broadcastingDeviceFilter` (null means all AP-capable devices), and other settings | Which SSID or BSSID each client uses |
| WAN | WAN `id`, `name` | Addressing, ISP, physical port, and DNS |
| Devices | Identity, model, state, firmware, features, port `idx`/state/connector/speed/PoE, radios, uplink device UUID, latest stats | Port VLAN or profile assignment, and the peer port on the uplink |
| Clients | Type, `id`, `name`, IP, MAC (wired/wireless), `uplinkDeviceId`, access type | Network UUID, SSID, and port index |
| Switching | LAG members (`deviceId` + `portIdxs`), switch stack units and LAG members (`unitId`, `unitMacAddress`, `portIdxs`), MC-LAG peers and `linkPortIdxs` | LLDP or other discovered neighbors |
| Security | Firewall zones and their `networkIds`, policies, the ordering for each zone pair, ACL rules and ordering, traffic matching lists | — |
| References | `getNetworkReferences` per-type counts (`CLIENT`, `DEVICE`, `STATIC_ROUTE`, `OSPF_ROUTE`, `NEXT_AI`, `WIFI`, `NAT_RULE`, `SD_WAN`). `references[].referenceId` is optional and appears only for resources with an API model. | Static routes, NAT, and SD-WAN contents |
| VPN, RADIUS, tags | VPN server and site-to-site tunnel overviews, RADIUS profile identities, device tags and their `deviceIds` | — |

### 13.3 Relationships

Each relationship records its `layer` (`logical` or `physical`), its `basis`,
both endpoints, and its provenance (operation ID and JSON pointer).

| Basis | Meaning | Examples |
| --- | --- | --- |
| `formal` | The API states the relationship with an explicit UUID or index that resolves within the site. | Network to zone (`zoneId`), zone to networks (`networkIds`), Wi-Fi to network (`SPECIFIC.networkId`), switch-managed network to device (`deviceId`), IPv6 PD to WAN (`prefixDelegationWanInterfaceId`), firewall policy to zones (`source.zoneId`, `destination.zoneId`), tag to devices (`deviceIds`), network references with `referenceId`. Physical layer: device to its uplink device (`uplink.deviceId`), wired or wireless client to `uplinkDeviceId`, LAG members (`deviceId` + `portIdxs`), MC-LAG peer `deviceId` + `linkPortIdxs`. |
| `advisory` | Configured scope or aggregate data that does not prove an actual link. | Wi-Fi `broadcastingDeviceFilter` (eligible APs, and null means all APs), Wi-Fi `NATIVE` network reference (no UUID), network reference counts without `referenceId`, switch stack members identified only by `unitId`/`unitMacAddress` |
| `unknown` | A link that is expected but not represented. Stored as an explicit gap. | Port-to-port peer behind `uplink.deviceId`; a device with no uplink; client-to-SSID or client-to-network membership; WAN physical attachment |

Rules:

- No relationship may be created from IP address, subnet, MAC, OUI, or VLAN
  ID alone. Version 1 has no `inferred` basis. A future inference rule needs
  its own specification and must cite only represented facts.
- A UUID that does not resolve within the site produces a `dangling` warning
  and an `unknown` relationship.
- Duplicate VLAN IDs and overlapping prefixes are reported as observations,
  not relationships. Overlap checks cover primary and additional prefixes of
  both families. Each observation cites both addressing records' sources.

## 14. Readiness to plan a new network

`unifi topology --from <snapshot>` evaluates readiness offline. Every
snapshot gets exactly one state. Anything the evaluator cannot classify,
including a decode failure of the snapshot itself, gives `not_ready`. The
report lists every rule that holds, not only the first, with evidence:
section, entity key, and JSON pointer.

Core sections, for each selected site:

- the site inventory (`siteInventory`, evaluated once per snapshot, not per
  site);
- networks, with details for every listed network;
- WANs;
- devices, with details for every listed device;
- Wi-Fi broadcasts, with details for every listed broadcast;
- firewall zones;
- firewall policies;
- firewall policy ordering, for every pair required by Section 13 step 7;
- ACL rules;
- ACL rule ordering;
- DNS policies.

All other sections are non-core. Reference-data sections (DPI categories,
DPI applications, countries) are evaluated as non-core only when
`--reference-data` was set. When they are `skipped` with reason `option_off`,
readiness ignores them entirely.

The top-level `pendingDevices` section is global and non-core. It is
evaluated exactly once per snapshot under G1 and G2, independent of site
selection. Its target associations are checked offline against
`siteInventory`, which is complete regardless of `siteScope`. A target in a
known but unselected site is therefore valid. The site inventory itself is
also evaluated once per snapshot, under N3 and N5.

Core join IDs. Each must be a UUID and must resolve to a listed item in the
same site:

- network `zoneId`;
- firewall zone `networkIds`;
- Wi-Fi `SPECIFIC.networkId`;
- switch-managed network `deviceId`;
- IPv6 `prefixDelegationWanInterfaceId`;
- firewall policy `source.zoneId` and `destination.zoneId`;
- every member of `orderedFirewallPolicyIds.beforeSystemDefined` and
  `orderedFirewallPolicyIds.afterSystemDefined`, which must be a listed
  firewall policy;
- every member of `orderedAclRuleIds`, which must be a listed ACL rule;
- device `uplink.deviceId`.

`not_ready` applies when any of these rules holds:

| Rule | Condition |
| --- | --- |
| N1 | The snapshot `schema` is not `unifi-baseline/v1`, or its spec SHA-256 differs from `catalog.SpecSHA256`. |
| N2 | `versionMatch` is not `exact`, and there is no user decision record for exactly the snapshot's `applicationVersion`. |
| N3 | `siteInventory` is missing, not `ok`, or empty, or a `siteScope.requestedSiteIds` entry is absent from `siteInventory`. Evaluated offline from these two snapshot fields, never from `sites[]`. |
| N4 | A core section is missing, `partial`, `unavailable`, or `skipped`. |
| N5 | A core section item has a missing or malformed stable key under the Section 13.1 table, or a key that repeats within its section. A core `duplicate_id` paging warning counts. Ordering sections are checked by their pair or singleton key, not by `id`. |
| N6 | A core join ID is present but malformed, or does not resolve within the site. This includes ordered member UUIDs. Absent optional fields, such as a missing `uplink`, are `unknown` relationships, not dangling ones. |
| N7 | A core entity decodes to an `Unknown` variant or carries a `SchemaDeviation`. |

`ready_with_gaps` applies when no N rule holds and any of these rules holds:

| Rule | Condition |
| --- | --- |
| G1 | An evaluated non-core section is missing, `partial`, `unavailable`, or `skipped`. Reference data skipped as `option_off` is not evaluated. |
| G2 | An evaluated non-core section item has a missing, malformed, or duplicate stable key under the Section 13.1 table, a dangling or malformed join UUID, an `Unknown` variant, or a `SchemaDeviation`. |
| G3 | Any section has a `total_changed` paging warning. |
| G4 | N2 was waived by a user decision record. |

`ready` applies only when no N rule and no G rule holds.

User decision record for N2: the user runs
`unifi topology --from <snapshot> --accept-version <applicationVersion> --decision-note <text>`.

- Both flags are required together.
- The version must equal the snapshot's `applicationVersion` exactly.
- The report records the accepted version, the note, the snapshot's
  SHA-256, and the evaluation time.
- Agents never pass these flags without the user's explicit decision.

The report always lists the inherent unknowns from Section 13.2 so the user
can supply them by hand, for example ISP and WAN addressing, port
assignments, the site mDNS default, and physical cabling.

The snapshot is the current state only. The intended topology is a separate
document written later with the user. It is not an input to this tool in
this phase. Any live change, and any live write path in the SDK or CLI,
needs a later reviewed specification, written after the baseline and the
user's plan exist. It also needs the user's explicit approval of a named
change set that lists operation IDs, target IDs, request bodies, and
expected results.

## 15. Testing and acceptance criteria

All tests run offline with `go test ./...` against loopback `httptest`
servers. No test reads the real `.env` or contacts a console.

| ID | Criterion |
| --- | --- |
| AC-01 | A test hashes the pinned archive and requires `a2056d4d6f30f7512dd434c2f6a2a7e3e6a59ac3611a2dc950ddeab5d933fcda`. `git diff --exit-code -- docs/unifi-network-api/` stays clean. |
| AC-02 | A separate parser in the test, using `map[string]any` and not the generator code, derives the set of (`operationId`, method, path) triples. It must equal the catalog exactly, with counts 73 / 44 / 41 GET / 12 POST / 9 PUT / 1 PATCH / 10 DELETE. |
| AC-03 | For each operation, the catalog metadata equals the source: the path parameter set and kinds equal the declared `in: path` parameters; path parameter order equals placeholder order in the path template, not declaration order (a test asserts `executePortAction` orders `siteId`, `deviceId`, `portIdx`, while the archive declares `portIdx, siteId, deviceId`); query names, requiredness, defaults, and bounds (25/200, or 100/1000 for `getVouchers`); body requiredness and media type (22 required JSON bodies); success status (65×200, 8×201); success body presence (10 bodyless); paging (23 operations); filterability (23 operations); and the `getDeviceTagPage.filter` quirk. |
| AC-04 | Running the generator twice gives byte-identical output, and running it on the committed tree leaves `git diff --exit-code` clean. |
| AC-05 | A table test sends all 73 operations to the mock. The 41 GETs go through the production client. The 32 non-GET operations go through the test-only dispatch path in `_test.go` files, using requests built by the production constructor. The mock asserts the method, the exact escaped path `/proxy/network/integration/v1/...`, the exact query, the `X-API-Key` value, `Accept`, and `Content-Type` only when a body is present. It replies with the declared status and a fixture body. Non-GET operations are covered only by this mock test. |
| AC-06 | A request missing `sourceFirewallZoneId` or `destinationFirewallZoneId` on either firewall-ordering operation, or missing `filter` on `deleteVouchers`, fails with `missing_required_parameter`. The mock sees zero requests. |
| AC-07 | Bodyless operations accept `200` or `204` with an empty body. A body-declaring GET that receives `204` returns `unexpected_empty_body`. A `create*` operation that receives `200` succeeds with a `StatusDeviation` note. |
| AC-08 | Each redirect case asserts four things: `redirect_refused` carries the original status, the class is fixed, the transport makes exactly one `RoundTrip` while any redirect target records zero requests, and no sentinel leaks (AC-14).<br>• A `302` whose `Location` is a valid cross-origin URL to a second server returns `other_origin`. The URL carries a printable sentinel.<br>• A `302` with a wire-valid but unparsable `Location`, such as an invalid percent escape `%zz` with its own printable sentinel, returns `invalid_location`.<br>• A same-origin `307` returns `same_origin`.<br>• A `301` without `Location` returns `location_absent`. |
| AC-09 | TLS: an unknown CA fails, a CA file succeeds, and a hostname not in the SAN fails. Name override cases dial a mock at `127.0.0.1` whose certificate SAN holds only the DNS name `console.test`: no override fails; `UNIFI_TLS_SERVER_NAME=console.test` with the CA file succeeds; `UNIFI_TLS_SERVER_NAME=other.test` fails; the override without `UNIFI_CA_FILE`, or with an IP literal, is `config_invalid`. A source scan finds no `InsecureSkipVerify`, `VerifyPeerCertificate`, or `VerifyConnection` in non-test code. |
| AC-10 | A body over the limit returns `response_too_large`. A slow server returns `timeout`. |
| AC-11 | Paging cases:<br>• Request `limit=200` against a server capped at 25 with `totalCount=1000` collects all 1,000 items in exactly 40 requests with no warning or error.<br>• `count == 0` below `totalCount` returns `no_progress`.<br>• A server returning `count=1` against a large `totalCount` stops at the 1,000-request budget with `budget_exhausted`.<br>• A response `offset` that differs from the request, `count > limit`, a `count`/`len(data)` mismatch, and an `int32` offset overflow each return `paging_inconsistent`.<br>• An empty first page returns `ok`. A changing `totalCount` adds `total_changed`. A duplicate stable key adds `duplicate_id`.<br>• Wire defaults: `Pages` with `limit=0` sends `limit=25` for `getNetworksOverviewPage` and `limit=100` for `getVouchers`.<br>• A negative `limit`, a `limit` above the maximum, `offset` or `limit` in `CallInput.Query`, and a non-paged operation each fail with `invalid_parameter` and zero requests. |
| AC-12 | A GET receiving `429` with `Retry-After` retries at most twice. Non-GET production behavior, zero I/O, is covered by AC-13. |
| AC-13 | GET-only production path: for each of the 32 non-GET operations, the production client's `Call` fails with `write_not_permitted`. The mock and a counting `DialContext` record zero connections and zero requests, including after `getInfo` reports the exact version. A source test asserts that the non-GET dispatcher appears only in `_test.go` files and that no exported identifier, environment variable, or CLI flag enables non-GET sending. |
| AC-14 | Redaction: the API key never appears in error strings, logs, `%v`/`%#v`/JSON output, or snapshots. Wi-Fi `passphrase` and `presharedKeys[].passphrase` are persisted only as redaction markers. A mock reply that adds an unknown field holding a secret-like value never reaches the snapshot; only its JSON pointer appears in `unknownFields`. `unifi get getWifiBroadcastDetails` and `unifi get getWifiBroadcastPage` print no passphrase value. A mock reply that adds a newly named credential-bearing field, such as `wifiCredentialBlob` holding a synthetic value, does not appear on `unifi get` stdout or in the snapshot. `unifi get getAclRule` and `unifi get getConnectedClientDetails` print status and metadata only. A mock error whose `message` and `requestPath` echo the synthetic API key leaves no trace of the key, or of `message`, in `Error()`, logs, or CLI stderr. The raw body stays reachable only through the explicit in-memory accessor. Four separate synthetic sentinels cover the remaining paths. No sentinel reaches `Error()`, any error field, logs, stderr, `unifi get` stdout (including the metadata-only fallback), or the snapshot:<br>• a valid cross-origin `Location` URL with a printable sentinel: only `other_origin` appears;<br>• a wire-valid `Location` with an invalid escape and its own printable sentinel: only `invalid_location` appears;<br>• a valid non-JSON media type whose type token and parameter carry a printable sentinel, such as `text/x-sentinel3; note=sentinel3`: only `non_json` appears;<br>• a malformed `additionalHostIpSubnets` JSON string carrying a sentinel with JSON-escaped control characters (`\u0001`, `\n`): the snapshot records only `invalid` with its reason and source pointer.<br>The baseline never calls voucher operations or any non-GET operation (mock assertion). |
| AC-15 | Adapters: unknown discriminator values decode to `Unknown` with a warning, unknown fields survive in the in-memory raw JSON but not in the persisted projection, the PoE `type` quirk decodes leniently, and missing required fields produce a `SchemaDeviation`. |
| AC-16 | Configuration: a process variable overrides the file value. A missing default `.env` is allowed. A missing explicit file is an error. Invalid URLs (`http`, path, userinfo) are rejected. Pinned `v1.5.1` behavior: a single-quoted value containing `$` stays literal; an unquoted `$NAME` expands only from an earlier key in the same file and never from the process environment; a line containing `$(touch x)` creates no file. An unterminated quoted synthetic key such as `UNIFI_API_KEY="SYNTHETIC-KEY-7f3a` returns `config_invalid` with the fixed message only; neither the error, `errors.Unwrap`, logs, nor stderr contains the synthetic value or any part of it. `UNIFI_TLS_SERVER_NAME` validation follows Section 6. |
| AC-17 | Baseline: running against the mock twice gives identical output apart from `generatedAt`. Empty, unavailable, and partial sections are distinct. Relationships carry their basis and provenance. No relationship comes from IP, MAC, or VLAN alone. Readiness has one table case for each rule N1–N7 and G1–G4, a combined case, and an unparseable-snapshot case. Two valid cases must reach `ready`:<br>• the default run, with reference data `skipped` as `option_off`. It includes nonempty firewall and ACL ordering, and network references. It includes devices whose latest-statistics bodies match the archive (no `id`, keyed by request `deviceId`). It includes a switch stack whose `units[]` carry integer `id` and whose LAG members reference them by `unitId`. It includes global pending devices: one with a target site and one with an empty `adoptionTargetSiteIds`, which persists once as `unassigned` with no site association.<br>• the same run with `--reference-data`, including integer DPI IDs and country codes.<br>For every keyed section kind in the Section 13.1 table, a missing-key case and a duplicate-key case trigger N5 for core sections or G2 for non-core ones. The cases remove the actual input: the statistics request's path `deviceId`, `units[].id`, a pending item's `macAddress`, and so on. A stack LAG member `unitId` with no matching unit, and a pending target site that is absent from `siteInventory`, each trigger G2.<br>Site scope cases:<br>• A two-site mock (A, B) run with `--site A`, where a pending device targets B, persists A and B in `siteInventory`, records `siteScope` explicit with A, and writes resource sections only for A. It reaches `ready`, and B is not dangling.<br>• A run whose `--site` ID is absent from the inventory writes the complete inventory and no site sections, exits `3`, and evaluates to `not_ready` with N3. A malformed ordered member UUID and a dangling one each trigger N6. Each case asserts the state and the complete list of rules that hold. |
| AC-18 | `go vet ./...` passes, `gofmt -l .` prints nothing, and `go test ./...` passes with Go 1.26 semantics on the installed `go1.27.4`. |
| AC-19 | The root `.gitignore` keeps `/.env` and `/docs/superpowers/plans/` and adds the Section 5 rules. `git check-ignore -v` attributes `.env`, a path under `docs/superpowers/plans/`, `private/`, and a capture path to `.gitignore`, not to `.git/info/exclude`. `.env.example` stays unignored. `.env.example` contains the five keys (`UNIFI_CONSOLE_URL`, `UNIFI_API_KEY`, `UNIFI_SITE_ID`, `UNIFI_CA_FILE`, `UNIFI_TLS_SERVER_NAME`) and no values. `git ls-files` shows no snapshot, capture, or `.env` file. |
| AC-20 | Addressing: a mock network with an IPv4 primary, IPv4 and IPv6 additional subnets, and an IPv6 `STATIC` primary persists every prefix canonically masked, with its original host address, `getNetworkDetails` source pointer, and `evidence: "configured"`. A `PREFIX_DELEGATION` network persists the delegated prefix as `unknown` with its WAN ID. An overlap that exists only between one network's additional prefix and another network's primary prefix is reported with both sources. WAN addressing and device live status stay listed as gaps, and no `configured` record is presented as live status. |

## 16. Risks and open review questions

1. The `X-API-Key` header and the `/proxy/network` mount are not declared in
   the archive. They are confirmed only at the first approved live `getInfo`.
2. Making `UNIFI_CA_FILE` the only trust root is the recommended choice.
   Reviewers may prefer appending it to the system roots instead.
   Certificate compatibility is a first-live-read unknown. The console at
   `https://192.168.1.1` may present a certificate with no SAN for that IP.
   The only compliant remedies in this design are these: dial the IP with
   `UNIFI_TLS_SERVER_NAME` set to a DNS SAN that the trusted certificate
   carries, or use a host name that resolves to the console and is in the
   SAN. If neither is available, the first read is blocked and the choice
   goes back to the user. There is no pinning or bypass, and the client
   never changes the console certificate.
3. Making any 2xx count as success, with deviation notes, is lenient for
   GETs. Reviewers may prefer exact-status matching.
4. The baseline's firewall-ordering coverage is limited to zone pairs that
   appear in policies. A pair with no policies has no ordering to read.
5. The baseline call count grows with the numbers of networks, devices, and
   broadcasts. At 5 requests per second, a few hundred calls take about a
   minute.
6. The persisted allowlist drops new console fields by design. After a
   version change, it has to be reviewed against the new archive before
   those fields can inform planning.

## 17. Deliverables for the implementation plan

The plan decomposes this specification into small, independently verifiable
tasks, in this order: the catalog generator and contract tests (AC-01 to
AC-05), the transport and configuration (AC-06 to AC-14, AC-16), the
adapters and pagination, then the baseline, addressing, and readiness
(AC-15, AC-17, AC-20), and finally the CLI and repository hygiene (AC-18,
AC-19).

## 18. References

- Pinned archive and provenance: `docs/unifi-network-api/v11.0.104/openapi.json`,
  `docs/unifi-network-api/v11.0.104/README.md`
- Ubiquiti developer documentation: <https://developer.ui.com/>
- Go `net/http`, covering `Transport.RoundTrip` (a single hop with no
  redirect handling) and `Client` redirect header forwarding:
  <https://pkg.go.dev/net/http>
- Go `crypto/tls` (`Config.ServerName`, `RootCAs`) and `crypto/x509`:
  <https://pkg.go.dev/crypto/tls>, <https://pkg.go.dev/crypto/x509>
- Go `net/netip` (`ParsePrefix`, `Prefix.Masked`, `Prefix.Overlaps`):
  <https://pkg.go.dev/net/netip>
- Go release policy: <https://go.dev/doc/devel/release>
- godotenv `v1.5.1`, covering `Read` and `parser.go`
  `expandVariables`: <https://github.com/joho/godotenv/tree/v1.5.1>, and
  the version list at <https://proxy.golang.org/github.com/joho/godotenv/@v/list>
- ogen features and configuration, including `ignore_not_implemented`:
  <https://ogen.dev/docs/features/>, <https://ogen.dev/docs/config/>
- OpenAPI 3.1.0 discriminator object:
  <https://spec.openapis.org/oas/v3.1.0#discriminator-object>
- Context7 libraries consulted: `/ogen-go/ogen`, `/joho/godotenv`,
  `/websites/pkg_go_dev_net_http`

## Appendix A. Operation inventory (generated from the pinned archive)

Paged operations show `paged default/max`.

| # | Tag | Method | Path (after `/proxy/network/integration`) | operationId | Success | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Application Info | GET | `/v1/info` | `getInfo` | 200 |  |
| 2 | Sites | GET | `/v1/sites` | `getSiteOverviewPage` | 200 | paged 25/200; filter |
| 3 | UniFi Devices | GET | `/v1/pending-devices` | `getPendingDevicePage` | 200 | paged 25/200; filter |
| 4 | UniFi Devices | GET | `/v1/sites/{siteId}/devices` | `getAdoptedDeviceOverviewPage` | 200 | paged 25/200; filter |
| 5 | UniFi Devices | POST | `/v1/sites/{siteId}/devices` | `adoptDevice` | 200 | JSON body required |
| 6 | UniFi Devices | GET | `/v1/sites/{siteId}/devices/{deviceId}` | `getAdoptedDeviceDetails` | 200 |  |
| 7 | UniFi Devices | DELETE | `/v1/sites/{siteId}/devices/{deviceId}` | `removeDevice` | 200 | no response body |
| 8 | UniFi Devices | POST | `/v1/sites/{siteId}/devices/{deviceId}/actions` | `executeAdoptedDeviceAction` | 200 | JSON body required; no response body |
| 9 | UniFi Devices | POST | `/v1/sites/{siteId}/devices/{deviceId}/interfaces/ports/{portIdx}/actions` | `executePortAction` | 200 | JSON body required; no response body |
| 10 | UniFi Devices | GET | `/v1/sites/{siteId}/devices/{deviceId}/statistics/latest` | `getAdoptedDeviceLatestStatistics` | 200 |  |
| 11 | Clients | GET | `/v1/sites/{siteId}/clients` | `getConnectedClientOverviewPage` | 200 | paged 25/200; filter |
| 12 | Clients | GET | `/v1/sites/{siteId}/clients/{clientId}` | `getConnectedClientDetails` | 200 |  |
| 13 | Clients | POST | `/v1/sites/{siteId}/clients/{clientId}/actions` | `executeConnectedClientAction` | 200 | JSON body required |
| 14 | Networks | GET | `/v1/sites/{siteId}/networks` | `getNetworksOverviewPage` | 200 | paged 25/200; filter |
| 15 | Networks | POST | `/v1/sites/{siteId}/networks` | `createNetwork` | 201 | JSON body required |
| 16 | Networks | GET | `/v1/sites/{siteId}/networks/{networkId}` | `getNetworkDetails` | 200 |  |
| 17 | Networks | PUT | `/v1/sites/{siteId}/networks/{networkId}` | `updateNetwork` | 200 | JSON body required |
| 18 | Networks | DELETE | `/v1/sites/{siteId}/networks/{networkId}` | `deleteNetwork` | 200 | `force`; no response body |
| 19 | Networks | GET | `/v1/sites/{siteId}/networks/{networkId}/references` | `getNetworkReferences` | 200 |  |
| 20 | WiFi Broadcasts | GET | `/v1/sites/{siteId}/wifi/broadcasts` | `getWifiBroadcastPage` | 200 | paged 25/200; filter |
| 21 | WiFi Broadcasts | POST | `/v1/sites/{siteId}/wifi/broadcasts` | `createWifiBroadcast` | 201 | JSON body required |
| 22 | WiFi Broadcasts | GET | `/v1/sites/{siteId}/wifi/broadcasts/{wifiBroadcastId}` | `getWifiBroadcastDetails` | 200 |  |
| 23 | WiFi Broadcasts | PUT | `/v1/sites/{siteId}/wifi/broadcasts/{wifiBroadcastId}` | `updateWifiBroadcast` | 200 | JSON body required |
| 24 | WiFi Broadcasts | DELETE | `/v1/sites/{siteId}/wifi/broadcasts/{wifiBroadcastId}` | `deleteWifiBroadcast` | 200 | `force`; no response body |
| 25 | Hotspot | GET | `/v1/sites/{siteId}/hotspot/vouchers` | `getVouchers` | 200 | paged 100/1000; filter |
| 26 | Hotspot | POST | `/v1/sites/{siteId}/hotspot/vouchers` | `createVouchers` | 201 | JSON body required |
| 27 | Hotspot | DELETE | `/v1/sites/{siteId}/hotspot/vouchers` | `deleteVouchers` | 200 | required query: `filter` |
| 28 | Hotspot | GET | `/v1/sites/{siteId}/hotspot/vouchers/{voucherId}` | `getVoucher` | 200 |  |
| 29 | Hotspot | DELETE | `/v1/sites/{siteId}/hotspot/vouchers/{voucherId}` | `deleteVoucher` | 200 |  |
| 30 | Firewall | GET | `/v1/sites/{siteId}/firewall/policies` | `getFirewallPolicies` | 200 | paged 25/200; filter |
| 31 | Firewall | POST | `/v1/sites/{siteId}/firewall/policies` | `createFirewallPolicy` | 201 | JSON body required |
| 32 | Firewall | GET | `/v1/sites/{siteId}/firewall/policies/ordering` | `getFirewallPolicyOrdering` | 200 | required query: `sourceFirewallZoneId`, `destinationFirewallZoneId` |
| 33 | Firewall | PUT | `/v1/sites/{siteId}/firewall/policies/ordering` | `updateFirewallPolicyOrdering` | 200 | required query: `sourceFirewallZoneId`, `destinationFirewallZoneId`; JSON body required |
| 34 | Firewall | GET | `/v1/sites/{siteId}/firewall/policies/{firewallPolicyId}` | `getFirewallPolicy` | 200 |  |
| 35 | Firewall | PUT | `/v1/sites/{siteId}/firewall/policies/{firewallPolicyId}` | `updateFirewallPolicy` | 200 | JSON body required |
| 36 | Firewall | PATCH | `/v1/sites/{siteId}/firewall/policies/{firewallPolicyId}` | `patchFirewallPolicy` | 200 | JSON body required |
| 37 | Firewall | DELETE | `/v1/sites/{siteId}/firewall/policies/{firewallPolicyId}` | `deleteFirewallPolicy` | 200 | no response body |
| 38 | Firewall | GET | `/v1/sites/{siteId}/firewall/zones` | `getFirewallZones` | 200 | paged 25/200; filter |
| 39 | Firewall | POST | `/v1/sites/{siteId}/firewall/zones` | `createFirewallZone` | 201 | JSON body required |
| 40 | Firewall | GET | `/v1/sites/{siteId}/firewall/zones/{firewallZoneId}` | `getFirewallZone` | 200 |  |
| 41 | Firewall | PUT | `/v1/sites/{siteId}/firewall/zones/{firewallZoneId}` | `updateFirewallZone` | 200 | JSON body required |
| 42 | Firewall | DELETE | `/v1/sites/{siteId}/firewall/zones/{firewallZoneId}` | `deleteFirewallZone` | 200 | no response body |
| 43 | Access Control (ACL Rules) | GET | `/v1/sites/{siteId}/acl-rules` | `getAclRulePage` | 200 | paged 25/200; filter |
| 44 | Access Control (ACL Rules) | POST | `/v1/sites/{siteId}/acl-rules` | `createAclRule` | 201 | JSON body required |
| 45 | Access Control (ACL Rules) | GET | `/v1/sites/{siteId}/acl-rules/ordering` | `getAclRuleOrdering` | 200 |  |
| 46 | Access Control (ACL Rules) | PUT | `/v1/sites/{siteId}/acl-rules/ordering` | `updateAclRuleOrdering` | 200 | JSON body required |
| 47 | Access Control (ACL Rules) | GET | `/v1/sites/{siteId}/acl-rules/{aclRuleId}` | `getAclRule` | 200 |  |
| 48 | Access Control (ACL Rules) | PUT | `/v1/sites/{siteId}/acl-rules/{aclRuleId}` | `updateAclRule` | 200 | JSON body required |
| 49 | Access Control (ACL Rules) | DELETE | `/v1/sites/{siteId}/acl-rules/{aclRuleId}` | `deleteAclRule` | 200 | no response body |
| 50 | Switching | GET | `/v1/sites/{siteId}/switching/lags` | `getLagPage` | 200 | paged 25/200; filter |
| 51 | Switching | GET | `/v1/sites/{siteId}/switching/lags/{lagId}` | `getLag` | 200 |  |
| 52 | Switching | GET | `/v1/sites/{siteId}/switching/mc-lag-domains` | `getMcLagDomainPage` | 200 | paged 25/200; filter |
| 53 | Switching | GET | `/v1/sites/{siteId}/switching/mc-lag-domains/{mcLagDomainId}` | `getMcLagDomain` | 200 |  |
| 54 | Switching | GET | `/v1/sites/{siteId}/switching/switch-stacks` | `getSwitchStackPage` | 200 | paged 25/200; filter |
| 55 | Switching | GET | `/v1/sites/{siteId}/switching/switch-stacks/{switchStackId}` | `getSwitchStack` | 200 |  |
| 56 | DNS Policies | GET | `/v1/sites/{siteId}/dns/policies` | `getDnsPolicyPage` | 200 | paged 25/200; filter |
| 57 | DNS Policies | POST | `/v1/sites/{siteId}/dns/policies` | `createDnsPolicy` | 201 | JSON body required |
| 58 | DNS Policies | GET | `/v1/sites/{siteId}/dns/policies/{dnsPolicyId}` | `getDnsPolicy` | 200 |  |
| 59 | DNS Policies | PUT | `/v1/sites/{siteId}/dns/policies/{dnsPolicyId}` | `updateDnsPolicy` | 200 | JSON body required |
| 60 | DNS Policies | DELETE | `/v1/sites/{siteId}/dns/policies/{dnsPolicyId}` | `deleteDnsPolicy` | 200 | no response body |
| 61 | Traffic Matching Lists | GET | `/v1/sites/{siteId}/traffic-matching-lists` | `getTrafficMatchingLists` | 200 | paged 25/200; filter |
| 62 | Traffic Matching Lists | POST | `/v1/sites/{siteId}/traffic-matching-lists` | `createTrafficMatchingList` | 201 | JSON body required |
| 63 | Traffic Matching Lists | GET | `/v1/sites/{siteId}/traffic-matching-lists/{trafficMatchingListId}` | `getTrafficMatchingList` | 200 |  |
| 64 | Traffic Matching Lists | PUT | `/v1/sites/{siteId}/traffic-matching-lists/{trafficMatchingListId}` | `updateTrafficMatchingList` | 200 | JSON body required |
| 65 | Traffic Matching Lists | DELETE | `/v1/sites/{siteId}/traffic-matching-lists/{trafficMatchingListId}` | `deleteTrafficMatchingList` | 200 | no response body |
| 66 | Supporting Resources | GET | `/v1/countries` | `getCountries` | 200 | paged 25/200; filter |
| 67 | Supporting Resources | GET | `/v1/dpi/applications` | `getDpiApplications` | 200 | paged 25/200; filter |
| 68 | Supporting Resources | GET | `/v1/dpi/categories` | `getDpiApplicationCategories` | 200 | paged 25/200; filter |
| 69 | Supporting Resources | GET | `/v1/sites/{siteId}/device-tags` | `getDeviceTagPage` | 200 | paged 25/200; filter |
| 70 | Supporting Resources | GET | `/v1/sites/{siteId}/radius/profiles` | `getRadiusProfileOverviewPage` | 200 | paged 25/200; filter |
| 71 | Supporting Resources | GET | `/v1/sites/{siteId}/vpn/servers` | `getVpnServerPage` | 200 | paged 25/200; filter |
| 72 | Supporting Resources | GET | `/v1/sites/{siteId}/vpn/site-to-site-tunnels` | `getSiteToSiteVpnTunnelPage` | 200 | paged 25/200; filter |
| 73 | Supporting Resources | GET | `/v1/sites/{siteId}/wans` | `getWansOverviewPage` | 200 | paged 25/200 |
