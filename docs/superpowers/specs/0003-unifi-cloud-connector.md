# 0003 UniFi Cloud Connector

## Scope

Use the UniFi Cloud Connector for every production Network read and write. This delta applies to the read framework
in [0001](0001-unifi-network-go.md) and the 12 write operations in [0002](0002-unifi-network-writes.md).
It changes the connection, target identity, cloud failure handling, and operator workflow. The Network operation
catalog, write allowlist, request guards, preview and apply, and reconciliation contracts come from those specs.

The [official Network 11.0.104 download](https://developer.ui.com/network/v11.0.104/openapi.json) has SHA-256
`1d92945c5ce12f0ef4ca21240b7b653a63f8c216a8be6d3b30d3df1634a469be`. The console archive under
`docs/unifi-network-api/v11.0.104/openapi.json` has SHA-256
`a2056d4d6f30f7512dd434c2f6a2a7e3e6a59ac3611a2dc950ddeab5d933fcda`. Their parsed `info`, `paths`, and
`components` match. Only `servers` and `tags` differ. The repository retains its archive, catalog and snapshot
digest. Use the exact-version official Connector server definition for production routing.

## Cloud configuration and bootstrap

- `UNIFI_API_KEY` holds a Site Manager API key. `UNIFI_CONSOLE_ID` selects the exact opaque `id` returned by List
  Hosts. It can contain a colon and is distinct from the optional Network site UUID `UNIFI_SITE_ID`.
- Shared SDK and CLI config validation rejects a Console ID containing the configured API key in raw form or
  any URL-encoded form recognized by the credential scrubber. Fail before dialing with a fixed diagnostic
  naming only `UNIFI_CONSOLE_ID`. Use the same check on decoded Console IDs in prior-record binding validation.
- Keep `--env-file` and nonempty process-environment precedence. Replace the blank example keys with the three
  cloud keys. Keep the real dotenv file private and outside repository changes.
- Remove the production origin, custom CA, and TLS-name settings and corresponding SDK fields. Nonempty legacy
  `UNIFI_CONSOLE_URL`, `UNIFI_CA_FILE`, or `UNIFI_TLS_SERVER_NAME` fail local validation with a key-name-only
  migration diagnostic. A missing cloud ID never selects a host or a local endpoint.
- Add a read-only `hosts` bootstrap command. It uses the API key alone to GET `https://api.ui.com/v1/hosts`,
  follows `nextToken` within a bounded page budget, and prints only scrubbed host IDs and available display names.
  It does not auto-select a host or join this listing to the Network catalog.
- Select the intended host in private configuration, run `config check`, then `info` and `sites`. The last two
  send Connector GETs to `/v1/info` and `/v1/sites`. Confirm the expected Network application version and site.
  `config check` validates locally with no dial and redacts the key. `catalog` and `topology --from` work without
  a valid cloud configuration and make no requests.
- Connector requires console firmware 5.0.3 or later and working UniFi Remote Management. A personal key reaches
  its owner's consoles, and an organization key reaches consoles within its organization. List Hosts exposure
  alone does not establish Connector access. Treat authentication, access, and offline failures as such.

## Routing and transport

The production origin is `https://api.ui.com`. Network calls append only the catalogued operation path to:

```text
/v1/connector/consoles/{consoleId}/proxy/network/integration
```

- Accept an opaque Console ID as a single path segment and escape it once. Reject empty IDs, dot segments,
  whitespace, controls, raw or encoded path delimiters, and URL-like values. Use the existing Network path and
  query validation for site, resource, and zone IDs. The Site Manager host-list route is a separate fixed GET.
- Use system TLS trust for `api.ui.com`, the `X-API-Key` header, and the existing one-hop, proxy-free policy.
  Refuse redirects. Production exposes no arbitrary endpoint, custom trust, transport override, or local fallback.
  Credentials, request URLs with expanded paths, and untrusted upstream content stay out of diagnostics.
- All existing inventory commands and SDK reads use this path. `Call` and `get` remain GET-only. The separate 0002
  write entry points use the same route, with the fresh HTTP/1.1 transport and exactly one mutation attempt.
- The service limits each console to 100 requests per minute, 25 seconds per proxied request, and 10 MB upstream
  responses. Pace reads, retries, and writes with one per-client console budget at or below 100/min without bursts.
  Cap per-request time and response size at 25 seconds and 10,000,000 bytes, and honor stricter configured limits.
  These local limits do not coordinate parallel processes or other consumers of the service quota.
- Retain bounded GET retry and rate-limit handling within that budget. A write never retries, including on 429 or
  503. Connector 408, 502, and a timeout or disconnect after possible transmission yield 0002
  `write_outcome_unknown`. A proven pre-send error keeps its existing classification. Reconcile by GET, using
  the same Console ID, even after an unknown result. Keep write output and errors metadata-only.
- For delete reconciliation, an ambiguous Connector 404 leaves the result `unverified`. Verify absence only
  through an identifiable, documented Network-level absence response or a complete authorized listing of the
  corresponding Network API collection on the same console and site. Exhaust pagination and check the exact
  resource ID. A partial or inaccessible collection cannot confirm absence. Reconciliation never resends the write.

## State and migration

- Add the scrubbed Connector Console ID as optional snapshot provenance and set `consoleOrigin` to the fixed
  cloud origin for new captures. Preserve the `unifi-baseline/v1` shape and readiness behavior. Old local-origin
  snapshots still load offline. Provenance is descriptive and never configures transport.
- Extend 0002 prior records with the Console ID and a new record version. Validate the exact console, site, and
  network bindings before either restore route can send. Validate the decoded Console ID and envelope for
  credentials before matching, creating a file, or dialing. Reject legacy records without a console binding
  for apply. The saved request body and its confidentiality checks retain their 0002 semantics.
- Update README configuration and examples while preserving the user's topology and other existing edits. Document
  cloud setup, bootstrap, quotas, no local SDK path, and 0002 write usage. The eventual example contains only blank
  cloud keys. Keep the real dotenv file ignored, and document replacing the local settings without exposing values.
- Update PLAN to use the repository CLI over Connector for supported writes and keep the same host identity
  across Default renumber and rollback. Remove CLI URL retargeting and reconcile after connectivity returns.
  Preserve migration order, reservations and rollback requirements. Label unsupported settings as manual
  operator actions in the Site Manager web UI where available. They remain outside repository API automation.
  Keep Work MAC LAN 2 and LAN 4 as local emergency access only, including the rescue and static adapter steps.
  Site Manager connectivity does not add Network API endpoints.

## Acceptance checks

1. Verify local config and offline verbs with zero dials. Test legacy settings, missing IDs, and path rejection.
   A colon-bearing Console ID remains one segment. Prove the fixture's authenticated Network operations use the
   exact Connector route, while `hosts` uses the fixed Site Manager path and token paging.
   A Console ID containing a raw or recognized encoded synthetic key fails in SDK and CLI config and on record
   validation, with a key-name-only diagnostic, zero dials, and no new record.
2. Use an internal loopback-TLS fixture across SDK, CLI and baseline tests. Map the pinned host to a loopback dial
   and trust its synthetic certificate through package-private test construction or an internal helper. Exercise the
   production request builder. Prove no public option or environment variable can select the fixture or disable
   verification. Live deployment checks are separately authorized read-only bootstrap.
3. Keep all 41 GET operations, typed projections, and inventory semantics. Catalog parity remains 73 operations.
   Verify both old and new snapshots offline, and verify wrong-console rollback records cause zero mutations.
4. Run 0002's guarded write and metadata checks against the Connector path. Count dial and handler attempts, and
   inject redirects, 408, 502, 429, 503, timeout and oversize responses. Prove quota/deadline/size enforcement,
   one mutation attempt, no local fallback, no secrets in output, and same-console read-only reconciliation.
   A relay 404 stays unverified without authoritative absence. A complete same-console and same-site collection
   can verify absence, while a partial listing cannot. In each case no second write is sent.
5. Run offline Go tests, race tests, vet, lint, and deterministic generation checks. Review the README, PLAN,
   example and source diff for preserved user content and removal of production direct-local configuration.

## Official references

- [Network 11.0.104 onboarding](https://developer.ui.com/network/v11.0.104/ai-gettingstarted.md)
- [Network 11.0.104 API index](https://developer.ui.com/network/v11.0.104/llms.txt)
- [Network 11.0.104 OpenAPI](https://developer.ui.com/network/v11.0.104/openapi.json)
- [Connector GET](https://developer.ui.com/network/v11.0.104/connectorget) and
  [Connector PUT](https://developer.ui.com/network/v11.0.104/connectorput)
- [Site Manager List Hosts](https://developer.ui.com/site-manager/v1.0.0/listhosts) and
  [Site Manager OpenAPI](https://developer.ui.com/site-manager/v1.0.0/openapi.json)
- [UniFi Remote Management](https://help.ui.com/hc/en-us/articles/115012240067-Enabling-UniFi-Remote-Management)
