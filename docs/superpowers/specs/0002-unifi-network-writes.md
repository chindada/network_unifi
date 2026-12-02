# 0002 UniFi Network integration writes

- **Status:** draft for specification review. It includes the repair after review round 1 (spec-r1).
- **Base commit:** `5b3f572e0ab846d9206092a6e2fcec35eacba556` (`main`).
- **Primary source:** `docs/unifi-network-api/v11.0.104/openapi.json`, SHA-256
  `a2056d4d6f30f7512dd434c2f6a2a7e3e6a59ac3611a2dc950ddeab5d933fcda`. The 11.0.104 archive governs wherever the
  indexed developer documentation describes an adjacent version.
- **Inputs:**
  - [0001](0001-unifi-network-go.md), the read-only framework;
  - the original direct-access operator plan, referred to as `PLAN.md` in this specification;
  - the team's write reconnaissance (t1nv);
  - the spec-r1 reviews.
- **Next step:** an implementation plan, written after this specification passes review.
- **Superseded parts:** spec 0003 (Cloud Connector) supersedes every direct-local transport and origin-retargeting
  detail here. This includes console-aware prior-record binding, and treating Connector `408` and `502` responses as
  unknown outcomes. For current procedures, see the [cloud network configuration plan](../../../PLAN.md).

## 1. Outcome

An operator on the Work MAC can apply every `PLAN.md` step that the pinned Integration API documents, using
explicit write commands in this repository.

- Each write makes exactly one HTTP attempt and is never retried.
- A write is previewed and bound to a saved rollback record where one applies.
- Each write is then reconciled by a read-only check.
- The result is reported as metadata only. It never shows the API key, a raw response or untrusted raw bytes.

The existing read path stays exactly as it is. `PLAN.md` steps that the archive does not document stay **Blocked**,
and the archive evidence for each one is recorded here.

## 2. Scope

**In scope:**

- A separate write entry point in the SDK and the CLI, with a fixed allowlist of 12 catalogued operations
  (section 4).
- Typed network commands: create, a partial IPv4 or DHCP set, and restore from a saved record (section 6).
- A generic allowlisted body path for the other operations (section 7).
- Read-only reconciliation (section 8).
- An additive usage document.
- Loopback tests only.

**Out of scope:**

- Live console work.
- Bulk or declarative "apply" of several changes.
- Arbitrary URLs or methods.
- New credential modes or authentication changes.
- UI automation.
- New dependencies.
- A general nested OpenAPI validation engine.
- Any endpoint that is not in the pinned archive.
- Edits to `README.md` or `PLAN.md`.
- Implementation, which belongs to the plan.

## 3. Coverage of PLAN.md

| PLAN.md step | Operation(s) | Status |
| --- | --- | --- |
| Create Management `172.16.73.1/24`, DHCP `.100–.199`, no IPv6 | `createNetwork` through `network create` | Covered |
| Management reachability: console and adoption, DNS, NTP, update egress | `createFirewallPolicy`, `updateFirewallPolicyOrdering`; DHCP `ntpServerIpAddresses` | Covered |
| Set UDM port 4 to native Management 10 | none | **Blocked**: B1 |
| Create IoT, IPv4-only, with its own zone and policies | `createNetwork`, `createFirewallZone`, `createFirewallPolicy`, `updateFirewallPolicyOrdering` | Covered |
| Tag 30 on UDM 11–XG 9; XG 1 native IoT 30 | none | **Blocked**: B1 |
| Default lease 60 s, then 86400 s | `updateNetwork` through `network set --lease` | Covered |
| Clear a pinned inform host before renumbering | none | **Blocked**: B4 |
| Renumber Default to `172.16.72.1/24` with temporary `.100–.199` and gateway DNS | `updateNetwork` through `network set` (section 6.2) | Covered |
| Bind `.98`, `.99` and the `vmk0` reservation by MAC | none | **Blocked**: B3 |
| Inside-pool branch: DHCP off, stage the final pool and reservations, DHCP on | `network set --dhcp off` and `--dhcp-from` | DHCP off and on are covered. Staging and reservations are **Blocked**: B3 and B6 |
| Widen the Default pool to `.80–.199` | `updateNetwork` through `network set --dhcp-range` | Covered |
| Update IP-dependent objects | `updateFirewallPolicy`, `updateDnsPolicy`, `updateTrafficMatchingList` | Partly covered: **B5** for the rest |
| Window C tags, overrides and fixed device addresses | none | **Blocked**: B1 and B2 |
| Window D Lab network, zone and policies | `createNetwork`, `createFirewallZone`, `createFirewallPolicy` | Covered |
| Window D Lab tags on uplinks and ESXi ports | none | **Blocked**: B1 |
| Rollback of networks, zones, policies and DHCP | `network restore`, `network set --dhcp-from`, `deleteNetwork`, `deleteFirewallZone`, `deleteFirewallPolicy`, `updateFirewallPolicyOrdering` | Covered, with the guards in sections 6 and 7 |
| Hosts, the Work MAC adapter, `.env`, backup, ESXi port group | outside UniFi | Operator |

### 3.1 Remaining blockers (archive evidence)

The archive has 32 write operations: 12 POST, 9 PUT, 1 PATCH and 10 DELETE. None of the 20 outside the allowlist
covers these items.

- **B1, native and tagged VLANs, port profiles and LAG configuration:**
  - No port, profile, VLAN-membership or LAG write exists, and LAG resources are read-only.
  - Device writes are limited to `adoptDevice`, `removeDevice`, `executeAdoptedDeviceAction` (enum `RESTART`) and
    `executePortAction` (enum `POWER_CYCLE`).
  - `removeDevice` unadopts the device, so it is not a rollback tool.
  - The terms "port profile" and "tagged" occur 0 times. "Native" occurs only as the Wi-Fi network reference
    `NATIVE`.
- **B2, management network override and static device address:** no device configuration write exists. Device
  details are read-only, and the action enums are as in B1.
- **B3, MAC DHCP reservations:**
  - The terms "fixed ip", "reservation" and "static lease" occur 0 times.
  - Client writes are limited to `executeConnectedClientAction` (`AUTHORIZE_GUEST_ACCESS`,
    `UNAUTHORIZE_GUEST_ACCESS`).
  - Client details report an observed address, not a configured binding.
- **B4, inform host:**
  - No setting exists.
  - The only related field is the network DHCP `option43Value`, which the archive says "MUST be the UniFi Network
    application's host IP address". It is a DHCP option for layer-3 adoption, not the console inform-host override.
  - The network commands never set it, but they guard it as an IPv4 literal (section 6.4).
- **B5, unexposed IP-dependent settings:**
  - Port forwards, static routes, NAT rules, VPN servers, site-to-site tunnels and RADIUS profiles have no write
    operation.
  - `getNetworkReferences` lists reference types and counts. It is not a full audit of embedded IP literals.
- **B6, a staged pool while DHCP is off:**
  - The gateway `ipv4Configuration.dhcpConfiguration` says: "If this field is omitted or null, DHCP is not working."
  - The pool and the lease exist only inside the `SERVER` object, whose discriminator has only `SERVER` and `RELAY`.
    A pool therefore cannot be held, staged or verified while DHCP is off.

### 3.2 Operator access

Authentication and the CLI configuration are unchanged.

- The Work MAC may run normal commands over any path that reaches the console, including its usual XG connection.
- UDM LAN 2 (P2) and the LAN 4 rescue port (P4) are independent local access paths, planned for the cutover and
  rollback windows.
- After a renumber, the effective `UNIFI_CONSOLE_URL` changes as `PLAN.md` describes, keeping the CA and TLS name.

## 4. Write allowlist and target identity

`unifi.WriteOperations()` returns exactly these catalogue IDs, in this order. Any other operation is refused with
`write_not_permitted` before any I/O.

| Operation | Method | Target identity | Success response | CLI route |
| --- | --- | --- | --- | --- |
| `createNetwork` | POST | site | `201` network details with a new `id` | `network create` only |
| `updateNetwork` | PUT | site + network UUID | `200` network details | `network set` and `network restore` only |
| `deleteNetwork` | DELETE | site + network UUID | `200`, no body | `write` with readback guards |
| `createFirewallZone` | POST | site | `201` zone with a new `id` | `write` |
| `updateFirewallZone` | PUT | site + zone UUID | `200` zone | `write` |
| `deleteFirewallZone` | DELETE | site + zone UUID | `200` | `write` |
| `createFirewallPolicy` | POST | site | `201` policy with a new `id` | `write` |
| `updateFirewallPolicy` | PUT | site + policy UUID | `200` policy | `write` |
| `deleteFirewallPolicy` | DELETE | site + policy UUID | `200` | `write` |
| `updateFirewallPolicyOrdering` | PUT | site + `sourceFirewallZoneId` + `destinationFirewallZoneId` (no `id`) | `200` ordering DTO | `write` with the ordering guard |
| `updateDnsPolicy` | PUT | site + DNS policy UUID | `200` DNS policy | `write` |
| `updateTrafficMatchingList` | PUT | site + list UUID | `200` list | `write` |

These operations are excluded, because no PLAN step needs them and several carry secrets or affect devices:

- `patchFirewallPolicy`, ACL rules, Wi-Fi broadcasts and vouchers;
- `adoptDevice` and `removeDevice`;
- device, port and client actions;
- creating or deleting DNS policies and traffic matching lists.

## 5. Write transport and safety contract

### 5.1 Unchanged read path

- `Client.Call` still refuses every non-GET method with `write_not_permitted`.
- `get` still refuses non-GET operations.
- `info`, `sites`, `baseline`, `topology` and `catalog` are unchanged, and the GET transport, the retry loop and
  connection reuse are unchanged.
- There is no write-enabling option, environment variable or TLS bypass. The tokens that
  `TestNoProductionMutationSeam` forbids stay unused.

### 5.2 SDK entry point and responsibilities

`Client.Write(ctx, id string, in CallInput) (WriteResult, error)` accepts only the allowlist.

**The SDK guarantees all of these, before any I/O unless noted:**

- the allowlist check;
- path parameters are well-formed UUIDs;
- the only query values allowed are the two required ordering zone IDs. Any `force` on `deleteNetwork`, whether
  `true` or `false`, and any other query, is refused with `invalid_parameter`;
- the body checks in section 5.5;
- the credential check in section 5.6;
- the single attempt in section 5.3;
- success-ID validation (section 8.1);
- metadata-only results.

**Raw SDK callers are responsible for choosing the correct target.** The SDK does not apply the readback guards.

**The CLI adds:**

- typed network intent and restore records (section 6);
- the readback guards for Default and MOD (section 7);
- previews;
- reconciliation (section 8).

### 5.3 One HTTP attempt

Each mutation uses a fresh write-only `*http.Transport`. It clones the verified read transport settings: the same
root pool or custom CA, `ServerName`, `MinVersion`, no proxy, and the same dial, TLS-handshake and
response-header timeouts. It also sets:

- `DisableKeepAlives: true`;
- HTTP/1.1 only, with an empty `TLSNextProto` and `ForceAttemptHTTP2: false`;
- an idle-connection close after use.

It is never shared, so no connection can be reused. This closes Go's reused-connection retry for
`nothingWrittenError`, which applies even to bodyless requests ([Go `net/http`][go-http]).

The request has `GetBody = nil` and no `Idempotency-Key` or `X-Idempotency-Key`. `Write` uses the client's existing
concurrency gate, rate-limit token bucket and per-call timeout, so reads and writes share one budget. It takes one
token and calls `RoundTrip` once. It never waits on `Retry-After`, and it never retries. A `3xx` response returns
`redirect_refused`, and nothing is re-sent.

### 5.4 Outcome classification

`httptrace` events decide whether request bytes may have left the client.

- **Provably not sent:** a failure before `GotConn` (dial, TLS or proxy-free connect) returns the existing kinds
  `network`, `tls` or `timeout`. The result also states that nothing was sent.
- **Possibly sent:** any failure after `GotConn` returns the new kind `write_outcome_unknown` with a fixed, sanitized
  message, and the CLI exits with the new code `4`. Such failures include a write error, a reset, a timeout, a read
  error, an oversized body or an undecodable success body.
- **Response received:** a classified status. A `429` is `rate_limited` and other non-success statuses are
  `api_status`. Neither is retried.

### 5.5 Request body checks

These checks are focused and use the standard library only.

- The body is required exactly when the catalogue says so, and is one JSON object of at most 64 KiB, decoded with
  `encoding/json` (`UseNumber`).
- It has no duplicate keys at any depth, checked with a `Decoder.Token` scan.
- **Discriminator-specific roots.** A generated table, with an archive parity test, maps each request schema and
  each variant to its root properties, including the ones inherited through `allOf`. For each root it records the
  required flag, the JSON type, and any archived `enum`, numeric `minimum`/`maximum` and array
  `minItems`/`maxItems`.
  - Network: `management` must be `GATEWAY`, using the gateway variant's inherited roots.
  - DNS policy, by `type`:
    - `A_RECORD`: `domain`, `enabled`, `ipv4Address`, `ttlSeconds`;
    - `AAAA_RECORD`: `domain`, `enabled`, `ipv6Address`, `ttlSeconds`;
    - `CNAME_RECORD`: `domain`, `enabled`, `targetDomain`, `ttlSeconds`;
    - `MX_RECORD`: `domain`, `enabled`, `mailServerDomain`, `priority`;
    - `TXT_RECORD`: `domain`, `enabled`, `text`;
    - `SRV_RECORD`: `domain`, `enabled`, `port`, `priority`, `protocol`, `serverDomain`, `service`, `weight`;
    - `FORWARD_DOMAIN`: `domain`, `enabled`, `ipAddress`.
  - Traffic matching list, by `type` (`PORTS`, `IPV4_ADDRESSES`, `IPV6_ADDRESSES`): `items`, `name`.
  - Firewall zone: `name`, `networkIds`.
  - Firewall policy: `action`, `destination`, `enabled`, `ipProtocolScope`, `loggingEnabled`, `name`, `source`, plus
    the optional archived roots.
  - Ordering: `orderedFirewallPolicyIds` with both `beforeSystemDefined` and `afterSystemDefined`.

  An unknown root, a cross-variant root, a missing required root, a wrong JSON type, or an out-of-bounds value
  returns `invalid_parameter`.
- **Documented nulls.** The only roots that accept `null` are the network roots whose archive text defines it:
  - `mdnsForwardingEnabled` (inherit the site setting);
  - `ipv6Configuration` (IPv6 not configured);
  - `dhcpGuarding` (disabled).

  Any other null root is a wrong type. Nested documented nulls, such as `dhcpConfiguration` and
  `gatewayIpAddressOverride`, are kept as fetched. Null and absence are preserved distinctly on every round trip.
- **Focused invariants:**
  - UUID format for every ID-valued root and every ordering entry;
  - no duplicate ordering IDs within or across the two buckets;
  - for network bodies, the IPv4 guard in section 6.4.

No nested schema engine is added. Deeper nested fields are checked by the console, and every update is previewed
against a readback.

### 5.6 Confidentiality

- **No credential in a body.**
  - **What is checked:** the final outgoing body, and the complete would-be prior-record envelope (section 6.5),
    are decoded with `encoding/json`. Every decoded key and every decoded string, including the envelope metadata,
    is tested with `Config.Scrub` detection, which covers the raw and URL-encoded forms of the configured API key.
    This catches JSON-escaped keys such as `S…`.
  - **Result:** a hit is refused with the new kind `credential_in_body`. Nothing is written to disk and nothing is
    sent. A scrubbed value is never stored as if it were exact.
- **Validation order.**
  - **Local inputs first.** Flags, body files and record files (format, bindings, roots and credential check) are
    validated before any dial.
  - **Reflected data.** A credential found only in data reflected by a required read-only GET stops the command
    after that read, with zero mutation dials.
  - **Before any side effect.** The final body and the would-be envelope are validated before the record file is
    created and before any mutation.
- **The SDK result holds metadata only.** `WriteResult` holds the operation ID, the HTTP status, the validated
  resource UUID where the operation has one, and the verification state (section 8.1). It holds no raw body and no
  headers.
- **No raw bytes in write errors.** The `Error` values that `Write` returns have their raw body cleared at the
  boundary, so `RawBody()` returns nil. They keep only the existing scrubbed fields: kind, status, code, status
  name, request ID and timestamp.
- **Scrubbed rendering.** Resource IDs are validated as UUIDs and then scrubbed. Previews, diffs, pointer names,
  values and names read from the console all pass through the structured scrubber before rendering.
- **CLI output after a write** is only:
  - the operation ID and the method;
  - the scrubbed site and target identity;
  - the status and the kind;
  - the UUID;
  - the verification state, and the names of mismatched or unobservable pointers.

  No response body is echoed. Request bodies come only from files or stdin, never from command-line values.

## 6. Network commands

The archive defines `updateNetwork` as a PUT of the whole network object. In it:

- an omitted `ipv6Configuration` means IPv6 is not configured;
- an omitted `dhcpGuarding` disables the feature;
- an omitted or null `dhcpConfiguration` means DHCP is not working;
- a null `mdnsForwardingEnabled` inherits the site setting.

Network bodies are therefore built only by these typed commands. The generic `write` refuses `createNetwork` and
`updateNetwork`.

### 6.1 `unifi network create`

```sh
go run ./cmd/unifi network create --site SITE --name IoT --vlan 30 --ipv4 172.16.75.1/24 \
  --dhcp-range 172.16.75.50-172.16.75.199 --lease 86400 --dhcp-dns 172.16.75.1 [--dhcp-ntp IP[,IP]] \
  [--zone ZONE_ID] [--isolation] [--no-internet] [--no-ping-conflict] [--apply]
```

The command builds a `GATEWAY` body with every archived required field set explicitly:

| Field | Value |
| --- | --- |
| `management` | `GATEWAY` |
| `name` | from `--name` |
| `enabled` | `true` |
| `vlanId` | 2 to 4009; 1 is refused |
| `isolationEnabled` | `false`, or `true` with `--isolation` |
| `cellularBackupEnabled` | `false` |
| `internetAccessEnabled` | `true`, or `false` with `--no-internet` |
| `ipv4Configuration` | `autoScaleEnabled: false`, the host and the prefix |
| `ipv4Configuration.dhcpConfiguration` | `SERVER`, the range, `leaseTimeSeconds`, and `pingConflictDetectionEnabled` (`true`, or `false` with `--no-ping-conflict`) |
| Optional | DNS, gateway and NTP overrides, `zoneId` |

There is no `ipv6Configuration`, no `mdnsForwardingEnabled` (so the site setting is inherited) and no
`option43Value`.

### 6.2 `unifi network set` (partial intent)

```sh
go run ./cmd/unifi network set --site SITE --network DEFAULT_ID --save-prior private/rollback/default-1.json \
  --ipv4 172.16.72.1/24 --dhcp-range 172.16.72.100-172.16.72.199 --dhcp-dns 172.16.72.1 --dhcp-gateway auto \
  --mdns-current inherit [--lease SECONDS] [--dhcp-ntp auto|IP[,IP]] [--dhcp off | --dhcp-from RECORD] \
  [--zone ZONE_ID] [--apply]
```

`--save-prior` and `--mdns-current inherit|explicit` are required on every `network set`.

**Why `--mdns-current` is required.** The GET always reports the effective mDNS boolean, so the tool cannot see
whether the network inherits the site setting. The operator states the current mode, and the tool preserves it.

- `inherit` sends `mdnsForwardingEnabled: null` in both the candidate body and the prior record.
- `explicit` copies the fetched boolean into both.

The tool never changes the mode.

1. **Fetch** `getNetworkDetails`.
2. **Guard:** refuse with no write if any of these holds:
   - the response `id` is not the requested UUID (`id_mismatch`);
   - `management` is not `GATEWAY`, which protects the MOD 101 VLAN-only object;
   - the response has any root outside the gateway request roots, other than `id`, `default` and `metadata`
     (`schema_drift`);
   - DHCP flags are given while the current DHCP state is not `SERVER`, unless `--dhcp-from` supplies one. A null or
     absent `dhcpConfiguration` is the same "off" state.
3. **Strip** `id`, `default` and `metadata`, and **overlay** only the requested values:
   - the host and the prefix;
   - in the DHCP `SERVER` object:
     - `ipAddressRange` and `leaseTimeSeconds`;
     - `dnsServerIpAddressesOverride` (an IP list, or `auto` to remove it);
     - `gatewayIpAddressOverride` (`--dhcp-gateway auto` removes it so the default gateway is assigned; an IP sets
       it);
     - `ntpServerIpAddresses` (an IP list, or `auto` to remove it);
   - `zoneId`;
   - `--dhcp off` removes `dhcpConfiguration`;
   - `--dhcp-from RECORD` restores the `dhcpConfiguration` object from a record bound to the same site and network,
     and later flags may overlay it;
   - `mdnsForwardingEnabled` follows `--mdns-current`.

   Every other value is copied unchanged, including:
   - the complete `ipv6Configuration` and RA;
   - DHCP guarding, `autoScaleEnabled`, auxiliary subnets and NAT outbound;
   - every other DHCP option.
4. **Validate:** check the final candidate body and the would-be prior envelope before any side effect:
   - the credential check in section 5.6;
   - the root and null checks in section 5.5;
   - the IPv4 guard in section 6.4.

   The would-be envelope is the stripped fetch with the `--mdns-current` value applied.
5. **Record:** see section 6.5. The first preview or apply that names the record creates it. A record that already
   exists is kept unchanged, provided its bindings and its `mdnsCurrent` value match this command.
6. **Preview:**
   - the scrubbed site and network UUID, and the scrubbed network name;
   - the method;
   - the scrubbed full body;
   - the changed pointers, with old and new values;
   - the `--mdns-current` decision.
7. **Apply** (`--apply`):
   - Re-fetch the network and repeat step 2.
   - Before any mDNS transform or record comparison, canonicalize the latest current GET, stripped of `id`,
     `default` and `metadata` but otherwise untransformed. Compare it with `firstCurrentSha256`, the canonical
     digest of the first current GET that the record was created from.
   - On any difference, refuse with `concurrent_change` and no write. The fetched mDNS boolean is never compared with
     a saved `null`. This binds the reviewed state to the applied state, even across invocations.
   - Only then rebuild the candidate from the latest GET, as in steps 3 and 4.
   - Send one PUT, then reconcile (section 8).

The `PLAN.md` uses, each with its own `--save-prior` record:

- `--lease 60` on Default;
- the renumber shown above, with an explicit gateway DNS `172.16.72.1` and `--dhcp-gateway auto`;
- `--dhcp-range 172.16.72.80-172.16.72.199`;
- `--lease 86400`;
- in the inside-pool branch, `--dhcp off` and then `--dhcp-from RECORD --dhcp-range ...`. Reservations stay blocked.

### 6.3 `unifi network restore`

```sh
go run ./cmd/unifi network restore --site SITE --network DEFAULT_ID --record private/rollback/default-1.json \
  [--apply]
```

This is the rollback route for any `network set`.

1. **Before any dial:**
   - check the record's format, its archive version and its `mdnsCurrent` value;
   - check that its site and network bindings equal the flags;
   - unwrap only the record's `body`, then apply the credential and root checks.
2. **Fetch and guard.** Fetch the target and apply the guards in section 6.2 step 2. The current object and the
   record must also have the same archive, site, network UUID, `vlanId` and `management`, or the command refuses
   with no write.
3. **Preview** the diff between the current object and the record body.
4. **Apply** (`--apply`):
   - Fetch again and repeat step 2.
   - Refuse with `concurrent_change` and no write if the two current-state reads differ. The record is expected to
     differ from the current state during a rollback, so the two current reads are compared with each other.
   - Send one PUT of the record body, then reconcile (section 8).

The record body is the exact prior state, so the stale-address check in section 6.4 does not apply to it. All other
guards do.

### 6.4 IPv4 guard

These checks apply to every network body except where stated:

- `vlanId` is from 1 to 4009, and create refuses 1.
- The prefix is from 8 to 30, and the host is a usable address inside it, neither the network nor the broadcast
  address.
- **Range:**
  - inside the subnet;
  - `start ≤ stop`;
  - neither endpoint is the network or the broadcast address;
  - it does not contain the host;
  - it does not contain a gateway override.
- **Counts and bounds:**
  - `leaseTimeSeconds` is from 0 to 31536000;
  - at most 4 DNS overrides and at most 2 NTP and 2 WINS servers.
- **Overrides lie inside the subnet.** `gatewayIpAddressOverride` must be a usable address inside the subnet. The
  DNS and NTP overrides that `network set` writes must be IPv4 literals.
- **Stale address on a subnet change (`network set` only):** when the host or prefix changes the subnet, every
  retained IPv4 literal in the old subnet is refused with the new kind `stale_address` and no write. This applies
  unless the same command explicitly replaces the field, or removes it with `auto`. The fields checked are:
  - `gatewayIpAddressOverride`;
  - `dnsServerIpAddressesOverride`;
  - `ntpServerIpAddresses`;
  - `winsServerIpAddresses`;
  - `pxeConfiguration.serverIpAddress`;
  - `tftpServerAddress` and `option43Value`, when they are IPv4 literals;
  - any `additionalHostIpSubnets` entry overlapping the old subnet.

  Fields without a flag (WINS, PXE, TFTP, option 43 and auxiliary subnets) block the renumber until they are
  changed outside this tool or found absent. A `network restore` of an exact record is the explicit, valid
  restoration path.

### 6.5 Prior record

- **Format:** a `0600` JSON envelope, written under a private directory using the `privateDir` rules from 0001.

  ```json
  {"format": "unifi-network-prior/v1", "archive": "11.0.104", "siteId": "…", "networkId": "…",
   "mdnsCurrent": "inherit|explicit", "firstCurrentSha256": "…", "savedAt": "RFC 3339", "body": {}}
  ```

  `firstCurrentSha256` is the SHA-256 of the canonical, untransformed, stripped first current GET. Canonical means
  sorted keys, compact form, exact number text, and null kept distinct from absent.

- **Creation:** with `O_CREATE|O_EXCL`, so it is never overwritten.
  - When the record exists with the same bindings and the same `mdnsCurrent`, it is reused unchanged. This keeps
    the first, safe prior record across repeated previews.
  - When it exists with different bindings or a different mode, the command is refused.
- **Exactness:** the `body` is the exact stripped fetched JSON, never scrubbed. Its `mdnsForwardingEnabled` follows
  `mdnsCurrent`: `null` for `inherit`, or the fetched boolean for `explicit`. The credential check runs on the
  decoded envelope before the file is created. If it fails, no file is created and nothing is sent.
- **Use:** only `network restore` and `--dhcp-from` read a record. Before any dial, both check the format, the
  archive version, `mdnsCurrent` and the site and network bindings, and both unwrap only `body`.

## 7. Generic CLI write

```sh
go run ./cmd/unifi write OPERATION_ID [--path k=v ...] [--query k=v ...] [--body-file PATH|-] [--apply]
```

- **Operations:** the allowlist, except `createNetwork` and `updateNetwork`, which use section 6.
- **Body:** only from `--body-file` (`-` is stdin), and checked as in sections 5.5 and 5.6.
- **Preview is the default.** Without `--apply`, only GETs are sent.
  - The preview shows the scrubbed site and target identity: the object UUID, or the ordering zone pair.
  - For an update or delete, it fetches the current state through the catalogued GET counterpart. For objects it
    checks that the fetched `id` equals the path UUID, and for ordering it uses the pair.
  - It shows the scrubbed body and the changed pointers.
- **Readback guards.** Each is checked at preview and again immediately before `--apply`:
  - `deleteNetwork` is refused if `default` is `true` (the Default network) or `management` is `UNMANAGED` (the
    MOD 101 VLAN-only object). `force` is refused (section 5.2).
  - **Ordering:**
    - both buckets are present;
    - every entry is a UUID;
    - no ID repeats within or across the buckets;
    - the ID set equals the set that `getFirewallPolicyOrdering` currently returns for the same site and zone pair.
  - If the fetched state changed between preview and apply, the write is refused with `concurrent_change`.
- **Create reconciliation.** For a create, the command records the collection IDs first, with a read-only list
  (section 8.2).
- **Apply:** exactly one write is sent, following section 5, then reconciliation runs.

## 8. Verification and reconciliation

### 8.1 Verification states

Every write reports two separate results. Neither result ever causes a re-send.

1. **Transport disposition** (section 5.4): `not_sent`, a classified HTTP status, or `write_outcome_unknown`.
2. **Reconciliation** from read-only checks:

| State | Meaning |
| --- | --- |
| `verified` | The response, where one exists, and the read-only check both match the intent. |
| `mismatch` | A readable result contradicts the intent. Examples: an object-update response whose `id` differs from the target, a readback value that differs, or a deleted object that is still present. |
| `unverified` | The write may have succeeded but cannot be confirmed. Examples: a 2xx with a missing or invalid UUID, a failed or unreachable GET, a create with no unique matching candidate, or a pointer that cannot be observed. |

Finding the object through reconciliation never changes the transport disposition. A `write_outcome_unknown` stays
unknown even when reconciliation is `verified`.

Rules for receipts and readbacks:

- A create `2xx` must carry a valid UUID `id`.
- An object update `2xx` must carry the target UUID.
- **Ordering is exempt from the UUID rule:** its `200` DTO has no `id`. Both returned buckets must equal the sent
  buckets.
- **Normalization:** a null or absent `dhcpConfiguration` means "off", and a null or absent
  `gatewayIpAddressOverride` means "default gateway" (`--dhcp-gateway auto`). Each pair compares as equal in
  readbacks and in previews.
- **mDNS:** the GET verifies only the effective boolean.
  - With `explicit`, it is compared.
  - With `inherit`, the sent `null` is unobservable. It is reported as unobservable with the effective value, and
    never as a mismatch.

### 8.2 Read-only reconciliation per operation

| Operation | Reconciliation, using GETs only |
| --- | --- |
| Create with a valid `201` UUID | GET that exact UUID through its detail operation, and compare the intended observable fields. |
| Create with a lost receipt | Exhaust the paged collection (`getNetworksOverviewPage`, `getFirewallZones` or `getFirewallPolicies`) and diff it against the IDs recorded before the POST. New IDs are candidates only. GET each candidate's details and compare every intended observable field: for a policy, its action, zones and filters; for a network, its VLAN, IPv4 and DHCP values. Exactly one full match gives `verified`. Anything else gives `unverified`, and the command stops. |
| Update | GET by the exact UUID and compare the intended pointers. |
| Delete | GET by the exact UUID: `404` gives `verified` (absent), a present object gives `mismatch`, and any other error gives `unverified`. |
| Ordering | Compare the `200` buckets, then GET the same site and zone pair and compare both buckets again. |
| Default renumber, or its `network restore` | The origin that the write used becomes unreachable, so the result is `unverified`. Retarget `UNIFI_CONSOLE_URL` as `PLAN.md` describes: to the new address after a renumber, or back to the old address after restoring the old subnet. Then re-run the same command without `--apply`. An empty change list confirms the write. |

## 9. Planned paths

- `unifi/write.go`: `WriteOperations`, `WriteResult`, `Client.Write`, the fresh HTTP/1 write transport and outcome
  classification, with their tests.
- `unifi/writeroots.go`: the generated discriminator-specific root table and the body checks, with an archive
  parity test.
- `unifi/netintent.go`: the network create, set and restore builders, the guards, the merge and the prior record,
  with their tests.
- `cmd/unifi/write.go`: the `write` and `network create|set|restore` commands, previews and reconciliation, with
  their tests.
- `internal/mockconsole`: method-aware recording, with dial and request counters, for loopback write tests.
- `docs/unifi-writes.md`: a new, additive usage document.
- `README.md`, `PLAN.md`, the catalogue and the read path do not change.

## 10. Acceptance criteria (loopback only)

1. **Read path unchanged.**
   - All existing tests pass, including `TestProductionGETOnly`, `TestNoProductionMutationSeam`,
     `TestTLSAndRedirects`, `TestTransportLimitsAndRetry` and `TestTransportRedaction`.
   - `Client.Call` returns `write_not_permitted` for all 32 write operations, and `catalog --json` lists 73.
   - GET retries and connection reuse are unchanged.
2. **Allowlist.** `WriteOperations()` equals the 12 IDs in section 4. The other 20 write operations and all 41 GETs
   are refused with 0 dials.
3. **One attempt, counted at both ends.** Counting dials and handler requests separately:
   - a `PUT` and a bodyless `DELETE` each produce exactly 1 dial and at most 1 handler request on `503`, on `429`
     with `Retry-After`, and on a reset after the request;
   - a server that closes the connection before reading produces 1 dial and no second dial for either method;
   - the request has `GetBody == nil` and no idempotency header, and the write transport has keep-alives disabled
     and HTTP/1.1 only;
   - the results are `api_status`, `rate_limited`, `write_outcome_unknown` and `write_outcome_unknown`;
   - a dial failure gives `network` with 0 handler requests;
   - the shared gate and token bucket serialize a concurrent read and write.
4. **No redirect.** A `307` produces 1 handler request and `redirect_refused`.
5. **No force from the SDK.** `Client.Write(deleteNetwork)` with `force=true` or `force=false` is refused with
   `invalid_parameter` and 0 dials.
6. **Body checks.** Each of these returns `invalid_parameter` with 0 dials:
   - invalid JSON, a non-object, more than 64 KiB, or a duplicate key at depth 0 or 3;
   - an unknown root, a cross-variant root (for example `ipv6Address` on `A_RECORD`), a missing variant-required
     root (`ttlSeconds` on `A_RECORD`, or `items` on `IPV4_ADDRESSES`), a wrong root type, or an out-of-bounds root;
   - an ordering body with a missing bucket, a non-UUID entry, or a duplicate within or across buckets;
   - a null root other than `mdnsForwardingEnabled`, `ipv6Configuration` or `dhcpGuarding` (for example
     `"name": null`). Those three documented nulls pass, and their null versus absent shape is preserved.
7. **Confidentiality.**
   - **Local inputs** give `credential_in_body` with no file and 0 dials:
     - a body file or restore record containing the synthetic key in raw, URL-encoded or JSON-escaped form (for
       example `SENTINEL…`), in a key or a string, including the envelope metadata;
     - a UUID-shaped synthetic key supplied as `--zone`.
   - **Reflected data:** a key reflected by the required GET, in a retained field, gives `credential_in_body` after
     that read only. There is no file and 0 mutation dials, and an existing safe record stays byte-identical.
   - A response echoing the key is absent from `WriteResult`, from `Error.RawBody()` (which is nil), and from
     stdout, stderr, previews and diffs.
   - Echoed key-shaped IDs and names are scrubbed or rejected as non-UUIDs.
8. **Network set merge (golden).**
   - The fixture has static IPv6 with RA, DHCP guarding, NTP, domain, PXE and option 43 values, NAT, a zone and
     mDNS.
   - The PUT equals the fixture without `id`, `default` and `metadata`, with only the requested pointers changed.
9. **Renumber guard.** A fixture whose gateway override, DNS override, NTP and `option43Value` are in the old subnet:
   - The renumber without replacements gives `stale_address` with 0 writes.
   - With `--dhcp-dns 172.16.72.1 --dhcp-gateway auto --dhcp-ntp auto`, it still gives `stale_address` because of
     option 43.
   - Without option 43, the PUT has the new DNS, no gateway override, no NTP, and an unchanged IPv6 tree.
   - A pool endpoint at `.0` or `.255`, or a range containing the host or the gateway override, gives
     `invalid_parameter`.
   - After the exact PLAN renumber flags, a readback with `gatewayIpAddressOverride: null` is `verified`, and the
     reconciliation preview shows an empty change list.
10. **Network guards.** Each of these refuses with 0 writes:
    - `id_mismatch`;
    - `UNMANAGED` or `SWITCH` management;
    - `schema_drift`;
    - DHCP flags on a `RELAY` or off network without `--dhcp-from`;
    - `network set` without `--save-prior`;
    - generic `write createNetwork` or `write updateNetwork`.
11. **Prior record.**
    - The record is `0600`, uses `O_EXCL`, and is bound to the site and network.
    - A second preview with the same path keeps the first bytes.
    - A path bound to a different network is refused.
    - A record with the wrong format, archive, `mdnsCurrent` or bindings is refused by both `restore` and
      `--dhcp-from` before any dial.
    - A reused path with a different `mdnsCurrent` is refused.
    - `restore` sends exactly the recorded `body`.
    - `set` applied after an out-of-band change gives `concurrent_change` with 0 PUTs. This includes a change to the
      effective mDNS boolean.
    - With `--mdns-current inherit` and no out-of-band change, the apply succeeds. The GET boolean is never compared
      with the record's `null`.
    - Each of these `restore` cases refuses with 0 PUTs:
      - a current `vlanId` or `management` that differs from the record;
      - an IPv6 or zone change between the two current reads (`concurrent_change`).
12. **DHCP off and normalization.** `--dhcp off` omits `dhcpConfiguration`. A readback of either `null` or an absent
    field is `verified` as off. `--dhcp-from` with `--dhcp-range` restores the recorded object with only the range
    changed.
13. **mDNS.**
    - `network set` without `--mdns-current` is refused before any dial.
    - On an inherited fixture, `--lease 60 --mdns-current inherit` sends `mdnsForwardingEnabled: null`, and the
      record body holds `null`. The boolean readback is unobservable, not `mismatch`. `restore` of that record sends
      `null` again.
    - `explicit` copies the fetched boolean into both the body and the record.
14. **Network create.**
    - The body has explicit `isolationEnabled`, `cellularBackupEnabled`, `internetAccessEnabled`,
      `autoScaleEnabled`, `leaseTimeSeconds` and `pingConflictDetectionEnabled`.
    - It has no `ipv6Configuration`, `mdnsForwardingEnabled` or `option43Value`.
    - VLAN 1 is refused, and VLANs 2 and 4009 are accepted.
15. **Identity and reconciliation.**
    - An ordering `200` DTO without any `id` is `verified` by equal buckets in the response and in the pair GET.
    - A create `201` with a valid UUID is verified by an exact detail GET.
    - **A create with a lost response:**
      - The transport disposition stays `write_outcome_unknown`.
      - Reconciliation pages the whole collection and checks the details of each new candidate. A single new
        candidate with the same name but a different action is `unverified`. Exactly one full match is `verified`.
      - Nothing is re-sent.
    - A create `201` without a valid UUID is `unverified`.
    - An update response with another UUID is `mismatch`.
    - A delete readback of `404` is `verified`, a present object is `mismatch`, and a `500` is `unverified`.
    - A successful PUT followed by an unreachable GET is `unverified`, not `mismatch`.
16. **Default and MOD protection.** Generic `deleteNetwork` on a `default: true` or `UNMANAGED` network is refused
    with 0 writes.
17. **Unknown outcome.** A connection closed after the PUT body is received gives `write_outcome_unknown`, exit `4`,
    1 dial and no re-send.
18. **Gates.** All of these pass with the offline Go settings:
    - `go test ./...` and `go test -race ./...`;
    - `go vet ./...` and `gofmt`;
    - `make lint`;
    - byte-identical regeneration of every generated file.

## 11. Alternatives considered

| Option | Assessment |
| --- | --- |
| Generic body only, for every operation | A hand-written full network PUT can silently remove IPv6, DHCP options or guarding. Rejected for networks. |
| **Typed network commands with restore records, plus generic allowlisted writes (chosen)** | Network changes are partial, guarded and reversible. Other objects are small, root-checked by variant, and previewed against a readback. |
| Clearing `GetBody` on the shared transport | It does not stop Go's reused-connection retry for bodyless requests. Rejected in favor of a fresh non-reusing transport. |
| Full nested schema validator | Stronger offline checking, but a new framework beyond the needs of this increment. Rejected. |
| Declarative plan file with bulk apply | Excluded by scope. It also multiplies the unknown-outcome cases. |
| Legacy controller endpoints for reservations and port profiles | Undocumented in the archive, and they need a different session authentication. Excluded. |

## 12. Risks

- **A Default renumber cuts the operator's session.** The single PUT is expected to end as `write_outcome_unknown`
  or `unverified`. Recovery is the `PLAN.md` reconnect, then a preview through the new origin.
- **Firewall zone `networkIds` and ordering lists are full replacements.** The readback preview and the ordering
  guard reduce the risk, but cannot prove intent.
- **Root-level checks only for generic bodies.** Nested fields are checked by the console.
- **A newer console than 11.0.104.** It may add response roots. `schema_drift` then stops `network set`, and the
  archive must be re-pinned.
- **Option 43, WINS, PXE, TFTP or auxiliary subnets in the old subnet** block a typed renumber by design (section
  6.4).

## 13. References

- `docs/unifi-network-api/v11.0.104/openapi.json`, the governing source for every schema, variant, bound and omission
  rule quoted here.
- [UniFi Network API, Update Network (v11.0.97 index, adjacent version)][ui-update]: "If this field is omitted or
  null then IPv6 is not configured on this Network."
- [Go `net/http` Transport and Request][go-http]: `GetBody`, `DisableKeepAlives`, `TLSNextProto` and the replay
  rules for reused connections.

[ui-update]: https://developer.ui.com/network/v11.0.97/updatenetwork
[go-http]: https://pkg.go.dev/net/http#Transport
