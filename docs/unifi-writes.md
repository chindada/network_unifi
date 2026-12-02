# UniFi Cloud Connector Writes

Use the Site Manager key, Console ID and Network site as described in [Configure cloud access](../README.md#configure-cloud-access).
The Console ID selects the UDM. The Network site UUID selects a site within that console. All requests use verified
TLS to `api.ui.com`.

## Preview and apply

`network create`, `network set`, `network restore` and `write` preview by default. Check the console and site, target
object, method and body before adding `--apply`. Each invocation applies at most one write. The helper validates
the request locally and uses the same archived operation paths as the reader. The console still validates deeper
nested fields and permissions.

The following commands use a `SITE_ID` and `NETWORK_ID` obtained by inspecting the intended console. Pass the
actual Network UUIDs. Do not use the Console ID as a site UUID.

### Network objects and DHCP

Create a gateway-managed VLAN and preview its DHCP settings.

```sh
go run ./cmd/unifi network create --site "$SITE_ID" --name IoT --vlan 30 --ipv4 172.16.75.1/24 \
  --dhcp-range 172.16.75.50-172.16.75.199 --lease 86400 --dhcp-dns 172.16.75.1
```

To shorten the lease on an existing gateway-managed network, preserve the current mDNS mode and save the prior
configuration. Use `inherit` below if the network inherits the site setting, or `explicit` for an explicit setting.
The detail GET reports the effective value, so the tool cannot decide this mode from its response.

```sh
go run ./cmd/unifi network set --site "$SITE_ID" --network "$NETWORK_ID" --lease 60 \
  --mdns-current inherit --save-prior private/rollback/default-lease.json
```

Apply with the same flags and `--apply` after reviewing the preview. The saved record binds the exact prior
configuration to the console, site and network. Assign a distinct file to each separate change. Existing records
stay private and are never overwritten. After `concurrent_change`, retain the old record and use a new
`--save-prior` path for a fresh preview. Review it before applying.

To preview restoring the prior configuration to the exact same target:

```sh
go run ./cmd/unifi network restore --site "$SITE_ID" --network "$NETWORK_ID" \
  --record private/rollback/default-lease.json
```

### Firewall and related objects

Use `write OPERATION_ID --path k=v --query k=v --body-file PATH`. Pass repeated flags for required path and query
values. `--body-file -` reads JSON from stdin. Use an object that matches the archived request schema for the
specific operation and its discriminator. Omit unused optional firewall policy roots such as
`connectionStateFilter` and `ipsecFilter` when they have no value.

| Operation | Purpose |
| --- | --- |
| `createFirewallZone`, `updateFirewallZone`, `deleteFirewallZone` | Task-owned zones and network membership |
| `createFirewallPolicy`, `updateFirewallPolicy`, `deleteFirewallPolicy` | Policy changes and rollback |
| `updateFirewallPolicyOrdering` | Existing policy IDs for one source and destination zone pair |
| `updateDnsPolicy`, `updateTrafficMatchingList` | Update a referenced object |
| `deleteNetwork` | Remove a task-owned gateway network after reviewing references |

Network create and update use the typed commands above. For the order operation, supply both zone IDs as query
values and keep every existing policy ID in exactly one of the two ordered buckets. Network deletion refuses
`force` and requires a readback of the target. Do not supply a delete body.

## Reconcile after a failed or uncertain write

An inherit-mode set or restore can return HTTP 200 with `disposition: http_status`,
`verification: unverified`, and exit 1 when `/mdnsForwardingEnabled` is the sole unobservable pointer and
there are no mismatched pointers. The detail GET shows the effective value. Re-run the same command without
`--apply` and confirm the observable change list is empty before continuing. An inherit-mode restore preview
still lists that unobservable `/mdnsForwardingEnabled` entry, from the effective boolean to `null`. Review it
separately from the observable changes, and confirm no other change remains. Use the readback to decide
whether any further action is needed. Review any new apply separately from reconciliation.

The Connector and UDM can change state before a timeout or disconnect reaches the caller. Exit code `4` signals
an unknown result. Re-read the intended object on the same Console ID and site. Use the returned UUID when available,
or read the relevant collection and inspect exact candidates before deciding what to do. An ambiguous cloud 404
does not prove that a target was removed. The tool does not send a second mutation to resolve uncertainty.

Switch port VLANs, device management overrides, individual MAC-based DHCP reservations and the inform host do not
have documented write operations in the archived Network API. Perform those steps separately through the Site
Manager web UI when available. For planned dependency order and local recovery, see the
[cloud network configuration plan](../PLAN.md).
