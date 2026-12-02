# UniFi Cloud Network Configuration Plan

Configure UniFi Network from the Work MAC using UniFi Cloud Connector and the Site Manager web UI. Use the same
Console ID and Network site UUID for all operations. Use an internet connection independent of the UDM, such as a
cellular hotspot, and keep Work MAC Ethernet unplugged from the XG during each configuration or rollback procedure.
Reconnect Ethernet and renew DHCP after confirming the procedure is complete. UDM Wi-Fi depends on Default.
Use direct LAN access on the UDM for emergency recovery.

## Target addresses

| VLAN | Network | Subnet | DHCP pool | Fixed addresses |
| --- | --- | --- | --- | --- |
| 1 | Default | 172.16.72.0/24 | .100–.199 while binding, then .80–.199 | `enp1s0` .98, `enp2s0` .99, `vmk0` .97 by DHCP reservation |
| 10 | Management | 172.16.73.0/24 | .100–.199 | XG .11, Pro Max .12, Flex .13, AP .14 |
| 30 | IoT | 172.16.75.0/24 | .50–.199 | VIZO bridge .49 by DHCP reservation |
| 50 | Lab VMs, later | 172.16.77.0/24 | .50–.199 | — |
| 101 | MOD | Existing unmanaged VLAN-only object | none | — |

Keep ESXi `vmk0` on Default and reserve `172.16.72.97` for its own MAC. That address is in the `.80–.97`
reservation range and distinct from the Ubuntu `.98` and `.99`. The old Default is `192.168.1.1/24`, pool
`.6–.254`. Leave `.74` and `.76` as optional /24s and reserve `.78` and `.79`. The /21 is the planning block.

## Prepare

1. Confirm no routed WAN, VPN, static, host or container network overlaps `172.16.72.0/21`, including with the VPN
   connected. Confirm the separate internet path overlaps neither that block nor `192.168.1.0/24`. Confirm planned
   assignments and fallback addresses are free. Confirm UDM LAN 2 and LAN 8 are empty and native Default.
2. Connect the Work MAC to the independent internet path, unplug its XG Ethernet link, and confirm Site Manager
   still reaches the UDM. Set the Site Manager key and Console ID as described in the
   [README](README.md#configure-cloud-access). Verify the site identity with `info` and `sites`. The `network`
   commands use the Network site UUID from `--site`, or from `UNIFI_SITE_ID` when `--site` is omitted.
   Record a System Config Backup off the UDM, and ensure
   local access to the Ubuntu console and ESXi DCUI.
3. Record the baseline from the repository root.

   ```sh
   go run ./cmd/unifi baseline --out private/baseline/pre-172.json
   go run ./cmd/unifi topology --from private/baseline/pre-172.json
   ```

4. Privately record the old Default gateway, DHCP pool, DNS and lease; reservations by MAC; the pinned inform host
   and objects containing old addresses; and each Ubuntu NIC's and ESXi `vmk0` mode and routes. Record which Console
   ID and site the backup and each rollback record belong to.
5. Use `network create`, `network set`, and the allowlisted `write` commands for supported operations. Each command
   shows a preview unless given `--apply`. For each `network set`, use a distinct file under `private/rollback/` and
   choose `--mdns-current inherit` or `explicit` based on the current UI setting. Keep the record for `network restore`.
   After `concurrent_change`, retain the old immutable record and review a fresh preview with a new
   `--save-prior` path. An inherit-mode set or restore can return HTTP 200 with `disposition: http_status`,
   `verification: unverified`, and exit 1 solely because `/mdnsForwardingEnabled` is unobservable. If that is
   the only unobservable pointer and there are no mismatches, re-run without `--apply` and confirm the observable
   change list is empty before continuing. An inherit-mode restore preview still lists that unobservable
   `/mdnsForwardingEnabled` entry, from the effective boolean to `null`. Review it separately from the observable
   changes, and confirm no other change remains. On exit 4, re-read the target through the same Console ID and review
   any new apply separately from reconciliation.

## Configure the network

### A. Rescue and IoT

1. **CLI.** Create Management at `172.16.73.1/24` with no IPv6 and DHCP `.100–.199`. Permit console adoption,
   gateway DNS, the approved NTP server and updates.
2. **Site Manager web UI.** Set UDM LAN 8 to native VLAN 10 for direct rescue. Keep LAN 2 on Default. From LAN 8,
   direct access is `https://172.16.73.1`. Confirm LAN 8's native VLAN and Management DHCP in the UI before changing
   the Default subnet.
   If local recovery is needed and there is no lease, use `172.16.73.250/24` on the adapter.
3. **CLI.** Create IoT at `172.16.75.1/24` with IPv4 only, DHCP `.50–.199` and a separate zone. Allow gateway
   DHCP and DNS and WAN egress. Block UDM admin and Default and Management hosts using network objects. Keep the
   required DHCP and DNS allowances ahead of the admin block in the applicable policy order.
4. **Site Manager web UI and CLI.** Keep Gateway mDNS Proxy enabled for Default and IoT. Use `createFirewallPolicy`
   for the VIZO VZ-HZH HomeKit bridge. Use the TCP port advertised by the bridge's `_hap._tcp` service. The verified
   port is `36522`.

   - Allow new and established TCP connections from Default to `172.16.75.49` on port `36522` before the default
     Internal-to-IoT block.
   - Allow established TCP replies from the bridge IP and MAC, source port `36522`, to Default. Put this rule
     before `IoT Block Default and Management`.
   - Allow UDP destination port `5353` from the bridge IP and MAC to `172.16.75.1` and `224.0.0.251` in the
     Gateway zone. Put this rule before `IoT Block Other Gateway Traffic`.

5. **Site Manager web UI.** Tag VLAN 30 on both UDM 11 and XG 9. Make XG 1 native IoT for the VIZO bridge.
   Reserve `172.16.75.49` for the bridge's MAC outside the dynamic DHCP pool and renew its lease.

### B. Default and hosts

1. **CLI.** Set the Default lease to 60 seconds one day ahead.
2. **Site Manager web UI.** Clear any pinned old inform host or use a name that resolves with the new Default
   settings. Identify objects that reference the old subnet before changing it.
3. **Operator, then CLI.** Confirm the Work MAC uses independent internet with its XG Ethernet link unplugged
   and the cloud console reachable. Change Default to `172.16.72.1/24` with DHCP `.100–.199`, lease 60 seconds
   and DNS `172.16.72.1`. Use the default DHCP gateway. Preserve IPv6, router advertisements and existing Wi-Fi.
4. **Operator.** Keep Ethernet unplugged and verify the new Default settings over the same Connector target. Stay on
   independent internet through step 8. Use LAN rescue only for a direct local emergency.
5. **Site Manager web UI.** Bind `enp1s0` to `.98`, `enp2s0` to `.99`, and DHCP-mode `vmk0` to `.97` by its own
   MAC. Before creating the `vmk0` reservation, confirm `172.16.72.97` is free. Retain the temporary pool until the
   bindings are in place. If the UI requires
   inside-pool reservations, keep the Work MAC Ethernet unplugged and use independent internet. Pause DHCP with
   `network set --dhcp off` and keep the pause brief. Stage and confirm the bindings in the UI while DHCP is off.
   Then restore from the pre-pause record with `--dhcp-from RECORD` and
   `--dhcp-range 172.16.72.80-172.16.72.199` in one `network set` invocation so DHCP starts on the final pool.
   Use a distinct `--save-prior` for each operation. Use this branch only if the UI can stage and confirm the
   approved bindings before serving DHCP. Otherwise roll back.
6. **CLI.** For the outside-pool branch only, widen the DHCP pool to `.80–.199` after confirming the bindings.
   Update recorded IP-dependent objects in order. Use the **Site Manager web UI** for objects without a writer.
7. **Operator.** Move the Ubuntu interfaces `enp1s0` and `enp2s0` one at a time with their existing modes and
   routes. Move `vmk0` by renewing DHCP from the ESXi DCUI, and confirm it receives `172.16.72.97`. Leave it
   untagged and keep teaming unchanged.
8. **CLI.** Capture `private/baseline/post-default.json` and analyze it with `topology --from`. Restore the lease
   to 86400 seconds.
9. **Operator.** Confirm the Default settings through the same Console ID, then reconnect Work MAC Ethernet to the
   XG and renew DHCP. Allow Default to stabilize for 24 hours before moving the infrastructure.

### C. Infrastructure management

1. **Site Manager web UI.** Allow tag 10 on UDM 11 to XG 9, XG 8 to Flex 5, the XG to Pro Max LAG, and XG 5 to AP 1.
   Preserve native Default and keep tag 101 on the XG to Flex link.
2. **Site Manager web UI.** Move AP, Flex, Pro Max, then XG to Management using the device override and DHCP, one
   at a time. Before changing XG, confirm the Work MAC is on independent internet with Ethernet unplugged. Assign
   their fixed management addresses `.14`, `.13`, `.12`, and `.11` in the same order. Keep XG last and leave the
   native VLAN distinct from the tagged management override on every affected port. Keep Work MAC Ethernet
   unplugged until this Management procedure finishes, then reconnect it and renew DHCP.

### D. Lab VMs, later

1. **CLI.** Create Lab at `172.16.77.1/24` with IPv4 only, DHCP `.50–.199`, a separate zone and WAN access.
   Apply the approved cross-VLAN services.
2. **Site Manager web UI.** Tag 50 across UDM to XG, the XG to Pro Max LAG, and only confirmed ESXi uplink ports.
   Keep Default native. Use no LACP on the ESXi standard vSwitch.
3. **Operator.** Create the `Lab-50` port group with VLAN ID 50. Keep the `vmk0` port group untagged at VLAN 0 and
   leave its teaming unchanged.

Keep MOD 101 unmanaged. Retain native 101 on XG 7 and Flex 1, and tagged 101 between XG 8 and Flex 5. Do not add an
interface, DHCP or RA for VLAN 101.

## Rollback

1. Keep LAN 8 available until recovery completes. Use the same Cloud Connector identity from independent
   internet with Work MAC Ethernet unplugged throughout cloud rollback. If cloud access is unavailable, use the
   local web console on LAN 2 for Default or LAN 8 for Management as an emergency.
2. **Site Manager web UI.** Reverse completed device fixed addresses and overrides in reverse order, XG first, before
   pruning tags. Confirm independent internet and unplugged Ethernet before changing XG.
3. **CLI.** Keep Work MAC Ethernet unplugged before restoring Default to `192.168.1.1/24`, pool `.6–.254`, and the
   recorded DNS and lease. Use the applicable prior records in reverse order with `network restore` if Connector
   remains reachable. Verify through the same Console ID.
4. **Site Manager web UI and CLI.** Restore the old reservations and inform host in the UI. For `vmk0`, restore
   any previous DHCP reservation for its MAC, or remove the task-created `172.16.72.97` reservation if none
   existed. Enable DHCP if it was stopped. Restore other objects with their available CLI or UI route.
   If working locally on LAN 2, set Ethernet to DHCP and renew. Use `192.168.1.5/24` only if no valid old-subnet
   lease arrives. Renew again after DHCP returns. Use `172.16.72.250/24` only for a direct new-Default recovery.
5. **Operator.** Restore `vmk0`, `enp2s0`, then `enp1s0` with their previous modes and routes.
6. **Site Manager web UI and CLI.** Revert IoT and Lab endpoints or port groups, profiles and tags, then delete
   the task-owned policies, networks, and zones in that order using the applicable `write` commands. Remove the
   VIZO IoT DHCP reservation and the three HomeKit policies before deleting IoT. Restore LAN 8 and then remove
   task-owned Management last. Keep MOD 101 in place. If incremental recovery fails, use the saved backup or
   UDM recovery mode.
7. **Operator.** After the cloud rollback finishes and is verified through the same Console ID, reconnect Work
   MAC Ethernet and renew DHCP.
