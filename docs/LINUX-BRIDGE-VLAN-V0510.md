# v0.5.10 — Linux kernel bridge VLAN observation

Source relationship: `Corsinvest/cv4pve-report` node bridge/bond/VLAN inventory,
official PVE node-network + QEMU/LXC config GETs. DeepAudit previously checked
`bridge_vids` **declarations only**, with no independent Linux bridge-port
VLAN configuration source.

## Changes

1. Adds one exact immutable read-only command: `bridge -j vlan show`.
   `bridge vlan add/del` or any other variable command is rejected.
2. Parses the resulting bounded JSON *before evidence persistence*, retains
   only validated Linux interface names and VLAN 1..4094 numeric intervals.
   Drops all extra fields (hardware/MAC/IP/labels/free text). A malformed,
   over-sized or unsupported response is rejected and marked unavailable.
3. Adds `network_topology.runtime_vlan` with observed interface count,
   minimal evidence IDs, and a restricted observation scope.
4. A guest NIC's configured VLAN `tag` is compared to matching bridge
   interface **self-port membership** only when both are available.
   The per-NIC field `vlan_in_kernel_bridge_self_membership` is
   `true/false/null`; `false` is NOT a guest connectivity failure.
   The guest tap/veth attachment, port tagging and real packet forwarding
   are NOT demonstrated.
5. Adds `coverage.network-vlan-runtime`. Its highest rating is
   `partial`, even with a successful kernel JSON read.

## Exact security boundary

- No shell, no Python subprocess with user-controlled arguments; single
  literal allowed tuple.
- No `ip link set`, `bridge vlan add`, `bridge vlan del`, `pvesh set`,
  guest lifecycle or raw capture of unrecognized kernel JSON fields.
- Missing iproute2 `bridge` binary, unsupported PVE/kernel JSON, or
  permission errors yield `unavailable`, not a healthy network assertion.
- Interface names are operational metadata and the private report directory
  is still required. The pre-existing PVE config evidence may contain other
  private data and is outside this new VLAN-only projection.

## Acceptance

The fixed JSON fixture suite checks malformed values, field redaction,
boolean VLAN IDs, VLAN ranges, unreachable/missing claims, and immutable
command policy. Actual Proxmox 8/9 with bridge ports, bonds, VLAN-aware
bridges and SDN remains untested.

`UP02-vlan-semantics` remains **partial**: the native kernel bridge output
does not establish VLAN-to-VM dataplane delivery or cluster SDN topology.
