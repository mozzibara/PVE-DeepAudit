# v0.5.46 — observed collection contract gaps (source candidate)

Baseline: v0.5.45 exact main 95b8c03b84af1c4362f0cd78bca26cb37255c0cd.
Local signed v0.5.45 audit integrity recovery was reported PASS; see #84.
No actual host payload, selectors, inventory, findings, paths or hashes are included here.

## Charter gate: ACCEPT_OBSERVED_GAP

- Bridge VLAN runtime, node day RRD and nftables structure are existing fixed read-only
  collectors supporting charter sections 2 (host/network/performance) and 3 (technical
  report evidence). The recorded failure kind was capture-limit. Keep the exact
  commands, timeout, broker budget, stderr and persisted evidence budgets. Fixed
  local stdout ceilings: 480,000 bytes for bridge and day RRD, 960,000 for nft ruleset.
  These are finite engineering candidates, not measured live output lengths. RRD
  has no server field-filter parameter; reducing timeframe would change the evidence.
  Reject over-budget and incomplete data, retain UNKNOWN, and require new signed
  acceptance before deployment. Existing parser row/range limits remain enforced.
- Backup included-volumes returns an ExtJS tree. Upstream Perl mountpoint_backup_enabled
  and QemuConfig get_backup_volumes emit 0/1 scalars; pvesh CLIFormatter directly JSON
  serializes the value. Accept exact integers 0/1 and normalize to bool; do not accept
  floats, strings, arbitrary truthy values, or invalid slots. Missing/null remains unknown.
- LXC get_interfaces can return undef if namespace access fails; QGA API returns a
  result wrapper. Classify explicit null (including exact known envelopes) as unavailable,
  never a successful empty inventory. Other malformed shapes remain rejected. The
  exact live rejected payloads are deliberately unavailable; no claim that null or
  numeric flags explain every historical rejection.
- Remove a nonfunctional docstring escape warning. No command allowlist extension,
  permission/sandbox relaxation, broker changes, retries, recovery or deployment.

Upstream reviewed source files (blob IDs, not claims about installed upstream version):
- proxmox/pve-container src/PVE/API2/LXC.pm 20548220161f42ed8503c66bbdc91835983e2e6c
- proxmox/pve-container src/PVE/LXC.pm e6ff199c90e654184b9990d22e9b5557342c2217
- proxmox/pve-container src/PVE/LXC/Config.pm 21f3a03e665bb0cc4ef9957f36d7b856c7bdbe89
- proxmox/pve-manager PVE/API2/Backup.pm 7e1173bfa7fa5dfcb8484e7d1788e685ac2aa601
- proxmox/qemu-server src/PVE/QemuConfig.pm 29a4b8b305e93309444eb58b70331b2b2b97b45d
- proxmox/qemu-server src/PVE/API2/Qemu/Agent.pm 5c1e4e0b5d4f2d10a9d26262a3c2e2f0c64ae4a0
- proxmox/pve-manager PVE/API2/Nodes.pm aa35a696a13632f841e7a9e8c6fc172ca1d1fd18
- proxmox/pve-common src/PVE/CLIFormatter.pm 758809eb35164752accb0ffcb567ce620d89a82a

Other nonzero exits are not interchangeable: test -f false, optional config/custom
certificate absence, LVM/Ceph/replication/tool applicability, guest-agent command
support, and smartctl bit 2 require command-specific proof. Missing optional executable
is an environment limitation. Never install a package to turn a status green.
Unproven causes: DEFER_UNPROVEN. New host commands, privilege changes, restore tests:
BLOCKED_BY_POLICY without separate operator approval.

Local focused tests run on byte-verified Native kit: old source RED; repaired source
seven test methods PASS, including actual inert POSIX child capture, malformed data,
no raw evidence persistence, and broker cap preservation. Full repository CI and
exact-main verification remain separate gates. No production scan or signature.
