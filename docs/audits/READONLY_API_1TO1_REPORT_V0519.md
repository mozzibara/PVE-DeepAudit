# PVE DeepAudit v0.5.19: five official repositories to collector API audit

Date: 2026-11-13 (UTC). Target: [d2ae3b57](https://github.com/mozzibara/PVE-DeepAudit/commit/d2ae3b573740a133c060026e24434e3c7ca2dec0).

## Important scope and limits

This inventory traverses the **API source modules shipped in exactly five named GitHub repositories** (46 pve-manager Perl files, 11 pve-storage Perl files, 7 qemu-server Perl files, 4 pve-container Perl files, and 80 historical PBS Rust API files). It extracts direct `register_method(method => 'GET')` registrations, 15 generated QGA GET commands, Rust `.get(&API_METHOD_*)` router references, and the custom PBS GET /version.

**356 source GET handler references are not the same as 356 independent, safe, unique or currently available API routes.** It excludes automatic navigation index handlers, external dependency modules (Proxmox access-control, firewall, network, HA, etc.), and not-yet-audited non-GET operations that could be semantically read-only. The PVE route hints are reconstructed from source subclass registrations. Many PBS nested routes remain `symbol-only` in the CSV: these are *not* validated endpoint URLs. The historical `proxmox/proxmox-backup` GitHub branch ends in June 2024 (PBS 3.2.4), whereas current PBS documentation covers 4.2; there is no claim of PBS 4.x endpoint parity.

`GET` is **not equivalent to safe/side-effect-free**: the old PBS `src/api2/tape/media.rs` registers a GET `/tape/media/destroy` whose `destroy_media()` calls `inventory.remove_media()`. This must NEVER be allowlisted.

## Evidence inventory

- [356-row source-to-command map (JSON)](READONLY_API_1TO1_MAP_V0519.json)
- [356-row source-to-command map (CSV)](READONLY_API_1TO1_MAP_V0519.csv)
- [pve-manager: 139 registrations](READONLY_API_PVE_MANAGER.json)
- [pve-storage: 30 registrations](READONLY_API_PVE_STORAGE.json)
- [qemu-server: 39 incl. 15 dynamic QGA GETs](READONLY_API_QEMU_SERVER.json)
- [pve-container: 16 registrations](READONLY_API_PVE_CONTAINER.json)
- [PBS historical: 132 route references incl. duplicate GC routes and custom version](READONLY_API_PBS_HISTORY.json)

Pinned sources:
- [pve-manager c82473d](https://github.com/proxmox/pve-manager/tree/c82473d1f0becd7ea8cd42685472ad7b7182f0b7)
- [pve-storage 50bbabb](https://github.com/proxmox/pve-storage/tree/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e)
- [qemu-server 7f1c6d7](https://github.com/proxmox/qemu-server/tree/7f1c6d7e32b670f38a07f1cdf14a2c23903ade64)
- [pve-container db14e5e](https://github.com/proxmox/pve-container/tree/db14e5e585d7a0adc3e34191f0e50645c2ea9718)
- [historical PBS mirror 4940514](https://github.com/proxmox/proxmox-backup/tree/4940514b0f05d6cd6a5f711edfdd47c1fa41b537); [current PBS API viewer](https://pbs.proxmox.com/docs/api-viewer/index.html)

## Classification (source GET registration references)

| Upstream | Named GET | Direct collection | Conditional | Alternate partial | Not collected | Excluded from default/safety |
|---|---:|---:|---:|---:|---:|---:|
| pve-manager | 139 | 14 | 1 | 5 | 116 | 3 |
| pve-storage | 30 | 4 | 0 | 3 | 14 | 9 |
| qemu-server | 39 | 5 | 0 | 1 | 27 | 6 |
| pve-container | 16 | 2 | 0 | 1 | 11 | 2 |
| PBS historical | 132 | 3 | 2 | 0 | 107 | 20 (one destructive) |
| **Total** | **356** | **28** | **3** | **10** | **275** | **40** |

"Direct collection" means there is a matching permitted DeepAudit command path, *not* that the whole upstream response is persisted or that installed PVE/PBS behavior is integration-tested. The 38 PVE immutable allowlist route patterns are a different denominator, include source code from other repositories and bound argument variants, and must not be compared as a raw percentage.

## P0 / P1 highest-value concrete gaps, one-to-one

### PVE management (pve-manager)

| Official GET endpoint | DeepAudit now | Gap / safety condition | Priority |
|---|---|---|---|
| `/cluster/backup` | collected | bounded schedule inventory, per-run HMAC projection | existing |
| `/cluster/backup/{id}/included_volumes` | collected, up to 16 jobs | disk backup declaration != successful backup | existing |
| `/cluster/backup/{id}` | not collected | one-job full configuration/changed-on-disk cross-check; redact notes/selectors | P1 |
| `/cluster/backup-info/not-backed-up` | collected | permission-filtered policy | existing |
| `/cluster/tasks` | not collected | cross-node task completeness; single-node priority lower | P2 |
| `/nodes/{node}/tasks`, `/{upid}/status`, `/{upid}/log` | collected, 90-day/5-page/8-details bounded | cannot prove complete lifetime history | existing |
| `/nodes/{node}/rrddata` | not collected | CPU/RAM/IO trend context; read-only and window-bound | P1 |
| `/nodes/{node}/apt/update` | not collected | outdated/security update inventory | P1 |
| `/nodes/{node}/network/{iface}` | not collected | interface-specific config vs kernel VLAN state | P1 |
| `/nodes/{node}/services/{service}/state` | partial systemctl alternative | service-specific state/detail parity | P1 |
| `/nodes/{node}/journal` / `/report` | not collected | high-volume PII; only pre-persistence filtered events, opt-in | P1 gated |
| `/pools?poolid=...` | collected conditional | only backup-referenced active pool IDs, HMAC | existing |

### PVE storage (pve-storage)

| Official GET endpoint | DeepAudit now | Gap / safety condition | Priority |
|---|---|---|---|
| `/storage` / `/nodes/{node}/storage` | collected | visible storage only | existing |
| `/storage/{storage}` | not collected | plugin config consistency, redact credentials/paths | P1 |
| `/nodes/{node}/storage/{storage}/status` | not collected | per-storage active/space status and relevant errors | P0 |
| `/nodes/{node}/storage/{storage}/identity` | not collected | PBSPlugin calls remote `get_server_identity()`; other plugins may not implement it. Opt-in only; HMAC instance ID | P1 gated |
| `/nodes/{node}/storage/{storage}/content` | limited GET (backup; opt-in images/rootdir) | no all-content/global/snapshot reference proof | existing partial |
| `/nodes/{node}/storage/{storage}/content/{volume}` | not collected | per-volume owner/type/reference metadata, volume selectors HMAC | P1 |
| `/nodes/{node}/storage/{storage}/prunebackups` | not collected | **dry-run only**, snapshot retention preview; don't execute prune | P1 |
| `/nodes/{node}/disks/lvmthin` / `/disks/zfs` | absent/partial shell | thinpool/ZFS metadata; read-only runtime; version dependent | P0/P1 |
| `/nodes/{node}/disks/smart` | SMART JSON via shell | USB wake-up risk; preserve standby guard | existing alternative |
| `/nodes/{node}/scan/*` | intentionally excluded | network/storage discovery may cause external I/O | excluded |
| `/nodes/{node}/storage/{storage}/file-restore/download` | excluded | high-I/O backup reads; privacy and standby impact | excluded |

### QEMU VM (qemu-server)

| Official GET endpoint | DeepAudit now | Gap / safety condition | Priority |
|---|---|---|---|
| `/nodes/{node}/qemu/{vmid}/config`, `/snapshot` | collected | allowed projection, not full config | existing |
| `/nodes/{node}/qemu/{vmid}/pending` | not collected | pending vs running config discrepancy | P0 |
| `/nodes/{node}/qemu/{vmid}/status/current` | not collected | actual runtime state, disk/balloon status | P0 |
| `/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/config` | not collected | snapshot-specific disk options and reference accuracy | P1 |
| `/nodes/{node}/qemu/{vmid}/feature` | not collected | snapshot/migration capability declaration | P1 |
| `/nodes/{node}/qemu/{vmid}/agent/get-disks` | not collected | guest disk-to-host relation; high PII -> HMAC opt-in | P1 gated |
| `/nodes/{node}/qemu/{vmid}/agent/get-diskstats` | not collected | guest device errors / IO deltas; bound read-only GET | P1 gated |
| `/nodes/{node}/qemu/{vmid}/agent/get-osinfo`, `get-fsinfo`, `network-get-interfaces` | collected | metadata/count projected; source identity excluded | existing |
| `/nodes/{node}/qemu/{vmid}/agent/get-users` / `file-read` / `cloudinit/dump` | excluded | OS user data, file content, cloud-init secrets | excluded |
| `/nodes/{node}/qemu/{vmid}/vncwebsocket` / `mtunnelwebsocket` | excluded | interactive/session semantics | excluded |

### LXC (pve-container)

| Official GET endpoint | DeepAudit now | Gap / safety condition | Priority |
|---|---|---|---|
| `/nodes/{node}/lxc/{vmid}/config`, `/snapshot` | collected | static projection | existing |
| `/nodes/{node}/lxc/{vmid}/pending` | not collected | pending LXC mounts, security/idmap config | P0 |
| `/nodes/{node}/lxc/{vmid}/status/current` | not collected | runtime state, memory, network and process status | P0 |
| `/nodes/{node}/lxc/{vmid}/snapshot/{snapname}/config` | not collected | snapshot rootfs/mount retention correctness | P1 |
| `/nodes/{node}/lxc/{vmid}/interfaces` | not collected | runtime networking; remove IP/MAC before disk | P1 gated |
| `/nodes/{node}/lxc/{vmid}/vncwebsocket` / `mtunnelwebsocket` | excluded | interactive/session semantics | excluded |

### PBS 2024 source (verify on current official PBS 4.2 before implementing)

| Historical GET handler | DeepAudit now | Required gap | Priority |
|---|---|---|---|
| `GET /version` | optional when snapshot-target supplied | version family only, no full API schema check | existing partial |
| `GET /admin/verify`, `/admin/gc`, `/admin/prune` | opt-in collected | last-run state counts; not per-job evidence | existing partial |
| `LIST_SNAPSHOTS` | explicit namespace opt-in | nonrecursive last-reported verify only | existing partial |
| `GET_DATASTORE_LIST`, `STATUS` | not collected | datastore ACL/capacity/maintenance/health | P0 |
| `LIST_GROUPS`, `LIST_SNAPSHOT_FILES`, `CATALOG` | not collected | backup inventory, snapshot manifests, corrupt/missing files; privacy-bounded | P0/P1 |
| `LIST_NAMESPACES` | not collected | namespace coverage; permissions and max-depth | P1 |
| `READ_VERIFICATION_JOB`, `LIST_VERIFICATION_JOBS` (config API) | not collected | verification schedule/last-state consistency | P1 |
| `GARBAGE_COLLECTION_STATUS` | not collected | GC age, failed garbage collection and datastore scope | P1 |
| `LIST_TASKS`, `GET_TASK_STATUS`, `READ_TASK_LOG` | not collected | verify/prune/gc task evidence with PII projection | P1 |
| `GET_NODE_CONFIG`, `GET_STATUS`, `LIST_DISKS`, `SMART_STATUS` | not collected | PBS host independent from PVE host, optional separate trust boundary | P2 |
| `DESTROY_MEDIA` from historical tape media router | **must remain excluded** | GET executes `inventory.remove_media()` | safety P0 |

## Implementation order (derived from actual code gaps)

1. **P0-A**: PVE `/nodes/{node}/storage/{storage}/status` (compare the per-storage view to existing node storage inventory; avoid redundant polling). The optional `identity` GET is **not passive** for PBS: `PBSPlugin::get_identity()` initiates a network request. Never add it as a blanket default or claim zero I/O.
2. **P0-B**: QEMU/LXC `pending` and `status/current`. Compare source config, pending config and runtime, preserving UNKNOWN for ACL/filtering/absent guest.
3. **P0-C**: PBS datastore status, group/snapshot-file inventory and verification freshness, **only after** validating live PBS 4.2 router + installed permission model. Do not execute verification/restore or persist metadata identifiers.
4. **P1-A**: Snapshot-specific guest configuration and QGA bounded error statistics; privacy pre-persistence projections and HMAC identities.
5. **P1-B**: Storage type-specific pool and volume metadata, backup prune dry-run, maintenance/update/service status.
6. **P2/intentional**: UI navigation/console, host reports with raw PII, remote scans, tape/destructive GET, full backup/reader streams, Ceph/HA multi-node specialties on a single-node host.

## Verification status

- **Verified:** all 148 selected source API module files fetched at their pinned commits and source GET registrations extracted; DeepAudit `command.py` allowlist compared against reconstructed PVE routes, known PBS GET paths and special pool query; candidate inventory has 356 source-linked rows.
- **Partially verified:** PVE subclass route inference; nested PBS route aliases; exact field semantics for every method; difference between immutable allowlist and successful/scheduled collector execution.
- **Not verified:** full installed PVE 8/9 REST schema, all read-only operations served via POST or other protocols, full current PBS 4.2 Rust source parity, runtime ACL variants, USB physical disk wake behavior, official Perl/Rust test suites, standalone PBS live environment, and real-host end-to-end tests.
- **No code implementation** performed as part of this documentation audit. Do not use source GET names to automatically extend `command.py`.

## Security gates before every new collector

- Confirm function is genuinely non-mutating, not simply HTTP GET.
- Explicit immutable command/path/parameter/evidence-label binding.
- Read only bounded, caller-permission-scoped data; never infer global emptiness from ACL-filtered results.
- Apply source-specific projection **before disk**: hostnames, storage selectors, usernames, IP/MAC, volume IDs, comments, paths, UPIDs and backup group/snapshot names never stored raw.
- No silent disk wake, network discovery or automatic restore/test/verify execution.
- Negative tests for malformed envelopes, duplicate IDs, oversized rows, partial content, missing ACL, unsupported PVE/PBS versions, and pre-persistence leakage.
