# v0.5.22 — PVE volume detail and backup prune preview safety review

## Conclusion from pinned official upstream source

The PVE storage API has two related GET endpoints, but **neither is guaranteed
to be passive or zero-I/O**. They are available in DeepAudit **only through
individually supplied CLI selectors**, not the default scan.

Upstream checked at [pve-storage commit 50bbabb](https://github.com/proxmox/pve-storage/tree/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e):

| Official implementation | Route | Relevant behavior |
| --- | --- | --- |
| [Content.pm](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/API2/Storage/Content.pm) `info` | `GET /nodes/{node}/storage/{storage}/content/{volume}` | checks volume access, calls `PVE::Storage::path`, `volume_size_info`, and `get_volume_attribute`; does not invoke `vdisk_free` |
| [PruneBackups.pm](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/API2/Storage/PruneBackups.pm) `dryrun` | `GET /nodes/{node}/storage/{storage}/prunebackups` | passes `dryrun=1` to `PVE::Storage::prune_backups`; reports `keep`, `remove`, `protected`, `renamed` as **preview markers** |
| [Storage.pm](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/Storage.pm) | `prune_backups` | calls `activate_storage` before delegating to plugin; **connection, remote RPC, storage activation or mount may occur** |
| [Plugin.pm](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/Storage/Plugin.pm) | base plugin `prune_backups` | runs `archive_remove` only inside `if (!$dryrun)`; GET passes true |
| [PBSPlugin.pm](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/Storage/PBSPlugin.pm) | PBS prune backend | invokes remote `proxmox-backup-client prune --dry-run` under GET, potentially with significant I/O |

The upstream GET prune preview does **not intentionally delete backups**,
but is not a guarantee against storage activation or plugin-specific side
effects. It is not safe to classify this endpoint as a passive inventory GET.
The same warning applies to per-volume size/status retrieval, which delegates
to storage plugins. **No live hardware/PBS acceptance test was performed.**

## Explicit command examples

Installed on a trusted PVE audit host, with separately reviewed selectors:

```bash
# Exact existing volume (only one selector below; repeat at most 8 times).
pve-deepaudit scan --output ./audit-results \
  --volume-detail 'local-lvm:vm-101-disk-0'

# Official configured retention policy for one guest on one backup storage.
# This is a GET preview, NOT a delete, not guaranteed zero-side-effect.
pve-deepaudit scan --output ./audit-results \
  --prune-preview 'local:qemu:101'

# Both optional probes together; the above flags can be combined.
```

The flags accept at most **8 unique targets per category**. The prune flag
requires `STORAGE:qemu|lxc:VMID`, a visible active backup storage, and its
configured prune-backups policy (no `--prune-backups` override is exposed).
A missing policy, unknown storage, privilege denial, timeout or malformed
response yields UNKNOWN rather than a clean/no-removal conclusion.

The prune GET requires `Datastore.Allocate` on the storage, or
`Datastore.AllocateSpace` on storage plus `VM.Backup` on the selected
guest. These are potentially broad PVE permissions; use a deliberately
scoped operator-approved audit identity. The code never tries an automated
privilege escalation or credentials discovery.

## Mandatory safety boundaries

- CLI selectors are checked before collection and placed in per-run
  immutable target sets. The runner **also** checks the selector set,
  operation verb and exact option tuple before spawning a process.
- These routes remain disallowed when the respective flag is absent.
  A caller cannot use a generic `pvesh get` admission or swap an evidence
  label to bypass projection.
- The source response is projected **before writing evidence**: volume
  information keeps only size/used/allowlisted format/protection and an
  execution-local HMAC; prune preview keeps only counts, controlled marks,
  timestamp and HMAC identities. Paths, notes, backup names, volume IDs and
  guest identifiers never enter stored records.
- Stored commands redact the volume path, storage selector, node and
  VMID; the detailed raw response is **not** copied back into the collector
  after projection.
- Prune results are a preview of the state observed by PVE at that moment,
  not a promise of what a later prune would do. No DELETE, POST, prune
  execution, backup creation, restore or configuration mutation is authorized.
- Both probes are bounded by existing command timeout and output size caps.
  The archive objects themselves are not opened or downloaded by DeepAudit;
  the underlying PVE storage plugin may perform its own metadata I/O.

## Verification

`tests/test_storage_detail_preview_v0522.py` exercises:
- opt-in-off default; GET-only, no DELETE, no prune-policy override;
- malformed path, traversal, option injection and duplicate selectors;
- output allowlist, HMAC per-run isolation, protection/mark categories;
- wrong evidence name rejected before process creation;
- persisted evidence/argv inspection for private names, paths and VMIDs;
- schema rejection, conservative UNKNOWN outcomes and no raw error exposure.

Python 3.11/3.13, unprivileged smoke scans and CI are recorded on PR #53.
Real PVE/plugin live acceptance and ACL verification remain outstanding.

### Out of scope

Global prune preview over *all guests*, arbitrary retention overrides, direct
PBS API prune operations, PVE `DELETE /prunebackups`, volume deletion,
file-restore/download, storage identity discovery, and backup content reads.
