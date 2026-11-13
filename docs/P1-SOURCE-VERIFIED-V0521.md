# P1 source-verified read-only GET diagnostics — v0.5.21

## Implemented, bounded reads

- `GET /nodes/{node}/rrddata`, fixed `timeframe=day`, `cf=AVERAGE`:
  store only observed sample counts, numeric daily means and peaks; no raw
  time series, IP addresses or comments.
- `GET /nodes/{node}/qemu/{vmid}/agent/get-disks` and
  `/get-diskstats`: caller-visible running guest, up to 32 QEMU guests,
  disk counts and aggregate numeric counters. Never store disk names,
  serials, guest paths or filesystem identifiers. Counter absence does not
  prove a healthy disk.
- `GET /nodes/{node}/lxc/{vmid}/interfaces`: up to 32 running LXC
  containers, observed interface and IP-family counts only; discard IP/MAC,
  guest interface names and other raw strings.
- `GET /nodes/{node}/{qemu|lxc}/{vmid}/snapshot/{snapname}/config`:
  at most four snapshots per guest and sixteen globally; strict snapshot
  selectors and evidence names bound to per-execution HMAC. Persist only
  disk/network option counts, not raw volumes or snapshots.
- `GET /cluster/backup/{id}`: at most sixteen jobs already discovered
  through existing backup jobs; match PVE official list vs job details for
  schedule/storage/selection drift. Store only run-local HMAC-bound job names,
  projected config fields and Boolean/count discrepancy metadata.
- P0 correction: PVE pending `delete=2` represents force-delete and must
  be counted as an unapplied change.

## Official source evidence

- [pve-manager APT.pm](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/APT.pm)
  registers GET `/nodes/{node}/apt/update` with `Sys.Modify` and may call
  `update_pve_pkgstatus()` instead of reading cache. The API name and
  HTTP GET verb do **not** guarantee zero writes. Therefore not allowlisted.
- [pve-manager Nodes.pm](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Nodes.pm)
  registers node `rrddata` as GET with `Sys.Audit`; the bounded day and
  AVERAGE option tuple is fixed.
- [qemu-server Agent.pm](https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu/Agent.pm)
  registers `get-disks` and `get-diskstats` as GET requiring
  `VM.GuestAgent.Audit`.
- [pve-container LXC.pm](https://github.com/proxmox/pve-container/blob/master/src/PVE/API2/LXC.pm)
  registers runtime `interfaces` GET requiring `VM.Audit`.
- [pve-manager Backup.pm](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Backup.pm)
  registers `/cluster/backup/{id}` as read-only `read_job`, `Sys.Audit`.

These are official source router checks, not live host integration tests. A
permission-denied or version-incompatible source remains UNKNOWN.

## Persisted evidence and safety

Every new probe is matched to an exact path and approved evidence name in
`SafeRunner`, source data is projected before `EvidenceStore.record()`,
and dynamic selectors in stored command arguments are replaced. No mutating
verb is added. Existing pre-persistence privacy and full-report minimization
remain in place. QGA collection reads metadata inside already-running guests,
but no QGA shell execution, read-file, fstrim, shutdown or freeze is used.

Not implemented without separate safe source-specific validation:
`/nodes/{node}/storage/{storage}/content/{volume}`, dry-run
`prunebackups`, multi-level PBS namespace traversal, PBS verify job
history, and GET apt/update. No prune/verify/restore execution is authorized.
