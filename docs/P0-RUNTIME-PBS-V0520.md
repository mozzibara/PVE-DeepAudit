# P0 runtime and PBS 4.2 metadata implementation (v0.5.20)

## Verified scope

Source anchor: `main` after PR #50, commit
`c8d1c6953d8e51e5eeeb8a54685a7e59b87b4e0d`.

The PVE allowlist now admits the exact GET operations:
- `/nodes/{node}/qemu/{vmid}/pending`, `/status/current`.
- `/nodes/{node}/lxc/{vmid}/pending`, `/status/current`.
- `/nodes/{node}/storage/{storage}/status`.

For `pending`, the collector retains only categorical deltas (disk/mount,
network, security, resources); for `current`, recognized state and numerical
runtime gauges. Configuration evidence was already collected in previous
versions. These new readings identify pending changes and the *disagreement*
between caller-visible inventory status and the runtime. They are not a full
assertion that every guest setting is applied. Missing permissions or
transient endpoints remain UNKNOWN. Per-storage GET is capped at 32 storage
entries; it can touch remote storage backends and is not claimed zero-I/O.

The invariant is `allowed exact path` AND `path-bound evidence name` AND
`source-specific projection before EvidenceStore`. Storage selectors are
HMAC-bound with a fresh per-run key and redacted in stored argv. These
rules are enforced in `command.SafeRunner`. The process-local source view
is used solely for historical runtime analyzers and never written as evidence.

## PBS API source and compatibility caveat

Current Proxmox Backup Server source confirms:
- [Datastore router](https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/datastore.rs):
  `GET /admin/datastore` -> `GET_DATASTORE_LIST`;
  `/admin/datastore/{store}/status` -> `STATUS`;
  `/groups` -> `LIST_GROUPS`;
  `/files` -> `LIST_SNAPSHOT_FILES`.
- [Namespace router](https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/namespace.rs):
  `LIST_NAMESPACES` -> GET metadata.

These are source/router checks, **not** live PBS testing. The implementation
checks PBS `version` reports 4.2 or higher before extended inventory.
New minor versions may alter schema despite passing this coarse version
gate; all results are projected through bounded validation and any schema
mismatch is UNKNOWN, never silently accepted. ACL-filtered datastore list
cannot establish global completeness. DataStoreStatus `total/used/avail`
may be zero under reduced permissions even with nonempty content.

The explicit `--pbs-inventory` flag with `--pbs-url` and
`--pbs-token-file` is required. The existing three job endpoints
`/admin/{verify,gc,prune}` are retained. The expanded collector gets at
most 32 accessible data stores, 32 per-store status, 32 one-level namespace
lists, up to eight explicit namespace group listings and eight sample file
manifests. The actual cap of group queries is the explicit target cap (8).
File enumeration never opens/downloads underlying backup contents.

## Fail-closed & negative tests

- No dynamic generalized `pvesh get` dispatch or mutating PVE verbs.
- `/nodes/{node}/storage/{storage}/identity` remains excluded; PBSPlugin
  may perform remote server identity retrieval.
- PBS `prune`, `verify` execution, `download` and `file-restore`
  remain excluded regardless of GET method.
- Only HMACs, numeric gauges, count summaries and safe enum values persist.
  No identifiers, filenames, MAC/IP, backup IDs or tokens.
- Explicit ACL/endpoint failures remain UNKNOWN; completeness and recovery
  assertions remain false.
- Unit tests include malformed payloads, wrong evidence labels,
  unauthorized API paths, version gating, and stored-artifact secret scanning.

## Intentionally outstanding (subsequent P1)

- Per-backup-job /cluster/backup/{id} detail, time-series
  /nodes/{node}/rrddata and /apt/update.
- Storage content/{volume} and dry-run prunebackups.
- QEMU/LXC snapshot-specific config; QGA get-disks/get-diskstats;
  LXC interfaces.
- PBS deeper namespaces, verification scheduling and task history;
  restore proof requires explicit offline operator evidence, not GET.

Test status must be established from the actual matching GitHub Actions run
on the PR head; a local live PVE/PBS host is not used for CI.
