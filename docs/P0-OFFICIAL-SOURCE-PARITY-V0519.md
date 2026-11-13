# P0 official source parity wave (v0.5.19 candidate)

## Source pins and evidence provenance

- PVE manager API2/Backup.pm get_volume_backup_included: [c82473d](https://github.com/proxmox/pve-manager/blob/c82473d1f0becd7ea8cd42685472ad7b7182f0b7/PVE/API2/Backup.pm)
- PVE storage API2/Storage/Status.pm index: [50bbabb](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/API2/Storage/Status.pm)
- PBS 2026 official [PBS 4.2 documentation](https://pbs.proxmox.com/docs/) and [current API viewer](https://pbs.proxmox.com/docs/api-viewer/index.html). At time of review official docs have PBS 4.2.x; the proxmox/proxmox-backup GitHub mirror is **2024 historical PBS 3.2.4** and is not valid evidence of live 4.x API behavior. Confirm installed version, TLS, ACL, and actual response schema on a controlled node.
- Historical PBS reference: [PBS Rust snapshot listing](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/api2/admin/datastore.rs) and [verify jobs](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/api2/admin/verify.rs). Use as *schema hints* only.

## Implemented source-derived features

1. **P0-1**: explicit GET `/cluster/backup/{id}/included_volumes` for up to 16 caller-visible job IDs. Job IDs are kept transient and HMAC-bound to evidence names; returned guest IDs and disk slots are minimized, with free-form reasons and volume names removed. A caller-denied job is UNKNOWN. Inclusion is *schedule intent*, not proof of a completed backup.
2. **P0-2**: reconcile node-visible storage plugin status with guest volume selectors. Pinned `plugindata().content` rules from `PBSPlugin.pm`, `LvmThinPlugin.pm`, `ZFSPoolPlugin.pm`, and `DirPlugin.pm` flag unexpected advertised content (UNKNOWN version caveat) and PBS backup-only guest disk references. Flag only *explicitly inactive, referenced* stores as inactive; missing or permission-filtered storage never implies zero volumes, global completeness or safe deletion. LVM-thin linked clone lineage remains unproven (official source notes clone-parent tracking limitations). Supplement existing image/rootdir opt-in volume inventory without waking idle USB disks.
3. **P0-3**: optional `--pbs-snapshot-target DATASTORE[/NAMESPACE]`, at most eight explicit, nonrecursive TLS-authenticated GETs to `/admin/datastore/{store}/snapshots`, storing only type, timestamp, run-HMAC snapshot ID and last **reported** verification state. A failed verification state is a warning. Neither an "ok" nor presence of a PBS job is a cryptographic check or restore proof.
4. **P0-4**: optional PBS `GET /version` with strict major.minor projection when snapshot mode is enabled. Persist version family only. Reject unknown endpoint/schema and retain version-family/ACL/live-compatibility uncertainty. Latest PBS 4.x HTTP API is not claimed equivalent to 2024 Rust GitHub source.

## Safety properties

- No POST/PUT/DELETE, restore, verification job execution or snapshot modification.
- Job and PBS target selectors never appear in persisted argv, evidence or findings. All returned snapshot names, owner, comments, fingerprints and free-form messages are dropped.
- Snapshot GET requires explicit opt-in; standalone `--pbs-url` retains the original three GETs.
- No changes to the existing opt-in `--volume-inventory` or USB disk standby policy.
- CI unit tests use synthetic upstream-shaped documents, not upstream Perl/Rust test suites or real Proxmox/PBS 8/9/4 hardware.
- Source parity is bounded to these read-only API paths and selected fields. All other endpoints remain unimplemented or intentionally excluded.

## Required real-host acceptance

Verify PVE 8/9 root Sys.Audit plus per-guest VM.Audit filtering; inspect backup jobs with include/exclude, LXC bind-mounts and disk backup=0; test ACL denial and 403; compare PBS 4.2 GET /version and namespace-filtered snapshots response; confirm 2 physically distinct USB disks do not spin up by default. Run export privacy leak scan against full evidence tree before disclosure.
