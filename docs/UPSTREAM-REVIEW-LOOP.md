# Upstream per-repository audit loop

Each reference is processed in this order:
1. Pin and enumerate upstream repository.
2. Read relevant implementation, tests, schemas, docs and negative fixtures.
3. Identify one or more concrete gaps, assess risk/compatibility.
4. Implement in DeepAudit's read-only architecture and add regression tests.
5. Run Python 3.11/3.13 CI plus non-PVE scan/verify smoke.
6. Revisit the same upstream source and document accepted, deferred, rejected.
7. Continue to the next upstream.

"Review complete" means **no newly actionable gap in the inspected scope**.
It does not establish that every upstream line or future commit has been
read or that there are no conceivable future enhancements.

## Pass 1: Corsinvest/cv4pve-diag

- Source: https://github.com/Corsinvest/cv4pve-diag
- Reviewed HEAD: 1a14d80a15cfc409a11cd5a5ec9d68f97dd38d90
- Enumerated: 122 repository files.
- Inspected modules: DiagnosticEngine.Cluster.cs, Storage.cs,
  Permissions.cs, Node.cs, Vm.cs, Container.cs, Safe.cs,
  SettingsBackup.cs, SettingsSnapshot.cs.
- Accepted: effective-permission gate for absence claims,
  inherited backup retention, no-schedule/overlap detection,
  disabled storage references and task-status time-order safeguards.
- Revisit discovered Node.cs LVM-thin metadata/data exhaustion controls;
  implemented >=90% warning, >=95% critical from existing lvs JSON.
  Missing/malformed metadata is explicitly unknown.
- Additional review gate: PVE 8/9 live privilege shapes and PBS-specific
  prune semantics cannot be verified in ordinary GitHub CI.
- Deferred: full PVE 8/9 live permissions, cross-node high availability,
  PBS server-side prune job existence (requires PBS read access),
  complete RRD/proxmox performance history.
- Rejected: any state-changing PVE method, automatic restore,
  direct binary or daemon installation from another project.
- Evidence: tests/test_cv4pve_diag_backup.py,
  tests/test_cv4pve_storage.py and existing backup/coverage tests.
- CI: to be filled after exact merged commit validation.

## Pass 2: Corsinvest/cv4pve-report

- HEAD reviewed: d2c1d51e83ceeb2c6f7635dd43b8b124e6752220.
- Full tree enumerated: 160 files; relevant Engine.CapacityPlanning,
  Storage, StorageContent, Disks and CapacityPlanningTests modules inspected.
- Applied: evidence-linked storage-by-storage total/used/availability,
  85/95% thresholds, two-run signed usage delta and a separate offline
  three-or-more-sample OLS trend model (minimum 48h history, stable reported
  capacity, positive slope and R² >= 0.8 for days-to-full estimates).
- Revisit: RRD data and unallocated disks require live PVE collection; do not
  infer reliable time series from only two runs. No unverified forecast.
- Evidence: tests/test_cv4pve_report_capacity.py and existing CI.

## Next source: lidless-labs/proxguard

Focus: inventory integrity, per-storage capacity models, topology links,
and export semantics. Do not treat read-only report sections as evidence of
host health without an associated probe result.
