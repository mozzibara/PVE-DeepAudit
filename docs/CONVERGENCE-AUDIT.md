# Convergence audit (2026-11-11)

The project is a private, personal, read-only single-node Proxmox audit.
These rounds are evidence-led improvements, not a mathematical proof that
all possible future improvements have ceased.

## Round 1: correctness and bounded execution

Fixed finding identity collisions in history, guest inventory mismatch
claiming complete coverage, misleading limited-LXC full inspection, and
unbounded subprocess output. Added negative and volume-limit tests.

## Round 2: backup and authenticity

Added strict GET-only backup artifact enumeration, bounded task status/log
inspection, guest backup freshness policy, and explicit incomplete states.
Added referential integrity checks and HMAC attestation using a key stored
outside the run directory. No backup restore or VM lifecycle writes.

## Round 3: NAS disk topology and guest snapshots

Added udev provenance, WWN/serial hashing and collision avoidance,
lsblk/mdadm topology edges, QEMU/LXC snapshot age checks, and
minimum-necessary network and device-passthrough observations.
All observations link back to evidence IDs.

## Stop / resume conditions

Static fixture-level P0/P1 correctness issues are closed only when the
exact feature commit passes Python 3.11/3.13 CI, CLI smoke, verify, and
adversarial test cases.

The following remain open and cannot be honestly marked resolved in CI:

1. Real PVE 8/9 read-only GET/option/permission behavior.
2. Actual USB SATA enclosure SMART standby, udev identity and md member data.
3. Real PVE storage backups, PBS task logs and restore assurance.
4. VM Windows/Linux internals beyond optional metadata and fixed LXC reads.
5. Non-root Codex CLI ChatGPT OAuth on the actual machine.
6. An independent, isolated restore drill, requiring explicit authorization
   outside the default read-only DeepAudit tool.

This is the remaining external evidence boundary. Any discovered live-host
discrepancy restarts the research, implementation, and regression-test loop.

Reference: docs/UPSTREAM-METHODS.md, docs/VERIFICATION-PLAN.md.


## Continuation: snapshot and two-bay USB RAID reliability (v0.3.3)

External verification of Proxmox QEMU and LXC snapshot GET conventions,
smartmontools WWN construction and Linux mdstat behavior identified
four further deterministic-data gaps:

1. Snapshot 'current' pseudo-entry must not count as missing timestamp.
   Every malformed non-current entry downgrades that guest's snapshot
   inventory to partial; valid snapshots are still retained and assessed.
2. Snapshot age/errors remain independently assessable even when a
   guest's configuration GET fails. Future timestamps are unknown,
   not silently considered recent.
3. Disk identity must use the complete WWN: NAA+OUI+vendor ID, or a
   canonical lsblk WWN; an isolated smartctl 'wwn.id' is not sufficient.
   Synthetic WWN/serial collisions prevent any historical binding.
4. Inactive mdstat arrays may have no RAID level, and health indicator
   lines belong to specific md array IDs. USB interface class descriptors
   are NOT evidence that the active kernel driver is UAS.

Regression tests capture these cases, including healthy and degraded
parallel md arrays and malformed snapshot entries.

Residuals: only a live host can confirm the exact USB bridge driver,
actual backup restore, guest agent behavior, and Proxmox version-specific
response metadata.


## Follow-up: stacked md RAID topology and member fault flags (v0.3.4)

Real mdstat may contain inactive md arrays built from other md devices, for example md0 : inactive md6[5] md5[4] md1[0]. Previous parsing ignored nested md member edges.

- Nested md-array member relationships and placeholder nodes are now represented; node types are upgraded when their own RAID level is observed.
- Explicit (F) faulty and (S) spare markers are kept distinct. Faulty markers trigger a critical finding with evidence ID.
- Self-referential member edges mark topology partial rather than producing misleading graphs.
- Missing mdstat, USB drivers or udev bus metadata remain unknown or partial.

This graph is observation only. No mdadm recovery, assembly, stop or configuration changes are permitted.


## v0.4 upstream loop: Corsinvest cv4pve-diag

Reference HEAD observed: 1a14d80a15cfc409a11cd5a5ec9d68f97dd38d90.
Full tree enumerated: 122 files. Source and fixtures focused on cluster
backup scheduling, storage content, effective Proxmox privileges,
Node/VM/Container data and common read failures.

Findings:
- PVE can silently hide backup volumes with insufficient VM.Backup or
  Datastore.AllocateSpace; zero returned content is not proof of no backups.
- Backup policy must consider inherited retention from target storage,
  explicit keep-all, disabled jobs, no schedule, and colliding schedules.
- Referenced disabled PVE storages are relevant even on a single node.

Implemented above with GET-only probes and negative fixtures. Untested
PVE 8/9 host privileges and API shapes remain integration blockers.
Re-run this repository after the CI pass; record further decisions in the
upstream loop ledger.
