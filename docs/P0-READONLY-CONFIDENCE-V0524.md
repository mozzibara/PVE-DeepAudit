# v0.5.24 — P0 read-only accuracy counterexamples and repair

Baseline: `main@6fb4712b88c6a2e6821dc42da4da6c1db36d5b3c` (v0.5.23).
Scope: PVE QEMU/LXC pending/current GET interpretation and PBS datastore group counts.
No change to the immutable command allowlist, no additional PVE/PBS request,
no writes to guest/storage state and no disk-waking discovery feature.

## Red -> green evidence

- Red commit: `8fbde8e4796ee5e1550b9daab80772b882366477` added
  `tests/test_p0_readonly_counterexamples_v0524.py` *before* fixing source code.
- Red pull-request CI: [run 43385171520](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43385171520).
  Python 3.11/3.13 reached the unit-test step and failed as expected;
  syntax/package compile and dependencies passed. This is synthetic
  counterexample reproduction, **not live hardware/PBS acceptance**.
- Green source-change commit: `4a51bcc0d7a101e4729a95488bf5b077c2634072`;
  [run 43385429274](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43385429274)
  passed the full existing unittest/CLI/unprivileged mock CI matrix.
- Final merge and main workflow results must be validated independently.

## P0-A: PVE pending/current malformed response cannot imply zero

`runtime_api_assurance.project_guest_pending` previously skipped non-object
entries in object-form PVE responses and allowed ambiguous embedded `key` to
override the outer name. Nonstandard `delete` values could also appear as
non-deletions. All three now fail closed as `None` (caller becomes UNKNOWN),
while source-supported list and mapping forms continue to count known changes.

`project_guest_current` additionally rejects responses carrying **no
recognized state or gauge**. An HTTP success with an arbitrary hostname or
PID is not proof of runtime visibility. Hostnames, device IDs, MACs and
free-form original values are never copied into these projections.

## P0-B: 256-guest pending/current GET cap is visible

`Collector._node` preserves the original first-256 safety cap, but
explicitly records `not-collected:limit` for pending/current of skipped
guests. The evaluator now separates `eligible_guests`, `probed_guests`,
`skipped_due_to_limit`, `skipped_other`, `attempted`, `successful` and
`failed`. A limit skip produces `GUEST_RUNTIME_COVERAGE_LIMIT` with
`severity=unknown`, not a false success, and no raw guest name in findings.
Even when every dispatched GET succeeds, the reported scope remains
`partial`, not a full-guest coverage claim.

## P0-C: PBS group count UNKNOWN is not zero

`pbs_inventory_assurance.project_groups` formerly accumulated valid
`backup-count` entries but silently ignored absent/invalid counts,
allowing a group with unknown snapshot count to report zero.

The projection now carries:
- `reported_snapshots`: exact sum only if **every visible group has a
  valid count**, otherwise `null`
- `known_reported_snapshots`: sum of valid known counts, never a complete
  total when any count is unknown
- `groups_with_unknown_backup_count`: number of unknown entries
- `snapshot_count_complete`: whether the sum covers **caller-visible**
  groups, not all ACL-hidden groups/namespaces

An empty caller-visible group list can still report zero with
`all_namespaces_visible_proven=false`; it never implies global emptiness.
Returned group/namespace/backup identifiers remain discarded.

## Regression & remaining acceptance

Tests cover malformed mixed mapping values, mismatched keys, unsupported
delete indicators, well-formed zero changes, non-informative current data,
unknown/mixed/exact PBS counts, plus a collector fixture with **257 guests**
which proves GET calls stop at 256 and that the 257th is explicit in
coverage and findings.

The existing privacy projection, PVE GET allowlist, PBS TLS/ACL safeguards
and evidence-link validation must remain intact in the full CI suite.

Limitations: CI uses controlled synthetic fixtures. Actual installed
PVE 8/9 and PBS 4.2+, version-specific response fields, partial ACL visibility
and hardware I/O/wake behavior remain unverified. No claim of restored
backups, complete guest inventory, or full PBS namespace reachability.
