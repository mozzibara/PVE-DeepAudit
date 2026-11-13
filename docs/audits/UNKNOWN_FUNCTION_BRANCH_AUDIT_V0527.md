# v0.5.27 — Function/branch inventory and storage UNKNOWN boundary regressions

Baseline: `main@0c7f4b7d076cec15bf664797a627c1d453af9928` (v0.5.26).
Development branch: `feat/unknown-storage-boundaries-v0527`.
Scope: static AST source inventory, synthetic Proxmox response-shaped tests, and
read-only collector/test harness. **No live PVE, PBS, USB bridge or SMART device
was accessed.**

## A. Complete source-shape inventory (not complete functional proof)

The checked-in `tools/audit_source_inventory.py` walks every
`src/pve_deepaudit/*.py` module using Python's built-in AST without importing
any of the audited product modules. It emits JSON with every function's
qualified name, starting line and decision-site count; every module's class
and syntactic call names; and locations of potentially lossy expressions.

Final branch CI inventory at the revision preceding version-only bump:

| Measure | Value |
| --- | ---: |
| Python source modules | 71 |
| Product source lines | 15,377 |
| Python functions | 347 |
| Classes | 4 |
| AST decision sites | 4,532 |
| Expressions needing manual semantic review | 632 |

**AST decision sites are not runtime branch coverage.** They include loops,
boolean expressions, exception handlers and control-flow constructs. The 632
locations are syntactic review leads and **not 632 proven defects**.
The inventory is comprehensive with respect to these syntactic classes, but
does not prove that each of the 347 functions or all 4,532 sites is behaviorally
verified. New modules remain subject to the v0.5.26 owner/matrix gate.

Highest-complexity modules: `command.py` (497), `privacy_projection.py`
(274), `backup.py` (230), `collect.py` (219), `health.py` (205),
`pbs_readonly.py` (153). This is a useful next-iteration review order,
not a vulnerability ranking.

## B. Reproduced counterexamples and corrections

| Priority | Original behavior | Repaired contract | Files |
| --- | --- | --- | --- |
| P0 | Backup job malformed or contradictory `enabled`/`disable` could raise the confirmed-enabled disabled-storage warning or lose the ambiguity | Share the backup analyzer's tri-state `_enabled`. An explicitly ambiguous job referencing disabled storage produces `BACKUP_STORAGE_DEPENDENCY_ENABLEMENT_UNKNOWN`; valid enabled/disabled defaults retain their established meaning | `health.py` |
| P0 | Missing/malformed node-storage `active` could be treated as active and make a valid empty backup listing appear complete | One `_storage_active` parser defines explicit True/False/None. Unknown storage activation cannot establish complete backup inventory | `capacity.py`, `backup.py` |
| P0 safety | Collector attempted backup/image content GETs for storage with unverified activation and could also contact inactive/unknown backend status API | Skip content and status GETs when storage is not explicitly active, recording the skipped status independently of failed requests. Does not introduce any new PVE API or disk operation | `collect.py`, `runtime_api_assurance.py` |
| P0 | Syntactically accepted per-storage status GET lacking a valid `active` could count as successful, and invalid values such as 7 could be persisted as an activation metric | Restrict activation to documented 0/1-like flags, reject empty projection, count status success only for an interpretable active bit | `runtime_api_assurance.py` |
| P1 | Missing/boolean coverage counts rendered as `0/0` or `True/1` in Markdown/HTML | Unknown/malformed counts render `?`, valid integer zero remains 0. JSON source data remains unchanged; UI no longer silently invents observed counts | `reports.py` |

The pre-existing positive chain test supplied a backup source without
an `active` bit but asserted that its artifact was observed as if its
backend had been confirmed active. The positive fixture now explicitly
includes `active: 1`. Unknown activation cases have their own negative
tests; the test expectation was not weakened to match a faulty default.

## C. Test-first proof

- First RED: [run 43409606695](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43409606695), 674 tests, **12 failing subcases** on job enablement and storage activation.
- Markdown/HTML counter RED: [run 43410532522](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43410532522), 678 tests, **2 failing tests**. The test assertion itself was subsequently corrected for existing Markdown hyphen escaping, without changing the requested unknown-count semantics.
- Per-storage API status RED: [run 43410973690](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43410973690), 682 tests, **11 failing subcases**.
- Status-GET avoidance and intentional skip RED:
  [run 43411294342](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43411294342) and
  [run 43411299551](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43411299551).
- Final code before version-only bump:
  [run 43411427131](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43411427131),
  **683 tests passed on Python 3.11 and 3.13**, including compile, dependency,
  CLI and unprivileged mock-environment smoke checks.

The direct counterexample files are
`tests/test_unknown_storage_boundaries_v0527.py`,
`tests/test_storage_status_semantic_v0527.py`,
`tests/test_report_unknown_counters_v0527.py`, and
`tests/test_source_ast_inventory_v0527.py`.

## D. Semantics and cross-layer effects

- `not-collected`: intentionally skipped backend GET; counts towards
  `skipped`, **not** `attempted`, `successful` or `failed`.
- `unavailable`: a requested GET was attempted but no interpretable
  activation observation was established.
- `partial`: at least one activation bit was observed, not comprehensive
  inventory/health or backup restore assurance.
- `unknown`: cannot assert activation, confirmed job enablement or a
  complete backup inventory. Confirmed 0/False remains meaningful.
- `complete` in unrelated bounded collection domains is unchanged.
  The backup evidence chain never becomes restore-proof from a visible list.
- Existing JSON schema/version is retained for report compatibility;
  a `skipped` additive count is introduced in storage-detail coverage.
  New UNKNOWN rule IDs are additive.

This changes how unknown-activation storage targets are probed: fewer backend
requests are made by default, and a missing backup volume can no longer be
used as absence proof when storage availability is unverified. Source evidence
IDs are retained where useful. No additional command or endpoint is allowed;
no raw selectors, secret keys or unprojected data are written by these changes.

## E. Remaining work and explicit limitations

**Unfinished P0/P1/P2 exhaustive assessment:**
the inventory has enumerated all product functions and AST decision sites, but
manual semantic review of all 632 candidate locations and actual
statement/branch execution coverage is **not complete**. Their risk ranks
cannot be assigned from syntax alone. Continue top-down with
`command.py`, `privacy_projection.py`, `backup.py`, `collect.py`,
`pbs_readonly.py` and report/data-flow reducers, using real RED cases before
additional fixes. Reconfirm that each counterexample carries evidence ID and
that report transformations never upgrade failed or skipped observations.

Hardware-only validation remains outside CI: actual PVE 8/9/PBS response and
ACL permutations, offline/disabled storage behavior, USB SAT/UASP standby and
bridge re-enumeration, true backup catalog visibility, restoreability, RAID/ZFS
device topology and privacy behavior on a live host. A read-only API request
is not a guarantee that a backend will never be activated by the storage
driver. No real-device safety or restore claim is made.

Official reference points:
- https://github.com/proxmox/pve-docs/blob/master/vzdump.adoc
- https://github.com/proxmox/pve-docs/blob/master/pvesm.adoc
- https://github.com/proxmox/pve-manager
- https://github.com/proxmox/pve-storage

Upstream documentation is used to constrain interpretation of scheduled
backups and storage activation; the synthetic tests are the direct evidence
for this patch. No upstream implementation was copied.
