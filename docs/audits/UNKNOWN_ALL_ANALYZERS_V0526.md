# v0.5.26 — Full remaining-analyzer UNKNOWN anti-promotion audit

Baseline: **v0.5.25**, `main@4dd716c1fe353a913f03b12f44787b1554affb81`.
Branch: `test/unknown-matrix-v0526`, PR #57.
Scope: **static source inventory + synthetic source-shaped regression tests**,
not live Proxmox/PBS/hardware inspection.

## Coverage inventory and test ownership

The `src/pve_deepaudit/*.py` tree contains **71 Python modules**. The new
`test_unknown_source_inventory_v0526.py` asserts a *disjoint, exhaustive*
classification: every current source file belongs to exactly one category,
and new, unclassified source files break CI.

| Category | Modules | Negative-input coverage |
| --- | ---: | --- |
| Direct deterministic analyzers | **44** | **45** distinct empty/unavailable source cases, plus specific counterexample tests |
| External/import/acceptance boundaries | **7** | **8** invalid input/spec rejection cases |
| Cross-layer aggregators, diff and projection | **6** | Projection and source→coverage→report tests; compare partial→unavailable report diff |
| Execution, formatting and infrastructure | **14** | Existing command allowlist, privacy, evidence integrity, TLS, CLI and smoke tests; enumerated but not falsely described as 14 additional analyzer tests |
| Total | **71** | All classified; full-suite regression remains required |

`test_unknown_projection_matrix_v0526.py` additionally runs **25**
malformed/unsupported response projector cases. These overlap some direct
analyzer modules and are **not** added to the unique module count.

This matrix is a **minimum source-family and counterexample coverage gate**.
It does not prove every function, every branch, every possible upstream
version, or every response-field combination was exercised.

## Reproduced defects and source-level repairs

| Category | Previously reproducible false-positive | Fixed semantics |
| --- | --- | --- |
| PVE storage capacity | `active` missing/malformed could become active and `observed` using an implicit true fallback | Only explicit valid boolean/0/1 establishes activation; otherwise `unknown` |
| Capacity forecasting | A single sample or all insufficient samples produced overall `observed` | `insufficient-data` unless at least one valid trend exists |
| Docker host/LXC | Every source failed or was truncated, yet the inventory rollup said `partial` | `unavailable` when no valid metadata source was observed |
| Linux cumulative counters | No valid parsed NIC or disk gauge, yet summary said `partial` | `unavailable` without actual observations |
| CLI cumulative counter coverage | Both commands returned exit=0, but had empty/unparseable output; CLI said `complete` | `counter_coverage` validates actual numeric interface/disk gauges; only **both** groups yield bounded `complete` |
| Oversized network topology | Rejected 1001+ guest input before any network model construction but returned `partial` | `unavailable` with explicit budget note |
| Backup enabled/disable | Unexpected `enabled`/`disable` fields were silently treated as enabled | Tri-state True/False/None and UNKNOWN finding; contradictory explicit flags are UNKNOWN |
| Backup calendar | Numeric/object/list schedule metadata was converted to a truthy string and counted as a declared recurring job | Explicit bounded strings only; malformed calendars excluded from confirmed counts and produce UNKNOWN |
| Backup schedule/chain | Malformed job flags/calendar were skipped or counted as no scheduled jobs | Per-job unknown counters; aggregate `enabled_scheduled_jobs_visible=null` when the visible list has unknown status |
| Backup operator expectations | No configured policy produced `scoped-observation` | `not-collected` for no requested policy |
| Official PVE disk inclusion | No GET attempted, or every GET failed, returned `partial` | `not-collected` for no probe; `unavailable` if all failed; mixed valid/failed remains `partial` |
| Backup proof chain | No schedule, task or artifact source could still return `partial` | `unavailable` when no pertinent source can establish any observation |
| md RAID status | Arbitrary successful text looked like `/proc/mdstat` and produced `observed` | Require an actual parsed md array or kernel `Personalities`/`unused devices` marker |
| ZFS by-id aliases | Arbitrary text produced `symlink-directory-observed` with zero aliases | Require a recognizable GNU `ls -l` directory header or validated symlink entry |
| Historical diff | `partial→unavailable` was omitted from `coverage_regressions` | Monotone per-status severity order catches collection/visibility degradation |
| CLI backup source coverage | Unreadable backup history or rejected/empty backup policy could still become a `partial` observation | `unavailable` for failed source, `not-collected` for no policy, `partial` only when meaningfully observed |

Key distinction: `complete` in the **bounded cumulative-counter domain**
means that validated counters were seen for both network and stable-identity
disk groups. It does **not** mean every NIC or physical disk was enumerated.

## Test-first proof and regressions

1. Initial negative fixtures: `tests/test_unknown_remaining_red_v0526.py`.
   - **Red** [Actions run 43389402057](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43389402057):
     651 tests, **22 failing counterexample subcases** (including malformed
     backup flags, storage activation and no-data rollups). This intentionally
     precedes the production fixes.
2. Direct analyzer matrix: `tests/test_unknown_analyzer_matrix_v0526.py`.
   - 45 empty-source scenarios for 44 direct analyzer modules, official
     backup-inclusion source distinction, empty proof chain, invalid
     `/proc/mdstat`, and historical uncertainty regression.
3. Projector and import boundaries:
   `tests/test_unknown_projection_matrix_v0526.py`.
   - 25 response-shape projection cases and 8 invalid file/spec cases.
   - ZFS directory listing must not claim empty successful enumeration from
     unrecognized text.
4. Source coverage gate:
   `tests/test_unknown_source_inventory_v0526.py`.
   - 71 source modules classified; new modules must be assigned a test
     ownership category and direct analyzers need a negative-input probe.
5. Existing legacy tests for Docker, counter snapshots and backup proof
   chain were **updated narrowly** to match the stronger distinction between
   `unavailable` and `partial`. Valid/observed positive-control tests stay
   unchanged and must keep passing.
6. Full Python 3.11 and 3.13 CI, CLI smoke and unprivileged mock-environment
   smoke must pass on the final branch, then again on merged `main`.

## Privilege, evidence and safety

No new Proxmox/PBS GETs or command names, no writes, no automatic restore,
backup, SMART self-test, prune, storage delete, mount, guest action, or
network configuration operation. Existing command/evidence-name allowlists,
per-run HMAC/private-source projection, private tokens, and read-only
opt-in boundaries remain as before.

A successfully parsed field is **not** proof of system health, safety,
remediation, backup consistency, hidden-resource completeness, data integrity
or restorability. Real PVE 8/9 and PBS 4.2+, ACL variations, storage standby
behavior, and host acceptance remain out of scope for this synthetic CI.

## Operator decision

Use `main` only after PR #57 is green, merged, and its post-merge workflow
succeeds. Review all findings carrying UNKNOWN, and treat disappearance of
findings under degraded coverage as **no longer observed**, never resolved.
