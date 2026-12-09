> 2026-12-08 — STEP 01-C baseline AST indexing and STEP 02-A candidate implemented; exact CI and semantic decisions pending. See [STEP 02 design](UNIVERSAL_LOCAL_STEP02_DESIGN.md).

# Universal local migration — baseline disposition register

Baseline commit: `9124549934fcf6d002d6eba017b63d2fd8e71f8b`; tree: `93f28cd1f6b704ffd2fd7690c518838f4a1b7570`. Git recursive tree untruncated. 484 tracked blobs, unique paths and one disposition each. Directories are not files. This register covers the baseline main tree, not other branches, tags, untracked files, installed binaries or historical Actions artifacts. New docs in this change are not part of the baseline count.

## Review quality and counts

CONTENT_SAMPLE means the actual GitHub source/document was read in whole or in an excerpt and definitions/representative tests or policy checked; not line-by-line semantic verification. TREE_PATH_TRIAGE means actual path/blob identity obtained, disposition is a provisional migration classification based on filename/module family. No claim that all files have had dependency-level or function-level audit. Before deleting/moving/changing any behavior, read the exact file and callers, enumerate tests and verify replacement. Nothing is physically deleted now.

| Group | Files | KEEP | MODIFY | SEPARATE | RETIRE |
|---|---:|---:|---:|---:|---:|
| .github | 10 | 1 | 9 | 0 | 0 |
| other | 6 | 0 | 6 | 0 | 0 |
| docs | 119 | 90 | 7 | 19 | 3 |
| ops | 66 | 0 | 3 | 63 | 0 |
| src | 98 | 48 | 31 | 19 | 0 |
| tests | 174 | 87 | 47 | 40 | 0 |
| tools | 11 | 1 | 9 | 1 | 0 |
| Total | 484 | 227 | 112 | 142 | 3 |

Content sample 55; tree/path triage 429.

## Reason codes

- K1: Core evidence-based collector/analyzer/model; retain behavior and verify dependencies and broader coverage before reuse.
- K2: Historical research, evidence, inventory or reference data; retain provenance, never infer current coverage.
- K3: Existing core correctness, negative, read-only or UNKNOWN test; retain assertions; adapt fixtures only when necessary.
- K4: Repository protection or safe utility; preserve.
- M1: Active entrypoint/charter/architecture/verification contract; align with UC and keep old text as history.
- M2: Core execution, raw persistence, collection, normalization or reporting dependency; refactor with compatibility and failure-injection tests.
- M3: Mixed regression contract; preserve no-mutation, integrity, scope and correctness assertions; revise only obsolete mandatory projection/approval/cap behavior.
- M4: CI or verification tooling; retain existing tests now; add independent local-mode gates and review old assumptions before changing.
- S1: Optional authenticated, remote, signed lifecycle, AI or service-specific path; isolate from local default; retain its security contract.
- S2: Legacy/optional runtime, registration, remote transport or deployment implementation; no default dependency; preserve installed compatibility.
- S3: Legacy/optional regression; continue running until dependency and compatibility proof; not a new local runtime prerequisite.
- S4: Historical governance or optional mode documentation; retain, no new local gate.
- R1: Superseded active scope/stop/exit mandate; archive in place, retain historical evidence; no physical deletion.

The CSV is the exact file-level register. RETIRE means active policy mandate retired, not delete source/history. SEPARATE means keep source and tests but remove dependency of future default mode after reviewed integration. KEEP is a reuse candidate, not a guarantee of no code change. MODIFY is a development candidate, not approval to loosen legacy security. Mixed modules must retain safe subfunctions, e.g. command allowlist, safe I/O, unknown semantics, report escaping, HMAC in safe export. All test files retained until exact assertions and consumers checked.

## Concrete review findings and priority

- command.py: allowed(), bounded_capture(), _capture_ceiling(), and source-specific projections combine execution with bounded privacy transformations; split reviewed operation registry and streaming local capture from optional projection.
- evidence.py / direct_evidence.py: EvidenceStore/redact and record_direct project before storage; add protected raw store independent of transformed evidence; retain legacy and Safe Bundle semantics.
- admin_readonly_runtime.py: fixed_lxc_argv, fixed_qga_argv, capacity and approval functions coexist; reuse typed commands, capabilities, target identity and safe timeout checks; separate signing/approval/receipt dependence in local runner.
- guest_readonly_collector.py / admin_readonly_projection.py: reuse package/systemd/Python/OS parsing; retain legitimate labels; split platform-specific app logic; handle arbitrary valid inventory scale with bounded pages and explicitly partial results.
- technical_reports.py: build_technical_bundle and receipt validators are a mixed boundary; decouple raw record persistence and independent normalized report construction; preserve source verification and unknown semantics. Previous two audits' actual first exception remains UNKNOWN.
- privacy_projection.py: separate safe export; no raw upload or credential-targeted collection.
- release_management.py / native_protocol.py / ops/native / ops/worker: preserve verified release and legacy transport/lifecycle; no mandatory remote registration or worker for local audit. No changes to installed system or existing signed trust.
- pbs_readonly.py: token-based remote path deferred; PVE visible metadata remains core. docker_proxy_guard.py optional legacy restricted proxy; existing local active daemon read-only inventory reusable; no socket activation.
- tests/test_admin_failure_isolation.py / test_admin_readonly_runtime.py: retain uncertainty stop of affected route and identity guard, add independent-target continuation, preserve partial data. test_persistence_boundary_red_v0531.py and test_command_privacy_red_v0528.py: legacy and safe export negative assertions must continue; new local raw expectations separate. test_technical_identifier_regression.py: retain both positive exact identifiers and safe-export rejects. test_official_readonly_api_inventory_v0519.py: preserve historical 356-reference map and unsafe GET exclusion; update against current supported versions in STEP 04, no false parity.
- CI workflows remain unchanged for this policy-only PR. Full old test suite remains mandatory during migration; add new local gates before replacing any legacy requirement. No CI result or Native Kit from old commit transfers to this commit.

- Additional content inspection: auth_assurance.py and root_token_assurance.py are generic PVE account/TFA/token-metadata analyzers, not credential collection; preserve unknown semantics and adapt projected inputs. tls_probe.py is bounded loopback TLS, not remote authenticated service; retain with local policy. p1_api_assurance.py combines generic PVE GET and privacy projection; modify. analysis_projected.py and guest_evidence_import.py belong to optional worker and authenticated imports, respectively. portable_persistence.py is the portable safe-export boundary and should remain fail-closed. autonomous_probes.py contains a reusable static registry but model-selected execution is optional; split responsibilities.

## Exit and next action

STEP 00 operator approved and documented; repository adoption requires reviewed merge. STEP 01 baseline file enumeration and primary disposition complete; deep semantic/dependency/test assertion review INCOMPLETE. STEP 02 implementation not started. Priority: source-level streaming capture/writer contract, failure isolation and read-only command registry; test using synthetic data, no production host. Existing version and frozen evidence unchanged, live acceptance HOLD. New actual audit 0, deployment disabled. Do not claim source-ready or live-ready from this register.



## 2026-12-09 I20 final / I21 candidate addendum
See [exact hosted evidence and remaining limitations](UNIVERSAL_LOCAL_INCREMENT20_REVIEW_2026-12-09.md). I20 hosted 16/16 workflows and 23/23 jobs PASS; I21 targeted 11/11 PASS, exact hosted CI pending. No historical evidence removed and no parent gate promoted. R28 PARTIAL, R32/R33 OPEN, STEP01-D/02 PARTIAL, STEP03 BLOCKED; existing operator/live/later boundaries unchanged.


## 2026-12-09 — I27 bounded observed-gap review
Local-only changes in existing cli.py and local_audit.py; no file disposition, Legacy shared parser, collection allowlist or authority change. Five prior failed upstream selected body lookups recovered; see exact I27 review and R33 scope register. R32 historical assertion closure and R33 complete mapping remain open; no migration/STEP completion promotion.
