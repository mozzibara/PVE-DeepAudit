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


## 2026-12-09 — I28 bounded R32/R33 correspondence and Local package qualification

I27 exact head 0707c9ebcf918e9d0656873fdcb6acf7314e71b4, tree 8e0dfa4b0ad8ecc9c2ce953ff304d741ef941005: final 16/16 workflow success metadata rechecked. PR acceptance artifact 16262092392 outer SHA256 9b59d97ec5866e9019a3a032ec70a43de6d4f6f65f7268b00331a3b8a80a8e00 (4949510 bytes), candidate inner SHA256 1f85dcc81754c879c9f460477fbc05232f05a03ab566b5392c2907b62bc165dd, historical inner SHA256 448aafd175f0306e9bbc1d435cba4f86b33c5d0dedad5dc72213412279291ac8. Independently reconstructed Git trees exactly match I27 and historical 9124549934fcf6d002d6eba017b63d2fd8e71f8b tree 93f28cd1f6b704ffd2fd7690c518838f4a1b7570. All other artifacts/jobs not independently reaudited here.

R32 exact historical source 272 indexed blobs and independent 5453 structural IDs (5030 assertions,423 dependency leads) reproduced against prior I25-I26 evidence. Assertion correspondence: byte-identical file 4527, unique expression in changed file 478, multiple matches 15, no same expression 10. Dependency: 354/37/24/8 respectively. Structural correspondence is NOT semantic closure; prior historical 2078/2952 and independent 148/4882 counts remain separate/nonadditive. Exact historical reviewed IDs unavailable; 23 vs 31 indirect leads unresolved; all 39 multiple-match sites remain context review pending. Ten changed assertions and eight dependency replacements were examined in actual source diff. Assertion changes: two independent token grammar/HMAC checks, one fixed eight-action oracle replacing vacuous self-inclusion, three inventory changes from 94 to 95 or Local Raw Infrastructure classification, one exact enum set, three independent HMAC comparisons. Dependency changes: two HMAC_TOKEN.fullmatch replaced by independent grammar/graph literal HMAC, two privacy_projection.token calls in command projection witness replaced with stdlib HMAC domain literals, one runtime storage selector and one guest RRD snapshot token replaced with stdlib HMAC, two runtime report differential token grammar replacements with producer mutation. These are bounded context observations only; no aggregate historical credit. Independent crosswalk JSONL with 5453 entries, script and logs are in returned I28 review evidence package. Full semantic/transitive review still OPEN.

R33 all remaining 76 historical rows queried; their existing Local/test path mappings exist, provisional screen 47 later/reference, 21 active-policy-restricted, 6 Legacy data-only, 2 priority common boundary. Preserve previous 24 rows unchanged. New register records 75 pinned selected files (some with multiple paths); 41 SELECTED_SCOPE_FRAGMENT_REVIEW, 2 SELECTED_PACKAGE_CONTRACT_REVIEW, 6 SELECTED_SCHEMA_REVIEW, 3 SELECTED_DOC_REVIEW, 23 SOURCE_FETCHED_CONTEXT_PENDING, 1 SOURCE_LOOKUP_BLOCKED_DOC_ONLY. Rank59 RekklesNA/ProxmoxMCP-Plus redirected to repositories/988856738; connector rejected target endpoint. Public README scope consulted unpinned, no exact body credit. Selected fragments/schema/docs do not establish complete upstream function correspondence. No new commands, scanners, remote API, agents, management or telemetry authority. Detailed service-specific work remains assigned STEP03-09/Blueprint; no blanket upstream feature parity. R33 OPEN.

I28 ACCEPT_OBSERVED_GAP UC-13/15/17/18; R14/R25/R28/R32/R33. Nonpartition package source duplicated reported identities were counted as observed and stage complete. Local-only _qualify_local_packages rejects all ambiguous reported key rows, retains unaffected rows, saturates malformed counter, sets dependency_constraints_partial and PARTIAL, Safe package count null. Debian name+architecture; RPM name+architecture+existing epoch/version/release field, retaining legitimate multiversion installs; APK name (no architecture observed). Existing partition path and Legacy shared parser unchanged. No physical identity/full inventory proof. Previously derived reports may require regeneration from sealed Raw. No live collection.

Actual nonroot Python 3.13.5 RED 1 method/3 negative subcases (9.022s), GREEN 1 method/5 subcases (9.487s); two actual source mutations detected (bypass 3 failures; collapse RPM version 1 failure), restored exact tested bytes. Related historical regression 59/59 PASS (8.035s). Seven static audits PASS: 95 Native modules,999 functions, zero Worker imports, fixed 56/guest 5 commands, zero unprojected direct evidence, 173/173 persistence sinks classified,768 semantic and34 envelope checks. Product/test exact local blobs f63d1930f826f9542f8eb192ce972cc6949eaf5c and eb19cef0e1a60e2c987cb04a520b755cab307fc2; full hosted candidate CI pending. Other residual dispositions unchanged. R25/R32/R33 OPEN; R28 PARTIAL; STEP01-D/02 PARTIAL, STEP03 BLOCKED; PR158 DRAFT, main unchanged, production HOLD, auto deployment DISABLED; all six completion/release booleans FALSE. No live PVE/PBS access, signing, installation, new privilege or release.

## 2026-12-09 — I29 partition package identity and I28 exact acceptance

I28 exact head f0983278ba23f4bbec5462d643d443a46ab73a10: 16/16 workflows and 23/23 jobs success; full unittest 2404 and Native 2318 each on Python 3.11/3.13 PR/push (no skips/errors/failures). Local acceptance 90+3 each; 15 ext4 crash-image replay cases each, not physical power-loss evidence. Independently checked all seven artifact ZIPs, external SHA256 and internal checksums; PR/push baseline 484 files tree 93f28cd1f6b704ffd2fd7690c518838f4a1b7570 and candidate 534 files tree 2c8416aa1429a7ef59a261004ad4a367a9bbbf5c. Four Native kit manifests 133/133 source files; Operator 587 manifest entries (578 source mappings). I27 full independent artifact reaudit not claimed.

I29 ACCEPT_OBSERVED_GAP UC-13/15/17/18; R14/R15/R25/R28; AC08/11/14/15/18. Local _merge_deb_partitions previously retained first ambiguous name+architecture row. Two-pass bounded qualification excludes all duplicate identities across selectors including wrong-selector copies; preserves unaffected/multiarchitecture rows and stronger non-observed page states; malformed count saturated, PARTIAL and public null, raw unchanged. No added command/authority or Legacy parser change, no snapshot/physical identity claim. Previously derived reports may need regeneration from sealed Raw. Two new tests RED; seven related methods GREEN nonroot Python 3.13.5; three actual source mutations detected (duplicate bypass 2 methods, architecture collapse 2, wrong selector bypass 1); restored tested bytes. Seven static audits PASS (95 modules, 999 functions, 56/5 commands, 173/173 sinks, 768 semantics, 34 envelopes). Verified product/test blobs ed8749c5bdff3aed973627cfd472c26a3da2ee13, 1f47d7483d343bab60bd689ae711991fe3815af4, 94027ac0665a3fb9b3d6f3c14ce268798cc95824. Exact I29 hosted CI not yet established.

R32 bounded context review: 39 multiple-match IDs (15 assertion,24 dependency) examined; 29 exact enclosing-statement matches, ten manually mapped via enclosing scope, including SMART stale-report assertion replaced by recomputed mismatch. No transitive/semantic completion credit. Prior 2078/2952 and separate 148/4882 counts not additive; 23 vs 31 indirect lists not recovered/reconciled. R33 previous limited source coverage preserved; no new full upstream-body credit. All remaining residual dispositions open/partial as previously recorded; no blanket implementation completion. STEP01-D/02 PARTIAL, STEP03 BLOCKED, PR158 DRAFT, main unchanged, production HOLD, auto deployment DISABLED; all six completion/release flags FALSE. No real PVE/PBS connection, installation, production signing, privileges, deployment or release.

## 2026-12-09 — I30 selected upstream and Local contract review

I29 exact base 6518185ebd0083f5043a4e0b413b5b17a1418f52 hosted 16/16 workflows and 23/23 jobs success; no new artifact-content audit. I30 R33 20 formerly pending contexts reviewed (17 bodies, one packaging-hook fragment, two skill docs), six prior contexts deepened; 100/100 register rows with selected or prior review, 0 pending/blocked, not full parity or closure. Local fixes: QGA optional completion field validation, Debian actual-state qualification on both paths, Host Safe reported ID consistency. Nonroot final related tests 41/41, 6/6 actual mutations ultimately detected (one initial survivor, strengthened independent oracle), 7 static audits PASS. Broader intermediate local 225 tests one failure, exact baseline and final isolated retest both reproduce discarded-bytes mismatch; cause remains unresolved. Full I30 hosted CI pending, no full gate PASS. R32/R33 OPEN, R28 PARTIAL; STEP01-D/02 PARTIAL, STEP03 BLOCKED, PR158 DRAFT, production HOLD, auto deployment DISABLED, all six completion flags FALSE. See docs/governance/UNIVERSAL_LOCAL_INCREMENT30_REVIEW_2026-12-09.md.
