# STEP 02 closure review — increment 14

## Authority and exact predecessor

Remote development branch had already advanced one commit from 70e690d to 22d92f02a9ff5b807c24c5dbaebe436bd34a9914 (tree 775507f8f00601953939275fcd76fdcce9ab59b0). Reconstructed source-only artifact 16184260871 SHA256 f773c4ec560ea73d09f9d2ce126861d9bd811f6cd67618a3cf22ff37467c3916; both inner archive hashes match. PR #158 OPEN/DRAFT; merge 0f4d9949ab242e589d08921d02a7033be032929e zero file difference. Main f79de1177bc085a9b3a4cc4d067968e12e7134b0 unchanged. Verified 16/16 workflows, 23/23 jobs, all 23 logs; full Python 2320/2320 each, Native 2234/2234 each, no unittest skip/failure/error, 17 new methods 68/68 executions. See [exact predecessor CI](https://github.com/mozzibara/PVE-DeepAudit/pull/158#issuecomment-7534168316). R03 actual disposable Linux default cumulative CPU exhaustion PASS in both events: PR 100015596us then 300012986us, push 100013812us then 300001713us; sampled bound, not hard zero-overshoot. Preserve these exact results; no actual PVE access or change. User authorized offline source work and STEP02 final review, not production authority.

ACCEPT_OBSERVED_GAP / ACCEPT_PREDEVELOP under UC-09/10/11/13/15/17/18, AC-10–19. Concrete source defects in CPU/accounting, Raw metadata types, Safe projection and origin read-set consistency; no new collection route, privilege, schema, authentication or persistence sink. Existing legacy and fixed commands retained. Prior 34-row register and I13 evidence remain historical, updated below without scope waiver.

## Increment 14 implementation

- R02/R04: retain last observed CPU counter, reject any regression even above initial sample; strict containment budget integer and guest-containment Boolean. No new cgroup mutation; actual default pressure belongs to exact I13 evidence until candidate CI completes.
- R13/R19: positive operation start timestamp; next remaining time must reflect prior elapsed time, with 1us historical float-monotonic rounding tolerance. Prior byte-cap and weighted allocation checks retained. Does not establish actual timing authenticity or hard wall-clock cutoff.
- R24/R09: direct guest-origin verification pins both raw read sets across checks, including the internal owned active-session case; exporters still reject active runs. Reproduced same-verdict manifest mutation. This is bounded drift detection, not atomic multi-run publication or independent incarnation proof.
- R28: strict Boolean values in combined Safe index; host Safe guest VMID range matches existing Local guarded guest selectors (100..999999999). Reject malformed export without destroying private Raw. Legacy projector not modified.
- R15: independent oversized Debian page test confirms partial classification and preservation of other page rows; no new RPM/APK/Pacman partition profile or claim of source snapshot completeness.

RED: 8 methods (10 failures including subtests, one existing positive control); GREEN 8/8 in 7.883s. Exact nonroot full Python 2328 executed / 2267 PASS / 61 environment skips / 0 failure/error, 192.975s exit 0. Exact Native Worker-free 2242 executed / 2216 PASS / 26 environment skips / 0 failure/error, 183.267s, strict exit 2.
Persistence 173/173 (95 modules, zero stale/unclassified), Native ops imports 0. Direct Evidence unprojected calls 0; command registry and report semantic/envelope audits PASS. No existing tests deleted/weakened. No workflow change. Exact candidate hosted CI pending.

## Current Safe field-origin review (bounded, not an arbitrary-input proof)

Host Safe: schema/scope/flags are constants; run_ref per-export token of run name; operation/state enumerated verified ledger; planned_commands_succeeded recomputed from all operation states; inventory state bounded projection; guest_ref per-export token of validated VMID, type/status enumerated. Guest Safe: schema and false flags constants; run_ref per-export token; fresh_inventory_matched/bounded_stage_complete derived from guarded report; guest_ref token, type/state fixed enums; platform/packages/services observed flags/counts derived from typed projections; probe_states fixed keys and enums. Combined index: exact constants and fixed document names; shared export key scoped to this export, cross-document guest ref/type/state consistency. No paths, raw bytes, raw hashes, host names, package names or credentials added to Safe. Prior I13 nested-key and marker noninterference fixture retained; I14 exact numeric-vs-Boolean and selector range checks extend it. Further arbitrary-value and full transitive field-origin tests remain open (R28).

## R25 identity-qualified comparison — offline design boundary

Keep current comparison coverage-only, identity_verified=false and full_inventory_verified=false. Selector equality (node name, VMID, IP, package or block label), matching config digest, same source SHA, matching observation counts or per-export HMAC cannot prove physical identity or guest incarnation. A future private identity-qualified comparison must bind separately reviewed evidence to both input runs, distinguish same physical host from same guest incarnation, refuse equality if provenance/observations disagree or are missing, and compute field deltas only for identity-qualified comparable observations with known states and compatible scope/schema. Unknown/partial/changed incarnation must remain explicit; no inferred remediation. Safe must not export stable cross-run identifiers or raw identity material without separate policy. Current fixed source set has no independently verified stable incarnation proof; this design does not authorize new collection/signing, and R25 remains OPEN.

## All 34 contract dispositions

| ID | State | Evidence and outstanding boundary |
|---|---|---|
| R01 | PASS_LOCAL | Prior attach/close versus ordinary launch-denial fixtures; exact I13 CI green |
| R02 | PARTIAL | Lock/cgroup binding, no-replace and CPU counter regression corrected; race/cleanup matrix remains |
| R03 | PASS_NONPRODUCTION_PREDECESSOR | Exact I13 PR/push actual 300 CPU-second multi-command sampled exhaustion; I14 hosted rerun pending |
| R04 | PARTIAL | Actual I13 PID/OOM/setsid, delegation/stale fixture; monotonic CPU counter and typed containment added; teardown matrix open |
| R05 | OPERATOR_DECISION | Fail closed for stale/absent delegation; no automatic cleanup or provisioning |
| R06 | OPEN | Hard I/O and guest daemon-side containment; actual target compatibility distinct |
| R07 | PARTIAL | I11 compound guards and I13 no-replace/rollback; full reachable fault matrix open |
| R08 | PASS_LOCAL | Prior closure and v1 hash at consumption, pinned read set |
| R09 | PARTIAL | Pending second-run block and both origin read sets; no all-runs atomic transaction |
| R10 | PARTIAL | Prior 16 faults, three no-replace destination races and compound tests; complete reachable write/close/fsync/fault matrix open |
| R11 | PARTIAL | Prior real synthetic SIGKILL before launch and after derived rename; filesystem crash/replay not proved |
| R12 | LIVE_PVE | Actual target storage/controller power-loss behavior; no destructive-test authority |
| R13 | PARTIAL | Weighted share, monotonic plus elapsed time reconciliation PASS_LOCAL; storage headroom and full cumulative boundary fault matrix open |
| R14 | PARTIAL | Streaming/UTF-8 row byte cap and oversized-page preservation; remaining malformed/pagination cases |
| R15 | PARTIAL | Debian oversized page positive fixture and prior partition/truncation tests; remaining source-specific selectors STEP06–08 |
| R16 | LATER_STEP / LIVE_PVE | STEP04 backup task paging and archive consistency; no snapshot claim |
| R17 | LIVE_PVE | Actual QGA truncation/completion semantics; bounded synthetic cases retained |
| R18 | PASS_LOCAL | Fixed argv and reviewed IP alias; no historical retroactive proof |
| R19 | PARTIAL | Preflight and uncertainty fixtures; strict positive start time and accounting; full negative matrix open |
| R20 | OPERATOR_DECISION | Preserve default host/guest/combined time budgets |
| R21 | LIVE_PVE | Exact PVE tool/path/permission/delegation and renameat2 compatibility |
| R22 | LATER_STEP | Approved source-specific coverage STEP03–08 |
| R23 | PASS_LOCAL | Exact private comparison recomputation; identity false |
| R24 | PARTIAL | Prior pinned writer/readers and direct origin checks; residual direct-analysis races and multi-run semantics open |
| R25 | OPEN | Offline conservative identity design recorded; independent identity evidence and implementation unproved |
| R26 | LATER_STEP | Detailed topology and technical report STEP09 |
| R27 | PASS_LOCAL | Safe stop sequence and UNKNOWN contradiction tests retained |
| R28 | PARTIAL | I13 nested keys/marker noninterference, I14 strict Boolean/selector range; complete value/domain/dataflow review open |
| R29 | PARTIAL | Private filesystem fixtures retained; real mount/owner restrictions unproved |
| R30 | OPERATOR_DECISION | No inferred signing or cross-export stable identity |
| R31 | PASS_LOCAL | Saved guest Start/Result/exit consistency retained |
| R32 | OPEN STEP01-D | 2078/5030 historical assertion context reviewed; 2952 and 23 indirect consumer leads unresolved; no count inflation |
| R33 | OPEN | I13 100 historical paths present; 38 direct overlaps, 62 no direct overlap; 30 direct symbols in 11 modules resolved, not functional mapping |
| R34 | LIVE_PVE | Actual target compatibility/source-origin STEP11, separate authorization |

## STEP 02 closure decision

P0-01 partial: actual bounded CPU/PID/OOM evidence, not all teardown or guest-side/hard I/O contracts. P0-02 partial: no-replace/partial evidence proven within exercised faults; full reachable crash matrix open. P0-03 partial: segmented/fair/elapsed accounting and selected Debian pages, not all source-specific partitions. P0-04 partial: fixed CLI/argv and preflight checks, not all required negative/compatibility evidence. P0-05 partial: deterministic recomputation and origin drift checks; identity-qualified comparison incomplete. P0-06 partial: bounded Safe projection and privacy fixtures, full dataflow/value proof incomplete. P0-07 partial: reused sources remain, indirect and historical semantic mapping incomplete. STEP01-D is prerequisite and remains PARTIAL; STEP02 final review performed, closure NOT_APPROVED; STEP03 BLOCKED. D-10 exact I13 PASS, I14 candidate pending. Later-step and actual target conditions remain distinct; no blanket deferral or acceptance waiver. No main merge, actual PVE access/audit/install/update, operational signing or deployment. Installed historical v0.5.51 unchanged; production HOLD; automatic deployment DISABLED.
