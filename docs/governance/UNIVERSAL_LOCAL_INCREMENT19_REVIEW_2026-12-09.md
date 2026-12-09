# Increment 19 - STEP 02 cumulative 34-contract review

Exact I18 baseline: f69a742d08faeabdc67e85c7aedc29fa7bc126cb / 7771c2511e558ed7ede12d09fc0da488c7b69d33. I18 final hosted 16/16 workflows, 23/23 jobs; 2369 full and 2283 Native tests per job, no skips. All 23 logs inspected. Final evidence: https://github.com/mozzibara/PVE-DeepAudit/pull/158#issuecomment-7538654143. Actual nonproduction ext4 replay 20/20 (60 executions across I16-I18, ten unique cuts); sampled CPU 300169825/300196978 us. No physical durability or guest-daemon containment proof.

I19 fixes: absolute inherited deadline includes setup, manifest and final binding checks; direct guest origin planning pins entire Raw read-set; partition TARGET_CHANGED survives package aggregation; Safe rejects contradictory target-change states. Baseline RED nine subcases. Eight new test methods; targeted seven new methods and existing boundary check passed, paginated compound method 24 cases passed, existing historical exact-site and compound suite seven methods passed (89/89 sites). Expanded SIGKILL 15/15 and hosted-gate denial pass. Initial intermediate run had 34 false injection failures because source changed while AST line references were resolved; frozen candidate rerun passed. Do not count that intermediate run as successful. New five actual ext4 cuts and error-only dm-error EIO fixture implemented, not executed locally; actual hosted result required. Static persistence 173/173, 95 modules, zero stale/unclassified; Native ops imports 0, unprojected direct calls 0. Full/Native exact candidate acceptance separately tracked in CI comment. No additional product commands, privileges, schema or persistence sinks.

| ID | State | Evidence / remaining acceptance |
|---|---|---|
| R01 | PASS_LOCAL | Attach/close and launch denial; I18 hosted fixture passes. |
| R02 | PARTIAL | I17 inode, binding, cleanup cases; I19 final binding budget. Other cooperating teardown and namespace combinations open. |
| R03 | PASS_NONPRODUCTION_I18 | Both actual cumulative 300s pressure runs pass; sampled overshoot, not hard cutoff. |
| R04 | PARTIAL | Actual PID/OOM/setsid and injected missing delegation. Remaining teardown/controller interactions. |
| R05 | OPERATOR_DECISION | Stale leaf fail closed; no unidentified kill or automatic provisioning. |
| R06 | OPEN | Known failure and uncertain-stop fixtures; I19 actual error-only virtual block EIO fixture pending; D-state and guest-daemon containment unproved. |
| R07 | PARTIAL | I16/I17 and I19 page-specific compound failures; additional reachable publication combinations remain. |
| R08 | PASS_LOCAL | Closure read-set/v1 hash verification retained. |
| R09 | PARTIAL | Independent multi-run closure, failure preserves prior runs; not atomic multi-run commit. |
| R10 | PARTIAL | I16 224 cases, I17 89 exact sites plus 87 compound cases, I19 24 paginated compound cases; no arbitrary errno/interleaving proof. |
| R11 | PARTIAL | I16-I18 actual ext4 60/60 at ten distinct cuts; I19 15/15 local process cuts, expanded actual journal replay pending. |
| R12 | LIVE_PVE | Target storage/controller and free-space behavior; destructive power-loss test not authorized. |
| R13 | PARTIAL | Absolute nested deadline, weighted allocation, byte headroom and zero-byte deadline seal; hard I/O deadline not proved. |
| R14 | PARTIAL | Strict UTF8/finite JSON and bounded row/page parsing; remaining source-specific malformed/truncated boundaries. |
| R15 | PARTIAL | Debian partition target-change propagation, oversized page and independent rows; other partition cases and STEP06-08 source scope. |
| R16 | LATER_STEP | STEP04 task API window beyond five pages and snapshot/drift semantics. |
| R17 | LIVE_PVE | Actual QGA transport/version completion and truncation; synthetic guards retained. |
| R18 | PASS_LOCAL | Exact fixed host argv and IP alias; digest is attempted argv, not proof of execution. |
| R19 | PARTIAL | Preflight, absolute deadline, zero-spawn and uncertain cleanup; further negative CLI/sequence interactions. |
| R20 | OPERATOR_DECISION | Preserve 900/1800s defaults; no unilateral policy change. |
| R21 | LIVE_PVE | Exact target executable/node/owner/cgroup/delegation and permission prerequisites. |
| R22 | LATER_STEP | STEP03-08 endpoint and tool detail. |
| R23 | PASS_LOCAL | Deterministic private comparison and tamper denial; no physical identity. |
| R24 | PARTIAL | I19 direct guest plan raw read-set; I15/I17 prior pinning and binding. Further cross-run publication/active report cases. |
| R25 | OPEN | Same selector/config/count cannot prove incarnation; no stable physical identity inferred. Independent identity contract and evidence unresolved. |
| R26 | LATER_STEP | STEP09 detailed topology/correlation/report; STEP03-08 source data. |
| R27 | PASS_LOCAL | Stop/UNKNOWN and target-change Safe invariants; partition propagation regression. |
| R28 | PARTIAL | 241 invalid typed leaves, three Safe paths, per-export unlinkability and I19 target-state validation; full field provenance and transitive noninterference remain. |
| R29 | PARTIAL | Nine private output paths and chmod drift, crash and namespace fixtures; exact target mount/owner behavior remains. |
| R30 | OPERATOR_DECISION | Independent authentication/stable export ID absent; no new requirement granted. |
| R31 | PASS_LOCAL | Saved guest start/result/exit and strict decoding retained. |
| R32 | OPEN | 5030 structural assertion IDs, 2078 context reviewed/2952 pending, 23 original indirect identities unrecovered. Eight reused test leads reviewed: empty-list oracle, same/different-key relation, shared-helper expected-name consumers. No new assertion credit or 23-consumer closure. |
| R33 | OPEN | 100 historical source/test records re-linked, 33 rows with direct module-to-Local-function leads for page, disk, lock, comparison and argv paths. Not independent upstream equivalence or fresh upstream source review. |
| R34 | LIVE_PVE | STEP11 separately approved actual PVE/LXC/QGA/PBS compatibility. |

Totals: 6 PASS_LOCAL, 1 PASS_NONPRODUCTION_I18, 13 PARTIAL, 4 OPEN, 3 OPERATOR_DECISION, 4 LIVE_PVE, 3 LATER_STEP. All 34 reviewed; not all offline implementation or semantic work complete. R32/R33 remain mandatory offline work, not live deferrals. P0-01..07 PARTIAL, STEP01-D/02 PARTIAL, STEP03 BLOCKED. Preserve UC-01..20, AC-01..20, exact authority limits, PR158 DRAFT, main/production HOLD, automatic deployment DISABLED. No actual PVE action, installation, update, signing or deployment.
