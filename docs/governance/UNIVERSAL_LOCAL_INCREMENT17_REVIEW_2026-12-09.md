# Universal Local increment 17 — R10 branch-level recovery review

Baseline: da23aa2aff1e699bab74db82b1958408b2ba34c4, tree 7b0a87b3ec243248ccf34484757618c1d390da4d. Exact I16: 16/16 workflows, 23/23 jobs PASS; all four full suites 2342/2342 and four Native suites 2256/2256 without skips. Final evidence: https://github.com/mozzibara/PVE-DeepAudit/pull/158#issuecomment-7536593001. Actual disposable ext4 dirty-image journal replay 10/10 each PR and push (20/20 total), with SHA-256, prior inode/bytes retained, incomplete rejection, positive control, e2fsck recovery and read-only verification. Jobs 147944110103 and 147944082589. No physical power-loss proof or actual PVE action.

## Corrections and independent regression

- I17-F01: after directory checkpoint failure, rollback must not move an observed foreign inode at the destination. Check original written inode before rollback.
- I17-F02: substituted pending metadata must not be published; compare the written descriptor stamp against the pending path before rename, and check the published inode before guard removal.
- I17-F03: recheck Run binding after Summary publication before returning its path.
- I17-F04: recheck derived folder and parent path after outer guard removal before returning its path.

RED on exact I16: 3 failures and 1 error in four independent methods; GREEN 4/4 on I17. These are bounded checks, not atomic protection against arbitrary privileged concurrent writers.

## Exact historical sites and compound faults

The 89 historical sites from I16 evidence have stable IDs R10-S01 through R10-S89, original and current line positions, call expression SHA-256, function and ordinal, specific failure branch, test method, oracle, observed result and limitation in UNIVERSAL_LOCAL_R10_SITE_BRANCH_REGISTER_2026-12-09.csv. AST selection plus actual caller-frame matching targets the individual call. All 89 unique sites reached; 92 injections including prerequisite faults. Helper propagation is not an inner syscall test; execution boundary fixtures use regular files and mocks, not actual cgroup control faults. Post-commit close errors preserve valid committed evidence. Initial attach fixture error corrected by specifying LOCAL_HOST; not counted as a pass.

| New executed cases | Count |
|---|---:|
| Historical exact sites | 89 |
| 21 derived document positions across seven routes x four compound faults | 84 |
| v1/v2 partial stderr ENOSPC plus both stream close failures | 2 |
| Multi-Run second Closure checkpoint and rollback failure | 1 |
| Independent defect regression | 4 |
| Total | 180 |

All 11 new methods PASS, 41.271 s. Compound derived cases cover write+close, fsync+close, guard fsync+close and directory fsync+rollback; prior Raw and committed derived bytes/inodes preserved, incomplete candidate rejected. Stream cases retain AAA/BB, close pipes and stop without next operation. Multi-Run first CLOSED, second and third UNCONFIRMED. Counts are not claimed disjoint from the I16 224-case matrix.

## Candidate verification and disposition

Nonroot full 2353 executed, 2292 PASS, 61 environment skips, zero failures/errors, 300.909 s, exit 0. Native 2267 executed, 2241 PASS, 26 environment skips, zero failures/errors, 289.439 s, strict exit 2. Persistence 173/173, 95 modules, zero stale/unclassified; Native ops imports 0; direct unprojected evidence calls 0. Exact candidate hosted CI pending. R10 bounded historical-site and compound matrix PASS; parent R10 remains PARTIAL because every errno/interleaving and dynamic document count are not proven. R11 enumerated actual nonproduction replay PASS on exact I16, parent PARTIAL pending broader cut coverage; physical durability R12 separate. Preserve other residual classifications, historical 2078/5030 reviewed and 2952 pending, 23 indirect unresolved. STEP01-D/02 PARTIAL, STEP03 BLOCKED, PR #158 DRAFT, merge/production HOLD, automatic deployment DISABLED. No operational PVE access, audit, installation, update, signing, or deployment.
