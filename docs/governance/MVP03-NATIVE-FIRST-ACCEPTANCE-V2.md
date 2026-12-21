# MVP03-NATIVE-FIRST-ACCEPTANCE-V2
PVE DeepAudit — Native-first 단계별 제한적 인수 및 최종 통합 검증 정책
2026-12-21 KST. Status: OWNER_APPROVED_BOUNDED_POLICY / EVIDENCE_PENDING. Effective upon canonical branch publication. Not product acceptance, CI override, release or live authority.

Owner exact approval: "MVP03-NATIVE-FIRST-ACCEPTANCE-V2 및 이번 Minimum Remaining Delivery 최종 최소 개발·검증 부칙을 승인합니다. 두 정책을 기존 GitHub Governance 정본과 관련 Register 및 PR #164·Linear에 반영하세요."

## 1. 목적
개인용 HomeLab의 안전하고 정확한 상세 감사 완성을 위해 중간 후보의 중복 검증 및 불필요한 시험환경 구축을 최소화한다. 제품 기능, 필수 안전, 개인정보, 증거 무결성, 실제 운영 승인 조건을 완화하지 않는다. 검증 수단의 수행 자체를 개발 목적으로 취급하지 않는다.

## 2. 최초 기준선
- Repository mozzibara/PVE-DeepAudit; product feature/mvp03-universal-audit HEAD fb1b8efa70ded37d88aec53e056e53b39544497b, Tree 306db177dedd24f26c9667f182a2638da6018609.
- Main 9cda842fd0dfcc6d60aa2d960796c7686d25240c; CI virtual merge 75fc5a514c52dc1d7df4944d814b4a174ea57040; PR164 Draft/Unmerged.
- Governance parent 9121bfcf6c2aa369d07176e8edaf0357253869d7 / tree b2c98462c085ae3fc1356d5c4fb9e5ab994e3ec5; BAK-20 In Progress.
- Recheck actual refs before publication/application. Reassess affected evidence on baseline change. Temporary handoff remains historical, never merge as product.

## 3. 기존 계약과 우선순위
DEEPAUDIT-LEAN-DELIVERY-V1, MVP03-UNIVERSAL-SCOPE-V1, MVP03-W2-MINIMUM-PRIVACY-ALLOWLIST-V1, UC-R2, C01–12/T01–18/A01–04, Minimum Remaining Delivery (including approved addendum), MVP01 v0.5.53/MVP02 v0.5.55 immutable freeze, W1 bounded acceptance and separate live authority remain binding. C01–10 required; C03/04 applicability/access qualified; C11/12 conditional; T15 conditional only for source availability/additional implementation, not deletion of existing assertions. V2 supersedes V1 only for RR06 timing and intermediate bounded acceptance procedure; all other V1 terms retained.

## 4. 필수 Native 안전 계약
Native signed read-only personal audit remains mandatory: signature/approval/active trust/expiry/target identity/one-use; install/update/repeat admission/recovery; fixed read-only commands and containment; fail-closed/cancel/target-stop and drift; privacy minimization/allowlist/Z exclusion; durable evidence/integrity/deterministic replay; exact historical v2/v3 compatibility; supported source/version qualification; low-resource and negative tests. Native capture subprocesses, scheduler and containment are NOT optional ops/worker deployment. No new C/T/R IDs or fields by implication.

## 5. 자원 제한
24h/23h/1h, serial1, CPU25% one logical CPU, batch wall600s CPU soft60/hard90s, memory.high256MiB/max512MiB, swap0, PID32, Raw4GiB/session6GiB, reserve max(2GiB,10%), metadata64KiB unchanged. Product batch limit is distinct from regression runner 600s; neither result implies the other.

## 6. RR06 검증 시점 이관
Current fb1b8efa B sequential full Native Python3.13 is DEFERRED_TO_STEP08, no longer a prerequisite for W2 bounded offline acceptance. RR06 OPEN; R-BAK19-01 OPEN_CI_LIMITATION; original A FAIL_TIMEOUT_INCOMPLETE; original B NOT_EXECUTED / BLOCKED_ENVIRONMENT (0/4 shards, 0/2653 executed); original Hosted FAIL preserved. This is not PASS, root cause resolution, permanent waiver or CI check override. Before STEP08 no dedicated VM/WSL2/hardware purchase, OpenSSH workaround engineering, new sharding framework, failed Hosted retry or unproven product optimization solely for B. Proven actual defects may be investigated in existing authorized scope.

## 7. 기존 증거 재사용
Exact fb1b8efa evidence: general Python3.11/3.13 each 2743 PASS; Native Worker-free Python3.11 2653 PASS; W2 focused 38 PASS and independent 27 completed PASS (overlap possible); static4/4, persistence101 modules/215 sites, semantic768; Native Linux/Windows each139, Operator709, candidate tree and four Artifact integrity, Native signed runtime fixture, low-resource/replay/privacy/receipt, 513-target scheduler assignment and 64KiB cap fixtures, common Fixed Suite bounded equivalence. No sum as unique tests, no actual installed PVE/ABI/permissions/service or complete live capture claim. Reuse only exact evidence within its proven contract/source/environment/input scope. See [Acceptance Register](./MVP03-ACCEPTANCE-REGISTER-2026-12-19.md), [implementation](https://github.com/mozzibara/PVE-DeepAudit/pull/164#issuecomment-7886544171), [review](https://github.com/mozzibara/PVE-DeepAudit/pull/164#issuecomment-7887530454), [environment recheck](https://github.com/mozzibara/PVE-DeepAudit/pull/164#issuecomment-7896687589).

## 8. W2 제한적 인수
### 8.1 Exact candidate
Verify HEAD/tree, CI/Artifact source identity, no unverified changed product code, prior evidence relevance.
### 8.2 Mandatory review
Map actual tests, source and receipts to T06 typed QEMU/LXC declarations/approved fields; T07 declared/current/pending/runtime and uncertainty; T14 process identity/hardware/workload qualification; T17 resource/timeout/target-stop/old safety; Z actual P/T Safe/Public/AI export and external transfer prohibition; A01 qualified declared-to-observed backing relations; A02 workload/cgroup identity/ancestor qualification. Do not close successor scope. If mandatory evidence is insufficient, perform only directly relevant minimum verification. No privacy expansion, no synthetic promotion.
### 8.3 A unresolved markers
A inner timeout600s, external603.34s, exit1, 1296 dots/2 skip/1 F, no final unittest summary; markers are not final counts. Review existing log, test code and same-candidate successful evidence as far as possible. A material safety failure or serious evidence gap blocks W2 acceptance. Unidentified cause stays UNKNOWN_UNRESOLVED, never automatically environment-only or harmless. If individual failure remains unidentified yet other exact evidence suffices for required contracts, disclose uncertainty and risk in a separate owner acceptance proposal. No A retry.
### 8.4 Approval and exit
Only after 8.1–8.3 completed and a separate explicit owner decision may W2 become ACCEPTED_BOUNDED_OFFLINE. RR06 stays OPEN. BAK20 closure only after actual bounded acceptance and guaranteed STEP08 tracking via R-BAK19-01; link existing STEP08 tracking when available, no new contract ID. V2 approval itself does not accept W2, close BAK20 or start W3.

## 9. Common Fixed Suite and optional Worker
Exact current Common Fixed Suite PASS_EQUIVALENT_EVIDENCE_BOUNDED, digest e619b0656b6628587e67e377f2d8d2ad5137554085fbbfc767e3d366b712cd32, disabled bootstrap tests351056/377063ms and security3474/3675ms. Dedicated FAIL, distinct job order, rootfs byte identity unproven and actual remote CI attestation limits retained. Optional deployment-only Worker DEFERRED_BOUNDED_DISABLED_PROFILE, not PASS; no common safety or Native install/update/recovery/identity/privacy/integrity/replay waiver. Reassess if disabled/nondependency evidence changes, and require exact lifecycle/real protected CI and separate activation authority before re-enable. All 11 existing direct-import Worker tests retained in general regression. No CI/branch protection override.

## 10. W3–W5 sequence
After separately accepted W2 only: W3 existing Docker/PBS guarded fixed GET, projection/minimizer/inspect/token/receipt; missing required allowed fields and applicability/access/failure phase/visible empty vs unknown only. W4 demonstrated ZFS snapshot/units, process representation, disk model/cohort, storage disabled/firewall/NIC firmware/target-stop defects only, reuse 38-field P9/D7/I12/L10 and 61-row crosswalk. W5 existing compare_local_runs/write_local_comparison/verify_local_comparison/history.diff_reports with minimal approved typed expected-vs-observed comparison, MATCH/DIFFERENT/UNKNOWN. Apply approved minimum-delivery addendum; retain each package's required acceptance gate; no blanket deferral of other mandatory contracts.

## 11. STEP08 exact final integration
Exact final commit/tree/checkout; relevant full general regression Python3.11/3.13; Native Worker-free full independence; Native runtime safety; common Fixed Suite; exact Native Kit/Artifact integrity; privacy/Z; deterministic replay and history; resource/target-stop/negatives; residual dispositions. No automatic cross-SHA PASS. Reuse only with explicit evidence of unchanged relevant source, dependencies, tests/contracts, execution configuration and inputs. Final-candidate-specific artifacts and affected contracts require exact verification.

## 12. STEP08 RR06 execution path
12.1 First inspect normal first-run CI of required final source candidate and existing Native Runner Python3.13. If exact final full Worker-free execution satisfies mandatory conditions, no duplicate B execution. No historical failed-job retry or commits solely to trigger CI.
12.2 If insufficient full Native3.13 evidence and no proven blocking safety defect, reuse original B method only after exact final candidate/plan and separate execution approval. Old fb1b8efa B approval does not automatically authorize new commit.
12.3 Suitable disposable nonproduction Linux, Python3.13 (CI-equivalent Ubuntu26.04/3.13.18 preferred; differences recorded), real ssh/ssh-keygen/sftp and /usr/bin/ssh-keygen, Git/iproute2/util-linux, nonroot, caps removed, NoNewPrivs, loopback-only, no operating credentials/mounts, Worker payload absent. VM/qualified WSL2 only if needed.
12.4 Original 182/11 partition, 2653 occurrences/2652 unique IDs and 4 shards 48/1414,9/145,8/124,117/970 are historical exact fb1b8efa evidence. Preserve existing direct-import exclusion policy and original duplicate occurrence (test_unknown_projection_matrix_v0526.ImportBoundaryMatrix.test_invalid_external_spec_rejected_without_file_access_or_success also imported in test_unknown_source_inventory_v0526). Rediscover exact final inventory/count/order, no omitted tests, added duplicate occurrences, skip bypass or unauthorized exclusion. Reuse 4-shard method, adjust boundaries only if final inventory requires, document reason. Each shard max600s, sequential, one execution per shard, stop at failure/skip/timeout, preserve evidence, no extra retry. Existing external helper is review-only, pinned to historical candidate; minimum necessary final-candidate pin/inventory adaptation with approval and verification, not a new framework.
12.5 Require exact complete full Native execution, zero skip/failure/error/expected failure/unexpected success, no Worker payload/import, no omitted/unauthorized repeat, exit0 and verified receipts/logs/order. B PASS only bounded functional evidence, not single-process600s or Hosted PASS.

## 13. STEP08 exit
All mandatory product contracts and final exact evidence required. If full Native Worker-free Python3.13 evidence remains missing, do not accept STEP08 automatically; report specific gaps/risk and obtain separate owner decision. No automatic retransfer to STEP09/10. Track functional outcome, aggregate single-process600s and original Hosted CI failures separately. Preserve RR06 history and open timing/CI limitations; no fabricated success.

## 14. Records
Publish on existing Governance branch: this V2, append V1 successor reference, Acceptance/Residual Register and Minimum Remaining Delivery update. Preserve historical bytes/prefixes and owner approval. Record exact commit and scope on PR164 and BAK20; retain R-BAK19-01 STEP08 tracking after W2 closure. No extra C/T/R IDs or management framework.

## 15. Live authority
No actual PVE/PBS/SSH/install/update/sign/audit/export/private retrieval/permission change, Worker/service enablement, Main merge/release, auto deployment or STEP09–10 actual acceptance. Production HOLD / Auto Deploy DISABLED.

## 16. Effect
Owner approval plus canonical publication activates policy only. W2 bounded acceptance, STEP08 final offline acceptance and STEP09–10 live authority are separate decisions. No automatic PASS, product completion or readiness claim. Preserve V1 original, failures and historical evidence.
