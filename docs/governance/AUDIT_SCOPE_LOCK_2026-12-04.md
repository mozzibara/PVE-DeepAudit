# PVE DeepAudit — 감사 중심 최종 목표 및 범위 동결 (Scope Lock)

## 2026-12-07 — two-change v0.5.50 exception

The [explicit DIRECT_ADMIN policy amendment](../PROJECT_CHARTER.md#2026-12-07--direct_admin-local-audit-default-explicit-operator-decision) permits only the operator-local optional sandbox and proven-safe target continuation changes, triggered by actual v0.5.49 partial audit evidence. No expansion of fixed argv or root authorization, no ledger recovery or replay, no acceptance weakening. Historical frozen baselines remain intact; exact PR/main CI and both Native Kits are still mandatory. No live update approval. All other dispositions and stop rules remain in force.


## 2026-12-04 — narrow RO amendment (operator decision)

[RO-2026-12-04](ADMIN_READONLY_COLLECTION_2026-12-04.md) controls the newly authorized fixed administrative read-only collection and RO-01–12 bounded source work. It supersedes only conflicting blanket privileged-read restrictions and the prior stop on source work for the newly observed report gaps. Arbitrary exec and AI root shell remain prohibited. SL-01–04 historical bounded acceptance and frozen evidence are retained; SL-05–07 remain open. No automatic deployment or live update approval; separate signed runtime enforcement and evidence-source separation required. Existing authentication paths and CI/Kit gates remain. Historical baseline and dispositions below are not overwritten.

2026-12-04 KST · 운영자 요청: 기존 헌장에 따라 모든 미완료 후보를 필수 유지/보류/폐기로 재분류하고 정확한 최종 목표를 확정한다.

## 1. 목적과 경계
단일 노드 Proxmox VE 8/9의 물리 호스트, 모든 발견 VM/LXC(중지 포함), 승인된 게스트 내부 Linux 환경, 주요 서비스/패키지, 저장소, 네트워크, 백업/PBS를 읽기 전용으로 정밀 조사·교차 검증하여 실제 구성, 정상/위험/UNKNOWN, 근거와 한계를 기술하는 운영자 전용 Markdown/JSON/관계도 및 최소화 Safe Bundle을 생성한다. 발견 누락 가능성, 접근 불가, 지원되지 않는 API, 권한·시간·크기 제한을 숨기지 않는다. 정상은 증거가 있는 경우만, 설치됨과 실사용은 별개, 백업/verify 성공과 restore 성공은 별개다. 단일 노드의 환경 독립적 설치·등록·동일 버전 증분 등록·해제·업데이트·새 환경 재설치는 유지하되 감사의 지원 기능으로 한정한다. HomeLab Blueprint는 별개 프로젝트다.

Primary: Native Root의 운영자 독립 Control/Release 서명, 고정 읽기 전용 명령/제한, 비특권 guest mTLS+nonce+HMAC, 독립적으로 확인한 대상 및 endpoint, PBS TLS/GET 최소 권한, 사전 개인정보 투영, 원장·감사 기록 보존, 정확한 소스/CI/artifact 검증. 운영자 로컬 준비 및 실제 적용은 분리한다. 기존 검증된 경로와 기존 키를 재사용한다. 기본 감사는 Worker, Codex 또는 AI 연결을 요구하지 않는다. 외부 AI는 선택적이며 검증된 최소화 자료와 고정 요청 ID만 사용한다.

No AI root shell, arbitrary pct/QGA/SSH exec, network scanning, host/guest/PBS configuration mutation from audit, automatic provision/start/repair/rollback/retry/deploy, direct Docker socket for audit user, privileged PBS role, raw secret/raw evidence export, broadened trust or permission. Source/roadmap approval never grants operations. Actual PVE/guest/PBS access, credential issuance and registration, installation/update, services, ACLs and signing require separate exact operator authorization. No new live permission, command, production key or policy change in this document.

## 2. Classification and evidence
- REQUIRED (필수 유지): the bounded existing audit capability/contract is mandatory; reuse accepted source and tests. Only an observed correctness/security/report gap or a concrete minimal missing prerequisite can justify new source. An entry is not a demand for full upstream parity, every optional platform, exhaustive proofs or live testing of every variation before first representative audit.
- DEFERRED (보류): no proactive source work, no baseline blocker. Reopen only with independently recorded actual evidence, concrete report-field loss or material safety defect and Charter §5 minimum-change review; if new authority is needed, separately approve it.
- RETIRED (폐기): removed from active goals and mandatory acceptance. Keep historical records, existing code and security/negative regression tests; no deletion or disabling by this classification. Reopen only by explicit operator scope decision.
- Separate scope disposition, implementation status, proof level (SOURCE_READY / SYNTHETIC_VERIFIED / LIVE_VERIFIED), and authorization. Existing history is not overwritten, no synthetic claim of live success. Unverified mandatory capability blocks only the affected operation or completeness claim; report UNKNOWN/BLOCKED rather than bypass.
- Original P0-1~6 names are not the recent handoff P0-1~5 recovery/migration labels. Do not restart accepted core source because a support feature is open.

## 3. Current evidence and candidate boundary
Reviewed repository baseline fc07c97f1b634a78c83d4eba0cdda5aceb3123b4, tree 41548e8e3666f2ab13aa16dddc66ced67bdb12b6. PR #150 remains draft head 3237c073460ff136e0ef2a6c6abcbb84e5ee45fb (8/8 workflows, 12/12 jobs and two independent 130-file kits reported in [#84 evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7398316079)); no production application. #149 main Kit byte verification and all eight push workflows after rerun succeeded, but two Worker downstream workflow_run checks failed due to missing per-step metadata; [evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7398068695). Exact main acceptance remains open. This change does not alter CI requirements, gate source, protection rules or trust. Existing 8 workflows/12 jobs PR and 10 workflows/14 jobs main contracts remain until a separate explicit policy decision; optional Worker readiness is not evidence of Native audit coverage. Do not weaken or bypass validation; missing evidence is not PASS.
Historical v0.5.46 source/nonproduction freeze c945ae33b99a24c427124d43fce69b4977ee781f, manifest 4b9e4e064e1ac74fec8e483c6522988d35299954012c11d008c6776a08d331f7 stays immutable ([evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7371063036)). v0.5.45 reported installed. v0.5.47 candidate only, not frozen. Historical measured scope: 12 guests, 9 running, zero registered, one configured PBS storage, no audit profile. No new live observation. No assumption this is current inventory.

## 4. Active work: bounded roadmap and measurable gates
| Gate | REQUIRED deliverable and exit evidence | Explicit limit |
|---|---|---|
| SL-01 | Review #150 diff against original invariants: failure leaves old active pointer or safely blocks; no stale replay, signed original/closure evidence, exact fresh approval, retention of partial material, privacy; use existing RED/GREEN and exact CI/Kit. Keep minimal verified fix, no unrelated source. | No recursive recovery, unbounded attempt machinery, or automatic retry. Interrupted closure may remain blocked for manual review. #150 is last candidate for this observed gap, not preapproved merge. |
| SL-02 | Exact candidate Native Kit independent artifact/manifest/tree/file hashes, Python 3.11/3.13 full + Worker-free, AST privacy/semantics and actual disposable tests; recheck exact PR head/main, fix concrete CI defects without relaxing gates. Record source and nonproduction separately. | No new product version/feature or arbitrary CI loop for counts. If metadata unavailable after one explicitly authorized CI rerun per distinct failure, document BLOCKED and stop that gate. Historical frozen baseline is not a substitute for new evidence. |
| SL-03 | Minimum environment-independent workflow using existing Native Operator/Kit: fresh install, verified existing update, separate same-version add/revoke, explicit new credentials for replacement, single PBS or absent, clean rebuild/re-enroll, exact review/confirmation; no machine defaults. Verify path with existing T01–15 tests, record gaps. | Existing immutable control/release and policy preservation, no generic migration engine or added transport. No production action. If existing installed policy cannot be preserved, stop affected upgrade; operator may later approve a scoped migration after evidence. |
| SL-04 | After separate operator approval: read-only preflight and one exact signed update of existing installation (or approved fresh install when absent), one baseline audit and verified Safe Bundle. Verify exact source, trust, report integrity, no host config change from audit. | No deployment from CI or AI, no approval inferred. Missing prerequisite BLOCKED. |
| SL-05 | Representative real Linux LXC and QEMU where available/running, separately approved nonroot registration; verify PVE config/current/pending, endpoint/cert/HMAC challenge/replay, OS/package/systemd/runtime/service/authorized Docker and Python evidence. Single PBS least privilege profile: verify chain/hostname and fixed GETs, compare backup schedule/scope/history. | No guest start, arbitrary exec, root Docker access, new ACL or token without approval, no restore test. Absent/denied/stopped/unsupported is explicit UNKNOWN/NOT_ASSESSED. |
| SL-06 | One bounded full discovered-scope audit using approved targets, actual private host + per-guest/service Markdown/JSON and architecture relationships, verify all references and Safe Bundle, compare contradictions with independent observations. | Maximum one targeted recheck per observed gap per audit round; additional round needs new evidence and bounded plan. No speculative source expansion. |
| SL-07 | Final report coverage denominator = independently discovered inventory; every discovered guest has state/access/coverage outcome, every applicable field evidence or reason, each risk and normal finding references evidence/version/time; report integrity & privacy checks pass. Assign charter verdict and list remaining limits. | No requirement for impossible 100% collection or universal hardware/OS proof. No claim of completion before actual report. |

Stop: once SL-01–03 minimal source gates satisfy, freeze exact review candidate only with existing exact CI/Kit evidence. Then SL-04–07 are actual-operations/observational phases, not more synthetic feature development. New fixes only Charter §5; if no new evidence or measurable report improvement, stop and document. Source freeze is not installation approval, nor final audit completion. Final verdict COMPLETE_WITHIN_VERIFIED_SCOPE / COMPLETE_WITH_LIMITATIONS / INCOMPLETE / BLOCKED per Charter §7. If a required representative target is available but not yet audited, status INCOMPLETE, not COMPLETE_WITH_LIMITATIONS merely to escape work. If missing authorization, BLOCKED. Explicitly unavailable/out-of-scope evidence may justify COMPLETE_WITH_LIMITATIONS once all authorized observable scope has been delivered.

## 5. Canonical active item map
Original [P0 roadmap](../ROADMAP_PREDEPLOY_P0.md), [N roadmap](NATIVE_ROOT_ARCHITECTURE.md), [R gates](NATIVE_FINAL_GATES.md), [operational O gates](NATIVE_OPERATIONAL_ACCEPTANCE_ROADMAP.md), [UVE contract](UNIVERSAL_OPERATOR_CONTRACT.md), [status](../DEVELOPMENT_STATUS.md), [frozen GAP evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7371063036) remain provenance. The dispositions below narrow future work and do not rewrite historical statuses.

| IDs | Disposition | Bounded requirement / reason |
|---|---|---|
| P0-1,2,3,4 | REQUIRED | Historical source/synthetic acceptance 12-01; guest evidence, fixed collection, semantics, private technical documents. Preserve tests; live evidence next. |
| P0-5,6 | REQUIRED | Bounded execution/PII/signed integration; final real evidence separate, no new architecture. |
| P0-G / #79 | RETIRED | Already NOT_PLANNED; no independent GitHub governance replacement. |
| N-01,02 | REQUIRED | Native architecture and Worker separation; preserve accepted boundaries. |
| N-03,04,05 | REQUIRED | Integrated scan, safety, signed immutable release/explicit update and safe stop; use existing. |
| N-06 | REQUIRED (bounded) | Safe export and existing closed nonroot interface; optional actual AI/remote integration DEFERRED until chosen/needed. |
| N-07,08,09 | REQUIRED | Existing disposable proof, full CI/AST and exact review Kit. No new gates. |
| N-10,11,12 | REQUIRED / live | Read-only preflight, separately approved install/update, real audit/report; existing installation not repeated unnecessarily. |
| R-01,02 | REQUIRED | Existing fixed PBS & authenticated scoped guest pipeline; actual target evidence. |
| R-03,04 | REQUIRED | Existing operator preflight and independently signed preparation/install/update; do not expand wrappers. |
| R-05,06 | REQUIRED | Exact CI/artifacts, retain contract. |
| O-0,1,2,3,4,5,6,8 | REQUIRED | Reuse prior evidence and close real collection/report/backup gaps; restore proof only from independently authorized evidence. |
| O-7 | DEFERRED | Actual external AI optional; retain safe export and fixed request boundaries, no model installation on host. |
| WP1–9 | DEFERRED | Legacy Worker development/operational acceptance optional; retain existing regression checks, gate source and protection, no activation/new deployment. |
| GAP-01–08 | REQUIRED | Frozen v0.5.46 source/synthetic contracts accepted; reuse, actual guest/PBS and audit evidence only. |
| GAP-09,10,13,19 | REQUIRED | Reproduced bounded corrections accepted at v0.5.46; maintain regression; no speculative further parity. |
| GAP-11 | REQUIRED bounded / DEFERRED extension | Existing graph identity correction and uncertainty; unproven actual use/constraint refinements only after evidence. |
| GAP-12,14,15,16,17,18 | DEFERRED | Frozen evidence says operating evidence conditional; verify applicable report scope in live audit, no proactive new code. |
| GAP-20,21,22 | DEFERRED | Existing scope lock deferred. |
| UVE-01,02 | REQUIRED | Reproduced private package and zero/unknown applicability fixes; maintain existing tests. |
| UVE-03 | REQUIRED | Existing exact profile, local copy/pinned SFTP, optional PowerShell/WSL; no new transport, actual WSL only if used. |
| UVE-04 | REQUIRED | Existing first/verified existing/blocked install mode and exact update. Populated legacy import automation DEFERRED. |
| UVE-05 | REQUIRED | Bounded discovery of all states, compatibility, independent operator target confirmation and UNKNOWN. Perfect universal identity proof RETIRED. |
| UVE-06 | REQUIRED | Existing reviewed signed collector, least privilege, cert/HMAC and approved local setup. Auto-provisioning RETIRED. |
| UVE-07 | REQUIRED | Explicit same-version add/revoke, preserve unrelated bindings/ledger, deny stale target. |
| UVE-08 | REQUIRED | Explicit new cert/key/identity on replacement/rotation and deny old reuse; generic PKI/lifecycle automation RETIRED. |
| UVE-09 | REQUIRED | Exact compatible host/guest release, verified existing update, mixed-version UNKNOWN, explicit operator stop. Cross-source/trust historical migration engine DEFERRED. |
| UVE-10 | REQUIRED | Single approved PBS or absent, fixed GET/TLS/minimal ACL evidence. No multiple PBS expansion. |
| UVE-11 | REQUIRED | Existing signed failure closure/marker recovery where proven (#150 review), preserve old state and records, deny replay, manual blocked state allowed. Recursive closure recovery and additional generic retry system RETIRED. |
| UVE-12 | REQUIRED | Clean reinstallation/re-enrollment with fresh independent trust and historical report preservation. Populated state import/ledger migration DEFERRED; never silently reset active populated state. |
| UVE-13 | REQUIRED | T01–15 representative bounded acceptance, exact existing CI/Kit; do not invent additional tests without observed gap. |
| UVE-14 | DEFERRED | Actual Docker proxy setup only if applicable and separately approved; existing GET-only guards REQUIRED. |
| UVE-15 | REQUIRED bounded | Existing approved roots/caps; new discovery/adapter only actual gap (DEFERRED). |
| UVE-16,17 | DEFERRED source expansion | Existing advisory/usage and PBS semantics REQUIRED; actual applicable observations in SL-05/06. |
| UVE-18 | REQUIRED regression | Existing limits and explicit partial; no speculative stress/limit expansion. |
| UVE-19 | DEFERRED | Extra distro/VM/LXC compatibility beyond existing bounded support, actual evidence first. |
| Recent handoff recovery P0-1 | REQUIRED bounded | #150 actual desired + activation closure fixtures; no recursive repair. |
| Recent handoff migration P0-2/3 | DEFERRED | General populated policy/source/trust migration apply not required now; preserve existing history and trust; refuse unsafe update, manual verified path or separately approved future evidence-based migration. |
| Recent handoff identity P0-4 | REQUIRED bounded | Authenticated endpoint, independent operator identity confirmation, exact inventory, UNKNOWN on mismatch. |
| Recent handoff transport P0-5 | REQUIRED bounded | Existing pinned SFTP/local paths, no protocol expansion. |
| T01–T15 | REQUIRED bounded | Existing tests for fresh/absent/LXC/QEMU/mixed/Docker-if-applicable/PBS/add/revoke/reused-ID/drift/rotate/update/fail/rebuild; T13 verified update or explicit block, not generic migration; T14 safe stop sufficient for unresolvable failure; T15 clean rebuild, not historical migration. Record per scenario exact commit, schema, expected/actual, evidence level, redacted reason. No claim all live. |

Open GitHub issues at reviewed baseline: #2 REQUIRED bounded compatibility (representative actual target, additional versions DEFERRED), #3 REQUIRED guest audit, #4 REQUIRED backup evidence (actual restore action outside authority; no restore proof without independent evidence), #5 DEFERRED additional upstream adapters, #39 REQUIRED bounded real-host acceptance (Codex sandbox/optional components DEFERRED), #84 REQUIRED Native scoped evidence/operations; optional Worker portion DEFERRED. #150 stays draft until verified. No issue auto-closure.

RETIRED standing scope: broad upstream parity, fleet/cluster/CMDB integration, long-running monitoring/exporter/SIEM, generic IaC/provisioning/PKI platform, autonomous repair and unrestricted execution, full third-party tool clones, arbitrary or perfect identity proof, recursive recovery framework, automatic deployment as a product goal. Existing protections and historical records remain.

## 6. Historical registry dispositions (complete ID coverage, not re-audit of implementation)
The frozen 2026-11-14 backlog includes 27 original candidates + 17 AI/service candidates (44 total). The versioned upstream priority snapshot has 70 open feature IDs (out of 141 in feature_gaps_v1.json). Below maps every candidate exactly once in each source; overlapping goals are not additive. REQUIRED means existing bounded capability and applicable actual evidence under SL-04–07, **not** each original next_action or full implementation being a new baseline blocker. Conditional hardware, permissions, versions, actual restore and independent external vantage remain unavailable/UNKNOWN when not applicable or authorized. DEFERRED includes additional time-series, adapters, optional integrations, expanded advisory/benchmark coverage, and external AI setup; retain supported core outputs. RETIRED means no independent feature project. Original JSON statuses, tests and IDs intentionally unchanged; no source claim derived solely from an old registry.

### 6.1 Original and AI/service backlog — 44 IDs (REQUIRED 28; DEFERRED 13; RETIRED 3)
Source: [AI_AUDIT_P0_P1_BACKLOG_V0534.json](../audits/AI_AUDIT_P0_P1_BACKLOG_V0534.json).
| ID | Original title | Disposition |
|---|---|---|
| F07 | 호스트 디스크 ZFS·LVM·mdRAID 위험 연계 | REQUIRED |
| F01 | PVE 8/9 API·권한별 응답 스키마 실제 검수 | REQUIRED |
| F02 | USB 2베이 UASP·SAT/SMART 식별 안정성 | REQUIRED |
| F03 | 백업·PBS 스냅샷 검증 증거 사슬 | REQUIRED |
| F04 | 스토리지·볼륨·VM 연결 고아 자산 식별 | REQUIRED |
| F05 | VLAN·SDN·OVS·방화벽 실제 적용 경계 | REQUIRED |
| F06 | 사용자별 TFA·토큰·유효 ACL 확인 | REQUIRED |
| F08 | 백업 이력 목록의 페이지 드리프트·관측 완전성 | REQUIRED |
| F09 | 예약 백업/스캔 누락·알림 근거 | REQUIRED |
| F13 | QGA·LXC 런타임 사실과 설정 불일치 | REQUIRED |
| F14 | SMART 제조사별 속성·리셋·펌웨어 추세 | DEFERRED |
| F10 | 호스트 커널·서비스 패치 재시작 증거 | REQUIRED |
| F19 | 관리 설정 파일·구성 드리프트 증명 | REQUIRED |
| F11 | 외부 사본·복제·보존 정책 검증 | REQUIRED |
| F12 | 원격 관리 TLS/서비스 도달성 실측 | DEFERRED |
| F20 | Codex·외부 입력·출처 신뢰 경계 | REQUIRED |
| F15 | 검증된 취약점 DB·SBOM·KEV 시점 메타 | DEFERRED |
| F17 | 2회 측정 I/O·네트워크 누적 카운터 신뢰성 | DEFERRED |
| F25 | 안전한 복원 시험의 외부 증거 수입 | DEFERRED |
| F16 | 인증된 Debian/PVE 컴플라이언스 정책 묶음 | DEFERRED |
| F22 | 확장 공급망 의존성 신뢰 평가 | DEFERRED |
| F18 | 안전한 장기 로그/이벤트 요약 인터페이스 | DEFERRED |
| F21 | 호스트·Docker 읽기 전용 서비스 인벤토리 확대 | REQUIRED |
| F23 | Ceph OSD·PG·복구 흐름 심화 (선택) | DEFERRED |
| F24 | CMDB·스위치·멀티노드 통합 (선택) | RETIRED |
| F26 | 상주 exporter·SIEM·강제 remediation | RETIRED |
| F27 | 원격 MCP·게스트/VM 변경·임의 명령 도구 | RETIRED |
| AI-P0-01 | Safe local AI-tool façade over existing CLI | REQUIRED |
| AI-P0-02 | Passive-first plan and side-effect preflight | REQUIRED |
| AI-P0-03 | Report handoff/export verifier | REQUIRED |
| AI-P0-04 | AI tool invocation audit trail | REQUIRED |
| SERVICE-P0-01 | systemd complete service inventory | REQUIRED |
| SERVICE-P0-02 | Docker Compose and container relationship | REQUIRED |
| SERVICE-P0-03 | Docker restart policy and healthcheck configuration | REQUIRED |
| SERVICE-P0-04 | Docker volume and bind mount audit | REQUIRED |
| AI-P1-01 | Operator-approved selective re-probe from AI | DEFERRED |
| AI-P1-02 | Opt-in stdio MCP / authorized bridge to Work | DEFERRED |
| AI-P1-03 | Runtime producer differential expansion | DEFERRED |
| SERVICE-P1-01 | Service port/socket consistency | REQUIRED |
| SERVICE-P1-02 | Docker image version/update evidence | DEFERRED |
| SERVICE-P1-03 | Container resource/OOM limits | REQUIRED |
| SERVICE-P1-04 | systemd unit dependency and restart history | REQUIRED |
| SERVICE-P1-05 | VM service and Docker examination through separate guest credentials | REQUIRED |
| SERVICE-P1-06 | Installed packages and running-service correspondence | REQUIRED |

### 6.2 Upstream open priority snapshot — 70 IDs (REQUIRED 24; DEFERRED 42; RETIRED 4)
Source: [feature_priority_v1.json](../../src/pve_deepaudit/data/feature_priority_v1.json), [feature_gaps_v1.json](../../src/pve_deepaudit/data/feature_gaps_v1.json).
| ID | Original rationale | Disposition |
|---|---|---|
| UP04-token-policy | 루트 발급 토큰의 과도 권한·만료 정책 | REQUIRED |
| UP51-privileged-mount | LXC 바인드·디바이스 마운트와 특권 모드 위험 | REQUIRED |
| UP02-vlan-semantics | VM/LXC VLAN 정책·물리 네트워크 오연결 탐지 | REQUIRED |
| UP04-tfa-by-user | 계정별 MFA 누락 위험 | REQUIRED |
| UP48-sentinel-dates | 백업 기대 시각과 실제 복원점 간 차이 | REQUIRED |
| UP03-backup-snapshot | 일회성 성공 로그 대신 실제 복구 가능성 증빙 | REQUIRED |
| UP28-smart-timeseries | 디스크 고장 징후 증가 추세의 안정적 비교 | DEFERRED |
| UP53-pbs-acl | PBS 저장소 가시성 오판 예방 | REQUIRED |
| UP01-live-pve8-pve9 | 정확한 PVE 버전별 검증은 운영 장비 필수 | REQUIRED |
| UP03-acl-schema | 권한별 PVE8/9 응답 실장비 확인 | REQUIRED |
| UP20-usb-sat-uasp | 2베이 외장 케이스의 실제 SMART/UASP/독립 ID 검수 | REQUIRED |
| UP26-restore-run | 설정 아카이브 복원 격리 검증 없이는 완결 불가 | DEFERRED |
| UP29-vendor-model | 모델별 SMART 해석에는 공급자 근거가 필요 | DEFERRED |
| UP31-history-variance | 카운터 reset/장치 재활용으로 인한 오탐 방지 | DEFERRED |
| UP46-offset-drift | 백업 목록 offset 기반 누락 증명 위험 | DEFERRED |
| UP46-real-history | PVE 실제 task 필터/권한 검증 | REQUIRED |
| UP47-proof-chain | 백업·verify·restore 증거 일치성 확보 | REQUIRED |
| UP47-restore-evidence | 격리 복원 성공 없이 복구 확신 불가 | DEFERRED |
| UP49-pve-version | PVE 8/9 권한 및 JSON 형태 실측 필요 | REQUIRED |
| UP52-sandbox-proof | Codex 실행 권한·OS 격리 실환경 검수 | DEFERRED |
| UP53-verify-truth | verify 완료와 복구 가능성의 차이 | REQUIRED |
| UP03-chain-context | 접속할 TLS 체인 신뢰도와 실제 원격 접근 구분 | DEFERRED |
| UP10-pbs-provenance | PBS 저장소별 권한 범위와 검증 진실성 확보 | REQUIRED |
| UP21-acl-metrics | API 누락 지표를 건강 오탐으로 방치하지 않음 | REQUIRED |
| UP26-offsite-copy | 별도 위치 존재·변경 불가 보호의 독립 증거 | DEFERRED |
| UP34-db-timestamp | 외부 Trivy DB 최신성 검증을 먼저 확보 | DEFERRED |
| UP40-schedule-aware | 스캔 누락 탐지 기준을 명시적 일정에 연결 | DEFERRED |
| UP48-topology | PBS namespace/replication 관계와 사본 확인 | DEFERRED |
| UP53-pbs-topology | 백업 사본과 namespace 관계의 실체 확인 | DEFERRED |
| UP20-ups-arc | UPS 가용성 및 ARC 상태의 읽기 전용 확인 | DEFERRED |
| UP25-per-node-alert | 백업 일정과 실제 수행 일자 비교 | DEFERRED |
| UP42-osv-db | OSV 결과의 시점·DB 출처가 필수 | DEFERRED |
| UP50-guest-schema | QGA 버전별 실패/필드 조합 검증 | REQUIRED |
| UP52-runtime-drift | Codex CLI 옵션 변경을 안전하게 추적 | DEFERRED |
| UP01-orphan-volume | 고아 볼륨에 따른 저장소 낭비·복구 혼선 | REQUIRED |
| UP07-compose-health | Docker 상태를 실제 건강 보증으로 오판하지 않도록 개선 | REQUIRED |
| UP21-timeseries | 누적 자원 추세로 이상 징후 확인 | DEFERRED |
| UP22-runtime-health | Docker 런타임 건강 신호 정합성 | REQUIRED |
| UP07-inspect-readonly | 컨테이너 헬스체크 구조 정보와 설정 최소화 | DEFERRED |
| UP32-external-vantage | 원격 관점 외부 인증서는 독립 머신 필요 | DEFERRED |
| UP33-cve-join | 취약점 조인 시 DB 최신성·패키지 식별 중요 | DEFERRED |
| UP43-epss-kev | 외부 최신 KEV·EPSS 확인 필요 | DEFERRED |
| UP49-task-cursor | PVE API 무한 이력 보장 불가능한 범위 | DEFERRED |
| UP01-kernel-reboot | 재부팅 필요 여부를 추정하지 않는 커널 정합성 확인 | REQUIRED |
| UP25-history-exhaustive | 보존·권한별 제약으로 무기한 수집은 실장비 필요 | DEFERRED |
| UP38-rule-provenance | 정책 결과와 출처·버전 추적 | DEFERRED |
| UP39-policy-exceptions | 사용자 승인 예외 이력과 규칙 개정 관리 | DEFERRED |
| UP50-guest-stopped | 정지 VM은 승인된 오프라인 증거 필요 | REQUIRED |
| UP51-stopped-ct | 중단 CT 내부 조사에 오프라인 자료 필요 | REQUIRED |
| UP01-diagnostic-catalog | 원본 규칙의 적용성별 근거 매핑 | DEFERRED |
| UP02-historical-network | 추세 관측은 유용하나 실시간 장애 감지로 확대하면 위험 | DEFERRED |
| UP02-sdn-vnets | SDN 운영 시 중요하지만 단일 노드에서는 조건부 | DEFERRED |
| UP06-read-scope | 필요한 공식 GET만 엄격하게 확장 | DEFERRED |
| UP10-zfs-advanced | ZFS 사용시에만 ARC·vdev 지표 유용 | DEFERRED |
| UP23-benchmark-trace | PVE/Debian별 감사 규칙의 근거 관리 | DEFERRED |
| UP33-guest-inventory | 게스트 패키지 변경은 승인된 export로 추적 | REQUIRED |
| UP34-sbom | 파일 해시 기반 패키지·SBOM 대응 | DEFERRED |
| UP38-cpe | 플랫폼 오탐 없는 SCAP 적합성 판단 | DEFERRED |
| UP39-platform-mapping | Debian/PVE 정책 준거 확인 | DEFERRED |
| UP43-sbom-verify | 보안 스캔 대상 SBOM 신뢰 증명 | DEFERRED |
| UP32-dns-icmp | 이중화 없는 단일 노드 접속 장애 확인을 위한 옵션 | DEFERRED |
| UP31-full-collector | 모든 exporter 수집기를 가져오는 것은 범위 과다 | RETIRED |
| UP42-reachability | 취약점 도달 가능성은 실행/소스 문맥 요구 | DEFERRED |
| UP14-sdn-network | 단일 노드 SDN 여부 확인 후 보강 | DEFERRED |
| UP22-agent-heartbeat | 추가 상주 에이전트 없이 제한적 구현 가능 | DEFERRED |
| UP40-fleet-sla | 단일 노드 환경 대비 다중 호스트 SLA 낮은 효용 | RETIRED |
| UP23-full-audit | Lynis 전체를 복제하기보다 기존 수출 사용 | RETIRED |
| UP28-sas-enumeration | 현재 SATA USB 목적 대비 SAS 확장 효용 낮음 | DEFERRED |
| UP51-full-runtime | 전체 LXC 실행 프로세스 감사는 외부 증빙 필요 | DEFERRED |
| UP05-cross-node | 단일 노드 범위에서 클러스터 다중 노드 비교 비실용 | RETIRED |

## 7. Change and completion record
For any reopened item record: exact source, target/field, sanitized observed evidence or reproducible required contract, existing alternative, smallest repair, fixed scope and permission, RED/GREEN, exact CI, report delta and live evidence/limitation. No new features just to increase code or test counts. No automatic operational permissions. #84 stays OPEN, existing v0.5.46 freeze unchanged, v0.5.47 NOT_FROZEN, INSTALLATION_AUTHORIZED=false, LIVE_PVE_ACCEPTANCE_COMPLETE=false, AUTOMATIC_DEPLOYMENT_ENABLED=false. Report this scope decision separately from implementation success.
