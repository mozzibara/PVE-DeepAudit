# 2026-12-08 — Universal Local audit direction (operator-approved)

**Current governing policy:** [UC-2026-12-08](governance/UNIVERSAL_LOCAL_CHARTER_2026-12-08.md) and [migration register](governance/UNIVERSAL_LOCAL_MIGRATION_2026-12-08.md). Host-native root, fixed read-only probes, one operator launch, immediate private raw persistence, separate Safe Bundle; service-specific authentication/commands deferred. This supersedes conflicting historical active scope/approval/privacy gates ONLY for the future local mode. Existing legacy contracts, installed v0.5.51, consumed records, prior evidence, read-only/no mutation, source integrity and CI remain preserved. Source/design work permitted; actual PVE audit/deploy/sign/credential changes not authorized. Automatic deployment DISABLED, production HOLD. STEP 00 scope approved; STEP 01 file inventory/disposition complete, semantic review incomplete. No implementation or live acceptance claimed. The remainder of this file is historical and must not override UC for new local mode.

---

# PVE DeepAudit — P0 사전 개발 완료 후 최초 미니PC 설치 로드맵

## 2026-12-04 — 현재 공식 실행 로드맵: SL-01~07

**[최종 목표 및 전체 미완료 항목 분류 정본](governance/AUDIT_SCOPE_LOCK_2026-12-04.md)**. 기존 P0-1~6의 제한된 소스/합성 수락을 보존하며 새 N/R/GAP/UVE 또는 과거 upstream 후보를 무조건 사전 개발하지 않는다. SL-01 #150 최소 검수 → SL-02 정확한 CI/Kit → SL-03 기존 범용 운영 경로의 필수 계약 검증 → SL-04 별도 승인된 실제 PVE preflight/update/audit → SL-05 대표 LXC/QEMU/PBS → SL-06 전체 승인 범위 감사 → SL-07 상세 보고서/최종 판정. 정책·소스·신뢰 앵커의 범용 마이그레이션, 재귀 복구, 추가 transport 및 Worker 확대는 필수 사전 개발에서 제외한다. 기존 안전/CI 계약과 실제 작업 승인 경계는 그대로다. #150 draft, #84 OPEN, P0-G RETIRED, v0.5.47 NOT_FROZEN. 아래 이전 로드맵은 역사적 기록이며 현재 작업 순서는 SL이 우선한다.

## 2026-12-03 — UVE 범용 운영자 도구 (최신 개발 우선순위)

운영자 결정에 따라 현재 미니PC 맞춤 등록에서 환경 독립적 단일 노드 PVE 설치·등록·재구축으로 전환한다. [UVE-01~19 상세 개발 계약 및 T01~T15 인수검증](governance/UNIVERSAL_OPERATOR_CONTRACT.md)이 최신 로드맵이다. UVE-01/02 실제 재현 결함부터 RED/GREEN → UVE-03/04 범용 실행 및 설치 모드 → UVE-05/06 게스트 준비 → UVE-07/08/09 증분/회전/버전 → UVE-10/11 PBS/복구 → UVE-12/13 재구축/통합 CI. P1 UVE-14~19는 명시된 범위 및 증거 조건으로만 진행한다. 기존 P0-1~6 및 GAP 기록은 역사적 근거로 보존. #84 OPEN, P0-G retired. Source readiness is not installation authorization. v0.5.45 installed 유지, v0.5.46 frozen historical baseline 보존, v0.5.47 candidate only. 실제 배포·권한 변경·등록·서명·감사 자동화 금지.

## 2026-12-02/03 — R-01~06 Native preinstall closure (PR #134 candidate)

PR #133 exact head `a985d34095369c61d7a7617dcc8100bb98c64515` 14/14 PASS, merged main `f3a11d406f3744d97cacd3b6318ca5cc5729a305` 10/10 main CI PASS; [#84 evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7345116782). User supplied a matching local Windows ZIP SHA-256 and VERIFIED_REVIEW_ONLY JSON for that exact commit, 111 files. That historical verification is not transferable to PR #134 or later kits.

R-01 fixed operator PBS profile connected to signed full and scoped child; authenticated disposable HTTPS GET fixture PASS. R-02 fresh mTLS scoped guest recollection and bound minimized receipt, separate from full private technical report; actual second challenge PASS. R-03 single Windows preflight wrapper and bounded Native PVE metadata checks; initial Windows JSON newline RED [#46899048988](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46899048988), corrected with strict field validation and Python JSON interchange test. R-04 independent two-key offline preparation, pinned signed kit package, protected first install, exact resume and one-use first audit. Actual Linux disposable fixture [#46899049065](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46899049065) PASS (actual offline distinct signatures, non-PVE denial, protected root install, transient first audit and replay denial). The initial hosted /opt metadata rejection was corrected only in CI fixture; actual host unsafe parents block, no automatic changes. R-05/06 require all 14 exact-head CI and all 10 exact-main workflow runs green, exact merged tree match, Windows/Linux matching manifest and new artifact pins; final evidence recorded in [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84), no source completion by document assertion alone.

See [R-01~06 contract](governance/NATIVE_FINAL_GATES.md) and [Native Install Kit operator workflow](governance/NATIVE_INSTALL_KIT.md). No actual miniPC changes, no production keys, no new root diagnostic command authority, no model calls, no automatic deployment. N-10~12, operator trust and real PBS/guest/SSH configuration remain EVIDENCE_DEPENDENT. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; MINIPC_INSTALLED=FALSE; LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE; AUTOMATIC_DEPLOYMENT_ENABLED=FALSE. #84 stays OPEN; P0-G RETIRED.

## 2026-12-02 — Native execution and pre-install closure candidate (PR #131–132, latest)

PR #131 final head `7278ba10a29b81751bbbee8dc376739293fe7fe3` 10/10 CI PASS, merged main `c6df453726d81449ade393cec2e2fb4eabdfa521` and all 8/8 main-branch workflow runs PASS. Native full scan, mTLS guest join, strict technical digest, signed root child, nonroot Unix relay and one-use session verified in actual disposable Linux. PR #132 adds distinct targeted family execution, signed control replacement/retirement/restore, separate Native regression matrix within existing Tests identity and exact-head keyless Native Install Kit Windows/Linux artifact workflow. Evidence: RED [#46844581789](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46844581789); targeted actual Linux [#46845026201](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845026201); control lifecycle RED [#46845414966](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845414966) and GREEN [#46845659219](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845659219); kit Windows/Linux [#46845026076](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845026076). Cancellation RED [#46845899820](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845899820) fixture source inaccessible under ProtectHome, corrected to installed signed fixture path without loosening sandbox. Exact final head/main and kit artifact evidence must be rechecked in [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84). No previous Legacy security test or permission gate removed.

| Gate | Current source candidate / acceptance boundary |
|---|---|
| N-01/02 | Architecture/Native dependency partition accepted; Legacy optional and preserved |
| N-03/04 | Integrated signed full scan and fixture guest mTLS accepted in nonproduction; real PVE command/device/guest identity and permissions remain evidence-dependent |
| N-05 | Independent control replace/retire/restore and interruption recovery actual fixture PASS; actual operator trust and power-loss durability not verified |
| N-06 | Eight bounded family routes, separate exact family reports, one-use approval, semantic no-progress, fixed nonroot relay and disconnect cancellation source; exact final cancellation acceptance pending. PBS without independently provisioned policy unavailable; no implicit guest execution or Docker privilege expansion. Actual OpenSSH connection/systemd socket unit install not yet verified; STOP only between calls, disconnect or unsolicited input cancels own child, systemd terminates descendants. |
| N-07 | Actual nonproduction integrated acceptance candidate, final exact-head/main results in #84. No live PVE claims. |
| N-08 | Separate Native runtime and kit workflows; Native Worker-free Python 3.11/3.13 job matrix separated under existing Tests workflow identity; full Legacy and other existing CI preserved. Exact final CI gate pending. |
| N-09 | Keyless Native Install Kit generation and Windows/Linux review verification implemented; PR artifacts review only. Exact merged main artifact and independent manifest pins required before handoff. No INSTALL/APPLY command. |
| N-10~12 | Actual operator read-only preflight, independent trust provisioning, separately approved first installation and live technical audit remain unexecuted. |

Source limitations: full PVE scan and scoped family results are distinct. Targeted guests are host-side PVE observations, not fresh guest-local package inventory. No approved live PBS endpoint or token is configured. No automatic root approval/update, arbitrary root command, actual model call or host/guest/PBS mutation. Do not use Legacy Operator Kit v2 as a Native installer. Review [Native Install Kit](governance/NATIVE_INSTALL_KIT.md) and [runtime contract](governance/NATIVE_RUNTIME_CONTRACT_V1.md).

All source-complete/nonproduction-complete/final-kit flags remain pending until exact final evidence; OPERATOR_TRUST_VERIFIED=FALSE; LIVE_PVE_PREFLIGHT_VERIFIED=FALSE; PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; MINIPC_INSTALLED=FALSE; LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE; AUTOMATIC_DEPLOYMENT_ENABLED=FALSE; P0-G RETIRED. #84 remains OPEN.

## 2026-12-02 — N-03~06 통합 개발 PR #128~130 (최신 기준)

PR #128 main `4feb113fefda3f1f783e46b2884f284a56cb59dc`, exact reviewed tree `416ae0095214fac1801cec4acc622ab080c7d041`, 8/8 exact-head push/PR and 10/10 exact-main workflow runs PASS. PR #129 head `d2185cb9d679a66e52c9e54ca7169006be98a759` 10/10 push/PR PASS, main `7fcb478f4d2fabefc3777bae469fdd26e7493c6e`, tree `20fbf7ebeea667d0a3c6715fcff8b1df78adf4ff` identical, 12/12 exact-main workflow runs PASS at observation. [Tests #46837268877](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837268877): Python 3.11/3.13 each 1,930 full / 1,844 Worker-free Native, 90 modules, 115 persistence sites, 0 unclassified/0 stale. [Actual Native OS #46837268762](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837268762) and [main #46837809794](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837809794) PASS. [Actual remote main #46837956735](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837956735) PASS. RED /run write escape corrected by explicit ReadOnlyPaths=/run and mount-syscall filter; TLS actual certificate generation relocated to Native OS CI rather than expanding the legacy Worker rootfs. No old safety tests removed.

| 단계 | 수락 범위 및 남은 차단 조건 |
|---|---|
| N-01/02 | Native architecture and Worker-free test/runtime source partition accepted |
| N-03 | PARTIAL: hardlink/same-report snapshot checks, protected durable challenge/consume ledger, expiry and guest/run binding; actual mTLS with disposable fixture credentials, signed synthetic inventory and wrong pin/replay denial. Fixed operator endpoint policy, actual nonroot guest service and scan connection remain incomplete. Ledger restore/reset/physical power-loss trust remains evidence-dependent. |
| N-04/05 | PARTIAL: independent signed control initial stage, atomic Native first-stage recovery, exact signed release update/rollback/deactivation, real concurrent lock denial; actual disposable systemd cgroup 2 GiB/128 tasks/200% CPU, NoNewPrivileges, PrivateTmp, read-only write denial, detached descendant termination. Fixture executor/keys only; independent control update/removal, real full executor and PVE compatibility remain incomplete. |
| N-06 | PARTIAL: actual SO_PEERCRED connected socket frame, bounded state machine, safe semantic no-progress (not evidence of remediation), exact merged PR/tree/current-main/workflow verification. PR #130 adds external-only fixed public HTTPS GET adapter and tests; acceptance requires exact PR/main CI, recorded in #84. No credentials, no arbitrary URL/method, no deployment authority. Actual listener/ForceCommand, principal/job ledger, durable budgets, cancellation and registered family-to-Native-executor connection remain incomplete. |
| N-07/08/09 | Native-only actual OS CI introduced; full integrated acceptance, final CI/artifact partition and Native Install Kit incomplete. |
| N-10/11/12 | Operator trust/live PVE required, not executed. |

Next source work: approved endpoint profile and guest/host connection with per-run receipt; independent control lifecycle and full signed executor; actual fixed Gateway/Controller job and family orchestration; N-07/08 full integration; N-09 kit only after source acceptance. Do not close #84 or start the operator sessions yet. Preserve Legacy CI and all diagnostic/privacy tests. PR #130 uses public repository read only; a private repository adapter or live external workstation invocation is not claimed verified. See [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) for exact later evidence.

`NATIVE_SOURCE_IMPLEMENTATION_COMPLETE=FALSE`; `NATIVE_NON_PRODUCTION_ACCEPTANCE_COMPLETE=FALSE`; `NATIVE_INSTALL_KIT_CREATED=FALSE`; `NATIVE_INSTALL_KIT_VERIFIED=FALSE`; `OPERATOR_TRUST_VERIFIED=FALSE`; `LIVE_PVE_PREFLIGHT_VERIFIED=FALSE`; `PREDEPLOY_P0_COMPLETE=FALSE`; `INSTALLATION_AUTHORIZED=FALSE`; `MINIPC_INSTALLED=FALSE`; `LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE`; `AUTOMATIC_DEPLOYMENT_ENABLED=FALSE`; P0-G RETIRED. Actual model calls: zero. No production host/guest/PBS changes.

## 2026-12-02 — PR #126 Native 무결성 독립 재감사 (최신 상태)

Native Root 정책과 N-01~12 로드맵이 우선한다. 아래 과거 Worker Kit/Worker 설치 인수 문구는 Legacy 이력이며 현재 기본 Native 설치 승인이나 완료 증거가 아니다.

PR #125 main `6b6f3902c8fbfbad74d3140c33c74357b64254f4`의 실제 postmerge 7/7 성공 확인. [PR #126](https://github.com/mozzibara/PVE-DeepAudit/pull/126)에서 기술 보고서 coverage 삭제 우회, 동적 오류 필드 노출, NativeSession의 일반 Portable 보고서 수락을 RED로 재현하고 수정. 첫 GREEN에서 Legacy P0-5/6 회귀 5건 발견 후 보완; 시험 삭제 없음. 최종 PR Head `00722997a41e2c61a1503d745f50f112be3da43c`, [CI #46833910686](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46833910686): Python 3.11/3.13 각각 1,922 full PASS / 1,836 Worker-free Native PASS, 90 modules / 0 ops import / 103 persistence sites / 0 unclassified / 0 stale. 5/5 PR workflows SUCCESS. 병합 main `ba3b12b69c48248d591130414641b4685ff43362`, exact reviewed tree `04c837814229306cfd4c5b15d8cad35dc3ec9f06`. [Postmerge Tests #46834208871](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46834208871) SUCCESS; 나머지 실행의 최종 결과는 [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) 및 exact SHA API에서 재확인한다. Native scan 및 NativeSession은 require_native=True; Legacy portable 검증은 기술 문서 자체를 인증하지 않는다. 외부 신뢰 없이 동시 변조 방지/TOCTOU 전역 해결을 주장하지 않는다.

| 단계 | 상태 및 남은 개발 |
|---|---|
| N-01/02 | 기존 아키텍처 및 Worker 없는 실행/시험 분리 완료 |
| N-03 | 부분 수락: 보고서 검증 강화. 지속 challenge/replay ledger, 인증된 VM/LXC 전송, 실제 신원 바인딩 미완료 |
| N-04/05 | 부분 수락: control 최초 설치/갱신 inventory, 부분 실패 복구, 실제 Native service/cgroup/잠금/롤백 실증 미완료 |
| N-06 | 프로토콜/모의시험 부분 수락: 실제 UID/principal gateway, job/예산/replay/취소, family collector, safe semantic no-progress 및 실제 CI 증거 adapter 미완료 |
| N-07/08/09 | Native 비운영 인수, CI/artifact 분리, 최종 Native Install Kit 미완료 |
| N-10/11/12 | 실제 PVE 및 운영자 승인 필요; 미실행 |

다음 개발: N-03 인증된 challenge/transport와 보고서 descriptor/TOCTOU 검증 → N-04/05 lifecycle 및 disposable OS 안전 시험 → N-06 고정 Gateway/Controller 및 semantic no-progress → N-07/08 → N-09. 소스 전체 전역 감사 완료로 판정하지 않는다. Legacy Worker CI는 계속 보존. 최종 Native Kit 생성 전 운영자 작업을 시작하지 않는다. 실제 환경 검증은 이후 두 세션(읽기 전용 사전점검/신뢰 준비, 별도 승인된 최초 설치 및 인수)으로 통합한다.

`NATIVE_SOURCE_IMPLEMENTATION_COMPLETE=FALSE`; `NATIVE_NON_PRODUCTION_ACCEPTANCE_COMPLETE=FALSE`; `NATIVE_INSTALL_KIT_CREATED=FALSE`; `NATIVE_INSTALL_KIT_VERIFIED=FALSE`; `OPERATOR_TRUST_VERIFIED=FALSE`; `LIVE_PVE_PREFLIGHT_VERIFIED=FALSE`; `PREDEPLOY_P0_COMPLETE=FALSE`; `INSTALLATION_AUTHORIZED=FALSE`; `MINIPC_INSTALLED=FALSE`; `LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE`; `AUTOMATIC_DEPLOYMENT_ENABLED=FALSE`; P0-G RETIRED. 실제 모델 호출 없음.

## 2026-12-02 — Native Root 기본 아키텍처 전환 (운영자 명시 결정, 최우선)

기본 배포는 PVE 호스트의 운영자 승인·서명된 불변 릴리스에서 root로 읽기 전용 수집·결정론적 분석·증거 및 기술 보고서를 생성하는 Native Root 모드로 전환한다. 기존 P0-1~6 진단·개인정보·UNKNOWN·검증 계약과 자율 GitHub 소스 개발/CI/PR은 보존한다. P0-G는 폐기 유지. 외부 protected Worker, 5개 Worker 계정, 이중 Python Rootfs, Worker release/approval 서명 및 Attestor는 기본 설치의 선행조건이 아니다. 기존 코드는 선택적 고급 모드로 보존하되 신규 자동 배포 승인·활성화 없음. Native root 코드 변경은 운영자 별도 검토·정확한 SHA/서명·승인 및 복구 계획 필수; 기존 L0~L2 비특권 Worker 예외를 root에 확장하지 않는다. AI root shell, 임의 명령, host/guest/PBS 설정 변경, 자동 복구·수리 금지 유지. Codex CLI/OAuth/API 키는 PVE root에 설치하지 않는다. 외부 AI는 검증된 최소화 보고서와 고정 검사 ID만 사용한다. 실제 원격 연동·게스트 전송은 EVIDENCE_DEPENDENT. Native Install Kit는 아직 미제작, 기존 Operator Kit v2는 기본 경로에서 대체 예정이며 PVE에서 실행 금지. 이번 전환은 설계 및 첫 의존성 경계 구현; 기존 비운영 Worker PASS는 Native 인수 증거가 아니다. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; AUTOMATIC_DEPLOYMENT=DISABLED. 아래 과거 Worker 전제·요구사항은 Native 기본 경로에 적용되지 않는다. [새 아키텍처 및 로드맵](governance/NATIVE_ROOT_ARCHITECTURE.md).

## 2026-12-02 최종 사전 개발 인수 및 인계 기준 (최우선)

P0-G/#79는 폐기되었다. #80~83 CLOSED/COMPLETED; #84만 운영 환경 및 최초 설치 승인까지 추적한다. PR #120 main `be87c66445b83c9c6d47db0c08d1ae5a53499d77` (exact tree와 동일): [Windows/Linux Kit #46816942628](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816942628), [1,904 tests each #46816942643](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816942643), [실제 격리 전체 시험 #46816942757](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816942757), [actual remote CI + initial signing #46817585221](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46817585221) PASS. PR #121 main `ac424d559521bac26316b8c78f21cbaa62fae429`: [actual service cgroup and bwrap #46817726057](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46817726057) PASS (memory.max=2GiB, pids.max=128, cpu.max=200%, NoNewPrivs, trusted RO, attestor RW). PR #122 adds actual timeout descendant cleanup and PrivateTmp/ProtectHome probes; acceptance only on successful exact head and postmerge main logs. No production service or PVE access.

Final predevelopment handoff = bounded source/synthetic and non-production acceptance of the current exact main, plus a manifest-verified review-only Operator Kit v2. It is not a signed production install authorization. The exact main artifact SHA, manifest hash and CI evidence are recorded in #84 after final CI. Operator sessions use [OPERATOR_KIT_V2_PROCEDURE.md](governance/OPERATOR_KIT_V2_PROCEDURE.md) and [two-session contract](governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md). Actual protected Linux selection, private repository credential/visibility, offline operator Root signature, actual producer/transport, live PVE compatibility and separate installation approval remain evidence-dependent. Full post-bootstrap update uses real local signed fixture CI; do not claim a real remote L0-L2 candidate update or hardware power-loss durability. PREDEPLOY_P0_COMPLETE=FALSE until actual pre-install trust gates; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; AUTOMATIC_DEPLOYMENT=DISABLED. Earlier descriptions of #79 OPEN or absent non-production evidence below are historical.

## 2026-12-02 최신 통합 인수 (우선 적용)

PR #118 P0-G 삭제 main `fef484ac5c07661d87e58358d1b89f4660945d40`, #79 CLOSED/NOT_PLANNED. PR #119 merged `ef53978c71768a82e7c5080c17ec68e5787bd8bd`: actual remote GitHub CI plus actual local fixed tests/rootfs/role signing in one disabled initial baseline acceptance [#46816316780](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816316780), all seven main workflows PASS. PR #120 portable review kit scripts and procedure: see exact PR/main CI for acceptance, not installation approval. Remaining live operator/transport/producer/systemd resource boundaries remain evidence-dependent; no final install-authorized ZIP, no actual installation, no automatic deployment. #84 OPEN. Earlier #79 OPEN references below are historical only.


## 2026-12-02 운영자 최신 결정 — P0-G 폐기 (최우선)

P0-G 및 독립 GitHub 거버넌스 검증 기능은 개발·설치 필수조건에서 삭제한다. Issue #79는 NOT_PLANNED로 종료하며 대체 P0-G 단계는 없다. 단일 계정의 일반 CI/PR/검증된 병합을 유지한다. 기존 Ruleset/CODEOWNERS는 선택적 방어층이며 실제 설정을 해제하거나 우회하지 않는다. P0-1~6만 활성 로드맵으로 유지하며, 실제 실행에 필요한 서명 출처·권한 분리·격리·개인정보·복구 및 최초 설치 승인은 P0-5/6(#84)의 운영 안전 계약이다. 과거 P0-G/#79 요구사항·검증 결과는 당시의 역사적 기록일 뿐이며 현재 차단 조건이 아니다. 실제 설치 및 자동 배포는 여전히 금지한다.


**PR #116 비운영 Linux 인수:** exact head `732bb810e1897543f543b510b908307900dc890a`, [actual bootstrap CI #46814885845](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46814885845) verifies exact Git fixture ref, actual rootfs/digest, complete fixed tests, distinct release UID signing, cross-trust denial, repeat denial, disabled initial baselines. [Tests #46814885904](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46814885904) Python 3.11/3.13 each 1,915 PASS; AST 89/95/0/0. All five PR workflows GREEN; merged `ddf44eb87a2372312180cd5d8db2e2611390f4a1`. Remote CI in initial baseline workflow is a fixture; real observer is separate. Final combined main/CI, actual producer/transport and operator gates remain to be checked. No production execution. 

## 2026-12-02 최신 사전 P0 통합 및 운영자 두 세션 (우선 적용)

PR #109 CI identity v2 signed approval: RED #46798248471, GREEN #46798405798/#46798411479, merge 6b3dce16831f97373038b321f6a2bab038110b32. PR #110 exact-object review kit manifest/PLAN/PREPARE: RED #46798750136, merge b17dcd075afde7a73315179f4bce0391a02de774; main #46799420245 ZIP reverify. PR #111 full fixed suite inside real Bubblewrap both Python versions incl dpkg oracle: #46799709440/#46799715253 PASS, merge 526d82197e7ee4e343973862a7b16b61bded9440. PR #113 APPLY_DISABLED actual nonproduction Linux root staging with five nonlogin roles, two worker keys, separate offline Root public key, no enabled policies: RED #46807518580, GREEN #46807701186/#46807708189, merge 1da1d040507bc8bbf93de3b964ae62343b118d25, main #46807955114 PASS. PR #112 root-private local report handoff and real coordinator local pipeline: RED #46806809705, initial actual signer Git traversal failure #46808049773, fixed fixture-only bare root permission; exact head 562cb6794c8d6c9484f3cdf2c12e56eea24e6596, actual push #46808236495 / PR #46808242643 PASS, merge 60640cf8f51e80a35452270f8f3234ce972c4ac8. Actual local coordinator uses synthetic remote observations only. Latest main/postmerge CI must be queried live. Separate actual remote observation workflow and two-session operator acceptance plan are added for further bounded verification. See [two-session contract](governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md). All historical source/CI evidence preserved. #79/#84 OPEN, PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED, automatic deployment disabled. Do not distribute a final install-authorized kit or request user execution before remaining source and trust gates; review artifact only.

## 2026-12-02 비운영 Linux 인수시험 및 승인 만료 경계 (우선 적용)

PR #108: 승인 영수증이 초기 검증 이후 건강 검사 중 만료되면 실제 활성 포인터 전환까지 허용하던 결함을 RED #46796968330에서 재현 (ACTIVATED != RECOVERED); GREEN push #46797062893 / PR #46797071458, Python 3.11/3.13 each 1,898 PASS; 병합 소스 `ac7e7115f64ed861ed748b5608d0ecc3e9950509`. PR #107: 실제 projected advisory 기능 건강 검사(정상/UNKNOWN/누락/잘림/warning/critical), RED #46795840898 두 실패, GREEN #46795953062 1,900 PASS. 별도 GitHub-hosted Ubuntu 24.04 workflow: rootfs와 UID 권한, Bubblewrap 0.9.0 및 배포판 AppArmor 전용 프로파일, 실제 키 접근 거부·격리·IPC·서명·활성화·기준선 회전·건강 실패 복구를 [push #46796883621](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46796883621) 및 [PR #46796889756](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46796889756)에서 확인. 후속 시험은 실제 중단 저널 및 포인터 복귀까지 포함; 최신 정확한 main과 CI는 실시간 확인. [시험 범위](audits/P0_NON_PRODUCTION_WORKER_RUNTIME.md). GitHub CI fixture는 독립 운영자 환경이 아니며, full fixed suite 격리/실제 원격 CI 승인 결합/전원 장애/운영자 환경/보고서 인계는 별도 미검증. #79/#84 OPEN, PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED, automatic deployment disabled.

## 2026-12-02 PR #105 독립 재감사 결과 (우선 적용)

PR #104 병합 기준 `ae96f92faaf20393fcd7a0cbc93b8ec8bf53359b`에서 기존 CI 1,891 PASS/버전 재확인. [PR #105](https://github.com/mozzibara/PVE-DeepAudit/pull/105)는 정확한 CI attempt 및 Job 소속 검사, 승인 최대 15분 및 미래 발행 거부, Worker 상위 디렉터리 Root 소유 검사 보강. RED 6개 실제 실패; final HEAD `c2679c3484c955eeb7b5c938a1467b13b33dad9e`, push #46794563607 / PR #46794568864 GREEN. 병합 소스 `e480bb57af9659c784f97ef0f780163629e9e3b0`, [main CI #46794788691](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46794788691) Python 3.11/3.13 각 1,897 PASS, 21/21 steps/job, AST 89/95/0/0, 동일 Git Tree. 이후 문서-only main은 실시간 확인. 전체 39파일 독립 재감사 및 실제 Linux 인수는 아직 미완료. [잔여 검증과 환경 선택](audits/P0_DEPLOYMENT_BOUNDARY_REVIEW_2026-12-02.md). #79/#84 OPEN; PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED/BLOCKED, 자동 배포 disabled. 운영자 작업 요청 및 최종 Kit 배포는 실제 비운영 검증 이후로 보류.

## 2026-12-02 후속 통합 개발 (우선 적용)

[독립 Worker 통합 인수 계약](governance/SINGLE_ACCOUNT_RUNTIME_ACCEPTANCE_2026-12-02.md). 이전 PR #103 소스 수락(각 1,870 PASS) 보존. 후속 개발은 독립 시험 실행/고정 rootfs/정확한 Git·CI 확인, Worker release 및 approval의 분리된 UID 서명, 고정 IPC supervisor, 영속 전환·회복·기준선 갱신, projected-only L1 Worker, portable Kit v2를 연결했다. 소스 검증 후보 `c1ccf6f8474de99146f62cdf83839507c86e975b`, CI #46791514867 Python 3.11/3.13 각 1,890 PASS, 21/21, AST 89/95/0. 최신 커밋과 병합 후 CI는 실시간 확인. 실제 rootfs/Bubblewrap/UID/key/transport/서비스/미니PC는 미구축·미검증이다. 자동 배포 정책 예제는 disabled; 기존 GitHub 계정 단독 유지. #79/#84 OPEN. PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED/BLOCKED. 다음 작업은 운영자 독립 검토 및 보호된 Linux 환경의 rootfs/UID/key/초기 서명 준비와 실제 격리 부정 시험이다. 실패한 준비 후보 또는 불명확한 상태는 자동 삭제/반복하지 않고 보존·차단한다.

적용일: 2026-11-17. 기준 버전: v0.5.43.
상위 기준: [최종 구현 목표](PROJECT_CHARTER.md) · [현재 상태](DEVELOPMENT_STATUS.md) · [새 채팅 인계](NEXT_CHAT_HANDOFF.md).

## 2026-12-02 운영자 승인 개정 (우선 적용)

[단일 계정 전환 로드맵 WP1~WP9](governance/SINGLE_ACCOUNT_PREDEPLOY.md)이 기존 P0-G 독립 GitHub 계정/App/Ruleset 필수 요건을 대체한다. 과거 기록은 역사적 기록으로 보존한다. 기존 P0-1~6 소스/합성 수락은 유지하고 새로운 배포 경계만 추가 검증한다. `PREDEPLOY_P0_COMPLETE=FALSE`; 최초 설치 및 자동 배포 금지 유지.

## 고정 실행 순서

**사전 개발 가능한 P0 전부가 SOURCE_READY + SYNTHETIC_VERIFIED가 된 다음에만 미니PC 최초 설치 Phase A를 시작한다.** 실제 게스트 구성, 접근 가능성, 실측 취약점, 저장소 I/O 부하 등은 EVIDENCE_DEPENDENT로 별도 기록한다. 그 정보를 미리 모르기 때문에 모든 도구와 플랫폼을 무조건 구현해서는 안 된다.

| Gate | 순서 | 개발·완료 항목 | 현재(2026-12-01 소스 수락 기준) |
|---|---:|---|---|
| P0-1 | 1 | VM/LXC 발견→게스트별 비특권 데이터 수집→신뢰 가능한 출처·nonce·시간·버전 바인딩→중앙 EvidenceStore | **PR #87 SOURCE_READY·SYNTHETIC_VERIFIED** (오프라인 외부 키/nonce 계약만 구현, LIVE 미검증) |
| P0-2 | 2 | OS 패키지·Python/venv·systemd·Docker/Compose/이미지/볼륨의 안전한 고정 조회 및 GET 전용 프록시, 부분 커버리지 | **PR #88 고정 수집기/GET 클라이언트 SOURCE_READY·SYNTHETIC_VERIFIED**, 실제 GET-only 프록시 강제·운영 검증은 P0-5/EVIDENCE_DEPENDENT |
| P0-3 | 3 | 의존성·프로세스/서비스 관계·배포판별 CVE/OSV/백포트의 근거와 불확실성 판정 | **PR #90 + #92 SOURCE_READY / SYNTHETIC_VERIFIED (지원 문법 내 공식 비교·외부 SHA 고정 공지 주장)**; 미지원 비교·공식 발행자 실인증·실장비 적용은 UNKNOWN/EVIDENCE_DEPENDENT |
| P0-4 | 4 | 전체 구성 및 분야·VM/LXC·서비스별 Markdown/JSON, 정상 항목·위험·UNKNOWN·증거 관계·다이어그램 | **PR #94 SOURCE_READY / SYNTHETIC_VERIFIED** — 운영자 전용 MD/JSON/관계도, HMAC 외부 집계, P0-1~3 UNKNOWN·증거 계약; final PR CI #44038137325 및 main #44038336349 Python 3.11/3.13 각 **1,827 PASS**, AST 86/95 미분류 0. [세부 계약](audits/P0_4_TECHNICAL_REPORT_CONTRACT.md). 실장비 EVIDENCE_DEPENDENT |
| P0-5 | 5 | 서명된 비특권 실행 경계, 브로커·SSH·수집기·전송·개인정보 사전 투영 검증, 실패 시 차단 | PR #96 signed guest→report + PR #98 Docker GET-only 독립 요청 거부/PII 최소화 **SOURCE_READY/SYNTHETIC_VERIFIED (소스 계약)**; Python 3.11/3.13 각 1,848 PASS, main CI #44050320426. 실제 root-owned upstream transport/운영 trust는 EVIDENCE_DEPENDENT/BLOCKED |
| P0-6 | 6 | 모의 다중 게스트 최종 E2E: 인벤토리→수집→출처확인→정규화→진단→보고서→무결성 검사, 전체 CI/보안 부정 테스트 | **SOURCE_READY / SYNTHETIC_VERIFIED (bounded representative E2E)** PR #96/#98/#100/#101: storage/SMART/RAID, PBS denied GET, network/VLAN, signed VM/LXC, Docker/Compose, stopped/unknown, private reports/safe export; main CI #46672469088 Python 3.11/3.13 각 1,852 PASS. [수락 기록](audits/P0_PREDEPLOY_SOURCE_ACCEPTANCE_2026-12-01.md); #84 운영 trust는 OPEN |

P0-1~P0-6은 source/test 독립 작업이 가능하나 선행 계약 의존성을 확인한다. **완료 선언은 각 단계에 대한 테스트·정확성·개인정보·UNKNOWN 의미 보전 증거가 있어야 한다.**

## P0-1 상세 — 게스트별 증거 파이프라인

이미 존재하는 PVE VM/LXC 발견 기능을 재사용한다. **PR #87:** 기존 Collector와 중앙 EvidenceStore에 합성 오프라인 인증된 게스트 메타데이터를 연결하며, 키 배포·실장비 신원 확인·최초 설치는 수행하지 않는다. 상세 참조: [P0-1 증거 계약](audits/P0_1_GUEST_EVIDENCE_CONTRACT.md). 비특권 게스트 수집 결과를 호스트 감사 인벤토리와 결합하는 계약, guest identity binding, 시간/중복/재생/변조 감지, per-run HMAC 매핑, EvidenceStore 사전 투영, AI-safe 요약, 에러/미수집을 구현한다. 임의 pct exec/QGA 셸 권한 확대는 불허한다. 자동 설치가 불가능한 게스트는 NOT_ASSESSED로 남긴다.

**테스트:** VMID 변조, 잘못된 게스트 서명/식별, 중복 패키지, 누락/오래된 데이터, 권한 거부, 비밀값이 포함된 입력, 잘못된 JSON, 과도한 응답량, 중지된 게스트.

## P0-2 상세 — 게스트 내부 읽기 전용 수집기

PR #88은 기존 비특권 `guest_readonly_collector.py`를 확장하고 P0-1 가져오기 경계에서 Docker 네 GET 경로별 UNKNOWN/부분 커버리지를 보전한다([계약](audits/P0_2_GUEST_READONLY_CONTRACT.md)). **프록시 자체의 GET-only 독립 강제·운영자 설치는 미완료**이며 P0-5 선행조건이다. dpkg/RPM/APK 설치 상태·패키지/버전/아키텍처 및 인수 제한, Python 인터프리터·venv/pipx/Conda의 승인된 경로 내 인벤토리, systemd 설치/실행·실패 유닛, Docker GET-only proxy의 이미지/컨테이너/Compose/볼륨/네트워크에 대한 정규화 관찰을 구현한다. Docker root 소켓을 AI에게 노출하지 않는다. package manager 변경·업데이트, 사용자 개인파일 탐색, 프로젝트 코드/설치 스크립트 실행, 서비스 재시작 금지.

**테스트:** OS별 모의 출력, systemd 불일치, symlink·탐색 범위, 제한시간/출력캡, Docker GET 허용 및 POST/DELETE/exec 거부, 중지된 컨테이너, 이미지/볼륨 관계와 개인정보 보호.

## P0-3 상세 — 의미론·취약점 판정

**PR #90 + #92:** 기존 오프라인 `guest_package_assurance.py`의 대체/extra/조건부 의존성 UNKNOWN과 서비스/리스너의 외부 보고 수준, 배포판 ID/릴리스/아키텍처·공지 HMAC에 더해, Debian Policy/RPM EVR/APK 문서의 **지원되는 제한 버전 형식에 대한 정밀 비교**와 사전 외부 고정 SHA-256 공지 `fixed_version` 범위 주장을 추가한다. 지원되지 않는 APK `~hash`, 의심스러운 숫자 구간, 미확인 버전 문법은 **UNKNOWN**. `HMAC`과 파일 digest는 공식 벤더 서명·실제 게스트/패키지 신원 또는 CVE 사실을 증명하지 않는다. [P0-3 상세 계약](audits/P0_3_PACKAGE_ASSURANCE_CONTRACT.md)을 최종 수락 근거로 한다. 실제 배포판 릴리스·백포트·공식 벤더 신뢰 앵커·권한·DB 최신성은 EVIDENCE_DEPENDENT이며, P0-4 보고서에서도 source claim과 VERIFIED를 혼동하지 않는다.

패키지 및 언어 환경별 직접·전이·역의존성, 버전 비교/alternatives·extras, Debian/Ubuntu 백포트 및 다른 배포판 보안 상태, CVE/OSV 출처 시각·검증 수준, 서비스 실행 파일·로드 모듈·선언 의존성의 증거 수준을 구현한다. 미관찰=미사용, upstream 버전 낮음=취약, CVE 데이터 없음=안전 등의 잘못된 판정은 금지한다.

**테스트:** 모의 배포판 보안 공지, 백포트 수정, 동명이 패키지의 다른 환경, 오래된 advisory, 미관찰 패키지, 부정확한 서비스 연결.

## P0-4 상세 — 상세 기술 문서

[구현·개인정보·근거 계약](audits/P0_4_TECHNICAL_REPORT_CONTRACT.md): 기존 portable 호스트 보고서와 게스트 로컬 P0-2 및 P0-3 오프라인 분석을 재사용하는 독립 실행·비특권 사전 문서 생성기. 출처가 확인되지 않은 분야는 UNKNOWN을 유지하며, 실제 소스/설치 검증과 배포는 P0-5/6 후속 작업이다.

전체 구성도, 호스트·각 VM/LXC·주요 서비스별 설정/버전/런타임/네트워크/저장소/백업/의존 관계, 정상 항목, 문제·위험, 권고, 누락 및 증거 ID를 Markdown 및 기계 판독 가능한 JSON으로 작성한다. AI에 보이는 최소화 출력과 운영자 전용 비공개 상세 문서를 **별도로 보호**한다.

**테스트:** 2개 이상 VM/LXC, Docker 및 비도커 서비스, 실패한/미설치 수집기, 장애 네트워크, 권한 불명, JSON 스키마·참조 무결성, 보고서에 민감정보 없음, 실제 값을 추측하지 않음.

## P0-5~6 상세 — 안전한 자율 개발/배포 통합과 오프라인 최종 수락

신규 [signed host+guest→report 오프라인 통합 계약](audits/P0_5_6_SIGNED_OFFLINE_INTEGRATION_CONTRACT.md)은 승인된 외부 키/nonce·기존 소스 투영과 운영자 비공개 문서의 관계를 합성 검증한다. 실제 root-owned 권한 경계, 독립 발행자·GitHub 보호, 운영자 GET-only 프록시 및 실장비 수집 검수까지 완료한 것으로 간주하지 않는다.

고정 root 브로커·SSH 게이트웨이와 비특권 수집기의 권한 분리, 서명 검증, 배포자와 실행자 분리, 승인된 읽기 전용 관찰만 허용하는 스키마·부정 테스트를 구축한다. 서명/임의 명령/호스트 구성 변경/권한 확대 거부, private evidence 사전 투영, 동일 증거의 진단 의미 보전을 확인한다.

**2026-12-01 소스 수락 기록:** 2026-12-01 KST: 기존 Private CI 러너 미할당 장애 후 운영자가 개발 기간에만 Public으로 전환. 정확한 PR #100 HEAD의 push/PR CI가 복구되었고 PR #100 및 합성 통합 검증 PR #101을 main에 병합했다. 최신 검증 소스 `6750ca9b87126806285eb55fd6e5af271a95c261`, [main CI #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088), Python 3.11/3.13 각 **1,852 PASS**, 21/21 steps/job, AST 88 modules/95 persistence sites/0 unclassified. **P0-1~P0-6의 명시된 bounded source/synthetic 계약은 수락**하되 P0-G 독립 관리자 보호 및 설치용 독립 서명/권한·복구 계약 실증은 미완료. 설치 후보는 위 소스 SHA(서명된 설치 승인은 아님); 실제 배포 대상은 최종 승인에서 별도 고정. `PREDEPLOY_P0_COMPLETE=FALSE`, `NOT_INSTALLED/BLOCKED`. [최종 소스 수락 기록](audits/P0_PREDEPLOY_SOURCE_ACCEPTANCE_2026-12-01.md). 아래 과거 PR 기록은 역사적 스냅샷이다.

설치 승인 체크리스트:
- [ ] P0-5/6 운영 안전: 서명·권한·격리·복구 계약 확인 (독립 GitHub 거버넌스 제외)
- [x] P0-1~P0-5 코드·테스트와 개인정보/UNKNOWN 회귀 모두 성공 (명시된 소스 계약, 운영 설치 아님)
- [x] P0-6 합성 대표 E2E가 여러 게스트·서비스·디스크·백업의 보고서를 생성하고 참조 관계를 검증 (PR #96/#98/#100/#101)
- [x] Python 3.11/3.13 CI 및 필요한 소스·정확성·보안 검사가 모두 성공 (검증 소스 6750ca9b)
- [ ] 설치용 정확한 커밋·서명 아티팩트·권한 경계·기존 운영 복구 경로가 문서화
- [x] **실제 장치에서 아직 검증되지 않은 사항을 UNKNOWN/NOT_ASSESSED로 표시** (합성 계약 및 수락 기록)

**이 모든 항목을 충족해야 PREDEPLOY_P0_COMPLETE. 설치 자체는 그 이후 별도 사용자 승인 절차.**

## 실장비 단계 — P0 완료 이후에만 수행

Phase A: 읽기 전용 preflight→운영자 최초 신뢰 기반/전용 계정 설치→서명 릴리스 검증→권한 차단 테스트.
Phase B: 단일 시험 게스트 실제 수집→독립 기준과 비교→완전성/PII 확인.
Phase C: 모든 허용 가능한 VM/LXC 및 PVE 호스트·ZFS·PBS·네트워크·서비스 정밀 감사→실측 필요에 따른 최소 코드 보완.
Phase D: 각 호스트/게스트/서비스 상세 기술 문서→커버리지/UNKNOWN/증거 무결성 독립 검수→완료/제한 판정.

실장비 의존 오류는 발견 이후 개발한다. 오픈소스 저장소 기능 총합, PR 수, 버전 증가, 범용 모니터링·대시보드 제품화를 과잉 개발의 근거로 사용하지 않는다.

## 인계 규칙

새 채팅에서는 AGENTS.md → docs/PROJECT_CHARTER.md → 이 파일 → docs/DEVELOPMENT_STATUS.md → docs/NEXT_CHAT_HANDOFF.md를 읽고 GitHub main의 실제 커밋/PR/CI를 확인한다. **가장 앞선 미완료 P0를 이어서 개발**하고 단순 코드 개발로 실장비 감사 성공을 주장하지 않는다.
