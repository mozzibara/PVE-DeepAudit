# 새 채팅 인계 — PVE DeepAudit 사전 P0 개발 이어서 진행

## 2026-12-03 — Guest Native GAP-01–04 integration (PR #140 candidate)

- GAP-05 PR #139 exact head `c826cb0468cbec5498f92eb2f3d62254c70c92d5`: 8/8 workflows, 12/12 jobs PASS; merged `e29830c2d1df6fb62f52f20d4dc73a8a9a9a33b6` 10/10 exact-main workflows PASS. Ubuntu review kit artifact 15690779570: actual outer/inner ZIP, manifest and 115/115 files (size, SHA-256, Git blob) independently verified; manifest `034d36c4867ac7a151e9303edf1f0e0141c5af4ab12e8a4686ce4526df8aa3f3`. Actual PBS version, TLS, ACL and live metadata acceptance remain EVIDENCE_DEPENDENT.
- GAP-01–04 ACCEPT_PREDEVELOP, #140. RED `d92e53e24166568e189929fdbd0cb448b0db7827` CI 47049737081 reproduced missing fixed policy and outcome API. Initial GREEN candidate `b3b3216098e9457631493db23bc3b7e9736bc118` passed Python and Worker-free but actual Native runtime failed scoped receipt verification: discovered rows no longer equal attempted count. Fix `de41faea125726f0caf02bd9838bcec0968c0314`, actual Native runtime CI 47050327356 PASS (actual root-owned policy forwarded via nonroot mTLS, signed child, full/scoped, PBS and safe result). Legacy receipt verification retained.
- `ff14004a05ad6db436506ae4d0a0391b15a25499`: 8/8 workflows PASS, Python 3.11/3.13 1975 tests each PASS, actual 14 discovered/12 attempted/9 verified synthetic complete Native scan with projected receipt, technical digest, Safe Bundle and tamper denial; concurrent 12 challenges issued/12 consumed/12 duplicate attempts rejected. Real transport exercised separately on disposable loopback with a synthetic guest, not 12 live devices.
- GAP-02 additional RED `0b562ec501195224a553c6005c9613ed951320d9` CI 47050925549: structurally valid >10000 combined package rows accepted despite downstream cap; 12 × 4000 package reports exceeded writer/reader capacity. Actual local original system.json 33,026,182 bytes (12 × 595,670-byte envelopes, independent baseline fixture). Fix `44d1a4bef0fbc91a1197dcc0ebb09a8b429475d5`: both Python versions 1978 tests PASS (47051070280), including 48,000 total package records preserved in individual documents and indexed system overview; persistence AST 91 modules, 125/125 sites, 0 unclassified/stale. Native Worker-free and actual Native runtime PASS. Existing 10,000 aggregate package analysis limit now enforced in collector and importer; source rows clipped only with explicit partial status. Technical write preflight uses 20 MB per file, 126 MB component total (reserves 2 MB receipt within 128 MB verification cap); old embedded format retained if it fits, compact JSON then indexed guest/service detail fallback, exact references verified. Oversize beyond supported bounds fails closed, no claim all theoretical maximum envelopes can be represented.
- Final candidate extends explicit deadline/byte-cap tests, mixed guest metadata over actual loopback mTLS and document-index negative test. Verify final exact PR head and postmerge main independently. No host operations, production keys, deployment or version bump. Installed v0.5.45 remains prior operator-verified; P0-G RETIRED; #84 OPEN. GAP-06–08, reproducible required P1 items, actual guest/PBS enrollment/access and final integration acceptance remain open. Use existing signer keys and one later reviewed update; no real deployment from CI.

## 2026-12-03 — Guest/PBS Native integration continuation (PR #138 merged; #139 candidate at time of writing)

- Exact v0.5.46 starting baseline `52b51123e90f2e9fdb149a138c6fbd1524efce78`: 10/10 main workflows PASS. Both review-only Native kit artifacts (15688693583 / 15690156114) downloaded; outer/inner ZIP and manifest SHA-256 checked; 115/115 size, SHA-256 and Git blob checks for each. Shared manifest `5da40c6d3f1efdfeaaaff64389012397bdfaf308b0efc98f28bc509dcac8551a`.
- GAP-02 ACCEPT_PREDEVELOP: PR #138 RED `f95c5547a4c0c98ae35a6770903e099af336c6d3` (CI run 47046219231; actual 150000-byte synthetic subprocess stdout truncated); exact GREEN `12a7bc4a3c130b0738369a5f7736737f549abe78` 8/8 workflows, 12/12 jobs PASS. Merged `2e24d11979518d8f3c618673287d0319da7a5b22` 10/10 exact-main workflow PASS; tree `3af82e6e161d93204126af2b94c043b7cef213c5`. Existing exact nonroot guest command set now gets independent 4 MB stdout ceiling; unchanged default host, broker, stderr, persistence limits and existing v0.5.46 special host probes. Local synthetic 4000-package capture → parser → HMAC seal/verify → private technical report passed (657442-byte envelope). Full maximum mixed-source envelope, TLS batch/manifest/Safe Bundle acceptance remains open; no live guest proof.
- GAP-05 ACCEPT_PREDEVELOP: PR #139 RED `12cabdfcc8214de7c2250781f911bc14c6233c4d`; candidate fixes explicit v2 operator policy, 1–8 distinct metadata selectors, strict namespace children bool, existing v1 and GET allowlist retained, full/scoped forwarding, caller overrides denied. Local profile/propagation/denial tests PASS. Initial candidate AST audit failed 126 vs reviewed 125 due new dynamic getattr; replaced with static named selectors (no audit baseline relaxation). Exact-head full CI and merged main must be queried independently; this is not a source-acceptance assertion.
- Actual installed version remains previously operator-verified v0.5.45. New release number not assigned; no actual PVE/guest/PBS connection, deployment, keys, ACL, service, backup, restore or model operations. Keep #84 OPEN and automatic deployment disabled. Source milestones and real operating evidence remain distinct.

Active work: GAP-01 fixed root-controlled guest collection scope; GAP-03 per-guest failure/untested states; GAP-04 bounded fair scheduling; GAP-06–08 integrated read-only preflight, enrollment/trust planning and exact approval ledger; GAP-02 combined-size acceptance; GAP-05 live/version/ACL validation and integrated acceptance. P1/GAP-09–19 only reproducible charter-critical gaps, P2/GAP-20–22 defer until real observation. Use existing signed v0.5.45, existing operator signing keys and separate guest/PBS trust; one reviewed next release/update instead of repeated installs. See [Issue #84 evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7369372007). Do not reinterpret old NOT_INSTALLED snapshots as current.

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

## 2026-12-02 단일 계정 전환 — 우선 적용

운영자 승인으로 #79의 독립 GitHub 계정/App/Ruleset 필수조건을 독립 배포 통제로 대체한다. [WP1~WP9 및 정확한 게이트](governance/SINGLE_ACCOUNT_PREDEPLOY.md). 기존 2026-12-01 소스/합성 수락 및 역사적 이력은 유지한다. 신규 소스 후보의 Git 객체 검증·세 서명 신뢰 분리·보호된 승인 발행 계약·건강/복구 helper의 합성 테스트가 통과했다. PR #103 source candidate `b2c38f219ddc3dd949070c2c49c50d95269e55f1`: push #46787545628 and PR #46787552459 GREEN, Python 3.11/3.13 each 1,870 PASS, each 21 steps, persistence unclassified/stale 0. RED #46785976402 (trust/classification), #46786538463 (missing exact-object planner), #46786999344 (health-gated activation). Actual deployment remains disabled. 독립 시험 실행자, Worker release 발행, 실제 OS 격리, durable crash recovery, 운영자 통합 초기화 및 설치 후보 서명은 미완료. #79/#84 OPEN, PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED/BLOCKED. 과거 문서의 독립 GitHub 보호 필수/다음 작업 문구는 역사적 기록으로만 읽는다.

이 문서는 AI가 새 채팅에서 이전 작업을 추측하지 않고, GitHub 소스를 직접 읽어 현재 개발 단계를 복원하기 위한 안내다.

## 프로젝트와 안전 목표

- GitHub 저장소: https://github.com/mozzibara/PVE-DeepAudit (개발 기간 임시 Public; 운영자만 Private 복귀)
- 기준 버전: v0.5.43 / 최신 검증 소스 main `6750ca9b87126806285eb55fd6e5af271a95c261`, [postmerge #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088) Python 3.11/3.13 각 1,852 PASS, AST 88/95/0. P0-1~6 bounded source/synthetic 계약 수락; #79/#84 OPEN/BLOCKED; 최신 main 실시간 확인.
- 최종 구현 목표: [PROJECT_CHARTER.md](PROJECT_CHARTER.md)
- **첫 미니PC 설치 전 사전 P0 완성**: [ROADMAP_PREDEPLOY_P0.md](ROADMAP_PREDEPLOY_P0.md)
- 현재 상태: [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md)
- AI 개발·보안 권한: [../AGENTS.md](../AGENTS.md)
- 운영자 인수: [governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md](governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md)

**최종 목표:** PVE 전체, 모든 발견된 VM/LXC, 그 안의 OS 패키지/Python/venv/Docker/systemd/서비스·DB·스토리지/네트워크/백업에 대한 가능한 범위의 읽기 전용 정밀 감사와 상세 기술 Markdown/JSON 보고서. 감사 기능 개발은 실제 목적을 달성하기 위한 보조 수단. Proxmox 운영 상태 자동 변경 금지.

## 최우선 인계 (2026-12-01)

2026-12-01 KST: 기존 Private CI 러너 미할당 장애 후 운영자가 개발 기간에만 Public으로 전환. 정확한 PR #100 HEAD의 push/PR CI가 복구되었고 PR #100 및 합성 통합 검증 PR #101을 main에 병합했다. 최신 검증 소스 `6750ca9b87126806285eb55fd6e5af271a95c261`, [main CI #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088), Python 3.11/3.13 각 **1,852 PASS**, 21/21 steps/job, AST 88 modules/95 persistence sites/0 unclassified. **P0-1~P0-6의 명시된 bounded source/synthetic 계약은 수락**하되 P0-G 독립 관리자 보호 및 설치용 독립 서명/권한·복구 계약 실증은 미완료. 설치 후보는 위 소스 SHA(서명된 설치 승인은 아님); 실제 배포 대상은 최종 승인에서 별도 고정. `PREDEPLOY_P0_COMPLETE=FALSE`, `NOT_INSTALLED/BLOCKED`. [최종 소스 수락 기록](audits/P0_PREDEPLOY_SOURCE_ACCEPTANCE_2026-12-01.md). 아래 과거 PR 기록은 역사적 스냅샷이다.

- 더 이상 GitHub CI 대체기를 개발하거나 기존 RED/GREEN를 재현할 필요 없음. 검증된 공백 없이 신규 기능/버전 개발 금지. #79 운영자 독립 관리 보호와 #84 설치 후보 독립 서명/권한·복구 증거가 다음 단계. 실제 PVE 설치/실행 및 공개 설정 변경은 별도 운영자 승인 전 금지.
- 후속 기록은 현재 main의 최신 CI와 [수락 기록](audits/P0_PREDEPLOY_SOURCE_ACCEPTANCE_2026-12-01.md)을 기준으로 확인. 아래 각 PR의 과거 '다음'은 당시 기록이다.

## 새 채팅 첫 순서 (반드시 실제 GitHub 확인)

1. GitHub main 최신 SHA/버전/최근 PR/CI를 확인한다. 이전 답변·문서의 시각은 스냅샷일 뿐이다.
2. AGENTS.md, docs/PROJECT_CHARTER.md, docs/ROADMAP_PREDEPLOY_P0.md, docs/DEVELOPMENT_STATUS.md와 이 문서를 **실제 소스에서 열어 읽는다**.
3. P0-1 #80, P0-2 #81, P0-3 #82, P0-4 #83, P0-5/6 #84를 확인한다. #79는 폐기됨.
4. 기존 GitHub 보호는 선택 사항이며 재구축하지 않는다. P0-5/6 실행 안전과 실제 설치 승인만 확인한다.
5. *가장 앞선 미완료 source P0*부터 RED 테스트→최소 구현→부정 보안/PII/UNKNOWN 테스트→전체 Python 3.11/3.13 CI→PR→main 병합→병합 후 CI 확인으로 진행한다.
6. 코드/검증 결과를 관련 이슈와 DEVELOPMENT_STATUS.md에 반영하여 재시작 가능성을 유지한다.
7. **P0-1~P0-6 사전 검증, P0-5/6 실행 안전 및 별도 최초 설치 승인 전에는 미니PC 최초 설치를 실행하지 않는다.**

## 역사적 기록: 폐기된 P0-G 거버넌스

PR #85 main 병합 완료. Python 3.11/3.13 각각 1,739 PASS; 신규 독립 검증기 부정 테스트 12개 포함. post-merge CI 별도 확인 필요.

구현:
- .github/CODEOWNERS에서 운영자 소유 보호 파일 지정.
- tools/verify_project_governance.py에서 operator-owned 보호 파일 변경·독립 헌장 SHA-256 위반 감지. tests/test_independent_governance.py에 실제 임시 Git 저장소 기반 정상·거부 테스트.
- docs/governance/trusted-governance-policy.example.json: 헌장 SHA-256 9ce6d67db4882facd926b74b3884aa1b5a70998d8e222e51fdada64f3e0dc7d3, 기준 커밋 9e5d5e5a2d505c758fe03422e68e10d3afc7c2b3.
- docs/governance/OPERATOR_SETUP.md: 외부 검증기 설치, GitHub Ruleset/브랜치 보호, 독립 계정·GitHub App 분리.
- 사전 P0 로드맵·상태/인계 문서.

**별도 미완료 (P0-G #79):** GitHub 관리자 API에 쓰기 권한이 없어 Ruleset 적용과 실제 독립 GitHub App/외부 상태 검증이 필요. GitHub Rulesets GET 결과 []이며 branch protection GET은 403. 작성자가 현재 저장소 소유자 인증으로 작업 중이므로 운영자와 AI 계정 분리가 아직 없다. 이 작업은 코드 소스 GREEN만으로 보호 완료가 아니다.

## 최신 source 구현: P0-1 (#80, PR #87)

v0.5.43 게스트 수집기는 **개별 게스트 내부 전용**이다. PR #87에서 기존 Collector VM/LXC 인벤토리와 외부 제공 게스트 증거의 **오프라인 서명/HMAC·nonce·시간·버전·신원 바인딩** 및 중앙 EvidenceStore 개인정보 투영 계약을 구현했다. 실제 게스트 접속·키 배포·자동 설치 및 독립적인 현장 출처 증명은 여전히 미수행이다.

**필수 검증:** 2개 이상의 합성 VM/LXC, 중지된 게스트, 접속 불가, 위조 VMID, 과거 기록, 잘못된 JSON/해시, 공격적 경로/원본 명령 출력의 영속 저장 시도, 원본/AI-facing 분리, HMAC 증거 참조, 정상/미수집 상태 의미 회귀. 기존 DataStore/프로젝터/기존 커맨드 허용목록을 먼저 재사용한다. 새 root 권한, 일반 guest exec, Docker root 소켓, 실장비 변경 없이 synthetic test로 입증.

PR #87은 main `20b60ab2`로 병합했고 병합 후 [CI #44027123043](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44027123043) Python 3.11/3.13 각 1,760 PASS를 확인했다. PR #88도 main `a43dd024`로 병합, [CI #44028952991](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44028952991) Python 3.11/3.13 각 **1,778 PASS** 확인 완료. 다음 P0-3(#82) → P0-4(#83) → P0-5/6(#84) 순서로 진행한다. P0-G #79의 관리자 보호 설치는 별도 BLOCKED_OPERATOR_SETUP으로 유지한다. P0-1 자세한 경계는 [guest evidence 계약](audits/P0_1_GUEST_EVIDENCE_CONTRACT.md)에 기록했다. 실장비 결과가 필요한 항목은 DEFER_UNPROVEN으로 표시하되 사전 P0 계약의 검증과 분리한다.

## P0-2 변경 상태 — PR #88

- 기존 게스트 로컬 수집기 범위 내 RPM/dpkg/APK, 승인된 venv/pipx/Conda, service/timer, Docker 이미지·컨테이너·볼륨·네트워크/Compose의 **고정 GET**과 UNKNOWN/PII 계약을 합성 확장했다. [상세 계약](audits/P0_2_GUEST_READONLY_CONTRACT.md).
- 외부 운영자 제공 Docker 프록시의 실제 root-owned 정책, GET-only 자체 강제·POST/DELETE/exec 부정 검증, 실제 미니PC/게스트 수집은 **미연결·NOT_ASSESSED**다. 이는 P0-5 운영 신뢰경계 조건으로 반드시 검증하고, 자동 설치는 금지한다.
- **PR #88 병합 및 사후 CI #44028952991 GREEN 확인 완료.** 다음 미완료 소스 단계는 Issue #82(P0-3): 패키지 직접·전이·역의존성, 실사용 판정의 관측 근거, 배포판별 CVE/OSV/백포트 의미론을 **실측 없이 단정하지 않는** 합성 테스트부터 시작한다. P0-G #79는 독립 관리 보호 미활성 상태다.

## P0-3 변경 상태 — PR #90 병합, 남은 소스 검증은 Issue #82에서 추적

- 오프라인 `guest_package_assurance.py`에서 대체/optional/marker 의존성 UNKNOWN, `reported-runtime-use`/listener의 출처 주장 수준, 배포판·릴리스·아키텍처·정확한 OS 패키지 버전 한정 HMAC 인증 공지 *claim*을 도입했다. [상세 계약](audits/P0_3_PACKAGE_ASSURANCE_CONTRACT.md).
- RED 커밋 `4cce077`/Actions #44030993990. **두 번째 RED**는 P0-2 실제 메타데이터와 P0-3 스키마의 부조화(`direct_install="unknown"`, Conda 미허용): `d96c9b1`/Actions #44031605940. 순수 비공개 `build_guest_package_input()` 어댑터가 P0-1 구조/시간 검증을 재사용하며 `direct="unknown"`, `inventory_complete=False`, 서비스-패키지 사용 UNKNOWN을 유지한다. 코드·합성 테스트 `f8c4e132`/Actions [#44031253812](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44031253812): Python 3.11/3.13 **1,794 PASS**. 최종 PR HEAD/병합 후 main은 다음 채팅에서 반드시 재검증할 것.
- 인증 키와 issuer는 **운영자가 별도로 신뢰를 설정하는 외부 계약**이다. HMAC/자체 생성 test fixture로 실제 벤더 공지나 게스트 신원·패키지 취약/백포트 여부가 독립 검증되지는 않는다. PR #92 이전에는 정확한 설치 버전 일치만 판정했고, **PR #92 이후 Debian/RPM/APK에서 공식 문서로 검증 가능한 제한 문법의 버전 범위 + 외부 SHA 핀의 source claim**도 지원한다. unsupported 비교는 UNKNOWN이며 실제 공식 issuer, 게스트 릴리스, 서비스 소유·노출은 EVIDENCE_DEPENDENT.
- **P0-3 PR #90 HEAD `e9af5fa` → main squash `9cc171e3` 병합 완료**, [postmerge CI #44031948625](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44031948625) Python 3.11/3.13 **1,798 PASS**. **후속 PR #92:** Debian/RPM/APK 공식 문법의 지원 제한 비교(-1/0/+1/None)와 외부 공급자 원본 SHA-256 사전 핀 검증을 구현. CI 격리 러너만 실제 `dpkg --compare-versions` 비교 오라클을 실행하며 실제 PVE/게스트 명령은 없음. 보안 공지는 반드시 `authenticated-vendor-claim-*`이고 실제 취약 여부는 UNKNOWN, 미지원 APK 특수 형식은 UNKNOWN. [상세](audits/P0_3_PACKAGE_ASSURANCE_CONTRACT.md). **PR #92 HEAD `8cdededb6f2e8cde56c4a21edb12dc830f251923` CI #44034089948 GREEN → main squash `87fb469a2bdfb3fb197bf8ca684d280857c88554` 병합 → postmerge CI #44034250672 GREEN(각 1,814 PASS). P0-3 합성 source 게이트 `SOURCE_READY / SYNTHETIC_VERIFIED` 수락.** P0-4 #83은 후속 PR #94에서 SOURCE_READY / SYNTHETIC_VERIFIED 완료; 다음 미완료 소스 단계는 P0-5/6 #84 운영 통합·최종 합성 E2E이다. 공식 벤더 신뢰/실장비 백포트 검증은 EVIDENCE_DEPENDENT, P0-5/6 #84 운영 신뢰·최종 E2E는 미완료.
- P0-G #79 독립 Ruleset 미적용. 미니PC 최초 설치 **BLOCKED** 유지.

## P0-4 개발 인계 — Issue #83

- 사전 기준선 main `b733cc852fbc99cef64841c91e0a6908a8f1cb31`, Rulesets `[]`, main 보호 `false`. 소스 목표 ACCEPT_PREDEVELOP.
- RED `f85e954aae73d4b54d0f2a9156ca5bd7df452592` / [CI #44036767949](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44036767949), 최초 GREEN `f2f57b167b3f3a3dc3421dab89cf0b7112d918b7` / [CI #44037446270](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44037446270). **최종 PR #94 HEAD `a4d5f0fbc3b4d2176a45e3212e8303c918978ad9` [push #44038091589](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44038091589), [PR #44038137325](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44038137325) GREEN, main squash `74a241fe7ed257953fb2301d92fa5b9b391144ed` [post-merge #44038336349](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44038336349) GREEN**. Python 3.11/3.13 각 **1,827 PASS**, AST **86 모듈/95 사이트/미분류 0**, P0-4 **SOURCE_READY / SYNTHETIC_VERIFIED**. 실제 PVE/게스트는 NOT_ASSESSED.
- `technical_reports.py`의 `build_technical_bundle`, `render_technical_markdown`, `write_technical_bundle`가 기존 `portable_persistence.project_report`, P0-1 `_summarize`, P0-2 guest payload, P0-3 offline package analyzer를 사용한다. PDF/UI/상주 에이전트나 특권 명령 없이 시스템/호스트/게스트/서비스 JSON+MD와 Mermaid, 운영자 비공개 0700/0600, 외부 `external_summary`만 제공한다.
- [계약 및 한계](audits/P0_4_TECHNICAL_REPORT_CONTRACT.md): 설치≠실사용, reported-running≠패키지 독립 검증, CVE 주장≠실측 취약, 버전 비교 지원 밖 UNKNOWN, 리스너≠외부 노출, 백업≠복원. 미수집 영역은 NULL/UNKNOWN. 원본 stdout/stderr, 개인 파일, 임의 비밀/키를 자동 저장하지 않는다.
- 사전 P0-4가 SOURCE_READY / SYNTHETIC_VERIFIED이면 다음 **P0-5/6 Issue #84**: 운영자 서명/실행자 경계와 모의 전체 호스트→VM/LXC→게스트→분석→기술 문서→무결성 차단 E2E 검증으로 인계한다. **P0-G #79는 독립 Ruleset/외부 검사/분리 계정 실제 적용 미완료**이며 최초 miniPC 설치를 금지한다.

## P0-5/6 오프라인 통합 진행 (Issue #84)

- 기준선 main `7498c0cfa3f6e787884a4fa005e3bd23f019697f`, #79 Rulesets `[]` / main 보호 `false`; 최초 miniPC 설치 차단.
- 새 소스 `predeploy_integration.py`는 현재 Collector/Run의 호스트 manifest·파일 SHA256과 서명된 P0-1 게스트 payload를 교차검증한 후에만 P0-4 private 기술 문서로 전달한다. 실행별 HMAC key 공유, 중복 kind+VMID·장애/중지·미수집/위조·UNKNOWN 보전. 호스트 명령, 새 root, 임의 SSH, Docker root 소켓, 설치 실행 없음.
- RED `14a5f74ca13902bd41d6312e26fa33ddeb6f97df`, [CI #44042165531](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44042165531). **최종 소스 PR #96 HEAD `54970032bb4363f2033c7ef55386aa2d8b7d4448` [push CI #44043559163](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043559163) / [PR CI #44043640615](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043640615) GREEN; main squash `d589eaf5e377439cb6dfcf6eb683321695f188e9`, [postmerge #44043854728](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043854728) GREEN**. Python 3.11/3.13 각 1,837 PASS, AST 87/95 미분류 0. `Collector.scan` 합성 E2E와 `internal_evidence` orphan 참조 거부 회귀 포함.
- 자세한 범위/미확인: [P0-5/6 offline trust+E2E 계약](audits/P0_5_6_SIGNED_OFFLINE_INTEGRATION_CONTRACT.md). 독립 Docker GET-only 프록시, 발행자/서명키/nonce, root-owned broker/SSHD/worker 운영은 EVIDENCE_DEPENDENT; P0-G #79 BLOCKED_OPERATOR_SETUP. source-green ≠ `PREDEPLOY_P0_COMPLETE`.
- 다음 최우선: Issue #84의 **P0-5 독립 GET-only Docker 프록시 자체 거부 계약**, 운영자 서명/SSH/worker 신뢰 경계 EVIDENCE_DEPENDENT 분리, 저장소·네트워크·백업 관계를 포함하는 P0-6 최종 대표 합성 E2E 공백 확인. P0-G #79 보호 실제 활성화는 운영자 별도 실행. 최초 미니PC 설치와 PVE/VM/LXC/스토리지 변경 금지.

## P0-5 Docker proxy guard 추가 개발 (Issue #84, PR #98)

- RED `d75be49908d93b6a9d3a44cf1c3ead7a81bfa4c1`, [Actions #44049317453](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44049317453) 미구현 실패. 신규 `docker_proxy_guard.py`는 독립 GET 네 경로 외 POST/DELETE/exec/inspect 등 전체 HTTP 요청 거부, SO_PEERCRED 비root UID 검증, Docker raw 응답의 PII 제거·정확한 기존 수집기용 Docker JSON 투영, bounded 503/403 응답. **운영 upstream Docker root 소켓 연결·리스너 생성·root 권한·실배포 기능은 구현하지 않음**.
- P0-6 부분 확대: 신뢰된 4 GET의 최소 데이터→`docker_inventory`→P0-1 signed VM→`assemble_signed_reports`→P0-4 private MD/JSON/서비스/볼륨/네트워크→`verify_run` 및 `export_safe_bundle` 합성 확인. 중단된 컨테이너 요청은 `UNKNOWN`을 유지.
- **최종 소스 PR [#98](https://github.com/mozzibara/PVE-DeepAudit/pull/98) HEAD `be13503a92bc11bb6379eb18842d123d8a273268`**, [push CI #44050161260](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050161260) + [PR CI #44050170155](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050170155) Python 3.11·3.13 각 1,848 PASS, AST 88/95 unclassified 0. Squash main `de0a4d01866709e1bbbaf9e0ff191abd83d15373`, [postmerge CI #44050320426](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050320426) 성공. [기술 계약](audits/P0_5_DOCKER_PROXY_GUARD_CONTRACT.md).
- 다음: P0-6 저장소/SMART/RAID/PBS/백업 종합 합성 E2E의 검증 가능한 누락부터 최소 RED→GREEN. 운영 root-owned Docker GET-only backend·separate trust/worker sandbox·실제 SSH/UID/키/nonce 검증은 **EVIDENCE_DEPENDENT / BLOCKED_BY_POLICY**, AI가 자동 권한 설치를 시도하지 않는다.
- P0-G #79 GitHub Rulesets `[]`/main `protected=false` **BLOCKED_OPERATOR_SETUP** 계속 유지, 미니PC 설치 **NOT_INSTALLED/BLOCKED**, `PREDEPLOY_P0_COMPLETE` 선언 금지.

## 신규 기능 제안 시 과잉 개발 방지

변경 전에 (1) 헌장상 감사 대상, (2) 최종 기술 보고서 기여 필드, (3) 재현 가능한 실제 누락 또는 명시 P0 계약, (4) 기존 코드 재사용 가능성, (5) 최소 권한과 PII/UNKNOWN 보전, (6) RED/전체 회귀/실장비 게이트, (7) 중단 조건을 명시한다. 목표 관련성이 없거나 단순 외부 저장소 기능 추가이면 REJECT_OUT_OF_SCOPE.

실장비 실행 기록이 존재하지 않는 동안 절대 실제 게스트 수집 성공·완전한 보안 진단·자동 배포 가동을 주장하지 않는다.
