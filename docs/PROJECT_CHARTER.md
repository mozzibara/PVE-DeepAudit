## 2026-12-13 — current UC-R2 v0.5.53 freeze reference (candidate)

STEP10 COMPLETE_UC_R2_OFFLINE; STEP11 COMPLETE_UC_R2_LIVE; A05 APPROVED; STEP12 NOT_COMPLETED pending separate F12-03 approval, F12-04 merge and F12-05 independent stored-state review. R34 five bounded actual corrections verified; actual PARTIAL / exit 1; full_inventory_verified=false; Production HOLD; Auto Deploy DISABLED. Current product commit 1ff0695db48bdb11b8c830d431eeb8c5f72829af and installed release v0.5.53-1ff0695db48b are distinct from document HEAD. See [current freeze record](governance/UNIVERSAL_LOCAL_STEP12_FINAL_FREEZE_2026-12-13.md), [live acceptance](governance/UNIVERSAL_LOCAL_STEP11_LIVE_ACCEPTANCE_2026-12-13.md), [operator manual](governance/PERSONAL_LOCAL_OPERATOR_MANUAL_V053.md), [operator command defaults](governance/OPERATOR_LOCAL_COMMAND_DEFAULTS_2026-12-13.md), and [current residual overlay](governance/UNIVERSAL_LOCAL_UC_R2_RESIDUAL_2026-12-13.csv). All text below is preserved historical material where it describes earlier pending/unauthorized states; no new live action or Main merge authorized by this candidate.

# 2026-12-08 — Universal Local audit direction (operator-approved)

**Current governing policy:** [UC-2026-12-08](governance/UNIVERSAL_LOCAL_CHARTER_2026-12-08.md) and [migration register](governance/UNIVERSAL_LOCAL_MIGRATION_2026-12-08.md). Host-native root, fixed read-only probes, one operator launch, immediate private raw persistence, separate Safe Bundle; service-specific authentication/commands deferred. This supersedes conflicting historical active scope/approval/privacy gates ONLY for the future local mode. Existing legacy contracts, installed v0.5.51, consumed records, prior evidence, read-only/no mutation, source integrity and CI remain preserved. Source/design work permitted; actual PVE audit/deploy/sign/credential changes not authorized. Automatic deployment DISABLED, production HOLD. STEP 00 scope approved; STEP 01 file inventory/disposition complete, semantic review incomplete. No implementation or live acceptance claimed. The remainder of this file is historical and must not override UC for new local mode.

---

# PVE DeepAudit — 최종 구현 목표 및 자율 개발 범위 계약

## 2026-12-07 — DIRECT_ADMIN local audit default (explicit operator decision)

ACCEPT_OBSERVED_GAP under Charter §2(1–3,5), §3, §5: the actual v0.5.49 integrated audit stopped after the first LXC kernel operation (execution-uncertain; 7/268 administrator calls; verified partial report); the same fixed command returned zero in a separately authorized standalone root-shell observation. Exact underlying failure remains UNKNOWN. Static installed-version comparison identified potential LXC attach/cgroup and syscall-isolation conflicts, not proof of the historical failing syscall. The operator explicitly accepts reduced OS containment for their personal single-node read-only deep inventory.

Only two v0.5.50 runtime changes are authorized: (1) operator-local Native install/resume and audit-update default to DIRECT_ADMIN, with explicit --execution-mode SANDBOXED retaining the prior isolation properties; the fixed transient systemd service still enforces the existing time/resource limits, with no automatic mode fallback. DIRECT_ADMIN deliberately omits filesystem/cgroup/syscall sandbox restrictions; command allowlists and no configuration mutation remain mandatory, but the OS no longer enforces read-only isolation for the audit. Remote connected Native sessions, nonroot guest services and Worker/broker containment are unchanged. (2) continue independent guarded targets only for a proven safe failure, including exact Popen ENOENT/EACCES before successful wrapper exec and the existing explicitly completed QGA nonzero result. A nonzero LXC wrapper exit, timeout, truncation, malformed result, or uncertain guest termination remains STOPPED; a service cgroup cannot prove termination of a process moved by LXC. No raw stderr retention; failure stays UNKNOWN/incomplete. Existing successful-receipt criteria, signatures, immutable Control/Release verification, fixed operation registry, capacity, privacy, evidence hashes, and exclusive ledgers remain unchanged. No retries, rollback, arbitrary root/AI shell, or new command authority.

Preserve v0.5.49, WRAPPERS-R3, recovery adapter and consumed reservation/Claim and all partial report evidence without replay, refund, or restoration. Source/CI work only. A future v0.5.50 audit needs a new reviewed commit, exact CI/Kits, separate signed update and fresh commit-specific approval/reservation. No actual PVE action, signing, deployment, or full audit approval in this amendment. Freeze further speculative development after these two changes; actual host/guest/PBS and technical-document acceptance remain evidence-dependent.


## 2026-12-04 — RO-2026-12-04 범용 관리자 읽기 전용 수집 (최신 운영자 명시 승인)

[관리자 읽기 전용 계약](governance/ADMIN_READONLY_COLLECTION_2026-12-04.md)은 기존 Scope Lock의 제한적 개정이다. 실제 감사에 필요한 고정 관리자 조회와 기존 인증 경로를 환경 독립적으로 개발할 수 있다. 기존 최소권한 원칙은 임의 권한 확대 금지가 아니라 검토된 조회별 최소 범위 및 안전성 통제로 적용한다. §5의 신규 root 명령/guest privilege 차단은 이 계약에 정확히 부합하는 고정 읽기 전용 경로에만 예외가 적용되며, 임의 exec/AI root shell, 변경, 신규 계정·ACL·자격증명, 무제한 실행, 기밀 수집, 자동 배포·복구는 계속 금지한다. 실제 배포/새 통합 감사는 별도 정확한 승인과 독립 서명 필요. 기존 비특권 인증·개인정보·신뢰 계약 유지. 이전 목표와 기록은 보존한다.


## 2026-12-04 — 감사 중심 최종 범위 동결 (운영자 명시 요청, 최신 우선순위)

[감사 중심 Scope Lock 및 전체 후보 분류](governance/AUDIT_SCOPE_LOCK_2026-12-04.md)가 현재 개발 순서·필수/보류/폐기 및 종료 기준의 정본이다. §1–7의 최종 감사 목적과 안전 경계는 유지한다. 12-03의 범용화 요구는 단일 노드의 최소 설치·등록·증분 등록·해제·업데이트·재설치로 한정한다. 범용 정책/소스/신뢰 앵커 마이그레이션 엔진, 재귀 복구, 선택적 Legacy Worker 확대는 사전 개발 필수조건이 아니다. 기존 정책·신뢰·원장·감사 기록은 보존하고 불명확한 변경은 BLOCKED로 정지한다. 필수 소스/비운영 증거의 기존 CI/Kit 계약은 변경하지 않는다. SL-01~03 이후 신규 사전 개발을 종료하고 별도 승인된 실제 감사(SL-04~07)로 전환한다. 실제 권한·배포·키·등록·서비스·ACL 변경 승인은 포함하지 않는다. 이전 절의 미완료/우선순위 문구는 당시 역사적 기록이며 본 Scope Lock에 따라 해석한다.

## 2026-12-03 — 범용 단일 노드 PVE 설치·등록·재구축 (운영자 명시 결정)

현재 미니PC는 HomeLab Blueprint에 따라 재구축 예정인 실제 호환성 테스트베드이다. 특정 장비 주소·계정·VMID·기존 설치 SHA·서명 키 경로에 종속되지 않는 범용 단일 노드 PVE 설치, 게스트/PBS 등록, 동일 버전 증분 등록 및 재구축을 §2/§3 감사의 필수 재현성 조건으로 추가한다. 기존 감사 목적·읽기 전용 런타임·개인정보 보호·UNKNOWN·독립 서명·최소 권한·정지 규칙은 변경하지 않는다. 설치/등록 도구는 감사 엔진과 분리되며 운영자 승인된 정확한 변경만 수행할 수 있도록 설계한다. 이 지시는 소스/문서 개발 승인이지 실제 PVE/게스트/PBS 설정 변경, 신규 권한·키 발급, 자동 배포 승인 아님. 신규 플랫폼 범용화 금지는 유지(단일 노드 PVE 8/9, 지원 Linux 범위). 구체적인 UVE-01~19 개발 및 인수검증 계약은 [UNIVERSAL_OPERATOR_CONTRACT.md](governance/UNIVERSAL_OPERATOR_CONTRACT.md)에 정의한다. 이전 v0.5.46 동결 증거와 설치된 v0.5.45를 보존하며, 개별 게스트 등록·운영 업데이트는 범용화 검증 전 보류한다.

## 2026-12-02 — Native Root 기본 아키텍처 전환 (운영자 명시 결정, 최우선)

기본 배포는 PVE 호스트의 운영자 승인·서명된 불변 릴리스에서 root로 읽기 전용 수집·결정론적 분석·증거 및 기술 보고서를 생성하는 Native Root 모드로 전환한다. 기존 P0-1~6 진단·개인정보·UNKNOWN·검증 계약과 자율 GitHub 소스 개발/CI/PR은 보존한다. P0-G는 폐기 유지. 외부 protected Worker, 5개 Worker 계정, 이중 Python Rootfs, Worker release/approval 서명 및 Attestor는 기본 설치의 선행조건이 아니다. 기존 코드는 선택적 고급 모드로 보존하되 신규 자동 배포 승인·활성화 없음. Native root 코드 변경은 운영자 별도 검토·정확한 SHA/서명·승인 및 복구 계획 필수; 기존 L0~L2 비특권 Worker 예외를 root에 확장하지 않는다. AI root shell, 임의 명령, host/guest/PBS 설정 변경, 자동 복구·수리 금지 유지. Codex CLI/OAuth/API 키는 PVE root에 설치하지 않는다. 외부 AI는 검증된 최소화 보고서와 고정 검사 ID만 사용한다. 실제 원격 연동·게스트 전송은 EVIDENCE_DEPENDENT. Native Install Kit는 아직 미제작, 기존 Operator Kit v2는 기본 경로에서 대체 예정이며 PVE에서 실행 금지. 이번 전환은 설계 및 첫 의존성 경계 구현; 기존 비운영 Worker PASS는 Native 인수 증거가 아니다. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; AUTOMATIC_DEPLOYMENT=DISABLED. 아래 과거 Worker 전제·요구사항은 Native 기본 경로에 적용되지 않는다. [새 아키텍처 및 로드맵](governance/NATIVE_ROOT_ARCHITECTURE.md).

## 2026-12-02 운영자 최신 결정 — P0-G 폐기 (최우선)

P0-G 및 독립 GitHub 거버넌스 검증 기능은 개발·설치 필수조건에서 삭제한다. Issue #79는 NOT_PLANNED로 종료하며 대체 P0-G 단계는 없다. 단일 계정의 일반 CI/PR/검증된 병합을 유지한다. 기존 Ruleset/CODEOWNERS는 선택적 방어층이며 실제 설정을 해제하거나 우회하지 않는다. P0-1~6만 활성 로드맵으로 유지하며, 실제 실행에 필요한 서명 출처·권한 분리·격리·개인정보·복구 및 최초 설치 승인은 P0-5/6(#84)의 운영 안전 계약이다. 과거 P0-G/#79 요구사항·검증 결과는 당시의 역사적 기록일 뿐이며 현재 차단 조건이 아니다. 실제 설치 및 자동 배포는 여전히 금지한다.

문서 유형: 프로젝트 헌장(Project Charter) / 최종 목표(End State) / 개발 통제 기준(Autonomous Development Gate)
적용 기준: v0.5.43 이후 모든 기능 개발, 자율 감사, 실장비 검수 및 보고서 작성
문서 상태: **운영자 요청에 의한 기준 목표 정의**. 이 문서는 구현·실장비 성공의 증거가 아니다.

## 0. 운영자 승인 단일 계정 정책 (2026-12-02)

기존 GitHub 계정 하나로 자율 개발/CI/PR/검증된 병합을 유지한다. 별도 GitHub 계정·App·외부 검증 서버·유료 플랜·Ruleset을 필수 설치 조건으로 삼지 않는다. 동일 계정의 저장소 및 CI 변경 위험은 잔존한다. 실제 실행은 저장소 밖 운영자 고정 검증기/정책, 분리된 Root/Worker/승인 서명 신뢰, 비특권 격리 및 복구 게이트로 제한하며 L0~L2만 조건부 자동 배포한다. 최초 설치 및 L3/L4는 별도 운영자 승인. 감사 목적·읽기 전용·PII·UNKNOWN 원칙은 변경하지 않는다. [세부 계약](governance/SINGLE_ACCOUNT_PREDEPLOY.md).

## 1. 단일 최종 목표 (Mission)

PVE DeepAudit의 **최우선 목적은 소프트웨어 기능 자체를 계속 개발하는 것이 아니라**, 실제 단일 노드 Proxmox VE 환경을 가능한 한 빠짐없이 **읽기 전용으로 정밀 조사·교차 검증**하고, **호스트·각 VM/LXC·그 내부 서비스·애플리케이션·개발 환경·스토리지·네트워크·백업까지 시스템 구성과 정상/위험/미확인 상태를 근거와 함께 상세 기술 문서 및 구조화된 JSON으로 남기는 것**이다.

기존 감사 코드에 오류 또는 필수 수집 공백이 확인되면 **그 감사 목적에 필요한 최소 코드만 자동 보완**하고 테스트·검증된 경로에서 재감사한다. **운영 중인 Proxmox/VM/LXC/서비스·스토리지·네트워크의 실제 설정을 자동으로 수정하지 않는다.**

완전성이 원천적으로 검증 불가능한 부분은 기록된 범위·관측 증거·제한 사항으로만 주장한다. '모든 것이 정상'이나 '전체 무결성 보장'이라는 추정은 목표가 아니다.

## 2. 최종 감사 범위 (In scope)

1. **물리 호스트 및 PVE:** 하드웨어, BIOS/부팅 관련 관찰 가능 정보, PVE/커널/패키지, CPU/RAM, NVMe/USB/SMART, ZFS·RAID·볼륨/스냅샷, 로그, systemd, 네트워크·방화벽, 인증·계정·권한, 가용성·성능·운영 상태.
2. **PVE 게스트:** 실제 발견된 모든 VM·LXC(중지 상태 포함)의 가상 하드웨어, 설정, 현재 실행·적용 대기 상태, 자원·마운트·네트워크·보안·백업·서비스 의존성.
3. **VM/LXC 내부:** 사용 가능한 최소 권한 수집 경로가 있는 게스트의 OS·패키지 관리자·설치 패키지/버전·Python 인터프리터/venv/pipx/Conda 등 발견된 실행 환경·Node/Java/Go 등 발견된 도구, systemd 유닛/타이머, Docker/Compose/이미지/컨테이너/볼륨, DB·웹·프록시·실행 서비스 및 네트워크·저장소·백업 관계.
4. **의존성/취약점/실사용 여부:** 패키지 직접·전이·역의존성, 실행 서비스와 패키지 연결 증거, 배포판 릴리스/아키텍처/백포트 고려한 CVE/OSV/공식 보안 공지 적용 가능성. 설치됨 != 실제 사용됨; 실행 기록 없음 != 미사용; 외부 스캐너 주장 != 검증된 취약점.
5. **백업·PBS:** 백업 스케줄, 작업·보존·검증 이력, 구성별 백업 포함 범위, 복원 가능성의 증거 수준. **실제 복원 테스트를 실시하지 않고 복원 성공을 확정하지 않는다.**
6. **운영 문서:** 시스템 전체 구성, 호스트/VM/LXC/서비스별 상세 기술 문서, 실제 관찰값, 구성·의존성 다이어그램, 정상 판정, 문제/위험/영향, 증거, 접근 불가·미지원·UNKNOWN, 권고 조치, 재감사/코드 변경 이력.

'전체'는 **발견 및 승인된 관찰 범위의 전수 인벤토리+검증 가능한 수준의 검사**이며, 암호·개인키·토큰 내용, 개인 파일, 모든 DB 레코드, 모든 컨테이너 레이어를 무조건 읽는다는 의미가 아니다. 승인·권한·기술 제한으로 수집 불가하면 정상/제로로 간주하지 않는다.

## 3. 최종 보고서 계약 (Deliverables)

- 감사 실행별 비공개 매니페스트: 정확한 실행 시점, 승인 범위, 설치된 서명 수집기 버전, 호스트/게스트 인벤토리, 증거 무결성/참조 관계, 수집 오류·미완료.
- 전체 아키텍처/설정 요약: 노드→VM/LXC→Docker/서비스→패키지→저장소·네트워크·백업 연결 관계.
- 호스트 영역별 Markdown/JSON: 하드웨어, 커널, 가상화, 스토리지/SMART/RAID, 네트워크, 보안, PBS/백업, 로그, 성능.
- **각 VM/LXC별 독립 기술 문서**: OS/패키지 전체 인벤토리·정확한 버전·Python/기타 실행 환경·Docker·systemd·서비스별 설치/실행/의존 관계·위험·보안 공지·백업·미확인 항목.
- 발견된 주요 서비스별 기술 문서: 서비스 실행 위치·버전·의존성·데이터 위치·네트워크/권한·가용성·백업 관계·운영 위험.
- 코드 수정 이력: 결함/미수집 근거, RED/GREEN 테스트, 소스 PR/커밋, CI, 실제 대상 재검증 결과.
- 정상 항목도 기록한다. 보고서는 단순 finding 목록이 아닌 **실제 시스템 구성 참고 문서**여야 한다.

**개인정보 경계:** 상세 구성·패키지 이름/버전/서비스 관계는 필요한 경우 접근 통제된 운영자 전용 로컬 기술 보고서에만 허용. GitHub·클라우드 모델·공개 로그에는 허용목록·실행별 HMAC으로 최소화한 통계/검증된 증거 참조만 제공. 영속 저장 전 비식별화와 권한 검증을 반드시 거친다. 원본 명령 stdout/stderr, 계정/키/토큰/비밀설정, 임의 개인경로는 자동 저장·공개하지 않는다.

## 4. 사전 개발과 실장비 의존 개발을 분리 (Two-phase delivery)

### A. 실장비 없이 진행 가능한 사전 개발 (PREDEVELOPABLE)

- 게스트 발견/수집기 연결 프로토콜, 비특권 계정·게스트 식별 바인딩 계약, 권한/연결 오류·부분 커버리지 판정, 검증된 증거 가져오기와 사전 저장 프로젝터.
- dpkg/RPM/APK 및 Python venv/pipx/Conda, systemd, Docker 메타데이터/SBOM 관련 **안전한 고정 수집기·파서·계약**과 거부 테스트.
- 패키지/런타임/서비스/스토리지 연결 그래프, 정확한 버전·의존성 모델, 검증된 배포판별 보안 공지 DB 스키마 및 백포트 판정 로직.
- 고정된 프록시/브로커의 실행 통제, 에러/타임아웃/출력 제한, 개인정보 프로젝션, 정상/UNKNOWN 의미 보전.
- Markdown·JSON·다이어그램 생성기, 분야별 보고서 스키마·참조/무결성 검사, 모의 구성에 대한 실제 형태의 기술 문서 생성 및 회귀 테스트.
- **P0 사전 개발의 완료 상태는 'SOURCE_READY / SYNTHETIC_VERIFIED'로만 표기**. 실제 실행·정확성·완전성까지 보증하지 않는다.

### B. 실제 관찰 결과가 필수인 개발/검증 (EVIDENCE_DEPENDENT)

- 실장비에서 실제 게스트 유형·OS·패키지 관리자·권한·접속 수단·서비스·데이터/마운트/백업을 발견하고, 사전 수집기와 독립적인 관찰값을 대조.
- Docker 소켓/프록시 가용성, Python 가상환경 경로, systemd 상태, PID/파일 소유 관계, 디스크 절전/부하·권한 거부·실제 API 스키마 차이를 관찰 후 추가 지원 결정.
- 배포판의 실제 릴리스/보안 백포트·OSV 공지 DB 최신성·서비스 노출을 대조해 취약점 영향/미확인 상태를 판정.
- 실장비에서 누락이 관찰됐을 때만 새로운 특수 경로·어댑터·수집기를 최소 추가하고 그 대상 및 연관 영역을 재감사.
- 실제 보고서의 내용·누락·오탐/민감정보를 독립 검수. 하드웨어·백업 복원·고부하 테스트가 금지되어 검증되지 않은 부분은 UNKNOWN/BLOCKED로 유지.
- 실장비 증거가 없는 오류·권한·지원 필요성을 임의 추정하여 코드 기능을 기하급수적으로 늘리지 않는다.

## 5. 자율 신규 개발 적합성 심사 (Autonomous Change Gate)

모든 새 기능·리팩터링·의존성 추가·신규 외부 오픈소스 참고 시, **코드 수정에 앞서** 아래 조건을 확인한다.

1. **목표 관련성:** 이 변경은 §2 감사 영역 중 어느 구체적 대상과 §3 어느 보고서/판정 필드를 완성하는가? 연결 불가하면 REJECT_OUT_OF_SCOPE.
2. **실제 필요성:** 실장비에서 재현된 누락/결함이거나, §4-A P0 사전 개발에 명시된 재현 가능한 계약 공백인가? 그렇지 않다면 DEFER_UNPROVEN.
3. **대체 수단:** 기존 수집기·API·데이터 모델·보고서로 달성 가능한가? 가능하면 기존 코드 재사용/최소 수정. 외부 참고 저장소 전체 기능 이식 금지.
4. **최소 변경 범위:** 필요 필드, 명령, 대상, 파일, 권한, 테스트를 구체적으로 제한한다. 사용자 목적과 무관한 기능 확장, 광범위 리팩터링, UI, 상시 모니터링 제품화, 신규 플랫폼 범용화는 금지.
5. **보안·영향:** PVE/게스트/서비스 변경·새 root 권한·임의 명령 실행·기밀 수집·상당한 I/O/SMART self-test/복구 시험은 기존 자동 권한 밖에서 BLOCKED_BY_POLICY. GitHub 소스 수정 허용은 호스트 자동 배포 권한이 아니다.
6. **검증 가능성:** RED 테스트/모의 반례, 개인정보·정확성 교차 검증, Python 3.11/3.13 전체 CI, 실장비 적용 시 수집 증거/재감사 계획을 갖춰야 한다.
7. **보고서 가치:** 변경 후 어떤 정상 정보·이상 정보·미확인 범위를 더 정확히 보고할지 확인한다. 보고서 결과가 없는 기능은 원칙적으로 개발하지 않는다.

**기능 요청을 승인하는 것은 위 일곱 조건을 충족한다는 뜻이지 새로운 OS 명령·root 권한을 승인한다는 뜻이 아니다.** 판정 상태는 ACCEPT_PREDEVELOP, ACCEPT_OBSERVED_GAP, DEFER_UNPROVEN, BLOCKED_BY_POLICY, REJECT_OUT_OF_SCOPE 중 하나로 감사 개발 이력에 기록한다.

외부 저장소 비교, 경쟁 제품 기능 수, 코드 줄 수, 테스트 건수, 버전 증가, PR 수는 성공 KPI가 아니다. 단순히 '더 구현할 기능이 있다'는 이유만으로 다음 버전을 만들지 않는다.

## 6. 자동 개선 반복의 한계와 정지 조건 (Stop rules)

- 각 실행은 승인된 명령·대상·시간·출력 크기·라운드·재시도 예산을 갖는다. 무한 개발/감사 루프를 만들지 않는다.
- 같은 문제를 반복 수정해도 **새로운 반증/증거나 측정 가능한 품질 개선이 없으면 해당 항목은 OPEN 또는 UNKNOWN으로 보류**하고 다른 감사 영역으로 진행한다.
- 해결 불가능한 게스트 권한, 미지원 API, 미설치 Docker GET 프록시, 실행 중지, 개인정보·보안 경계 문제는 임의 권한 상승 대신 BLOCKED_BY_POLICY/NOT_ASSESSED 처리한다.
- CI GREEN, PR 머지, 단일 스캔 명령 성공, 오류 로그 부재, '탐색된 항목 0개'만으로 감사 성공/전체 시스템 정상/목표 달성을 선언하지 않는다.
- 실장비에서 관찰하지 않은 시스템에 대해 새 수집기 무제한 추가 금지. 필요한 새 영역이 있으면 사용자에게 **목표/범위 변경 근거와 안전 영향**을 보여주고 승인 전에는 기존 범위의 감사와 문서화만 진행한다.
- 제안된 **목표 자체, 자동 승인 범위 또는 보호 경계**는 AI가 스스로 확장·완화하지 않는다. 변경은 운영자 명시 지시와 AI가 수정할 수 없는 독립 배포 신뢰 기반에 따로 반영해야 한다. 단일 GitHub 계정 정책에서는 브랜치 보호 규칙은 선택적 방어층이며, 배포 통제는 필수다. GitHub 문서만으로 기술적 강제력이 생기는 것은 아니다.

## 7. 최종 완료 기준 (Definition of Done)

1. **발견·범위:** 인벤토리를 만들고 모든 발견된 호스트/VM/LXC/서비스/환경의 대상별 커버리지와 접근 가능 여부를 표시했다. 미발견 대상 가능성/탐지 한계는 남긴다.
2. **관찰·검증:** 승인 범위의 정밀 검사와 독립적인 API/CLI·설정/런타임·패키지/서비스·백업 관찰값의 상충 여부를 대조했고, 증거 ID·수집 시각·수집기 버전이 연결됐다.
3. **정확성·보안:** 검사 미실행·부분 수집·권한 거부·오류·시간 초과·외부 스캐너 미검증을 UNKNOWN으로 보전하며, 개인정보 사전 저장 투영과 증거 무결성 테스트를 통과했다.
4. **필요한 기능만 보완:** 감사 수행에 필요한 확인된 P0 결함·공백을 최소 수정하고, 검증된 코드로 해당 분야를 재감사했다. 정책 차단 또는 현장에서 재현되지 않은 개선은 명시적으로 OPEN/BLOCKED 처리했다.
5. **상세 문서:** 전체 구성·관계도·호스트 분야별·각 VM/LXC/주요 서비스별 Markdown 및 JSON 기술 문서가 정상 항목·위험·미확인·권고·증거를 포함한다. 수집하지 못한 사실을 추측으로 채우지 않는다.
6. **일관된 종료 판정:** COMPLETE_WITHIN_VERIFIED_SCOPE / COMPLETE_WITH_LIMITATIONS / INCOMPLETE / BLOCKED 중 하나를 내리고, 남은 제한/미구현/실장비 미검증을 명시했다.

**완료란 추가 구현 가능한 오픈소스 기능이 없다는 뜻이 아니다.** 요구된 범위에서 관찰 가능한 정보를 충분히 검증·문서화했거나, 더 진행할 수 없는 이유를 정직하게 공개하고 종료했다는 뜻이다.

## 8. 현재 기준선 및 변경 통제

- 2026-11-17 기준 소스 v0.5.43: guest_readonly_collector.py는 게스트 내부의 단독 비특권 수집기이며 자동 게스트 설치/순회/중앙 EvidenceStore 연결, 프록시 구축, 모든 venv 자동 발견, distro-aware CVE 판정, 실제 패키지 사용 실증, 게스트별 상세 기술 문서 생성이 **완료되지 않았다**.
- §2~§7은 **개발 목표**, 현재 구현 완료 주장이나 실장비 운영 인증이 아니다.
- 기존 AGENTS.md는 자율 소스 개발 권한 및 root/게스트 읽기 전용 한계를 계속 강제하는 참조 정책이다. 이 헌장은 **무엇을 개발할지의 목적·우선순위·완료 한계**를 구속하며, 기존 운영·서명·보안 정책보다 높은 권한을 부여하지 않는다.
- 변경 이력에는 개발 근거(검사 공백/실장비 반증), 변경 범위, 테스트, CI, 재감사, 보고서 기여, 상태를 남긴다. 최종 목표와 자동 승인 범위 변경은 운영자 요청 없이는 금지한다.


**2026-12-10 current verification governance:** [UC-R1-2026-12-10](governance/UNIVERSAL_LOCAL_GOVERNANCE_AMENDMENT_2026-12-10.md) applies to new Local source-development sequencing and acceptance. Existing UC safety, prior Legacy contracts and operational HOLD remain unchanged. STEP01-D/02 are still PARTIAL; STEP03 remains BLOCKED pending actual common acceptance.
