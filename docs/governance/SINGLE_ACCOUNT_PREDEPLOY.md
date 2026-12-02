# 단일 계정 P0 사전 설치 로드맵 (2026-12-02)

## 2026-12-02 운영자 최신 결정 — P0-G 폐기 (최우선)

P0-G 및 독립 GitHub 거버넌스 검증 기능은 개발·설치 필수조건에서 삭제한다. Issue #79는 NOT_PLANNED로 종료하며 대체 P0-G 단계는 없다. 단일 계정의 일반 CI/PR/검증된 병합을 유지한다. 기존 Ruleset/CODEOWNERS는 선택적 방어층이며 실제 설정을 해제하거나 우회하지 않는다. P0-1~6만 활성 로드맵으로 유지하며, 실제 실행에 필요한 서명 출처·권한 분리·격리·개인정보·복구 및 최초 설치 승인은 P0-5/6(#84)의 운영 안전 계약이다. 과거 P0-G/#79 요구사항·검증 결과는 당시의 역사적 기록일 뿐이며 현재 차단 조건이 아니다. 실제 설치 및 자동 배포는 여전히 금지한다.

## 2026-12-02 후속 통합 개발 (우선 적용)

[독립 Worker 통합 인수 계약](SINGLE_ACCOUNT_RUNTIME_ACCEPTANCE_2026-12-02.md). 이전 PR #103 소스 수락(각 1,870 PASS) 보존. 후속 개발은 독립 시험 실행/고정 rootfs/정확한 Git·CI 확인, Worker release 및 approval의 분리된 UID 서명, 고정 IPC supervisor, 영속 전환·회복·기준선 갱신, projected-only L1 Worker, portable Kit v2를 연결했다. 소스 검증 후보 `c1ccf6f8474de99146f62cdf83839507c86e975b`, CI #46791514867 Python 3.11/3.13 각 1,890 PASS, 21/21, AST 89/95/0. 최신 커밋과 병합 후 CI는 실시간 확인. 실제 rootfs/Bubblewrap/UID/key/transport/서비스/미니PC는 미구축·미검증이다. 자동 배포 정책 예제는 disabled; 기존 GitHub 계정 단독 유지. #79/#84 OPEN. PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED/BLOCKED. 다음 작업은 운영자 독립 검토 및 보호된 Linux 환경의 rootfs/UID/key/초기 서명 준비와 실제 격리 부정 시험이다. 실패한 준비 후보 또는 불명확한 상태는 자동 삭제/반복하지 않고 보존·차단한다.

운영자 승인: 기존 계정 단독, AI 자율 소스 개발/검증된 PR 병합, L0~L2 조건부 Worker 자동 배포, 사용자 개입 최소화. 기존 P0-1~6 bounded source/synthetic 수락(6750ca9b, 각 1852 PASS) 보존. 독립 GitHub 신원/App/Ruleset·유료 플랜·추가 서버는 필수 아님; 저장소 자체의 독립 강제력 저하는 수용해야 하는 잔여 위험. 기존 Ruleset을 우회하지 않으며 Public은 개발 기간만 유지, Private 복귀는 운영자 승인.

## 필수 배포 통제

- 보호된 별도 OS 권한 경계의 고정 검증기, 정확한 Git SHA와 전체 Git tree diff, 고정 보호 테스트, 키 없는 격리 후보 실행. GitHub CI만으로 서명 금지.
- Root, Worker release, Worker approval 세 신뢰 집합 분리. 최초 bootstrap과 L3/L4, 정책 변경은 운영자 별도 승인. L0~L2만 자동 승인 후보이며 파일명만으로 코드 안전을 증명하지 않는다.
- Worker 실행 UID는 서명키·원본 명령 출력/비밀·관리자 설정·Docker root socket·외부 네트워크에 접근하지 못해야 한다. 고정 신뢰 수집/투영 경계 밖의 원본 데이터 전달 금지. Root Broker/SSH/GET-only 제한 유지.
- 활성화 전 건강 검증, 이전 서명 버전 및 실패 시 복구, 실행 중인 감사와 배포 동시성 통제. 실장비에서 부정 검증까지 수행하기 전 자동 배포 비활성.

## 작업 및 완료 기준

| WP | 작업 | 수락 조건 | 현재 후보 상태 |
|---|---|---|---|
| WP1 | 단일 계정 정책 | 문서/Issue 정합성, 이전 기록 보존 | 개정 문서/PR #103; 운영 Issue 갱신 추적 |
| WP2 | 고정 배포 검증기 | 실제 Git 전체 diff, 보호 경계/고정 테스트/정확한 후보 검증 | 정확한 Git/CI 및 고정 시험 실행 경로 구현·합성 검증; 실제 Linux rootfs 시험 미실행 |
| WP3 | Attestor | 독립 CI/격리 증거에 결합된 짧은 승인 서명, 재생/위조 거부 | 분리 UID 시험 증거 생산→Worker release 서명→승인 영수증 source 연결; 임시 키 합성 검증 |
| WP4 | 서명 신뢰 분리 | 세 신뢰 집합 교집합 거부, Worker 서명으로 Root 설치 불가 | 분리된 trust paths/키 중복 거부/교차 서명 부정 검증·CI PASS |
| WP5 | Worker 격리 | 비특권 UID·파일·네트워크·원본 데이터/키 접근 차단 | 고정 Bubblewrap namespace/RO mount, projected-only L1 adapter 및 supervisor source; 실제 OS 격리 미검증 |
| WP6 | 건강/복구 | 실패/동시성/재생 차단 및 이전 signed version 복구 | 영속 전환 저널/서명 rollback/기준선 회복/IPC supervisor source 및 합성 검증; 실제 전원장애 미검증 |
| WP7 | 초기화 준비 | 운영자 review/plan, 고정 정책, 멱등성, 기존 설치/SSH 보존 | portable exact-object Kit v2 및 비활성 정책 예제; 운영자 rootfs/UID/key bootstrap 미수행 |
| WP8 | 부정 테스트 | Root/Worker 분리, 위조 diff/승인, 격리/복구 테스트 | 임시 Git/OpenSSH 통합 E2E·위조/실패/재생/복구·PII 경계 합성 검증; 실제 격리/실장비 미검증 |
| WP9 | 통합 CI | 정확한 head push/PR 및 병합 후 3.11/3.13 CI, 상태 기록 | 후속 후보 #46791514867 각 1,890 PASS; 최종 HEAD 및 postmerge CI 별도 확인 |

## 2026-12-02 개발 검증 기록

PR #103 source candidate `b2c38f219ddc3dd949070c2c49c50d95269e55f1`: push #46787545628 and PR #46787552459 GREEN, Python 3.11/3.13 each 1,870 PASS, each 21 steps, persistence unclassified/stale 0. RED #46785976402 (trust/classification), #46786538463 (missing exact-object planner), #46786999344 (health-gated activation). Actual deployment remains disabled.

[계획 검증](ATTESTATION_PLANNING.md) · [승인 발행](APPROVAL_ISSUANCE.md). `deploy` CLI는 직접 활성화 거부; 검증된 보호 supervisor 연결 전 자동 활성화 금지. 기존 Windows Kit의 고정 main/헌장 및 App 중심 가이드는 새 정책과 일치하지 않으므로 그대로 재실행하지 않는다. 설치 후보는 신규 최종 검증 SHA를 운영자가 다시 고정해야 한다.

## 인수 순서

1. WP1~9 소스 및 합성 계약 수락. 실제 서명/OS/환경 독립성은 별도 증거 필요.
2. 운영자가 보호된 검증 환경 선정/고정, 세 키를 독립 생성, 초기 후보 서명 및 복구 계획 확인, Private 복귀 후 접근/CI 확인. 실제 배포 대상 SHA를 다시 확정. 운영자 초기화는 한 묶음으로 준비한다.
3. 사전 P0 판정은 위 신뢰 기반/설치 계약 검증 후에만 true. 별도 최초 설치 승인 후 Phase A: 실제 PVE 권한/SSH/GET-only/UID/격리/복구 부정 검증; 성공 후에만 L0~L2 자동 배포 활성화. Phase B~D 기존 로드맵 유지. 새로운 진단 기능은 관찰된 결함이 있는 경우만.

현재 **PREDEPLOY_P0_COMPLETE=FALSE; NOT_INSTALLED/BLOCKED; AUTOMATIC_DEPLOYMENT=DISABLED**. 기존 28개 Windows Kit 테스트는 과거 준비 자료이며 신규 구현/독립 실행 증거가 아니다. #79 RETIRED/NOT_PLANNED; #84 OPEN. 기존 GitHub 거버넌스 검증기 및 정책 예제는 활성 소스에서 제거하고 과거 Git 이력을 보존한다.
