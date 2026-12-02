# 단일 계정 P0 사전 설치 로드맵 (2026-12-02)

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
| WP2 | 고정 배포 검증기 | 실제 Git 전체 diff, 보호 경계/고정 테스트/정확한 후보 검증 | 정확한 Git tree/서명 바이트 검증 구현·CI PASS; 독립 고정 시험 실행자 미연결 |
| WP3 | Attestor | 독립 CI/격리 증거에 결합된 짧은 승인 서명, 재생/위조 거부 | 보호된 입력 계약/15분 영수증/서명 검증 구현·CI PASS; 독립 시험 증거 생산 및 Worker release 자동 발행 미구축 |
| WP4 | 서명 신뢰 분리 | 세 신뢰 집합 교집합 거부, Worker 서명으로 Root 설치 불가 | 분리된 trust paths/키 중복 거부/교차 서명 부정 검증·CI PASS |
| WP5 | Worker 격리 | 비특권 UID·파일·네트워크·원본 데이터/키 접근 차단 | 격리 증거 요구 계약 구현; 실제 runner/UID/데이터·네트워크 격리 미구축 |
| WP6 | 건강/복구 | 실패/동시성/재생 차단 및 이전 signed version 복구 | pre/post health 및 서명된 이전 버전 복구 합성 검증; durable crash recovery/실제 supervisor 미구축 |
| WP7 | 초기화 준비 | 운영자 review/plan, 고정 정책, 멱등성, 기존 설치/SSH 보존 | 비활성 정책 예제 추가; 통합 초기화/기존 Kit 개정 미완료 |
| WP8 | 부정 테스트 | Root/Worker 분리, 위조 diff/승인, 격리/복구 테스트 | 추가 합성/실제 임시 Git/OpenSSH 부정 테스트 PASS; 실장비 미검증 |
| WP9 | 통합 CI | 정확한 head push/PR 및 병합 후 3.11/3.13 CI, 상태 기록 | 소스 후보 push/PR 각 1,870 PASS; 최종 문서 head 및 postmerge 확인 별도 |

## 2026-12-02 개발 검증 기록

PR #103 source candidate `b2c38f219ddc3dd949070c2c49c50d95269e55f1`: push #46787545628 and PR #46787552459 GREEN, Python 3.11/3.13 each 1,870 PASS, each 21 steps, persistence unclassified/stale 0. RED #46785976402 (trust/classification), #46786538463 (missing exact-object planner), #46786999344 (health-gated activation). Actual deployment remains disabled.

[계획 검증](ATTESTATION_PLANNING.md) · [승인 발행](APPROVAL_ISSUANCE.md). `deploy` CLI는 직접 활성화 거부; 검증된 보호 supervisor 연결 전 자동 활성화 금지. 기존 Windows Kit의 고정 main/헌장 및 App 중심 가이드는 새 정책과 일치하지 않으므로 그대로 재실행하지 않는다. 설치 후보는 신규 최종 검증 SHA를 운영자가 다시 고정해야 한다.

## 인수 순서

1. WP1~9 소스 및 합성 계약 수락. 실제 서명/OS/환경 독립성은 별도 증거 필요.
2. 운영자가 보호된 검증 환경 선정/고정, 세 키를 독립 생성, 초기 후보 서명 및 복구 계획 확인, Private 복귀 후 접근/CI 확인. 실제 배포 대상 SHA를 다시 확정. 운영자 초기화는 한 묶음으로 준비한다.
3. 사전 P0 판정은 위 신뢰 기반/설치 계약 검증 후에만 true. 별도 최초 설치 승인 후 Phase A: 실제 PVE 권한/SSH/GET-only/UID/격리/복구 부정 검증; 성공 후에만 L0~L2 자동 배포 활성화. Phase B~D 기존 로드맵 유지. 새로운 진단 기능은 관찰된 결함이 있는 경우만.

현재 **PREDEPLOY_P0_COMPLETE=FALSE; NOT_INSTALLED/BLOCKED; AUTOMATIC_DEPLOYMENT=DISABLED**. 기존 28개 Windows Kit 테스트는 과거 준비 자료이며 신규 구현/독립 실행 증거가 아니다. 기존 #79/#84 OPEN. 기존 GitHub 거버넌스 검증기 및 정책 예제는 역사적 신뢰 앵커를 그대로 보존하며 새 정책의 해시/앵커는 운영자 독립 검토 후 고정한다.
