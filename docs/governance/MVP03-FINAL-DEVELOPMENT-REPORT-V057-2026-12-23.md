# PVE DeepAudit — MVP03 개발·운영 인수 종합보고서

**문서 기준일:** 2026-12-23 (KST)  
**보고 기준:** v0.5.57 / STEP09 종료 시점  
**상태:** `STEP09_CLOSED_BOUNDED` · `EXISTING_HOST_OPERATIONAL_BASELINE_FROZEN_BOUNDED`  
**문서 성격:** STEP09까지의 최종 개발보고서 및 STEP10 인계 기준. MVP03 전체 최종 동결·릴리스 승인서는 아님.

## 1. 경영·기술 요약

MVP03는 MVP01·MVP02의 동결 기준선을 유지하면서 개인용 Proxmox HomeLab의 상세 감사 범위, 안전한 반복 실행, 선언과 실제 관측의 구분, 기존 봉인 증거의 재검증 및 Blueprint 기대값과의 로컬 비교 기능을 개선한 개발 단계이다. 2026-12-18부터 23일까지 승인된 필수 개발을 수행하고 STEP08의 제한적 오프라인 통합 인수, v0.5.57의 제한적 Main 인수, 기존 Host의 STEP09 실제 운영 인수를 완료했다.

핵심 성과는 동일 버전의 독립적인 실제 감사 두 건을 봉인하고 기존 실행 권한·History를 보존한 점, 실제 발생한 Pressure–Batch 경계 결함을 재현하고 최소 교정한 점, 실제 TEST-05 증거로 공식 Typed Comparator를 검증한 점이다. 두 감사는 모두 PARTIAL/exit 1이며 전수 관측 성공은 아니다. 기존 38개 미확보 Field는 모두 분류했으며, 9개 미해결 Field 및 A01~A03의 실제 관계 증거 부족을 명시적으로 보존하여 STEP10에 이관했다.

| 항목 | 최종 판정 |
|---|---|
| 필수 오프라인 개발 W1~W5·STEP08 | ACCEPTED_BOUNDED_OFFLINE |
| v0.5.57 Main | FINAL_MAIN_ACCEPTED_BOUNDED_V3 |
| 기존 Host STEP09 | ACTUAL_ACCEPTED_BOUNDED_WITH_DEFERRED_DETAIL / CLOSED |
| 기존 Host 운영 기준선 | FROZEN_BOUNDED |
| A04 실제 비교 | ACTUAL_PASS_BOUNDED (3 MATCH, 0 DIFFERENT, 1 UNKNOWN) |
| 역사적 Field | 38/38 분류, 9 미해결 |
| Linear | BAK-18~25 Done / BAK-26 Backlog |
| 정상 경로의 잔여 실제 감사 | 재구축 Host TEST-06 1회 (별도 승인) |
| MVP03 전체 최종 동결·릴리스 | 미완료·별도 승인 |
| Production / Auto Deploy / Optional Worker | HOLD / DISABLED / DISABLED |

**보고서 검증 범위:** 작성 시 GitHub Main과 Governance HEAD, 공식 Register·Checklist·Scope, Linear BAK-18~26을 원격 재조회했다. 과거 실제 감사·시험·비공개 증거의 수치는 해당 시점의 공식 인수 기록 및 사용자 반환 최소화 영수증을 종합한 것이다. 이번 작성에서 PVE/SSH에 접근하거나 원본 비공개 자료를 다시 읽고, 시험·감사·서명·Replay를 실행하지 않았다. 모든 기술적 판정은 기존 승인 범위에 한정된다.

## 2. 초기 목표 및 확정 개발 범위

### 2.1 MVP01·MVP02 기반

| 기준선 | 버전 | Commit | Tree | 상태 |
|---|---|---|---|---|
| MVP01 | v0.5.53 | `1ff0695db48bdb11b8c830d431eeb8c5f72829af` | `9c56eb0946706243a30144eed3904df77674a348` | FROZEN |
| MVP02 | v0.5.55 | `9cda842fd0dfcc6d60aa2d960796c7686d25240c` | `2ab3dc83eb6451fb7a2cd30c9ae0d4a8b82dc9dd` | FROZEN_BOUNDED |

MVP02 FINAL의 고정 179개 비교 Field 중 141개가 적격, 38개가 미확보였다. MVP03의 출발점은 이 38개 및 반복 실행·관계·비교 계약의 공백이었다. 원래 TEST-02(v0.5.54)의 적격 Field는 134개로 FINAL과 다른 기준이다. 179는 고정 비교 등록부 크기이지 전체 제품 Field 수가 아니다.

### 2.2 개발 계약

승인된 C01~C12, T01~T18, A01~A04 및 개인정보 Z 계약을 사용한다. C11/C12는 조건부이며, 필수 추가 개발을 강제하지 않는다. 기존 HomeLab Blueprint 상위 61개 요구사항의 Crosswalk는 재사용했으나 전체 세부 정책의 문장별 신규 감사를 수행한 것은 아니다.

| 계약 | 승인 목적 | 개발 성과 |
|---|---|---|
| C01 | 동일 버전 독립 반복 실행 | 독립 승인 ID·소비 원장·기존 업데이트 이력 분리 |
| C02 | PVE QEMU/LXC 상세 설정 | 승인된 Typed 필드와 선언·Current·Pending·Runtime 구분 |
| C03 | Docker 상세 감사 | 고정 GET, 승인된 Inspect 필드, 요청별 결과 및 실패 격리 |
| C04 | PBS 상세 감사 | 승인된 인증 GET, 버전·가시성·가시 빈 결과 및 실패 구분 |
| C05 | 범용 설치·반복·재구축 경로 | 정확한 Kit·Trust·대상·History·독립 승인 결합 |
| C06 | Storage·ZFS·LVM 상세 | 정확한 정수 바이트와 표시 단위 구별, 기존 관계 증거 |
| C07 | Network·Firewall | 선언 필드와 미확보·실제 적용 상태 구별 |
| C08 | Guest OS·Service | Linux/FreeBSD/HAOS 지원 범위 및 실제 Alias, Target Stop |
| C09 | Hardware·Process | 승인된 모델·실행 경로 메타데이터, 정체성 추론 제한 |
| C10 | 로컬 의미 비교 | Typed expected manifest, MATCH/DIFFERENT/UNKNOWN |
| C11 | 조건부 SMART·센서·Artifact | 기존 안전·전원·Identity·지원 계약 유지 |
| C12 | 조건부 OS 보안·계정·패키지 메타데이터 | 필요성·허용목록 검증 없는 신규 범위 확대 제외 |

A01은 서비스·Mount·Volume·Storage 관계, A02는 선언 Resource와 실제 Workload·Ancestor 제한, A03은 Backup·PBS의 가시성·복구 지점·ACL, A04는 독립 기대값과 관측값의 Typed 비교이다. 오프라인 구현 인수와 실제 환경에서의 상세 관측 인수는 별도이다.

### 2.3 개발 원칙

- DEEPAUDIT-LEAN-DELIVERY-V1, Native-first V2, UC-R2, 기존 개인정보 Allowlist를 적용한다.
- 기존 구현·시험·봉인 자료를 최대한 재사용하며 실제 결함만 최소 교정한다.
- 지원·적용·접근 여부를 구분하고 UNKNOWN을 False/0/삭제로 해석하지 않는다.
- 임의 명령·설정 변경·자동 복구·자동 배포·장기 모니터링·별도 DB/정책 엔진은 승인된 제품 범위가 아니다.
- 제품 기능 구현 완료, CI 인수, 실제 운영 인수, 최종 릴리스 권한을 분리한다.

## 3. 개발 단계별 성과 및 기술적 구현

| 단계 | 작업 | 주요 결과 | Linear |
|---|---|---|---|
| STEP00~01 | Scope·38개 원인 검수 | P9/D7/I12/L10 분류, 선택 JSON 23개 검수, 제한 보존 | BAK-18 Done |
| STEP02 / W1 | C01/C05 반복 및 운영 경로 | 업데이트 이력과 새 승인 분리, 재사용 차단, History 보존 | BAK-19 Done |
| STEP03 / W2 | C02/A01/A02 PVE 상세 | Typed 선언·Current·Pending, Guest Generation, 제한된 Workload 증거 | BAK-20 Done |
| STEP04 / W3 | C03/C04 Docker·PBS | 고정 요청·승인된 Inspect·버전/가시성·개별 실패 격리 | BAK-22 Done |
| STEP05 / W4 | C06~09 교정 | 모델·표시 정밀도·실행 경로·NIC Firmware·Firewall 명시값 | BAK-23 Done |
| STEP06 | C11/C12 조건부 평가 | 기존 조건부 안전 계약 유지, 신규 필수 범위 없음 | STEP08에 통합 |
| STEP07 / W5 | C10/A04 | 기존 비교 엔진의 Typed 기대·관측 모드 | BAK-24 Done |
| STEP08 | 통합 검수 및 RR06 | 정확한 통합 후보 오프라인 인수, 필수 Native 검증 종료 | BAK-21 Done |
| STEP09 | Main·실제 반복 감사 | TEST-03 결함 교정 후 TEST-04·05 봉인 및 A04 검증 | BAK-25 Done |
| STEP10 | 재구축 Host | TEST-06 및 최종 동결 | BAK-26 Backlog |

### 3.1 W1: 실행 권한과 역사적 증거의 분리

기존 업데이트 예약·소비 기록을 초기화하지 않고 새 독립 실행 승인을 사용할 수 있도록 계약을 개선했다. 이전 승인 재실행, 잘못된 Target, 미완료 또는 불일치 원장은 차단한다. 승인된 W1 정확한 후보 `4f1fc370962f3a61ed410132f41c0413f4f59ddd`에서 T01~05/17/18 7개 계약을 제한적으로 인수했다. 당시 Dedicated CI 실패는 보존하고 동등 증거 인수 범위를 해당 후보에 한정했다.

### 3.2 W2: PVE 상세 Typed 설정 및 Resource 관계

정확한 W2 후보 `fb1b8efa70ded37d88aec53e056e53b39544497b`에서 승인된 QEMU/LXC 설정의 자료형, 범위, 중복, 누락 및 명시적 false/zero 처리를 검증했다. 선언(C), Current(CC), Pending(P), Snapshot(S), Runtime(R) 등 서로 다른 상태의 의미를 유지한다. 검증 가능한 Release·Generation·PID·Namespace·Cgroup Membership을 연결하고 안전한 조상 제한 확인 경로를 마련했다. 중지 Guest는 임의로 시작하지 않는다. 검토된 버전 이외의 실제 지원, 실제 장치 연결, 적용된 전체 Resource 및 실제 OOM 원인을 보장하지 않는다.

W2의 General 2,743개씩 및 Native Python 3.11 2,653개 통과, 기존 CI 실패와 Native 3.13 전체 실행 제한은 당시 기록 그대로 유지했다. 후속 STEP08에서 최종 통합 후보의 Native 요건을 별도로 충족했다.

### 3.3 W3: Docker·PBS 상세 및 실제로 재현한 Projection 결함 교정

승인된 Docker Inspect 11개 Field, 고정 요청별 Disposition, 비공개 Report Paging 및 Guard Drift 차단을 구현했다. 기존 PBS Verify/GC/Prune 집계 GET 및 버전별 설정 집계를 재사용하고, 승인 범위를 넘어 새로운 Sync/Task 원본 수집 경로를 추가하지 않았다. HTTP 403 분류의 회귀 및 Docker 개별 Projection 실패로 정상 Inventory까지 소실되는 결함을 최소 교정했다. 이전 호환 경로와 정상 Peer의 증거를 유지한다.

최종 후보 `71bc62013997ffb37df5b903b515af48db554536`에서 Hosted 9/9 Workflow, 14/14 Job 성공, General 2,749개씩, Native 2,659개씩, 독립 집중 시험 6/6 및 정적 검수 6/6 통과. Universal Acceptance 17400517612 및 Native/Operator Kit를 독립 검증했다. 실제 운영의 Docker/PBS 접근성 및 전체 가시성은 별도로 확인해야 한다.

### 3.4 W4: Storage·Network·Hardware·Guest의 의미·표현 개선

정확한 후보 `d3263b516f235b4a835b56c7318b40e7e21945a0`에서 다음 최소 교정을 수행했다.

1. Host 실행파일 집계가 검증된 Projection JSON을 사용하도록 수정하고 엄격한 경로·응용 Identity 미검증을 유지.
2. 승인된 Host Block 장치 Model만 보존하며 Serial/WWN 등 허용되지 않은 식별자 추가 수집 배제.
3. ZFS Pool 표시 문자열을 근사 표시 또는 미확보로 표시, 정확한 바이트 값으로 오인하지 않음.
4. NIC Firmware의 OBSERVED/ABSENT/EMPTY/UNQUALIFIED 구분 및 기존 Receipt 호환.
5. Firewall 명시적 6개 선언 Key의 누락을 PARTIAL로 유지하고 실제 적용 규칙으로 추정하지 않음.

ZFS 역사적 거부 입력과 Guest 원격 종료는 미확인 상태이므로 추측성 Parser 교정 또는 강제 재수집을 하지 않았다. W4 General 2,752개씩, Native 3.11 2,662개 통과; Native 3.13 Dedicated Timeout 기록은 보존했다.

### 3.5 W5: 실제 활용 가능한 로컬 Typed Comparator

기존 비교 엔진·CLI를 재사용해 `local-compare --expected` 및 `local-compare-verify --expected`를 지원했다. 별도의 정책 엔진 또는 DB를 도입하지 않았다.

- `pve-deepaudit-local-expected-v1`의 명시적 기대값과 기존 `comparison-v3` 비공개 결과.
- 정확한 Session, Manifest, 독립 Admission Digest, Node, Guest Generation 결합.
- 고정 승인 Field의 1~64개 Typed 비교, 64KiB 계약, 디렉터리 0700/파일 0600.
- 실제 자료형·단위·Phase를 확인하며 미확보와 0/False, 삭제 여부를 분리.
- 기존 봉인 Session 검증·Replay와 Read-set 불변성, 비공개 결과 재계산 검증.
- 기존 v1/v2 의미 비교와 역사적 Replay를 보존.

정확한 후보 `dfda29ae8a9a3a1da733039d629ccbdaebd09a47`에서 기존 6개 파일 +515/-13 변경, 신규 수집 명령 없음. W5 집중 시험 41개 명시적 비교 항목을 포함하는 3개 Method 및 기존 9개 Regression Method, 정적 검수 6/6 통과. 실제 운영 A04는 STEP09에서 별도 입증했다.

## 4. 통합 시험 및 v0.5.57 최종 Main 인수

### 4.1 STEP08 제한적 오프라인 통합 인수

Product `dfda29ae8a9a3a1da733039d629ccbdaebd09a47` / Tree `c4e223ddf30c5d1c230fc54c3485d6867f1cef2b`; CI Virtual Merge `db855b5fba4d86f23be966fc1d616a92022f9faa`와 Tree 동일. Universal Acceptance 17407325208과 Native/Operator Kit 독립 검증. Native Worker-free 3.11 및 3.13 각각 2,663개 통과(477.989초/455.899초), General 2,753개씩 통과. RR06의 필수 Native 기능 검증을 CLOSED_BOUNDED로 종료했다.

Dedicated Fixed Suite 실패 및 과거 A안 Timeout, B안 환경 차단/미실행은 그대로 보존했다. B안 미실행을 PASS로 처리하지 않으며, R-BAK19-01은 별도의 CI 제한으로 남는다.

### 4.2 v0.5.56 실제 실패와 최소 교정

2026-12-22 TEST-03은 실제 v0.5.56 실행 승인 1회를 소비했으나 exit 4/UNVERIFIED로 실패했다. 3,732개 Session 파일, 14개 Checkpoint, 674개 연속 시작 기록, 153/411 settled Unit 및 실패 기록을 보존했다. 공식 Stop/Report/Closure/Verification Receipt가 없으므로 봉인 성공으로 인정하지 않는다.

정확한 Timing 증거에서 Pressure wait 150.016초 및 255.026초, 후자의 Zero-rate 17개, Batch 경과 하한 697.108초를 확인했다. 600초 Batch 제한을 약 97.108초 초과할 수 있는 Pressure–Batch 경계 결함을 기존 소스의 결정적 모의 시험으로 재현했다. 실제 오류 원문의 복구 또는 단일 원인 전체 입증은 아니다.

PR #165에서 Zero-rate 대기 전에 비어 있지 않은 Batch를 종료하고 Pressure·Collection·Batch 예산의 교집합을 적용했다. 600초 Wall, 60/90초 CPU, 900초 Pressure 상한 및 기존 Recording·Replay 계약을 그대로 유지했다. 6/6 격리 재현 시험 및 관련 신규 5개 회귀 시험의 성공을 기록했다. 기존 TEST-03 원장·Session은 Reset/Refund/재실행하지 않았다. 승인된 Merge와 별도의 버전 변경을 통해 v0.5.57 Main을 확정했다.

### 4.3 최종 정확한 Main CI 결과

| 시험 | Python 3.11 | Python 3.13 | 판정 |
|---|---|---|---|
| Native Worker-free | 2,668/2,668 · 332.187초 | 2,668/2,668 · 428.521초 | 양쪽 PASS |
| General | 2,758/2,758 · 617.375초 | 2,758/2,758 · 595.816초 | 양쪽 PASS |
| Dedicated Fixed Suite | 600.003초 WALL_TIMEOUT | 393.600초 PASS | 별도 실패 보존 |
| Direct Disabled Bootstrap 내부 Fixed | 446.111초 PASS | 471.460초 PASS | 제한적 PASS |
| 후속 인증 Remote CI 연계 Bootstrap 내부 Fixed | 363.173초 PASS | 387.714초 PASS | 제한적 PASS |

- General 시험의 시간은 Native/Fixed의 600초 제한과 별도이다.
- 최종 Main 직접 Push 8/9 Workflow, 13/14 Job 성공. 정확한 Target의 후속 성공 2개를 포함하면 10/11 Workflow, 15/16 Job 성공. 중간 Target의 후속 결과는 합산하지 않는다.
- V3는 정확한 Main의 직접 Native 성공과 복합 증거를 승인한 것이며 Dedicated Fixed 3.11 실패를 소급 성공으로 변경하지 않는다. Timeout 내부 원인과 모든 환경에서의 Timing 안정성은 미입증이다.
- Linux/Windows Native Kit 각각 139개 Payload를 실제 소스·SHA-256·Git Blob·크기와 대조했다는 기존 독립 검증 기록을 보존한다. Kit는 Review-only이며 설치 승인은 별도이다. 최종 Main의 Operator/Universal ZIP 전체 바이트는 해당 후속 Main 검수에서 재구성하지 않았음을 기존 제한 그대로 기록한다.

## 5. STEP09 실제 운영 인수 및 검증 성과

### 5.1 실제 실행 이력

| 구분 | 버전 | 결과 | 인수 범위 |
|---|---|---|---|
| TEST-02 | v0.5.54 | 기존 역사적 감사 | 기존 승인 요약 134/179 재사용, 이번 원본 ZIP 미발견 |
| MVP02 FINAL | v0.5.55 | 동결된 별도 감사 | 141/179 적격, 38개 미확보 기준 |
| TEST-03 | v0.5.56 | exit 4 / UNVERIFIED | 소비 실패·미봉인 원장/3,732개 파일 보존 |
| TEST-04 | v0.5.57 | exit 1 / PARTIAL | 정확한 업데이트 후 첫 봉인 실제 감사 |
| TEST-05 | v0.5.57 | exit 1 / PARTIAL | 별도 독립 승인, 재설치 없는 동일 버전 반복 |
| TEST-06 | 예정 | 미실행 | 실제 계획된 재구축 Host, 별도 승인 |

TEST-05 준비 과정에서 로컬 시계와 발행 시각의 불일치 및 원본 Transport Digest의 독립 확인 제한이 있었다. 기존 Plan을 보존하고 검증된 승인 범위에서 사용했다. 원본 Transport Digest를 새로 추정하거나 검증된 것으로 바꾸지 않았다. 두 실제 성공적 봉인 Session의 승인·실행 서명·소비·Trust·History·보고서·저장 Replay의 결합을 제한적으로 검증했다.

### 5.2 TEST-04·05 실제 관측 집계

| 지표 | TEST-04 | TEST-05 |
|---|---:|---:|
| 계획 및 Disposition | 411 | 411 |
| 실제 시도 | 401 | 401 |
| OBSERVED | 234 | 234 |
| NOT_APPLICABLE | 87 | 87 |
| PARTIAL | 71 | 71 |
| ACCESS_UNAVAILABLE | 7 | 7 |
| NOT_ATTEMPTED | 10 | 10 |
| UNCERTAIN_EXECUTION | 1 | 1 |
| UNSUPPORTED | 1 | 1 |
| Checkpoint | 26 | 28 |
| 적격 고정 페이지 | 20/20 | 20/20 |
| 페이지 중복·순서 역전 | 0/0 | 0/0 |
| Stop Reason | PLAN_EXHAUSTED | PLAN_EXHAUSTED |
| Inventory Drift | ENDPOINTS_MATCH | ENDPOINTS_MATCH |
| 최대 기록 Batch Wall | 568.900초 | 570.490초 |
| 최대 기록 Batch CPU | 57.979초 | 57.378초 |
| 기록 Raw 크기 | 935,856 bytes | 935,855 bytes |

Disposition 합계는 각각 411이다. 234/411(56.93%)은 전체 계획에서 OBSERVED로 기록된 비율이며 제품의 Field Coverage가 아니다. 관측된 페이지는 `WINDOW_END_OBSERVED_NOT_SNAPSHOT`이므로 원자적 Snapshot 또는 전체 Inventory 검증이 아니다. 두 Session의 동일한 집계는 실제 값이나 물리 Identity가 동일하다는 증거가 아니다. 실제 감사 내부 총 경과시간은 대화 시각으로 추정하지 않았다.

### 5.3 상세 분야별 실제 Disposition (각 Session 동일)

| 분야 | OBSERVED | PARTIAL | N/A | 기타 제한 |
|---|---:|---:|---:|---|
| BACKUP | 22 | 0 | 7 | — |
| CONFIGURATION | 13 | 0 | 0 | — |
| DOCKER | 3 | 3 | 8 | — |
| GUEST_OS | 17 | 14 | 3 | 미시도 3 |
| GUEST_OTHER | 38 | 16 | 0 | 미시도 3 |
| HOST_OTHER | 43 | 7 | 0 | — |
| NETWORK | 23 | 6 | 9 | 미시도 2 |
| PBS | 1 | 9 | 54 | — |
| RUNTIME | 48 | 12 | 0 | 접근 불가 7, 미시도 1, 불확실 1 |
| SMART_USB | 2 | 1 | 6 | 미지원 1 |
| STORAGE | 24 | 3 | 0 | 미시도 1 |
| 합계 | 234 | 71 | 87 | 19 |

Docker와 PBS의 일부 Source가 OBSERVED인 사실은 모든 실제 상세 요청의 성공을 의미하지 않는다. 미해결 중요 범위는 7~8절에 별도로 기록한다.

### 5.4 안전성·Resource 계약

| 제한 | 값 | 실제 인수 증거와 한계 |
|---|---|---|
| 전체/수집/종료 예산 | 24h / 23h / 1h | 기존 계약 유지, 전체 실제 시간 별도 미검증 |
| 병렬성 | Serial 1 | 기존 실행 계약 유지 |
| CPU | 논리 CPU 하나의 25% | 구성 및 기록 검수 |
| Batch Wall | 600초 | 두 기록 최댓값 모두 이내 |
| Batch CPU Soft/Hard | 60초/90초 | 두 기록 최댓값 모두 이내 |
| Memory High/Max | 256/512 MiB | 구성 확인, 실제 최대 메모리 사용량 미검증 |
| Swap/PID | 0 / 32 | 구성 계약 유지 |
| Raw/Session | 4/6 GiB | 기존 보존 계약 유지 |
| Free Reserve | max(2 GiB, 10%) | 기존 Preflight 계약 |
| Metadata | 64 KiB | 기존 상한 유지 |

두 Session에서 동일 기록 Guest 및 `process-names`의 불확실 실행 이후 동일 Target의 후속 10개 Unit에 Release가 없음을 확인했다. 참조된 Host Containment는 검증되었으나 Guest 내부 원격 명령 종료는 미확인이다. 두 Session에서 `p2-zfs-snapshots`의 Projection 거부가 동일 Source로 확인되며 원본 입력 및 정확한 거부 원인은 미확인이다. 무한 반복이나 새 자동 Retry는 하지 않았다.

### 5.5 STEP09-E·개인정보 Z·A04

STEP09-E 전체 및 최소 보완 검수는 기존 봉인 자료에 대한 메타데이터 읽기 전용 검수였다. A04는 별도 승인으로 기존 TEST-05 봉인 자료의 공식 Comparator 오프라인 Replay 및 비공개 기대값·비교 결과 저장을 수행했다. 신규 실제 수집은 아니다.

| 도구 | 오프라인 시험 | 실제 사용자 반환 결과 |
|---|---:|---|
| STEP09-E 전체 검수 | 22/22 | COMPLETE |
| STEP09-E 최소 보완 | 14/14 | COMPLETE |
| A04 비교 Launcher | 19/19 | COMPLETE / 공식 Comparison 검증 |

오프라인 시험은 합성 자료·계약·모의 원격 실행을 포함하며 실제 운영 결과와 구분한다. Z는 각 Session 선택 Capture 193개, Result 193개, Projection 138개, 원본 비보존 138개, 빈 stderr 및 Hash 결합 138/138, 원본 Digest 생략 110개, 비정상/누락 Metadata 0개로 기록됐다. 기존 오프라인 Z 및 저장 Replay와 결합한 `Z_PASS_BOUNDED`이며 전체 비공개 내용 전수 검사는 아니다. 실제 값·비공개 Raw·Guest Identity·개인 경로를 이 보고서에 포함하지 않는다.

A04는 Blueprint 정본 `66987355e08142830d7f00f8c5f0839c6ea96936`의 R-042/D-101 및 R-047/D-106에서 기대값을 독립 도출했다. 실제 역할은 운영자 확인에 의존하며 Generation·Admission·Manifest를 결합했다.

| 기대 비교 | Phase | 기대값 | 결과 |
|---|---|---|---|
| 1등급 LXC 비특권 | declared | true | MATCH |
| 동일 역할 LXC 비특권 | current | true | MATCH |
| 동일 역할 LXC 비특권 | effective | true | UNKNOWN |
| 선택 Workload 자동 시작 | declared | false | MATCH |

공식 검증 및 Replay, 비공개 결과 저장과 증거 불변성은 통과했다. Effective UNKNOWN은 의도된 의미 계약이며 실제 전체 격리·물리 Identity·전체 Inventory를 입증하지 않는다. A04 실제 비교의 재실행은 정상 경로에서 필요하지 않다.

## 6. 역사적 38개 Field의 최종 처분

최초 E의 1/6/31 분류에서 Source 검수 후 1/6/18/13, 보완 검수 후 최종 1/10/18/9로 재분류했다. 역사적 기록은 변경하지 않았다. 29개는 관측 가능·표현 개선 또는 근거 있는 Report 제한으로 설명했으며, 29개 실제 값 확보를 의미하지 않는다.

| 분류 | P9 | D7 | I12 | L10 | 합계 |
|---|---:|---:|---:|---:|---:|
| 신규 관측 가능 | 1 | 0 | 0 | 0 | 1 |
| 표현 개선(값 동등성 없음) | 7 | 0 | 0 | 3 | 10 |
| 근거 있는 관측 제한 | 0 | 7 | 4 | 7 | 18 |
| 미해결 | 1 | 0 | 8 | 0 | 9 |
| 입증된 신규 결함 | 0 | 0 | 0 | 0 | 0 |
| 합계 | 9 | 7 | 12 | 10 | 38 |

| 기존 분야·Field 묶음 | 수 | 최종 분류 및 근거 |
|---|---:|---|
| P: reported_disk_model | 1 | 표현 개선: Model 4/4 관측, Cohort/물리 동일성 미입증 |
| P: pool_capacity_size, pool_allocated, pool_free | 3 | 표현 개선: 표시 단위, 정확한 바이트 아님 |
| P: rows_observed | 1 | 신규 관측 가능 |
| P: qualified_paths, unqualified_paths | 2 | 표현 개선: 절대경로 집계와 역사적 엄격한 적격성 구별 |
| P: declared_disk_slots | 1 | 표현 개선: 기존 선언 Disk Label 1개 Scope, Typed Slot 아님 |
| P: declared_passthrough_slots | 1 | 미해결: 실제 적용 및 Typed 증거 미확보 |
| D: storage_disabled | 1 | 관측 제한: 6개에서 명시값 미확보, 기본값 추정 금지 |
| D: firewall_enable, firewall_ebtables, firewall_nftables, policy_in/out/forward | 6 | 관측 제한: 명시값과 실제 적용 상태 미확보 |
| I: snapshot_used_bytes, snapshot_referenced_bytes, snapshot_creation_epoch | 3 | 미해결: 반복 PARSE_FAILED/원본 비보존 |
| I: bounded_unplanned_inspect_count | 1 | 미해결: 적용 가능한 Docker 3개 Scope 실패 |
| I: acl_scope, acl_principal_type, acl_role, acl_propagate | 4 | 관측 제한: Caller-visible 빈 ACL 1개, 나머지 미확인/미적용 |
| I: snapshot_type, backup_time_epoch, snapshot_protected, verification_state | 4 | 미해결: 적격 Native PBS Summary/요청별 증거 없음 |
| L: USB SMART id, reported_flags, reported_current, reported_worst | 4 | 관측 제한: Identity 미적격/Bridge 미지원/미적용 |
| L: backup_artifact_size_bytes, backup_artifact_mtime_ns | 2 | 관측 제한: 적격 수집 Row 없음, 전체 Backup 부재 아님 |
| L: firmware_version | 1 | 관측 제한: 가시 NIC 4개 값 미확보, 정확한 원인 미확인 |
| L: HAOS Supervisor load, active, sub | 3 | 표현 개선: 대체 Supervisor Alias 1개 Scope, 역사적 Alias 값 동등성 미입증 |

## 7. Blueprint 관계 계약과 잔여 제한

| 계약 | 실제 증거 (Session별, A04는 TEST-05) | 판정 |
|---|---|---|
| A01 | 선언 Membership 11, Mount Metadata 10, Backend Match 0, Docker Inspect Detail 0 | PARTIAL_BOUNDED / STEP10 |
| A02 | Typed Current 10, Workload 귀속 0, Ancestor Limit 0; 상태 8 ACCESS_UNAVAILABLE, 3 N/A, 1 UNKNOWN | PARTIAL_BOUNDED / STEP10 |
| A03 | Backup Job/Storage 참조 1, 가시 Task 90, Caller-visible ACL 빈 결과 1, 적격 Snapshot/Artifact 없음 | PARTIAL_BOUNDED / STEP10 |
| A04 | 실제 4개 Typed 비교, MATCH 3, DIFFERENT 0, UNKNOWN 1 | ACTUAL_PASS_BOUNDED |

A01의 Backend `OTHER` 11개는 검수 집계 분류의 한계도 포함한다. A03의 PBS Summary 부재는 실제 설정된 대상이 0개이거나 가시 Snapshot이 비어 있다는 증거가 아니다. 실제 복구 가능성이나 Backup 데이터 포함, 물리 장치 Identity, 실효 Resource/격리 상태는 인수되지 않았다.

### 7.1 이관할 9개 Field와 중요도

| ID | Field | 중요도 및 남은 증거 |
|---|---|---|
| C02 | declared_passthrough_slots | 조건부 적용 여부 및 Typed 선언/Current 확인 |
| C06 | snapshot_used_bytes | 중요 관측 공백, 적격 Snapshot 또는 근거 있는 제한 |
| C06 | snapshot_referenced_bytes | 동일 |
| C06 | snapshot_creation_epoch | 동일 |
| C03 | bounded_unplanned_inspect_count | 중요 필수 범위 공백, 적용 가능한 고정 Docker GET/요청 결과 |
| C04 | snapshot_type | 중요 필수 범위 공백, 승인 PBS 요청 및 가시성 |
| C04 | backup_time_epoch | 동일 |
| C04 | snapshot_protected | 동일 |
| C04 | verification_state | 동일 |

현재 신규 입증 제품 결함은 0건이지만, 중요 미해결 범위가 없다는 뜻은 아니다. 승인된 A안에 따라 위 공백을 현재 Host 종료의 특정 이관 예외로만 처리했다. STEP10의 최종 인수에서는 중요한 미설명 필수 공백을 그대로 차단 조건으로 유지한다.

### 7.2 기술·증거·CI 제한 등록부

| 제한 | 보존·관리 방침 |
|---|---|
| R-BAK19-01 | Dedicated Fixed Python 3.11 600.003초 Timeout 및 역사적 실패·원인 미규명 보존. 일반 CI 성공으로 소급 변경 금지 |
| RR06 | STEP08 필수 Native 기능 검증 CLOSED_BOUNDED; 역사적 Timing 제한 별도 유지 |
| TEST-03 | 소비 실패·미봉인 Session 보존, 적격 감사 또는 승인 재사용 금지 |
| TEST-02 | 기존 승인 요약 재사용, 원본 Archive 미발견. 삭제/손실 또는 새 원본 검증으로 간주 금지 |
| TEST-05 Transport | 원본 Transport Digest 독립 증거 미확보, 승인된 Retained Plan 결합 및 제한 보존 |
| Guest 원격 종료 | Host Containment·Target Stop과 원격 완료를 분리. 원격 완료 UNKNOWN |
| ZFS Projection | 거부 입력 원본 비보존, 정확한 원인 추정 금지 |
| 전체 Inventory/동일성 | 고정 페이지 및 Endpoint 일치 ≠ 원자적 Snapshot, 값 동일성, 물리 장치 동일성 |
| Resource | 기록 CPU/Wall 검증 범위에 한정, 실제 Memory Peak·모든 Runtime 상황 보장 아님 |
| 개인정보 | Z 선택 Metadata 및 기존 증거에 대한 제한 인수, 전체 비공개 내용 재검증 아님 |
| Optional Worker | 비활성 유지, 생산 운영·자동 배포 인수 아님 |
| 실제 환경 관계 | 지원·버전·접근 제한과 효과·복구·가시성의 의미 구분 유지 |

## 8. 공식 종료·동결·정확한 기준선

2026-12-23 사용자 A안 승인으로 Checklist §10에 따른 특정 제한 이관 개정을 적용했다. §9의 중대한 필수 범위 공백 조건을 현재 Host의 지정 이관 항목에 대해서만 제한적으로 변경했다. 개인정보, 자원, Trust, Target, 승인 원장, Integrity, Replay, Fail-closed는 완화하지 않았다.

| 17개 종료 조건 | 최종 처분 |
|---|---|
| 01 정확한 Main/Kit, 02 별도 승인·Trust·Target | PASS_BOUNDED |
| 03 첫 상세 감사, 04 독립 반복 | ACTUAL_ACCEPTED_BOUNDED_WITH_DEFERRED_DETAIL |
| 05 Host/VM/LXC, 07 Storage/Network/Hardware/Guest | REVIEW_COMPLETE_BOUNDED (C02/C06 잔여 포함) |
| 06 Docker/PBS | ACCEPTED_WITH_DEFERRED_DETAIL |
| 08 A01~04 | A04 PASS_BOUNDED, A01~03 DEFERRED_DETAIL |
| 09 역사적 38개 | REVIEW_COMPLETE_38_CLASSIFIED_9_UNRESOLVED |
| 10 읽기 전용·저자원, 11 Z, 12 원장/History, 13 Integrity/Replay | PASS_BOUNDED |
| 14 역사적 의미 비교 | REVIEW_COMPLETE_BOUNDED_HISTORICAL_SUMMARY |
| 15 차단 결함·필수 공백 | OWNER_APPROVED_SPECIFIC_MATERIAL_GAP_DEFERRAL |
| 16 사용자 승인 | OWNER_APPROVED |
| 17 Governance/Linear 종료 | CLOSED / 원격 재조회 완료 |

17개 처분 확정은 17개 모두 무제한 PASS를 의미하지 않는다. BAK-25의 Done을 실제 재조회했고 BAK-26은 Backlog이다. 기존 Host 기준선의 동결은 참조 및 운영 인수 기록의 동결이며 실제 Host를 새로 변경하거나 MVP03 전체를 최종 릴리스한 것이 아니다.

| 항목 | 정확한 값 |
|---|---|
| MVP03 제품 Main | `f4fbd4926ef4e701a4260f569b89db15747abb4f` |
| Git Tree | `4a3d1dc685a4da6a1c10bde7812b01b540b28a47` |
| Release ID | `v0.5.57-f4fbd4926ef4` (Native 서명 Bundle 식별자; 공개 Release/Tag 발행 아님) |
| Native Linux Kit | Artifact 17504027917, 978,197 bytes |
| Linux Kit SHA-256 | `7206fe860be4dc601537af77fe28c5f75b7cc0996708062e52bdc27e92dd5adf` |
| Linux Kit Inner SHA-256 | `c54f12802e28540fe5dbc14977448a568ab4152e1a554ea36df6ce22f352eb1f` |
| Kit Manifest SHA-256 | `30ec2ff5609b2fcd6de14ad62ff1896edd62cd997791b4ac7bf6989acd38ce04` |
| Native Windows Review Kit | Artifact 17503182650 |
| Profile | `personal-local-v3` |
| Blueprint Pin | `66987355e08142830d7f00f8c5f0839c6ea96936` |
| Canonical Governance Branch | `docs/mvp03-universal-scope-20261218` |
| 사용자 승인 Commit | `30d3e281be2f9df95a87ed72e8ce78c001dbca0c` |
| 최종 종료 영수증 및 HEAD | `069c3781a7cb9a581cb50ee9606cb26f2189f51a` |
| Governance Tree | `aefd30f02c5edc8909185b9acabddf4b8148af55` |
| Production / Auto Deploy / Worker | HOLD / DISABLED / DISABLED |

종료 과정의 두 Governance Commit은 네 공식 문서에 +80/-0줄을 추가했다. Main은 변경하지 않았으며 당시 해당 Commit에 대한 Push Workflow Run 조회 결과는 0개였다. 최종 기록은 다음 실제 Blob을 참조한다.

| 문서 | Blob SHA |
|---|---|
| STEP09 Minimum Acceptance Checklist V1 | `fe8f7be15678a9c57774a4523b92aad1ff865b84` |
| Acceptance Register | `a9dd63da3c10a987d787972651e53739ae71cf66` |
| Residual Register | `9d4d57399b2a408432863cf3859fd656ed62252c` |
| Minimum Remaining Delivery | `e7e5c209675d3000d96b7581ddef88942ac5c5a6` |

## 9. STEP10 최종 운영 인수 계획

현재 BAK-26은 `BLOCKED_ENVIRONMENT_NOT_READY_OR_SEPARATE_APPROVAL` 상태이다. 실제 계획된 재구축 Host가 준비된 시점에만 진행한다. 제품 개발을 끝내기 위한 강제 재구축, 현재 서비스 중단, 데이터 삭제 또는 대체 시험환경 구축은 승인되지 않았다.

| 순서 | 최소 절차 | 완료 증거/승인 경계 |
|---|---|---|
| A | 실제 재구축 환경 준비 및 역사적 증거 분리 | 기존 Session/History 보존, 신규 권한으로 복원하지 않음 |
| B | 신규 대상 읽기 전용 Preflight | PVE 버전, Target, Resource, Trust, 기존 적용 가능 Source 확인; 별도 승인 |
| C | 정확한 Native Kit 설치 및 Trust | v0.5.57 Pin 재확인, 대상 적합 Trust, 설치·서명 별도 승인 |
| D | TEST-06 신규 독립 실행 | 새로운 one-use Plan/Approval, 실제 감사 정상 경로 1회, 자동 Retry 금지 |
| E | 실제 운영 인수 | 봉인/Replay/History/동적 Discovery/안전/Z 및 잔여 9개 Field와 A01~03의 개별 중요도 평가 |
| F | STEP10 및 MVP03 최종 동결 | 별도 실제 인수 승인과 별도 최종 동결/릴리스 승인, 공식 기록 후 BAK-26 종료 |

TEST-06은 기존 승인 범위 내에서 적격 실제 값 또는 근거 있는 관측 제한을 확인한다. 모든 값을 강제 확보하거나 지원되지 않는 Adapter를 도입하지 않는다. 신규 Token·권한 확대·서비스 활성화·기존 폐기 입력 복구·복구 테스트는 이 계획 자체로 승인되지 않는다. 기존 A04 증거는 유지하고 신규 대상 비교가 반드시 필요한 경우에만 별도 승인한다. 중대한 미설명 필수 공백이 남으면 최종 인수를 보류하며, 실제 차단 제품 결함이 입증된 경우만 최소 교정·검증을 별도 승인한다.

## 10. 최종 성과 평가

MVP03의 완료된 개발은 단순한 수집 항목 증설이 아니라 안전한 감사 실행, 제한의 정확한 표현, 기존 History와 봉인 증거를 활용하는 실제 검수, 독립 정책 기대값과의 비교까지 연결한 운영 체계이다. 실제 실패를 보존하고 재현 가능한 최소 교정을 적용한 후 동일 버전의 두 실제 PARTIAL 결과를 제한적으로 인수했다. 현재까지의 기술적 성과는 기존 Host에서 재현된 범위로 충분히 기록되었으므로 같은 감사나 CI를 반복하는 작업은 종료한다.

현재 남은 것은 예정된 재구축 Host에서의 별도 운영 인수와 최종 제품 동결이다. 이번 보고서는 STEP09까지의 최종 보고서이자 STEP10의 입력이며, BAK-26을 종료하거나 실제 운영 권한을 부여하지 않는다.

## 11. 근거 문서 및 재현 가능한 참조

아래 링크는 작성 시 재조회한 정본 Commit 또는 이전 검증에 기록된 고정 식별자이다. 개별 비공개 원본이나 접근 자격 증명을 포함하지 않는다.

- [최종 Governance HEAD 및 종료 영수증](https://github.com/mozzibara/PVE-DeepAudit/commit/069c3781a7cb9a581cb50ee9606cb26f2189f51a)
- [사용자 승인·제한 개정 Commit](https://github.com/mozzibara/PVE-DeepAudit/commit/30d3e281be2f9df95a87ed72e8ce78c001dbca0c)
- [Acceptance Register](https://github.com/mozzibara/PVE-DeepAudit/blob/069c3781a7cb9a581cb50ee9606cb26f2189f51a/docs/governance/MVP03-ACCEPTANCE-REGISTER-2026-12-19.md)
- [Residual Register](https://github.com/mozzibara/PVE-DeepAudit/blob/069c3781a7cb9a581cb50ee9606cb26f2189f51a/docs/governance/MVP03-RESIDUAL-REGISTER-2026-12-19.md)
- [Minimum Remaining Delivery](https://github.com/mozzibara/PVE-DeepAudit/blob/069c3781a7cb9a581cb50ee9606cb26f2189f51a/docs/governance/MVP03-MINIMUM-REMAINING-DELIVERY-2026-12-20.md)
- [STEP09 Checklist와 제한 개정](https://github.com/mozzibara/PVE-DeepAudit/blob/069c3781a7cb9a581cb50ee9606cb26f2189f51a/docs/governance/MVP03-STEP09-MINIMUM-ACCEPTANCE-CHECKLIST-V1.md)
- [Universal Scope V1](https://github.com/mozzibara/PVE-DeepAudit/blob/069c3781a7cb9a581cb50ee9606cb26f2189f51a/docs/governance/MVP03-UNIVERSAL-SCOPE-V1.md) 및 [Minimum Operational Acceptance V2](https://github.com/mozzibara/PVE-DeepAudit/blob/069c3781a7cb9a581cb50ee9606cb26f2189f51a/docs/governance/MVP03-MINIMUM-OPERATIONAL-ACCEPTANCE-V2.md)
- [MVP03 통합 개발 PR #164](https://github.com/mozzibara/PVE-DeepAudit/pull/164), [Pressure–Batch 교정 PR #165](https://github.com/mozzibara/PVE-DeepAudit/pull/165), [v0.5.57 Main](https://github.com/mozzibara/PVE-DeepAudit/commit/f4fbd4926ef4e701a4260f569b89db15747abb4f)
- [최종 Native Worker-free](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/50954942197), [General Tests](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/50954942131), [Dedicated Fixed Suite](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/50954942249), [후속 Bootstrap](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/50956625518), [Native Kit](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/50954942103)
- [HomeLab Blueprint 정본](https://github.com/mozzibara/homelab-blueprint/tree/66987355e08142830d7f00f8c5f0839c6ea96936)
- [BAK-25 종료](https://linear.app/bakedsubak/issue/BAK-25), [BAK-26 잔여 인수](https://linear.app/bakedsubak/issue/BAK-26)

---

**문서 작성 제한:** Markdown 단일 보고서로 구성했으며 기존 공식 문서의 요약·재구성이다. 사용자 요청에 원격 저장 지시가 없어 GitHub 및 Linear는 읽기만 수행했다. 신규 감사·서명·Replay·Raw 외부 반출·제품 변경·CI 실행·자동 배포는 수행하지 않았다. 신규 사용자 승인 또는 새로운 운영 권한을 생성하지 않는다.
