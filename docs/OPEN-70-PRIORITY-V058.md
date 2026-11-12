# PVE DeepAudit v0.5.8 — 70개 미해결 기능 재평가 및 개발 순서

**평가일: 2026-11-12.** 시작 기준: v0.5.7 `main@aacec1629597e5c11b3dce9f974ec9c3197dd581`.
원본 34개 부분 반영 출처·세부 기능: [레지스트리](../src/pve_deepaudit/data/feature_gaps_v1.json).
일대일 개별 점수·검수 조건·작업 계획: [70행 우선순위 JSON](../src/pve_deepaudit/data/feature_priority_v1.json).

## 평가 모델

- **중요도**(1–5): 보안·데이터 손실·복원 실패·건강 오판에 미치는 영향
- **실용성**(1–5): PVE 단일 노드, VM+LXC, USB 2-bay 보관·NAS 환경의 직접적 활용도
- **난이도**(1–5): 1=쉽고 빠른 코드·fixtures, 5=실장비/원본 구조 연구·현장 검수까지 어려움
- **총점 = 8×중요도 + 8×실용성 + 4×(6−난이도)**, 20–100점. 전문가 판단 기반 휴리스틱이며 성공확률/실제 기능 완성도를 의미하지 않음
- **실환경 필수 항목은 점수와 무관하게 별도 레인**. 70개 중 57개는 코드 우선순위, 13개는 외부 검수/운영자 증빙 레인.
- 상태가 변경되어도 점수는 자동으로 임의 수정하지 않는다. 검수 때 근거를 갱신한 후 레지스트리와 점수표를 함께 수정한다.

## 1차 실제 개발 범위 (A 레인)

| 기능 ID | 구현 | 제한 | 다음 완료 조건 |
|---|---|---|---|
| `UP04-token-policy` | root@pam 해시로 선택된 기존 PVE 읽기 전용 토큰 GET의 최소화된 권한 분리·만료 계수 확인 | 호출자 ACL로 숨은 토큰/계정은 모름; 전체 token policy 인증 아님 | PVE8/9에서 계정별 권한과 토큰 만료 실제 응답 확인 |
| `UP51-privileged-mount` | 이미 수집한 LXC `mpN`, `unprivileged` 설정으로 bind/device/관리형 볼륨 분류 및 정적 위험 경고 | host source 경로 저장 금지; mount namespace·idmap·실제 권한 검사 아님 | 실호스트의 mounts/idmap와 설정 일치 여부 확인 |

두 기능은 테스트를 늘렸지만 `partial`을 유지한다. 읽기 전용 audit만 실행하며 VM/LXC 시작/정지, ACL 수정, RAID/SMART 작업, 자동 복원은 수행하지 않는다.

## 2차 코드 후보 (B 레인)

- `UP02-vlan-semantics`: 브리지 VLAN 선언과 독립 런타임 관측을 추가하되 실제 패킷 도달성 주장 금지
- `UP04-tfa-by-user`: 호출자 범위별 사용자 MFA 계수·정책 상관관계; 복구 코드/사용자 ID 저장 금지
- `UP28-smart-timeseries`: 안전한 제조사별 속성/직전 보고서 추세; 동일 디스크 식별 안정성 필수
- `UP48-sentinel-dates`: 실제 백업 시각과 운영자 승인 기대 백업 시간을 분리 검증
- `UP53-pbs-acl`: PBS datastore/namespace별 가시성 표기; 전체 스토어 건강 선언 금지
- `UP40-schedule-aware`: 파일 기반 스캔 누락 점검을 명시적 일정 선언에 연결

## 코드로 착수 가능한 57개 기능 (총점 순)

| 전체 순위 | ID | 점수 | 중요도 | 실용성 | 난이도 | 현재 상태 | 개발 단계 | 평가 근거 |
| ---: | --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| 1 | `UP04-token-policy` | 96 | 5 | 5 | 2 | partial | A:code-wave1 | 루트 발급 토큰의 과도 권한·만료 정책 |
| 2 | `UP51-privileged-mount` | 96 | 5 | 5 | 2 | partial | A:code-wave1 | LXC 바인드·디바이스 마운트와 특권 모드 위험 |
| 3 | `UP02-vlan-semantics` | 92 | 5 | 5 | 3 | partial | B:code-wave2 | VM/LXC VLAN 정책·물리 네트워크 오연결 탐지 |
| 4 | `UP04-tfa-by-user` | 92 | 5 | 5 | 3 | partial | B:code-wave2 | 계정별 MFA 누락 위험 |
| 5 | `UP48-sentinel-dates` | 92 | 5 | 5 | 3 | missing | B:code-wave2 | 백업 기대 시각과 실제 복원점 간 차이 |
| 6 | `UP03-backup-snapshot` | 88 | 5 | 5 | 4 | missing | C:prioritized | 일회성 성공 로그 대신 실제 복구 가능성 증빙 |
| 7 | `UP28-smart-timeseries` | 88 | 5 | 5 | 4 | partial | B:code-wave2 | 디스크 고장 징후 증가 추세의 안정적 비교 |
| 8 | `UP53-pbs-acl` | 88 | 5 | 5 | 4 | partial | B:code-wave2 | PBS 저장소 가시성 오판 예방 |
| 13 | `UP29-vendor-model` | 84 | 5 | 5 | 5 | missing | C:prioritized | 모델별 SMART 해석에는 공급자 근거가 필요 |
| 14 | `UP31-history-variance` | 84 | 4 | 5 | 3 | partial | C:prioritized | 카운터 reset/장치 재활용으로 인한 오탐 방지 |
| 15 | `UP46-offset-drift` | 84 | 5 | 5 | 5 | missing | C:prioritized | 백업 목록 offset 기반 누락 증명 위험 |
| 17 | `UP47-proof-chain` | 84 | 5 | 5 | 5 | missing | C:prioritized | 백업·verify·restore 증거 일치성 확보 |
| 22 | `UP03-chain-context` | 80 | 4 | 5 | 4 | partial | D:later | 접속할 TLS 체인 신뢰도와 실제 원격 접근 구분 |
| 23 | `UP10-pbs-provenance` | 80 | 5 | 4 | 4 | partial | D:later | PBS 저장소별 권한 범위와 검증 진실성 확보 |
| 24 | `UP21-acl-metrics` | 80 | 4 | 4 | 2 | partial | D:later | API 누락 지표를 건강 오탐으로 방치하지 않음 |
| 25 | `UP26-offsite-copy` | 80 | 5 | 4 | 4 | missing | D:later | 별도 위치 존재·변경 불가 보호의 독립 증거 |
| 26 | `UP34-db-timestamp` | 80 | 4 | 4 | 2 | missing | D:later | 외부 Trivy DB 최신성 검증을 먼저 확보 |
| 27 | `UP40-schedule-aware` | 80 | 4 | 4 | 2 | partial | B:code-wave2 | 스캔 누락 탐지 기준을 명시적 일정에 연결 |
| 28 | `UP48-topology` | 80 | 5 | 4 | 4 | missing | D:later | PBS namespace/replication 관계와 사본 확인 |
| 29 | `UP53-pbs-topology` | 80 | 5 | 4 | 4 | missing | D:later | 백업 사본과 namespace 관계의 실체 확인 |
| 30 | `UP20-ups-arc` | 76 | 4 | 4 | 3 | missing | D:later | UPS 가용성 및 ARC 상태의 읽기 전용 확인 |
| 31 | `UP25-per-node-alert` | 76 | 4 | 4 | 3 | partial | D:later | 백업 일정과 실제 수행 일자 비교 |
| 32 | `UP42-osv-db` | 76 | 4 | 4 | 3 | missing | D:later | OSV 결과의 시점·DB 출처가 필수 |
| 33 | `UP50-guest-schema` | 76 | 4 | 4 | 3 | partial | D:later | QGA 버전별 실패/필드 조합 검증 |
| 34 | `UP52-runtime-drift` | 76 | 4 | 4 | 3 | partial | D:later | Codex CLI 옵션 변경을 안전하게 추적 |
| 35 | `UP01-orphan-volume` | 72 | 4 | 4 | 4 | missing | D:later | 고아 볼륨에 따른 저장소 낭비·복구 혼선 |
| 36 | `UP07-compose-health` | 72 | 3 | 4 | 2 | partial | D:later | Docker 상태를 실제 건강 보증으로 오판하지 않도록 개선 |
| 37 | `UP21-timeseries` | 72 | 4 | 4 | 4 | missing | D:later | 누적 자원 추세로 이상 징후 확인 |
| 38 | `UP22-runtime-health` | 72 | 3 | 4 | 2 | partial | D:later | Docker 런타임 건강 신호 정합성 |
| 39 | `UP07-inspect-readonly` | 68 | 3 | 4 | 3 | missing | E:backlog | 컨테이너 헬스체크 구조 정보와 설정 최소화 |
| 41 | `UP33-cve-join` | 68 | 4 | 4 | 5 | missing | E:backlog | 취약점 조인 시 DB 최신성·패키지 식별 중요 |
| 42 | `UP43-epss-kev` | 68 | 3 | 4 | 3 | missing | E:backlog | 외부 최신 KEV·EPSS 확인 필요 |
| 43 | `UP49-task-cursor` | 68 | 4 | 4 | 5 | missing | E:backlog | PVE API 무한 이력 보장 불가능한 범위 |
| 44 | `UP01-kernel-reboot` | 60 | 3 | 3 | 3 | missing | E:backlog | 재부팅 필요 여부를 추정하지 않는 커널 정합성 확인 |
| 46 | `UP38-rule-provenance` | 60 | 3 | 3 | 3 | partial | E:backlog | 정책 결과와 출처·버전 추적 |
| 47 | `UP39-policy-exceptions` | 60 | 3 | 3 | 3 | missing | E:backlog | 사용자 승인 예외 이력과 규칙 개정 관리 |
| 50 | `UP01-diagnostic-catalog` | 56 | 3 | 3 | 4 | partial | E:backlog | 원본 규칙의 적용성별 근거 매핑 |
| 51 | `UP02-historical-network` | 56 | 3 | 3 | 4 | missing | E:backlog | 추세 관측은 유용하나 실시간 장애 감지로 확대하면 위험 |
| 52 | `UP02-sdn-vnets` | 56 | 3 | 3 | 4 | missing | E:backlog | SDN 운영 시 중요하지만 단일 노드에서는 조건부 |
| 53 | `UP06-read-scope` | 56 | 3 | 3 | 4 | partial | E:backlog | 필요한 공식 GET만 엄격하게 확장 |
| 54 | `UP10-zfs-advanced` | 56 | 3 | 3 | 4 | missing | E:backlog | ZFS 사용시에만 ARC·vdev 지표 유용 |
| 55 | `UP23-benchmark-trace` | 56 | 3 | 3 | 4 | partial | E:backlog | PVE/Debian별 감사 규칙의 근거 관리 |
| 56 | `UP33-guest-inventory` | 56 | 3 | 3 | 4 | missing | E:backlog | 게스트 패키지 변경은 승인된 export로 추적 |
| 57 | `UP34-sbom` | 56 | 3 | 3 | 4 | missing | E:backlog | 파일 해시 기반 패키지·SBOM 대응 |
| 58 | `UP38-cpe` | 56 | 3 | 3 | 4 | missing | E:backlog | 플랫폼 오탐 없는 SCAP 적합성 판단 |
| 59 | `UP39-platform-mapping` | 56 | 3 | 3 | 4 | missing | E:backlog | Debian/PVE 정책 준거 확인 |
| 60 | `UP43-sbom-verify` | 56 | 3 | 3 | 4 | missing | E:backlog | 보안 스캔 대상 SBOM 신뢰 증명 |
| 61 | `UP32-dns-icmp` | 52 | 2 | 3 | 3 | missing | E:backlog | 이중화 없는 단일 노드 접속 장애 확인을 위한 옵션 |
| 62 | `UP31-full-collector` | 44 | 2 | 3 | 5 | missing | E:backlog | 모든 exporter 수집기를 가져오는 것은 범위 과다 |
| 63 | `UP42-reachability` | 44 | 2 | 3 | 5 | missing | E:backlog | 취약점 도달 가능성은 실행/소스 문맥 요구 |
| 64 | `UP14-sdn-network` | 40 | 2 | 2 | 4 | missing | E:backlog | 단일 노드 SDN 여부 확인 후 보강 |
| 65 | `UP22-agent-heartbeat` | 40 | 2 | 2 | 4 | missing | E:backlog | 추가 상주 에이전트 없이 제한적 구현 가능 |
| 66 | `UP40-fleet-sla` | 40 | 2 | 2 | 4 | missing | E:backlog | 단일 노드 환경 대비 다중 호스트 SLA 낮은 효용 |
| 67 | `UP23-full-audit` | 36 | 2 | 2 | 5 | missing | E:backlog | Lynis 전체를 복제하기보다 기존 수출 사용 |
| 68 | `UP28-sas-enumeration` | 36 | 2 | 2 | 5 | missing | E:backlog | 현재 SATA USB 목적 대비 SAS 확장 효용 낮음 |
| 69 | `UP51-full-runtime` | 36 | 2 | 2 | 5 | missing | E:backlog | 전체 LXC 실행 프로세스 감사는 외부 증빙 필요 |
| 70 | `UP05-cross-node` | 28 | 2 | 1 | 5 | missing | E:backlog | 단일 노드 범위에서 클러스터 다중 노드 비교 비실용 |

## 실제 장비·외부 승인 필요 항목 13개

| 전체 순위 | ID | 점수 | 중요도 | 실용성 | 난이도 | 현재 상태 | 개발 단계 | 평가 근거 |
| ---: | --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| 9 | `UP01-live-pve8-pve9` | 84 | 5 | 5 | 5 | blocked_external | external | 정확한 PVE 버전별 검증은 운영 장비 필수 |
| 10 | `UP03-acl-schema` | 84 | 5 | 5 | 5 | blocked_external | external | 권한별 PVE8/9 응답 실장비 확인 |
| 11 | `UP20-usb-sat-uasp` | 84 | 5 | 5 | 5 | blocked_external | external | 2베이 외장 케이스의 실제 SMART/UASP/독립 ID 검수 |
| 12 | `UP26-restore-run` | 84 | 5 | 5 | 5 | blocked_external | external | 설정 아카이브 복원 격리 검증 없이는 완결 불가 |
| 16 | `UP46-real-history` | 84 | 5 | 5 | 5 | blocked_external | external | PVE 실제 task 필터/권한 검증 |
| 18 | `UP47-restore-evidence` | 84 | 5 | 5 | 5 | blocked_external | external | 격리 복원 성공 없이 복구 확신 불가 |
| 19 | `UP49-pve-version` | 84 | 5 | 5 | 5 | blocked_external | external | PVE 8/9 권한 및 JSON 형태 실측 필요 |
| 20 | `UP52-sandbox-proof` | 84 | 5 | 5 | 5 | blocked_external | external | Codex 실행 권한·OS 격리 실환경 검수 |
| 21 | `UP53-verify-truth` | 84 | 5 | 5 | 5 | blocked_external | external | verify 완료와 복구 가능성의 차이 |
| 40 | `UP32-external-vantage` | 68 | 4 | 4 | 5 | blocked_external | external | 원격 관점 외부 인증서는 독립 머신 필요 |
| 45 | `UP25-history-exhaustive` | 60 | 4 | 3 | 5 | blocked_external | external | 보존·권한별 제약으로 무기한 수집은 실장비 필요 |
| 48 | `UP50-guest-stopped` | 60 | 4 | 3 | 5 | blocked_external | external | 정지 VM은 승인된 오프라인 증거 필요 |
| 49 | `UP51-stopped-ct` | 60 | 4 | 3 | 5 | blocked_external | external | 중단 CT 내부 조사에 오프라인 자료 필요 |

특히 P0 실환경 항목: `UP01-live-pve8-pve9`, `UP03-acl-schema`, `UP20-usb-sat-uasp`, `UP26-restore-run`, `UP46-real-history`, `UP47-restore-evidence`, `UP49-pve-version`, `UP52-sandbox-proof`, `UP53-verify-truth`.
코드 CI 통과는 이러한 항목의 상태를 바꾸는 근거가 아니다.

## 릴리스/검수 규칙

1. API/CLI 읽기만 가능한 제한 환경으로 기능을 설계하고 업스트림 저장소의 실제 관련 코드를 직접 재확인한다.
2. 데이터 경계와 부정 테스트를 구현한다: 결측/부정확한 응답, 권한 불가, 민감정보 포함, 경계 상한.
3. GitHub Actions Python 3.11·3.13에서 전체 테스트+CLI/비권한 모의 스캔 통과 후 PR을 병합한다.
4. 이번 릴리스부터 `feature-priorities --lane buildable --top 20`으로 목표를 조회한다. 완료 판정에는 실장비 확인과 코드 근거가 둘 다 필요할 수 있다.
5. 상태가 `partial`로 남은 항목을 `implemented_bounded`로 올릴 때에도 원본 전체 기능 완전성을 의미하지 않는다.
