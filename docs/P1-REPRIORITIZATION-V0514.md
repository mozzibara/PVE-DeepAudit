# v0.5.14 — P1 중요도 재평가 및 1차 구현 기록

기준: [v0.5.13 P0 7개 기능 원본 대조](P0-SEVEN-UPSTREAM-SOURCE-PARITY-V0513.md), `main@a1d2bdaf319b686291c49eb1901261de5e68815b`.

## 결론

P0 소스 재감사에서 남은 항목을 **14개 독립 P1 구현·실장비 관문으로 세분화**하였다. 단순한 프로젝트 인지도 순위가 아니라 진단 정확성·운영 효용·구현 가능성·상류 증거를 평가했다.

**점수(0–100)** = 20 × [0.40 × 오판 위험(1–5) + 0.30 × 운영 효용(1–5) + 0.20 × 구현 용이성(1–5) + 0.10 × 소스 근거 신뢰성(1–5)]. 순위는 개발 계획상 전문가 판단이며, SMART 실패 확률·실제 안정성 통계가 아니다.

| 순위 | 원래 기능 | 세부 미구현 항목 | 점수 | 현재 상태 |
|---:|---|---|---:|---|
| 1 | F03 | PBS 개별 아티팩트 마지막 검증 실패 | **100** | `implemented-branch` |
| 2 | F04 | 연결 클론 부모 볼륨 참조 | **96** | `implemented-branch` |
| 3 | F08 | PVE task 페이지의 종료 페이지/전체 건수 모순 | **94** | `implemented-branch` |
| 4 | F09 | PVE 백업 next-run/repeat-missed 선언 정보 | **86** | `implemented-branch` |
| 5 | F03 | PBS 네임스페이스별 검증 시각·ACL·청크 증거 | **84** | `requires-live-api-contract` |
| 6 | F04 | 노드·스냅샷 전역 볼륨 참조 도달 범위 | **82** | `requires-permissioned-live` |
| 7 | F08 | 다중 VM vzdump 로그의 게스트별 끝 상태 검증 | **82** | `next-code-candidate` |
| 8 | F03 | 실제 독립 PBS 복원 검증 | **80** | `manual-operator-approved-gate` |
| 9 | F05 | SDN 노드 상태·유효 방화벽 정책 교차 검증 | **78** | `next-code-candidate` |
| 10 | F07 | ZFS by-id/udev 안정 디스크 매핑과 JSON 출력 지원 | **78** | `next-code-candidate` |
| 11 | F09 | 백업 풀 멤버십의 실제 VMID 포함 판정 | **76** | `next-code-candidate` |
| 12 | F14 | USB SAT/UASP 및 제조사·펌웨어별 SMART 증거 | **72** | `requires-local-enclosure` |
| 13 | F05 | OVS trunk/QinQ 및 런타임 패킷 경로 | **64** | `requires-live-network` |
| 14 | F09 | 일정 표준 시간대/DST 실제 스케줄 시뮬레이션 | **58** | `next-code-candidate` |

## 1차 P1 코드 구현 (F03 / F04 / F08 / F09)

**F03 — PBS 마지막 검증 실패:** [`PBSPlugin.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/Storage/PBSPlugin.pm)에서 선택적으로 반환되는 개별 스냅샷 `verification.state`를 수집하는 v0.5.13 기능에 이어, 호출자가 실제 확인 가능한 아티팩트의 `failed` 관측에 대해 `PBS_VISIBLE_ARTIFACT_LAST_VERIFY_FAILED` 경고를 추가했다. 인증이 허용한 스토리지 아티팩트 범위에만 한정하고 복원 실패를 단정하지 않는다. UPID·실제 볼륨 ID·암호화 키 지문은 메트릭에 남기지 않는다.

**F04 — 연결 클론 부모 볼륨 참조:** [`Content.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/API2/Storage/Content.pm)의 선택적 `parent` 볼륨 ID를 **사전 영속화 단계에서 세션별 HMAC**으로 변환하고, 관측된 클론의 부모는 단순한 미사용 후보에서 제외한다. 잘못된 `parent`는 전체 투영을 거부한다. 스냅샷·복제본·다른 노드 가시성은 여전히 `UNKNOWN`, `deletion_safe=False`.

**F08 — PVE 작업 목록 페이지 완전성:** [`PVE/API2/Tasks.pm`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Tasks.pm)의 `start`, `limit`, `source`, `since`, `until`, 권한별 `total` 개념에 근거하여 다음 모순을 보고한다: **최종 짧은 페이지 건수와 안정적인 서버 total 불일치**, **관측 건수보다 작은 total**, **종료 페이지 뒤 추가 페이지 존재**. 총 건수가 일치하더라도 ACL/offset 경합으로 인한 누락은 배제할 수 없어 `gap_free_proven=False`를 유지한다. v0.5.13의 `source_complete`·`task_history_complete` 값도 완전성을 암시하지 않도록 항상 `False`로 보수화하고 관측된 페이지 품질을 별도 필드로 제공한다.

**F09 — 백업 스케줄 선언:** [`PVE/API2/Backup.pm`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Backup.pm)의 `next-run`(선택적 Unix epoch), `repeat-missed`(선택적 boolean)를 엄격한 값 검증 후 인식한다. 게스트에 적용되는 작업의 가장 빠른 **선언된** 실행 시각과 missed-retry 설정을 제공하되, 실제 백업 수행·알림 전송·timezone/DST 계산을 증명하지 않는다.

해당 변경들은 읽기 전용 GET/수집 후 분석만 수행한다. 외장 USB DAS 절전 방해 위험이 있는 `--volume-inventory`는 **기본 비활성화**로 유지한다. 볼륨 삭제, `zpool scrub`, 강제 RAID 재동기화, VM 시작/종료, PBS 복원 시도는 추가하지 않았다.

## 후속 개발 관문

**코드로 진행 가능한 항목:** `Pulse` 기준 번호 연속성을 확인하는 게스트별 `vzdump` 로그 판정, PVE 노드 SDN 상태 + 방화벽 backend 세대 분리, OpenZFS 구조화된 출력/안정적 디스크 연결, 공식 `get_included_guests` 풀 멤버십, 캘린더/표준 시간대 판정. 각 기능은 개별 상태와 테스트를 요구한다.

**실장비·권한 의존 항목:** PBS 최신 namespace/chunk 검증 API와 ACL, 모든 노드 및 복제/스냅샷 참조, USB UASP 브리지의 WWN/serial 재연결 안정성, 실제 OVS packet path, 독립 복구 대상의 PBS 복원. 승인 없는 자동화로 확장하지 않는다.

## 회귀 검증

`tests/test_p1_evidence_correctness.py`에 P1 신규 13개 테스트를 추가했다. 출처별 실패 검증 상태, 백업 성공과 복원의 구분, 링크 부모 ID 개인정보 보호, 미열거 부모, PVE total 불일치·중복 페이지, 노드별 예약과 유효/비정상 `next-run`, 비활성 예약을 시험한다. 기존 P0 테스트들도 그대로 실행한다.

```bash
python -m compileall -q src tests
python -m pip check
python -m unittest discover -s tests -v
```

GitHub Actions는 Python 3.11 및 3.13 환경에서 수행한다. **실제 PVE 8/9, PBS 현재 프로덕션 릴리스, USB DAS 전원·UASP 실측 및 복원 연습은 이 CI에 포함되지 않는다.**

모든 점수·우선순위·진행 상태는 [기계 판독용 P1 JSON](P1-REPRIORITIZATION-V0514.json)에 보존한다.
