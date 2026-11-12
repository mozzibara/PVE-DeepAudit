# v0.5.4 — 참고 저장소 53개 재검증과 부분 기능 정확성 개선

일자: 2026-11-12. 시작점: `main@e34483185110597c0151f0a3ae5e85fb855e2743`.
기준 목록: `docs/UPSTREAM-53-ONE-TO-ONE-V051.json`, `docs/UPSTREAM-53-IMPLEMENTATION-LOOP-V052.json`.
[53행 기계 판독 결과](UPSTREAM-53-REVALIDATION-V054.json).

## 1. 원본 소스 변화 탐지: 53/53

53개 원본의 **현재 기본 브랜치 루트 Git tree SHA**를 GitHub REST로 직접 조회해
이전 pinned 재귀 트리의 루트 SHA와 일대일로 비교했다. 조회 실패 0건.

- **변동 없음 50개**: 소스 트리가 앞선 v0.5.1 상세 감사와 동일하다.
  이는 기존 구현의 완전성 또는 실제 PVE 기능 동등성을 입증하지 않는다.
- **#41 `ytti/oxidized` 변경**: CHANGELOG, docs, lib, spec. PVE 외부
  네트워크 장비 구성 백업 서버이므로 원래 의도적 제외 유지.
- **#46 `rcourtman/Pulse` 변경**: `cmd/pulse-agent/main.go`,
  `main_test.go`, release-control 문서. 변경 코드에서 명시적 agent ID와
  재시작 간 ID 안정성 처리 확인. Pulse PVE 백업 task-history 자료의
  이전 판정을 즉시 뒤집는 변경은 확인되지 않았으나, 전체 agent 기능 재현은 하지 않는다.
- **#52 `openai/codex` 변경**: `codex-rs`의 core/config/
  app-server/exec-server 등 하위 트리 변경. 실제 장비의 Codex OAuth,
  `--sandbox read-only`, 비루트 실행 호환성은 확인되지 않았으며
  신규 소스가 이를 보증하지 않는다. 실환경 검증 계속 P1/P0 운영 조건.

모든 저장소의 정확한 이전/현재 트리 SHA, 우선순위, 선택 기능 미반영 범위와
부분/설계/제외 분류는 JSON 53행에 기재했다. 원본 53개 전체 파일의 매 줄
재감사 또는 기능 동등성 검증이라고 표현하지 않는다.

## 2. 반복 개발 — #02 cv4pve-report 네트워크

참고 원본:
[ReportEngine.Network.cs](https://github.com/Corsinvest/cv4pve-report/blob/master/src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs).
추가 구현:
`src/pve_deepaudit/network_topology.py`.

- bridge/bond/OVS/VLAN 의존성을 따라 최대 1024회의 정적 그래프 순회로
  guest NIC별 물리 NIC **후보**만 계산한다.
- PVE의 명시적 `bridge_vids` 범위를 유효 VLAN 1..4094와 최대 64토큰으로
  파싱한다. 파싱 실패, guest VLAN이 선언 목록 밖에 있는 경우에는 증거
  부족/선언 불일치로 표시하며 실제 통신 불능이라고 판단하지 않는다.
- 비표준 `active`/`bridge_vlan_aware` 값은 False가 아닌 unknown
  으로 처리한다. 순환 의존 또는 순회 상한 도달 시에는 부분 관측만 인정한다.
- IP/MAC 주소를 새로운 topology 출력에 포함하지 않는다. **단, 원시
  PVE 네트워크 증거의 별도 민감정보 보호 경계는 여전히 검토 대상이다.**

회귀 테스트: `tests/test_upstream_network_topology.py`.
미완료: 실제 NIC 캐리어, bridge VLAN filtering 유효성, SDN, RRD,
다중 노드 및 패킷 전달 테스트. 네트워크 트리는 설정 기반 관계만 증명한다.

## 3. 반복 개발 — 공식 PVE Ceph 상태

참고: [PVE Ceph GET API](https://github.com/proxmox/pve-manager).
추가 구현:
`src/pve_deepaudit/pve_resilience.py`.

- Ceph `osdmap`의 total/up/in 세 계수가 모두 관측되었을 때
  `up <= total` 및 `in <= total`를 확인한다.
- 일관된 경우에만 down/out 수를 계산하고 개별 경고를 표시한다.
- 모순된 계수는 UNKNOWN; 일부 누락된 계수는 down/out 추측 금지.
- 식별자, OSD 이름, Ceph FSID 및 상태의 임의 설명 문자열을 저장하지 않는다.

회귀 테스트: `tests/test_v053_resilience.py`.
한계: 실제 Ceph 클러스터 quorum, PG consistency/scrub, 데이터 복구
성공 여부, 버전별 필드 의미는 검증하지 않았다.

## 4. 완료 판정 기준과 계속 남은 항목

기존 v0.5.2 분류: **부분 반영 34 / 설계 참고 11 / 의도적 제외 8 /
선정한 최소 데이터 기능 구현 0건 미착수**. v0.5.4는 위 두 부분 영역의
관측 정확성만 개선한다. 나머지 34개 원본을 모두 동등하게 구현했다는 뜻은 아니다.

- P0: **실제 Proxmox VE 8/9** 각각의 권한/응답/scan/verify/acceptance.
- P0: **실제 2-bay USB-SATA 케이스**의 SMART·UASP·개별 디스크 ID,
  md RAID 중단/전원 복구 관찰. 변경 작업·복구 동작 실행 금지.
- P0: PBS 백업 **독립 격리 복원 시험**은 승인된 외부 절차로만 확인 가능.
- P1: Codex OAuth 실제 비루트 계정/읽기 전용 sandbox, 스캔 접근 권한
  제한 환경에서의 충실도, 외부 TLS 관점 및 장기적인 시간 데이터.
- P2: 전체 참조 프로젝트의 서비스·관리형 엔진 복제는 명시적 제외;
  유효한 읽기 전용 단일 노드 진단 영역에 한해 다음 반복 재평가.

GitHub Actions의 Python 3.11/3.13 회귀 테스트 성공 여부와 병합 커밋은
본 문서의 추가 완료 조건이며, 실제 장비 검증을 대체하지 않는다.
