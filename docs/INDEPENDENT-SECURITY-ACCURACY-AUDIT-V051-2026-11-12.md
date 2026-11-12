# PVE DeepAudit v0.5.1 독립 보안·정확성 전역 감사

- 감사일: **2026-11-12**
- 기준: `main@d1afa7765001d12b41eb406c4f6f8cef8720a6b7` (v0.5.1, PR #25)
- 범위: 기준 트리 **84개 파일**(Python 소스 29, 테스트 38, 문서 11, 기타 6) 분류. 특히 수집/실행 경계, 증거 저장·검증·HMAC, 인증/권한/TLS/nft, 백업/SMART/USB, 외부 보고서 어댑터, Codex 런타임과 CI를 집중 정적 검토했다.
- 적용: `fix/v051-independent-global-audit-20261112` → PR #26 → `main` 병합 검증.
- 방법: GitHub의 실제 코드와 Proxmox 공식 `PVE/API2/Tasks.pm` API를 대조하고, 독립 재현용 Python unittest를 작성·CI로 실행한다. 코드 전 영역의 형식 검증이나 실제 하이퍼바이저 침투 테스트를 수행한 것으로 해석해서는 안 된다.

## 결함별 평가 및 조치

| ID | 중요도 | 재감사에서 확인한 결함·위험 | 실제 수정 및 검증 |
| --- | --- | --- | --- |
| IND-01 | P1 정확성 | PVE 작업 archive는 `status=OK/WARNINGS/ERROR`를 최종 종료값으로 반환할 수 있는데 기존 코드는 `exitstatus`만 집계 | `backup.py`에서 명시적 결과 필드와 공식 archive `status`를 순서대로 판독, stopped/RUNNING은 성공으로 보지 않음 |
| IND-02 | P1 정확성 | 페이지 결합·재정렬 이후의 작업 순서와 첫 페이지 상태/로그 샘플 인덱스가 달라지면 타 VM에 오류를 귀속 가능 | `collect.py`가 UPID의 SHA-256을 메모리 레코드에 태그, `backup.py`가 해시로 일치하는 상태/로그만 연결 |
| IND-03 | P1 가용성 | PVE에서 비정상 `starttime` 반환 시 정렬용 `int()` 변환으로 스캔 중단 | 안전한 정렬용 timestamp 파서와 `BACKUP_HISTORY_ORDER_UNKNOWN` |
| IND-04 | P1 파일 안전성 | 외부 JSON/키 경로의 `stat` 후 재오픈 시점 사이 심볼릭 링크·FIFO·파일 교체 가능, 파일 크기 사전 검사만으로 부족 | `safeio.py`: 한 번의 `os.open` + `O_NOFOLLOW/O_NONBLOCK` + `fstat`, descriptor-bound 크기·모드 검증 |
| IND-05 | P1 시간 무결성 | 오래된 외부 관측 시점보다 이후의 검증 이벤트라도 현재 시각 이내면 허용되어 복구 상태 왜곡 가능 | 외부 `observed_at`를 후속 모든 이벤트 시각 상한으로 강제(최대 5분 시계 오차 허용), 허위 미래 데이터 거절 |
| IND-06 | P1 자원 안전성 | Codex 출력은 `subprocess.run(capture_output=True)`에서 전체 메모리 수집한 뒤 잘라 제한했음 | `ai.py` 스트리밍 제한(기본 stdout 200KB/stderr 24KB), 익명 stdin, 데드라인·프로세스 그룹 종료 |
| IND-07 | P1 파일 안전성 | `ai-analysis.md` 존재 확인 후 `write_text` 호출에는 심볼릭 링크 교체 시간차가 존재 | `O_EXCL/O_NOFOLLOW`로 0600 신규 파일 독점 생성 |
| IND-08 | P1 정보 보호 | JSON의 민감 값만 삭제하고 `password=값` 같은 **키 이름**은 그대로 출력 | 동적 키 자체를 `[REDACTED-KEY-n]`으로 교체; 중첩·URL 인코딩 회귀 테스트 |
| IND-09 | P1 무결성 | `verify_run`에서 스냅샷, inventory_source, storage/pressure/docker/mdraid/cluster/vCPU의 일부 evidence ID 누락을 확인하지 않았음 | 참조 검증 범위를 확장해 orphan ID 거부 |
| IND-10 | P1 SMART 판정 | 실제 smartctl 프로세스 종료 비트가 fatal이어도 JSON 내부 `exit_status=0`이면 SMART 정상으로 판정할 수 있었음 | 실제 프로세스 종료 비트와 JSON 비트 합집합; malformed 값은 UNKNOWN |
| IND-11 | P2 비교 품질 | Docker 컨테이너 ID가 두 시점에서 모두 없는 경우 이름만으로 상태 전이 인정 | 양 시점 해시 ID 없는 비교는 `container-identity-missing-not-a-state-transition` |
| IND-12 | P2 보안 | 외부 finding 어댑터 레이블 길이/유니코드 제한 부재 | ASCII 정규식 `[A-Za-z0-9_-]{1,64}` 사용 |
| IND-13 | P1 의미 정확성 | 90일·최대 다섯 페이지라는 제한이 있어도 모든 요청이 성공하면 backup coverage가 `complete`가 될 수 있었음 | 시간 범위·페이지 드리프트·정렬 불확실성을 의미론적 `partial`에 반영 |
| IND-14 | P2 TLS 판정 | 만료된 **비활성 파일**도 critical certificate 이벤트로 보일 수 있었고 CA fingerprint를 엔드포인트 후보로 인정할 여지가 있었음 | 만료된 후보는 warning, 실제 served TLS 만료만 critical, CA 제외, SAN 비교 보수화 |
| IND-15 | P1 수용 검증 | strict acceptance가 조회 실패 status 안의 JSON을 신뢰하거나 `{"data":...}` 형태 권한 맵을 인식하지 못함 | `realhost.py`는 상태 ok만 신뢰하고 PVE wrapper를 명시적으로 처리 |
| IND-16 | P2 CI 공급망 | GitHub Actions의 외부 액션을 가변 major tag로 참조 | 공식 `actions/checkout`, `actions/setup-python`의 검증된 v6 커밋 SHA로 고정 |

## 보안 불변식

1. PVE·OS 명령은 정해진 `GET` 또는 고정 read-only allowlist만 허용한다. 신규 코드에 백업 실행, 복원, 저장소 prune/GC 실행, guest 시작/중단, SMART self-test, RAID 변경이나 임의 shell 명령을 추가하지 않는다.
2. 외부 복구 이력은 `external-unverified`이며 원본 JSON, PEM, 비밀정보 포함 dynamic field, nft 룰 본문을 포터블 리포트에 저장하지 않는다.
3. 스캔이 성공해도 PVE 업무 전체, 다른 계정의 API 토큰, 백업 복원 가능성 또는 실제 인터넷에서의 관리 포트 노출까지 증명한 것으로 표기하지 않는다.
4. Codex 분석은 root 거절, 별도 OS 사용자, read-only sandbox, 입력/출력 크기 제한, 결과 자동 시행 금지를 유지한다.

## 검수 기준

- Python 3.11과 3.13에서 기존 266개 회귀 테스트 + 독립 재감사 신규 경계 테스트를 각각 모두 통과.
- `compileall`, `pip check`, CLI smoke, 권한 없는 모의 스캔/verify 성공.
- PR head와 병합 후 `main` HEAD가 동일 기능 코드를 포함하며, 두 환경 CI 모두 성공.
- 노출 정보 확인: 비밀정보를 포함한 중첩 JSON 키·이중 base64/URL 인코딩, 가져온 타사 JSON 및 Codex stderr가 보고서·manifest를 통해 재노출되지 않을 것.
- 오류 판정 확인: `BACKUP_HISTORY_*UNKNOWN`, `SMART_UNAVAILABLE`, 인증서 `PVE_TLS_*UNKNOWN`을 부정 증거 없이는 healthy로 변경하지 않을 것.

## 남아 있는 위험과 경계

- **실제 PVE 8 및 PVE 9 장비 검수 미완료:** CI는 모의 자료를 사용했다. USB 케이스의 전원 복구/UASP, 미니PC 단일 노드 운영, PVE 실계정 ACL과 실제 PBS verify/restore는 운영자 자료가 있어야 독립 검증할 수 있다.
- **Codex OAuth 실제 로그인 미검증:** 모의 출력 경계 테스트는 통과해도 사용자 계정의 라이브 Codex 인증 성공은 확인하지 못했다.
- **복구 증거의 출처 진실성:** JSON 소스 해시는 증거 원본 바이트 무결성 지표일 뿐, 외부 운용자가 서술한 성공을 인증하지 않는다.
- **알 수 없는 비밀정보 인코딩:** 정규식 기반 데이터 최소화는 모든 불투명 비밀정보의 유출 방지를 보증하지 않는다. 리포트 0700/0600 권한과 로컬 보관을 유지해야 한다.
- **작업 페이지 일관성:** PVE API는 동시 작업 삽입에 대한 snapshot consistency를 보장하지 않는다. UPID 중복은 검출하지만 비중복 페이지 드리프트 완전 배제는 불가능하다.
- **TLS/방화벽 실효성:** localhost:8006 지문 및 nft 구조는 외부 인증 체인 신뢰나 패킷 필터 정책 집행의 증명이 아니다.
- **CI 공급망의 한계:** SHA pinning만으로 전체 PyPI·시스템 의존성을 검증한 것은 아니며, 실장비 패키지 및 OS 프로비넌스는 별도 검증해야 한다.

공식 참고: [Proxmox task endpoint](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm), [PVE certificate schema](https://github.com/proxmox/pve-common/blob/master/src/PVE/Certificate.pm), [GitHub Actions checkout](https://github.com/actions/checkout), [GitHub Actions setup-python](https://github.com/actions/setup-python).
