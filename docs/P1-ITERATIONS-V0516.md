# PVE DeepAudit v0.5.16 — P1 반복 개발 (2·3차)

## 기준 및 결론

기준: `main@65f471f39243a2b74051d00989bfc76a8efb6d9f` (v0.5.15). P1 전체 현황은 [기계 판독 레지스트리](P1-REPRIORITIZATION-V0514.json)에 기록한다.

이번 릴리스는 `P1-09 / F07`과 `P1-10 / F09`를 **제한된 읽기 전용 기능 범위에서** 보완한다. 기존 v0.5.15의 `P1-07 / F08` 게스트 백업 로그와 `P1-08 / F05` SDN·방화벽 증거 계층에 이어 **2번의 연속 코드 개발·CI·main 병합**으로 진행된다.

### P1-09 — ZFS `/dev/disk/by-id` 물리 디스크 후보 연결

- **원본:** [OpenZFS `zpool status -v`](https://github.com/openzfs/zfs/blob/91bb4127d167893d770467b36f56bf159f9717dd/cmd/zpool/zpool_main.c), [Scrutiny SMART 디스크 식별 테스트](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/collector/pkg/detect/wwn_test.go).
- **구현:** 정확히 `ls -l /dev/disk/by-id`의 **심볼릭 링크 메타데이터만** 수집, 파티션 별칭 제외. `project_disk_by_id_aliases()`가 원시 WWN·시리얼 이름을 사전 HMAC 처리하고, `alias_to_disk_candidates()`가 충돌 없는 대상을 안정적 SMART WWN/serial 관측과 결합한다.
- **진단:** `zfs_byid_aliases_observed`, `zfs_byid_unique_alias_matches`, `zfs_byid_alias_collisions`, `zfs_byid_mapping_scope`를 보고서에 포함. ZFS의 `vdev-<HMAC>` 별칭과 동일한 개인 실행 키로 연결한다.
- **제약:** 심볼릭 링크는 재연결 시 바뀔 수 있다. 안정적 SMART 식별자가 중복되면 매칭하지 않는다. `device_path_attribution_proven=False`를 유지하며 실제 디스크 건전성, ZFS scrub, RAID 복구·스토리지 복구 가능성도 추론하지 않는다.
- **미완료:** 일부 최신 OpenZFS `zpool status -j` JSON 구조 지원, USB 외장장치 재부팅·탈착 후 WWN 안정성 검수. 실장비 없이 완료 처리하지 않는다.

### P1-10 — Proxmox `Pool.Audit` 권한 기반 백업 풀 멤버십

- **원본:** [PVE Manager `PVE/API2/Pool.pm`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Pool.pm)의 `index()`는 `GET /pools --poolid <poolid>`의 특정 풀 멤버 목록을 반환하고, `/pool/<id>` 경로의 `Pool.Audit` 권한을 확인한다. [공식 vzdump 게스트 포함 테스트](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/test/vzdump_guest_included_test.pl)는 노드·풀·제외 정책별 선택을 다룬다.
- **구현:** 관측된 예약 백업 작업에서 유효한 풀 이름만 최대 16개 선택한다. `SafeRunner`는 동적 `--poolid` 값을 **임시 명령 인자로만** 전달하며, 증거 명령 인자에서 제거한다. `project_pool_members()`가 QEMU/LXC 타입+VMID만 허용하고 풀 이름·설명·게스트 이름·스토리지 상세를 영속화 전에 제거한다. 풀 증거는 개인 실행 키 HMAC과 결합한다.
- **진단:** 풀 기반 작업의 게스트 선택은 `yes/no/unknown`로 분리한다. `Pool.Audit` 거부, 풀 데이터 불일치, 필요한 항목 미수집, 모호한 선택 조합은 `unknown`으로 남긴다. 스케줄 선언은 실행 성공이나 실제 백업 파일의 존재를 증명하지 않는다.
- **제약:** 멤버가 특정 요청에서 보이지 않는 것은 **권한과 해당 요청 시점의 PVE 멤버 목록**으로 한정한다. 전체 클러스터 가시성, 스냅샷/볼륨 복제 참조, 정확한 캘린더 실행은 입증하지 않는다.

## 신규 회귀 범위

`tests/test_p1_zfs_pool_proof.py`는 시리얼 이름 사전 제거, 파티션 링크 제외, HMAC 키 차이, SMART ID 충돌, 잘못된 pool GET 명령/검사 이름 차단, 원본 poolid/댓글/이름 비영속화, Pool.Audit 권한 거부의 UNKNOWN, 노드 제한, 멤버 선택 등을 검증한다.

**보안 보완:** 고정 `zpool status -v` 및 `ls -l /dev/disk/by-id`도 검사 이름이 HMAC 투영 처리기와 일치하지 않으면 **명령 실행 자체를 거부**한다. 이 차단을 우회하는 테스트는 실행 전 `EvidenceStore`가 비어 있어야 한다.

## 남은 P1 승인 게이트

| 항목 | 상태 | 이유 |
| --- | --- | --- |
| F03 PBS namespace/검증 시각·청크 | 현행 API/권한 검수 필요 | GitHub PBS 미러는 최신 릴리스 코드가 아님 |
| F04 클러스터/스냅샷/복제 전역 참조 | 현장 ACL·노드 가시성 필요 | 고아 볼륨 삭제 안전성을 읽기 전용 정보만으로 보증할 수 없음 |
| F07 JSON structured status와 by-id 재연결 | 부분 개발·실장비 관문 | 설치된 OpenZFS 버전별 JSON 스키마, UASP 기기 식별 실측 필요 |
| F14 SAT/UASP 벤더별 SMART 디코딩 | 실장비·제조사 근거 필요 | raw counter 단위를 전세계 공통 의미로 적용 불가 |
| F05 OVS/QinQ 실제 패킷 처리 | 실장비 네트워크 관문 | 설정·nft 구조만으로 효과적인 정책 증명 불가 |
| F09 시간대/DST PVE 캘린더 일치 | 공식 파서·테스트 추가 검수 | `next-run`은 이미 PVE가 계산한 관측값. 범용 cron 추정은 오판 유발 |
| F03 실제 독립 복원 | 운영자 개별 승인 | 라이브 데이터 수정·복원 작업은 본 읽기 전용 프로젝트의 자동 실행 금지 |

## 공통 안전성

- PVE API 읽기 전용 GET와 디스크 장치 경로 **디렉터리 항목 조회** 이외의 상태 변경 명령을 추가하지 않았다.
- `--volume-inventory`는 여전히 **기본 비활성화**(USB 외장 HDD 절전 보호)다.
- 실환경에서 풀 이름과 ZFS by-id 별칭을 비롯한 민감정보의 불필요한 기록을 줄이고, 방화벽 실효성·백업 복원·전체 과거 작업·클러스터 권한 완전성을 허위 주장하지 않는다.
- CI는 업스트림 원본 Perl/Rust/Go 테스트나 실제 PVE 8/9 및 USB 하드웨어 테스트를 실행한 것이 아닌 **Python 자체 회귀 테스트**다.
