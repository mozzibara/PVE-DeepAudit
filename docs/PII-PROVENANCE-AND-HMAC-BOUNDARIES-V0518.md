# v0.5.18 개인정보 출처·저장 경계 전수 추적 및 실행별 HMAC 투영

**기준:** v0.5.17 `main@610066221d6a285bdbf2152afafeee836034fd0b`. 이 문서는 명시된 네 개 민감 수집 도메인과 직접 연결된 디스크/백업 보조 수집 경로를 **소스 함수 단위**로 추적한 결과다. 다른 모든 리눅스/PVE/외부 어댑터 응답의 완전한 비식별화 보증은 아니다.

## 핵심 설계 — 이중 데이터 흐름, 단일 영속화 관문

`Collector.take()` → `SafeRunner.run()` → `bounded_capture()` → **`privacy_projection.py` 소스별 허용 필드·임의 식별자 실행별 HMAC** → `EvidenceStore.record()` → 최소화된 `evidence/NNNN.json`을 쓴다.

분석에 필수적인 원본 stdout은 `record["_stdout"]`에 **프로세스 메모리에서만** 잠시 남는다. `EvidenceStore.record()`에 원본을 전달하지 않고, `store.manifest()`에도 포함하지 않는다. 게스트 마운트 종류, SMART 원시/정규화 카운터, ZFS 디스크 연결 및 백업 선택을 비교하는 기존 내부 함수는 이 **일시적인 분석용 뷰**를 사용한다. 오류·파싱 실패에서는 원본 stdout/stderr를 버리고 일반화한 실패 사유만 기록한다.

분석 후 `cli.scan()`이 `project_portable_report()`를 사용해 **별도의 보고서 사본**을 만든다. 디스크 ID/연계 ID, 게스트 이름·스냅샷 이름, VM/LXC 디스크/호스트 경로, 토폴로지 마운트 경로, PVE 작업·스토리지 명칭 등 알고 있는 민감 문자열의 보고서 표출을 실행별 HMAC으로 치환하고, **아직 남은 식별 문자열은 저장을 거부**한다. 이 검사에서 정상적인 숫자 카운터나 운영체제 장치 ID를 실제 시리얼 누출로 오인하지 않도록 JSON의 문자열 키/값 중심으로 확인한다.

동일 실행에서만 사용할 랜덤 32바이트 `_volume_join_key`를 이용한다. 실행마다 키를 변경하고 영속화하지 않으므로 공격자가 사전 데이터베이스를 만들어 시리얼/경로를 장기간 상관시키는 위험을 줄인다. **서로 다른 감사 실행 사이의 SMART 디스크 ID를 확인할 수 없으므로 기존 ATA 추세 분석은 자동으로 보류**한다. `history.diff_reports()`에 `disk_identity_comparison_unavailable_per_run_hmac`가 표시된다.

## 호출→증거→분석→보고서 정확성 매트릭스

| 소스/수집명 | 수집 전용 처리 | 원본 사용 함수·보존 기능 | 저장·보고서 보호 경계 |
| --- | --- | --- | --- |
| `lsblk -b -J ... SERIAL,WWN ...` / `lsblk` | `project_lsblk()` | `Collector._smart`, `disk_metrics()`, `build_topology()`, `storage_checks()`, `evaluate_storage_correlations()` | 디스크 트리·크기·USB/SSD·자식 목록 유지. 시리얼/64·128비트 WWN과 사용자 지정 마운트 경로는 HMAC. 원시 명칭과 시리얼 직접 영속화 금지 |
| `smartctl -j -a [-n standby] [-d sat]` / `smart-*`, `smart-sat-*` | `project_smartctl()` | `smart_exit_bits()`, `is_explicit_standby()`, `disk_metrics()`, `smart_checks()`, `smart_model_assurance()` | SMART 결과·exit bits·ATA id/normalized/raw/threshold·표준 selftest 결과·NVMe/SCSl 카운터 유지. 원시 시리얼/WWN, `smartctl.messages`, 장치 로그 문장, 임의 vendor JSON 제거. 비정상 returncode도 제한된 유효 JSON만 수용 |
| `udevadm info --query=property --name=/dev/...` / `udev-*` | `project_udev()` | `build_topology()`, `usb_assurance()` | `ID_BUS`·`ID_USB_DRIVER`·USB 인터페이스는 구조적 허용. `ID_PATH`·`ID_SERIAL`·`ID_WWN`은 HMAC. 직렬화된 임의 udev 키 제거 |
| `nvme smart-log /dev/...` / `nvme-*` | `project_nvme_cli()` | NVMe 기본 구조 상태 (SMART 핵심 지표는 smartctl에서 해석) | 숫자 건강 카운터만 저장. 헤더·시리얼·자유 텍스트 제거 |
| `GET /nodes/{node}/disks/list` / `node-disks` | `project_node_disks()` | PVE 디스크 메타데이터 수집·경량 호환성 검사 | 디스크 타입/상태·크기/지정된 커널 장치 경로는 남김. serial/WWN·불필요한 설명/by-id/기타 식별자 제외 |
| `GET /nodes/{node}/qemu/{vmid}/config`, `lxc/{vmid}/config` | `project_guest_config()` | `Collector._node()` → `assess_volume_references()`, `lxc_mount_assurance()`, `guest_checks()`, `build_network_topology()`, `storage_dependency_checks()` | `onboot`, `unprivileged`, 디스크 백업/읽기 전용 플래그, VLAN/브리지 선언 등 제한적 구조적 증거 유지. 원본 볼륨 ID/바인드 경로/장치 경로·네트워크 MAC·tags/description 등 제거 또는 HMAC. `summary.guests[].config`도 별도로 HMAC |
| `GET /cluster/backup` / `backup-jobs` | `project_backup_jobs()` | `Collector._pool_members()` → `_selection()`, `backup_checks()`, `schedule_execution_assurance()`, `_job_retention()` | schedule/enable/next-run/retention 유지. job id/pool/storage/node와 VMID/exclude 목록은 실행별 HMAC. 의견·사람 이름·임의 원본 키 제거 |
| `GET /cluster/backup-info/not-backed-up` | `project_backup_policy()` | `backup_checks()` | guest type만 원형 보존, vmid HMAC, 사용자 지정 게스트명·설명 제거 |
| `GET /nodes/{node}/tasks` / `backup-tasks`, `page-N` | `_safe_task_index(...private_key)` | `select_backup_task_sample_upids()`, `_task_results()`, `backup_history_quality()` | **프로덕션 저장 `upid_hmac`** (SHA-256 HMAC), 상태·시각·타입만. 원본 UPID는 이후 상세 GET을 위한 메모리 전용. `upid_sha256`는 구형 테스트 fixture의 호환 입력에서만 지원 |
| `GET /nodes/{node}/tasks/{UPID}/log` | `_safe_task_detail()` → `project_task_log_events()` | `guest_vzdump_log_assurance()`, `_task_results()` | 정규화된 완료/실패 이벤트는 메모리 유지, 영속 증거에는 `guest_hmac`, 타입, 완료/실패만 남김. 임의 로그 메시지와 raw VMID/UPID 비영속화 |
| `GET /nodes/{node}/storage/{storage}/content` | 기존 `project_volume_inventory()`, `project_backup_content()` | `assess_volume_references()`, `_latest_artifacts()` | 본 릴리스에서도 **기존 v0.5.13~16 HMAC/allowlist 유지**, 콘텐츠 유형별 고정 GET. 볼륨/스냅샷 ID·UPID·PBS 지문 원본 비영속화 |

## 검증/보안 성질

1. **명령 안전성:** 동적 장치 경로·게스트/노드 API GET·작업 상세 API는 기존 화이트리스트와 프로젝터 바인딩을 먼저 통과해야 한다. 다른 수집명으로 우회하면 **명령 실행 전에 거부**된다.
2. **전 영속화 투영:** `EvidenceStore.record()`에는 정책을 통과한 수집 소스의 *최소화 결과만* 전달한다. 단순 정규식 `redact()`만으로 임의 시리얼/게스트 경로가 제거된다고 가정하지 않는다.
3. **비정상 응답:** JSON/중첩 구조 오류, 과도한 항목 수, 비허용 타입·값은 폐기하거나 일부 제한 값만 유지하며, 원본 stdout/stderr를 파일에 남기지 않는다.
4. **기능 호환성:** SMART FAIL/prefail/ATA 속성/USB standby, 블록 디바이스 그래프, LXC bind/device/managed mount, job include/exclude/pool/retention, UPID 결합과 페이지 교차 검사는 **메모리 내 원형을 사용**한다. 기존 증거·보고서 포맷의 임의 원본 공개는 더 이상 제공하지 않는다.
5. **장기 비교의 정직성:** 실행별 HMAC은 일시적이고 비공유이므로 고정 식별자를 이용한 전후 SMART ATA 추세 판단을 지속하지 않는다. 증명되지 않은 동일 디스크 판단은 차단한다.

## 제한과 향후 작업

- 실행 중 원본은 Python 프로세스 메모리의 `_stdout`과 게스트 임시 구조에 잔존한다. **메모리 덤프나 root 권한 접근까지 비식별화하지 않는다.**
- PVE 노드 이름, QEMU/LXC **VMID**, 네트워크 브리지 이름 및 리눅스 장치 경로 `/dev/sda`와 일반적인 제품 모델·펌웨어는 **실용적인 원인 분석을 위해 일부 유지**된다. 이는 완전 익명화나 GDPR/개인정보 영향평가 인증이 아니다.
- 이 프로젝트의 다른 소스 (`journalctl`, `df`, `zpool list`, `pvs/lvs`, `pvesm status`, `/storage`, 호스트/클러스터/게스트 네트워크, 외부 어댑터, 별도 PBS API, 첨부된 백업 아카이브)는 이번 네 도메인 전용 프로젝터와 **무관한 별도 개인정보 점검 대상**이다. 전체 감사 증거는 공개 업로드하기 전에 추가 검토해야 한다.
- 원본 파일 전체를 메모리에서 보유하는 시간과 데이터 규모는 기존 `OUTPUT_LIMIT`, 대상 노드/게스트/작업 수 제한 내에서만 동작한다. 메모리 덤프나 운영체제 swapping 보호 기능은 이번 변경에 포함되지 않았다.
- HMAC 키를 폐기하면 서로 다른 run에 걸친 실제 디스크 식별·고아 볼륨 복제 관계를 증명할 수 없다. 필요 시 **사용자가 관리하는 독립적인 오프라인 매핑 키**를 별도 승인 기능으로 도입해야 하며, 기본 동작으로 제공하지 않는다.
- 장치가 절전 상태라면 smartctl `-n standby`가 전원 복구를 보장하지 않으며, USB/SAT/UASP 브리지별 동작은 실장비 검수 필요. `--volume-inventory`는 기본 **비활성화** 유지.
- 외부 보안 검증이나 실제 PVE 8/9·PBS 복원 인증은 아니다.

## 테스트

- `tests/test_v0518_pre_persist_privacy.py`: allowlist·시리얼/WWN/마운트 경로·ATA·SMART 오류 비트·LXC mount·백업 job 보존, 출력 원본 non-persistence, 보고서 HMAC/HTML/MD/JSON.
- `tests/test_v0518_adjacent_privacy.py`: udev/NVMe/노드 디스크·실행별 task UPID HMAC·로그 VMID HMAC·백업 정책·토폴로지/SMART 진단 target의 동일 run identity, cross-run UNKNOWN.
- `tests/test_p0_...` / `test_p1_...` 및 기존 전역 회귀: 기존 코드-동작 의미 변경 감시. Python 3.11·3.13 GitHub Actions, CLI `scan`, `verify`, operator-policy mock smoke.
- 최종 버전/CI: v0.5.18을 `main`에 병합하고 병합 SHA CI 성공을 확인한 뒤 이 문서의 구현 상태를 확정한다.
