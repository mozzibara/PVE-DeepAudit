# v0.5.10 기준 — 참고 저장소 상위 10개 소스·데이터 모델·테스트 심층 대조

**감사일:** 2026-11-12 · **대상:** `mozzibara/PVE-DeepAudit` `main@950be2becc819dbd20fe5a6d3bf5fd4d75a741e7` · **기준집합:** 기존 34개 부분 반영 참고 저장소

## 결론과 방법

본 보고서는 *원본 저장소에서 실제 확인한 함수·타입·테스트 파일*과 DeepAudit 구현을 1:1로 대조한 기능 격차 감사다. 파일 수·언어·모노레포 크기를 그대로 기능 격차로 간주하지 않는다.
선정 지표: **행동(함수) 차이 1–5**, **자료구조 차이 1–5**, **테스트 차이 1–5**, **단일 노드 운영 영향 1–5**, **읽기 전용 구조로의 이식 위험 1–5**. 평가 점수 = `6×행동 + 5×모델 + 4×테스트 + 4×영향 − 2×이식위험`.
이 점수는 **감사자가 작성한 우선순위 휴리스틱**이며 `git diff`로 산출한 변경 줄 수, 비트 단위 코드 유사도, 실제 결함 발생 확률, 테스트 통과율을 의미하지 않는다. 동일 점수는 실제 백업·무결성 위험이 큰 항목을 앞에 배치했다.

**검증 수준:** 원본의 명시된 소스 파일과 현행 DeepAudit 파일을 읽어 함수·필드·테스트를 대조했다. 원본 프로젝트 자체의 단위 테스트를 실행하거나 PVE 8/9/PBS/USB 장비에서 재현하지 않았다. 아래 40개 테스트는 실제 신규 테스트가 아니라 **설계된 회귀 테스트 후보**다. 일부 원본 테스트는 함수의 직접 테스트가 아닌 API schema/출력 serializer 테스트임을 명확히 표시했다.

**소스 고정:** 10개 저장소별 원본 commit SHA와 함수·테스트 파일 경로가 JSON에 기록됐다. Pulse는 기존 53개 감사 시점과 원본 main HEAD가 달라, 현재 관찰한 `8fcb82ba…` 커밋 기준이며 과거 `c5a0fa93…`와 혼합해 완전성 주장을 하지 않는다. 기타 9개는 v0.5.7의 원본 pin을 재사용했다.

## 상위 10개 결과

| 순위 | 원본 저장소 | 차이 점수 | 핵심 부족 영역 | 권고 |
| ---: | --- | ---: | --- | --- |
| 1 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup/tree/4940514b0f05d6cd6a5f711edfdd47c1fa41b537) | 89 | P0: job OK와 snapshot 무결성·복구 가능성 혼동 방지 | P0 |
| 2 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny/tree/79bf60e4fce50f2a241676682f33aa037bbc2882) | 89 | P1: normalized/raw/transformed/when_failed 보존과 테스트 부재 | P1 |
| 3 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse/tree/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3) | 86 | P1: 현재 _safe_task_index는 검증 실패/NULL field를 즉시 전체 거부하지 않는 경우 존재 | P1 |
| 4 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard/tree/e3efbee328603c5f6234d4f2ed44963d4e27f0fe) | 85 | P1: 비밀정보 저장 없이 사용자별 해시 상관키를 만들어 실제 2FA 보유 비율 식별 필요 | P1 |
| 5 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager/tree/59c704fe844ad8027a46551ae58a3082f837db15) | 82 | P1: 공식 API total/result metadata 미보존으로 원본 전체 개수와 필터 결과 비교 불가 | P1 |
| 6 | [openai/codex](https://github.com/openai/codex/tree/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee) | 81 | P0: 실제 OS sandbox 파일·네트워크 차단은 모의 테스트/CLI 인자만으로 증명 불가 | P0 |
| 7 | [proxmox/pve-container](https://github.com/proxmox/pve-container/tree/15eb5c70bb55bade872f4e794ab3c68ed86b404a) | 80 | P1: lxc.idmap이 겹치거나 host UID 0 mapping 포함하는지 안전한 config 분석 누락 | P1 |
| 8 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter/tree/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f) | 80 | P1: SAS/SCSI USB bridge의 지원 가능 타입과 정규 파서 매핑 부족 | P1 |
| 9 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report/tree/d2c1d51e83ceeb2c6f7635dd43b8b124e6752220) | 79 | P1: SDN zones/VNet/subnet 구성의 선택적 GET·버전 차이·권한 경계 확인 필요 | P1 |
| 10 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server/tree/49ab5913f068fe3abff3d57f7137714ea203ddf7) | 70 | P1: QGA GET 권한 불충분/agent 없음/VM 중지에 대한 구조화된 증거 및 per-command coverage 부족 | P1 |

### 즉시 주의해야 할 해석 경계

- **PBS:** verify job의 `last-run-state=OK`는 해당 스냅샷 청크 전체의 검증 성공이나 복원 성공을 의미하지 않는다. job 상태와 snapshot 증거·restore drill을 독립적으로 표시한다.
- **SMART:** ATA 속성의 raw 숫자가 크다는 이유만으로 모델 불문 실패 판정을 내리지 않는다. 정규화/변환값·제조사 `when_failed` 및 모델별 메타데이터가 별도다.
- **백업 task:** task 리스트가 HTTP 200이어도 node scope, `Sys.Audit`, 응답 전체 정합성, offset drift 및 상한 때문에 '전체 이력 수집 완료'라고 단정할 수 없다.
- **TFA:** 전체 enabled TFA 수와 활성 계정별 가입자 수는 다른 자료구조다. `recovery-only` 또는 disabled-only 계정은 정책 판단에서 별도다.
- **Codex/QGA/LXC:** 원본에 존재하는 execute/write/mount/remount/backup-verify 수행 로직은 **실행 보안 경계**의 일부분으로 비교만 한다. DeepAudit의 read-only 보증을 깨고 이식하지 않는다.

---

## 1. proxmox/proxmox-backup — 89점

**핵심 영역:** PBS 검증 job 설정·시행·실제 snapshot 청크 검증과 caller-scoped datastore/namespace 가시성. **다음 단계:** P0.

**원본 함수·프로토콜**

- [`list_verification_jobs`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/api2/admin/verify.rs#L45) · `src/api2/admin/verify.rs:45` — Datastore.Audit 또는 Datastore.Verify 보유자에게만 job status 목록
- [`run_verification_job`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/api2/admin/verify.rs#L106) · `src/api2/admin/verify.rs:106` — 실제 verify 작업을 시작하는 별도 쓰기 측면: 의도적 제외
- [`verify_backup_dir`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/backup/verify.rs#L325) · `src/backup/verify.rs:325` — BackupDir·manifest·chunk 확인 단위의 실제 검증
- [`verify_all_backups`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/backup/verify.rs#L510) · `src/backup/verify.rs:510` — 데이터스토어 전체 snapshot 집합 검증 경로
- [`check_privs_and_load_store`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/api2/admin/datastore.rs#L90) · `src/api2/admin/datastore.rs:90` — 데이터스토어별 권한과 로딩 결합

**DeepAudit 대응 함수**

- [`_projection`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/pbs_readonly.py#L88) · `src/pve_deepaudit/pbs_readonly.py:88` — last-run-state를 OK/failure/unknown 총계로만 환산
- [`collect_pbs_readonly`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/pbs_readonly.py#L109) · `src/pve_deepaudit/pbs_readonly.py:109` — verify/gc/prune 고정 GET 세 가지, 스토어별 원본 ID 제거
- [`evaluate_backup_freshness`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/backup_expectations.py#L58) · `src/pve_deepaudit/backup_expectations.py:58` — PVE 아티팩트 생성 시각에 한정, 복원 및 데이터 무결성 미증명

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | VerificationJobConfig/VerificationJobStatus, VerifyWorker, BackupDir, BackupGroup, manifest + chunk digest, namespace/store ACL |
| DeepAudit | {jobs:{verify,gc,prune}:{visible_jobs,last_run_state_counts}}, trust/scope, expected guest artifact age |
| 미반영 데이터 모델 | 검증 작업과 실제 특정 스냅샷·namespace·데이터스토어·복원 결과 간 인과관계/권한 상태 ID를 보존하지 않음 |

**확인한 기존 테스트의 범위**

- 원본 [`verify_backup_api`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/tests/verify-api.rs#L201) — Router/Schema/권한 선언의 정합성 검사; 실제 복원 또는 청크 오류 감지는 아님
- DeepAudit [`test_job_projection_is_permission_scoped_not_restore_proof`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_pbs_readonly.py#L30) — 일반 요약이 복구 가능성을 증명하지 않음을 검증

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `PBS01` | 동일 visible verify job 성공 + 특정 스냅샷 복원 증거 없음 | restore_proven=False; per-snapshot 결과 UNKNOWN |
| `PBS02` | 데이터스토어 2개 중 토큰이 1개만 볼 수 있음 | visible=1, hidden=unknown; 전체 PBS 정상 판정 금지 |
| `PBS03` | namespace 하위 백업은 보이나 verify job만 빈 배열 | 스냅샷 verified 주장 금지; ACL 불명/UNKNOWN |
| `PBS04` | verify 상태 오류 응답에 raw 토큰·스토어 ID 포함 | 예외·evidence에 토큰/스토어 ID가 남지 않아야 함 |

**격차·채택 판정**

- P0: job OK와 snapshot 무결성·복구 가능성 혼동 방지
- P1: datastore/namespace별 caller ACL 및 스냅샷 해시 연결 부족
- INTENTIONAL: verify/restore 실행 API 및 청크 변경·손상 대응은 절대 호출하지 않음

**구현 지침:** 고정 read-only datastore/namespace GET과 해시 기반 연결 가능성 조사; 인증된 별도 복원 증명은 외부 수용검사만

**개선 효과:** 백업 성공과 실제 복구 가능성 오판 방지

---

## 2. AnalogJ/scrutiny — 89점

**핵심 영역:** ATA/NVMe/SCSI SMART 제조사 임계값·변환·연속 시계열 위험 평가. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`SmartAtaAttribute.GetComparableValue`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/webapp/backend/pkg/models/measurements/smart_ata_attribute.go#L30) · `webapp/backend/pkg/models/measurements/smart_ata_attribute.go:30` — when_failed=now면 normalized 사용, 아니면 메타데이터 DisplayType에 따라 raw/normalized/transformed
- [`SmartAtaAttribute.PopulateAttributeStatus`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/webapp/backend/pkg/models/measurements/smart_ata_attribute.go#L117) · `webapp/backend/pkg/models/measurements/smart_ata_attribute.go:117` — 제조사 threshold와 관찰 임계값을 별도 실패/경고 상태로 합성
- [`AtaAttributeMetadata`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/webapp/backend/pkg/thresholds/ata_attribute_metadata.go#L12) · `webapp/backend/pkg/thresholds/ata_attribute_metadata.go:12` — DisplayType/Transform/ObservedThresholds/annual failure rate
- [`SmartAttribute`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/webapp/backend/pkg/models/measurements/smart_attribute.go#L5) · `webapp/backend/pkg/models/measurements/smart_attribute.go:5` — Flatten/Inflate/GetStatus/GetComparableValue 인터페이스

**DeepAudit 대응 함수**

- [`disk_metrics`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/metrics.py#L59) · `src/pve_deepaudit/metrics.py:59` — 특정 ATA 추적 ID raw value와 소수 NVMe/SCSI key 및 기기 식별 해시
- [`smart_checks`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/health.py#L48) · `src/pve_deepaudit/health.py:48` — 197/198/5과 NVMe 오류/critical_warning 중심 보수적 경고
- [`diff_reports`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/history.py#L88) · `src/pve_deepaudit/history.py:88` — 동일 안정적 디스크 식별 아래 보고서 쌍 비교

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | SmartAtaAttribute{Value,Threshold,Worst,RawValue,RawString,WhenFailed,TransformedValue,Status,FailureRate}; AtaMetadata map[int]AttributeMetadata |
| DeepAudit | Disk{ata_attributes:map[string]raw_int,nvme:map,scsi:map,identity_confidence} + 일부 시점 차분 |
| 미반영 데이터 모델 | normalized/threshold/when_failed/변환/벤더 근거 DB를 별도 필드로 보존하지 못함; 일반 raw 점수를 제조사별 위험도와 동일시 불가 |

**확인한 기존 테스트의 범위**

- 원본 [`TestSmartAtaAttribute_GetComparableValue`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/webapp/backend/pkg/models/measurements/smart_attribute_test.go#L11) — normalized/raw/transformed 및 when_failed 경로를 테이블 검사
- 원본 [`TestSmartNvmeAttribute_PopulateAttributeStatus`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/webapp/backend/pkg/models/measurements/smart_attribute_test.go#L59) — NVMe critical_warning 특수 상태
- DeepAudit [`SMART parsing safety fixtures`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_scrutiny_safety.py#L1) — 기기·SMART 안전 관찰과 불확실성 검사

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `SMART01` | ATA 1 raw=123456789, normalized=100, threshold=50 | raw가 크다고 무조건 실패 아님; vendor 의미 UNKNOWN |
| `SMART02` | ATA 194 raw packed, transformed=33 | 값 기준은 메타데이터 확인 후에만 선택 |
| `SMART03` | ATA 5 when_failed=now, raw=200, normalized=5, thresh=10 | 제조사 실패 사실과 raw 카운트를 독립 표기 |
| `SMART04` | USB 양 베이의 serial/WWN 충돌 | 두 드라이브를 동일 시계열로 병합하지 않음 |

**격차·채택 판정**

- P1: normalized/raw/transformed/when_failed 보존과 테스트 부재
- P1: 모델·펌웨어별 임계값의 유효성 데이터와 결측 처리
- INTENTIONAL: HTTP 대시보드·자동 SMART self-test·상주 collector 복제 안 함

**구현 지침:** 정확한 smartctl 원시/정규화 필드를 비밀정보 없이 확장하고 속성 기준을 vendor-aware로 단계화

**개선 효과:** USB NAS 디스크 고장 조기 경고의 오탐/미탐 감소

---

## 3. rcourtman/Pulse — 86점

**핵심 영역:** 노드별 backup task 기간 경계, 최대 30페이지, 엄격한 중복/권한/상태 검증. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`Client.GetBackupTaskHistory`](https://github.com/rcourtman/Pulse/blob/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3/pkg/proxmox/backup_history.go#L26) · `pkg/proxmox/backup_history.go:26` — 모든 관찰 노드 온라인 여부 + start 0..5800(30×200), since/until 고정, UPID 중복·권한 검사
- [`Client.backupHistoryAuditPermission`](https://github.com/rcourtman/Pulse/blob/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3/pkg/proxmox/backup_history.go#L90) · `pkg/proxmox/backup_history.go:90` — /nodes/{node} Sys.Audit 별도 확인
- [`readBackupTaskInventory`](https://github.com/rcourtman/Pulse/blob/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3/pkg/proxmox/backup_history_response.go#L40) · `pkg/proxmox/backup_history_response.go:40` — JSON envelope, 중복 필드/null, UPID/type/start/end/node/status 정합성 실패 시 페이지 전체 거부
- [`readBackupHistoryAuditPermission`](https://github.com/rcourtman/Pulse/blob/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3/pkg/proxmox/backup_history_response.go#L96) · `pkg/proxmox/backup_history_response.go:96` — 권한 endpoint JSON 형태를 엄격 검증

**DeepAudit 대응 함수**

- [`Collector._node`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/collect.py#L250) · `src/pve_deepaudit/collect.py:250` — 현재 로컬 노드만 90일, 5×200 페이지, --until 없음
- [`_safe_task_index`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/command.py#L327) · `src/pve_deepaudit/command.py:327` — 원본 UPID는 메모리, 저장은 SHA-256; 유효하지 않은 행은 일부 UNKNOWN으로 축약
- [`backup_history_quality`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/backup_history_quality.py#L11) · `src/pve_deepaudit/backup_history_quality.py:11` — 중복 페이지, 미완성/시간 오류, Sys.Audit 미확인을 별도 이유로 표기

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | BackupTaskHistory{Tasks:[]Task,Nodes:[]BackupTaskHistoryNode{Node,Complete,Reason}} + strict per-page RawMessage validation |
| DeepAudit | records{backup-task-page-N}, hashed UPID, quality{page_count,duplicates,incomplete,reason}; node single string |
| 미반영 데이터 모델 | 정해진 until 상한·다중 노드 관측·API 원시 JSON 중복필드 및 status/endtime 불일치의 fail-closed page 판정 범위가 부족 |

**확인한 기존 테스트의 범위**

- 원본 [`TestBackupHistoryPaginationAndCollectionQuality`](https://github.com/rcourtman/Pulse/blob/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3/pkg/proxmox/backup_history_test.go#L15) — 200+1 페이지, permission, 403, 반복 페이지 검증
- 원본 [`TestBackupHistoryRejectsUnverifiedTaskInventory`](https://github.com/rcourtman/Pulse/blob/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3/pkg/proxmox/backup_history_response_test.go#L20) — null·중복 JSON field·foreign-node·endtime 역전 거부
- 원본 [`TestBackupHistoryMalformedLaterPageDoesNotQualifyPrefix`](https://github.com/rcourtman/Pulse/blob/8fcb82baa424a9f3cc9c57f7ff1dd2cacfb56da3/pkg/proxmox/backup_history_response_test.go#L180) — 후속 페이지 오류 시 앞쪽 부분 성공을 전체 성공으로 간주하지 않음
- DeepAudit [`test_full_runner_persists_no_raw_upid_in_index_argv_status_or_log`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_private_task_evidence.py#L46) — UPID 인덱스·로그 비식별화
- DeepAudit [`test_two_pages_success_dedup_and_finite_window`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_v051_backup_auth.py#L24) — 페이징 중복과 제한 창

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `TASK01` | 두 번째 페이지 {endtime < starttime} 한 행 포함 | 해당 페이지와 전체 완전성 UNKNOWN, 정상 행만으로 이력 완료 주장 불가 |
| `TASK02` | 한 JSON 객체에 status/Status 중복·NULL starttime | 원천 페이지 전체 fail-closed 또는 불확실 상태 |
| `TASK03` | 페이지 사이 신규 활성 task 삽입, 중복 UPID 없이 하나 누락 | 고정된 until/서명된 범위 증거 없으면 exhaustive 금지 |
| `TASK04` | 노드 A online + 노드 B offline 및 사용자 Sys.Audit 제한 | 노드 B와 해당 계정의 누락 상태 명시, 평온/무백업 판정 금지 |

**격차·채택 판정**

- P1: 현재 _safe_task_index는 검증 실패/NULL field를 즉시 전체 거부하지 않는 경우 존재
- P1: source=all 활성/보관 작업에 --until 상한 없음; 동시 offset drift는 중복 없더라도 누락 가능
- P1: 원본 모든 PVE 노드 온라인 상태와 이력 누락 사유 없음

**구현 지침:** per-page 엄격 응답 검증과 시간 고정/수집 품질 우선 개선; 다중 노드 스캐너는 별도 범위

**개선 효과:** 백업 이력 누락과 잘못된 성공 평가 방지

---

## 4. lidless-labs/proxguard — 85점

**핵심 영역:** 사용자별 TFA 필수 요건, root API 토큰 정책, 관리자 권한. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`authRules[id=no-2fa-users].test`](https://github.com/lidless-labs/proxguard/blob/e3efbee328603c5f6234d4f2ed44963d4e27f0fe/src/rules/auth.ts#L12) · `src/rules/auth.ts:12` — user.cfg 활성 사용자와 별도 TFA user-key join, 복구용 키/비활성 인증을 유효한 두 번째 요소로 세지 않음
- [`authRules[id=root-api-tokens].test`](https://github.com/lidless-labs/proxguard/blob/e3efbee328603c5f6234d4f2ed44963d4e27f0fe/src/rules/auth.ts#L94) · `src/rules/auth.ts:94` — root@pam 발급 token 목록 존재 시 별도 경고
- [`authRules[id=overpermissive-roles].test`](https://github.com/lidless-labs/proxguard/blob/e3efbee328603c5f6234d4f2ed44963d4e27f0fe/src/rules/auth.ts#L138) · `src/rules/auth.ts:138` — Administrator ACL을 principal별 추적

**DeepAudit 대응 함수**

- [`_safe_auth_response`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/command.py#L449) · `src/pve_deepaudit/command.py:449` — TFA entries 전체 타입·상태 개수만 비식별 집계
- [`management_security_checks`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/management_security.py#L40) · `src/pve_deepaudit/management_security.py:40` — caller-scoped TFA 총계와 unknown 판정
- [`root_token_metrics`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/root_token_assurance.py#L15) · `src/pve_deepaudit/root_token_assurance.py:15` — 해시된 root selector + 제한된 token counts/privsep/expiry 판정

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | PVEUser{userid,enable,tfa}; TfaUser{userid,entries[type,enable]}; tokens{userid,tokenId}; ACL{role,ugid} |
| DeepAudit | TFA{visible_users,enabled_total,disabled_total,uncertain_total,methods} + root token 계수; user-TFA 연결키 저장하지 않음 |
| 미반영 데이터 모델 | 활성 계정별 factors 공백, root와 일반 계정 구분, recovery-only/disabled-only 사각지대를 총계만으로는 검출할 수 없음 |

**확인한 기존 테스트의 범위**

- 원본 [`issue #15: TFA list covering two of three active users...`](https://github.com/lidless-labs/proxguard/blob/e3efbee328603c5f6234d4f2ed44963d4e27f0fe/tests/issue15-tfa-input.test.ts#L35) — 3명 중 1명만 MFA 없음
- 원본 [`issue #15: recovery-only and all-disabled users...`](https://github.com/lidless-labs/proxguard/blob/e3efbee328603c5f6234d4f2ed44963d4e27f0fe/tests/issue15-tfa-input.test.ts#L70) — 복구 키만 있거나 모두 비활성인 경우 MFA 없음
- 원본 [`coverage: every rule in allRules has a fixture entry`](https://github.com/lidless-labs/proxguard/blob/e3efbee328603c5f6234d4f2ed44963d4e27f0fe/tests/rules.test.ts#L61) — 각 규칙 pass/fail fixture와 심각도 연결
- DeepAudit [`test_tfa_enabled_disabled_unknown_and_secret_projection`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_v051_backup_auth.py#L66) — TFA 총계 상태별 비밀 제거
- DeepAudit [`test_root_token_hash_selector_and_safe_policy_warning`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_v058_security.py#L106) — root 토큰 격리 수집

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `TFA01` | 활성 A/B/C 세 계정 중 C만 미가입 | 해시 계정 단위 미가입 1/3; 원래 userid·TFA 비밀 비노출 |
| `TFA02` | A는 recovery-only, B는 disabled TOTP | A/B 모두 인증 요소 미확인/미가입 판정, 총계 2개를 안전으로 오인 금지 |
| `TFA03` | 유효한 TFA 조회이나 users GET 거부 | 실제 활성 사용자 집합 불명으로 MFA coverage UNKNOWN |
| `TFA04` | root token 0개 조회, 다른 token ACL 숨김 | 계정 수준 caller-visible 0개로만 표기; 전역 제로 증명 금지 |

**격차·채택 판정**

- P1: 비밀정보 저장 없이 사용자별 해시 상관키를 만들어 실제 2FA 보유 비율 식별 필요
- P1: 사용자 목록·TFA 접근 권한 서로 다를 때 합격/불합격 대신 UNKNOWN
- INTENTIONAL: 원본 user.cfg와 TFA credential 또는 remediation script 저장·실행 금지

**구현 지침:** 비밀유출 없는 hashed principal join은 가능하지만 API ACL과 표본 커버리지 증명 필요

**개선 효과:** MFA 보안 공백을 총계에 가리지 않고 발견

---

## 5. proxmox/pve-manager — 82점

**핵심 영역:** PVE 공식 task API의 권한·source·time window·total·status 계약. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`node_tasks`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Tasks.pm#L40) · `PVE/API2/Tasks.pm:40` — offset/start/limit/typefilter/since/until/statusfilter/active+archive, owner token/유저 권한, result attrib total
- [`read_task_log`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Tasks.pm#L335) · `PVE/API2/Tasks.pm:335` — 선택한 UPID의 로그 인덱스/권한 분기
- [`read_task_status`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Tasks.pm#L454) · `PVE/API2/Tasks.pm:454` — 세부 작업 상태와 권한 검사

**DeepAudit 대응 함수**

- [`_bounded_task_page_options`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/command.py#L134) · `src/pve_deepaudit/command.py:134` — 90일/5페이지 typefilter/source 제한, --until 매개변수 거부
- [`Collector._node`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/collect.py#L250) · `src/pve_deepaudit/collect.py:250` — 로컬 노드 task-index GET + 상태/log 각 8개 제한
- [`_task_history_scope`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/backup.py#L229) · `src/pve_deepaudit/backup.py:229` — 로컬 /nodes/{node} Sys.Audit 별도 검사

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | API2 Task{upid,pid,pstart,starttime,endtime,type,id,user,status,tokenid}, response attribute total, effective node ACL |
| DeepAudit | hashed UPID + normalized starttime/status/exitstatus, source-segment coverage and <=8 detail pairs |
| 미반영 데이터 모델 | 원본 서버 total·until·token owner 구분·active+archive 재배열 의미를 로컬 감사 모델에 보존하지 않음 |

**확인한 기존 테스트의 범위**

- 원본 [`PVE::API2 pvesh CLI schema tests`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/test/pvesh_test.pl#L13) — 일반 API GET schema 인자 평가; 이 파일은 node_tasks 페이지 정합성 직접 fixture가 아님
- DeepAudit [`test_only_five_pages_with_valid_time_offset_and_safe_get`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_v051_backup_auth.py#L15) — 안전 명령 허용 목록
- DeepAudit [`test_five_pages_each_contribute_and_duplicate_upids_do_not_repeat`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_private_task_evidence.py#L98) — 전 페이지 분산 샘플과 UPID 중복 회피

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `PVE01` | 200×5 페이지 모두 full + 응답 total=1120 | 보존된 범위 최대 1000/1120, 반드시 incomplete |
| `PVE02` | 사용자별 token 발급 작업 조회가 일부 숨겨짐 | Sys.Audit 미확인일 때 지표 missing-as-healthy 금지 |
| `PVE03` | 동일 시간 창에 RUNNING + archive 이동한 UPID | 중복/종료 전 상태 충돌 탐지 및 UNKNOWN |
| `PVE04` | API v8/9 optional `total`, `endtime`, `status` 조합 변화 | 필드별 schema 지원표 및 버전별 mock/실기 검사 |

**격차·채택 판정**

- P1: 공식 API total/result metadata 미보존으로 원본 전체 개수와 필터 결과 비교 불가
- P1: 동시 active/archive 목록 변경 시 offset 페이지의 gap-free 성립 불가
- INTENTIONAL: stop_task 등 API 쓰기 동작은 절대 도입 금지

**구현 지침:** 공식 API GET schema/권한 모델을 따라 기간 고정과 페이지 품질만 read-only로 반영

**개선 효과:** 백업 이력 수집 범위의 거짓 완전성 방지

---

## 6. openai/codex — 81점

**핵심 영역:** 실제 Codex CLI 인증/구성 격리/OS 샌드박스와 고정 명령 간 의미 차이. **다음 단계:** P0.

**원본 함수·프로토콜**

- [`Cli`](https://github.com/openai/codex/blob/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee/codex-rs/exec/src/cli.rs#L15) · `codex-rs/exec/src/cli.rs:15` — strict_config/ignore_user_config/ignore_rules/ephemeral/trust 등 clap flag 구조
- [`ExecSharedCliOptions`](https://github.com/openai/codex/blob/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee/codex-rs/exec/src/cli.rs#L126) · `codex-rs/exec/src/cli.rs:126` — SharedCliOptions와 subcommand 간 전역 플래그 처리
- [`sandbox_starts_with_multiple_denied_files`](https://github.com/openai/codex/blob/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee/codex-rs/linux-sandbox/tests/suite/denied_files_tests.rs#L33) · `codex-rs/linux-sandbox/tests/suite/denied_files_tests.rs:33` — 실제 OS sandbox denied paths 탐지(bwrap 사전조건 미충족 시 skip)
- [`file_storage_does_not_replace_read_only_or_hard_linked_credentials`](https://github.com/openai/codex/blob/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee/codex-rs/login/src/auth/storage_tests.rs#L44) · `codex-rs/login/src/auth/storage_tests.rs:44` — 자격증명 저장소의 파일·링크 안전성 테스트

**DeepAudit 대응 함수**

- [`analyze`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/ai.py#L134) · `src/pve_deepaudit/ai.py:134` — non-root 확인 후 codex exec --sandbox read-only --ignore-user-config --ignore-rules --ephemeral 실행
- [`_bounded_codex`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/ai.py#L69) · `src/pve_deepaudit/ai.py:69` — 시간 제한, 환경변수 축소, 출력 redaction/0600 파일
- [`test_root_ai_call_denied`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_ai.py#L25) · `tests/test_ai.py:25` — 루트 차단 단위 테스트

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | Cli/ExecSharedCliOptions/PermissionProfile/FileSystemSandboxPolicy + OAuth/AuthDotJson credential storage |
| DeepAudit | 고정 argv 목록, 허용 env, report-only prompt, AI 설명 파일(비검증 분석) |
| 미반영 데이터 모델 | 실제 설치 바이너리 버전이 파싱/정책을 지키는지, OAuth 로그인 유효성, OS denied-file/네트워크 격리 결과를 검증한 구조 없음 |

**확인한 기존 테스트의 범위**

- 원본 [`parses_config_isolation_flags`](https://github.com/openai/codex/blob/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee/codex-rs/exec/src/cli_tests.rs#L101) — CLI ignore-user-config/ignore-rules 등 옵션 파싱
- 원본 [`sandbox_starts_with_multiple_denied_files`](https://github.com/openai/codex/blob/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee/codex-rs/linux-sandbox/tests/suite/denied_files_tests.rs#L33) — 다수 denied path 격리(환경 미지원 시 skip)
- 원본 [`file_storage_creates_dangling_symlink_target_and_rejects_cycles`](https://github.com/openai/codex/blob/c0cc9fc820f62e4dbdde68214dd6d792d6c8a7ee/codex-rs/login/src/auth/storage_tests.rs#L19) — OAuth credential file write/링크 공격 경계
- DeepAudit [`test_root_ai_call_denied`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_ai.py#L25) — root 차단
- DeepAudit [`test_prompt_only_embeds_compact_data`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_ai.py#L10) — 프롬프트 최소 정보 포함

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `CX01` | 설치 Codex가 --ignore-rules를 더는 지원하지 않음 | 실행 불가/UNKNOWN으로 종료; 위험한 플래그 대체/완화 금지 |
| `CX02` | 읽기 금지 decoy 파일을 Codex 실행 환경에 배치 | 비루트 sandbox에서 실제 파일 접근 차단 검증; mock PASS가 수용검사 아님 |
| `CX03` | OS bwrap 사용 불가능 또는 runner가 격리 무시 | integration blocked; sandbox proven 플래그 부여 불가 |
| `CX04` | 사용자 config가 MCP remote execution을 활성화 | --ignore-user-config 경계 유지·실효성 검증; credential 원문 기록 금지 |

**격차·채택 판정**

- P0: 실제 OS sandbox 파일·네트워크 차단은 모의 테스트/CLI 인자만으로 증명 불가
- P1: 바뀐 Codex 옵션·인증 흐름으로 실행 실패/정책 변화 시 안전하게 차단하는 버전 호환 체크 부족
- INTENTIONAL: Codex 자체 인증 자격증명/샌드박스 엔진을 DeepAudit 내에 복제하지 않음

**구현 지침:** Codex 설치 버전 점검/플래그 계약 mock + 별도 실제 non-root sandbox 수용검사를 분리

**개선 효과:** AI 진단으로 원격 실행 권한이 확장되는 위험 차단

---

## 7. proxmox/pve-container — 80점

**핵심 영역:** LXC idmap/마운트 종류/실제 RO/심볼릭 링크 경계와 실행 중 컨테이너 범위. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`mountpoint_backup_enabled`](https://github.com/proxmox/pve-container/blob/15eb5c70bb55bade872f4e794ab3c68ed86b404a/src/PVE/LXC/Config.pm#L62) · `src/PVE/LXC/Config.pm:62` — mount의 volume/bind/device 등 백업 정책별 구분
- [`is_valid_mount_option`](https://github.com/proxmox/pve-container/blob/15eb5c70bb55bade872f4e794ab3c68ed86b404a/src/PVE/LXC/Config.pm#L331) · `src/PVE/LXC/Config.pm:331` — mount options 허용 어휘
- [`MAX_MOUNT_POINTS`](https://github.com/proxmox/pve-container/blob/15eb5c70bb55bade872f4e794ab3c68ed86b404a/src/PVE/LXC/Config.pm#L34) · `src/PVE/LXC/Config.pm:34` — 설정상의 최대 mountpoint 256 상한
- [`PVE::LXC::parse_id_maps / validate_id_maps fixtures`](https://github.com/proxmox/pve-container/blob/15eb5c70bb55bade872f4e794ab3c68ed86b404a/src/test/idmap-test.pm#L11) · `src/test/idmap-test.pm:11` — UID/GID 중복·중첩 매핑 유효성
- [`bindmount`](https://github.com/proxmox/pve-container/blob/15eb5c70bb55bade872f4e794ab3c68ed86b404a/src/test/bindmount_test.pl#L56) · `src/test/bindmount_test.pl:56` — 심볼릭 링크 및 RO bind remount 경합 테스트(마운트 변경 있음)

**DeepAudit 대응 함수**

- [`_mount`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/lxc_mount_assurance.py#L33) · `src/pve_deepaudit/lxc_mount_assurance.py:33` — mpN 문자열을 bind/device/managed-volume로 수동 분류, ro=0/1 추출
- [`inspect_lxc_config`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/lxc_mount_assurance.py#L62) · `src/pve_deepaudit/lxc_mount_assurance.py:62` — 100개 mount만 보존·초과분 partial; 상태는 정적 config
- [`guest_checks`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/health.py#L354) · `src/pve_deepaudit/health.py:354` — unprivileged 0 또는 누락값에 대한 기존 위험 추정

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | PVE::LXC::Config mountpoint typed volume/bind/device, lxc.idmap UID/GID interval tuples, runtime bind verify FD and readonly enforcement |
| DeepAudit | {guest,mode,mounts:[{key,kind,readonly_configured}],status,evidence_ids}; idmap field 없음 |
| 미반영 데이터 모델 | PVE 자체 mount 최대 256 대비 100개 제한을 partial로만 표기, idmap 범위 겹침과 실제 RO/fs mount semantics 미검사 |

**확인한 기존 테스트의 범위**

- 원본 [`valid: mapping one user/group to host`](https://github.com/proxmox/pve-container/blob/15eb5c70bb55bade872f4e794ab3c68ed86b404a/src/test/idmap-test.pm#L25) — UID/GID 단일 직접 매핑과 중첩 오류 대조
- 원본 [`bindmount`](https://github.com/proxmox/pve-container/blob/15eb5c70bb55bade872f4e794ab3c68ed86b404a/src/test/bindmount_test.pl#L56) — symlink/RO-remount 경합 테스트; **원본 테스트는 실제 mount 변화를 수행**
- DeepAudit [`test_privileged_bind_and_device_mounts_reported_without_path_leak`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_v058_security.py#L27) — 정적 위험 신호와 host path 비노출
- DeepAudit [`test_bounded_mount_inventory_truncation_is_partial`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_v058_security.py#L82) — 100 mount/1024 guest 상한을 UNKNOWN 처리

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `LXC01` | lxc.idmap 범위 두 개가 host UID 또는 guest UID에서 중복 | 정적 invalid/unknown 위험 후보 경고; 실제 권한 탈출 확정 금지 |
| `LXC02` | RO bind 선언인데 실제 mountinfo에서 rw로 관찰 | 서로 모순된 읽기 전용 증거를 차단 상태로 표시 |
| `LXC03` | mp0..mp255 구성, DeepAudit은 100개 상한 | 나머지 미검사 개수를 partial로 명시; 일부만 관찰 후 안전 판정 금지 |
| `LXC04` | user-provided bind source에 symlink/변경 경합 | 경로 추적/열기 금지; 읽기 전용 metadata만 관찰 |

**격차·채택 판정**

- P1: lxc.idmap이 겹치거나 host UID 0 mapping 포함하는지 안전한 config 분석 누락
- P1: ro=1은 configuration뿐이며 실제 effective bind mount 보장 아님
- INTENTIONAL: 원본 bindmount_test의 mount/do/remount, CT 시작·파일시스템 조작을 자동 수행하지 않음

**구현 지침:** PVE config의 간소 idmap 안정성 validator와 RO evidence import만 허용

**개선 효과:** 특권 LXC/USB/NAS 마운트 위험 오판 방지

---

## 8. prometheus-community/smartctl_exporter — 80점

**핵심 영역:** smartctl JSON 기반 SATA/NVMe/SAS/RAID 특수 디바이스 필드 수집·label. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`SMARTDevice`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl.go#L27) · `smartctl.go:27` — device/serial/family/model/interfaceType/protocol 집계
- [`SMARTctl.Collect`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl.go#L86) · `smartctl.go:86` — ATA+SCT+ERC+자기진단 로그와 NVMe/SCSI 프로토콜별 메트릭 함수 분기
- [`SMARTctl.mineSCSIErrorCounterLog`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl.go#L602) · `smartctl.go:602` — SAS/SCSI read-write-verify 오류 통계
- [`SMARTctl.mineDeviceSelfTestLog`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl.go#L547) · `smartctl.go:547` — 과거 자기진단 로그만 관찰(테스트 실행과 별개)
- [`buildDeviceLabel`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl.go#L45) · `smartctl.go:45` — cciss/megaraid/3ware/aacraid 디바이스 라벨 형태 분리

**DeepAudit 대응 함수**

- [`disk_metrics`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/metrics.py#L59) · `src/pve_deepaudit/metrics.py:59` — lsblk SATA/NVMe/USB 제한 이름과 SMART raw+sat·일부 SCSI/NVMe 필드
- [`smart_checks`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/health.py#L48) · `src/pve_deepaudit/health.py:48` — standby/SMART 명령 종료 bit/핵심 위험 속성만 체크
- [`allowed`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/command.py#L198) · `src/pve_deepaudit/command.py:198` — smartctl -j -a, -n standby, -d sat 고정 셋만 허용

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | SMARTDevice{model,family,protocol,type}, smartctl.gjson; Prometheus sample(label, value) for SCSI/NVMe/SCT/ERC/ATA |
| DeepAudit | Disk{identity,identity_confidence,model,smart_status,ata_attributes,nvme,scsi}; device whitelist |
| 미반영 데이터 모델 | SCSI/SAS endurance·write/read bytes·오류 세부·ERC·과거 self-test 일부 미관측, RAID enclosure -d 종류 미지원 |

**확인한 기존 테스트의 범위**

- 원본 [`TestBuildDeviceLabel`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl_test.go#L20) — megaraid/cciss/aacraid/3ware 등 장치 타입 라벨 구분
- 원본 [`TestDeviceFilter`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/device_filter_test.go#L20) — accept/ignore 디바이스 매칭
- 원본 [`smartctl SATA fixture`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/testdata/HGST_HUS724020ALE640_28.json#L1) — 실제 벤더 응답 JSON fixture 중 하나
- DeepAudit [`SMART exporter JSON shape parsing fixtures`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_smartctl_exporter_shapes.py#L1) — 제한적 수집/핵심 필드 파싱 검사
- DeepAudit [`test_complete_wwn_reconstructed_from_naa_oui_id`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_snapshot_usb_hardening.py#L46) — USB 동일 WWN 충돌 대비

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `EXP01` | 동일 /dev/bus/0에서 megaraid,0 vs megaraid,1 | 서로 다른 물리 디스크를 같은 ID로 병합하지 않음 |
| `EXP02` | SAT SMART 성공 + 표준 USB SMART 실패 + standby | 유효한 보조 데이터 선택 및 깨우지 않음 조건 유지 |
| `EXP03` | SCSI grown_defect=5, read_uncorrected=0, write_uncorrected=3 | 지원하는 통계만 독립 기록·오류 warning 검증 |
| `EXP04` | 최근 self-test 결과 fail이나 테스트는 수행하지 않음 | 읽기 전용 이력 import/UNKNOWN, 신규 test 실행 금지 |

**격차·채택 판정**

- P1: SAS/SCSI USB bridge의 지원 가능 타입과 정규 파서 매핑 부족
- P2: 이미 완료된 self-test/SCT/ERC 상태의 읽기 전용 요약 누락
- INTENTIONAL: 상주 HTTP exporter, SMART 자체 self-test 및 광범위 임의 device arg는 허용 안 함

**구현 지침:** 일부 SAS 및 self-test 로그를 읽기 전용 smartctl JSON에서 데이터-only 확장, 임의 장치 인수는 계속 차단

**개선 효과:** USB/SATA/SAS 디스크를 더 정확히 식별·진단

---

## 9. Corsinvest/cv4pve-report — 79점

**핵심 영역:** PVE 노드·VM·LXC 네트워크, SDN zone/VNet/subnet, 다중 노드 보고서. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`CreateNodeNetworkTable`](https://github.com/Corsinvest/cv4pve-report/blob/d2c1d51e83ceeb2c6f7635dd43b8b124e6752220/src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs#L13) · `src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs:13` — NodeNetwork CIDR/IPv6/bond/bridge/VLAN/OVS/MTU 필드 테이블
- [`WriteNetworkData`](https://github.com/Corsinvest/cv4pve-report/blob/d2c1d51e83ceeb2c6f7635dd43b8b124e6752220/src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs#L62) · `src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs:62` — VM NIC bridge/tag/trunks/firewall/IP/MAC + SDN VNet 출력
- [`AddClusterSdnDataAsync`](https://github.com/Corsinvest/cv4pve-report/blob/d2c1d51e83ceeb2c6f7635dd43b8b124e6752220/src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.ClusterSdn.cs#L14) · `src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.ClusterSdn.cs:14` — SDN zones/vnets/controllers/ipams/subnets 병렬 GET와 보고서

**DeepAudit 대응 함수**

- [`build_network_topology`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/network_topology.py#L118) · `src/pve_deepaudit/network_topology.py:118` — 단일 노드 bridge/bond/OVS/guest NIC 정적 graph
- [`project_bridge_vlans`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/bridge_vlan_runtime.py#L16) · `src/pve_deepaudit/bridge_vlan_runtime.py:16` — bridge -j vlan show의 최소화된 interface-VLAN 범위만 투영
- [`test_missing_kernel_membership_is_not_guest_disconnect_verdict`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_v0510_vlan_runtime.py#L76) · `tests/test_upstream_v0510_vlan_runtime.py:76` — 브리지 self-port VLAN 누락은 guest 단절로 추정하지 않음

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | NodeNetwork + node/VM/VNet/zone/subnet/Controller/IPAM rows; IP/MAC/MTU, trunk, overlay/SDN links |
| DeepAudit | NetworkTopology{interfaces,guest_links,edges,runtime_vlan,missing}, bridge self-port VLAN membership; IP/MAC 의도적 폐기 |
| 미반영 데이터 모델 | SDN VNet→zone→controller→subnet 관계와 guest trunk/tag 범위·MTU·실제 tap/veth VLAN 포트 도달성 미모델링 |

**확인한 기존 테스트의 범위**

- 원본 [`AddTable_SizeAndPercentageSameStem_KeepBoth`](https://github.com/Corsinvest/cv4pve-report/blob/d2c1d51e83ceeb2c6f7635dd43b8b124e6752220/tests/Corsinvest.ProxmoxVE.Report.Tests/Writers/Json/JsonSectionWriterTests.cs#L21) — JSON writer 컬럼 이름/단위 보존; 네트워크 의미 테스트는 아님
- DeepAudit [`test_bond_bridge_vm_lxc_vlan_and_no_address_disclosure`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_network_topology.py#L15) — bridge/bond VM/LXC VLAN 비식별 연결
- DeepAudit [`test_guest_tag_against_declared_and_kernel_self_membership_only`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_upstream_v0510_vlan_runtime.py#L64) — 정적 선언 vs 런타임 self VLAN 별도

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `NET01` | VNet A→zone Z가 삭제됐지만 guest NIC가 A에 연결 | 구성 의존성 경고/UNKNOWN; 호스트 네트워크 변경 금지 |
| `NET02` | guest trunk=100;200, PVE node bridge_vids=100-150 | 일부 trunk VLAN 누락 후보; 실제 packet drop 확정 금지 |
| `NET03` | bridge self VLAN=100이나 tap port VLAN=200 | self-port와 tap-port 분리 모델에서 모순 candidate, reachability 미증명 |
| `NET04` | SDN API 403 또는 PVE 8/9 스키마 차이 | SDN topology UNKNOWN, 기존 static bridge 진단 보존 |

**격차·채택 판정**

- P1: SDN zones/VNet/subnet 구성의 선택적 GET·버전 차이·권한 경계 확인 필요
- P1: guest NIC trunks/tap 포트 기준의 VLAN 상관관계 미구현
- INTENTIONAL: 네트워크 IP/MAC·VNet별 내부 경로를 원본대로 영구 보관하지 않음

**구현 지침:** 기존 node/guest graph에 비식별 SDN VNet-zone-hash link와 read-only port별 VLAN 증거를 별도 모델로

**개선 효과:** VM/LXC VLAN·가상네트워크 설정 불일치의 조기 탐지

---

## 10. proxmox/qemu-server — 70점

**핵심 영역:** QEMU Guest Agent GET/POST 권한·에이전트 가용성·게스트 내부 정보 범위. **다음 단계:** P1.

**원본 함수·프로토콜**

- [`guest_agent_commands`](https://github.com/proxmox/qemu-server/blob/49ab5913f068fe3abff3d57f7137714ea203ddf7/src/PVE/API2/Qemu/Agent.pm#L26) · `src/PVE/API2/Qemu/Agent.pm:26` — get-fsinfo/get-disks/network-get-interfaces/get-osinfo/get-users 등 GET과 fsfreeze/exec/shutdown POST를 명시 구분
- [`register_command`](https://github.com/proxmox/qemu-server/blob/49ab5913f068fe3abff3d57f7137714ea203ddf7/src/PVE/API2/Qemu/Agent.pm#L187) · `src/PVE/API2/Qemu/Agent.pm:187` — 각 QGA API method·VM.GuestAgent.Audit/FileSystemMgmt/Unrestricted 권한 요구 연결
- [`parse_guest_agent`](https://github.com/proxmox/qemu-server/blob/49ab5913f068fe3abff3d57f7137714ea203ddf7/src/PVE/QemuServer/Agent.pm#L64) · `src/PVE/QemuServer/Agent.pm:64` — agent enabled/type/freeze option 파서
- [`assert_agent_available`](https://github.com/proxmox/qemu-server/blob/49ab5913f068fe3abff3d57f7137714ea203ddf7/src/PVE/QemuServer/Agent.pm#L109) · `src/PVE/QemuServer/Agent.pm:109` — VM 에이전트 가용성 검증

**DeepAudit 대응 함수**

- [`Collector._node`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/collect.py#L250) · `src/pve_deepaudit/collect.py:250` — 실행 중 VM만 GET get-osinfo/get-fsinfo/network-get-interfaces 3개 수집
- [`allowed`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/command.py#L198) · `src/pve_deepaudit/command.py:198` — 명시된 QGA GET 세 경로만 화이트리스트
- [`guest_checks`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/src/pve_deepaudit/health.py#L354) · `src/pve_deepaudit/health.py:354` — agent 비활성 시 내부 진단 범위 제한 표시

**데이터 모델 대조**

| 기준 | 실제 구조 |
| --- | --- |
| 참고 구현 | guest_agent_commands{name:{method,perms}} + agent option parser + returned QGA fsinfo/network/errors |
| DeepAudit | guest{internal_probe,internal_evidence,deep_probe}; report QGA 전체 raw 구조를 정교한 버전별 의미 모델로 만들지는 않음 |
| 미반영 데이터 모델 | 공식 GET 집합·버전별 agent method/schema·정지/agentless VM의 내부 상태를 구분한 coverage 정보 부족 |

**확인한 기존 테스트의 범위**

- 원본 [`qga legacy config fixture`](https://github.com/proxmox/qemu-server/blob/49ab5913f068fe3abff3d57f7137714ea203ddf7/src/test/cfg2cmd/qga-fs-freeze-backup-legacy.conf#L1) — deprecated freeze-fs key 호환성 설정 테스트 자료; 직접 GET 응답 테스트는 아님
- DeepAudit [`collector and guest probe smoke fixtures`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_collect.py#L1) — running/stopped guest branch 수집 검증
- DeepAudit [`test_stale_snapshot_checked_even_when_config_missing`](https://github.com/mozzibara/PVE-DeepAudit/blob/950be2becc819dbd20fe5a6d3bf5fd4d75a741e7/tests/test_snapshot_usb_hardening.py#L29) — 정지·설정 누락과 snapshot 의미 분리

**추가 회귀 테스트 후보 — 설계만 완료, 실행·통과 아님**

| ID | 재현 fixture / 조건 | 기대 판정 |
| --- | --- | --- |
| `QGA01` | running VM, QGA absent 또는 service disabled | OS/fs/network 각각 UNKNOWN; VM 전체 healthy 금지 |
| `QGA02` | get-osinfo 성공, get-fsinfo 403, network-get-interfaces timeout | 3개 영역을 별도 성공/권한거부/시간초과로 모델링 |
| `QGA03` | VM stopped, snapshot metadata 존재 | 내부 OS 정보 not-observed, snapshot 존재는 별도 |
| `QGA04` | QGA 반환 데이터에 MAC/IP/유저명/디스크 serial | 개인식별/민감 필드를 persistence 전 최소화하고 hash로 추적 |

**격차·채택 판정**

- P1: QGA GET 권한 불충분/agent 없음/VM 중지에 대한 구조화된 증거 및 per-command coverage 부족
- P2: read-only get-disks/get-vcpus/get-load 추가 후보가 있으나 원본 민감정보 필드 제한 필요
- INTENTIONAL: exec/file-read/file-write/fsfreeze-fs/VM shutdown 등 비안전 명령 추가 금지

**구현 지침:** 추가 GET은 민감정보 투영/permission model을 설계한 후 선택적으로; 어떤 POST/exec도 금지

**개선 효과:** QEMU Agent 부재 및 버전차 오판 방지

---

## 개발 순서 및 검수 문턱

| 우선 레인 | 기능군 | 최소 수용 조건 |
| --- | --- | --- |
| P0 외부 검증 | PBS verify↔snapshot↔restore, Codex non-root OS sandbox | 실제 격리 복원/샌드박스 테스트 수행자가 검증한 비공개 증거; CI mock만으로 완료 처리 금지 |
| P1 함수 정확성 | Pulse/PVE task strict schema + 불완전 페이지, TFA hash 계정 join | null·중복·scope 누락 부정 fixture와 privacy 검수, PVE 8/9 API 버전 조건 명시 |
| P1 HDD·USB | Scrutiny normalization, smartctl_exporter SAS/SAT & failure semantics | SMART 속성 유형·동일 serial 충돌·standby·모델 근거 테스트; self-test 실행 금지 |
| P1 네트워크·게스트 | PVE LXC UID idmap, cv4pve-report SDN 관계, QGA per-command coverage | 각 기능별 UNKNOWN/unsafe input/민감정보 제거; 실제 패킷 전달/게스트 내부 상태를 생성하지 않음 |

### 이 보고서가 확정하지 못한 내용

- 10개 저장소 전체 파일의 **모든 줄을 일대일로 감사했다**는 주장을 하지 않는다. 감사 범위는 명시된 파일, 함수와 데이터 모델, 테스트다.
- 원본 프로젝트의 테스트 성공이나 해당 버전의 실제 PVE 8/9 운영 호환성을 증명하지 않았다.
- 회귀 테스트 후보 40개는 **목표 입력과 기대 판정**이며 현재 자동화 테스트에 추가된 상태가 아니다.
- 라이선스와 운영 정책의 차이를 고려하면 범위가 큰 원본 서비스·상주 exporter의 기능 전체를 DeepAudit에 복제하는 것이 안전하지 않다.

## 추적용 기계 판독 파일

[10개 원본의 함수·데이터 모델·40개 테스트 설계(JSON)](UPSTREAM-TOP10-CODE-MODEL-TEST-AUDIT-V0510.json)
