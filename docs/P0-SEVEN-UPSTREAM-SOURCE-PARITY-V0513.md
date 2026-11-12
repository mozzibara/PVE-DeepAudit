# v0.5.13 P0 7개 기능 — Proxmox 공식 코드·참고 소스·원본 테스트 재대조

**기준:** DeepAudit `main@a607a6f9f2900785a79f291b880bb4aea27d3b5d` (v0.5.12). 감사 날짜: 2026-11-12.

## 결론

기존 P0 7개 기능을 **실제 함수, 응답/데이터 모델, 선택된 원본 테스트**의 세 축에서 재대조했다. 공식 Proxmox PVE/PBS의 기능이 DeepAudit 코드와 동등함을 가정하지 않았다. 특히 **F04의 단일 `content` 인수 오해석**, **F09 노드별 백업 포함 관계**, **F07의 별도 ZFS 데이터 오류**, **F03의 PBS 개별 백업 검증 상태 필드**가 실질적인 차이로 확인됐다.

**적용:** F04·F09·F07 정확성 보정, F03 수집 메타데이터 보완, F07 ZFS 출력 개인정보 최소화를 반영했다. F05·F08·F14는 범위를 확장하지 않고 원본 테스트를 토대로 현재의 **부분 관측·UNKNOWN 경계**가 타당한지 재확인했다.

**중요한 한계:** 업스트림 저장소 전체 소스 전수 비교도, 원본 Perl/Rust/Go/ZFS 테스트 실행도, 실제 PVE/PBS/USB 실장비 검증도 아니다. 공개 `proxmox/proxmox-backup` GitHub 미러는 **현행 2026 PBS 공식 릴리스 코드와 일치한다고 입증할 수 없는 과거 스냅샷**이다. 실제 최신 코드는 [Proxmox 공식 Git](https://git.proxmox.com/)과 설치된 PBS/PVE 패키지 버전을 확인해야 한다.

## 개별 결과

| ID | 감사 판정 | 핵심 차이 | 조치 |
| --- | --- | --- | --- |
| **F03** | 부분 일치·공식 필드 보완 | PVE backup row: subtype/format/vmid/ctime/verification{state,upid}; projections retain ONLY type, vmid, bounded timestamp/size, allowlisted  | verification.state safe import (ok/failed/unknown); per-visible-artifact verification status counts without claiming cryptographic comp |
| **F04** | P0 실제 오류 수정 | Before: one --content images,rootdir request (empty/unsupported). After: independent --content images and --content rootdir GET, each bound  | split into two validated read-only GETs (opt-in only); project content type from GET selector, not absent response field; denied or mis |
| **F05** | 부분 일치; 유효 패킷 정책 미검증 | Caller-visible zone/vnet HMAC relationship + PVE node/guest bridge tags + kernel bridge-port VLAN ranges + explicit PVE firewall enable flag | No change; upstream tests confirm selected config-only scope, not runtime equivalence |
| **F07** | P0 데이터 오류 사각지대·파일명 노출 수정 | Separates ZFS vdev counters from errors: N data errors; HMAC projects pool/opaque vdev names and discards filename/action free text before E | report ZFS_REPORTED_DATA_ERRORS when vdev counters are zero; pre-persistence remove file paths, by-id serials and opaque pool names |
| **F08** | 제한된 구현 일치; 근본적 offset drift 미해결 | Fixed 90-day start/end, at most 5×200 results, HMAC UPIDs, page total hints, order/temporal checks; labels gap_free_proven=False always. | New pinned regression: cross-page order inversion still cannot prove lifetime coverage |
| **F09** | P0 노드 제한 선택 오류 수정 | Guest type/vmid and optional guest node, job node/enabled/schedule/VMID/pool/skip; records task logs and observed artifact freshness separat | node-limited job selection now excludes other nodes; missing guest node => uncertain |
| **F14** | 부분 일치; 예측 실패 점수 금지 유지 | smartctl JSON normalized/raw/worst/thresh/when_failed, firmware, hashed WWN/serial, health status, USB collision state; ATA history only wit | No change; previous v0.5.12 tests already preserve Scrutiny bitmask distinction, vendor-unknown raw values and collision boundaries |

## 함수별 1:1 소스·데이터 모델·테스트 대조

### F03 — PBS 작업→백업 목록→개별 검증 상태→복원 증거

**판정:** 부분 일치·공식 필드 보완. **기능 범위:** PVE backup row: subtype/format/vmid/ctime/verification{state,upid}; projections retain ONLY type, vmid, bounded timestamp/size, allowlisted verification_state; drop UPID/volid/notes/fingerprint.

**고정 SHA 상류 함수 및 검증 파일**

| 원본 | 고정 SHA 원본 경로 | 함수·원본 테스트에 확인된 의미 |
| --- | --- | --- |
| `proxmox/pve-storage` | [`src/PVE/Storage/PBSPlugin.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/Storage/PBSPlugin.pm) | list_volumes(): vm/ct → qemu/lxc, verification.state; UPID·encrypted fingerprint is sensitive |
| `proxmox/pve-storage` | [`src/PVE/API2/Storage/Content.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/API2/Storage/Content.pm) | GET /nodes/{node}/storage/{storage}/content; caller access per volume |
| `proxmox/proxmox-backup` | [`src/server/verify_job.rs`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/src/server/verify_job.rs) | do_verification_job()/verify_all_backups() processes configured namespace, selective verification, job state |
| `proxmox/proxmox-backup` | [`tests/verify-api.rs`](https://github.com/proxmox/proxmox-backup/blob/4940514b0f05d6cd6a5f711edfdd47c1fa41b537/tests/verify-api.rs) | verify_root_api(): schema/router validation, NOT actual restores |

**DeepAudit 실제 대응:** `project_backup_content()`, `_latest_artifacts()`, `build_backup_proof_chain()`, `collect_pbs_readonly()`

**수정 또는 판정 유지:** verification.state safe import (ok/failed/unknown); per-visible-artifact verification status counts without claiming cryptographic completeness.

**독립 회귀 검증:** `PBSBackupSourceTests.test_snapshot_verification_metadata_not_restore_proof`, `PBSBackupSourceTests.test_failed_and_malformed_verification_fields_are_bounded`.

**미해결 항목:** PBS GitHub mirror is historical; namespace-level authoritative chunk and manifest verify, verified_at, restore drill and ACL completeness remain UNKNOWN. **후속:** P1/live.

### F04 — PVE images/rootdir 목록과 실제 게스트 참조 대조

**판정:** P0 실제 오류 수정. **기능 범위:** Before: one --content images,rootdir request (empty/unsupported). After: independent --content images and --content rootdir GET, each bound to expected evidence name/content and per-run HMAC. Guest config includes unusedN.

**고정 SHA 상류 함수 및 검증 파일**

| 원본 | 고정 SHA 원본 경로 | 함수·원본 테스트에 확인된 의미 |
| --- | --- | --- |
| `proxmox/pve-storage` | [`src/PVE/Storage.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/Storage.pm) | volume_list() sets $cts=[$content] without parsing comma-list; one content kind each |
| `proxmox/pve-storage` | [`src/PVE/API2/Storage/Content.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/API2/Storage/Content.pm) | index(): permitted GET, returned volid/format/owner vmid, content property not guaranteed |
| `proxmox/pve-storage` | [`src/test/list_volumes_test.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/test/list_volumes_test.pm) | list_volumes scenarios for image/rootdir/backup and plugin differences |
| `proxmox/pve-storage` | [`src/test/run_volume_access_tests.pl`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/test/run_volume_access_tests.pl) | per-volume caller permission filtering |

**DeepAudit 실제 대응:** `Collector._node()`, `SafeRunner.allowed()`, `SafeRunner.run()`, `project_volume_inventory()`, `assess_volume_references()`

**수정 또는 판정 유지:** split into two validated read-only GETs (opt-in only); project content type from GET selector, not absent response field; denied or missing type => partial, never deletion_safe; reject unprojected/malformed storage GET at capture boundary.

**독립 회귀 검증:** `PVEStorageSourceTests.test_single_content_filter_and_both_volume_kinds`, `PVEStorageSourceTests.test_permission_denial_in_one_type_never_proves_complete`, `PVEStorageSourceTests.test_rootdir_pre_persistence_projection_and_name_binding`.

**미해결 항목:** Storage-specific volume ID escaping, snapshot parents, other node/cluster permission completeness and real PVE 8/9 live GET remain unverified. **후속:** P0 fixed + P0/live.

### F05 — SDN·방화벽 설정과 Linux bridge 런타임 비교

**판정:** 부분 일치; 유효 패킷 정책 미검증. **기능 범위:** Caller-visible zone/vnet HMAC relationship + PVE node/guest bridge tags + kernel bridge-port VLAN ranges + explicit PVE firewall enable flags. No OVS flow or effective packet path claim.

**고정 SHA 상류 함수 및 검증 파일**

| 원본 | 고정 SHA 원본 경로 | 함수·원본 테스트에 확인된 의미 |
| --- | --- | --- |
| `proxmox/pve-network` | [`src/PVE/API2/Network/SDN/Nodes/Status.pm`](https://github.com/proxmox/pve-network/blob/4529016c03589b2fa44ba22b5401a73a6aabe08e/src/PVE/API2/Network/SDN/Nodes/Status.pm) | SDN node status routes to fabrics/zones/vnets with distinct configuration views |
| `proxmox/pve-network` | [`src/test/run_test_vnets_blackbox.pl`](https://github.com/proxmox/pve-network/blob/4529016c03589b2fa44ba22b5401a73a6aabe08e/src/test/run_test_vnets_blackbox.pl) | black-box SDN and IPAM configuration tests |
| `proxmox/pve-network` | [`src/test/run_test_zones.pl`](https://github.com/proxmox/pve-network/blob/4529016c03589b2fa44ba22b5401a73a6aabe08e/src/test/run_test_zones.pl) | node interface, zone plugin and VLAN-awareness mocked tests |
| `proxmox/pve-firewall` | [`src/PVE/FirewallSimulator.pm`](https://github.com/proxmox/pve-firewall/blob/82888bc0a16a989e2858f47dc56c73741fd36d5b/src/PVE/FirewallSimulator.pm) | simulate_firewall(): packet/bridge/interface/rule semantics beyond structural flag counts |

**DeepAudit 실제 대응:** `build_network_topology()`, `runtime_bridge_vlans()`, `sdn_relationships()`, `network_runtime_assurance()`

**수정 또는 판정 유지:** No change; upstream tests confirm selected config-only scope, not runtime equivalence.

**독립 회귀 검증:** `PVEFirewallSDNSourceTests.test_configuration_is_not_packet_enforcement`, `F05NetworkRuntimeTests.test_running_guest_missing_kernel_tag_is_configuration_candidate`.

**미해결 항목:** SDN runtime node status, nft backend effective chain mapping, OVS flow semantics, trunk/QinQ and packet forwarding proof still absent. **후속:** P1/code or P0/live.

### F07 — ZFS 데이터 오류·vdev 카운터와 LVM/mdRAID

**판정:** P0 데이터 오류 사각지대·파일명 노출 수정. **기능 범위:** Separates ZFS vdev counters from errors: N data errors; HMAC projects pool/opaque vdev names and discards filename/action free text before EvidenceStore. Counts may represent shared parent/leaf events.

**고정 SHA 상류 함수 및 검증 파일**

| 원본 | 고정 SHA 원본 경로 | 함수·원본 테스트에 확인된 의미 |
| --- | --- | --- |
| `openzfs/zfs` | [`cmd/zpool/zpool_main.c`](https://github.com/openzfs/zfs/blob/91bb4127d167893d770467b36f56bf159f9717dd/cmd/zpool/zpool_main.c) | zpool_do_status(): pool/vdev READ WRITE CKSUM and separate permanent error summary |
| `openzfs/zfs` | [`tests/zfs-tests/tests/functional/cli_root/zpool_status/zpool_status_-v.ksh`](https://github.com/openzfs/zfs/blob/91bb4127d167893d770467b36f56bf159f9717dd/tests/zfs-tests/tests/functional/cli_root/zpool_status/zpool_status_-v.ksh) | text_errcount()/JSON errcount; named failed files, read permission differences |
| `proxmox/pve-storage` | [`src/PVE/Storage.pm`](https://github.com/proxmox/pve-storage/blob/50bbabb4d6cec50d5b049f0b7a49f1a87dbdc30e/src/PVE/Storage.pm) | volume_list() and storage plugin activated/read scopes differ from physical device status |

**DeepAudit 실제 대응:** `project_zpool_status()`, `evaluate_storage_correlations()`, `mdraid_metrics()`, `disk_metrics()`

**수정 또는 판정 유지:** report ZFS_REPORTED_DATA_ERRORS when vdev counters are zero; pre-persistence remove file paths, by-id serials and opaque pool names.

**독립 회귀 검증:** `OpenZFSSourceTests.test_permanent_data_error_with_zero_vdev_counters`, `OpenZFSSourceTests.test_no_known_error_is_not_full_integrity_proof`, `OpenZFSSourceTests.test_zpool_status_projection_drops_file_paths_and_by_id_serial`, `OpenZFSSourceTests.test_runner_zpool_drops_raw_file_paths_before_evidence`.

**미해결 항목:** Scrub/resilver correctness, OpenZFS JSON structured fallback, by-id/udev mapping, multi-disk correlation and full file restorability require live proof. **후속:** P0 fixed + P0/live.

### F08 — PVE 작업 페이지·UPID 중복·범위 검증

**판정:** 제한된 구현 일치; 근본적 offset drift 미해결. **기능 범위:** Fixed 90-day start/end, at most 5×200 results, HMAC UPIDs, page total hints, order/temporal checks; labels gap_free_proven=False always.

**고정 SHA 상류 함수 및 검증 파일**

| 원본 | 고정 SHA 원본 경로 | 함수·원본 테스트에 확인된 의미 |
| --- | --- | --- |
| `proxmox/pve-manager` | [`PVE/API2/Tasks.pm`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Tasks.pm) | node_tasks(): source=archive/active/all, since/until, start/limit, scope Sys.Audit, result total |
| `rcourtman/Pulse` | [`internal/monitoring/backup_task_history.go`](https://github.com/rcourtman/Pulse/blob/07cd8538ad9fe9c1b6c4b3d08a86190eec3afdb0/internal/monitoring/backup_task_history.go) | readBackupTaskHistory()/retainUnreadBackupTasks(): bounded live window vs separately persisted history |
| `rcourtman/Pulse` | [`internal/monitoring/backup_task_history_test.go`](https://github.com/rcourtman/Pulse/blob/07cd8538ad9fe9c1b6c4b3d08a86190eec3afdb0/internal/monitoring/backup_task_history_test.go) | TestVzdumpGuestResultMissingVerdictIsUnknown: gaps/truncated per-guest logs cannot prove task success |

**DeepAudit 실제 대응:** `Collector._node()`, `select_backup_task_sample_upids()`, `_task_results()`, `page_continuity()`, `backup_history_quality()`

**수정 또는 판정 유지:** New pinned regression: cross-page order inversion still cannot prove lifetime coverage.

**독립 회귀 검증:** `PVETasksPulseSourceTests.test_offset_page_inversion_without_claiming_lifetime_coverage`, `F08TaskPageTests.test_total_hint_change_detected_across_full_first_page`.

**미해결 항목:** Concurrent inserts/removals of archived tasks and ACL visibility can cause undetectable gaps; active+archive source ordering not guaranteed globally. **후속:** P1/code or P0/live.

### F09 — 백업 예약·게스트 선택·실제 실행 증거

**판정:** P0 노드 제한 선택 오류 수정. **기능 범위:** Guest type/vmid and optional guest node, job node/enabled/schedule/VMID/pool/skip; records task logs and observed artifact freshness separately, execution_schedule_missed_proven=False.

**고정 SHA 상류 함수 및 검증 파일**

| 원본 | 고정 SHA 원본 경로 | 함수·원본 테스트에 확인된 의미 |
| --- | --- | --- |
| `proxmox/pve-manager` | [`PVE/API2/Backup.pm`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/PVE/API2/Backup.pm) | index(): schedule (systemd subset), enabled, next-run, repeat-missed; jobs root Sys.Audit |
| `proxmox/pve-manager` | [`test/vzdump_guest_included_test.pl`](https://github.com/proxmox/pve-manager/blob/59c704fe844ad8027a46551ae58a3082f837db15/test/vzdump_guest_included_test.pl) | get_included_guests(): all, exclude, pool, explicit VMIDs and node-limited selection |
| `healthchecks/healthchecks` | [`hc/api/tests/test_check_going_down_after.py`](https://github.com/healthchecks/healthchecks/blob/255075ce65ee0997fd9d3b8dd04e4829a87fad5d/hc/api/tests/test_check_going_down_after.py) | declared period/grace operational heartbeat semantics are not durable PVE scheduler proof |

**DeepAudit 실제 대응:** `_selection()`, `_selection_on_node()`, `schedule_execution_assurance()`, `evaluate_backup_freshness()`, `schedule_status()`

**수정 또는 판정 유지:** node-limited job selection now excludes other nodes; missing guest node => uncertain.

**독립 회귀 검증:** `PVESchedulerSourceTests.test_node_limited_jobs_do_not_select_other_node`, `F09ScheduleAssuranceTests.test_schedule_declared_but_no_sample_is_unknown_not_missed`.

**미해결 항목:** Pool membership, next-run/repeat-missed, calendar TZ/DST, effective ACL and proven missed scheduler trigger remain unavailable. **후속:** P0 fixed + P1/code.

### F14 — SMART 제조사 속성·정규화 임계값·안정 디스크 ID

**판정:** 부분 일치; 예측 실패 점수 금지 유지. **기능 범위:** smartctl JSON normalized/raw/worst/thresh/when_failed, firmware, hashed WWN/serial, health status, USB collision state; ATA history only with matched stable primary+secondary/model/nonempty firmware.

**고정 SHA 상류 함수 및 검증 파일**

| 원본 | 고정 SHA 원본 경로 | 함수·원본 테스트에 확인된 의미 |
| --- | --- | --- |
| `AnalogJ/scrutiny` | [`webapp/backend/pkg/models/collector/smartctl_exit_status_test.go`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/webapp/backend/pkg/models/collector/smartctl_exit_status_test.go) | SmartctlExitStatus_IsFatal(): bit 1/2 open/CLI failure fatal, nonfatal SMART failure/history bits distinct |
| `AnalogJ/scrutiny` | [`collector/pkg/collector/metrics_power_mode_test.go`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/collector/pkg/collector/metrics_power_mode_test.go) | -n standby options recognized for no-spin-up sampling |
| `AnalogJ/scrutiny` | [`collector/pkg/detect/wwn_test.go`](https://github.com/AnalogJ/scrutiny/blob/79bf60e4fce50f2a241676682f33aa037bbc2882/collector/pkg/detect/wwn_test.go) | WWN normalized from manufacturer/device strings |
| `prometheus-community/smartctl_exporter` | [`smartctl.go`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl.go) | mineExitStatus()/mineDevice()/mineNvmePercentageUsed(): fields and firmware labels, not generic failure prediction |
| `prometheus-community/smartctl_exporter` | [`smartctl_test.go`](https://github.com/prometheus-community/smartctl_exporter/blob/9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f/smartctl_test.go) | TestBuildDeviceLabel() boundaries |

**DeepAudit 실제 대응:** `smart_checks()`, `disk_metrics()`, `smart_model_assurance()`, `project_ata_attribute_details()`, `history.diff_reports()`

**수정 또는 판정 유지:** No change; previous v0.5.12 tests already preserve Scrutiny bitmask distinction, vendor-unknown raw values and collision boundaries.

**독립 회귀 검증:** `SMARTSourceTests.test_device_threshold_and_identity_scope_no_predictive_claim`, `test_scrutiny_safety.ExitStatusTests.test_nonfatal_smart_command_checksum_bit`, `test_v0511_release_safety.ReleaseSafetyTests.test_raw_ata_unit_not_inferred_and_device_reported_threshold_explicit`.

**미해결 항목:** Vendor HDD firmware-specific raw units, SAT/UASP bridge-specific failure cases, self-test run histories and SMART thresholds cannot be generalized without actual device fixtures. **후속:** P1/live.

## 교차 검증·승인 기준

1. **스키마 적합성**: PVE `Content.pm` 한 종류 `content` 필터, 반환 `volid/format/vmid` 중심 구조와 `PBSPlugin.pm`의 `verification.state` 보존 여부를 실패·권한·누락 fixture로 검수한다.
2. **정확성**: `get_included_guests`의 node/exclude/pool 우선순위, Tasks API의 `start/limit/since/until/source/total`, OpenZFS의 별도 `errors: N data errors` 경계를 검수한다.
3. **민감정보**: 저장소 볼륨 ID와 ZFS 오류 파일 경로가 `EvidenceStore`에 기록되기 **전에** HMAC/구조적 최소화되는지 모의 SafeRunner로 확인한다.
4. **미증명 상태 유지**: 백업 복구 가능성, 숨은 볼륨의 삭제 가능성, 실제 VLAN 통신, 전체 PVE 작업 이력 및 SMART 수명 예측을 어떤 성공 상태로도 승격하지 않는다.
5. **실환경 관문**: PVE 8/9의 실제 API 인자, PBS 최신 verify metadata, 디스크 수면/깨움, USB SAT/UASP의 장치 식별 및 각 권한별 GET은 별도의 운영자 승인 실장비 테스트가 필요하다.

## 현재 제공하는 자동 검사

```bash
python -m compileall -q src tests
python -m unittest discover -s tests -v
python -m pip check
```

원본 `proxmox/pve-storage`, `pve-manager`, `pve-network`, `pve-firewall`, `proxmox-backup`, OpenZFS, Pulse, Scrutiny, smartctl_exporter 및 Healthchecks의 선택된 실제 함수와 테스트 코드를 **고정 SHA**로 감사했다. 새 프로젝트에 원본 코드를 복제하지 않고 동일 의미의 제한적인 Python fixture를 작성했으며, 라이선스 범위를 넘어 소스를 재배포하지 않았다.

**상세 데이터:** [기계 판독 가능한 P0 7개 원본 대조 레지스트리](P0-SEVEN-UPSTREAM-SOURCE-PARITY-V0513.json).
