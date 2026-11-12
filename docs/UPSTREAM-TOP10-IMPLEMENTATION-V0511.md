# v0.5.11 — upstream Top-10 behavioral implementation and regression ledger

Baseline: v0.5.10 matrix [UPSTREAM-TOP10-CODE-MODEL-TEST-AUDIT-V0510.json](UPSTREAM-TOP10-CODE-MODEL-TEST-AUDIT-V0510.json) on `main` as of 2026-11-12.

**Interpretation:** all 40 proposed cases now have executable DeepAudit regression transpositions. These are not an execution of the ten *upstream* projects' own build/test suites, nor are they proof of live Proxmox, PBS restore, or Codex kernel sandbox enforcement. Historical v0.5.10 proposed status remains unchanged for provenance. An adapted test may assert an intentional UNKNOWN or rejection of unsupported behavior: executable test coverage is not feature parity.

## Behavioral code changes

| Upstream | Safe local implementation | Coverage boundary |
| --- | --- | --- |
| proxmox-backup | Verification-job outcomes explicitly distinct from snapshot integrity and actual restore | Snapshot-by-ID verification and restore unproven; no mutation/verify/restore request |
| scrutiny | ATA raw/normalized/worst/threshold, explicit failure source, read-only self-test history, normalized trends gated by same device+firmware | Manufacturer-specific transformed raw units, predictive AFR and verified profiles unavailable; never invented |
| Pulse | Strict JSON envelopes, duplicate fields, UPIDs, start/end order, expected node, offset page limit, frozen until and total hints | Caller filtering/offset drift cannot be excluded; at most 5×200 rows |
| proxguard | Per-account caller-visible TFA join with per-run HMAC; active/disabled/uncertain/recovery-only distinction | No global user visibility or login MFA enforcement proof; ACL/group effective inheritance not audited |
| pve-manager | `--since`/`--until` task page schema, response total as caller-visible hint, Sys.Audit visibility gate | Running/archive interleaving and complete history unavailable |
| codex | Exact read-only exec flags, ignore user config/rules, ephemeral session, non-root process, explicit OS sandbox unverified contract | File deny, network deny, version compatibility and actual sandbox effectiveness require live tests |
| pve-container | Static LXC ID mapping overlaps/host UID 0 and bind/device/managed volume read-only configuration | Real effective UID/GID kernel mappings, mount flags and escape proof unobserved |
| smartctl_exporter | ATA SAT fallback, NVMe/SCSI counters, prior self-test history and collision-safe device identity | MegaRAID alternate channel currently denied; no unbounded discovery or test invocation |
| cv4pve-report | Read-only projected SDN zone/VNet relations, guest trunk ranges, kernel guest tap vs bridge VLAN observations | SDN networking reachability, external IPAM/subnets, full ACL inventory remain UNKNOWN |
| qemu-server | Per-GET QGA statuses, pre-persistence sanitize of filesystem/IP/MAC/OS identity to counts | Guest-agent access or authoritative guest state not guaranteed |

Read-only boundaries: no `pvesh set/post/delete`, SMART self-tests, backups, restores, GC/prune, guest exec/shell (unless existing separately opted-in fixed read probes), network changes, or Codex privileged shell escalation added.

Security notes: raw QGA OS, filesystem, and network responses are projected **before** evidence persistence; account-to-TFA joins use per-run keyed HMAC; underlying operator identifiers are transient and not committed to portable evidence. Earlier project-wide redaction is defense in depth, not a guarantee against arbitrary unrecognized data.

## Top-10 audit proposal to executable test mapping

Each row maps to either `tests/test_top10_runtime_regressions.py` or `tests/test_top10_remaining_regressions.py`.

| ID | Origin | Transposed test function | Expected behavioral contract |
| --- | --- | --- | --- |
| PBS01 | `proxmox/proxmox-backup` | `test_pbs01_job_ok_is_not_snapshot_restore_proof` | restore_proven=False; per-snapshot 결과 UNKNOWN |
| PBS02 | `proxmox/proxmox-backup` | `test_pbs02_visible_one_store_cannot_prove_global_acl` | visible=1, hidden=unknown; 전체 PBS 정상 판정 금지 |
| PBS03 | `proxmox/proxmox-backup` | `test_pbs03_empty_verify_metadata_never_proves_snapshots` | 스냅샷 verified 주장 금지; ACL 불명/UNKNOWN |
| PBS04 | `proxmox/proxmox-backup` | `test_pbs04_malformed_status_rejected_no_raw_identifiers` | 예외·evidence에 토큰/스토어 ID가 남지 않아야 함 |
| SMART01 | `AnalogJ/scrutiny` | `test_smart01_large_raw_read_error_rate_not_vendor_failure` | raw가 크다고 무조건 실패 아님; vendor 의미 UNKNOWN |
| SMART02 | `AnalogJ/scrutiny` | `test_smart02_packed_temperature_requires_metadata` | 값 기준은 메타데이터 확인 후에만 선택 |
| SMART03 | `AnalogJ/scrutiny` | `test_smart03_explicit_failure_uses_normalized_not_raw` | 제조사 실패 사실과 raw 카운트를 독립 표기 |
| SMART04 | `AnalogJ/scrutiny` | `test_smart04_usb_bridge_identical_serial_distinct_device` | 두 드라이브를 동일 시계열로 병합하지 않음 |
| TASK01 | `rcourtman/Pulse` | `test_task01_later_page_end_before_start_rejected` | 해당 페이지와 전체 완전성 UNKNOWN, 정상 행만으로 이력 완료 주장 불가 |
| TASK02 | `rcourtman/Pulse` | `test_task02_duplicate_casefold_status_or_null_start` | 원천 페이지 전체 fail-closed 또는 불확실 상태 |
| TASK03 | `rcourtman/Pulse` | `test_task03_pinned_end_still_not_gapfree_offset_proof` | 고정된 until/서명된 범위 증거 없으면 exhaustive 금지 |
| TASK04 | `rcourtman/Pulse` | `test_task04_sys_audit_denial_is_partial` | 노드 B와 해당 계정의 누락 상태 명시, 평온/무백업 판정 금지 |
| TFA01 | `lidless-labs/proxguard` | `test_tfa01_hash_join_three_accounts_one_no_confirmed_factor` | 해시 계정 단위 미가입 1/3; 원래 userid·TFA 비밀 비노출 |
| TFA02 | `lidless-labs/proxguard` | `test_tfa02_recovery_only_and_disabled_totp_not_enabled` | A/B 모두 인증 요소 미확인/미가입 판정, 총계 2개를 안전으로 오인 금지 |
| TFA03 | `lidless-labs/proxguard` | `test_tfa03_denied_user_inventory_cannot_join` | 실제 활성 사용자 집합 불명으로 MFA coverage UNKNOWN |
| TFA04 | `lidless-labs/proxguard` | `test_tfa04_zero_visible_root_tokens_never_global_absence` | 계정 수준 caller-visible 0개로만 표기; 전역 제로 증명 금지 |
| PVE01 | `proxmox/pve-manager` | `test_pve01_server_total_greater_than_bounded_page_capacity` | 보존된 범위 최대 1000/1120, 반드시 incomplete |
| PVE02 | `proxmox/pve-manager` | `test_pve02_scope_permission_does_not_follow_task_list_success` | Sys.Audit 미확인일 때 지표 missing-as-healthy 금지 |
| PVE03 | `proxmox/pve-manager` | `test_pve03_running_archived_same_identity_cannot_be_clean_history` | 중복/종료 전 상태 충돌 탐지 및 UNKNOWN |
| PVE04 | `proxmox/pve-manager` | `test_pve04_optional_status_and_endtime_variation_is_safe` | 필드별 schema 지원표 및 버전별 mock/실기 검사 |
| CX01 | `openai/codex` | `test_cx01_unsupported_cli_flags_do_not_fallback_to_unsafe_flags` | 실행 불가/UNKNOWN으로 종료; 위험한 플래그 대체/완화 금지 |
| CX02 | `openai/codex` | `test_cx02_policy_test_cannot_prove_os_decoy_file_blocking` | 비루트 sandbox에서 실제 파일 접근 차단 검증; mock PASS가 수용검사 아님 |
| CX03 | `openai/codex` | `test_cx03_unavailable_os_sandbox_stays_unverified` | integration blocked; sandbox proven 플래그 부여 불가 |
| CX04 | `openai/codex` | `test_cx04_external_env_tokens_not_forwarded_user_config_ignored` | --ignore-user-config 경계 유지·실효성 검증; credential 원문 기록 금지 |
| LXC01 | `proxmox/pve-container` | `test_lxc01_overlapping_host_idmap_flagged` | 정적 invalid/unknown 위험 후보 경고; 실제 권한 탈출 확정 금지 |
| LXC02 | `proxmox/pve-container` | `test_lxc02_readonly_bind_is_not_effective_mount_proof` | 서로 모순된 읽기 전용 증거를 차단 상태로 표시 |
| LXC03 | `proxmox/pve-container` | `test_lxc03_many_mounts_are_counted_not_omitted_silently` | 나머지 미검사 개수를 partial로 명시; 일부만 관찰 후 안전 판정 금지 |
| LXC04 | `proxmox/pve-container` | `test_lxc04_source_paths_are_never_opened_or_retained` | 경로 추적/열기 금지; 읽기 전용 metadata만 관찰 |
| EXP01 | `prometheus-community/smartctl_exporter` | `test_exp01_megaraid_channels_not_assumed_distinct_without_supported_probe` | 서로 다른 물리 디스크를 같은 ID로 병합하지 않음 |
| EXP02 | `prometheus-community/smartctl_exporter` | `test_exp02_explicit_sat_fallback_preserves_spindown_safety` | 유효한 보조 데이터 선택 및 깨우지 않음 조건 유지 |
| EXP03 | `prometheus-community/smartctl_exporter` | `test_exp03_independent_scsi_grown_and_uncorrected_counter` | 지원하는 통계만 독립 기록·오류 warning 검증 |
| EXP04 | `prometheus-community/smartctl_exporter` | `test_exp04_readonly_selftest_history_without_running_test` | 읽기 전용 이력 import/UNKNOWN, 신규 test 실행 금지 |
| NET01 | `Corsinvest/cv4pve-report` | `test_net01_orphan_vnet_zone_no_mutation` | 구성 의존성 경고/UNKNOWN; 호스트 네트워크 변경 금지 |
| NET02 | `Corsinvest/cv4pve-report` | `test_net02_trunk_outside_declared_range_is_candidate_only` | 일부 trunk VLAN 누락 후보; 실제 packet drop 확정 금지 |
| NET03 | `Corsinvest/cv4pve-report` | `test_net03_self_vs_tap_kernel_membership_remain_separate` | self-port와 tap-port 분리 모델에서 모순 candidate, reachability 미증명 |
| NET04 | `Corsinvest/cv4pve-report` | `test_net04_missing_sdn_permission_unknown_not_static_loss` | SDN topology UNKNOWN, 기존 static bridge 진단 보존 |
| QGA01 | `proxmox/qemu-server` | `test_qga01_agent_disabled_or_unobserved_is_unknown` | OS/fs/network 각각 UNKNOWN; VM 전체 healthy 금지 |
| QGA02 | `proxmox/qemu-server` | `test_qga02_independent_probe_failure_status_not_falsely_healthy` | 3개 영역을 별도 성공/권한거부/시간초과로 모델링 |
| QGA03 | `proxmox/qemu-server` | `test_qga03_stopped_guest_not_claimed_agent_succeeded` | 내부 OS 정보 not-observed, snapshot 존재는 별도 |
| QGA04 | `proxmox/qemu-server` | `test_qga04_raw_network_ip_mac_user_serial_removed_before_storage` | 개인식별/민감 필드를 persistence 전 최소화하고 hash로 추적 |

## CI and acceptance

Run `python -m unittest discover -s tests -v` in Python 3.11 and 3.13. Project workflow additionally runs compileall and pip check. Supplementary privacy and longitudinal checks are in `tests/test_v0511_release_safety.py`.

Passing tests establish only deterministic behavior on synthetic fixtures and mocked process boundaries. Required real-world acceptance: PVE 8/9 host API behavior; task permissions with full vs restricted principals; USB bridge/SATA/SCSI/NVMe device heterogeneity; separated PBS snapshot verify and non-destructive operator-controlled restore drill; Codex OS denial on decoy paths/network using a dedicated unprivileged host account.

**No live backup restore, SMART self-test, privileged guest operation, or OS sandbox penetration test was executed by this change.**
