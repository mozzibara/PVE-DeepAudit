# PVE DeepAudit v0.5.34 — 100개 상류 저장소 기능 재분류 (2026-11-14)

기준: `main@81c0ce83e0e88a4044dbea1b83d606b7bf288470` (v0.5.34). [원본 100행 매핑](../UPSTREAM-100-FEATURE-COMPARISON-2026-11-12.json) / [새 JSON 레지스트리](UPSTREAM_100_V0534_REASSESSMENT_2026-11-14.json) / [P0·P1 보존 장부](AI_AUDIT_P0_P1_BACKLOG_V0534.json).

## 검수 기준과 과장 방지

- **이 문서는 2026-11-12 상류 저장소 스냅샷을 최신 DeepAudit 코드와 대조한 100행 기능 재분류**다. 상류 100개의 최신 전체 소스를 다시 받아 한 줄씩 검증하거나 자체 테스트를 실행한 전수 감사가 아니다.
- 100개 `local_code_paths`와 새 기능 생산 코드의 존재를 `main` 트리에서 확인했다. 공식 API, PBS, Docker/systemd, AI, 개인정보, 백업·저장소 등 중요 코드 일부를 직접 열어 함수·경계를 검토했다. 모든 100개 행의 모든 관련 함수/분기를 실행하지 않았다.
- `제한된 선택 기능 구현`은 특정 좁은 읽기 전용 GET/오프라인 import/관측 함수의 **코드 존재와 경계**를 의미하며, 해당 상류 저장소의 완전한 기능 이식이나 실호스트 동작 인증이 아니다.
- 원본 특정 기능이 설계 참고·정책 제외·보류라면 억지로 미해결 구현 작업으로 만들지 않는다. 소스 시점의 이전 잔여 과제는 `previous_gap`으로 보존하고, 확인된 갱신 사항만 `remaining_gap_v0534`에 덧붙였다.
- **실물 PVE/PBS/HDD 통합 검수는 0건**; 설치·실행 전에 아래 실호스트 승인 관문을 따를 것.

## 결과

| 판정 | 건수 | 의미 |
|---|---:|---|
| 제한된 선택 기능 구현 | 16 | Source-identified narrow feature exists as production code; may require explicit opt-in, tests, or realhost acceptance; NO upstream-wide parity |
| 원본 고유 기능 미구현·설계 참고 | 20 | Source serves as design reference only; its native domain functionality is not implemented, not automatically a backlog item |
| 정책상 제외 | 17 | Remote writes, destructive operations, always-on daemon or privileged arbitrary executor intentionally excluded |
| 환경상 보류 | 4 | Out of scope for single-host current environment or requires separate system |
| 부분 구현 | 43 | Only some relevant concepts or probes are implemented; material feature/accuracy gaps remain |

원본 100개 저장소 중 **상류 전체 기능과의 완전 동등성 확인: 0개**. 16개는 **선택한 좁은 기능의 코드 구현**이 존재하는 것으로 재분류했다. 43개는 여전히 부분 구현, 20개는 해당 상류 고유 기능 미구현(설계 참고), 4개 보류, 17개 정책 제외다.

## 100개 저장소 1:1 대응 (최신 main 경로 확인)

| # | 상류 저장소 | v0.5.34 판정 | 후보 | 현재 코드 근거 | 남은 중요 차이 |
|---:|---|---|---|---|---|
| 1 | [openai/codex](https://github.com/openai/codex) | 제한된 선택 기능 구현 | F20 | ai.py, attest.py, report_contract_v0534.py | Exact nonroot bounded read-only report analysis code exists; installed CLI version, OS sandbox, network/file isolation and host deployment not live validated |
| 2 | [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | 원본 고유 기능 미구현·설계 참고 | F24, F26 | pve_status.py, health.py, network_topology.py | 리소스 건강 및 condition 상태 개념 일부만; K8s control-plane 자체는 미지원 |
| 3 | [netdata/netdata](https://github.com/netdata/netdata) | 정책상 제외 | F26 | metrics.py, reports.py | 단발 리포트라 Netdata 지속 모니터/agent/경고 시스템은 미포함 |
| 4 | [grafana/grafana](https://github.com/grafana/grafana) | 환경상 보류 | F26 | reports.py, metrics.py | 정적 Markdown/HTML 보고서 외 대시보드 관리·상주 알림 미구현 |
| 5 | [moby/moby](https://github.com/moby/moby) | 제한된 선택 기능 구현 | F21 | docker_inventory.py, health.py | Only bounded Docker ps inventory and state/health inspection; full image/config/ports/volumes/packages not audited |
| 6 | [ansible/ansible](https://github.com/ansible/ansible) | 원본 고유 기능 미구현·설계 참고 | F19 | config_archive.py, history.py | 정적 구성 해시/보고서 diff, 선언형 상태와 실제 차이의 필드 대조 미흡 |
| 7 | [prometheus/prometheus](https://github.com/prometheus/prometheus) | 원본 고유 기능 미구현·설계 참고 | F17, F26 | system_counters.py, metrics.py, history.py | 정적 metrics와 offline 비교만, TSDB·경고 규칙 엔진 미구현 |
| 8 | [rclone/rclone](https://github.com/rclone/rclone) | 부분 구현 | F11 | config_archive.py, recovery_assurance.py | 원격 백업 사본의 실체와 원본 동일 시점 증거가 부족 |
| 9 | [etcd-io/etcd](https://github.com/etcd-io/etcd) | 환경상 보류 | F24 | pve_resilience.py, network_topology.py | 분산 consensus는 단일 PVE와 다른 구조; 자동 복제 관리 구현 제외 |
| 10 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 제한된 선택 기능 구현 | F15 | adapters.py, external_security_adapters.py, osquery_adapter.py | Trivy result import와 외부 검사 수입, DB 시각·사슬 검증 미완 |
| 11 | [firecracker-microvm/firecracker](https://github.com/firecracker-microvm/firecracker) | 원본 고유 기능 미구현·설계 참고 | F13 | health.py, realhost.py, runtime_api_assurance.py | Firecracker와 QEMU PVE 수명주기 다름; 격리 설계 참고만 가능 |
| 12 | [restic/restic](https://github.com/restic/restic) | 부분 구현 | F03, F25 | recovery_assurance.py, pbs_readonly.py, backup_proof_chain.py | backup 검증 결과와 실제 restore proof를 구분, 실제 저장소 검증은 불가 |
| 13 | [opentofu/opentofu](https://github.com/opentofu/opentofu) | 원본 고유 기능 미구현·설계 참고 | F19 | config_archive.py, history.py | 계획 상태와 PVE 관측 설정 드리프트의 명시적 동등성 규칙 부족 |
| 14 | [grafana/loki](https://github.com/grafana/loki) | 부분 구현 | F18 | collect.py, history.py | kernel journal 일부 수집만, 장기 log 이벤트 상관관계 미구현 |
| 15 | [cilium/cilium](https://github.com/cilium/cilium) | 원본 고유 기능 미구현·설계 참고 | F05 | network_topology.py, network_runtime_assurance.py, bridge_vlan_runtime.py | eBPF CNI 정책은 PVE 브리지 정책과 같지 않음, 개념 참고만 |
| 16 | [argoproj/argo-cd](https://github.com/argoproj/argo-cd) | 원본 고유 기능 미구현·설계 참고 | F19 | config_archive.py, history.py | 원하는 상태 대 실행 상태 조합·drift 판정 규칙 제한 |
| 17 | [osquery/osquery](https://github.com/osquery/osquery) | 제한된 선택 기능 구현 | F15 | osquery_adapter.py, external_security_adapters.py | Only exported package name/version JSON data-only import; no direct host SQL or installed software exhaustive discovery |
| 18 | [netbox-community/netbox](https://github.com/netbox-community/netbox) | 환경상 보류 | F24 | network_topology.py, sdn_assurance.py | 외부 network SoT/CMDB 수입·계획 상태 차이 분석은 미지원 |
| 19 | [fail2ban/fail2ban](https://github.com/fail2ban/fail2ban) | 부분 구현 | F10 | security_extensions.py, management_security.py, checks.py | 호스트 SSH 일부 설정 감지, 실제 jail 상태/ban 검증 범위 제한 |
| 20 | [influxdata/telegraf](https://github.com/influxdata/telegraf) | 정책상 제외 | F26 | metrics.py, reports.py | Telegraf 입력/출력 플러그인 daemon·metrics push는 미포함 |
| 21 | [wazuh/wazuh](https://github.com/wazuh/wazuh) | 정책상 제외 | F26 | security_extensions.py, external_security_adapters.py, metrics.py | SIEM/FIM agent·active response 상주 서비스 제외 |
| 22 | [ceph/ceph](https://github.com/ceph/ceph) | 부분 구현 | F23 | pve_resilience.py, health.py | OSD up/in 단순 투영, PG·scrub·recovery 상태 증명 제한 |
| 23 | [systemd/systemd](https://github.com/systemd/systemd) | 부분 구현 | F10 | collect.py, pve_status.py, management_security.py | list-units and --failed invoked; full unit file inventory, normalized per-service evidence and dependency/override checks missing |
| 24 | [CISOfy/lynis](https://github.com/CISOfy/lynis) | 제한된 선택 기능 구현 | F16 | adapters.py, management_security.py, compliance_profiles.py | Lynis 결과 제한 import·PVE별 공식 보안 프로파일 근거 부족 |
| 25 | [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec) | 정책상 제외 | F26 | security_extensions.py, metrics.py | 외부 탐지 이벤트는 default 수집 안 함, active response 제외 |
| 26 | [OpenVPN/openvpn](https://github.com/OpenVPN/openvpn) | 원본 고유 기능 미구현·설계 참고 | F12 | management_remote_tls.py, tls_probe.py | 관리 TLS 프로브 있으나 OpenVPN config·실 tunnel 통신 확인은 별개 |
| 27 | [kopia/kopia](https://github.com/kopia/kopia) | 부분 구현 | F03, F25 | recovery_assurance.py, pbs_readonly.py, backup_proof_chain.py | backup snapshot verification/restore proof 별도 증거 검증 부족 |
| 28 | [coredns/coredns](https://github.com/coredns/coredns) | 원본 고유 기능 미구현·설계 참고 | F12 | management_remote_tls.py, tls_probe.py | 선언 DNS와 이용자 관점 조회 성공은 별개; DNS 서비스 감사 범위 제한 |
| 29 | [cert-manager/cert-manager](https://github.com/cert-manager/cert-manager) | 부분 구현 | F12 | management_remote_tls.py, tls_probe.py | 서비스 TLS SAN 일부 관측, certificate renewal lifecycle 추적 미완 |
| 30 | [qemu/qemu](https://github.com/qemu/qemu) | 부분 구현 | F13 | collect.py, qga_assurance.py, runtime_api_assurance.py | QGA GET 3개 및 정적 VM config 이외의 QMP 상태 상세는 제한 |
| 31 | [prometheus/node_exporter](https://github.com/prometheus/node_exporter) | 부분 구현 | F17 | system_counters.py, history.py | 누적값+보고서 diff 존재, 부팅·counter reset/재열거 판정 보완 |
| 32 | [borgbackup/borg](https://github.com/borgbackup/borg) | 부분 구현 | F03, F25 | recovery_assurance.py, pbs_readonly.py, backup_proof_chain.py | repo check·archive verification 유사 증거를 직접 수행하지 않음 |
| 33 | [opencontainers/runc](https://github.com/opencontainers/runc) | 원본 고유 기능 미구현·설계 참고 | F13 | lxc_mount_assurance.py, collect.py, runtime_api_assurance.py | LXC 런타임의 실제 uid/gid map·namespace 격리는 설정만 대조 |
| 34 | [anchore/grype](https://github.com/anchore/grype) | 제한된 선택 기능 구현 | F15 | external_security_adapters.py, adapters.py, osquery_adapter.py | Grype JSON 수입 존재, DB/EPSS/KEV/Fix evidence 검증 부족 |
| 35 | [openzfs/zfs](https://github.com/openzfs/zfs) | 부분 구현 | F07 | health.py, collect.py, mdraid_state.py | ZFS pool/vdev scrub/resilver 상세 연계·source별 건강 근거 부족 |
| 36 | [open-policy-agent/opa](https://github.com/open-policy-agent/opa) | 원본 고유 기능 미구현·설계 참고 | F16 | compliance_profiles.py, management_security.py, adapters.py | 정적 rule 적용 조건 해석만 가능, 범용 정책 엔진은 불필요 |
| 37 | [google/osv-scanner](https://github.com/google/osv-scanner) | 제한된 선택 기능 구현 | F15 | external_security_adapters.py, osquery_adapter.py | OSV 결과 수입 존재, 취약점 DB·package provenance·진위 확인 부족 |
| 38 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) | 제한된 선택 기능 구현 | F09 | heartbeat.py, backup_expectations.py, schedule_execution_assurance.py | Offline last-verified audit schedule freshness exists; no push-based pings, alert delivery or acknowledgements |
| 39 | [bpftrace/bpftrace](https://github.com/bpftrace/bpftrace) | 정책상 제외 | F26 | collect.py, health.py, metrics.py | 권한 높은 eBPF 동적 추적은 원칙적 최소권한 수집에서 제외 |
| 40 | [falcosecurity/falco](https://github.com/falcosecurity/falco) | 정책상 제외 | F26 | security_extensions.py, metrics.py | kernel event collector/active response 미운영·의도적으로 제외 |
| 41 | [kata-containers/kata-containers](https://github.com/kata-containers/kata-containers) | 원본 고유 기능 미구현·설계 참고 | F13 | lxc_mount_assurance.py, runtime_api_assurance.py, p1_api_assurance.py | Kata VM-sandbox와 PVE LXC의 격리는 다르며 대체 적용 불가 |
| 42 | [prometheus/alertmanager](https://github.com/prometheus/alertmanager) | 부분 구현 | F09 | heartbeat.py, backup_expectations.py, schedule_execution_assurance.py | 이벤트 표시/heartbeat 구현, 알림 전달과 ack 가시성 별도 |
| 43 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny) | 부분 구현 | F14 | smart_attribute_assurance.py, history.py, metrics.py | SMART normalization, drive-reported thresholds and cautious prior-report deltas exist; vendor raw units, firmware profile and USB bridge live proof missing |
| 44 | [kyverno/kyverno](https://github.com/kyverno/kyverno) | 원본 고유 기능 미구현·설계 참고 | F16 | compliance_profiles.py, adapters.py | Kubernetes mutation policy 직접 불필요, deny/unknown 테스트 방식만 참고 |
| 45 | [fluent/fluent-bit](https://github.com/fluent/fluent-bit) | 부분 구현 | F18 | collect.py, history.py | 비정형 log 단발 수집만, 외부 로그 수입·부팅간 사건 사슬 제한 |
| 46 | [open-telemetry/opentelemetry-collector](https://github.com/open-telemetry/opentelemetry-collector) | 원본 고유 기능 미구현·설계 참고 | F17, F26 | metrics.py, system_counters.py, history.py | 일회성 상태 데이터만, push exporter/OTLP 서비스는 범위 밖 |
| 47 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse) | 부분 구현 | F08 | task_response.py, backup_history_quality.py, collect.py | Task page bound, UPID sampling, log verdicts and freshness evidence exist; live offset-drift and caller scope completeness unproven |
| 48 | [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter) | 제한된 선택 기능 구현 | F12 | management_remote_tls.py, tls_probe.py | Opt-in validated management TLS probe exists; generic DNS/ICMP/TCP/HTTP reachability and external vantage not provided |
| 49 | [ossf/scorecard](https://github.com/ossf/scorecard) | 원본 고유 기능 미구현·설계 참고 | F22 | adapters.py, attest.py, safeio.py | 외부 코드 실행 위험 차단은 있음, 신규 참고 저장소 공급망 점수 없음 |
| 50 | [openvswitch/ovs](https://github.com/openvswitch/ovs) | 부분 구현 | F05 | network_topology.py, bridge_vlan_runtime.py, network_runtime_assurance.py | OVS 브리지·flow/port 런타임과 PVE guest 설정의 실제 관계 불명 |
| 51 | [ytti/oxidized](https://github.com/ytti/oxidized) | 환경상 보류 | F24 | network_topology.py | PVE 로컬 NIC 토폴로지와 스위치/라우터 설정 백업은 다른 범위 |
| 52 | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | 원본 고유 기능 미구현·설계 참고 | F16 | compliance_profiles.py, external_security_adapters.py, adapters.py | 규정별 진단 내용 자체의 PVE 8/9 적합성·위험 예외 검증 필요 |
| 53 | [pytest-dev/pytest-testinfra](https://github.com/pytest-dev/pytest-testinfra) | 부분 구현 | F01 | realhost.py, verify.py, runtime_api_assurance.py | PVE 8/9 오프라인 acceptance gate 존재, 실호스트 검수 자료 부재 |
| 54 | [linux-nvme/nvme-cli](https://github.com/linux-nvme/nvme-cli) | 부분 구현 | F02, F14 | smart_state.py, metrics.py, usb_assurance.py | NVMe SMART 보수적 요약 구현, 컨트롤러 오류로그/telemetry 범위 제한 |
| 55 | [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) | 제한된 선택 기능 구현 | F16 | external_security_adapters.py, compliance_profiles.py, adapters.py | 제한된 SCAP XCCDF 결과 import 존재, 실제 호스트 평가·프로파일 검증 없음 |
| 56 | [libvirt/libvirt](https://github.com/libvirt/libvirt) | 원본 고유 기능 미구현·설계 참고 | F13 | health.py, collect.py, runtime_api_assurance.py | PVE가 QEMU 관리하므로 libvirt API 직접 지원하지 않음; 상태 모델만 참고 |
| 57 | [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter) | 부분 구현 | F17 | pve_status.py, backup.py, metrics.py | Selected PVE statuses and one-shot metrics exist; exporter protocol/daemon/long-term time series intentionally absent |
| 58 | [proxmoxer/proxmoxer](https://github.com/proxmoxer/proxmoxer) | 정책상 제외 | F27 | command.py, pbs_readonly.py, evidence_routes.py | PVE 원격 API wrapper 제공하지 않고 로컬 read-only 명령만 수행 |
| 59 | [RekklesNA/ProxmoxMCP-Plus](https://github.com/RekklesNA/ProxmoxMCP-Plus) | 정책상 제외 | F27 | command.py, ai.py, qga_assurance.py | 게스트 명령 실행·VM lifecycle·지속 task 생성은 audit-only 범위 밖 |
| 60 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) | 부분 구현 | F02, F14 | smart_attribute_assurance.py, metrics.py, smart_state.py | ATA/SCSI/NVMe 유형별 성능·vendor 유효성 및 USB bridge 실증 제한 |
| 61 | [HomeSecExplorer/Proxmox-Hardening-Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) | 부분 구현 | F16 | management_security.py, compliance_profiles.py, security_extensions.py | PVE 8/9 적용 가능한 CIS-style 규칙별 제외·예외 정책 불충분 |
| 62 | [tis24dev/proxsave](https://github.com/tis24dev/proxsave) | 부분 구현 | F11, F25 | config_archive.py, recovery_assurance.py, attest.py | host backup archive 해시와 외부 증거 수용, 검증된 오프사이트 복구는 미확정 |
| 63 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server) | 제한된 선택 기능 구현 | F13 | collect.py, qga_assurance.py, health.py | Pending/current, selected QGA disk counters and snapshot GET implemented; kernel/guest actual state and ACL/PVE8/9 responses not live-proven |
| 64 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup) | 제한된 선택 기능 구현 | F03, F25 | pbs_readonly.py, backup.py, recovery_assurance.py | PBS opt-in datastore/status/groups/snapshots/files and verify/prune config GET implemented; snapshot chunk integrity and restore unproven |
| 65 | [proxmox/pve-kernel](https://github.com/proxmox/pve-kernel) | 부분 구현 | F10 | collect.py, health.py, management_security.py | running versus installed kernel·pending reboot의 공식 버전 연계 부족 |
| 66 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager) | 제한된 선택 기능 구현 | F01, F08 | command.py, task_response.py, collect.py | Selected task pages, per-job details, RRD and current-status GET exist; PVE 8/9 live ACL/schema and full API coverage unproven |
| 67 | [proxmox/pve-common](https://github.com/proxmox/pve-common) | 부분 구현 | F01 | command.py, collect.py, runtime_api_assurance.py | PVE 정형 API/인자 파싱은 일부 allowlist만, 구성 필드 의미 실증 부족 |
| 68 | [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) | 부분 구현 | F01, F05 | command.py, collect.py, pve_resilience.py | SDN·HA 일부 GET만 고정 허용, 실제 API 권한/형태와 구조 차이 잔존 |
| 69 | [proxmox/pve-docs](https://github.com/proxmox/pve-docs) | 부분 구현 | F01 | realhost.py, command.py, runtime_api_assurance.py | 공식 버전별 지원 API/권한 규격의 자동 호환성 테스트 없음 |
| 70 | [proxmox/pve-container](https://github.com/proxmox/pve-container) | 제한된 선택 기능 구현 | F13 | collect.py, lxc_mount_assurance.py, health.py | Pending/current, selected interface and fixed opt-in probes implemented; effective namespace/idmaps and guest services not fully audited |
| 71 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report) | 부분 구현 | F05 | network_topology.py, bridge_vlan_runtime.py, sdn_assurance.py | VLAN/kernel bridge/guest graph and reports implemented; RRD full trend, OVS, Excel, SVG and effective SDN dataplane missing |
| 72 | [Techdox/trove](https://github.com/Techdox/trove) | 제한된 선택 기능 구현 | F21 | docker_inventory.py, heartbeat.py, history.py | Host/opt-in LXC docker ps, state and health, Compose hashes and offline diff implemented; inspect/health policy/volume/port dependency graph missing |
| 73 | [proxmox/pve-cluster](https://github.com/proxmox/pve-cluster) | 부분 구현 | F01, F24 | pve_resilience.py, collect.py, runtime_api_assurance.py | single-node quorum/corosync 구성과 런타임 일치성 검토 제한 |
| 74 | [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag) | 부분 구현 | F04, F10 | backup.py, health.py, checks.py | Native health, backup and orphan-volume candidate rules implemented; upstream's full diagnostic rule breadth and realhost accuracy unproven |
| 75 | [proxmox/pve-firewall](https://github.com/proxmox/pve-firewall) | 부분 구현 | F05 | management_security.py, bridge_vlan_runtime.py, network_runtime_assurance.py | rules/방화벽 서비스 일부 관측, effective backend 규칙 평가 미완 |
| 76 | [proxmox/pve-access-control](https://github.com/proxmox/pve-access-control) | 부분 구현 | F06, F01 | auth_assurance.py, management_security.py, root_token_assurance.py | ACL/TFA 실제 권한 inheritance 및 제한된 응답 스키마 실증 부족 |
| 77 | [proxmox/pve-ha-manager](https://github.com/proxmox/pve-ha-manager) | 부분 구현 | F23 | pve_resilience.py, collect.py | HA read-only status 일부 투영, CRM state/timestamp 동기화 제한 |
| 78 | [Palleri/Proxmox-restore-test](https://github.com/Palleri/Proxmox-restore-test) | 정책상 제외 | F25 | recovery_assurance.py | VM 복원/부팅/삭제를 직접 수행하지 않음; 외부 실증 증거로만 수입 |
| 79 | [proxmox/pve-storage](https://github.com/proxmox/pve-storage) | 제한된 선택 기능 구현 | F04, F07 | backup.py, health.py, collect.py | Per-storage status, opt-in volume detail and dry-run prune GET implemented; backend activation/I-O and plugin-specific semantics not live-proven |
| 80 | [proxmox/pve-network](https://github.com/proxmox/pve-network) | 부분 구현 | F05 | sdn_assurance.py, network_topology.py, network_runtime_assurance.py | SDN zone/VNet 이름 관계만 제한 투영, host/node 상태 연결성 부족 |
| 81 | [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter) | 부분 구현 | F02, F07 | mdraid_state.py, mdraid_history.py, smart_state.py | USB SAT·UASP 재연결, RAID 진행 시간 및 UPS/ARC 측정 일부 제한 |
| 82 | [danielrosehill/Proxmox-Mgmt-Plugin](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin) | 원본 고유 기능 미구현·설계 참고 | F20 | ai.py, management_remote_tls.py, report_contract_v0534.py | remote SSH plugin credential storage 미운영, Codex 실행 실증 별도 필요 |
| 83 | [eddygk/proxmox-ops](https://github.com/eddygk/proxmox-ops) | 정책상 제외 | F27 | command.py, realhost.py, evidence_routes.py | REST 쓰기·guest command·MCP 운영권한 제외 |
| 84 | [Sunwood-ai-labs/proxmox-skill](https://github.com/Sunwood-ai-labs/proxmox-skill) | 정책상 제외 | F27 | ai.py, command.py, evidence_routes.py | 운영 명령 프로비저닝 기능은 제외, 최소 skill 체계만 유지 |
| 85 | [lidless-labs/proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) | 정책상 제외 | F27 | command.py, ai.py, evidence_routes.py | 원격 MCP 임의 파일 접근·명령/VM 조작은 의도적으로 미지원 |
| 86 | [proxmox/pve-guest-common](https://github.com/proxmox/pve-guest-common) | 부분 구현 | F13, F04 | collect.py, lxc_mount_assurance.py, runtime_api_assurance.py | guest common disk/tag/config 의존성과 실제 runtime 권한 일부 불명 |
| 87 | [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing) | 정책상 제외 | F25 | recovery_assurance.py, pbs_readonly.py | 복원 수행은 의도적 제외, 외부 복원·부팅 근거만 허용 |
| 88 | [kevwillow/proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill) | 원본 고유 기능 미구현·설계 참고 | F01, F27 | realhost.py, command.py, runtime_api_assurance.py | runbook 검수기는 있으나 자동 승인·되돌림·guest 변경은 제외 |
| 89 | [akmalovaa/proxmox-mcp](https://github.com/akmalovaa/proxmox-mcp) | 정책상 제외 | F27 | command.py, evidence_routes.py | agent 권한별 write/MCP 도구는 audit-only 범위 밖 |
| 90 | [Bldg-7/proxmox-mcp](https://github.com/Bldg-7/proxmox-mcp) | 정책상 제외 | F27 | command.py, security_extensions.py, evidence_routes.py | 권한 상승형 MCP와 VM 상태 변경 제외 |
| 91 | [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp) | 부분 구현 | F02, F07 | smart_state.py, health.py, pve_resilience.py | 하드웨어 bridge SMART 실측·ZFS pool 건강·PBS 가시성 검증 부족 |
| 92 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard) | 부분 구현 | F06 | auth_assurance.py, root_token_assurance.py, management_security.py | Hash-correlated TFA, root-token, selected ACL/security rules implemented; effective privilege inheritance and live authentication enforcement unproven |
| 93 | [NANDI-Services/proxmox-mcp](https://github.com/NANDI-Services/proxmox-mcp) | 정책상 제외 | F27 | command.py, evidence_routes.py | SSH·guest exec·140+ mutation tool은 보안 정책상 제외 |
| 94 | [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel) | 부분 구현 | F03, F11 | pbs_readonly.py, recovery_assurance.py, backup_proof_chain.py | PBS 작업 GET만 있고 저장소·namespace 전체 topology/verify by snapshot 부족 |
| 95 | [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health) | 부분 구현 | F10, F17 | pressure.py, pve_status.py, pve_resilience.py | 실시간 성능 임계값과 커널/PVE 호스트 차이·보완 신호 검증 필요 |
| 96 | [Enzojol/claude-homelab-skills](https://github.com/Enzojol/claude-homelab-skills) | 원본 고유 기능 미구현·설계 참고 | F25 | recovery_assurance.py, realhost.py | snapshot-before-write는 안전 변경 작업용이며 DeepAudit는 write 제외 |
| 97 | [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp) | 정책상 제외 | F27 | command.py, safeio.py, evidence_routes.py | GET-only 허용목록은 있으나 MCP 원격 control plane 의도적 미지원 |
| 98 | [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts) | 부분 구현 | F09 | backup.py, backup_expectations.py, heartbeat.py | 누락 백업 알림과 시간/권한 보증 기능은 일부 검사만 존재 |
| 99 | [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp) | 부분 구현 | F21 | docker_inventory.py, evidence.py, ai.py | Docker 최소 투영 구현, Compose·health 상세 및 누락시 사유 제한 |
| 100 | [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox) | 부분 구현 | F03, F12 | management_remote_tls.py, backup.py, pbs_readonly.py | TLS 원격 관점과 백업 실제 복원·verified snapshot 증거 단절 |

## 실호스트 최초 감사 직전 우선순위

1. **P0 / 최초 실행 전:** 실행계획·권한·장치 깨우기 가능성이 있는 읽기 요청에 대한 *passive-first* 승인 관문. 현 기본 스캔은 일부 `/storage/{storage}/status`, SMART/SAT, ZFS 또는 메타데이터 호출로 디스크·원격 백엔드 I/O가 발생할 수 있다. GET이라는 이유만으로 무I/O 보장은 불가.
2. **P0 / 외부 AI 전달 전:** 증거 해시 검증·비식별 결과 최소 번들·첨부 경계 테스트. raw stdout, 로그, Codex OAuth cache, PVE 토큰을 외부 채팅에 전달하지 않는다.
3. **P0 / AI 상호작용 진단 전:** `get_capabilities → plan_scan → run_named_probe → read_evidence → verify_run → compare_reports`의 **비파괴형 typed tool**. 모든 도구는 현재 SafeRunner 허용 목록에 연결하며 임의 쉘·원격 write는 허용하지 않는다. 새로운 네트워크 listener보다 로컬 stdio/SSH broker를 먼저 사용한다.
4. **P0 / 서비스 정밀감사 전:** Docker Compose/inspect 최소 field projection과 `systemctl list-unit-files` 등 systemd 구조화. 현재 `docker ps`와 `systemctl list-units --all`만으로 Docker 볼륨·재시작 정책 및 설치된 서비스 전체를 증명하지 못한다.
5. **기존 보존 P0:** F01(8/9 ACL·스키마), F02(2-bay UASP/SAT), F03(백업 검증 증거), F04(볼륨), F05(VLAN), F06(TFA), F07(ZFS/RAID), F08(작업 이력), F09(스케줄), F13(게스트), F14(SMART) 유지.
6. **기존 보존 P1:** F10, F11, F12, F15, F17, F19, F20, F25 유지. 기타 P2/P3 8개도 원본 레지스트리에 그대로 남긴다.

## 참고 근거·검증 수준

- [v0.5.34 런타임 차분 감사](REPORT_SCHEMA_RUNTIME_V0534.md): 34개 정적 도메인, 813 등록 후보, 16개 합성 실행, 실물 실행 0개.
- [공식 PVE/PBS API 1:1 이력](READONLY_API_1TO1_REPORT_V0519.md): 356개 GET 등록 참조는 독립적·안전한 356개 API가 아님. 일부 API GET이 부작용을 일으킨다는 안전 경고.
- [Docker 안전 수집 코드](../../src/pve_deepaudit/docker_inventory.py)·[수집 명령](../../src/pve_deepaudit/collect.py)·[명령 허용/투영](../../src/pve_deepaudit/command.py).
- [실호스트 선택 및 AI 도구 전략](PRELIVE_AI_TOOL_STRATEGY_V0534.md).
