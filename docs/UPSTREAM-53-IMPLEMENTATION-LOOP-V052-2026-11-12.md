# PVE DeepAudit v0.5.2 — 53개 참고 저장소 반복 구현·재검증 보고서

검토일: 2026-11-12. 기준: main e0b2b4d877ed0b082a89b9076faed0283668a262 → 개발 브랜치 feat/v0.5.2-upstream-gap-convergence. 구현 범위: 13차 핵심 반복 및 회귀·표시 수정. 자세한 기계 판독형 53행 감사는 UPSTREAM-53-IMPLEMENTATION-LOOP-V052.json 참조.

## 결과 분포

| 판정 | 기존 v0.5.1 | 현재 v0.5.2 | 비고 |
| --- | ---: | ---: | --- |
| 부분 반영 | 25 | 34 | 독립적 축약 구현, 전체 업스트림 재현 아님 |
| 설계 참고 | 12 | 11 | 권한/위협모델만 참고 |
| 미구현 | 8 | 0 | 선택된 기능 최소 데이터 전용 시작점; 전 기능 동등성 아님 |
| 의도적 제외 | 8 | 8 | 변형·파괴·상주 서비스 |
| **전체** | **53** | **53** | source-root tree SHA는 v0.5.1 기준 보존 |

## 구현→테스트→원본 재대조 반복 결과

### #01. Corsinvest/cv4pve-diag

- 원본 기능: [README.md](https://github.com/Corsinvest/cv4pve-diag/blob/master/README.md) — Fixed /run/reboot-required sentinel check; no kernel version guessing.
- 독립 반영: `src/pve_deepaudit/health.py`, `src/pve_deepaudit/collect.py`.
- 회귀 근거: `tests/test_upstream_reboot_sentinel.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 전수 규칙·kernel pending reboot·고아 이미지·HA/Ceph·컴플라이언스 매핑 없음; 단일 노드에서 효과 있는 정적 감지부터 적용.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #02. Corsinvest/cv4pve-report

- 원본 기능: [src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs](https://github.com/Corsinvest/cv4pve-report/blob/master/src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs) — Read-only PVE node bridge/bond/VLAN/QEMU/LXC adjacency graph, minimized IP/MAC.
- 독립 반영: `src/pve_deepaudit/network_topology.py`.
- 회귀 근거: `tests/test_upstream_network_topology.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 브리지-본딩-게스트 NIC의 종단 연결, VLAN/SDN 및 RRD 장기 추세/Excel/SVG 출력 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #03. mlab-sh/mlab-proxmox

- 원본 기능: [src/checks/backup.rs](https://github.com/mlab-sh/mlab-proxmox/blob/main/src/checks/backup.rs) — Optional operator-approved CA/hostname-validated TLS handshake; no external internet certification.
- 독립 반영: `src/pve_deepaudit/management_remote_tls.py`.
- 회귀 근거: `tests/test_upstream_management_remote_tls.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 백업 snapshot verification·권한별 필드·TLS 원격 체인·노드 API 스키마 실증 일부 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #04. lidless-labs/proxguard

- 원본 기능: [src/rules/auth.ts](https://github.com/lidless-labs/proxguard/blob/main/src/rules/auth.ts) — Known root account token count, explicit NFS no_root_squash and CIFS 0777 flags without configuration writes.
- 독립 반영: `src/pve_deepaudit/security_extensions.py`.
- 회귀 근거: `tests/test_upstream_proxguard_scope.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 활성 TFA 총계만 부분 제공, root 계정 토큰 존재와 사용자별 정책 귀속·NFS/CIFS 심화 불가; 자동 조치 제외.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #05. ascii42/check_pve_health

- 원본 기능: [check_pve_health.sh](https://github.com/ascii42/check_pve_health/blob/main/check_pve_health.sh) — Linux host cumulative interface/disk counters; no HA or Ceph runtime equivalence.
- 독립 반영: `src/pve_deepaudit/system_counters.py`.
- 회귀 근거: `tests/test_upstream_counter_rates.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 일회성 수집이라 누적 네트워크 I/O, replication·HA·Ceph와 다중 노드 비교 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #07. edymol/proxmox-mcp

- 원본 기능: [src/proxmoxmcp/redaction.py](https://github.com/edymol/proxmox-mcp/blob/master/src/proxmoxmcp/redaction.py) — Pre-persistence Docker label projection with hashed Compose identifiers and unavailable-reason distinctions.
- 독립 반영: `src/pve_deepaudit/command.py`, `src/pve_deepaudit/docker_inventory.py`.
- 회귀 근거: `tests/test_upstream_docker_projection.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 알 수 없는 비밀 인코딩의 완전 차단 불가능; Compose·inspect 건강 상태·정교한 unavailable reason 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #20. Lazarev-Cloud/proxmox-prometheus-exporter

- 원본 기능: [src/proxmox_node_exporter/collectors/mdadm.py](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter/blob/main/src/proxmox_node_exporter/collectors/mdadm.py) — Cumulative host disk/network counters augment existing md RAID/SMART probes; not persistent exporter.
- 독립 반영: `src/pve_deepaudit/system_counters.py`.
- 회귀 근거: `tests/test_upstream_counter_rates.py`.
- 현재 판정: **부분 반영**. 잔여/한계: USB 2-bay 실전 SAT/UASP, UPS/ARC, 시간 기반 md 진행 추적·NIC 카운터 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #21. prometheus-pve/prometheus-pve-exporter

- 원본 기능: [README.rst](https://github.com/prometheus-pve/prometheus-pve-exporter/blob/main/README.rst) — Two-point offline counter-rate calculations; not native Prometheus server.
- 독립 반영: `src/pve_deepaudit/system_counters.py`.
- 회귀 근거: `tests/test_upstream_counter_rates.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 상주 Prometheus 지표/카디널리티·장기 시계열 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #22. Techdox/trove

- 원본 기능: [README.md](https://github.com/Techdox/trove/blob/main/README.md) — Pseudonymous Docker Compose project/service and data-only health scope.
- 독립 반영: `src/pve_deepaudit/docker_inventory.py`.
- 회귀 근거: `tests/test_upstream_docker_projection.py`.
- 현재 판정: **부분 반영**. 잔여/한계: docker ps 기반 상태만, Compose project·heartbeat·에이전트/컨테이너 건강 판정 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #25. didimozg/proxmox-maintenance-scripts

- 원본 기능: [backup-health-check.sh](https://github.com/didimozg/proxmox-maintenance-scripts/blob/main/backup-health-check.sh) — Known-limited per-local-node backup history completeness reasons.
- 독립 반영: `src/pve_deepaudit/backup_history_quality.py`.
- 회귀 근거: `tests/test_upstream_backup_history_quality.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 노드별 일자/경보 및 Telegram 자동 알림 없음, 90일 상한·5페이지 특성 다름.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #26. tis24dev/proxsave

- 원본 기능: [README.md](https://github.com/tis24dev/proxsave/blob/main/README.md) — Opt-in private host-config archive checksum and second local file byte match (not restore).
- 독립 반영: `src/pve_deepaudit/config_archive.py`.
- 회귀 근거: `tests/test_upstream_config_archive.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 실제 호스트 아카이브 생성·파일 해시/복원 실행은 없음; 외부 operator-attested 시각과 상태만 기록.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #28. prometheus-community/smartctl_exporter

- 원본 기능: [README.md](https://github.com/prometheus-community/smartctl_exporter/blob/master/README.md) — Cumulative disk IO counters supplement existing SMART snapshot.
- 독립 반영: `src/pve_deepaudit/system_counters.py`.
- 회귀 근거: `tests/test_upstream_counter_rates.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 일부 속성과 한 시점 상태만, SMART exporter·시계열·SAS controller 전체 미지원.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #31. prometheus/node_exporter

- 원본 기능: [README.md](https://github.com/prometheus/node_exporter/blob/master/README.md) — Node-exporter-inspired limited procfs disk/network snapshots and bounded offline deltas.
- 독립 반영: `src/pve_deepaudit/system_counters.py`, `src/pve_deepaudit/history.py`.
- 회귀 근거: `tests/test_upstream_counter_rates.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 정적 순간값 일부만; diskstats/netdev 변화율과 원시 exporter endpoint 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #32. prometheus/blackbox_exporter

- 원본 기능: [README.md](https://github.com/prometheus/blackbox_exporter/blob/master/README.md) — Optional CA-validated remote management TLS handshake only; no DNS/ICMP/gRPC blackbox service.
- 독립 반영: `src/pve_deepaudit/management_remote_tls.py`.
- 회귀 근거: `tests/test_upstream_management_remote_tls.py`.
- 현재 판정: **부분 반영**. 잔여/한계: localhost TLS 핑거프린트만 존재; 외부 방문자 관점 접근성/CA 신뢰 검증 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #33. osquery/osquery

- 원본 기능: [README.md](https://github.com/osquery/osquery/blob/master/README.md) — Fixed osquery package name/version JSON import, identifiers hashed, no SQL execution.
- 독립 반영: `src/pve_deepaudit/osquery_adapter.py`.
- 회귀 근거: `tests/test_upstream_osquery_adapter.py`.
- 현재 판정: **부분 반영**. 잔여/한계: osquery SQL·에이전트·게스트 패키지 인벤토리 미구현; 커널/운영체제 표본과 다름.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #38. OpenSCAP/openscap

- 원본 기능: [README.md](https://github.com/OpenSCAP/openscap/blob/main/README.md) — Data-only strict XCCDF TestResult/rule-result parser; no OVAL evaluation or full platform profile validation.
- 독립 반영: `src/pve_deepaudit/external_security_adapters.py`.
- 회귀 근거: `tests/test_upstream_external_security_adapters.py`.
- 현재 판정: **부분 반영**. 잔여/한계: SCAP XML 결과 파서·CPE 대응·rule provenance가 아직 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #39. ComplianceAsCode/content

- 원본 기능: [README.md](https://github.com/ComplianceAsCode/content/blob/master/README.md) — Strict XCCDF TestResult plus Benchmark/Profile metadata accepted; hashed identifiers; PVE/CIS controls not evaluated.
- 독립 반영: `src/pve_deepaudit/external_security_adapters.py`, `src/pve_deepaudit/compliance_profiles.py`.
- 회귀 근거: `tests/test_upstream_external_security_adapters.py`, `tests/test_upstream_compliance_profiles.py`.
- 현재 판정: **부분 반영**. 잔여/한계: XCCDF 프로파일 인벤토리는 수집하지만 PVE8/9·Debian별 실제 규칙 적용성, 정식 프로파일 승인, OVAL 평가는 여전히 실증되지 않음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #40. healthchecks/healthchecks

- 원본 기능: [README.md](https://github.com/healthchecks/healthchecks/blob/master/README.md) — Local verified report timestamp and expected interval run-missing classifier; no ping/notification.
- 독립 반영: `src/pve_deepaudit/heartbeat.py`.
- 회귀 근거: `tests/test_upstream_heartbeat.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 예약된 스캔 미실행/run-missing·heartbeat 알림 기능 없음.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #42. google/osv-scanner

- 원본 기능: [README.md](https://github.com/google/osv-scanner/blob/main/README.md) — OSV Scanner existing output results[] package/vulnerability subset, not database attestation or query scanning.
- 독립 반영: `src/pve_deepaudit/external_security_adapters.py`.
- 회귀 근거: `tests/test_upstream_external_security_adapters.py`.
- 현재 판정: **부분 반영**. 잔여/한계: OSV JSON·DB metadata 어댑터 없음; 최신 docs 수정만 확인.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #43. anchore/grype

- 원본 기능: [README.md](https://github.com/anchore/grype/blob/main/README.md) — Grype existing output matches[] vulnerability/artifact subset, not SBOM or live container scanning.
- 독립 반영: `src/pve_deepaudit/external_security_adapters.py`.
- 회귀 근거: `tests/test_upstream_external_security_adapters.py`.
- 현재 판정: **부분 반영**. 잔여/한계: Grype JSON·SBOM 검증/KEV/EPSS 타임스탬프 처리 부재.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #46. rcourtman/Pulse

- 원본 기능: [pkg/proxmox/backup_history.go](https://github.com/rcourtman/Pulse/blob/main/pkg/proxmox/backup_history.go) — Page-quality reasons, Sys.Audit visibility, timestamp and duplicate UPID scope; local PVE only.
- 독립 반영: `src/pve_deepaudit/backup_history_quality.py`.
- 회귀 근거: `tests/test_upstream_backup_history_quality.py`.
- 현재 판정: **부분 반영**. 잔여/한계: DeepAudit은 로컬 한 노드의 최근 90일 최대 5페이지, 동시 offset drift는 완전히 증명하지 못함.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #47. Breadth-Security/PVE-Backup-Proofing

- 원본 기능: [README.md](https://github.com/Breadth-Security/PVE-Backup-Proofing/blob/main/README.md) — PBS permission-scoped job metadata only; autonomous restore/proofing remains explicitly outside read-only policy.
- 독립 반영: `src/pve_deepaudit/pbs_readonly.py`.
- 회귀 근거: `tests/test_upstream_pbs_readonly.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 복원 행위 실행 안 함, 외부 성공 주장만 trust=external-unverified.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #48. wvogel/backup-sentinel

- 원본 기능: [README.md](https://github.com/wvogel/backup-sentinel/blob/main/README.md) — Opt-in PBS GET verify/GC/prune list aggregates; no server-backup/restore topology certification.
- 독립 반영: `src/pve_deepaudit/pbs_readonly.py`.
- 회귀 근거: `tests/test_upstream_pbs_readonly.py`.
- 현재 판정: **부분 반영**. 잔여/한계: 외부 JSON 시각만, PBS store/namespace/replica 토폴로지·실제 verify GET 미수집.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

### #53. proxmox/proxmox-backup

- 원본 기능: [src/api2/admin/verify.rs](https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/verify.rs) — Strict TLS-validated PBS GET read-only endpoints admin/verify, admin/gc, admin/prune; no mutating API or full restore.
- 독립 반영: `src/pve_deepaudit/pbs_readonly.py`.
- 회귀 근거: `tests/test_upstream_pbs_readonly.py`.
- 현재 판정: **부분 반영**. 잔여/한계: PBS native GET/ACL 구현 없음; status.json 외부 주장만 투영, verification truth 미확인.
- 경계: 변경가능 코드의 임의 실행·복구 성공 인증·PVE 8/9 실환경 기능 동등성을 이 테스트 결과만으로 주장하지 않음.

## 53개 전수 결론

| 번호 | 원본 저장소 | v0.5.2 판정 | 이번 코드 반영 | 남은 범위 |
| ---: | --- | --- | --- | --- |
| 1 | [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag) | 부분 반영 | 추가 구현 및 회귀 테스트 | 전수 규칙·kernel pending reboot·고아 이미지·HA/Ceph·컴플라이언스 매핑 없음; 단일 노드에서 효과 있는 정적 감지부터 적용 |
| 2 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report) | 부분 반영 | 추가 구현 및 회귀 테스트 | 브리지-본딩-게스트 NIC의 종단 연결, VLAN/SDN 및 RRD 장기 추세/Excel/SVG 출력 없음 |
| 3 | [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox) | 부분 반영 | 추가 구현 및 회귀 테스트 | 백업 snapshot verification·권한별 필드·TLS 원격 체인·노드 API 스키마 실증 일부 없음 |
| 4 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard) | 부분 반영 | 추가 구현 및 회귀 테스트 | 활성 TFA 총계만 부분 제공, root 계정 토큰 존재와 사용자별 정책 귀속·NFS/CIFS 심화 불가; 자동 조치 제외 |
| 5 | [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health) | 부분 반영 | 추가 구현 및 회귀 테스트 | 일회성 수집이라 누적 네트워크 I/O, replication·HA·Ceph와 다중 노드 비교 없음 |
| 6 | [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp) | 부분 반영 | 기존 상태 유지 | 동일 MCP 프로토콜/원격 토큰 제어 평면은 미구현; DeepAudit은 로컬 pvesh 고정 allowlist |
| 7 | [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp) | 부분 반영 | 추가 구현 및 회귀 테스트 | 알 수 없는 비밀 인코딩의 완전 차단 불가능; Compose·inspect 건강 상태·정교한 unavailable reason 없음 |
| 8 | [akmalovaa/proxmox-mcp](https://github.com/akmalovaa/proxmox-mcp) | 설계 참고 | 기존 상태 유지 | MCP 위험등급 계층 및 guest lifecycle 도구 없음; 로컬 감사에는 원격 운영 권한 불필요 |
| 9 | [RekklesNA/ProxmoxMCP-Plus](https://github.com/RekklesNA/ProxmoxMCP-Plus) | 설계 참고 | 기존 상태 유지 | 장기 실행 작업 생성, QGA exec, VM lifecycle 조작 제외 |
| 10 | [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp) | 부분 반영 | 기존 상태 유지 | PBS·고급 ZFS 상태 및 원격 API 토큰 보호 없는 직접 호스트 관찰 일부만 반영 |
| 11 | [lidless-labs/proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) | 설계 참고 | 기존 상태 유지 | 읽기 외 프로세스/게스트 파일/작업 실행 API 제외 |
| 12 | [NANDI-Services/proxmox-mcp](https://github.com/NANDI-Services/proxmox-mcp) | 의도적 제외 | 기존 상태 유지 | 임의 SSH·제어 도구를 사용하면 독립 read-only 경계 위반 |
| 13 | [Bldg-7/proxmox-mcp](https://github.com/Bldg-7/proxmox-mcp) | 설계 참고 | 기존 상태 유지 | MCP 서버 및 elevated operation tier를 의도적으로 제공하지 않음 |
| 14 | [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) | 부분 반영 | 기존 상태 유지 | 허용된 PVE GET 일부만 사용; SDN/HA/task wait·network API 전 범위 제외 |
| 15 | [Sunwood-ai-labs/proxmox-skill](https://github.com/Sunwood-ai-labs/proxmox-skill) | 설계 참고 | 기존 상태 유지 | 프로비저닝·가상머신 시작 등 변경 커맨드 없음 |
| 16 | [kevwillow/proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill) | 설계 참고 | 기존 상태 유지 | 실행 작업 승인·재부팅·스토리지 변경/되돌림 미구현; 실장비 runbook 필요 |
| 17 | [eddygk/proxmox-ops](https://github.com/eddygk/proxmox-ops) | 설계 참고 | 기존 상태 유지 | 변경 REST, guest process execution 및 자동 작업 없음 |
| 18 | [Enzojol/claude-homelab-skills](https://github.com/Enzojol/claude-homelab-skills) | 설계 참고 | 기존 상태 유지 | 쓰기 엔진 부재로 destructive workflow guards 미적용 |
| 19 | [danielrosehill/Proxmox-Mgmt-Plugin](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin) | 설계 참고 | 기존 상태 유지 | 원격 SSH 플러그인 구성과 자격증명 저장소 미운영 |
| 20 | [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter) | 부분 반영 | 추가 구현 및 회귀 테스트 | USB 2-bay 실전 SAT/UASP, UPS/ARC, 시간 기반 md 진행 추적·NIC 카운터 없음 |
| 21 | [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter) | 부분 반영 | 추가 구현 및 회귀 테스트 | 상주 Prometheus 지표/카디널리티·장기 시계열 없음 |
| 22 | [Techdox/trove](https://github.com/Techdox/trove) | 부분 반영 | 추가 구현 및 회귀 테스트 | docker ps 기반 상태만, Compose project·heartbeat·에이전트/컨테이너 건강 판정 없음 |
| 23 | [CISOfy/lynis](https://github.com/CISOfy/lynis) | 부분 반영 | 기존 상태 유지 | Lynis 실행/전체 설정 검사는 하지 않으며 lynis-report.dat 일부만 안전하게 파싱 |
| 24 | [HomeSecExplorer/Proxmox-Hardening-Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) | 설계 참고 | 기존 상태 유지 | CIS 규칙별 표준 태그와 Debian/PVE 전용 기준 부재; 하드닝 변경은 기본 제외 |
| 25 | [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts) | 부분 반영 | 추가 구현 및 회귀 테스트 | 노드별 일자/경보 및 Telegram 자동 알림 없음, 90일 상한·5페이지 특성 다름 |
| 26 | [tis24dev/proxsave](https://github.com/tis24dev/proxsave) | 부분 반영 | 추가 구현 및 회귀 테스트 | 실제 호스트 아카이브 생성·파일 해시/복원 실행은 없음; 외부 operator-attested 시각과 상태만 기록 |
| 27 | [Palleri/Proxmox-restore-test](https://github.com/Palleri/Proxmox-restore-test) | 의도적 제외 | 기존 상태 유지 | qmrestore/VM 시작·삭제는 상태를 변경; 실제 복구 시험 수행하지 않음 |
| 28 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) | 부분 반영 | 추가 구현 및 회귀 테스트 | 일부 속성과 한 시점 상태만, SMART exporter·시계열·SAS controller 전체 미지원 |
| 29 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny) | 부분 반영 | 기존 상태 유지 | 제조사별 threshold 테이블, 완전 시계열, HDD self-test 가동 및 웹 대시보드 없음 |
| 30 | [proxmoxer/proxmoxer](https://github.com/proxmoxer/proxmoxer) | 의도적 제외 | 기존 상태 유지 | 원격 프로토콜 클라이언트·인증 세션 직접 제공하지 않음 |
| 31 | [prometheus/node_exporter](https://github.com/prometheus/node_exporter) | 부분 반영 | 추가 구현 및 회귀 테스트 | 정적 순간값 일부만; diskstats/netdev 변화율과 원시 exporter endpoint 없음 |
| 32 | [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter) | 부분 반영 | 추가 구현 및 회귀 테스트 | localhost TLS 핑거프린트만 존재; 외부 방문자 관점 접근성/CA 신뢰 검증 없음 |
| 33 | [osquery/osquery](https://github.com/osquery/osquery) | 부분 반영 | 추가 구현 및 회귀 테스트 | osquery SQL·에이전트·게스트 패키지 인벤토리 미구현; 커널/운영체제 표본과 다름 |
| 34 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 부분 반영 | 기존 상태 유지 | Trivy 결과 JSON 일부 취약점/오설정만 정규화; DB 시각/제품 manifest/Secrets 인입 제외 |
| 35 | [wazuh/wazuh](https://github.com/wazuh/wazuh) | 의도적 제외 | 기존 상태 유지 | 호스트 상주/SIEM·자동 격리 명령을 포함하지 않음 |
| 36 | [netdata/netdata](https://github.com/netdata/netdata) | 의도적 제외 | 기존 상태 유지 | 일회성 audit report는 상주 모니터가 아님 |
| 37 | [influxdata/telegraf](https://github.com/influxdata/telegraf) | 의도적 제외 | 기존 상태 유지 | 상주 Telegraf·플러그인 실행·외부 스토리지 전송 없음 |
| 38 | [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) | 부분 반영 | 추가 구현 및 회귀 테스트 | SCAP XML 결과 파서·CPE 대응·rule provenance가 아직 없음 |
| 39 | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | 부분 반영 | 추가 구현 및 회귀 테스트 | Debian/PVE 검증된 프로파일과 예외 처리 정책 없음; 실행 스크립트 금지 |
| 40 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) | 부분 반영 | 추가 구현 및 회귀 테스트 | 예약된 스캔 미실행/run-missing·heartbeat 알림 기능 없음 |
| 41 | [ytti/oxidized](https://github.com/ytti/oxidized) | 의도적 제외 | 기존 상태 유지 | Proxmox 로컬 그래프 ≠ 네트워크 장비 SSH config backup |
| 42 | [google/osv-scanner](https://github.com/google/osv-scanner) | 부분 반영 | 추가 구현 및 회귀 테스트 | OSV JSON·DB metadata 어댑터 없음; 최신 docs 수정만 확인 |
| 43 | [anchore/grype](https://github.com/anchore/grype) | 부분 반영 | 추가 구현 및 회귀 테스트 | Grype JSON·SBOM 검증/KEV/EPSS 타임스탬프 처리 부재 |
| 44 | [netbox-community/netbox](https://github.com/netbox-community/netbox) | 의도적 제외 | 기존 상태 유지 | PVE 내부 연결 그래프 외 CMDB/자산 권위 데이터는 불포함 |
| 45 | [pytest-dev/pytest-testinfra](https://github.com/pytest-dev/pytest-testinfra) | 설계 참고 | 기존 상태 유지 | 실 PVE 8/9 host acceptance는 미수행; 상류 프로젝트는 유지보수 비활성 경고 |
| 46 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse) | 부분 반영 | 추가 구현 및 회귀 테스트 | DeepAudit은 로컬 한 노드의 최근 90일 최대 5페이지, 동시 offset drift는 완전히 증명하지 못함 |
| 47 | [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing) | 부분 반영 | 추가 구현 및 회귀 테스트 | 복원 행위 실행 안 함, 외부 성공 주장만 trust=external-unverified |
| 48 | [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel) | 부분 반영 | 추가 구현 및 회귀 테스트 | 외부 JSON 시각만, PBS store/namespace/replica 토폴로지·실제 verify GET 미수집 |
| 49 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager) | 부분 반영 | 기존 상태 유지 | 실기 PVE 8/9 권한별 실제 응답 검증 없고 90일/5페이지 한계 유지 |
| 50 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server) | 부분 반영 | 기존 상태 유지 | QGA가 비가동/비설치 VM에 있을 때의 내부 상태, OS process·exec GET 아닌 POST 등 제외 |
| 51 | [proxmox/pve-container](https://github.com/proxmox/pve-container) | 부분 반영 | 기존 상태 유지 | 정지 CT 내부 프로브, LXC privileged mount 상세 및 전체 프로그램 감사 없음 |
| 52 | [openai/codex](https://github.com/openai/codex) | 부분 반영 | 기존 상태 유지 | 새 --ignore-rules 코드 반영; 실제 CLI 설치 버전과 로그인/OS sandbox 증명 안 됨 |
| 53 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup) | 부분 반영 | 추가 구현 및 회귀 테스트 | PBS native GET/ACL 구현 없음; status.json 외부 주장만 투영, verification truth 미확인 |

## 여전히 해결되지 않은 핵심 제약

1. **P0 실제 PVE 8/9 수용은 미실행**: Python CI는 허용된 모의 명령·JSON 응답·파일 스키마만 테스트한다. 실제 권한/게스트/QGA/PBS 및 USB 외장 케이스와 md RAID는 운영 장비 자료가 필요하다.
2. **PBS 인증 GET은 restore 증명이 아님**: verify/GC/prune 작업 목록도 권한 필터 대상이다. PBS 상태가 OK라고 전체 백업 데이터 손상이나 복구 성공이 배제되지 않는다.
3. **CIS/ComplianceAsCode 완전 매핑과 인증은 미실증**: XCCDF Benchmark/Profile을 가져와도 Debian/PVE 버전별 적용성·규칙 예외·OVAL 평가 정확성을 증명할 수 없다. 임의 bash/Ansible remediation 미실행.
4. **직접 운영제어 8건 의도적 제외**: 위험 MCP, Wazuh/Netdata/Telegraf 상주 시스템, Oxidized/NetBox와 같은 독립 전문 서비스는 기본 감사 엔진에 복제하지 않는다.
5. **부분 반영 33건은 완전 구현 아님**: 게스트 내부 SQL·단위시간 실효 throughput·USB SAT 케이스별 전원 복구·실물 RAID rebuild/SMART와 장기 관측이 여전히 제한된다.
6. 코드 구현에는 third-party 소스 벤더링이 없으며, 직접 작성한 Python 수집·투영·파서 및 모의 테스트만 포함한다.

## 검수 흐름

각 참조 저장소의 원본 feature / 데이터 스키마를 확인하고, DeepAudit read-only 경계 안에서 수집·투영·분석 기능을 구현한 뒤 고정 fixture의 정상/실패/민감정보/누락 조건을 검증한다. Python 3.11/3.13 CI가 모두 성공한 커밋만 다음 반복으로 진행한다. 최종 PR 및 main 재검수 이후에도 실제 장비 수용을 미완료로 표기한다.

**판정 주의:** 미구현 0개는 선정된 업스트림 기능에 최소한의 비파괴적 데이터 경계가 존재한다는 뜻이다. 부분 반영 34개의 미구현 세부 기능과 PVE·PBS·USB/CIS 실장비 수용은 여전히 남아 있다.
