# PVE DeepAudit — 100개 상류 저장소 1:1 기능 비교 및 개발 우선순위 (2026-11-12)

## 핵심 결론

- **100/100개**를 기존 DeepAudit `main@4888a394`의 실제 파일 및 감사/회귀 이력에 연결했다.
- 기존 53개는 과거 **재귀 트리 + 선택 파일 소스 감사**의 결과를, 신규 47개는 이번 **README 또는 루트 트리** 확인을 주된 출처로 삼았다. 신규 공식 Proxmox 10개는 **재귀 트리**를 확인했고, 그중 API 구현/테스트 파일을 선택적으로 열어봤다.
- 개별 저장소 분류: **부분 구현 59**, **설계 참고 20**, **의도적 제외 17**, **현 환경 보류 4**. 이 수치는 *참고 프로젝트 분류*이며 기능 완료율이 아니다.
- **중복 후보를 27개 과제로 묶었다**: 코드 개발 16, 실환경 검수 7, 추후 보류 2, 정책적 제외 2. 이 중 P0는 11개(코드 7, 실환경 4).
- 중요도/실용성/난이도는 전문가 휴리스틱. `GitHub Stars`는 **본문의 표 순서에만** 사용하며 중요도 점수에 반영하지 않는다.

## 신뢰 경계와 검증 범위

**'1:1 비교'의 정확한 범위:** 상류 저장소마다 대표 기능을 한 가지 이상 골라 현재 로컬 구현/테스트 파일과 연결하고, 부족한 증거와 신규 후보를 특정한 **저장소 단위 기능 매핑**이다. 소스 수십만 파일을 전수 열람하거나, 100개 상류의 모든 함수를 같은 구조로 재현했거나, 실제 PVE에서 모두 동작함을 입증하는 전수 코드 감사가 **아니다**.

- 목표 기준 SHA: `4888a3946ca9e27dc523b48a9ccc70e4ea53bf91` (v0.5.11 + 100개 조사 목록).
- [기계 판독용 100행 비교](UPSTREAM-100-FEATURE-COMPARISON-2026-11-12.json), [27개 후보 레지스트리](UPSTREAM-100-CANDIDATES-2026-11-12.json), [인기도순 원본 목록](UPSTREAM-100-POPULARITY-2026-11-12.md).
- 기존: [53개 감사](UPSTREAM-53-ONE-TO-ONE-V051.json)·[34개 부분 기능 레지스트리](../src/pve_deepaudit/data/feature_gaps_v1.json)·[v0.5.11 Top-10 코드 구현](UPSTREAM-TOP10-IMPLEMENTATION-V0511.md). 이력 문서의 'missing'은 최신 코드에서 부분 구현으로 바뀌었을 수 있으므로 최신 로컬 파일과 대조 후 판단했다.
- 신규 참조: 47개 GitHub 저장소 README/트리 확인, 공식 Proxmox 10개 원본 경로 및 실제 사용 API/테스트 일부 대조. 전체 47개 원본의 **함수·데이터모델·단위테스트 전수 대조는 별도 감사 대상**.
- `local_code_paths`는 모두 현재 `main` Git 트리에 존재함을 검증했다. **파일 존재**는 특정 기능이 완성되었다는 뜻이 아니다.
- 외부 프로젝트의 상주 daemon, 원격 MCP 쓰기 API, 자동 snapshot/restore/VM 변경/격리 조치는 기본적으로 미사용. 비파괴 읽기 전용 명령, 사전 투영, 모호하면 UNKNOWN 원칙 유지.

## 중요도 산정

- 중요도 I, 실용성 U, 난이도 D: 각각 1~5 (난이도 1이 쉬움).
- 점수 `8*I + 8*U + 4*(6-D)`; 88 이상 P0, 76~87 P1, 64~75 P2, 나머지 P3.
- `code`는 읽기 전용 코드·fixture 검증 후보, `live`는 운영자 제공 실환경 증거가 필요한 과제, `defer`는 현 단일노드 적용 낮음, `exclude`는 정책적 기능 제외다. **P0라는 이유로 자동 변경을 허용하지 않는다.**

## 1. 최우선 개발/실환경 과제

| 우선 | ID | 점수 | 레인 | 기능 및 우선해야 하는 이유 |
| --- | --- | ---: | --- | --- |
| P0 | `F07` | 92 | code | **호스트 디스크 ZFS·LVM·mdRAID 위험 연계** — ZFS scrub/resilver·checksum 오류·LVM-thin 위험·장치 상호 연결 판단 범위 제한 |
| P0 | `F01` | 88 | live | **PVE 8/9 API·권한별 응답 스키마 실제 검수** — 공식 API GET 권한별 JSON 형태·누락·TFA·태스크 상태 PVE 8/9 실증 |
| P0 | `F02` | 88 | live | **USB 2베이 UASP·SAT/SMART 식별 안정성** — 브리지·재연결·절전·리셋 시 디스크별 동일성, UASP 오류 시 누락·오판 가능 |
| P0 | `F03` | 88 | code | **백업·PBS 스냅샷 검증 증거 사슬** — job 성공 ≠ 개별 백업 manifest/chunk 검증 ≠ 실제 복원 증거 |
| P0 | `F04` | 88 | code | **스토리지·볼륨·VM 연결 고아 자산 식별** — 호스트 스토리지 컨텐츠와 참조된 디스크의 대조 부족 |
| P0 | `F05` | 88 | code | **VLAN·SDN·OVS·방화벽 실제 적용 경계** — zone/VNet/bridge/tap/veth/VM NIC 실제 연결과 런타임 정책의 권한별 의미 미확정 |
| P0 | `F06` | 88 | live | **사용자별 TFA·토큰·유효 ACL 확인** — effective inheritance·부분 ACL·숨은 계정·TFA 활성 해석을 실환경에서 미검증 |
| P0 | `F08` | 88 | code | **백업 이력 목록의 페이지 드리프트·관측 완전성** — 동시 실행·offset 이동 및 권한 가시성에 따른 누락 완전 배제 불가 |
| P0 | `F09` | 88 | code | **예약 백업/스캔 누락·알림 근거** — 기대 일정·실행/실패·인증 스코프·알림 전달의 일대일 연결 약함 |
| P0 | `F13` | 88 | live | **QGA·LXC 런타임 사실과 설정 불일치** — 게스트 버전/스키마·정지/미설치·실제 namespace/mount 접근과 설정의 차이 |
| P0 | `F14` | 88 | code | **SMART 제조사별 속성·리셋·펌웨어 추세** — 제조사 특수 raw 단위·동일 모델/펌웨어 교체·controller reset 시 오탐 |

### P1·P2 후속 후보 (상세 검수 기준 포함)

| 우선 | ID | 점수 | 레인 | 이미 구현된 부분 | 다음 완료 기준 |
| --- | --- | ---: | --- | --- | --- |
| P1 | `F10` | 84 | code | reboot-required·systemd 일부 상태·journal 경고·PVE version 존재 | 공식 PVE 커널 release·Debian 패키지 상태와 read-only 비교 |
| P1 | `F19` | 84 | code | 정적 archive hash 검사·이전 보고서 diff·HMAC attestation 있음 | 선언형 allowlist field 비교, 정책적 허용 차이·미수집 분리 |
| P1 | `F11` | 80 | code | 백업 정책·스토리지 컨텐츠·외부 구성 아카이브 입력과 복구 증거 import | 복구점 해시·저장소 분리·마지막 확인 시각을 분리 기록 |
| P1 | `F12` | 80 | live | localhost 인증서·선택적 HTTPS 관리 프로브 존재 | 사전 지정 원격 관측자 결과 import, 방화벽 변경 없이 검증 |
| P1 | `F20` | 80 | live | 비root Codex 고정 플래그 및 보고서 요약 최소화 있음 | 서로 다른 설치 버전, 의도적 악성 fixture, 파일/네트워크 차단 실제 테스트 |
| P1 | `F15` | 76 | code | Trivy·OSV·Grype·SCAP data-only 결과 수입 어댑터 있음 | 보고서 schema/version/db timestamp·signature allowlist·확정/추정 분리 |
| P1 | `F17` | 76 | code | netdev·diskstats bounded 시점값과 offline report compare 있음 | stable ID와 boot epoch, counter reset, sampling interval fixtures |
| P1 | `F25` | 76 | live | operator supplied recovery 증거·restore_proven=false가 존재 | 분리된 테스트 호스트에서 운영자 승인 복구 실증 문서만 import, DeepAudit는 복원 실행 금지 |
| P2 | `F16` | 72 | code | Lynis import·외부 XCCDF 결과·선언형 benchmark import 있음 | 프로파일 version pin, 일회성 read-only 관측, remediation 실행 금지 |
| P2 | `F22` | 72 | code | 수동 참고 저장소 검증·고정 소스 SHA 기록 | Pinned release+license+provenance+CI+Scorecard metadata-only 정기 검증 |
| P2 | `F18` | 68 | code | 커널 journal 최근 200건과 단발 보고서/이력 제공 | 외부 로그 번들 제한적 import, 타임스탬프·부팅 ID·레드액션 증명 |
| P2 | `F21` | 68 | code | Docker ps 명세 및 가동 서비스 일부 최소 투영 | 실제 Docker metadata fixture와 빈 결과 불명 분리, 임의 exec 금지 |
| P3 | `F23` | 52 | defer | OSD total/up/in와 일부 HA·replication status 투영 | 실제로 Ceph를 사용할 때만 API/permission scoped PG 상태 fixtures |
| P3 | `F24` | 44 | defer | PVE 로컬 guest/network 토폴로지 있음 | 권위 외부 시스템 opt-in 증거만 사용, 단일 노드에서는 보류 |

### 개발 정책상 의도적 제외

- `F26` **상주 exporter·SIEM·강제 remediation**: 상주 daemon, 네트워크 수신, 자동 차단·관리 write는 설계 범위 외
- `F27` **원격 MCP·게스트/VM 변경·임의 명령 도구**: VM/CT 시작·중지·삭제·restore·root SSH와 MCP 제어 평면 의도적 제외

## 2. 100개 저장소 전수 비교 — GitHub Stars 순

**기호**: 부분 구현=선택 기능만 안전한 범위에서 구현; 설계 참고=동일 제품 기능이 아님; 제외=read-only 안전 경계를 위해 불허; 보류=단일 노드 적용도 낮음. 코드 열은 실제 존재하는 파일만 표기.

| Star 순위 | 프로젝트 (원본) | Stars | 분류 | 현재 대응 코드 | 부족한 근거·기능 | 관련 후보 |
| ---: | --- | ---: | --- | --- | --- | --- |
| 1 | [openai/codex](https://github.com/openai/codex) | 134,978 | 부분 구현 | `ai.py`, `attest.py` | 안전한 CLI 플래그/非root 요구, 실제 버전/OS sandbox 검증 미완 | `F20` |
| 2 | [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) **신규** | 129,017 | 설계 참고 | `pve_status.py`, `health.py` | 리소스 건강 및 condition 상태 개념 일부만; K8s control-plane 자체는 미지원 | `F24`, `F26` |
| 3 | [netdata/netdata](https://github.com/netdata/netdata) | 81,379 | 의도적 제외 | `metrics.py`, `reports.py` | 단발 리포트라 Netdata 지속 모니터/agent/경고 시스템은 미포함 | `F26` |
| 4 | [grafana/grafana](https://github.com/grafana/grafana) **신규** | 77,856 | 보류 | `reports.py` | 정적 Markdown/HTML 보고서 외 대시보드 관리·상주 알림 미구현 | `F26` |
| 5 | [moby/moby](https://github.com/moby/moby) **신규** | 72,268 | 부분 구현 | `docker_inventory.py` | Docker 목록 최소 투영, Compose와 health 진실성 검증 제한 | `F21` |
| 6 | [ansible/ansible](https://github.com/ansible/ansible) **신규** | 71,456 | 설계 참고 | `config_archive.py`, `history.py` | 정적 구성 해시/보고서 diff, 선언형 상태와 실제 차이의 필드 대조 미흡 | `F19` |
| 7 | [prometheus/prometheus](https://github.com/prometheus/prometheus) **신규** | 67,564 | 설계 참고 | `system_counters.py`, `metrics.py` | 정적 metrics와 offline 비교만, TSDB·경고 규칙 엔진 미구현 | `F17`, `F26` |
| 8 | [rclone/rclone](https://github.com/rclone/rclone) **신규** | 60,968 | 부분 구현 | `config_archive.py`, `recovery_assurance.py` | 원격 백업 사본의 실체와 원본 동일 시점 증거가 부족 | `F11` |
| 9 | [etcd-io/etcd](https://github.com/etcd-io/etcd) **신규** | 52,599 | 보류 | `pve_resilience.py` | 분산 consensus는 단일 PVE와 다른 구조; 자동 복제 관리 구현 제외 | `F24` |
| 10 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 39,251 | 부분 구현 | `adapters.py`, `external_security_adapters.py` | Trivy result import와 외부 검사 수입, DB 시각·사슬 검증 미완 | `F15` |
| 11 | [firecracker-microvm/firecracker](https://github.com/firecracker-microvm/firecracker) **신규** | 37,978 | 설계 참고 | `health.py`, `realhost.py` | Firecracker와 QEMU PVE 수명주기 다름; 격리 설계 참고만 가능 | `F13` |
| 12 | [restic/restic](https://github.com/restic/restic) **신규** | 37,176 | 부분 구현 | `recovery_assurance.py`, `pbs_readonly.py` | backup 검증 결과와 실제 restore proof를 구분, 실제 저장소 검증은 불가 | `F03`, `F25` |
| 13 | [opentofu/opentofu](https://github.com/opentofu/opentofu) **신규** | 30,814 | 설계 참고 | `config_archive.py`, `history.py` | 계획 상태와 PVE 관측 설정 드리프트의 명시적 동등성 규칙 부족 | `F19` |
| 14 | [grafana/loki](https://github.com/grafana/loki) **신규** | 29,163 | 부분 구현 | `collect.py`, `history.py` | kernel journal 일부 수집만, 장기 log 이벤트 상관관계 미구현 | `F18` |
| 15 | [cilium/cilium](https://github.com/cilium/cilium) **신규** | 25,822 | 설계 참고 | `network_topology.py` | eBPF CNI 정책은 PVE 브리지 정책과 같지 않음, 개념 참고만 | `F05` |
| 16 | [argoproj/argo-cd](https://github.com/argoproj/argo-cd) **신규** | 24,596 | 설계 참고 | `config_archive.py`, `history.py` | 원하는 상태 대 실행 상태 조합·drift 판정 규칙 제한 | `F19` |
| 17 | [osquery/osquery](https://github.com/osquery/osquery) | 23,757 | 부분 구현 | `osquery_adapter.py`, `external_security_adapters.py` | 외부 package JSON 안전 수입만 존재, SQL OS 스캔 agent 미실행 | `F15` |
| 18 | [netbox-community/netbox](https://github.com/netbox-community/netbox) | 21,871 | 보류 | `network_topology.py`, `sdn_assurance.py` | 외부 network SoT/CMDB 수입·계획 상태 차이 분석은 미지원 | `F24` |
| 19 | [fail2ban/fail2ban](https://github.com/fail2ban/fail2ban) **신규** | 18,999 | 부분 구현 | `security_extensions.py`, `management_security.py` | 호스트 SSH 일부 설정 감지, 실제 jail 상태/ban 검증 범위 제한 | `F10` |
| 20 | [influxdata/telegraf](https://github.com/influxdata/telegraf) | 17,904 | 의도적 제외 | `metrics.py`, `reports.py` | Telegraf 입력/출력 플러그인 daemon·metrics push는 미포함 | `F26` |
| 21 | [wazuh/wazuh](https://github.com/wazuh/wazuh) | 17,694 | 의도적 제외 | `security_extensions.py`, `external_security_adapters.py` | SIEM/FIM agent·active response 상주 서비스 제외 | `F26` |
| 22 | [ceph/ceph](https://github.com/ceph/ceph) **신규** | 17,221 | 부분 구현 | `pve_resilience.py`, `health.py` | OSD up/in 단순 투영, PG·scrub·recovery 상태 증명 제한 | `F23` |
| 23 | [systemd/systemd](https://github.com/systemd/systemd) **신규** | 17,027 | 부분 구현 | `collect.py`, `pve_status.py` | 일부 pve 서비스 상태만, systemd 전체 dependency·restart-needed 미평가 | `F10` |
| 24 | [CISOfy/lynis](https://github.com/CISOfy/lynis) | 16,677 | 부분 구현 | `adapters.py`, `management_security.py`, `compliance_profiles.py` | Lynis 결과 제한 import·PVE별 공식 보안 프로파일 근거 부족 | `F16` |
| 25 | [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec) **신규** | 15,560 | 의도적 제외 | `security_extensions.py` | 외부 탐지 이벤트는 default 수집 안 함, active response 제외 | `F26` |
| 26 | [OpenVPN/openvpn](https://github.com/OpenVPN/openvpn) **신규** | 14,810 | 설계 참고 | `management_remote_tls.py` | 관리 TLS 프로브 있으나 OpenVPN config·실 tunnel 통신 확인은 별개 | `F12` |
| 27 | [kopia/kopia](https://github.com/kopia/kopia) **신규** | 14,654 | 부분 구현 | `recovery_assurance.py`, `pbs_readonly.py` | backup snapshot verification/restore proof 별도 증거 검증 부족 | `F03`, `F25` |
| 28 | [coredns/coredns](https://github.com/coredns/coredns) **신규** | 14,425 | 설계 참고 | `management_remote_tls.py` | 선언 DNS와 이용자 관점 조회 성공은 별개; DNS 서비스 감사 범위 제한 | `F12` |
| 29 | [cert-manager/cert-manager](https://github.com/cert-manager/cert-manager) **신규** | 14,155 | 부분 구현 | `management_remote_tls.py`, `tls_probe.py` | 서비스 TLS SAN 일부 관측, certificate renewal lifecycle 추적 미완 | `F12` |
| 30 | [qemu/qemu](https://github.com/qemu/qemu) **신규** | 14,020 | 부분 구현 | `collect.py`, `qga_assurance.py` | QGA GET 3개 및 정적 VM config 이외의 QMP 상태 상세는 제한 | `F13` |
| 31 | [prometheus/node_exporter](https://github.com/prometheus/node_exporter) | 13,921 | 부분 구현 | `system_counters.py`, `history.py` | 누적값+보고서 diff 존재, 부팅·counter reset/재열거 판정 보완 | `F17` |
| 32 | [borgbackup/borg](https://github.com/borgbackup/borg) **신규** | 13,918 | 부분 구현 | `recovery_assurance.py`, `pbs_readonly.py` | repo check·archive verification 유사 증거를 직접 수행하지 않음 | `F03`, `F25` |
| 33 | [opencontainers/runc](https://github.com/opencontainers/runc) **신규** | 13,550 | 설계 참고 | `lxc_mount_assurance.py`, `collect.py` | LXC 런타임의 실제 uid/gid map·namespace 격리는 설정만 대조 | `F13` |
| 34 | [anchore/grype](https://github.com/anchore/grype) | 13,247 | 부분 구현 | `external_security_adapters.py`, `adapters.py` | Grype JSON 수입 존재, DB/EPSS/KEV/Fix evidence 검증 부족 | `F15` |
| 35 | [openzfs/zfs](https://github.com/openzfs/zfs) **신규** | 12,559 | 부분 구현 | `health.py`, `collect.py`, `mdraid_state.py` | ZFS pool/vdev scrub/resilver 상세 연계·source별 건강 근거 부족 | `F07` |
| 36 | [open-policy-agent/opa](https://github.com/open-policy-agent/opa) **신규** | 12,461 | 설계 참고 | `compliance_profiles.py`, `management_security.py` | 정적 rule 적용 조건 해석만 가능, 범용 정책 엔진은 불필요 | `F16` |
| 37 | [google/osv-scanner](https://github.com/google/osv-scanner) | 11,500 | 부분 구현 | `external_security_adapters.py`, `osquery_adapter.py` | OSV 결과 수입 존재, 취약점 DB·package provenance·진위 확인 부족 | `F15` |
| 38 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) | 10,517 | 부분 구현 | `heartbeat.py`, `backup_expectations.py` | 일회성 기대 시각·run-missing 검사 존재; 외부 알림 전달 증빙 없음 | `F09` |
| 39 | [bpftrace/bpftrace](https://github.com/bpftrace/bpftrace) **신규** | 10,424 | 의도적 제외 | `collect.py`, `health.py` | 권한 높은 eBPF 동적 추적은 원칙적 최소권한 수집에서 제외 | `F26` |
| 40 | [falcosecurity/falco](https://github.com/falcosecurity/falco) **신규** | 9,574 | 의도적 제외 | `security_extensions.py` | kernel event collector/active response 미운영·의도적으로 제외 | `F26` |
| 41 | [kata-containers/kata-containers](https://github.com/kata-containers/kata-containers) **신규** | 9,125 | 설계 참고 | `lxc_mount_assurance.py` | Kata VM-sandbox와 PVE LXC의 격리는 다르며 대체 적용 불가 | `F13` |
| 42 | [prometheus/alertmanager](https://github.com/prometheus/alertmanager) **신규** | 8,698 | 부분 구현 | `heartbeat.py`, `backup_expectations.py` | 이벤트 표시/heartbeat 구현, 알림 전달과 ack 가시성 별도 | `F09` |
| 43 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny) | 8,423 | 부분 구현 | `smart_attribute_assurance.py`, `history.py`, `metrics.py` | 제조사 정의 임계값·영속 추세 모델 없이 보수적 관측만 | `F14` |
| 44 | [kyverno/kyverno](https://github.com/kyverno/kyverno) **신규** | 8,335 | 설계 참고 | `compliance_profiles.py` | Kubernetes mutation policy 직접 불필요, deny/unknown 테스트 방식만 참고 | `F16` |
| 45 | [fluent/fluent-bit](https://github.com/fluent/fluent-bit) **신규** | 8,187 | 부분 구현 | `collect.py`, `history.py` | 비정형 log 단발 수집만, 외부 로그 수입·부팅간 사건 사슬 제한 | `F18` |
| 46 | [open-telemetry/opentelemetry-collector](https://github.com/open-telemetry/opentelemetry-collector) **신규** | 7,758 | 설계 참고 | `metrics.py`, `system_counters.py` | 일회성 상태 데이터만, push exporter/OTLP 서비스는 범위 밖 | `F17`, `F26` |
| 47 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse) | 7,082 | 부분 구현 | `task_response.py`, `backup_history_quality.py`, `collect.py` | UPID/페이지/시각 검증 구현, 동시 offset drift와 가시성 불완전성 | `F08` |
| 48 | [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter) | 5,940 | 부분 구현 | `management_remote_tls.py`, `tls_probe.py` | localhost/선택 원격 HTTPS 검사, 고객 관점 외부 TLS/실효 도달성 부족 | `F12` |
| 49 | [ossf/scorecard](https://github.com/ossf/scorecard) **신규** | 5,828 | 설계 참고 | `adapters.py`, `attest.py` | 외부 코드 실행 위험 차단은 있음, 신규 참고 저장소 공급망 점수 없음 | `F22` |
| 50 | [openvswitch/ovs](https://github.com/openvswitch/ovs) **신규** | 4,037 | 부분 구현 | `network_topology.py`, `bridge_vlan_runtime.py` | OVS 브리지·flow/port 런타임과 PVE guest 설정의 실제 관계 불명 | `F05` |
| 51 | [ytti/oxidized](https://github.com/ytti/oxidized) | 3,658 | 보류 | `network_topology.py` | PVE 로컬 NIC 토폴로지와 스위치/라우터 설정 백업은 다른 범위 | `F24` |
| 52 | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | 2,838 | 설계 참고 | `compliance_profiles.py`, `external_security_adapters.py` | 규정별 진단 내용 자체의 PVE 8/9 적합성·위험 예외 검증 필요 | `F16` |
| 53 | [pytest-dev/pytest-testinfra](https://github.com/pytest-dev/pytest-testinfra) | 2,480 | 부분 구현 | `realhost.py`, `verify.py` | PVE 8/9 오프라인 acceptance gate 존재, 실호스트 검수 자료 부재 | `F01` |
| 54 | [linux-nvme/nvme-cli](https://github.com/linux-nvme/nvme-cli) **신규** | 1,895 | 부분 구현 | `smart_state.py`, `metrics.py` | NVMe SMART 보수적 요약 구현, 컨트롤러 오류로그/telemetry 범위 제한 | `F02`, `F14` |
| 55 | [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) | 1,848 | 부분 구현 | `external_security_adapters.py`, `compliance_profiles.py` | 제한된 SCAP XCCDF 결과 import 존재, 실제 호스트 평가·프로파일 검증 없음 | `F16` |
| 56 | [libvirt/libvirt](https://github.com/libvirt/libvirt) **신규** | 1,750 | 설계 참고 | `health.py`, `collect.py` | PVE가 QEMU 관리하므로 libvirt API 직접 지원하지 않음; 상태 모델만 참고 | `F13` |
| 57 | [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter) | 1,489 | 부분 구현 | `pve_status.py`, `backup.py`, `metrics.py` | PVE exporter 상주 수집 대신 단발 조사; 카운터 비교 보완 가능 | `F17` |
| 58 | [proxmoxer/proxmoxer](https://github.com/proxmoxer/proxmoxer) | 825 | 의도적 제외 | `command.py`, `pbs_readonly.py` | PVE 원격 API wrapper 제공하지 않고 로컬 read-only 명령만 수행 | `F27` |
| 59 | [RekklesNA/ProxmoxMCP-Plus](https://github.com/RekklesNA/ProxmoxMCP-Plus) | 649 | 의도적 제외 | `command.py`, `ai.py`, `qga_assurance.py` | 게스트 명령 실행·VM lifecycle·지속 task 생성은 audit-only 범위 밖 | `F27` |
| 60 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) | 611 | 부분 구현 | `smart_attribute_assurance.py`, `metrics.py`, `smart_state.py` | ATA/SCSI/NVMe 유형별 성능·vendor 유효성 및 USB bridge 실증 제한 | `F02`, `F14` |
| 61 | [HomeSecExplorer/Proxmox-Hardening-Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) | 581 | 부분 구현 | `management_security.py`, `compliance_profiles.py`, `security_extensions.py` | PVE 8/9 적용 가능한 CIS-style 규칙별 제외·예외 정책 불충분 | `F16` |
| 62 | [tis24dev/proxsave](https://github.com/tis24dev/proxsave) | 575 | 부분 구현 | `config_archive.py`, `recovery_assurance.py`, `attest.py` | host backup archive 해시와 외부 증거 수용, 검증된 오프사이트 복구는 미확정 | `F11`, `F25` |
| 63 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server) | 271 | 부분 구현 | `collect.py`, `qga_assurance.py`, `health.py` | 3종 QGA GET 최소 투영, guest 상태 정확성/버전별 응답 실증 부족 | `F13` |
| 64 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup) | 261 | 부분 구현 | `pbs_readonly.py`, `backup.py`, `recovery_assurance.py` | verify/gc/prune 작업 상태 GET 존재, snapshot별 증명과 restore 연계 부족 | `F03`, `F25` |
| 65 | [proxmox/pve-kernel](https://github.com/proxmox/pve-kernel) **신규** | 208 | 부분 구현 | `collect.py`, `health.py` | running versus installed kernel·pending reboot의 공식 버전 연계 부족 | `F10` |
| 66 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager) | 109 | 부분 구현 | `command.py`, `task_response.py`, `collect.py` | PVE Task GET 일부 엄격 파싱, PVE 8/9 실제 schema와 권한 실증 대기 | `F01`, `F08` |
| 67 | [proxmox/pve-common](https://github.com/proxmox/pve-common) **신규** | 93 | 부분 구현 | `command.py`, `collect.py` | PVE 정형 API/인자 파싱은 일부 allowlist만, 구성 필드 의미 실증 부족 | `F01` |
| 68 | [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) | 77 | 부분 구현 | `command.py`, `collect.py`, `pve_resilience.py` | SDN·HA 일부 GET만 고정 허용, 실제 API 권한/형태와 구조 차이 잔존 | `F01`, `F05` |
| 69 | [proxmox/pve-docs](https://github.com/proxmox/pve-docs) **신규** | 74 | 부분 구현 | `realhost.py`, `command.py` | 공식 버전별 지원 API/권한 규격의 자동 호환성 테스트 없음 | `F01` |
| 70 | [proxmox/pve-container](https://github.com/proxmox/pve-container) | 71 | 부분 구현 | `collect.py`, `lxc_mount_assurance.py`, `health.py` | 설정상 ID map/mount 분류, 실제 커널 격리 및 정지 guest 사각지대 | `F13` |
| 71 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report) | 66 | 부분 구현 | `network_topology.py`, `bridge_vlan_runtime.py`, `sdn_assurance.py` | 설정·커널 VLAN 연계는 있으나 SDN·OVS 유효 연결·정책 판정 미완 | `F05` |
| 72 | [Techdox/trove](https://github.com/Techdox/trove) | 65 | 부분 구현 | `docker_inventory.py`, `heartbeat.py`, `history.py` | Docker 서비스/Compose health 근거를 한정된 범위에서만 확보 | `F21` |
| 73 | [proxmox/pve-cluster](https://github.com/proxmox/pve-cluster) **신규** | 58 | 부분 구현 | `pve_resilience.py`, `collect.py` | single-node quorum/corosync 구성과 런타임 일치성 검토 제한 | `F01`, `F24` |
| 74 | [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag) | 56 | 부분 구현 | `backup.py`, `health.py`, `checks.py` | 전체 진단 규칙 대비 고아 디스크 및 패치·재부팅 정확성 검증 제한 | `F04`, `F10` |
| 75 | [proxmox/pve-firewall](https://github.com/proxmox/pve-firewall) **신규** | 32 | 부분 구현 | `management_security.py`, `bridge_vlan_runtime.py` | rules/방화벽 서비스 일부 관측, effective backend 규칙 평가 미완 | `F05` |
| 76 | [proxmox/pve-access-control](https://github.com/proxmox/pve-access-control) **신규** | 28 | 부분 구현 | `auth_assurance.py`, `management_security.py`, `root_token_assurance.py` | ACL/TFA 실제 권한 inheritance 및 제한된 응답 스키마 실증 부족 | `F06`, `F01` |
| 77 | [proxmox/pve-ha-manager](https://github.com/proxmox/pve-ha-manager) **신규** | 28 | 부분 구현 | `pve_resilience.py`, `collect.py` | HA read-only status 일부 투영, CRM state/timestamp 동기화 제한 | `F23` |
| 78 | [Palleri/Proxmox-restore-test](https://github.com/Palleri/Proxmox-restore-test) | 26 | 의도적 제외 | `recovery_assurance.py` | VM 복원/부팅/삭제를 직접 수행하지 않음; 외부 실증 증거로만 수입 | `F25` |
| 79 | [proxmox/pve-storage](https://github.com/proxmox/pve-storage) **신규** | 26 | 부분 구현 | `backup.py`, `health.py`, `collect.py` | storage content/status/API owner scope·disk orphan/vol ref 관계 제한 | `F04`, `F07` |
| 80 | [proxmox/pve-network](https://github.com/proxmox/pve-network) **신규** | 19 | 부분 구현 | `sdn_assurance.py`, `network_topology.py` | SDN zone/VNet 이름 관계만 제한 투영, host/node 상태 연결성 부족 | `F05` |
| 81 | [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter) | 15 | 부분 구현 | `mdraid_state.py`, `mdraid_history.py`, `smart_state.py`, `usb_assurance.py` | USB SAT·UASP 재연결, RAID 진행 시간 및 UPS/ARC 측정 일부 제한 | `F02`, `F07` |
| 82 | [danielrosehill/Proxmox-Mgmt-Plugin](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin) | 14 | 설계 참고 | `ai.py`, `management_remote_tls.py` | remote SSH plugin credential storage 미운영, Codex 실행 실증 별도 필요 | `F20` |
| 83 | [eddygk/proxmox-ops](https://github.com/eddygk/proxmox-ops) | 14 | 의도적 제외 | `command.py`, `realhost.py` | REST 쓰기·guest command·MCP 운영권한 제외 | `F27` |
| 84 | [Sunwood-ai-labs/proxmox-skill](https://github.com/Sunwood-ai-labs/proxmox-skill) | 12 | 의도적 제외 | `ai.py`, `command.py` | 운영 명령 프로비저닝 기능은 제외, 최소 skill 체계만 유지 | `F27` |
| 85 | [lidless-labs/proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) | 11 | 의도적 제외 | `command.py`, `ai.py` | 원격 MCP 임의 파일 접근·명령/VM 조작은 의도적으로 미지원 | `F27` |
| 86 | [proxmox/pve-guest-common](https://github.com/proxmox/pve-guest-common) **신규** | 11 | 부분 구현 | `collect.py`, `lxc_mount_assurance.py` | guest common disk/tag/config 의존성과 실제 runtime 권한 일부 불명 | `F13`, `F04` |
| 87 | [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing) | 10 | 의도적 제외 | `recovery_assurance.py`, `pbs_readonly.py` | 복원 수행은 의도적 제외, 외부 복원·부팅 근거만 허용 | `F25` |
| 88 | [kevwillow/proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill) | 8 | 설계 참고 | `realhost.py`, `command.py` | runbook 검수기는 있으나 자동 승인·되돌림·guest 변경은 제외 | `F01`, `F27` |
| 89 | [akmalovaa/proxmox-mcp](https://github.com/akmalovaa/proxmox-mcp) | 7 | 의도적 제외 | `command.py` | agent 권한별 write/MCP 도구는 audit-only 범위 밖 | `F27` |
| 90 | [Bldg-7/proxmox-mcp](https://github.com/Bldg-7/proxmox-mcp) | 6 | 의도적 제외 | `command.py`, `security_extensions.py` | 권한 상승형 MCP와 VM 상태 변경 제외 | `F27` |
| 91 | [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp) | 4 | 부분 구현 | `smart_state.py`, `health.py`, `pve_resilience.py`, `collect.py` | 하드웨어 bridge SMART 실측·ZFS pool 건강·PBS 가시성 검증 부족 | `F02`, `F07` |
| 92 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard) | 2 | 부분 구현 | `auth_assurance.py`, `root_token_assurance.py`, `management_security.py` | 원 계정 TFA 활성과 토큰 유효권한을 실제 PVE ACL에서 검증해야 함 | `F06` |
| 93 | [NANDI-Services/proxmox-mcp](https://github.com/NANDI-Services/proxmox-mcp) | 2 | 의도적 제외 | `command.py` | SSH·guest exec·140+ mutation tool은 보안 정책상 제외 | `F27` |
| 94 | [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel) | 2 | 부분 구현 | `pbs_readonly.py`, `recovery_assurance.py` | PBS 작업 GET만 있고 저장소·namespace 전체 topology/verify by snapshot 부족 | `F03`, `F11` |
| 95 | [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health) | 1 | 부분 구현 | `pressure.py`, `pve_status.py`, `pve_resilience.py`, `system_counters.py` | 실시간 성능 임계값과 커널/PVE 호스트 차이·보완 신호 검증 필요 | `F10`, `F17` |
| 96 | [Enzojol/claude-homelab-skills](https://github.com/Enzojol/claude-homelab-skills) | 1 | 설계 참고 | `recovery_assurance.py`, `realhost.py` | snapshot-before-write는 안전 변경 작업용이며 DeepAudit는 write 제외 | `F25` |
| 97 | [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp) | 0 | 의도적 제외 | `command.py`, `safeio.py` | GET-only 허용목록은 있으나 MCP 원격 control plane 의도적 미지원 | `F27` |
| 98 | [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts) | 0 | 부분 구현 | `backup.py`, `backup_expectations.py`, `heartbeat.py` | 누락 백업 알림과 시간/권한 보증 기능은 일부 검사만 존재 | `F09` |
| 99 | [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp) | 0 | 부분 구현 | `docker_inventory.py`, `evidence.py`, `ai.py` | Docker 최소 투영 구현, Compose·health 상세 및 누락시 사유 제한 | `F21` |
| 100 | [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox) | 0 | 부분 구현 | `management_remote_tls.py`, `backup.py`, `pbs_readonly.py` | TLS 원격 관점과 백업 실제 복원·verified snapshot 증거 단절 | `F03`, `F12` |

## 3. 공식 Proxmox 10개 신규 소스 — 독립적인 진실성 검수 기준

아래는 GitHub Stars와 무관하게 버전별 동작을 규정하는 공식 구현 참고 목록이다. 원본 GitHub는 읽기 전용 미러일 수 있으므로 실제 배포 버전 및 [Proxmox 공식 Git](https://git.proxmox.com/)을 함께 확인해야 한다.

| 상류 저장소 | 선택 조사 원본 경로 | 현재 DeepAudit 대응 | 후속 우선순위 |
| --- | --- | --- | --- |
| [proxmox/pve-kernel](https://github.com/proxmox/pve-kernel) | [`Makefile`](https://github.com/proxmox/pve-kernel/blob/HEAD/Makefile) | `collect.py`, `health.py` | `F10` |
| [proxmox/pve-common](https://github.com/proxmox/pve-common) | [`src/PVE/Network/Interfaces.pm`](https://github.com/proxmox/pve-common/blob/HEAD/src/PVE/Network/Interfaces.pm) | `command.py`, `collect.py` | `F01` |
| [proxmox/pve-docs](https://github.com/proxmox/pve-docs) | [`api-viewer/apidata.js`](https://github.com/proxmox/pve-docs/blob/HEAD/api-viewer/apidata.js) | `realhost.py`, `command.py` | `F01` |
| [proxmox/pve-cluster](https://github.com/proxmox/pve-cluster) | [`src/PVE/API2/ClusterConfig.pm`](https://github.com/proxmox/pve-cluster/blob/HEAD/src/PVE/API2/ClusterConfig.pm) | `pve_resilience.py`, `collect.py` | `F01`, `F24` |
| [proxmox/pve-firewall](https://github.com/proxmox/pve-firewall) | [`src/PVE/FirewallSimulator.pm`](https://github.com/proxmox/pve-firewall/blob/HEAD/src/PVE/FirewallSimulator.pm) | `management_security.py`, `bridge_vlan_runtime.py` | `F05` |
| [proxmox/pve-access-control](https://github.com/proxmox/pve-access-control) | [`src/PVE/API2/TFA.pm`](https://github.com/proxmox/pve-access-control/blob/HEAD/src/PVE/API2/TFA.pm) | `auth_assurance.py`, `management_security.py`, `root_token_assurance.py` | `F06`, `F01` |
| [proxmox/pve-ha-manager](https://github.com/proxmox/pve-ha-manager) | [`src/PVE/API2/HA/Status.pm`](https://github.com/proxmox/pve-ha-manager/blob/HEAD/src/PVE/API2/HA/Status.pm) | `pve_resilience.py`, `collect.py` | `F23` |
| [proxmox/pve-storage](https://github.com/proxmox/pve-storage) | [`src/PVE/API2/Storage/Status.pm`](https://github.com/proxmox/pve-storage/blob/HEAD/src/PVE/API2/Storage/Status.pm) | `backup.py`, `health.py`, `collect.py` | `F04`, `F07` |
| [proxmox/pve-network](https://github.com/proxmox/pve-network) | [`src/PVE/API2/Network/SDN/Nodes/Status.pm`](https://github.com/proxmox/pve-network/blob/HEAD/src/PVE/API2/Network/SDN/Nodes/Status.pm) | `sdn_assurance.py`, `network_topology.py` | `F05` |
| [proxmox/pve-guest-common](https://github.com/proxmox/pve-guest-common) | [`src/PVE/GuestHelpers.pm`](https://github.com/proxmox/pve-guest-common/blob/HEAD/src/PVE/GuestHelpers.pm) | `collect.py`, `lxc_mount_assurance.py` | `F13`, `F04` |

특히 `proxmox/pve-access-control/src/test/api-get-permissions-test.pl`은 호출자별 권한과 권한 분리 효과를 검사할 때의 좋은 테스트 원본이다. `pve-network`는 SDN node status와 zone/VNet GET의 권한 차이를 검수하는 기준이며, `pve-firewall`의 기존 rule simulator는 실제 nftables의 유효 구성과 혼동해서는 안 된다.

## 4. 개발·검수 파이프라인 권고

1. **안전한 코드 검증**: F07, F03, F04, F05, F08, F09, F14의 sanitized fixture를 우선 추가한다. 기존 검사가 실제로 무엇을 증명하는지 먼저 고정한다.
2. **실장비 분리**: F01, F02, F06, F13은 실제 PVE 8/9와 USB 2-bay 하드웨어 증거 없이는 DONE 처리하지 않는다. 테스트 과정에서 디스크 wake, guest 변경, RAID 작업, 복구·복원 실행을 금지한다.
3. **보안·백업**: F11, F12, F15, F16, F19, F20은 외부 증거의 출처·시점·가시성을 분리한다. 원격 관리 프로브는 명시적 허가와 TLS 검증을 요구한다.
4. **추가 원본 함수 검증**: 신규 47개는 README/트리 수준의 기능 선별이므로 우선순위 과제로 승격하기 전에 상류의 실제 함수·필드·테스트 fixture를 pinned SHA로 확인한다. 소규모 개념 참고는 불필요한 런타임 의존성을 만들지 않는다.
5. **코드 변경 통제**: 신규 기능마다 실패/부분/모순 입력, 권한 거부, 잘린 JSON, 민감정보 누출, 버전 차이 테스트를 먼저 작성하고, `main` CI 통과를 필수 조건으로 한다.

**현 상태:** 이 보고서는 **조사·비교·우선순위 제안**이며, 기능 구현/실장비 검증 완료를 뜻하지 않는다.
