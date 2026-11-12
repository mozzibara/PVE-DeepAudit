# PVE DeepAudit — 53개 참고 저장소 재감사 v0.5.0 (2026-11-12)

> 기준: `main` `c78f8811e807030255136ba39a27a1e60de5243d`, 패키지 `0.5.0`. 이전 [v0.4.8 감사](./GLOBAL-UPSTREAM-REVIEW-2026-11-12.md)와 달리 RAID/SMART·Sys.Audit·증거 보호·관리망 검사 병합 이후의 상태를 판정한다. 본 보고서는 **개발 상태 재감사**이지 실장비 Proxmox 인증서나 복구 성공의 증명서가 아니다.

## 확인 범위/증거 수준

- **53/53 저장소 실재**: GitHub get_repo에서 조회 가능, 53/53 archived=false 확인. 각각 기본 브랜치의 **최상위 Git tree를 별도로 조회**했고 결과를 [고정 스냅샷](./UPSTREAM-53-TREES-V050.json)에 기록했다. 날짜 기준의 파일 구조를 비교하되, 유지보수/보안성을 GitHub 존재 여부만으로 추론하지 않는다.
- 저장소별 README/해당 스킬 파일 또는 핵심 구현을 **선별 독해**했다. 기술적으로 중요한 원본은 PVE Tasks.pm, Certificates.pm, Cluster/BackupInfo.pm, LXC Snapshot.pm, Pulse backup_history.go, edymol redaction.py/docker.py, Lazarev mdadm.py/smart.py, mlab exposure.rs, backup-sentinel backup_status.py, proxsave README 등이다. 수천~수만 파일의 전 행 검토, 종속성 실행, 침투 테스트는 하지 않았다.
- DeepAudit의 `backup.py`, `collect.py`, `command.py`, `evidence.py`, `realhost.py`, `management_security.py`, `health.py`, `metrics.py`, `ai.py`, `checks.py` 및 테스트/문서를 v0.5.0 `main` 기준으로 확인했다.
- **판정 단위는 저장소 전체의 기능 동일성이 아니라 해당 저장소에서 참고한 기능 묶음**이다. 외부 프로젝트 코드가 벤더링/실행되었다는 주장이 아니다. `부분 반영`도 실제 버전별 API 동작까지 입증했다는 뜻이 아니다.
- 2026-11-12 `main` CI: Ubuntu 모의 환경 Python 3.11/3.13 각각 **244개 테스트 통과**. 실제 PVE 8/9, USB 외장 케이스, PBS, 비root Codex OAuth 실행은 아직 검증되지 않았다.

## 요약 판정

| 판정 | v0.4.8 기존 | v0.5.0 재감사 | 변동 |
|---|---:|---:|---|
| 부분 반영 | 23 | 24 | Lazarev RAID/SMART 개발 브랜치가 `main` 병합 |
| 설계 참고 | 11 | 11 | 보안/운영 원칙 일부는 여전히 전용 코드 미구현 |
| 미반영 | 10 | 10 | 외부/장기 운영 기능으로 남음 |
| 의도적 제외 | 8 | 8 | 읽기 전용·단일 노드 원칙 유지 |
| 개발 브랜치만 | 1 | 0 | v0.4.9 기능 반영 완료 |
| 전체 기능 완전 동등 | 0 | 0 | 특정 업스트림 전체의 복제는 목표 아님 |

**결론:** 코드 측면에서 P0의 중요한 오판 위험을 완화했지만, 아직 추가 개발·실기 확인이 필요하다. `PVE 8/9 전체 검증 완료`와 `비밀정보 유출 절대 불가능`은 주장할 수 없다.

## 53개 저장소별 개별 대조

| # | 원본 저장소 | v0.5.0 판정 | DeepAudit 내 실제 반영/연결 | 남은 가치/제외 근거 |
|---:|---|---|---|---|
| 1 | [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag) | 부분 반영 | backup.py·health.py | 규칙 전수/CVE·재부팅·권한 상세 |
| 2 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report) | 부분 반영 | capacity.py·topology.py·reports.py | RRD·게스트 네트워크 SVG/SDN |
| 3 | [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox) | 부분 반영 | management_security.py·security_extensions.py | 서비스 중 TLS·NTP 외부 교차 검증 |
| 4 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard) | 부분 반영 | TFA·토큰·방화벽 규칙 일부 | 활성 TFA 판정·보안 점수 근거·NFS/CIFS |
| 5 | [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health) | 부분 반영 | pressure.py·vCPU·guest_checks | HA/Ceph·장기 네트워크/IO 임계치 |
| 6 | [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp) | 부분 반영 | command.py 고정 GET·오류 처리 | HTTP 200 내 부분 errors/권한 필터 검증 |
| 7 | [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp) | 부분 반영 | evidence.py 중첩 JSON·docker_inventory.py | 미지 비밀 인코딩 실패 차단·Compose |
| 8 | [akmalovaa/proxmox-mcp](https://github.com/akmalovaa/proxmox-mcp) | 설계 참고 | 읽기 전용 정책 참고 | MCP 위험 단계/원격 제어 미도입 |
| 9 | [RekklesNA/ProxmoxMCP-Plus](https://github.com/RekklesNA/ProxmoxMCP-Plus) | 설계 참고 | QGA 접근 제한 참고 | 게스트 파일·프로세스 내부 진단 미지원 |
| 10 | [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp) | 부분 반영 | backup.py·collect.py ZFS/SMART | 원인 추적·복잡한 ZFS/PBS 계층 |
| 11 | [lidless-labs/proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) | 설계 참고 | 권한 단계·출력 안전 원칙 | 원격 MCP·게스트 셸 미도입 |
| 12 | [NANDI-Services/proxmox-mcp](https://github.com/NANDI-Services/proxmox-mcp) | 의도적 제외 | 읽기 전용 경계 참고 | SSH·상태 변경 도구 의도적 제외 |
| 13 | [Bldg-7/proxmox-mcp](https://github.com/Bldg-7/proxmox-mcp) | 설계 참고 | 권한 tier 설계 참고 | MCP 서버·제어 권한 계층 제외 |
| 14 | [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) | 부분 반영 | node-disks·network·GET 범위 | SDN/HA·게스트 상세 API 미구현 |
| 15 | [Sunwood-ai-labs/proxmox-skill](https://github.com/Sunwood-ai-labs/proxmox-skill) | 설계 참고 | skills/proxmox-audit/SKILL.md | 프로비저닝·전원 제어 제외 |
| 16 | [kevwillow/proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill) | 설계 참고 | 검사 전/후 승인 절차 | UPID 종료 대기·실환경 runbook |
| 17 | [eddygk/proxmox-ops](https://github.com/eddygk/proxmox-ops) | 설계 참고 | 조회/변경 분리 지침 | 임의 REST 조작·SSH 실행 제외 |
| 18 | [Enzojol/claude-homelab-skills](https://github.com/Enzojol/claude-homelab-skills) | 설계 참고 | 승인·조건 확인 원칙 | 변경 승인 자동화 제외 |
| 19 | [danielrosehill/Proxmox-Mgmt-Plugin](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin) | 설계 참고 | 별도 계정·비밀 경로 분리 | PVE 접속정보용 플러그인 미도입 |
| 20 | [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter) | 부분 반영 | mdraid_state.py·smart_state.py v0.5.0 병합 | 실장비 UASP·ZFS ARC·UPS/GPU |
| 21 | [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter) | 부분 반영 | pve_status.py·backup.py | RRD·장기 성능·복제 메트릭 |
| 22 | [Techdox/trove](https://github.com/Techdox/trove) | 부분 반영 | docker_inventory.py·history.py | Compose·restart-policy·서비스 관계 |
| 23 | [CISOfy/lynis](https://github.com/CISOfy/lynis) | 부분 반영 | adapters.py 원본 lynis-report.dat 가져오기 | 실행 제외·원본 버전별 parser 검증 |
| 24 | [HomeSecExplorer/Proxmox-Hardening-Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) | 설계 참고 | SECURITY.md·규칙 설계 참조 | PVE 8/9 CIS/PBS 체크리스트 매핑 |
| 25 | [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts) | 부분 반영 | backup.py 작업/일정 점검 | 주기 알림·누락 백업 확인 |
| 26 | [tis24dev/proxsave](https://github.com/tis24dev/proxsave) | 미반영 | 호스트 설정 백업 메타데이터 없음 | 설정 아카이브 무결성·오프사이트·복원 계획 |
| 27 | [Palleri/Proxmox-restore-test](https://github.com/Palleri/Proxmox-restore-test) | 의도적 제외 | 복원 성공 증거 기준 참고 | qmrestore·수정 작업 기본 엔진 제외 |
| 28 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) | 부분 반영 | metrics.py ATA·NVMe·SCSI 일부 | 컨트롤러 타입·전력/오류 지표 확장 |
| 29 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny) | 부분 반영 | 디스크 동일성·SMART 이력 일부 | 다중 브리지 재연결·장기 추세 |
| 30 | [proxmoxer/proxmoxer](https://github.com/proxmoxer/proxmoxer) | 의도적 제외 | pvesh 로컬 API 선택 | 원격 로그인/클라이언트 미도입 |
| 31 | [prometheus/node_exporter](https://github.com/prometheus/node_exporter) | 미반영 | 일부 정적 호스트 자료만 | 단위시간 diskstats·netdev·kernel 지표 |
| 32 | [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter) | 미반영 | 외부 도달성 검사 없음 | TLS·TCP·DNS 실제 접근성 opt-in |
| 33 | [osquery/osquery](https://github.com/osquery/osquery) | 미반영 | 게스트 SQL 보안 질의 없음 | 게스트 에이전트·권한 설계 선행 |
| 34 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 부분 반영 | adapters.py Trivy JSON 입력 | SBOM·DB 버전/오프라인 결과 상세 정규화 |
| 35 | [wazuh/wazuh](https://github.com/wazuh/wazuh) | 의도적 제외 | 기본 엔진 비도입 | 상주 SIEM/자동 대응 별도 제품 |
| 36 | [netdata/netdata](https://github.com/netdata/netdata) | 의도적 제외 | 기본 엔진 비도입 | 상주 모니터링 UI 별도 제품 |
| 37 | [influxdata/telegraf](https://github.com/influxdata/telegraf) | 의도적 제외 | 기본 엔진 비도입 | 시계열 수집기 별도 운영 서비스 |
| 38 | [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) | 미반영 | XCCDF·OVAL 입력 파서 없음 | 오프라인 결과 XML·정책 매핑 |
| 39 | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | 미반영 | 규정/예외 매핑 없음 | Debian/PVE 호환 rule profile 별도 검증 |
| 40 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) | 미반영 | 검사 실행 누락 판정 없음 | cron/예약 검사 감시·알림 별도 |
| 41 | [ytti/oxidized](https://github.com/ytti/oxidized) | 의도적 제외 | 네트워크 기기 구성 백업 별도 | 스위치·공유기 백업 전문 서비스 |
| 42 | [google/osv-scanner](https://github.com/google/osv-scanner) | 미반영 | OSV JSON 결과 파서 없음 | 의존성·DB freshness·source provenance |
| 43 | [anchore/grype](https://github.com/anchore/grype) | 미반영 | Grype/SBOM 파서 없음 | Trivy와 CVE 중복·신뢰도 정규화 |
| 44 | [netbox-community/netbox](https://github.com/netbox-community/netbox) | 의도적 제외 | topology.py 국소 스토리지 그래프 | 대규모 CMDB/물리 포트 모델 제외 |
| 45 | [pytest-dev/pytest-testinfra](https://github.com/pytest-dev/pytest-testinfra) | 설계 참고 | unittest·CI fixture 원칙 | 실제 PVE 8/9 호스트 read-only 테스트 |
| 46 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse) | 부분 반영 | Sys.Audit 가시성 검사 도입 | 200건 이후 페이지네이션·노드별 수집 품질 |
| 47 | [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing) | 부분 반영 | 백업 볼륨 유무·일시 기록 | PBS 검증·복원 증거·보호 플래그 |
| 48 | [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel) | 부분 반영 | 백업 최신성·실패 로그 일부 | 최종 복구테스트 일자·복제 사본·주기 |
| 49 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager) | 부분 반영 | task 권한·백업/노드 API 일부 | certificate-info GET·권한/결과 스키마 실증 |
| 50 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server) | 부분 반영 | QGA OS/파일시스템·스냅샷 | 게스트 내부 점검 범위·PVE 9 차이 |
| 51 | [proxmox/pve-container](https://github.com/proxmox/pve-container) | 부분 반영 | LXC snapshot·선택적 pct exec | 정지 LXC 내부 관찰의 한계 |
| 52 | [openai/codex](https://github.com/openai/codex) | 부분 반영 | 비root ChatGPT OAuth 기반 보고서 분석 | 실제 Codex 로그인/CLI 플래그 검증 |
| 53 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup) | 미반영 | PBS 서버 고유 검증 데이터 미수집 | verification/prune/GC/read-only 증거 |

## v0.4.8 → v0.5.0 변경사항: 과거 결손의 재판정

| 기존 결손 | v0.5.0 실제 결과 | 잔여 판정 |
|---|---|---|
| 백업 `Sys.Audit` 없는 작업 목록의 전체 이력 오판 | `backup.py`에 `_task_history_scope`와 `BACKUP_HISTORY_VISIBILITY_UNKNOWN` 구현, `checks.py` semantic coverage `partial` 처리 | **부분 해결**: 200건 이후 페이지네이션·조회 기간/노드 범위 미실증 |
| 증거 내 중첩 JSON/인코딩 자격정보 | `evidence.py` 재귀 처리, Base64·URL/PEM/credential 패턴, `reports.py` 이차 출력 처리, 부정 테스트 | **부분 해결**: 임의 인코딩/미지 값 패턴을 완벽 차단한다는 증명 불가 |
| RAID 복구 진행률과 SMART standby | `mdraid_state.py`, `smart_state.py`, `metrics.py`, `health.py` 및 14개 회귀 테스트를 `main` 병합 | **코드 반영**: USB 브리지별 실장비 동일성·전원/SMART 실증 미완료 |
| 인증서·시간 동기화·서비스 | `management_security.py`에 만료·SAN 존재·키 길이·time-sync·core services 신규 | **부분 해결**: 실제 제공 TLS, SAN-접속 호스트 일치, chrony·서비스 runtime 대조 필요 |
| TFA·토큰·신구 방화벽 | `command.py`에서 auth 응답 화이트리스트 투영, `management_security.py`에서 토큰 privsep·기간·TFA 가시성·unit 상태 판단 | **부분 해결**: TFA `enable` 여부를 투영하지 않아 **등록/활성 구분 불가**. nft/legacy 실제 규칙 적용 여부 미확인 |
| PVE 8/9 실기 검증 | `realhost.py`와 `acceptance` CLI, 운영자 확인 절차 작성 | **도구만 구현**: 실제 PVE 8/9 보고서 및 운영자 승인 부재 |

## 재감사 결과 새롭게 중요해진 결손 (근거 포함)

### P0 — 실환경 사실성/정보 보호

1. **실제 PVE 8/9 샘플 수용**: CI는 Ubuntu fixture만 확인한다. `docs/VERIFICATION-PLAN.md`의 각각 한 대 이상 실제 노드에서 API GET/응답, QGA, LXC, SMART SAT/USB 및 코덱스 권한 범위를 검증할 것. 구현이 끝나도 이 실증 없이는 운영 검수 완료 아님.
2. **자격정보가 포함된 에러/비표준 필드에 대한 추가 부정 테스트**: edymol `redaction.py`는 구조·중첩 직렬화 실패 시 자료 제공 자체를 거절하는 설계다. DeepAudit은 일반 로그에 대한 최선 노력 마스킹이므로 실제 운영 데이터의 임의 필드, percent+base64+문자열 조합, 사전 투영 누락을 개인정보 샘플 없이 합성 fixture로 확대. `report.json`·HTML·Markdown·Codex로 나가는 데이터 모두 검사. **현재 정책을 완전 DLP라고 표시하지 않음**.

### P1 — 백업·보안 판단의 정확성

3. **백업 작업 200건 페이지네이션/기간 경계**: 공식 `PVE/API2/Tasks.pm`은 `start`, `limit`, `since`, `until`, `source`, `typefilter`를 제공하며 `Sys.Audit`이 없으면 작업 소유자로 필터링한다. `Pulse/pkg/proxmox/backup_history.go`는 페이지·중복 UPID·노드별 `Complete/Reason`을 별도로 가진다. DeepAudit은 현재 한 번에 200건, 상세 상태·로그 최대 8건. **페이지 상한, 시간 상한, 누락 이유**를 구조화할 필요가 있다.
4. **백업이 존재한다 ≠ 검증됐다 ≠ 복구해 봤다**: `PVE-Backup-Proofing`, `backup-sentinel`, `proxmox/proxmox-backup`에서 **아티팩트·보호/암호화·PBS verify/prune/GC 상태·2차 사본·최근 복구 시연**을 독립적인 필드로 정규화한다. 복구 시연은 별도 승인 시스템의 **결과만 읽기**.
5. **TFA 유효 등록 상태 및 API 토큰 조회 범위**: 별도 공식 참고 `proxmox/pve-access-control/src/PVE/API2/TFA.pm`에서는 `/access/tfa`가 사용자별 `entries`를 반환하며 권한에 따라 필터링된다. 엔트리의 `enable` 필드와 사용자·그룹 범위를 구분하지 않으면 등록된 비활성 TFA까지 포괄해 버릴 수 있다. 토큰 GET은 현재 사용자 또는 `User.Modify` 권한 범위가 필요하여, `Sys.Audit`만으로 전체 토큰 목록을 보장하지 않는다.
6. **공식 인증서 메타데이터 API와 실제 제공 TLS 연결**: 공식 `PVE/API2/Certificates.pm`은 `GET /nodes/{node}/certificates/info`를 제공한다. 현재 DeepAudit은 `openssl x509`로 **저장된 후보 파일**을 읽는다. 별도 검증 가능한 인증서 chain/SAN/만료 정보와 TLS 리스너를 연결하고, 원문 PEM·개인키는 비저장. 외부 접근성은 허가된 독립 probe에서만.
7. **방화벽 런타임 규칙과 USB/RAID 실측**: `systemctl is-enabled`는 실행/패킷 필터 적용 증명이 아니다. PVE 8 legacy/9 nft를 분리하고 읽기 전용 상태만 얻는다. USB-SATA 외장 케이스에서는 UASP 드라이버, SAT SMART 반환 코드, 식별자 충돌, RAID 진행 중 USB reset을 실제로 상호대조한다.
8. **호스트 자체 설정 백업**: `proxsave`의 VM과 별개인 호스트 설정 백업에 대해 **존재/최신성/외부 사본/암호화/복구 계획**만 수동 또는 검증된 읽기 전용 메타데이터에서 입력받는다.

### P2 — 가시성·외부 연동

9. 네트워크 브리지/VLAN/게스트 NIC/스토리지 의존성, RRD 또는 OS 카운터의 변화량을 보고서에 정규화한다. 에이전트·Prometheus·SIEM을 기본 스캔에 억지로 통합하지 않는다.
10. `OpenSCAP`, `ComplianceAsCode`, `OSV-Scanner`, `Grype`는 **실행 대신 버전 명시 데이터 전용 어댑터**를 검토한다. SBOM·CVE 중복, 불완전 DB, 플랫폼별 정책 예외를 서로 구분한다.
11. 예약된 감사가 실제 수행되지 않은 상황을 Healthchecks형 `run-missing`으로 별도 감시한다. 외부 알림·네트워크 probe는 기본 비활성.
12. `docs/ARCHITECTURE.md`의 'retention calculation 없음', `docs/ADAPTERS.md`의 'Lynis raw report planned' 등 **실제 구현과 어긋난 문서**를 이번 재감사 PR에서 바로 정정한다.

## 핵심 소스 근거 (원본 링크)

- [PVE Tasks — 작업 조회, Sys.Audit, start/limit/since/until](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm)
- [PVE BackupInfo — 루트 Sys.Audit + 게스트 VM.Audit](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Cluster/BackupInfo.pm)
- [PVE Certificates — GET info](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Certificates.pm)
- [PVE Access Control/TFA — 등록 수단 enable·권한 범위](https://github.com/proxmox/pve-access-control/blob/master/src/PVE/API2/TFA.pm) (53개 외 공식 교차 검증 자료)
- [PVE User API tokens — self/User.Modify 조회](https://github.com/proxmox/pve-access-control/blob/master/src/PVE/API2/User.pm) (53개 외 공식 교차 검증 자료)
- [Pulse backup history — 페이지별 Complete/Reason](https://github.com/rcourtman/Pulse/blob/main/pkg/proxmox/backup_history.go)
- [edymol nested redaction](https://github.com/edymol/proxmox-mcp/blob/master/src/proxmoxmcp/redaction.py)
- [Lazarev RAID](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter/blob/main/src/proxmox_node_exporter/collectors/mdadm.py) · [SMART standby](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter/blob/main/src/proxmox_node_exporter/collectors/smart.py)
- [mlab PVE security](https://github.com/mlab-sh/mlab-proxmox/blob/main/src/checks/exposure.rs)
- [backup-sentinel 복원 주기](https://github.com/wvogel/backup-sentinel/blob/main/app/services/backup_status.py)
- [PVE-Backup-Proofing 백업 자료](https://github.com/Breadth-Security/PVE-Backup-Proofing/blob/main/internal/pve/backups.go)
- [ProxSave 호스트 백업](https://github.com/tis24dev/proxsave)

## 검증 경계 및 제외

- 참조 저장소 53개 모두 get_repo와 루트 트리로 실재 확인, 내용은 README 및 관련 핵심 모듈 샘플 독해. 파일 수를 근거로 소스 전체를 행 단위로 다 읽었다는 표현 금지.
- 테스트 통과는 fixture 성공이다. 외부 장비에 SSH·API 연결하거나 암호를 전달해 검사하지 않았고 복원·스냅샷·scrub·SMART self-test도 수행하지 않았다.
- 참고 코드의 설치, 직접 복사, 라이선스 양도, 제3자 패키지 자동 실행은 하지 않았다. 후속 종속성 채택 시 라이선스·보안 검토 별도 필요.
- 결론: **추가 보완 불필요 상태가 아님**. 다음 구현 순서는 실제 환경 재현성/증거 누출 방어 → task pagination/TFA 상태 → PBS/복구 메타데이터 → 관리 TLS/방화벽 실효성 → P2 확장으로 제안한다.
