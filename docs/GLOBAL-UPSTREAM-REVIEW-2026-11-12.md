# PVE DeepAudit — 53개 참고 저장소 전역 기능 재감사 (2026-11-12)

## 감사 목적과 정직한 검증 범위

- 대상: 개인용 비공개 PVE DeepAudit, 단일 Proxmox 호스트, VM/LXC 혼합, 외장 USB/SATA/RAID 고려.
- 기준: main bf46e94b1372b69ab253d2161a628530326c9a1e (v0.4.8). 미병합 feat/upstream-lazarev-v049 SHA d435d0ebea8af8989502de076b47285cc5782673.
- 검증: main GitHub Actions Python 3.11/3.13 성공, 206 유닛 테스트. 개발 브랜치 220개 테스트 성공. 두 결과 모두 실제 Proxmox 기기 검증 아님.
- 모든 53개 GitHub 저장소의 recursive tree를 재조회해 파일 수와 모듈 구성을 살펴봤다. 주요 원본 모듈/테스트/실제 JSON fixture를 선별하여 재독했고, DeepAudit의 63개 추적 파일 목록 및 수집, 검사, 증거, 이력, 보고서 코드를 확인했다.
- **이 보고서는 53개 저장소의 모든 소스 코드 행과 모든 dependency 실행을 검증했다는 의미가 아니다.** 특히 ComplianceAsCode, Codex, Pulse, Trivy, Wazuh 등 거대 저장소는 전체 트리 분류와 핵심 구현 표본 비교만 했다. 행 단위 전수 보안검토로 오해하지 않는다.
- 상태 표기는 **부분**(필요한 구현 개념 일부 실제 채택), **설계만**(원칙/절차 참고, 전용 기능 미구현), **미반영**, **의도적 제외**, **브랜치**(아직 main 아님). 어떠한 참조 저장소도 기능 전체를 가져온 것은 아니다.
- 오직 GET/고정 읽기 전용 명령을 허용한다. 다른 저장소의 자동 복구, 삭제, API PUT/POST, Docker socket, writable agent, 원격 관리 대시보드 도입을 이 보고서가 승인하는 것은 아니다.
- 라이선스 비교는 사용자 요청에 따라 이번 기능 감사에서 제외한다. 실제 제3자 배포나 타 코드 직접 복사가 발생할 때는 별도 검토가 필요하다.

## 저장소별 기능 적용 감사표 (총 53개)

| 유형 | 저장소 (트리 파일 수) | 판정 | DeepAudit 연결 | 남은 기능 또는 의도적 범위 |
| --- | --- | --- | --- | --- |
| PVE 진단 | [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag) (122) | **부분** | backup.py, health.py, checks.py | MFA/권한 상세, CVE, 재부팅 필요, 전체 규칙 매핑 및 실기 검증 |
| PVE 진단 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report) (160) | **부분** | capacity.py, history.py, reports.py | RRD 히스토리, 게스트별 비용/여유용량 예측, 네트워크 구성 상세 |
| PVE 진단 | [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox) (83) | **부분** | backup.py, security_extensions.py, health.py | 인증서 SAN/만료/키 길이, 시각 동기화, 외부 IP, 서비스 필수성 |
| PVE 진단 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard) (123) | **부분** | security_extensions.py, health.py | TFA/API 토큰 메타데이터, nftables 기반 방화벽, 범위별 ACL 점검 |
| PVE 진단 | [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health) (3) | **부분** | pressure.py, guest_checks, cli.py | Ceph/HA/OVS 선택적 검사, PSI 장기 추세, 하드웨어 실제 대조 |
| MCP/게이트 | [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp) (19) | **부분** | command.py, collect.py | GET 성공이어도 응답 내부 오류/권한 필터가 있을 수 있음 |
| MCP/게이트 | [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp) (25) | **부분** | docker_inventory.py, evidence.py | 중첩 문자열 JSON, 민감 키의 출력전 투영, Compose 검사는 미지원 |
| MCP/게이트 | [akmalovaa/proxmox-mcp](https://github.com/akmalovaa/proxmox-mcp) (47) | **설계만** | command.py, SECURITY.md | 쓰기 권한 단계는 대상 외; READ-only 툴 인증·정책 누락에 대한 부정 테스트 |
| MCP/게이트 | [RekklesNA/ProxmoxMCP-Plus](https://github.com/RekklesNA/ProxmoxMCP-Plus) (274) | **설계만** | command.py, ai.py | QGA 제한된 파일시스템/서비스 심화 읽기, 명령별 ACL 및 거절 사유 |
| MCP/게이트 | [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp) (63) | **부분** | backup.py, collect.py | 백업 루트 원인 진단, ZFS 잔류 스냅샷, 게스트 내부 검증 |
| MCP/게이트 | [lidless-labs/proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) (225) | **설계만** | command.py, evidence.py | JSON 중첩/문자열 비밀 제거, 오류 레코드의 비밀 유출 방지 |
| MCP/게이트 | [NANDI-Services/proxmox-mcp](https://github.com/NANDI-Services/proxmox-mcp) (172) | **의도적 제외** | read-only CLI (MCP 미설치) | 원격 관리와 승인/쓰기 명령은 대상 밖; 감사 기록 체계만 참고 |
| MCP/게이트 | [Bldg-7/proxmox-mcp](https://github.com/Bldg-7/proxmox-mcp) (282) | **설계만** | command.py | 선택적 진단 도구 권한 tier는 있으나 일반 관리 MCP는 제외 |
| MCP/게이트 | [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) (85) | **부분** | collect.py, smart_checks | PVE 공식 디스크 GET, 네트워크/SDN/HA/스토리지 진단 세분화 |
| 에이전트 스킬 | [Sunwood-ai-labs/proxmox-skill](https://github.com/Sunwood-ai-labs/proxmox-skill) (29) | **설계만** | skills/proxmox-audit/SKILL.md | 제어·프로비저닝 스킬은 의도적으로 제외; 증거 기반 절차만 사용 |
| 에이전트 스킬 | [kevwillow/proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill) (26) | **설계만** | skills/proxmox-audit/SKILL.md | 읽기·쓰기 분리, 실패 복구 runbook 및 PVE 9 호환 검증 |
| 에이전트 스킬 | [eddygk/proxmox-ops](https://github.com/eddygk/proxmox-ops) (4) | **설계만** | skills/proxmox-audit/SKILL.md | VM/LXC 별도 열거/UPID 검증 지침 정밀화 |
| 에이전트 스킬 | [Enzojol/claude-homelab-skills](https://github.com/Enzojol/claude-homelab-skills) (22) | **설계만** | skills/proxmox-audit/SKILL.md | 검사 전제조건과 종료 승인 게이트; 변경 작업은 미지원 |
| 에이전트 스킬 | [danielrosehill/Proxmox-Mgmt-Plugin](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin) (5) | **설계만** | ai.py, SECURITY.md | 연결 정보 격리·전달 경로는 별도 계정에서 실환경 재검증 |
| 모니터링 | [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter) (139) | **브랜치** | mdraid_state.py, smart_state.py (v0.4.9 미병합) | RAID 진행/SMART standby CI 통과, 9차 후속 PR·병합 필요; ZFS ARC/UPS/GPU 미지원 |
| 모니터링 | [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter) (26) | **부분** | pve_status.py, backup.py | 시계열/RRD, 노드 인증서와 복제 상황, 권한에 따른 작업 누락 |
| 모니터링 | [Techdox/trove](https://github.com/Techdox/trove) (197) | **부분** | docker_inventory.py, reports.py, history.py | restart-policy/Compose, host 서비스 관계/네트워크, 컨테이너 관찰 깊이 |
| 보안/복원 | [CISOfy/lynis](https://github.com/CISOfy/lynis) (133) | **부분** | adapters.py:import_lynis_report | 실제 Lynis 실행하지 않음, 원본 검사 보고서 버전별 교차 검증 |
| 보안/복원 | [HomeSecExplorer/Proxmox-Hardening-Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) (10) | **설계만** | security_extensions.py, SECURITY.md | PVE 8/9 인증서·nftables·TFA·관리망·로깅 체크리스트와 규칙화 |
| 보안/복원 | [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts) (20) | **부분** | backup.py, health.py | 지속 알림·실행 상태 분리, 특정 백업 누락/중지된 일정 판정 |
| 보안/복원 | [tis24dev/proxsave](https://github.com/tis24dev/proxsave) (1873) | **미반영** | backup.py (VM 백업만; 호스트 설정 백업 미지원) | 호스트 설정 백업 존재/암호화/복구 가능성의 메타데이터 검증 |
| 보안/복원 | [Palleri/Proxmox-restore-test](https://github.com/Palleri/Proxmox-restore-test) (3) | **의도적 제외** | 별도 독립 검증계획만 존재 | qmrestore와 네트워크 격리 등이 상태 변경이므로 기본 엔진에서 제외 |
| SMART/도구 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) (207) | **부분** | metrics.py, health.py, history.py | controller별 smartctl 장치 타입, 고급 NVMe/전력 지표, 내구도 정량화 |
| SMART/도구 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny) (640) | **부분** | metrics.py, history.py, health.py | 장기 SMART 기준선/예측/디스크 탐지, 장치-브리지 중복 식별 실증 |
| SMART/도구 | [proxmoxer/proxmoxer](https://github.com/proxmoxer/proxmoxer) (45) | **의도적 제외** | pvesh 로컬 명령으로 대체 | 별도 원격 인증·네트워크 API 클라이언트는 불필요 |
| SMART/도구 | [prometheus/node_exporter](https://github.com/prometheus/node_exporter) (430) | **미반영** | collect.py 부분 host 지표만 | CPU/디스크 IO/네트워크 카운터, 커널·PSI 장기 추세 |
| SMART/도구 | [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter) (95) | **미반영** | 없음 | 실제 외부 TCP/TLS/HTTP 도달성은 선택적 별도 프로브 필요 |
| 보안/SBOM | [osquery/osquery](https://github.com/osquery/osquery) (2655) | **미반영** | LXC/VM 내부 메타데이터만 | OS 설정/패키지/프로세스 SQL 검사 및 게스트 범위 승인 |
| 보안/SBOM | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) (3450) | **부분** | adapters.py:import_trivy_report | Trivy JSON 오프라인 입력만, 자동 스캔/DB 갱신 없음 |
| 보안/SBOM | [wazuh/wazuh](https://github.com/wazuh/wazuh) (7156) | **의도적 제외** | 없음 | 상주 에이전트·SIEM·액티브 응답은 기본 읽기 전용 범위 밖 |
| 보안/SBOM | [netdata/netdata](https://github.com/netdata/netdata) (6458) | **의도적 제외** | 없음 | 상주 대시보드·알림·시간계열은 별도 운영 제품 영역 |
| 보안/SBOM | [influxdata/telegraf](https://github.com/influxdata/telegraf) (6469) | **의도적 제외** | 없음 | 상주 메트릭 수집기는 운영 아키텍처상 별도 서비스 |
| 보안/SBOM | [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) (2335) | **미반영** | Lynis/Trivy 외부 어댑터만 | XCCDF/OVAL XML 수집 결과의 데이터 전용 파서 미구현 |
| 보안/SBOM | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) (13961) | **미반영** | 없음 | PVE 호환 Debian 베이스라인과 예외 목록 검증 후 정책 매핑 |
| 관측/인벤토리 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) (1275) | **미반영** | 없음 | 일일 검사 미실행/누락 관측, ping 대상 분리 및 장애 알림 |
| 관측/인벤토리 | [ytti/oxidized](https://github.com/ytti/oxidized) (598) | **의도적 제외** | 없음 | 스위치/공유기 구성 백업 및 정적 네트워크 장비 인벤토리의 별도 영역 |
| 보안/SBOM | [google/osv-scanner](https://github.com/google/osv-scanner) (1155) | **미반영** | 없음 | 오프라인 취약 의존성 결과 어댑터, 네트워크 DB 최신성 표시 |
| 보안/SBOM | [anchore/grype](https://github.com/anchore/grype) (1596) | **미반영** | Trivy 외부 어댑터만 | SBOM/CVE 결과 중복 정규화와 신뢰 수준 비교 |
| 관측/인벤토리 | [netbox-community/netbox](https://github.com/netbox-community/netbox) (2316) | **의도적 제외** | topology.py 국소 장치 그래프만 | 네트워크 자산 CMDB/물리 포트/관리망 의존 관계는 별도 영역 |
| 테스트 | [pytest-dev/pytest-testinfra](https://github.com/pytest-dev/pytest-testinfra) (85) | **설계만** | tests/ unittest CI | 실제 PVE 격리 호스트에 대한 읽기 전용 보안·상태 자동 검증 |
| 백업/공식 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse) (9824) | **부분** | backup.py, collect.py | 작업 목록 GET의 Sys.Audit 권한 보장, 장기 태스크 페이지네이션 |
| 백업/공식 | [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing) (251) | **부분** | backup.py | PBS 검증 상태/보호·암호화 메타데이터, 복원 시연의 독립성 |
| 백업/공식 | [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel) (211) | **부분** | backup.py | 복원 테스트 완료일/결과/주기, 2차 복제 사본 상태 |
| 백업/공식 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager) (619) | **부분** | collect.py, command.py, backup.py, pve_status.py | 백업 작업 Sys.Audit 범위, 인증서 GET, 노드 필수 서비스·시간 |
| 백업/공식 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server) (560) | **부분** | collect.py QGA, VM snapshot | 게스트 내부 파일/서비스 범위, 버전별 API schema 회귀 |
| 백업/공식 | [proxmox/pve-container](https://github.com/proxmox/pve-container) (527) | **부분** | collect.py LXC snapshot, opt-in pct exec | 비실행 LXC 한계/게스트 사용량, 실제 권한/명령형태 검증 |
| 백업/공식 | [openai/codex](https://github.com/openai/codex) (10253) | **부분** | ai.py, skills/proxmox-audit/SKILL.md | 비root OAuth CLI 실제 로그인·버전별 플래그 실증 |
| 백업/공식 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup) (773) | **미반영** | backup.py 외부 PBS 검증정보 없음 | PBS datastore verification/prune/GC 작업·복원성 증거는 서버 읽기 권한 필요 |

## 중요 결손 — 우선순위별 기능 개발/검증 백로그

### P0: 사실 오판 또는 데이터 노출 방지

1. **백업 작업 이력 조회 권한과 범위 판정**. 공식 PVE/API2/Tasks.pm은 노드의 Sys.Audit 없이 본인 소유 작업만 나올 수 있다고 명시한다. 현재 backup.py는 볼륨/게스트 권한을 일부 검증하지만 task-list의 *전역 가시성*은 별도 증명하지 않는다. 작업이 없는 것과 못 보는 것은 분리해야 한다. 조회 시도 성공만으로 보장할 수 없다.
2. **증거 생성 이전 비밀정보 투영 및 중첩 직렬화/예외 실패 시 차단**. evidence.py는 키 기반/문장 기반 redaction을 수행한다. 미지의 credential 필드, 다중 인코딩·JSON-in-string·예외 로깅은 탈출 여부가 완전 입증되지 않았다. edymol redaction.py의 payload-kind 방식, docker.py의 pre-transport projection, 구조/재귀 제한 및 실패 시 거절을 모델로 채택할 가치가 있다.
3. **실장비 PVE8/9 통합**. pvesh permission/result shape, GET /cluster/backup-info/not-backed-up의 Sys.Audit(/), 인증서 GET /nodes/{node}/certificates/info, backup task source=all, QGA/LXC snapshot 결과와 권한을 실제 단일 노드에서 확인. 루트 실행 시 읽기 전용이라도 장치 절전/로그 부작용은 가능하다.
4. **USB/SAT SMART + mdraid 정확성**. v0.4.9 브랜치의 kernel mdstat 배열/진행률, SMART JSON standby/open-failed 구분을 정확한 PR-head 검증 후 merge해야 한다. 사용자의 USB 외장 스토리지에서는 브리지의 실제 uasp/usb-storage 드라이버와 SMART ID 동일성을 교차 검사.

### P1: 시스템 운영 위험 발견율 향상

5. **PVE API 인증서/시간/관리 서비스**: mlab-sh checks/exposure.rs의 SAN, 만료, TLS 공개키 길이, NTP 상태, pveproxy/pvestatd 필수 서비스, DNS의 loopback, 공인 대역/내부 대역 구분. 인증서 정보의 불필요한 PEM 저장을 피하고 권한 차이 명시.
6. **백업 실효성/복구 준비도**: PBS verification/GC/prune 결과, 미검증 백업, 복구 점검의 마지막 성공일. 별도 검증 절차가 필요하며 현재의 단발 스캔으로 실제 restore 성공을 주장하면 안 됨. 수동 메타데이터 입력 또는 PBS GET 스코프가 대안.
7. **PVE 9 방화벽과 사용자/인증 제어**: nft 기반 proxmox-firewall, legacy pve-firewall, 실제 OS nft ruleset 구분. TFA/API token 메타데이터는 민감정보 최소화 투영 후 검증.
8. **스토리지 성능**: ZFS scrub/resilver/ARC, LVM-thin data/metadata, md RAID degraded/복구 진행, USB reset/CRC 증가, PVE backup target free capacity를 서로 다른 위험으로 유지.
9. **독립 검증/테스트 하네스**: pytest-testinfra 같은 실제 호스트 상태 검증을 추가하되 운영 중 쓰기·복구를 자동으로 수행하지 않음. CI fixture와 PVE 호스트 검증 결과를 분리한다.

### P2: 편의성/외부 운영

10. 호스트 네트워크 인터페이스/주소, 정적 VLAN·브리지·게스트 NIC의 관계 모델과 설정 오류 진단.
11. 오프라인 OpenSCAP/XCCDF, Grype/OSV, Trivy JSON 등 검증된 외부 보고서 정규화.
12. 장기 모니터링 부재 감지(healthchecks), 변동량(PSI/IO), 인증된 원격 프로브. 외부 서비스/알림은 기본 스캔에서 분리하고 opt-in.
13. 테스트 스킬과 문서 drift 정리. ARCHITECTURE.md가 아직 백업 보존 정책 미구현이라고 기술하고 ADAPTERS.md는 Lynis가 계획 상태라고 기술하지만, 현재 main에서 해당 기능이 일부 구현되어 있다. 버전별 상태/검증 목록을 갱신.

## 의도적 제외 기준

- VM/LXC 생성·시작·중지·마이그레이션·복원, 자동 스냅샷 및 실제 백업 복원 드릴. 별도 승인된 독립 작업에서만.
- 무제한 SSH/shell, Docker socket, 설치한 MCP 원격 관리자와 임의의 API write. DeepAudit 고정 읽기 명령 정책을 유지.
- 사설 VM 전체 내부 보안 감사, 자동 취약점 DB 갱신, 상주 SIEM/Prometheus/Grafana/Netdata는 제품 역할이 다름.
- 다중 노드 Ceph/HA/SDN의 공격적인 자동 복구는 단일 노드 홈랩의 1차 목표가 아님.

## 직접 대조한 핵심 원본 경로

- [PVE API Task permission](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm): Sys.Audit 또는 작업 소유자 범위.
- [PVE Native backup scope](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Cluster/BackupInfo.pm): /cluster/backup-info/not-backed-up GET, Sys.Audit 루트 필요.
- [PVE certificate info](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Certificates.pm): /nodes/{node}/certificates/info GET.
- [mlab-sh exposure](https://github.com/mlab-sh/mlab-proxmox/blob/main/src/checks/exposure.rs): 인증서·시각·관리망·서비스 검사.
- [edymol redaction](https://github.com/edymol/proxmox-mcp/blob/master/src/proxmoxmcp/redaction.py): 구조화 페이로드 비밀정보 처리.
- [edymol Docker projection](https://github.com/edymol/proxmox-mcp/blob/master/src/proxmoxmcp/tools/docker.py): 민감정보 선제 제외.
- [Lazarev mdadm collector](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter/blob/main/src/proxmox_node_exporter/collectors/mdadm.py): RAID 상태/진행률.
- [Lazarev smart collector](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter/blob/main/src/proxmox_node_exporter/collectors/smart.py): SMART standby/open-failure.
- [Proxsave backup health](https://github.com/tis24dev/proxsave/blob/main/cmd/proxsave/backup_healthcheck.go).
- [Pulse task history visibility](https://github.com/rcourtman/Pulse/blob/main/pkg/proxmox/backup_history.go).
- [Proxmox Backup Proofing backups](https://github.com/Breadth-Security/PVE-Backup-Proofing/blob/main/internal/pve/backups.go).
- [backup-sentinel backup cadence](https://github.com/wvogel/backup-sentinel/blob/main/app/services/backup_status.py).

## 검증·반영 마일스톤

- PR #13–#21: v0.4.0–v0.4.8 기능별 병합, CI 성공, main 현재 206 tests.
- branch feat/upstream-lazarev-v049: 14 신규 mdadm/SMART 테스트 포함 220 tests, CI 성공. 아직 main 미병합이므로 status=branch.
- 새 기능을 실제 반영했다고 판정하려면: 정확한 브랜치 HEAD의 3.11/3.13 테스트 및 mock scan/verify, main merge 후 CI, 실제 장비의 읽기 전용 검증 로그, 증거/권한/부분 결과의 부정 케이스를 각각 남겨야 한다.
- **전역 최종 무결성 결론: 부분 반영 중심이며 P0/P1 미해결 항목이 존재한다. 따라서 '추가 보완할 사항 없음' 단계에 도달하지 않았다.**
