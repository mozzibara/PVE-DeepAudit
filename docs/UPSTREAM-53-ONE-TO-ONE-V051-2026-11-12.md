# PVE DeepAudit v0.5.1: 53개 참고 저장소 1:1 소스 대조 재감사

- 실시일: **2026-11-12 (Asia/Seoul)**
- 비교 기준 DeepAudit: `main@23f35ec5ffb59eee9ddde1b7662ad163d3e9c559` (PR #26 통과). 수정은 PR #27 `audit/v051-upstream-53-20261112`에서 수행.
- 이전 53개 저장소 기준: [v0.5.0 트리 스냅샷](UPSTREAM-53-TREES-V050.json). 이번 새 스냅샷: [53개 1:1 machine-readable matrix](UPSTREAM-53-ONE-TO-ONE-V051.json).
- **감사 방법:** 53/53 기본 브랜치 **재귀 Git tree** 전체 경로 조회(모든 응답 `truncated=false`), 53/53 README·SKILL·핵심 실행 스크립트 등 주요 파일 직접 조회, 차이가 중요한 곳은 원본 구현 소스(Tasks.pm, Certificates.pm, QGA, PBS verify/GC/prune, Pulse backup_history.go, cv4pve Node/Network, redaction.py, docker.py, proxguard auth/storage, mlab backup.rs, Lazarev mdadm.py, Codex exec cli.rs)를 추가 대조. DeepAudit 현재 native code와 각 기능의 입력/권한/구현/출력/테스트 상태를 비교.
- **범위 경계:** 각 저장소에서 *참고하기로 선택된 기능*의 1:1 비교이며 업스트림 전체 라이브러리·수천 개 소스의 전 행 감사를 뜻하지 않는다. 동일 SHA는 전체 재귀 파일 트리의 동등성을 뜻할 뿐 배포 버전·실 PVE 동작·업스트림 CVE 부재를 인증하지 않는다. README로만 확인한 기능은 별도 파일 실행까지 검증하지 않았다.
- **유형:** 부분 반영은 독립 구현·안전한 축약 관찰을 뜻하며 기능 전체 동등이 아님. 설계 참고는 기능 실행 코드 없이 구조/정책 또는 외부 비신뢰 증거만 적용. 미구현은 해당 핵심 기능이 존재하지 않음. 의도적 제외는 기본 read-only/최소권한과 충돌하거나 별도 전문 시스템인 경우.

## 재귀 소스 트리 인벤토리

| 검증 지표 | 결과 |
|---|---:|
| 기본 브랜치 전체 재귀 트리 응답 | 53/53 |
| 응답 절단(`truncated=true`) | 0 |
| 원본 저장소 전체 파일 경로 수 | 86,259 |
| 전체 디렉터리 경로 수 | 20,671 |

**중요:** 전체 파일 경로·객체 SHA 인벤토리는 확인했으나 위 모든 파일의 *본문*을 한 줄씩 독해하거나 실행한 것은 아니다. 본문 분석은 각 53개 저장소의 주요 파일과 기능상 중요한 구현 파일에 집중했다. 파일 수는 대규모 네트워크·보안·클라우드 제품의 전체 코드 경로를 포함하며 DeepAudit으로 모든 기능을 이식해야 한다는 의미도 아니다.

## 결과 요약

| 분류 | 건수 | 해석 |
|---|---:|---|
| 부분 반영 | 25 | 구현 코드는 있으나 업스트림 전체 기능은 동등하지 않음 |
| 설계 참고 | 12 | 보안·운영 원칙/비신뢰 메타데이터만 반영 |
| 미구현 | 8 | 선택한 참고 기능에 native 구현 없음 |
| 의도적 제외 | 8 | 파괴적 제어·상주 서비스·타 제품 등 명시적 제외 |
| **전체** | **53** | 완전한 업스트림 복제/검증 0개 |

### 변경된 상류 트리

- `osquery/osquery`: `27d1ee08e2c8` → `2d52c0cc1eb5` (미구현)
- `google/osv-scanner`: `df2703f95525` → `80fe50567a5d` (미구현)
- `rcourtman/Pulse`: `d2a5e6b1fcf8` → `5697a003dd7d` (부분 반영)
- `openai/codex`: `5c3ff1dabf64` → `88c58562580a` (부분 반영)

디렉터리 단계로 추적한 변경 범위: **osquery**는 `libraries/third_party_libraries_manifest.json`, **OSV-Scanner**는 `docs/github-action.md`·`docs/output.md` 중심이며 코드 수집기 변경은 이 조사에서 확인하지 못했다. **Pulse**는 `cmd/`·`docs/`·`internal/hostagent/` 트리가 변경되었지만 1:1 대조 대상 `pkg/proxmox/backup_history.go`가 속한 `pkg/` 트리는 동일했다. **Codex**는 `codex-rs` 구현 트리(로그인·코어 등)에 변경이 있으며 현재 CLI에는 `--ignore-rules`가 존재한다. 이 기록은 확인된 하위 트리 범위에 한정된다. 움직이는 기본 브랜치의 여러 순간을 완전한 단일 트랜잭션으로 스냅샷했다고 주장하지 않는다.

## 모든 저장소의 1:1 결과 (53/53)


### PVE 진단·재고 — PVE

#### 01. [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/Corsinvest/cv4pve-diag/blob/master/README.md) — 170+ PVE cluster-wide diagnostics including backups, kernel/reboot, HA, orphan storage, compliance.

**DeepAudit 대응:** `backup.py`, `health.py`, `checks.py`.

**1:1 차이 및 판정:** 전수 규칙·kernel pending reboot·고아 이미지·HA/Ceph·컴플라이언스 매핑 없음; 단일 노드에서 효과 있는 정적 감지부터 적용.

**우선순위·후속 결정:** P2 — 누락 규칙은 수집 근거가 확보된 경우에만 추가. `root-tree=1a14d80a15cf`.

#### 02. [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report) — 부분 반영

**원본 코드·행동:** [`src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs`](https://github.com/Corsinvest/cv4pve-report/blob/master/src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs) — NIC/bridge/bond/VLAN/OVS/guest attachment, Excel/SVG, RRD and full PVE inventory.

**DeepAudit 대응:** `topology.py`, `capacity.py`, `reports.py`.

**1:1 차이 및 판정:** 브리지-본딩-게스트 NIC의 종단 연결, VLAN/SDN 및 RRD 장기 추세/Excel/SVG 출력 없음.

**우선순위·후속 결정:** P1 — 기존 GET만으로 확인되는 network adjacency를 비밀정보 최소화하여 정규화. `root-tree=d2c1d51e83ce`.

#### 03. [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox) — 부분 반영

**원본 코드·행동:** [`src/checks/backup.rs`](https://github.com/mlab-sh/mlab-proxmox/blob/main/src/checks/backup.rs) — 수동 변경 없는 보안 감사; 백업 보존·검증·저장소 위험·권한/서비스/네트워크.

**DeepAudit 대응:** `backup.py`, `management_security.py`, `security_extensions.py`.

**1:1 차이 및 판정:** 백업 snapshot verification·권한별 필드·TLS 원격 체인·노드 API 스키마 실증 일부 없음.

**우선순위·후속 결정:** P1 — PVE 8/9 실제 자료와 원본 규칙의 판정 조건 대조. `root-tree=35a6b699c4c7`.

#### 04. [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard) — 부분 반영

**원본 코드·행동:** [`src/rules/auth.ts`](https://github.com/lidless-labs/proxguard/blob/main/src/rules/auth.ts) — user.cfg 기반 root-token·TFA·Admin-role 및 firewall/storage 위험 판정.

**DeepAudit 대응:** `command.py`, `management_security.py`, `security_extensions.py`.

**1:1 차이 및 판정:** 활성 TFA 총계만 부분 제공, root 계정 토큰 존재와 사용자별 정책 귀속·NFS/CIFS 심화 불가; 자동 조치 제외.

**우선순위·후속 결정:** P1 — 사용자 ID를 마스킹한 집계만 허용; 완전한 MFA 충족률은 주장 금지. `root-tree=e3efbee32860`.

#### 05. [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health) — 부분 반영

**원본 코드·행동:** [`check_pve_health.sh`](https://github.com/ascii42/check_pve_health/blob/main/check_pve_health.sh) — PVE API 서비스·Guest agent·CPU/PSI/vCPU·storage/backup/HA/Ceph 임계치.

**DeepAudit 대응:** `pressure.py`, `pve_status.py`, `health.py`.

**1:1 차이 및 판정:** 일회성 수집이라 누적 네트워크 I/O, replication·HA·Ceph와 다중 노드 비교 없음.

**우선순위·후속 결정:** P2 — 시계열 단위 및 범위 확인 후 분리된 optional 분석 도입. `root-tree=03901fafc24f`.


### MCP 권한·제어 — MCP

#### 06. [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/3kirt/proxmox-mcp/blob/main/README.md) — Rust MCP의 최소 권한·GET-only API와 읽기 전용 PVEAuditor 토큰.

**DeepAudit 대응:** `command.py`, `SECURITY.md`.

**1:1 차이 및 판정:** 동일 MCP 프로토콜/원격 토큰 제어 평면은 미구현; DeepAudit은 로컬 pvesh 고정 allowlist.

**우선순위·후속 결정:** P2 — MCP write 도구 이식 금지; API 에러 응답 형태 검증. `root-tree=90c762d44a34`.

#### 07. [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp) — 부분 반영

**원본 코드·행동:** [`src/proxmoxmcp/redaction.py`](https://github.com/edymol/proxmox-mcp/blob/master/src/proxmoxmcp/redaction.py) — 타입 기반 완전 거부형 비밀정보 경계·Docker 메타데이터 최소 투영.

**DeepAudit 대응:** `evidence.py`, `docker_inventory.py`, `ai.py`.

**1:1 차이 및 판정:** 알 수 없는 비밀 인코딩의 완전 차단 불가능; Compose·inspect 건강 상태·정교한 unavailable reason 없음.

**우선순위·후속 결정:** P1 — 알려진 출력 타입은 사전 투영하고, 모르는 JSON은 unknown/fail closed. `root-tree=8d5cba0d4498`.

#### 08. [akmalovaa/proxmox-mcp](https://github.com/akmalovaa/proxmox-mcp) — 설계 참고

**원본 코드·행동:** [`README.md`](https://github.com/akmalovaa/proxmox-mcp/blob/main/README.md) — 50-tool MCP, 위험 등급별 실행권한 및 위험 작업 게이트.

**DeepAudit 대응:** `command.py`, `SECURITY.md`.

**1:1 차이 및 판정:** MCP 위험등급 계층 및 guest lifecycle 도구 없음; 로컬 감사에는 원격 운영 권한 불필요.

**우선순위·후속 결정:** 제외 — 원격 write tier 도입하지 않음. `root-tree=ff252d4d82d1`.

#### 09. [RekklesNA/ProxmoxMCP-Plus](https://github.com/RekklesNA/ProxmoxMCP-Plus) — 설계 참고

**원본 코드·행동:** [`README.md`](https://github.com/RekklesNA/ProxmoxMCP-Plus/blob/main/README.md) — MCP/OpenAPI 제어 평면과 guest command·persistent task jobs·approval.

**DeepAudit 대응:** `ai.py`, `command.py`.

**1:1 차이 및 판정:** 장기 실행 작업 생성, QGA exec, VM lifecycle 조작 제외.

**우선순위·후속 결정:** 제외 — 원래 수정 가능한 워크플로를 분석기 내 포함 금지. `root-tree=c5236e28f558`.

#### 10. [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp) — 부분 반영

**원본 코드·행동:** [`proxmox_mcp.py`](https://github.com/ahmetem/homelab-proxmox-mcp/blob/main/proxmox_mcp.py) — 토큰 기반 MCP의 호스트 SMART/ZFS/backup, VM/LXC CRUD 및 작업 완료 대기.

**DeepAudit 대응:** `collect.py`, `backup.py`, `health.py`.

**1:1 차이 및 판정:** PBS·고급 ZFS 상태 및 원격 API 토큰 보호 없는 직접 호스트 관찰 일부만 반영.

**우선순위·후속 결정:** P2 — GET 관측과 실행/복원/대기 workflow 명확히 구분. `root-tree=75cb70b97de4`.

#### 11. [lidless-labs/proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) — 설계 참고

**원본 코드·행동:** [`README.md`](https://github.com/lidless-labs/proxmox-mcp/blob/master/README.md) — AI 도구 96종의 읽기/수정/파괴 작업 권한 스코프.

**DeepAudit 대응:** `command.py`, `SECURITY.md`.

**1:1 차이 및 판정:** 읽기 외 프로세스/게스트 파일/작업 실행 API 제외.

**우선순위·후속 결정:** 제외 — 최소 권한 설계만 채택. `root-tree=d4528888f929`.

#### 12. [NANDI-Services/proxmox-mcp](https://github.com/NANDI-Services/proxmox-mcp) — 의도적 제외

**원본 코드·행동:** [`README.md`](https://github.com/NANDI-Services/proxmox-mcp/blob/main/README.md) — 140+ MCP tools, SSH/guest execution, remote writes, read-execute/full 권한.

**DeepAudit 대응:** `SECURITY.md`, `command.py`.

**1:1 차이 및 판정:** 임의 SSH·제어 도구를 사용하면 독립 read-only 경계 위반.

**우선순위·후속 결정:** 제외 — 전체 통합 금지. `root-tree=2ab28dfa893e`.

#### 13. [Bldg-7/proxmox-mcp](https://github.com/Bldg-7/proxmox-mcp) — 설계 참고

**원본 코드·행동:** [`README.md`](https://github.com/Bldg-7/proxmox-mcp/blob/main/README.md) — 92 MCP tools, basic/elevated 접근통제, 상태 변경 기능.

**DeepAudit 대응:** `SECURITY.md`, `command.py`.

**1:1 차이 및 판정:** MCP 서버 및 elevated operation tier를 의도적으로 제공하지 않음.

**우선순위·후속 결정:** 제외 — 경계 패턴만 참고. `root-tree=f0a60edc68a8`.

#### 14. [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/ry-ops/proxmox-mcp-server/blob/main/README.md) — 341 API tools, 안전 주석·read-only switch·task wait·SDN/HA.

**DeepAudit 대응:** `collect.py`, `command.py`, `realhost.py`.

**1:1 차이 및 판정:** 허용된 PVE GET 일부만 사용; SDN/HA/task wait·network API 전 범위 제외.

**우선순위·후속 결정:** P2 — 읽기 작업도 결과/권한 가시성 검증 필요. `root-tree=fead98516d20`.


### Skill·운영 절차 — Skill

#### 15. [Sunwood-ai-labs/proxmox-skill](https://github.com/Sunwood-ai-labs/proxmox-skill) — 설계 참고

**원본 코드·행동:** [`SKILL.md`](https://github.com/Sunwood-ai-labs/proxmox-skill/blob/main/SKILL.md) — Proxmox Codex skill 노드·게스트 조회, 생성, 시작, 클론; 로컬 .env 관리.

**DeepAudit 대응:** `skills/proxmox-audit/SKILL.md`, `SECURITY.md`.

**1:1 차이 및 판정:** 프로비저닝·가상머신 시작 등 변경 커맨드 없음.

**우선순위·후속 결정:** 제외 — 읽기 스킬 설명 원칙만 유지. `root-tree=beb81e570f0a`.

#### 16. [kevwillow/proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill) — 설계 참고

**원본 코드·행동:** [`SKILL.md`](https://github.com/kevwillow/proxmox-manager-agent-skill/blob/main/SKILL.md) — 운영 사전 조사, VMID 범위·변경 승인·dead-man rollback.

**DeepAudit 대응:** `skills/proxmox-audit/SKILL.md`, `docs/VERIFICATION-PLAN.md`.

**1:1 차이 및 판정:** 실행 작업 승인·재부팅·스토리지 변경/되돌림 미구현; 실장비 runbook 필요.

**우선순위·후속 결정:** P2 — 운영자 수동 검수 절차만 문서화. `root-tree=ebad4085ff6e`.

#### 17. [eddygk/proxmox-ops](https://github.com/eddygk/proxmox-ops) — 설계 참고

**원본 코드·행동:** [`SKILL.md`](https://github.com/eddygk/proxmox-ops/blob/main/SKILL.md) — Proxmox REST 조회/제어를 정형화한 command classification과 인증 관리.

**DeepAudit 대응:** `docs/ADAPTERS.md`, `command.py`.

**1:1 차이 및 판정:** 변경 REST, guest process execution 및 자동 작업 없음.

**우선순위·후속 결정:** 제외 — 설계 위험 분류만 유지. `root-tree=2bb80ee9e68f`.

#### 18. [Enzojol/claude-homelab-skills](https://github.com/Enzojol/claude-homelab-skills) — 설계 참고

**원본 코드·행동:** [`README.md`](https://github.com/Enzojol/claude-homelab-skills/blob/main/README.md) — 백업 선확인·snapshot-before-write·명령 승인·Tailscale 운영 스킬.

**DeepAudit 대응:** `SECURITY.md`, `docs/VERIFICATION-PLAN.md`.

**1:1 차이 및 판정:** 쓰기 엔진 부재로 destructive workflow guards 미적용.

**우선순위·후속 결정:** 제외 — 수정 실행 대신 검수 상태에 unknown 반환. `root-tree=864f57b0ffcd`.

#### 19. [danielrosehill/Proxmox-Mgmt-Plugin](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin) — 설계 참고

**원본 코드·행동:** [`README.md`](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin/blob/master/README.md) — 접속 설정·비밀 키 경로를 플러그인 코드와 분리.

**DeepAudit 대응:** `SECURITY.md`, `ai.py`.

**1:1 차이 및 판정:** 원격 SSH 플러그인 구성과 자격증명 저장소 미운영.

**우선순위·후속 결정:** P2 — 외부 인증 파일·Codex HOME 분리 운영. `root-tree=b4c23ab9d52a`.


### 모니터링·시계열 — Monitor

#### 20. [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter) — 부분 반영

**원본 코드·행동:** [`src/proxmox_node_exporter/collectors/mdadm.py`](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter/blob/main/src/proxmox_node_exporter/collectors/mdadm.py) — mdadm 실패/스페어/동기화·SMART/UPS/ZFS/CPU 네트워크 exporter.

**DeepAudit 대응:** `mdraid_state.py`, `smart_state.py`, `metrics.py`, `health.py`, `usb_assurance.py`.

**1:1 차이 및 판정:** USB 2-bay 실전 SAT/UASP, UPS/ARC, 시간 기반 md 진행 추적·NIC 카운터 없음.

**우선순위·후속 결정:** P1 — RAID/USB 실기 중단·전원 복구 대조가 최우선. `root-tree=56fbde135c65`.

#### 21. [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter) — 부분 반영

**원본 코드·행동:** [`README.rst`](https://github.com/prometheus-pve/prometheus-pve-exporter/blob/main/README.rst) — PVE exporter 백업/클러스터/스토리지 metrics 및 인증 스코프.

**DeepAudit 대응:** `pve_status.py`, `backup.py`, `capacity.py`.

**1:1 차이 및 판정:** 상주 Prometheus 지표/카디널리티·장기 시계열 없음.

**우선순위·후속 결정:** P2 — 미리 연결된 Prometheus와 비중복 유지. `root-tree=19ac2e2b1c69`.

#### 22. [Techdox/trove](https://github.com/Techdox/trove) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/Techdox/trove/blob/main/README.md) — 읽기 전용 Docker/Compose/Proxmox/Linux 서비스 카탈로그·heartbeat.

**DeepAudit 대응:** `docker_inventory.py`, `history.py`.

**1:1 차이 및 판정:** docker ps 기반 상태만, Compose project·heartbeat·에이전트/컨테이너 건강 판정 없음.

**우선순위·후속 결정:** P2 — 가용성 tri-state 및 중복 컨테이너 이름 판정 보완. `root-tree=00afae3166a8`.


### 보안·정책 — Security

#### 23. [CISOfy/lynis](https://github.com/CISOfy/lynis) — 부분 반영

**원본 코드·행동:** [`README`](https://github.com/CISOfy/lynis/blob/master/README) — Unix 보안 점검 + 반복 warning/suggestion 보고서.

**DeepAudit 대응:** `adapters.py (import_lynis_report)`.

**1:1 차이 및 판정:** Lynis 실행/전체 설정 검사는 하지 않으며 lynis-report.dat 일부만 안전하게 파싱.

**우선순위·후속 결정:** P2 — Lynis 버전별 보고서 예외 fixture 확보. `root-tree=9319416fa072`.

#### 24. [HomeSecExplorer/Proxmox-Hardening-Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) — 설계 참고

**원본 코드·행동:** [`README.md`](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide/blob/main/README.md) — PVE 8/9·PBS 3/4 보안 하드닝·CIS Debian 정책과 DR 점검.

**DeepAudit 대응:** `SECURITY.md`, `management_security.py`, `recovery_assurance.py`.

**1:1 차이 및 판정:** CIS 규칙별 표준 태그와 Debian/PVE 전용 기준 부재; 하드닝 변경은 기본 제외.

**우선순위·후속 결정:** P2 — 선택적 외부 정책 매핑, 읽기 전용만. `root-tree=d630ff29ca5f`.


### 백업·복구 — Backup

#### 25. [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts) — 부분 반영

**원본 코드·행동:** [`backup-health-check.sh`](https://github.com/didimozg/proxmox-maintenance-scripts/blob/main/backup-health-check.sh) — vzdump 성공/실패/경과 시간·노드 필터·Telegram 통지.

**DeepAudit 대응:** `backup.py`, `collect.py`.

**1:1 차이 및 판정:** 노드별 일자/경보 및 Telegram 자동 알림 없음, 90일 상한·5페이지 특성 다름.

**우선순위·후속 결정:** P2 — 기본 스캔에 네트워크 전송 추가하지 않음. `root-tree=37d17e02c64e`.

#### 26. [tis24dev/proxsave](https://github.com/tis24dev/proxsave) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/tis24dev/proxsave/blob/main/README.md) — PVE/PBS 호스트 자체 설정 백업 생성·사본·암호화·복원 계획.

**DeepAudit 대응:** `recovery_assurance.py`, `docs/RECOVERY-ASSURANCE-V051.md`.

**1:1 차이 및 판정:** 실제 호스트 아카이브 생성·파일 해시/복원 실행은 없음; 외부 operator-attested 시각과 상태만 기록.

**우선순위·후속 결정:** P1 — 아카이브/보관 경로의 독립 증거는 별도 승인된 읽기 전용 메타 데이터로. `root-tree=fbdde79cf142`.

#### 27. [Palleri/Proxmox-restore-test](https://github.com/Palleri/Proxmox-restore-test) — 의도적 제외

**원본 코드·행동:** [`restore.sh`](https://github.com/Palleri/Proxmox-restore-test/blob/main/restore.sh) — 임시 VM 복원·부팅·ping 검증 및 이후 제거.

**DeepAudit 대응:** `recovery_assurance.py`.

**1:1 차이 및 판정:** qmrestore/VM 시작·삭제는 상태를 변경; 실제 복구 시험 수행하지 않음.

**우선순위·후속 결정:** 제외 — 별도 승인/격리 서버의 결과만 import. `root-tree=9e339f85b595`.


### SMART·디스크 — SMART

#### 28. [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/prometheus-community/smartctl_exporter/blob/master/README.md) — smartctl JSON 기반 광범위 ATA/NVMe/SCSI 텔레메트리.

**DeepAudit 대응:** `metrics.py`, `smart_state.py`, `health.py`.

**1:1 차이 및 판정:** 일부 속성과 한 시점 상태만, SMART exporter·시계열·SAS controller 전체 미지원.

**우선순위·후속 결정:** P1 — USB bridge 별 원시 exit 상태 실증·unsupported 유형 분리. `root-tree=9ddc80bfea2c`.

#### 29. [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/AnalogJ/scrutiny/blob/master/README.md) — 디스크 독립 ID·SMART 이력·제조사 임계치·건강 추세 Web UI.

**DeepAudit 대응:** `metrics.py`, `history.py`, `usb_assurance.py`.

**1:1 차이 및 판정:** 제조사별 threshold 테이블, 완전 시계열, HDD self-test 가동 및 웹 대시보드 없음.

**우선순위·후속 결정:** P1 — 해시 ID 충돌/USB 재연결/SMART attribute 변화량 정교화. `root-tree=79bf60e4fce5`.


### API 클라이언트 — API

#### 30. [proxmoxer/proxmoxer](https://github.com/proxmoxer/proxmoxer) — 의도적 제외

**원본 코드·행동:** [`README.rst`](https://github.com/proxmoxer/proxmoxer/blob/develop/README.rst) — PVE/PBS HTTPS·SSH/pvesh Python API wrapper.

**DeepAudit 대응:** `command.py`.

**1:1 차이 및 판정:** 원격 프로토콜 클라이언트·인증 세션 직접 제공하지 않음.

**우선순위·후속 결정:** 제외 — 로컬 pvesh 경계 유지; 필요 시 독립 remote client 권한 심사. `root-tree=9b6c4f6b6268`.


### 모니터링·시계열 — Monitor

#### 31. [prometheus/node_exporter](https://github.com/prometheus/node_exporter) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/prometheus/node_exporter/blob/master/README.md) — 상주 Linux 커널/디스크/NIC/systemd 메트릭 수집기.

**DeepAudit 대응:** `pressure.py`, `metrics.py`.

**1:1 차이 및 판정:** 정적 순간값 일부만; diskstats/netdev 변화율과 원시 exporter endpoint 없음.

**우선순위·후속 결정:** P2 — Prometheus 직접 재활용 우선. `root-tree=8b576ba992d5`.

#### 32. [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/prometheus/blackbox_exporter/blob/master/README.md) — 외부 HTTP(S)/TCP/DNS/ICMP/gRPC 실효성 probe.

**DeepAudit 대응:** `tls_probe.py`.

**1:1 차이 및 판정:** localhost TLS 핑거프린트만 존재; 외부 방문자 관점 접근성/CA 신뢰 검증 없음.

**우선순위·후속 결정:** P1 — 허가된 외부 vantage point에서만 opt-in 별도 도구. `root-tree=655fd7785bd2`.


### 보안·정책 — Security

#### 33. [osquery/osquery](https://github.com/osquery/osquery) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/osquery/osquery/blob/master/README.md) — SQL 기반 OS process/package/port/network instrumentation.

**DeepAudit 대응:** `docker_inventory.py`, `security_extensions.py`.

**1:1 차이 및 판정:** osquery SQL·에이전트·게스트 패키지 인벤토리 미구현; 커널/운영체제 표본과 다름.

**우선순위·후속 결정:** P2 — read-only 결과 파일 어댑터만 검토. `root-tree=2d52c0cc1eb5`.

#### 34. [aquasecurity/trivy](https://github.com/aquasecurity/trivy) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/aquasecurity/trivy/blob/main/README.md) — 취약점/설정 오류·컨테이너/파일시스템/SBOM 스캐닝.

**DeepAudit 대응:** `adapters.py (import_trivy_report)`.

**1:1 차이 및 판정:** Trivy 결과 JSON 일부 취약점/오설정만 정규화; DB 시각/제품 manifest/Secrets 인입 제외.

**우선순위·후속 결정:** P2 — 스캐너 결과 출처·DB 시각·CVE 중복 규칙 보강. `root-tree=a2a154d75f57`.

#### 35. [wazuh/wazuh](https://github.com/wazuh/wazuh) — 의도적 제외

**원본 코드·행동:** [`README.md`](https://github.com/wazuh/wazuh/blob/main/README.md) — 상주 보안 에이전트·SIEM·FIM·active response.

**DeepAudit 대응:** `SECURITY.md`.

**1:1 차이 및 판정:** 호스트 상주/SIEM·자동 격리 명령을 포함하지 않음.

**우선순위·후속 결정:** 제외 — 별도 관리형 보안 체계로 유지. `root-tree=c5fe976ec7d8`.


### 모니터링·시계열 — Monitor

#### 36. [netdata/netdata](https://github.com/netdata/netdata) — 의도적 제외

**원본 코드·행동:** [`README.md`](https://github.com/netdata/netdata/blob/master/README.md) — 초 단위 상주 모니터링/대시보드/알림 에이전트.

**DeepAudit 대응:** `reports.py`.

**1:1 차이 및 판정:** 일회성 audit report는 상주 모니터가 아님.

**우선순위·후속 결정:** 제외 — 기존 Grafana/Prometheus와 역할 분리. `root-tree=4dcfa4c9302b`.

#### 37. [influxdata/telegraf](https://github.com/influxdata/telegraf) — 의도적 제외

**원본 코드·행동:** [`README.md`](https://github.com/influxdata/telegraf/blob/master/README.md) — 다중 입력·출력 플러그인 기반 시계열 수집 파이프라인.

**DeepAudit 대응:** `reports.py`.

**1:1 차이 및 판정:** 상주 Telegraf·플러그인 실행·외부 스토리지 전송 없음.

**우선순위·후속 결정:** 제외 — 사용자 운영 모니터링과 중복 도입 금지. `root-tree=ce33063e11d7`.


### 보안·정책 — Security

#### 38. [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/OpenSCAP/openscap/blob/main/README.md) — XCCDF·OVAL·SCAP 정책 문서 유효성 검사와 보안 평가.

**DeepAudit 대응:** `adapters.py`.

**1:1 차이 및 판정:** SCAP XML 결과 파서·CPE 대응·rule provenance가 아직 없음.

**우선순위·후속 결정:** P2 — 오프라인 XCCDF/ARF versioned data-only adapter 고려. `root-tree=98a7a7b6b818`.

#### 39. [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/ComplianceAsCode/content/blob/master/README.md) — CIS/규정 정책 콘텐츠·XCCDF·Ansible·Bash remediation 생성.

**DeepAudit 대응:** `docs/VERIFICATION-PLAN.md`.

**1:1 차이 및 판정:** Debian/PVE 검증된 프로파일과 예외 처리 정책 없음; 실행 스크립트 금지.

**우선순위·후속 결정:** P2 — PVE/Debian 지원 컨트롤 분리·부적합 rule skip. `root-tree=e9fe3aaac493`.


### 모니터링·시계열 — Monitor

#### 40. [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/healthchecks/healthchecks/blob/master/README.md) — cron 작업의 시작·완료·실행 누락 ping 모니터.

**DeepAudit 대응:** `history.py`.

**1:1 차이 및 판정:** 예약된 스캔 미실행/run-missing·heartbeat 알림 기능 없음.

**우선순위·후속 결정:** P2 — 외부 스케줄러 기록의 무변경 증거로만 판정. `root-tree=255075ce65ee`.


### 네트워크·CMDB — Network

#### 41. [ytti/oxidized](https://github.com/ytti/oxidized) — 의도적 제외

**원본 코드·행동:** [`README.md`](https://github.com/ytti/oxidized/blob/master/README.md) — 스위치/라우터 설정 자동 수집 및 버전 기록.

**DeepAudit 대응:** `topology.py`.

**1:1 차이 및 판정:** Proxmox 로컬 그래프 ≠ 네트워크 장비 SSH config backup.

**우선순위·후속 결정:** 제외 — 네트워크 구성 백업 시스템으로 분리. `root-tree=0752afef8f3c`.


### 보안·정책 — Security

#### 42. [google/osv-scanner](https://github.com/google/osv-scanner) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/google/osv-scanner/blob/main/README.md) — OSV lockfile/SBOM/OS 취약점 및 호출 경로 분석.

**DeepAudit 대응:** `adapters.py`.

**1:1 차이 및 판정:** OSV JSON·DB metadata 어댑터 없음; 최신 docs 수정만 확인.

**우선순위·후속 결정:** P2 — Trivy 결과와 중복/출처 분리 규격 우선. `root-tree=80fe50567a5d`.

#### 43. [anchore/grype](https://github.com/anchore/grype) — 미구현

**원본 코드·행동:** [`README.md`](https://github.com/anchore/grype/blob/main/README.md) — Grype SBOM/컨테이너 vulnerability·EPSS/KEV risk scoring.

**DeepAudit 대응:** `adapters.py`.

**1:1 차이 및 판정:** Grype JSON·SBOM 검증/KEV/EPSS 타임스탬프 처리 부재.

**우선순위·후속 결정:** P2 — 읽기 전용 버전 고정 JSON 어댑터. `root-tree=cd1f23eb50df`.


### 네트워크·CMDB — Network

#### 44. [netbox-community/netbox](https://github.com/netbox-community/netbox) — 의도적 제외

**원본 코드·행동:** [`README.md`](https://github.com/netbox-community/netbox/blob/main/README.md) — VLAN/IP/포트·회선·자산 계획의 network source of truth.

**DeepAudit 대응:** `topology.py`.

**1:1 차이 및 판정:** PVE 내부 연결 그래프 외 CMDB/자산 권위 데이터는 불포함.

**우선순위·후속 결정:** 제외 — NetBox 데이터 import도 opt-in 별도. `root-tree=cf6d3f0319fa`.


### 시험 인프라 — Test

#### 45. [pytest-dev/pytest-testinfra](https://github.com/pytest-dev/pytest-testinfra) — 설계 참고

**원본 코드·행동:** [`README.rst`](https://github.com/pytest-dev/pytest-testinfra/blob/main/README.rst) — pytest로 원격 호스트 상태 검증, SSH/docker backends.

**DeepAudit 대응:** `tests/`, `docs/VERIFICATION-PLAN.md`.

**1:1 차이 및 판정:** 실 PVE 8/9 host acceptance는 미수행; 상류 프로젝트는 유지보수 비활성 경고.

**우선순위·후속 결정:** P0 — 실기 증거를 확보하되 테스트infra 도입은 필수 아님. `root-tree=04cccc3969ab`.


### 백업·복구 — Backup

#### 46. [rcourtman/Pulse](https://github.com/rcourtman/Pulse) — 부분 반영

**원본 코드·행동:** [`pkg/proxmox/backup_history.go`](https://github.com/rcourtman/Pulse/blob/main/pkg/proxmox/backup_history.go) — PVE 노드별 Sys.Audit·200/page·시간 제한·Complete/Reason 백업 집계.

**DeepAudit 대응:** `collect.py`, `backup.py`, `checks.py`.

**1:1 차이 및 판정:** DeepAudit은 로컬 한 노드의 최근 90일 최대 5페이지, 동시 offset drift는 완전히 증명하지 못함.

**우선순위·후속 결정:** P1 — 노드별 completeness 모델·시작/끝 수집시각 consistency 검증. `root-tree=5697a003dd7d`.

#### 47. [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/Breadth-Security/PVE-Backup-Proofing/blob/main/README.md) — 백업 복원으로 VM 부팅·검증·삭제까지 실시하는 보호·복구 증명.

**DeepAudit 대응:** `recovery_assurance.py`, `backup.py`.

**1:1 차이 및 판정:** 복원 행위 실행 안 함, 외부 성공 주장만 trust=external-unverified.

**우선순위·후속 결정:** P1 — 증명 명칭을 operator-reported로 유지, 독립 진실성 없음. `root-tree=d9a70f5beea2`.

#### 48. [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel) — 부분 반영

**원본 코드·행동:** [`README.md`](https://github.com/wvogel/backup-sentinel/blob/main/README.md) — PBS 보호/암호화/verify/복원 시험 및 복제 토폴로지.

**DeepAudit 대응:** `recovery_assurance.py`, `backup.py`.

**1:1 차이 및 판정:** 외부 JSON 시각만, PBS store/namespace/replica 토폴로지·실제 verify GET 미수집.

**우선순위·후속 결정:** P1 — Native PBS read-only API 별도 인증 경계 선행. `root-tree=0cd654b9270a`.


### 공식 구현 — Official

#### 49. [proxmox/pve-manager](https://github.com/proxmox/pve-manager) — 부분 반영

**원본 코드·행동:** [`PVE/API2/Tasks.pm`](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm) — PVE 공식 Tasks GET의 start/limit/since/source/권한/상태 스키마.

**DeepAudit 대응:** `command.py`, `collect.py`, `backup.py`, `management_security.py`.

**1:1 차이 및 판정:** 실기 PVE 8/9 권한별 실제 응답 검증 없고 90일/5페이지 한계 유지.

**우선순위·후속 결정:** P0 — 실기 API ACL, 저장소 content, cert GET, active/task status 프로토콜 수용. `root-tree=59c704fe844a`.

#### 50. [proxmox/qemu-server](https://github.com/proxmox/qemu-server) — 부분 반영

**원본 코드·행동:** [`src/PVE/API2/Qemu/Agent.pm`](https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu/Agent.pm) — QGA get-osinfo/get-fsinfo/network-get-interfaces의 GET·VM.GuestAgent.Audit 범위.

**DeepAudit 대응:** `collect.py`, `command.py`, `health.py`.

**1:1 차이 및 판정:** QGA가 비가동/비설치 VM에 있을 때의 내부 상태, OS process·exec GET 아닌 POST 등 제외.

**우선순위·후속 결정:** P1 — 실기 VM에서 QGA 응답 구조·권한 검증. `root-tree=49ab5913f068`.

#### 51. [proxmox/pve-container](https://github.com/proxmox/pve-container) — 부분 반영

**원본 코드·행동:** [`src/PVE/API2/LXC.pm`](https://github.com/proxmox/pve-container/blob/master/src/PVE/API2/LXC.pm) — LXC 목록·config·snapshot API 및 privileged restore 제한.

**DeepAudit 대응:** `collect.py`, `command.py`, `guest_checks`.

**1:1 차이 및 판정:** 정지 CT 내부 프로브, LXC privileged mount 상세 및 전체 프로그램 감사 없음.

**우선순위·후속 결정:** P1 — 실제 LXC/snapshot/권한 오류 상태 대조. `root-tree=15eb5c70bb55`.

#### 52. [openai/codex](https://github.com/openai/codex) — 부분 반영

**원본 코드·행동:** [`codex-rs/exec/src/cli.rs`](https://github.com/openai/codex/blob/main/codex-rs/exec/src/cli.rs) — ChatGPT OAuth Codex exec, sandbox/read-only, ignore-user-config, ignore-rules, ephemeral.

**DeepAudit 대응:** `ai.py`, `skills/proxmox-audit/SKILL.md`.

**1:1 차이 및 판정:** 새 --ignore-rules 코드 반영; 실제 CLI 설치 버전과 로그인/OS sandbox 증명 안 됨.

**우선순위·후속 결정:** P1 — 실기 비root Codex OAuth·CLI --help 및 네트워크/권한 실증. `root-tree=88c58562580a`.

#### 53. [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup) — 설계 참고

**원본 코드·행동:** [`src/api2/admin/verify.rs`](https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/verify.rs) — PBS GET verify jobs(특정 권한), GC/prune 상태/작업 스키마.

**DeepAudit 대응:** `recovery_assurance.py`, `docs/RECOVERY-ASSURANCE-V051.md`.

**1:1 차이 및 판정:** PBS native GET/ACL 구현 없음; status.json 외부 주장만 투영, verification truth 미확인.

**우선순위·후속 결정:** P1 — 별도 권한·데이터 최소화된 PBS 읽기 전용 수집 adapter 설계. `root-tree=4940514b0f05`.

## 기능 경계별 독립 교차검증

| 경계 | 업스트림 근거 | DeepAudit 실제 관측 | 불변식/잔여 한계 |
|---|---|---|---|
| vzdump 작업 권한·완료 | PVE `Tasks.pm`, Pulse `backup_history.go` | GET `since` 최근 90일, 200/page, 최대 5페이지, `Sys.Audit` 가시성 판정, UPID 해시 연결 | 수집 범위가 제한되면 semantic `partial`; 다른 노드·모든 기간 완료로 표시하지 않음 |
| TLS 인증서 | PVE `Certificates.pm`, `PVE::Certificate` | PEM 출력 전 `_safe_certificate_response` 투영, 127.0.0.1:8006 TLS 지문과 PVE 인증서 API 후보 대조 | 사용자 외부 FQDN에서 CA/체인/방화벽 실효성 검증 안 됨 |
| SMART·md/USB | Lazarev `mdadm.py`, smartctl_exporter, Scrutiny | `smartctl -j -a` 및 명시적 SAT fallback, `/proc/mdstat`, 식별자 충돌/USB member 관계 | Windows 재연결/USB enclosure 전원 복구·실 HDD 모델별 정확성 확인 필요 |
| 인증·권한 | ProxGuard `auth.ts`, mlab `checks` | 활성/비활성/불확실 TFA 총계, 토큰 privsep/만료 metadata, ACL 제한 경고 | 전체 사용자별 MFA 상태·보안 점수는 확인 불가 |
| PBS verify/prune/GC | PBS `src/api2/admin/{verify,gc,prune}.rs` | `recovery_assurance.py`에서 *외부 제공* JSON만 비신뢰 import | 토큰 권한/데이터 원본 검증, PBS API 네이티브 GET 및 복원 동작 없음 |
| Docker/guest | edymol `docker.py`, Trove, PVE QGA | 허용된 `docker ps -a` 및 일부 QGA GET, LXC 선택적 고정 명령 | Compose/inspect/컨테이너 restart policy·게스트 패키지 보안 감사 없음 |
| AI 분석 | Codex `exec/src/cli.rs` | root 거절, OAuth 홈 별도, `--sandbox read-only`, 설정/규칙 무시, ephemeral, output cap | 실제 최신 Codex CLI 설치 및 OAuth 로그인은 장비 검증 필요 |
| 네트워크 | cv4pve-report `ReportEngine.Network.cs`, blackbox_exporter | 로컬 `ip -j`·PVE network GET·스토리지 토폴로지 | NIC/bridge/guest NIC/VLAN 종단 mapping·외부 접속 검증은 부족 |

## P0/P1/P2 실행 순서

**P0 — 운영 수용 근거 필요:** 동일 read-only 버전으로 실제 단일 노드 PVE 8 또는 9 운영자 승인 스캔을 실행하고, token scope, task history, live cert, SMART SAT 및 USB md disk member를 실제 기기와 대조. 테스트 CI로 대체 불가.

**P1 — 코드 반영 가능:** (1) PVE node-network/guest-NIC/bridge/VLAN 관계를 기존 수집 결과로 정규화, (2) PBS 독립 read-only 확인을 별도 권한 경계·버전 명시 adapter로 설계, (3) Docker unavailable reason 구분 및 RAID/SMART transport 경고 강화, (4) Codex 현재 exec 권한 정책 `--ignore-rules`와 pveproxy literal-only projection의 회귀 검증. PVE의 read-only GET 스키마/권한 미확인 항목은 반영 전 fixture 필요.

**P2 — 별도 선택적 확장:** OSV/Grype/SCAP 구조화 보고서 어댑터, 미실행 cron 감사 감시, SSH/PBS 인증서 정책 매핑, 개별 계정/토큰 가시성의 보수적 집계. 모든 외부 보고서는 데이터 전용 `external-unverified`, source-hash/버전 명시가 원칙.

**계속 제외:** 임의 MCP 셸·guest exec, VM create/start/restore/delete, 백업 생성·prune/GC, SMART 자가 테스트, 읽기 전용 정책을 우회하는 수정 코드, Wazuh/Netdata/Telegraf/NetBox/Oxidized 전체 서비스 벤더링.

## 검증 및 라이선스 주의

- 새 상류 코드 파일을 DeepAudit에 복제하지 않았다. 구현은 직접 작성한 별도 Python 코드와 테스트이며 업스트림 라이선스의 실행 배포 충돌 위험을 줄였다. 개별 third-party 라이선스의 법률적 완전 검증을 수행한 것은 아니다.
- `pytest-testinfra` upstream README는 현재 *not actively maintained* 문구를 명시한다. 프레임워크를 새로운 신뢰 기준으로 삼지 않는다.
- 실제 PVE8/9 및 PBS 전용 인증 정보가 없고 대상 인스턴스에 직접 연결하지 않았으므로, 벤치마크 성능/실호스트 보안·복원 성공을 주장할 수 없다.
- 비교 스냅샷은 SHA 기준 source metadata를 기록하며 DeepAudit 자체 통합 테스트는 별도 PR #27 GitHub Actions에서 검증한다.
