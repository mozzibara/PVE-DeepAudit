# Research and upstream integration catalog (27 third-party candidates + official references)


## v0.5.18 source-specific privacy provenance and per-scan HMAC

- [Four-source + adjacent collector PII provenance, source projections and residual-risk matrix](PII-PROVENANCE-AND-HMAC-BOUNDARIES-V0518.md)
- Source-bound `lsblk`, `smartctl`, `udevadm`, NVMe CLI, node-disks, VM/LXC config, PVE backup jobs/policies/task page/logs are minimized before persistence. Analysis-only in-memory raw view is never persisted.
- Per-run HMAC IDs deliberately disable cross-run hardware identity equivalence in unkeyed public reports. Preserve deterministic local READ-ONLY health rule semantics.

## v0.5.17 independent security/correctness cross-impact audit

- [Six verified defects, fixes, regression tests, and remaining privacy/live acceptance risks](INDEPENDENT-SECURITY-CROSS-AUDIT-V0517.md)
- All allowlisted PVE GETs must now match an immutable collector evidence name before execution. Evidence references for both old and new P0/P1 metrics are checked recursively. No restore or live USB test was performed.

## P1 implementation iterations v0.5.15–v0.5.16

- [Second and third P1 iteration evidence report](P1-ITERATIONS-V0516.md): UPID-bound per-guest vzdump result, SDN/nft policy proof layers, ZFS hashed by-id correlation, permission-scoped PVE pool memberships
- [Current 14-item priority JSON](P1-REPRIORITIZATION-V0514.json): scoped implementations vs live, hardware and calendar semantic blockers
- No raw disk by-id alias or pool selector may persist; no raw by-id or ZFS -v command execution under an unprojected probe name.

## v0.5.14 P1 re-prioritization and first code wave

- [14개 잔여 P1 기능 우선순위 및 1차 구현 보고서](P1-REPRIORITIZATION-V0514.md): F03/F04/F08/F09 source-backed implementations; 10 pending code/live acceptance items
- [P1 machine-readable priority data](P1-REPRIORITIZATION-V0514.json): risk/operational value/feasibility/source confidence scoring and explicit status
- P1 priority scores are planning heuristics, not feature completeness or vendor safety certifications. No live host mutation or automatic restore.

## P0 seven-project pinned upstream source re-audit (v0.5.13)

- [함수·데이터 모델·원본 테스트별 재대조](P0-SEVEN-UPSTREAM-SOURCE-PARITY-V0513.md): 7개 P0 기능의 실제 상류 소스와 현재 DeepAudit 동작, 오류 수정과 미검증 관문
- [고정 SHA·함수·검수 케이스 JSON](P0-SEVEN-UPSTREAM-SOURCE-PARITY-V0513.json): 공식 Proxmox/PBS, ZFS, Pulse, Scrutiny, smartctl_exporter 등 소스 근거
- 공식 PBS GitHub mirror는 과거 스냅샷이다. 최신 PBS 릴리스 API 호환성 또는 실제 하드웨어 복원은 본 감사에서 검증하지 않았다.

## Upstream-to-DeepAudit 100-project feature comparison (2026-11-12)

- [100개 전수 기능 대응표·우선순위](UPSTREAM-100-FEATURE-PRIORITY-2026-11-12.md): 100개 저장소별 현재 코드, 잔여 기능 차이, 신규 개발 후보 27개와 안전 범위.
- [100행 JSON 대응 레지스트리](UPSTREAM-100-FEATURE-COMPARISON-2026-11-12.json): 기존 53개·신규 47개 출처, 코드 파일과 후보 ID.
- [27개 개발/검수 후보 점수표](UPSTREAM-100-CANDIDATES-2026-11-12.json): 중요도·실용성·구현 난이도·검수 기준, 정책 제외 항목 분리.
- **Evidence gate:** 신규 47개는 README/트리 중심의 후보 조사이며 공식 Proxmox 10개만 일부 실제 구현 파일까지 조사. 100개 전체 소스 줄 단위 전수 감사, 기능 이식 또는 PVE 실장비 검수를 뜻하지 않는다.

## Expanded 100-repository research catalog (2026-11-12)

- [GitHub Stars ranked 100-repository catalog](UPSTREAM-100-POPULARITY-2026-11-12.md): original 53 plus 47 vetted upstream discovery candidates, ranked by Star count.
- [Machine-readable ranked catalog](UPSTREAM-100-POPULARITY-2026-11-12.json): repository identity, provenance, relevance and snapshot Stars.
- **Important:** the 47 additions are **discovery-level metadata verified**, not equivalent to the 53 earlier code/tree-audited repositories. No new code is imported or executed.
This document preserves the supplied research leads for implementation planning. **A link in this list does not mean its current repository state, maintenance, security or license has been independently verified.** Nothing in this list is installed, vendored or executed automatically. The first-party PVE DeepAudit native audit engine remains the trusted collection layer; optional upstream tools require opt-in, pinned versions and evidence-format adapters.

## Core diagnostics / inventory (5)

| Tier | Repository | Intended capability |
| --- | --- | --- |
| P0 | https://github.com/Corsinvest/cv4pve-diag | PVE health diagnostic rules |
| P0 | https://github.com/Corsinvest/cv4pve-report | VM/LXC, storage and network inventory |
| P2 | https://github.com/mlab-sh/mlab-proxmox | Configuration and security audit concepts |
| P2 | https://github.com/lidless-labs/proxguard | Proxmox hardening rule research |
| P1 | https://github.com/ascii42/check_pve_health | Threshold-based host health checks |

## MCP servers (9)

| Tier | Repository | Intended capability |
| --- | --- | --- |
| P1 | https://github.com/3kirt/proxmox-mcp | Minimal GET/least-privilege architecture |
| P1 | https://github.com/edymol/proxmox-mcp | Guest/LXC Docker and Compose discovery |
| P1 | https://github.com/akmalovaa/proxmox-mcp | Per-tool access restrictions |
| P2 | https://github.com/RekklesNA/ProxmoxMCP-Plus | Broader Proxmox and QEMU Guest Agent coverage |
| P2 | https://github.com/ahmetem/homelab-proxmox-mcp | Host SSH, SMART, ZFS and logs |
| P2 | https://github.com/lidless-labs/proxmox-mcp | Guest file, service and command access |
| P2 | https://github.com/NANDI-Services/proxmox-mcp | Large API + SSH tool inventory |
| P2 | https://github.com/Bldg-7/proxmox-mcp | MCP with skill and monitoring agent |
| P2 | https://github.com/ry-ops/proxmox-mcp-server | Resource listing and management patterns |

PVE DeepAudit does not expose or enable arbitrary VM lifecycle or shell-execution MCP tools. External MCP servers may contain mutating actions and therefore cannot be silently trusted or auto-enabled.

## Skills and plugins (5)

| Tier | Repository | Intended capability |
| --- | --- | --- |
| P1 | https://github.com/Sunwood-ai-labs/proxmox-skill | Codex/agent skill organization |
| P1 | https://github.com/kevwillow/proxmox-manager-agent-skill | Operational checklists |
| P2 | https://github.com/eddygk/proxmox-ops | Operational safety procedures |
| P2 | https://github.com/Enzojol/claude-homelab-skills | Change-control and verification patterns |
| P2 | https://github.com/danielrosehill/Proxmox-Mgmt-Plugin | Connection configuration separation |

The first-party skill is in skills/proxmox-audit/SKILL.md. No external skill is imported blindly.

## Monitoring and discovery (3)

| Tier | Repository | Intended capability |
| --- | --- | --- |
| P1 | https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter | NVMe/SMART/temperature/ZFS metric vocabulary |
| P1 | https://github.com/prometheus-pve/prometheus-pve-exporter | Proxmox performance data series |
| P1 | https://github.com/Techdox/trove | Service/Docker/host discovery |

Continuous time-series collection is not a v0.1 feature. Native one-shot probes do not claim to replace Prometheus.

## Linux security, backup and restore (5)

| Tier | Repository | Intended capability |
| --- | --- | --- |
| P0 | https://github.com/CISOfy/lynis | Linux security audit report mapping |
| P1 | https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide | Proxmox secure configuration checklist |
| P2 | https://github.com/didimozg/proxmox-maintenance-scripts | Backup reporting and housekeeping research |
| P1 | https://github.com/tis24dev/proxsave | Host configuration backup inventory |
| P2 | https://github.com/Palleri/Proxmox-restore-test | Backup restore test patterns |

Backup restoration and hardening operations can change system state: all such actions are excluded from the default collector.

## Official references (6)

| Source | URL | Use |
| --- | --- | --- |
| Codex source | https://github.com/openai/codex | CLI and OAuth implementation reference |
| Codex authentication | https://learn.chatgpt.com/docs/auth | ChatGPT sign-in and supported authentication |
| Codex MCP | https://learn.chatgpt.com/docs/extend/mcp?surface=cli | MCP configuration and tool model |
| Codex Skills | https://learn.chatgpt.com/docs/build-skills | Skill authoring convention |
| Proxmox VE guide | https://pve.proxmox.com/pve-docs/pve-admin-guide.html | VM/LXC, storage, backups, permissions |
| Proxmox API | https://pve.proxmox.com/wiki/Proxmox_VE_API | Read-only API and ACL semantics |

References can redirect or change over time. Verify the currently supported CLI flags and PVE version before a live deployment.

## Adapter promotion gate

Before promoting a reference to a supported native adapter:
1. Verify exact repository origin, pinned release/commit, supported PVE/Codex versions and maintenance state.
2. Record license and dependency/transitive license obligations; no unlicensed copying or undocumented vendoring.
3. Inventory actions and privileges; reject implicit scripts, shell execution, API POST/PUT/DELETE, guest lifecycle tools and credential sharing.
4. Parse fixed example outputs into versioned schemas with source, SHA-256, time, severity and trust level.
5. Add missing/partial/corrupted result fixtures and negative security tests.
6. Integrate only under an explicit disabled-by-default feature gate, with production behavior independently observed.

See docs/ADAPTERS.md and issues #2–#5.