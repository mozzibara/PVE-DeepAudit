# Research and upstream integration catalog (27 third-party candidates + official references)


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