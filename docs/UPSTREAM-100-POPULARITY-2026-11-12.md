# GitHub popularity ranking — 100 PVE DeepAudit upstream references (2026-11-12)

> **Scope:** 53 repositories previously inventoried in the source-tree audit, plus 47 additional upstream/foundation/company-maintained/official-mirror repositories. Every new repository's public GitHub metadata (canonical name, star count, archive status, recent activity and purpose) was inspected on 2026-11-12. The original 53 had already been individually verified that day. This is **not** a security certification, all-source review or real PVE integration test.

## Counts and ranking methodology

- Previous inventory: **53**, preserved from [UPSTREAM-53-TREES-V050.json](UPSTREAM-53-TREES-V050.json).
- New additions: **47**; no duplicate with the previous 53; verified GitHub repository metadata.
- Expanded reference catalog: **100 distinct repositories**.
- Ranking: GitHub `stargazers_count`, descending. Ties are sorted by case-insensitive full name. This represents **popularity**, not correctness, code quality or exploit resistance.
- Machine-readable evidence: [UPSTREAM-100-POPULARITY-2026-11-12.json](UPSTREAM-100-POPULARITY-2026-11-12.json). The legacy 53 counts are from the same-day earlier verification pass.
- Selection: relevant to PVE host health, VM/LXC, PBS/backup, ZFS/Ceph/NVMe, bridge/SDN, security, monitoring, logs, configuration drift, supply-chain evaluation or testing. Official source-mirror repositories are prioritized for authoritative PVE API/model behavior despite low Stars.
- Excluded: projects without a resolvable canonical GitHub repository or without an open-source-licensed distribution suitable for the catalog; popularity alone did not qualify a repository.

## Complete ranking — all 100 repositories

| Rank | Repository | Stars | Status | Topic |
| ---: | --- | ---: | --- | --- |
| 1 | [openai/codex](https://github.com/openai/codex) | 134,978 | Existing 53 | Official |
| 2 | [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | 129,017 | **NEW** | workload |
| 3 | [netdata/netdata](https://github.com/netdata/netdata) | 81,379 | Existing 53 | Monitor |
| 4 | [grafana/grafana](https://github.com/grafana/grafana) | 77,856 | **NEW** | observability |
| 5 | [moby/moby](https://github.com/moby/moby) | 72,268 | **NEW** | containers |
| 6 | [ansible/ansible](https://github.com/ansible/ansible) | 71,456 | **NEW** | configuration |
| 7 | [prometheus/prometheus](https://github.com/prometheus/prometheus) | 67,564 | **NEW** | observability |
| 8 | [rclone/rclone](https://github.com/rclone/rclone) | 60,968 | **NEW** | backup |
| 9 | [etcd-io/etcd](https://github.com/etcd-io/etcd) | 52,599 | **NEW** | cluster |
| 10 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | 39,251 | Existing 53 | Security |
| 11 | [firecracker-microvm/firecracker](https://github.com/firecracker-microvm/firecracker) | 37,978 | **NEW** | virtualization |
| 12 | [restic/restic](https://github.com/restic/restic) | 37,176 | **NEW** | backup |
| 13 | [opentofu/opentofu](https://github.com/opentofu/opentofu) | 30,814 | **NEW** | configuration |
| 14 | [grafana/loki](https://github.com/grafana/loki) | 29,163 | **NEW** | logs |
| 15 | [cilium/cilium](https://github.com/cilium/cilium) | 25,822 | **NEW** | network |
| 16 | [argoproj/argo-cd](https://github.com/argoproj/argo-cd) | 24,596 | **NEW** | configuration |
| 17 | [osquery/osquery](https://github.com/osquery/osquery) | 23,757 | Existing 53 | Security |
| 18 | [netbox-community/netbox](https://github.com/netbox-community/netbox) | 21,871 | Existing 53 | Network |
| 19 | [fail2ban/fail2ban](https://github.com/fail2ban/fail2ban) | 18,999 | **NEW** | security |
| 20 | [influxdata/telegraf](https://github.com/influxdata/telegraf) | 17,904 | Existing 53 | Monitor |
| 21 | [wazuh/wazuh](https://github.com/wazuh/wazuh) | 17,694 | Existing 53 | Security |
| 22 | [ceph/ceph](https://github.com/ceph/ceph) | 17,221 | **NEW** | storage |
| 23 | [systemd/systemd](https://github.com/systemd/systemd) | 17,027 | **NEW** | host |
| 24 | [CISOfy/lynis](https://github.com/CISOfy/lynis) | 16,677 | Existing 53 | Security |
| 25 | [crowdsecurity/crowdsec](https://github.com/crowdsecurity/crowdsec) | 15,560 | **NEW** | security |
| 26 | [OpenVPN/openvpn](https://github.com/OpenVPN/openvpn) | 14,810 | **NEW** | network |
| 27 | [kopia/kopia](https://github.com/kopia/kopia) | 14,654 | **NEW** | backup |
| 28 | [coredns/coredns](https://github.com/coredns/coredns) | 14,425 | **NEW** | network |
| 29 | [cert-manager/cert-manager](https://github.com/cert-manager/cert-manager) | 14,155 | **NEW** | security |
| 30 | [qemu/qemu](https://github.com/qemu/qemu) | 14,020 | **NEW** | virtualization |
| 31 | [prometheus/node_exporter](https://github.com/prometheus/node_exporter) | 13,921 | Existing 53 | Monitor |
| 32 | [borgbackup/borg](https://github.com/borgbackup/borg) | 13,918 | **NEW** | backup |
| 33 | [opencontainers/runc](https://github.com/opencontainers/runc) | 13,550 | **NEW** | containers |
| 34 | [anchore/grype](https://github.com/anchore/grype) | 13,247 | Existing 53 | Security |
| 35 | [openzfs/zfs](https://github.com/openzfs/zfs) | 12,559 | **NEW** | storage |
| 36 | [open-policy-agent/opa](https://github.com/open-policy-agent/opa) | 12,461 | **NEW** | security |
| 37 | [google/osv-scanner](https://github.com/google/osv-scanner) | 11,500 | Existing 53 | Security |
| 38 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks) | 10,517 | Existing 53 | Monitor |
| 39 | [bpftrace/bpftrace](https://github.com/bpftrace/bpftrace) | 10,424 | **NEW** | host |
| 40 | [falcosecurity/falco](https://github.com/falcosecurity/falco) | 9,574 | **NEW** | security |
| 41 | [kata-containers/kata-containers](https://github.com/kata-containers/kata-containers) | 9,125 | **NEW** | virtualization |
| 42 | [prometheus/alertmanager](https://github.com/prometheus/alertmanager) | 8,698 | **NEW** | observability |
| 43 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny) | 8,423 | Existing 53 | SMART |
| 44 | [kyverno/kyverno](https://github.com/kyverno/kyverno) | 8,335 | **NEW** | security |
| 45 | [fluent/fluent-bit](https://github.com/fluent/fluent-bit) | 8,187 | **NEW** | logs |
| 46 | [open-telemetry/opentelemetry-collector](https://github.com/open-telemetry/opentelemetry-collector) | 7,758 | **NEW** | observability |
| 47 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse) | 7,082 | Existing 53 | Backup |
| 48 | [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter) | 5,940 | Existing 53 | Monitor |
| 49 | [ossf/scorecard](https://github.com/ossf/scorecard) | 5,828 | **NEW** | supply_chain |
| 50 | [openvswitch/ovs](https://github.com/openvswitch/ovs) | 4,037 | **NEW** | network |
| 51 | [ytti/oxidized](https://github.com/ytti/oxidized) | 3,658 | Existing 53 | Network |
| 52 | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | 2,838 | Existing 53 | Security |
| 53 | [pytest-dev/pytest-testinfra](https://github.com/pytest-dev/pytest-testinfra) | 2,480 | Existing 53 | Test |
| 54 | [linux-nvme/nvme-cli](https://github.com/linux-nvme/nvme-cli) | 1,895 | **NEW** | storage |
| 55 | [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) | 1,848 | Existing 53 | Security |
| 56 | [libvirt/libvirt](https://github.com/libvirt/libvirt) | 1,750 | **NEW** | virtualization |
| 57 | [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter) | 1,489 | Existing 53 | Monitor |
| 58 | [proxmoxer/proxmoxer](https://github.com/proxmoxer/proxmoxer) | 825 | Existing 53 | API |
| 59 | [RekklesNA/ProxmoxMCP-Plus](https://github.com/RekklesNA/ProxmoxMCP-Plus) | 649 | Existing 53 | MCP |
| 60 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter) | 611 | Existing 53 | SMART |
| 61 | [HomeSecExplorer/Proxmox-Hardening-Guide](https://github.com/HomeSecExplorer/Proxmox-Hardening-Guide) | 581 | Existing 53 | Security |
| 62 | [tis24dev/proxsave](https://github.com/tis24dev/proxsave) | 575 | Existing 53 | Backup |
| 63 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server) | 271 | Existing 53 | Official |
| 64 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup) | 261 | Existing 53 | Official |
| 65 | [proxmox/pve-kernel](https://github.com/proxmox/pve-kernel) | 208 | **NEW** | official_pve |
| 66 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager) | 109 | Existing 53 | Official |
| 67 | [proxmox/pve-common](https://github.com/proxmox/pve-common) | 93 | **NEW** | official_pve |
| 68 | [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server) | 77 | Existing 53 | MCP |
| 69 | [proxmox/pve-docs](https://github.com/proxmox/pve-docs) | 74 | **NEW** | official_pve |
| 70 | [proxmox/pve-container](https://github.com/proxmox/pve-container) | 71 | Existing 53 | Official |
| 71 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report) | 66 | Existing 53 | PVE |
| 72 | [Techdox/trove](https://github.com/Techdox/trove) | 65 | Existing 53 | Monitor |
| 73 | [proxmox/pve-cluster](https://github.com/proxmox/pve-cluster) | 58 | **NEW** | official_pve |
| 74 | [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag) | 56 | Existing 53 | PVE |
| 75 | [proxmox/pve-firewall](https://github.com/proxmox/pve-firewall) | 32 | **NEW** | official_pve |
| 76 | [proxmox/pve-access-control](https://github.com/proxmox/pve-access-control) | 28 | **NEW** | official_pve |
| 77 | [proxmox/pve-ha-manager](https://github.com/proxmox/pve-ha-manager) | 28 | **NEW** | official_pve |
| 78 | [Palleri/Proxmox-restore-test](https://github.com/Palleri/Proxmox-restore-test) | 26 | Existing 53 | Backup |
| 79 | [proxmox/pve-storage](https://github.com/proxmox/pve-storage) | 26 | **NEW** | official_pve |
| 80 | [proxmox/pve-network](https://github.com/proxmox/pve-network) | 19 | **NEW** | official_pve |
| 81 | [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter) | 15 | Existing 53 | Monitor |
| 82 | [danielrosehill/Proxmox-Mgmt-Plugin](https://github.com/danielrosehill/Proxmox-Mgmt-Plugin) | 14 | Existing 53 | Skill |
| 83 | [eddygk/proxmox-ops](https://github.com/eddygk/proxmox-ops) | 14 | Existing 53 | Skill |
| 84 | [Sunwood-ai-labs/proxmox-skill](https://github.com/Sunwood-ai-labs/proxmox-skill) | 12 | Existing 53 | Skill |
| 85 | [lidless-labs/proxmox-mcp](https://github.com/lidless-labs/proxmox-mcp) | 11 | Existing 53 | MCP |
| 86 | [proxmox/pve-guest-common](https://github.com/proxmox/pve-guest-common) | 11 | **NEW** | official_pve |
| 87 | [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing) | 10 | Existing 53 | Backup |
| 88 | [kevwillow/proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill) | 8 | Existing 53 | Skill |
| 89 | [akmalovaa/proxmox-mcp](https://github.com/akmalovaa/proxmox-mcp) | 7 | Existing 53 | MCP |
| 90 | [Bldg-7/proxmox-mcp](https://github.com/Bldg-7/proxmox-mcp) | 6 | Existing 53 | MCP |
| 91 | [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp) | 4 | Existing 53 | MCP |
| 92 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard) | 2 | Existing 53 | PVE |
| 93 | [NANDI-Services/proxmox-mcp](https://github.com/NANDI-Services/proxmox-mcp) | 2 | Existing 53 | MCP |
| 94 | [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel) | 2 | Existing 53 | Backup |
| 95 | [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health) | 1 | Existing 53 | PVE |
| 96 | [Enzojol/claude-homelab-skills](https://github.com/Enzojol/claude-homelab-skills) | 1 | Existing 53 | Skill |
| 97 | [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp) | 0 | Existing 53 | MCP |
| 98 | [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts) | 0 | Existing 53 | Backup |
| 99 | [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp) | 0 | Existing 53 | MCP |
| 100 | [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox) | 0 | Existing 53 | PVE |

## Added authoritative PVE implementation references (10)

These source mirrors have a **higher implementation-authority priority than their Star rank** for PVE-specific behavior. Consult the canonical [Proxmox development repositories](https://git.proxmox.com/) and version-specific Proxmox documentation for freshness.

| Repository | Stars | DeepAudit comparison target |
| --- | ---: | --- |
| [proxmox/pve-kernel](https://github.com/proxmox/pve-kernel) | 208 | Kernel version and reboot signals |
| [proxmox/pve-common](https://github.com/proxmox/pve-common) | 93 | Common config parsers |
| [proxmox/pve-docs](https://github.com/proxmox/pve-docs) | 74 | PVE API and permission reference |
| [proxmox/pve-cluster](https://github.com/proxmox/pve-cluster) | 58 | pmxcfs and quorum; single-node specifics |
| [proxmox/pve-firewall](https://github.com/proxmox/pve-firewall) | 32 | Firewall rule semantics |
| [proxmox/pve-access-control](https://github.com/proxmox/pve-access-control) | 28 | Authentication, TFA and ACL data model |
| [proxmox/pve-ha-manager](https://github.com/proxmox/pve-ha-manager) | 28 | HA state transitions |
| [proxmox/pve-storage](https://github.com/proxmox/pve-storage) | 26 | Storage plugin and status definitions |
| [proxmox/pve-network](https://github.com/proxmox/pve-network) | 19 | SDN zones and VNets |
| [proxmox/pve-guest-common](https://github.com/proxmox/pve-guest-common) | 11 | Shared VM/LXC settings and storage |

## New reference coverage by category

- `official_pve`: 10
- `security`: 6
- `backup`: 4
- `network`: 4
- `observability`: 4
- `virtualization`: 4
- `configuration`: 3
- `storage`: 3
- `containers`: 2
- `host`: 2
- `logs`: 2
- `cluster`: 1
- `supply_chain`: 1
- `workload`: 1

## Integration and evidence policy

1. Do not treat stars, foundation membership or official ownership as proof of safe code. Classify repository provenance, releases, tests, disclosures and supported versions before adapting any implementation.
2. **Official source truth**: for PVE API, ACLs, QGA and task semantics, use the exact installed PVE/PBS version and upstream Proxmox sources. QEMU and libvirt GitHub repositories are **read-only mirrors**, not their canonical code-review venues.
3. **Least privilege**: no downloaded scripts, auto-executed agent tools, VM/host writes, backup restores or external credential delegation by default. Prefer read-only evidence collectors and bounded JSON projections.
4. **License gate**: check each source file's license and transitive dependencies before vendoring. GitHub `NOASSERTION`, a missing SPDX value, and a repo's mere public availability do **not** grant copying rights.
5. **Regression gate**: for each implementation candidate, add positive/negative/partial/unknown cases, privacy projection tests, unsupported-version handling and CI coverage. Real PVE/PBS integration acceptance remains separate.
6. **Revalidation**: periodically refresh Stars, archived status, latest release, security policy and relevant upstream model changes. The above counts are a **2026-11-12 snapshot**.
7. **No parity claim**: discovery and ranking add to the research backlog; they do not assert that all 47 new projects were deeply source-audited or that their capabilities have been implemented in DeepAudit.

## Recommended source-comparison wave

Start with the ten newly listed official Proxmox projects for data structures and API behavior, then prioritize:
- `openzfs/zfs`, `ceph/ceph`, `linux-nvme/nvme-cli`: pool health, disk identity, scrub and error semantics;
- `qemu/qemu`, `libvirt/libvirt`, `opencontainers/runc`, `moby/moby`: VM/container lifecycle and guest isolation;
- `prometheus/prometheus`, `prometheus/alertmanager`, `open-telemetry/opentelemetry-collector`, `grafana/loki`: observability evidence;
- `ansible/ansible`, `opentofu/opentofu`, `ossf/scorecard`: configuration drift and source risk;
- `restic/restic`, `borgbackup/borg`, `kopia/kopia`: independently evidenced repository integrity and restoration proof levels.

These are **research prioritization suggestions**, not a promise of 1:1 feature equivalence between distinct technology stacks.
