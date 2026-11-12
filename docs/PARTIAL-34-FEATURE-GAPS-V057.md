# v0.5.7 — 34 partial upstreams tracked by feature

**Scope:** Previously partial **34/53 references**, decomposed into **141 independently addressable feature records** in [the packaged JSON registry](../src/pve_deepaudit/data/feature_gaps_v1.json).
Source baselines are [v0.5.2 selected-feature audit](UPSTREAM-53-IMPLEMENTATION-LOOP-V052.json) and [v0.5.4 pinned Git root comparisons](UPSTREAM-53-REVALIDATION-V054.json).
Target code mapping starts at `main@3578abd6401c048f427894d14766a272ee1c93c7` (v0.5.6).
This is **a prioritized tracking inventory, not an assertion that all upstream files or feature implementations have been verified.**

## Definitions and counts

| Status | Feature count | Interpretation |
| --- | ---: | --- |
| `implemented_bounded` | 37 | Read-only selected subset mapped to code and regression test; not upstream parity |
| `partial` | 19 | Related code present, named acceptance not met |
| `missing` | 38 | No directly mapped feature implementation; candidate work |
| `blocked_external` | 13 | Actual PVE/USB/PBS/OAuth or independently authorized evidence required |
| `excluded_policy` | 34 | Deliberately not a backlog item under current threat model |
| **Total** | **141** | 70 actionable/open rows; 34 excluded from open count |

A feature can be `implemented_bounded` while the parent source remains **partial**. Historical `remaining_gap` from v0.5.2 is retained unchanged as provenance, but **not** automatically treated as current truth: HA/Ceph GET, PBS GET, offline OSV/Grype/XCCDF, VLAN topology, hashed-UPID privacy and md RAID two-point deltas were developed in v0.5.3–0.5.6.

## Source-by-source coverage

| # | Reference | Features | Bounded | Partial | Missing | External blocker | Excluded | Open priorities |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | [Corsinvest/cv4pve-diag](https://github.com/Corsinvest/cv4pve-diag/blob/master/README.md) | 5 | 1 | 1 | 2 | 1 | 0 | P0, P2 |
| 2 | [Corsinvest/cv4pve-report](https://github.com/Corsinvest/cv4pve-report/blob/master/src/Corsinvest.ProxmoxVE.Report/Engine/ReportEngine.Network.cs) | 5 | 1 | 1 | 2 | 0 | 1 | P1, P2 |
| 3 | [mlab-sh/mlab-proxmox](https://github.com/mlab-sh/mlab-proxmox/blob/main/src/checks/backup.rs) | 4 | 1 | 1 | 1 | 1 | 0 | P0, P1 |
| 4 | [lidless-labs/proxguard](https://github.com/lidless-labs/proxguard/blob/main/src/rules/auth.ts) | 4 | 1 | 1 | 1 | 0 | 1 | P1 |
| 5 | [ascii42/check_pve_health](https://github.com/ascii42/check_pve_health/blob/main/check_pve_health.sh) | 4 | 2 | 0 | 1 | 0 | 1 | P2 |
| 6 | [3kirt/proxmox-mcp](https://github.com/3kirt/proxmox-mcp/blob/main/README.md) | 4 | 1 | 1 | 0 | 0 | 2 | P2 |
| 7 | [edymol/proxmox-mcp](https://github.com/edymol/proxmox-mcp/blob/master/src/proxmoxmcp/redaction.py) | 4 | 1 | 1 | 1 | 0 | 1 | P1, P2 |
| 10 | [ahmetem/homelab-proxmox-mcp](https://github.com/ahmetem/homelab-proxmox-mcp/blob/main/proxmox_mcp.py) | 4 | 1 | 1 | 1 | 0 | 1 | P1, P2 |
| 14 | [ry-ops/proxmox-mcp-server](https://github.com/ry-ops/proxmox-mcp-server/blob/main/README.md) | 4 | 1 | 0 | 1 | 0 | 2 | P2 |
| 20 | [Lazarev-Cloud/proxmox-prometheus-exporter](https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter/blob/main/src/proxmox_node_exporter/collectors/mdadm.py) | 5 | 2 | 0 | 1 | 1 | 1 | P0, P2 |
| 21 | [prometheus-pve/prometheus-pve-exporter](https://github.com/prometheus-pve/prometheus-pve-exporter/blob/main/README.rst) | 4 | 1 | 1 | 1 | 0 | 1 | P2 |
| 22 | [Techdox/trove](https://github.com/Techdox/trove/blob/main/README.md) | 4 | 1 | 1 | 1 | 0 | 1 | P2 |
| 23 | [CISOfy/lynis](https://github.com/CISOfy/lynis/blob/master/README) | 4 | 1 | 1 | 1 | 0 | 1 | P2 |
| 25 | [didimozg/proxmox-maintenance-scripts](https://github.com/didimozg/proxmox-maintenance-scripts/blob/main/backup-health-check.sh) | 4 | 1 | 1 | 0 | 1 | 1 | P1, P2 |
| 26 | [tis24dev/proxsave](https://github.com/tis24dev/proxsave/blob/main/README.md) | 4 | 1 | 0 | 1 | 1 | 1 | P0, P1 |
| 28 | [prometheus-community/smartctl_exporter](https://github.com/prometheus-community/smartctl_exporter/blob/master/README.md) | 4 | 1 | 1 | 1 | 0 | 1 | P1, P2 |
| 29 | [AnalogJ/scrutiny](https://github.com/AnalogJ/scrutiny/blob/master/README.md) | 4 | 1 | 0 | 1 | 0 | 2 | P1 |
| 31 | [prometheus/node_exporter](https://github.com/prometheus/node_exporter/blob/master/README.md) | 4 | 1 | 1 | 1 | 0 | 1 | P2 |
| 32 | [prometheus/blackbox_exporter](https://github.com/prometheus/blackbox_exporter/blob/master/README.md) | 4 | 1 | 0 | 1 | 1 | 1 | P1, P2 |
| 33 | [osquery/osquery](https://github.com/osquery/osquery/blob/master/README.md) | 4 | 1 | 0 | 2 | 0 | 1 | P2 |
| 34 | [aquasecurity/trivy](https://github.com/aquasecurity/trivy/blob/main/README.md) | 4 | 1 | 0 | 2 | 0 | 1 | P2 |
| 38 | [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap/blob/main/README.md) | 4 | 1 | 1 | 1 | 0 | 1 | P2 |
| 39 | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content/blob/master/README.md) | 4 | 1 | 0 | 2 | 0 | 1 | P2 |
| 40 | [healthchecks/healthchecks](https://github.com/healthchecks/healthchecks/blob/master/README.md) | 4 | 1 | 1 | 1 | 0 | 1 | P2 |
| 42 | [google/osv-scanner](https://github.com/google/osv-scanner/blob/main/README.md) | 4 | 1 | 0 | 2 | 0 | 1 | P2 |
| 43 | [anchore/grype](https://github.com/anchore/grype/blob/main/README.md) | 4 | 1 | 0 | 2 | 0 | 1 | P2 |
| 46 | [rcourtman/Pulse](https://github.com/rcourtman/Pulse/blob/main/pkg/proxmox/backup_history.go) | 5 | 2 | 0 | 1 | 1 | 1 | P0, P1 |
| 47 | [Breadth-Security/PVE-Backup-Proofing](https://github.com/Breadth-Security/PVE-Backup-Proofing/blob/main/README.md) | 4 | 1 | 0 | 1 | 1 | 1 | P0, P1 |
| 48 | [wvogel/backup-sentinel](https://github.com/wvogel/backup-sentinel/blob/main/README.md) | 4 | 1 | 0 | 2 | 0 | 1 | P1 |
| 49 | [proxmox/pve-manager](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm) | 4 | 1 | 0 | 1 | 1 | 1 | P0, P1 |
| 50 | [proxmox/qemu-server](https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu/Agent.pm) | 4 | 1 | 1 | 0 | 1 | 1 | P1 |
| 51 | [proxmox/pve-container](https://github.com/proxmox/pve-container/blob/master/src/PVE/API2/LXC.pm) | 4 | 1 | 1 | 1 | 1 | 0 | P1, P2 |
| 52 | [openai/codex](https://github.com/openai/codex/blob/main/codex-rs/exec/src/cli.rs) | 4 | 1 | 1 | 0 | 1 | 1 | P0, P1 |
| 53 | [proxmox/proxmox-backup](https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/verify.rs) | 5 | 1 | 1 | 1 | 1 | 1 | P0, P1 |

## P0/P1 closure and safe operation

P0 external blockers requiring genuine operator evidence:

- UP01-live-pve8-pve9 Corsinvest/cv4pve-diag: Real PVE 8/9 diagnostic acceptance
- UP03-acl-schema mlab-sh/mlab-proxmox: PVE version/ACL-specific API result mapping
- UP20-usb-sat-uasp Lazarev-Cloud/proxmox-prometheus-exporter: Two-bay USB SAT/UASP and disk identity on actual hardware
- UP26-restore-run tis24dev/proxsave: Isolated archive restore rehearsal verification
- UP46-real-history rcourtman/Pulse: PVE 8/9 real API task completeness acceptance
- UP47-restore-evidence Breadth-Security/PVE-Backup-Proofing: Independent backup restoration proof on isolated target
- UP49-pve-version proxmox/pve-manager: PVE 8/9 API and privilege-scoped acceptance
- UP52-sandbox-proof openai/codex: Installed Codex version and OS sandbox enforcement

Other operator-required items remain in the JSON with acceptance criteria.
**A GitHub Actions fixture success cannot change `blocked_external` to implemented.**
Do not expose host credentials, raw PVE audit evidence, private storage IDs, USB device serials, or backups in issues/PRs.

## CLI lookup (no host actions)

```bash
pve-deepaudit feature-gaps --open-only
pve-deepaudit feature-gaps --open-only --priority P0
pve-deepaudit feature-gaps --repo rcourtman/Pulse --format markdown
pve-deepaudit feature-gaps --repo proxmox/proxmox-backup --format json
pve-deepaudit feature-gaps --status missing --format json
```

`feature-gaps` reads package-owned JSON only. It does **not** issue `pvesh`, read Proxmox host state, access the internet or alter repository files. Machine-readable JSON is the canonical record; the rendered Markdown is an on-demand view.

## Change-management gate (repeatable review loop)

1. Pick a stable ID (e.g. `UP46-offset-drift`); inspect `source_index`, upstream reference path, root-tree SHA and old audit gap. A changed SHA or mismatched source needs renewed source-level review; root equality is not feature parity.
2. Independently inspect the currently selected upstream implementation **and** actual DeepAudit code. Confirm the safety policy. Create a targeted implementation branch, not unbounded vendor-code copying.
3. Add exact local module/test paths and negative fixtures (missing permission, malformed payload, unknown/secret data, bounded operation). The registry validator checks paths exist; it **cannot prove tests cover the claim**.
4. Update `status` only for the named feature, its precise `acceptance_criteria`, evidence links and `next_action`. Avoid status upgrades justified only by synthetic mocks when real host proof is required.
5. Run Python 3.11/3.13 CI and `feature-gaps` CLI smoke; review `main` after merge. Change blocked status only with authorized, private real-host signoff. Never run SMART self-test, backup restore, RAID rebuilding, arbitrary guest execution, or API mutation as part of automated CI.

**Limit:** The initial 141 rows are a curated breakdown of prior selected-reference audits and target code, not a fresh line-by-line review of every file in 34 upstream repositories. A feature-level upstream source recheck may add, split, reclassify or retire rows.
