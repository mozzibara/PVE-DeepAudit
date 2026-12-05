# Administrative read-only capability review — 2026-12-06

Base: `6b3540de1646ccdfa76b95f891c7564e99fca0fc`, PR #154. Reuse the 100 historical repository mappings and 27 deduplicated candidate groups; see [machine-readable register](ADMIN_READONLY_CAPABILITY_REVIEW_2026-12-06.json), [historical evidence](../UPSTREAM-100-FEATURE-PRIORITY-2026-11-12.md) and [current scope](AUDIT_SCOPE_LOCK_2026-12-04.md). The 100 source-specific mappings are historical selected-source evidence, not an exhaustive new upstream source audit. Current candidate-level findings are grounded in the exact Native Kit and inspected current source functions. No claim of live completeness, upstream parity or execution of all historical tests.

## Candidate dispositions

| ID | Scope | Disposition | Current code | Remaining limitation |
|---|---|---|---|---|
| F07 | REQUIRED | REUSE_LIVE_OPEN | storage_risk_assurance.evaluate_storage_correlations, mdraid_state, zfs_disk_aliases | Existing cross-correlation and guarded UNKNOWN; actual disk attribution remains unverified. |
| F01 | REQUIRED | REUSE_LIVE_OPEN | command.PVE_PATHS, collect.Collector, realhost | PVE 8/9 schema and permission differences need approved actual observations; no new API operation. |
| F02 | REQUIRED | REUSE_LIVE_OPEN | usb_assurance, smart_state, smart_attribute_assurance | Physical bridge/identity/reconnect evidence cannot be proved offline; no wake/reconnect action. |
| F03 | REQUIRED | REUSE_LIVE_OPEN | backup_proof_chain.build_backup_proof_chain, pbs_readonly.collect_pbs_readonly, admin_readonly_runtime._collect_local_pbs | Remote TLS/ACL, namespaces/snapshots and actual restore stay distinct; local route still lacks snapshot/namespace inventory. |
| F04 | REQUIRED | REUSE_LIVE_OPEN | volume_assurance.assess_volume_references, storage_detail_preview, cli.scan | Existing reference correlation; actual permissions/content visibility remain unproved. |
| F05 | REQUIRED | REUSE_LIVE_OPEN | bridge_vlan_runtime.runtime_bridge_vlans, network_runtime_assurance.network_runtime_assurance, sdn_assurance | Existing kernel/config evidence; no packet-path claim from configuration. |
| F06 | REQUIRED | REUSE_LIVE_OPEN | auth_assurance.tfa_principal_coverage, root_token_assurance.root_token_metrics, command.PVE_PATHS | Existing bounded principal and token projection; real effective ACL visibility remains evidence-dependent. |
| F08 | REQUIRED | REUSE_LIVE_OPEN | backup_history_quality.page_continuity, backup_history_quality.backup_history_quality | Existing bounded pagination continuity; concurrent drift and caller visibility remain limitations. |
| F09 | REQUIRED | REUSE_LIVE_OPEN | schedule_execution_assurance.schedule_execution_assurance, backup_expectations, heartbeat | Existing expected schedule and observed run evidence; independent notification delivery not claimed. |
| F13 | REQUIRED | IMPLEMENTED_CANDIDATE | admin_readonly_runtime._target_guard, _collect_claimed_linux; technical_reports.attach_admin_observation; release_management.native_exec | Observed local-target failure propagation fixed; guarded uncertainty and global inventory stop retained. Exact CI and live proof pending. |
| F14 | DEFERRED | DEFERRED | smart_model_assurance.smart_model_assurance, smart_attribute_assurance | Additional vendor transformations need evidence; retain current conservative semantics. |
| F10 | REQUIRED | REUSE_WITH_LIMITATIONS | health.reboot_request_checks, collect.Collector, pve_status | Reboot sentinel and version observations exist; exhaustive installed/running kernel and service restart attribution not established. |
| F19 | REQUIRED | REUSE_LIVE_OPEN | config_archive.inspect_host_archives, history.diff_reports | Existing guarded source/compare; external independent cross-run identity and field equivalence not established. |
| F11 | REQUIRED | REUSE_LIVE_OPEN | config_archive.inspect_host_archives, recovery_assurance.import_recovery_evidence | Existing external copy/recovery evidence intake; actual independent copy/restore evidence still external. |
| F12 | DEFERRED | DEFERRED | management_remote_tls.probe_management_tls | Additional remote vantage only if authorized; no network probe in this increment. |
| F20 | REQUIRED | REUSE_LIVE_OPEN | ai_audit_tools._bundle, verify.verify_run, attest | Closed Safe Bundle verification retained; optional external AI/Codex setup not required. |
| F15 | DEFERRED | DEFERRED | external_security_adapters, guest_package_assurance | Retain current advisory/import boundaries; no speculative external scanner. |
| F17 | DEFERRED | DEFERRED | system_counters.counter_snapshot, history.diff_reports | Additional time-series/cross-run identity not established. |
| F25 | DEFERRED | DEFERRED | recovery_assurance.import_recovery_evidence | Restore execution outside authority; only independent evidence intake. |
| F16 | DEFERRED | DEFERRED | compliance_profiles | Additional benchmark rules require concrete applicability. |
| F22 | DEFERRED | DEFERRED | feature_priority, existing reference registry | Additional supply-chain tooling not a mandatory audit feature. |
| F18 | DEFERRED | DEFERRED | collect.Collector, health | Existing bounded logs retained; no raw log archival. |
| F21 | REQUIRED | REQUIRED_GAP_OPEN | docker_inventory.docker_inventory, guest_readonly_collector.docker_inventory, admin_readonly_projection.project_admin_docker | Existing host and approved GET-only authenticated path; admin Docker live path remains blocked by activation/identity proof. Do not invoke raw daemon/socket. |
| F23 | DEFERRED | DEFERRED | pve_resilience | Ceph-specific expansion only with applicable evidence. |
| F24 | RETIRED | RETIRED | network_topology | External CMDB/multi-node independent feature excluded. |
| F26 | RETIRED | RETIRED | metrics, reports | No resident monitoring/remediation. |
| F27 | RETIRED | RETIRED | command, native_protocol | No arbitrary privileged exec/mutation. |

## Required administrative collection gaps (RO contract)

| Capability | Existing path / evidence | Current disposition |
|---|---|---|
| RO-02 / AC-02 target guard | Fixed PVE config/status, exact discovery, PID/digest/uptime, R4 compatibility candidate | Local target failure isolation and structured safe guard reasons implemented; liblxc lock path and real target compatibility still need live proof. |
| RO-03 Linux | Fixed OS/kernel/package/systemd/timer operations | Bounded reads implemented; general network/interface/port/process/filesystem and deeper service detail remain unimplemented in admin route; use approved read-only selectors and projected sources in a later candidate. |
| RO-03 Python | System package projection; guest_readonly_collector.python_environments (approved roots, nonroot) | System Python evidence only in admin route. Venv/pipx/Conda per-target approved root policy and safe discovery transport remain open. Do not execute untrusted interpreter or traverse arbitrary homes. |
| RO-04 Docker | Fixed GET-list candidates and projector; existing nonroot GET proxy | Live admin route blocked: daemon/socket activation and target/source proof required. No raw socket, generic inspect or env. |
| RO-05 OPNsense | Fixed QGA kernel/pkg-static/comm/PF summary | Bounded path exists; actual response and service/config coverage remain open. |
| RO-06 HAOS | QGA get-osinfo; reviewed ha CLI candidates | Only bounded agent metadata enabled. Safe CLI/API path and no daemon activation must be proven; do not enable unsupported commands. |
| RO-07 PBS | Local installed/candidate/CLI/data stores/jobs/history and relation | Local snapshots/groups/namespaces/verify depth and independent authenticated remote TLS/ACL remain open; no restore claim. |
| RO-08/09 Receipt/report | v2 private receipt, fixed operation state, Safe Bundle aggregate unverified_count | Candidate implementation; exact CI and live acceptance pending. Historical v1 reports verifiable, new success settlement requires v2. |
| RO-10 Instance comparison | Existing conservative compare_finding_instances | Cross-run independent identity remains UNKNOWN; no implicit closure. |
| RO-11/12 budgets/validation | 96 calls, 120 seconds, 120000-byte capture; final inventory reserve | Known bounded scalability gap still open; coordinated signed budget, capture and systemd design required. No blanket increase in this increment. |

## Candidate acceptance

ACCEPT_OBSERVED_GAP: first target metadata rejection must not suppress independent targets, but global authority/budget or uncertain guest termination remains fail closed. New v2 receipt derives bounded-route outcome from verified target detail and refuses partial/stopped success settlement. Safe Bundle only adds numeric unverified count, never private target IDs or stderr. Signed registry binds isolated-targets-v2. Existing R4 lock candidate remains unchanged. Local Python 3.13.5 exact-kit RED: 6 tests, 4 assertion failures and 3 errors across subtests; final GREEN: 11/11 (fixed command capture/discovery and Native execution mocked; actual report projection, EvidenceStore, receipt and verification exercised). New exact-head CI and both Native Kits required; no live or merge claim. No new PVE access, deployment, keys, signatures or approval consumption. #84 remains open.
