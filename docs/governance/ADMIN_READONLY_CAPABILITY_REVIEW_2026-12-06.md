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

## 2026-12-06 follow-up — bounded runtime metadata and PBS configuration projection

Exact predecessor `743ff06a2a491aca499ecef266fd92c9085c770f`: 8/8 pull-request workflows, 12/12 jobs SUCCESS; Python 3.11/3.13 full 2112 tests each, Native Worker-free 2026 each. Both independent Native Install Kits: 132/132 file hashes and Git blob hashes, matching manifest SHA-256 `547fced0398924fa3273c25c31b15302decf742a7eee46191d741fb569f12414`. These results are historical for that exact commit and not transferable to this increment.

| Capability | New source and evidence | Disposition / remaining limit |
|---|---|---|
| RO-03 Linux / F05, F13, F21 | Fixed Debian-package-gated ps comm, ip link JSON, ss listening socket metadata, proc self mountinfo; bounded visible counts only, no argv/IP/path persistence. | Implemented candidate; actual command path, namespace semantics, version-specific output, service/package attribution and signed budget remain open. |
| RO-03 Python | Existing system interpreter-package projection and authenticated guest collector approved roots retained. | REQUIRED_GAP_OPEN: administrator route venv/pipx/Conda discovery not implemented in this increment. No arbitrary filesystem scan or untrusted interpreter execution. |
| RO-04 Docker | Existing GET-only list projector and authenticated proxy retained. | REQUIRED_GAP_OPEN: administrator transport still blocked by daemon activation/identity proof; no socket or daemon activation attempted. |
| RO-05 OPNsense / F13 | Advertised QGA network-get-interfaces, get-fsinfo, get-vcpus now available as fixed metadata-only reads when supported; existing FreeBSD package/process/PF remains. | Implemented partial candidate; appliance-specific service/firewall details and live QGA compatibility remain open. |
| RO-06 HAOS / F13 | Same capability-gated QGA metadata, without running ha CLI or guest shell. | Implemented partial candidate; Core/Supervisor/Add-on versions and safe authenticated appliance transport remain open. |
| RO-07 PBS / F03 | Preserve the existing verify/prune job-config projection's namespace/depth, ignore-verified/outdated, disabled and retention-setting counts in local private reports, with cross-count and exact schema verification. No new PBS command. | Implemented partial candidate; backup-group, namespace and snapshot inventory via reviewed credentialed path still open. Configuration is not snapshot integrity, remote TLS/ACL or restore proof. |
| RO-08/09 | Fixed operation-to-projected-field validation, missing attempted metadata denied for partial rows; historical PBS shape remains valid. | Candidate, new CI required. |
| RO-11 | Existing signed registry, 96 calls, 120s, 120000-byte capture, final inventory reserve unchanged. | REQUIRED_GAP_OPEN: additional operations increase demand; do not activate on production before coordinated budget review and exact acceptance. |

Source basis: [QEMU QGA protocol reference](https://www.qemu.org/docs/master/interop/qemu-ga-ref.html), [PVE qm CLI synopsis](https://github.com/proxmox/pve-docs/blob/master/generated/qm.1-synopsis.adoc), [procps ps](https://man7.org/linux/man-pages/man1/ps.1.html), [iproute2 ip](https://github.com/iproute2/iproute2/blob/main/man/man8/ip.8), [Linux mount namespace semantics](https://man.archlinux.org/man/core/man-pages/proc_pid_mountinfo.5.en), and the existing PBS job-config projector.

New exact predecessor Kit local Python 3.13.5 targeted tests: 8/8 pass (QGA/Linux dispatch through synthetic bounded capture, projections, source validation, tamper and historical PBS compatibility). RED for initial new QGA contract: ImportError on predecessor. No full local repository suite or real guest/PBS operation claimed. No new approval/slot/signature, no automatic retry, no deployment. Exact new CI and both Native Kits mandatory. Historical 100-source mapping remains intact; this incremental review does not claim 100 upstream codebases re-audited or all six domains complete.


## 2026-12-06 follow-up — authenticated route hardening and appliance service metadata

Exact predecessor `341d34f5410b4d132293c3570be157c58556929d`: 8/8 PR workflows, 12/12 jobs SUCCESS, Python 3.11 and 3.13 full 2120 each, Native Worker-free 2034 each. Independent Windows and Ubuntu Native Kits: 132/132 file hashes and Git blob hashes; common manifest SHA-256 `b152464dfaf23460d877f9148f2b346cf92b21b5215d792762fb13c4027c1993`. No predecessor CI regression requiring repair.

| Capability | New bounded implementation | Remaining gap |
|---|---|---|
| RO-03 Python | ACCEPT_OBSERVED_GAP: existing authenticated collector rejects duplicate/overlapping or invalid approved roots before interpreter inspection; normal venv, pipx and Conda fixtures preserved. | Privileged discovery transport and actual target enrollment not added. |
| RO-04 Docker | ACCEPT_OBSERVED_GAP: existing approved GET-only socket has monotonic cumulative request deadline and strict finite JSON parsing. | No direct administrator socket access, daemon activation or identity assumption. |
| RO-07 PBS | ACCEPT_OBSERVED_GAP: existing authenticated HTTPS inventory rejects duplicate JSON keys/nonfinite values and duplicate snapshot targets, counts attempted requests and labels visible snapshot scope accurately. | Actual approved remote inventory, local privileged transport and restore/content verification remain distinct. |
| RO-05 OPNsense | ACCEPT_PREDEVELOP: exact FreeBSD package-identity and QGA capability gate enables fixed sockstat listening-descriptor metadata. Report binds counts to operation; no raw endpoint, PID, user or process data. | Actual appliance compatibility and detailed firewall rules unverified. Descriptor rows are not unique socket counts. |
| RO-06 HAOS | ACCEPT_PREDEVELOP: confirmed HAOS QGA metadata plus exec/status capability permits existing fixed systemd list-units. Project only four allowlisted service states. | No ha CLI, Docker activation or new supervisor API token. Component/add-on versions and authenticated appliance transport remain open. |

Source basis: [FreeBSD sockstat](https://man.freebsd.org/cgi/man.cgi?query=sockstat&sektion=1), [HAOS documentation](https://developers.home-assistant.io/docs/operating-system/), [Supervisor API](https://developers.home-assistant.io/docs/api/supervisor/), [PBS permissions](https://pbs.proxmox.com/docs/user-management.html). Existing signed registry binds added operations. Limits (96 calls, 120s, 120000-byte capture, final reserve) unchanged; coordinated budget remains REQUIRED_GAP_OPEN. No expansion of approved credentials or roots.

Exact predecessor Native Kit local Python 3.13.5 targeted RED 1/10 (7 failures, 2 errors), GREEN 10/10. Temporary Python environment metadata fixtures are real files; appliance command capture, Docker and PBS transport are synthetic. Existing OPNsense and HAOS integration test expectations updated for exact fixed commands and evidence; full repository suite not locally run. New exact-head CI and independent Native Kits required. No live operation, deployment, approval consumption, new keys/signatures, retry, rollback or merge. #84 remains open. The five areas are not claimed fully complete; existing authenticated paths are reused rather than silently adding privileged access.

## Offline exit decision

See [offline exit contract](ADMIN_OFFLINE_EXIT_CONTRACT_2026-12-06.md) and [full historical disposition mapping](ADMIN_OFFLINE_EXIT_REGISTER_2026-12-06.json). 78107fb exact CI was red (3/8 workflows, 5/12 jobs successful); the cumulative Docker timeout assertion is repaired as a test-only candidate, targeted GREEN 11/11; exact new CI pending. The active budget, settlement coverage, version/packet, CI/Kit and main freeze gates remain open. No live approval or completion claim.
