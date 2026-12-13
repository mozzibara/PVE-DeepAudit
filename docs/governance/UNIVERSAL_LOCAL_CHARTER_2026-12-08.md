## 2026-12-13 — current UC-R2 v0.5.53 freeze reference (candidate)

STEP10 COMPLETE_UC_R2_OFFLINE; STEP11 COMPLETE_UC_R2_LIVE; A05 APPROVED; STEP12 NOT_COMPLETED pending separate F12-03 approval, F12-04 merge and F12-05 independent stored-state review. R34 five bounded actual corrections verified; actual PARTIAL / exit 1; full_inventory_verified=false; Production HOLD; Auto Deploy DISABLED. Current product commit 1ff0695db48bdb11b8c830d431eeb8c5f72829af and installed release v0.5.53-1ff0695db48b are distinct from document HEAD. See [current freeze record](UNIVERSAL_LOCAL_STEP12_FINAL_FREEZE_2026-12-13.md), [live acceptance](UNIVERSAL_LOCAL_STEP11_LIVE_ACCEPTANCE_2026-12-13.md), [operator manual](PERSONAL_LOCAL_OPERATOR_MANUAL_V053.md), [operator command defaults](OPERATOR_LOCAL_COMMAND_DEFAULTS_2026-12-13.md), and [current residual overlay](UNIVERSAL_LOCAL_UC_R2_RESIDUAL_2026-12-13.csv). All text below is preserved historical material where it describes earlier pending/unauthorized states; no new live action or Main merge authorized by this candidate.

# PVE DeepAudit — Universal Local Read-only Auditor Charter (UC-2026-12-08)

Status: OPERATOR_APPROVED_SCOPE / SOURCE DEVELOPMENT AUTHORIZED. Approval is the operator's 2026-12-08 request to adopt the prior proposed direction and classify all existing repository assets. This does not certify an implementation, release, host audit or deployment. Applies to the new local mode, not retroactively to the installed v0.5.51 or any existing signed policy, ledger, credential, or remote mode.

## 1. Mission and precedence

PVE DeepAudit is a host-native, environment-independent, maximum-available, evidence-first, read-only inventory and diagnostic tool for Proxmox VE. Prioritize single-node PVE 8/9 initially; identify cluster metadata visible from the local node without silently accessing remote nodes. Cover physical hardware, host OS, PVE infrastructure, storage, network, all discovered VM/LXC (including stopped), reachable guest OS, packages, services, processes, runtime and generic application/configuration/data-path relationships. Service-specific authentication, business data and application-specific command/API adapters are deferred until HomeLab Blueprint is complete. No requirement for full upstream parity unrelated to that mission. Existing standard infrastructure CLI (PVE, ZFS, LVM, systemd, package managers, Docker/Podman) is allowed after reviewing exact read semantics. Do not confuse generic detection with service-specific authenticated audit.

This amendment supersedes previous mandatory pre-persistence privacy projection, local per-operation/target signing/approval/reservation/Claim, mandatory registration/mTLS/PBS credential prerequisites, global failure on ordinary independent collection errors, and source scope freeze, ONLY for the new independently implemented local mode. Previous policies, historical results, immutable release/Control, consumed ledgers, negative tests, legacy mode and installed artifacts remain unchanged. No replay, refund or migration of consumed approvals. Source work may proceed without separate approval for every reviewed fixed read; no actual new host audit, production signing, deploy, update, provisioning, key creation or change to live settings by this documentation PR. Actual operator launch of a future verified release is the one audit authorization; no intermediate approval for that run. Existing legacy access contracts are not weakened.

## 2. Normative policies

| ID | Requirement |
|---|---|
| UC-01 | Universal Proxmox detailed read-only inventory and diagnostics, not monitoring, repair or remote administration. |
| UC-02 | Host-native standalone local CLI; no mandatory external controller, server, cloud, AI or network transport. |
| UC-03 | Operator launches as root; fixed reviewed typed read operations, no arbitrary user/model argv, shell interpolation or AI root shell. |
| UC-04 | One explicit launch; automated capability discovery, selection, bounded scheduling and reporting; no per-target approval, signature, registration or reservation in local mode. |
| UC-05 | Discover hardware, installed tools, PVE versions, guests, OS, active runtimes/services and available routes dynamically. |
| UC-06 | Maximize applicable generic host/guest inventory; map official read-only endpoints and tools to collectors, tests and output, exclude unsafe or mutating GETs. |
| UC-07 | Defer service-specific credentials, app-specific CLI/API and business-data inspection; detect installation/runtime/config paths using generic OS/infrastructure observations. |
| UC-08 | Use existing running LXC pct and supported QGA capability/exec-status routes, fixed reviewed commands. Stopped or inaccessible guests get external inventory and explicit reasons; no automatic boot, agent install, mount, authentication workaround or new access path. |
| UC-09 | Persist each permitted observation promptly in protected local raw store before parsing/projection, with independent command/status metadata. |
| UC-10 | Stream raw stdout/stderr to disk, segment/paginate large output; preserve partial bytes, exit/truncation flags; use bounded disk/time/memory/concurrency and reserve. No silent truncation or oversized in-memory aggregation. QGA transport truncation separately detected. |
| UC-11 | Isolate ordinary per-command/target failures, preserve valid independent data, emit partial results. Unknown completion blocks that affected route; no blind retry or false termination claim; safe bounded retries only for proven read-only completed/never-started operations. Global abort only for unsafe integrity/resources or other actual global safety conditions. |
| UC-12 | Local raw evidence may retain environment identifiers, configuration/log metadata and incidental sensitive values. Do not target password/token/private-key extraction, credential stores or user business contents. Avoid indiscriminate filesystem or memory dumping; no following untrusted symlinks/special files. |
| UC-13 | Raw store private (0700 dirs/0600 files, exclusive secure paths, no automatic transfer). Separate normalized/private and explicitly minimized Safe Bundle; export fails closed if unsafe. Safe transformation failure cannot destroy raw observations. Never commit raw host data or upload automatically. |
| UC-14 | No intentional mutation of host/guest/storage/network/service state. Allow only audit output and unavoidable process/log/access side effects. No package install/update, service/socket activation, boot/stop/migrate, new mount, snapshots, scrub/test, backup/restore/verify/prune/GC, config/ACL/account/credential writes. Respect resource and device power constraints. |
| UC-15 | Separate collection from normalization, analysis, correlation, report rendering, verification and export; offline reanalysis without new host calls. |
| UC-16 | No hardcoded HomeLab VMID, CTID, paths, IPs, credentials or specific service dependencies. |
| UC-17 | Reviewed exact source/release digest, command registry, secure file I/O, manifest hashes and deterministic verification; retain release provenance and legacy signing separately. |
| UC-18 | Coverage ledger for planned/applicable/attempted/complete/partial/not applicable/unsupported/tool missing/access unavailable/auth required/stopped/timeout/truncated/failed/unknown. Never convert unknown to absent, zero or healthy. |
| UC-19 | Source/fixture/CI acceptance distinct from real PVE acceptance. Automatic deployment disabled; no new live audit under this amendment. |
| UC-20 | Freeze universal baseline after actual acceptance. Service-specific extensions are separate future work after Blueprint completion. |

## 3. Implementation boundaries

Target layers L0 hardware, L1 host OS, L2 PVE, L3 guest OS, L4 runtime, L5 generic service/configuration metadata and relationships. L6 application-specific authenticated/semantic inspection deferred. OS adapters Linux (Debian/RPM/APK/Pacman and common init), FreeBSD, Windows via existing capabilities; unsupported platforms explicit. Inventory installed vs running vs enabled vs reachable independently. Read local PVE-known PBS metadata; independent PBS remote authentication and application-specific inspection deferred. Existing local metadata does not prove remote TLS/ACL/restore.

Raw writer contract: private run ID and per-operation/target IDs, start record, streamed chunks or bounded individual files, fsync/checkpoint where warranted, atomic final metadata, bytes/hash/exit/timeout/truncation/error state, manifest completeness and interruption recovery; no overwrite or follow symlinks, safe quota and no disk exhaustion. A failed parser can refer to protected raw bytes without publishing them. Interrupted run has recoverable manifest and never becomes complete by omission. Avoid plaintext secrets in ordinary logs, filenames, CI or shared reports. No fixed small global size rejection of valid data; explicit bounded resources and partial evidence. Distinguish snapshot timing and observations from inference. QGA pagination/partitioning and truncation flags, no default guest temporary file writes.

## 4. Acceptance (AC-01–20)

AC-01 local CLI; AC-02 no mid-run interaction; AC-03 reviewed capability/endpoint map; AC-04 hardware detection; AC-05 guest inventory; AC-06 accessible guest interior; AC-07 OS/runtime detection; AC-08 service inventory; AC-09 topology/correlation; AC-10 immediate persistence; AC-11 no silent output loss; AC-12 per-operation failure isolation; AC-13 interruption recovery; AC-14 offline reanalysis; AC-15 explicit missing reasons; AC-16 no intentional mutation; AC-17 integrity verification; AC-18 raw/safe separation; AC-19 environment independence; AC-20 real acceptance on approved exact release. All are new target gates, not claims of PASS. Full scope is all applicable reviewed probes attempted or explicitly explained, not access to every inaccessible VM or credential-protected application. Fixture tests and actual disposable Linux and PVE compatibility evidence distinguished.

## 5. Development order

STEP 00 charter; STEP 01 full file disposition register + content/dependency verification; STEP 02 raw persistence and local runner first; STEP 03 hardware/host; STEP 04 PVE official read map; STEP 05 storage/network; STEP 06 LXC; STEP 07 QEMU/QGA; STEP 08 generic runtimes/services; STEP 09 correlation/report; STEP 10 integrated offline regression (large data, timeout, interrupted write, disk full, symlink, malformed records, failure isolation, raw/safe split, old mode regressions); STEP 11 separate exact verified real-host acceptance, one operator launch; STEP 12 universal baseline freeze. No speculative upstream feature race or unrelated deployment platform work. Preserve CI and current legacy tests; retirement of an obsolete assertion requires exact replacement proof, not deletion to make CI pass.

Baseline source: 9124549934fcf6d002d6eba017b63d2fd8e71f8b; tree 93f28cd1f6b704ffd2fd7690c518838f4a1b7570; installed v0.5.51 per prior operator evidence, failed integrated audits preserved, actual initial failure/call counts UNKNOWN. Production HOLD, auto deployment DISABLED. File classification is a migration decision register, not an implementation or semantic audit of every line. [Register guide](UNIVERSAL_LOCAL_MIGRATION_2026-12-08.md) and [exact file inventory](UNIVERSAL_LOCAL_FILE_REGISTER_2026-12-08.csv).


## 2026-12-10 — operator-approved UC-R1

[UC-R1-2026-12-10](UNIVERSAL_LOCAL_GOVERNANCE_AMENDMENT_2026-12-10.md) governs risk-based verification responsibility and finite STEP01-D/02 exit, without changing UC/AC safety requirements, prior evidence or current completion flags. See [gate crosswalk](UNIVERSAL_LOCAL_COMMON_EXIT_GATE_2026-12-10.csv) and [residual responsibility overlay](UNIVERSAL_LOCAL_RESIDUAL_RESPONSIBILITY_2026-12-10.csv). Historical status rows are not promoted by adoption.


## 2026-12-11 — operator-directed UC-R2

[UC-R2 personal-server essential-safety amendment](UNIVERSAL_LOCAL_PERSONAL_USE_AMENDMENT_2026-12-11.md) supersedes the applicable Local-only threat-model and verification burden where explicitly stated, without changing prior evidence or authorizing live operations. Existing legacy and installed controls remain unchanged.


## 2026-12-11 — current UC-R2 closure and STEP11/12 handoff

Current authoritative status: **STEP10 COMPLETE_UC_R2_OFFLINE** on accepted product `d37e8f67a54af0a0f149579231896811a213626c` / tree `07fb646cba1f4a23fb29a898819f7ba580d177ac`; 16/16 product workflows, 23/23 jobs, 12/12 required Local workflows, all ten G10 gates PASS_UC_R2_BOUNDED. Closure record `a3e4f757782ef296393b2678175f13817265937c` is documentation-only. The standard personal profile is personal-local-v2 via personal-audit; full_inventory_verified=false. Earlier pending or blocked text is historical, not current status. See [final acceptance evidence](UNIVERSAL_LOCAL_STEP10_UC_R2_EVIDENCE_2026-12-11.md) and [STEP11/STEP12 handoff](UNIVERSAL_LOCAL_STEP11_STEP12_HANDOFF_2026-12-11.md).

STEP11 NOT_AUTHORIZED; STEP12 NOT_STARTED; production HOLD; automatic deployment DISABLED. Existing Native install/update contract and trust anchors unchanged. Actual source review: release_management.native_exec invokes scan/native-family-scan; native_operator/native_enrollment audit-update therefore does not automatically exercise personal-audit. Do not count a Legacy scan as Personal Local acceptance; select and verify an authorized exact-source execution route before actual installation/audit. Existing Native installation instructions require reviewed merged source and signed bundles; no bypass or Main merge approval in this handoff. Review-only Ubuntu artifact 16487290929 remains pinned to d37e8f67, not a later documentation HEAD. README and this Native Kit document are manifest inputs; these explanatory document changes do not change the accepted product executable source or retroactively alter that archived Kit. A new Kit from a new commit has its own identity. No live access, signing, install, merge, deploy, or visibility change. No new product code or test changes.
