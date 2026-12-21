## 2026-12-13 — current UC-R2 v0.5.53 freeze reference (candidate)

STEP10 COMPLETE_UC_R2_OFFLINE; STEP11 COMPLETE_UC_R2_LIVE; A05 APPROVED; STEP12 NOT_COMPLETED pending separate F12-03 approval, F12-04 merge and F12-05 independent stored-state review. R34 five bounded actual corrections verified; actual PARTIAL / exit 1; full_inventory_verified=false; Production HOLD; Auto Deploy DISABLED. Current product commit 1ff0695db48bdb11b8c830d431eeb8c5f72829af and installed release v0.5.53-1ff0695db48b are distinct from document HEAD. See [current freeze record](docs/governance/UNIVERSAL_LOCAL_STEP12_FINAL_FREEZE_2026-12-13.md), [live acceptance](docs/governance/UNIVERSAL_LOCAL_STEP11_LIVE_ACCEPTANCE_2026-12-13.md), [operator manual](docs/governance/PERSONAL_LOCAL_OPERATOR_MANUAL_V053.md), [operator command defaults](docs/governance/OPERATOR_LOCAL_COMMAND_DEFAULTS_2026-12-13.md), and [current residual overlay](docs/governance/UNIVERSAL_LOCAL_UC_R2_RESIDUAL_2026-12-13.csv). All text below is preserved historical material where it describes earlier pending/unauthorized states; no new live action or Main merge authorized by this candidate.

README and Native Kit documentation are manifest inputs: newly generated review artifacts are not the archived accepted Kit. For Personal Local updates use the profile-specific adapter and PERSONAL-AUDIT confirmation, not the historical Legacy route. Do not reinstall the accepted release solely for a document change.

# 2026-12-08 — Universal Local audit direction (operator-approved)

**Current governing policy:** [UC-2026-12-08](docs/governance/UNIVERSAL_LOCAL_CHARTER_2026-12-08.md) and [migration register](docs/governance/UNIVERSAL_LOCAL_MIGRATION_2026-12-08.md). Host-native root, fixed read-only probes, one operator launch, immediate private raw persistence, separate Safe Bundle; service-specific authentication/commands deferred. This supersedes conflicting historical active scope/approval/privacy gates ONLY for the future local mode. Existing legacy contracts, installed v0.5.51, consumed records, prior evidence, read-only/no mutation, source integrity and CI remain preserved. Source/design work permitted; actual PVE audit/deploy/sign/credential changes not authorized. Automatic deployment DISABLED, production HOLD. STEP 00 scope approved; STEP 01 file inventory/disposition complete, semantic review incomplete. No implementation or live acceptance claimed. The remainder of this file is historical and must not override UC for new local mode.

---

# PVE DeepAudit

## 2026-12-02 — Native Root 기본 아키텍처 전환 (운영자 명시 결정, 최우선)

기본 배포는 PVE 호스트의 운영자 승인·서명된 불변 릴리스에서 root로 읽기 전용 수집·결정론적 분석·증거 및 기술 보고서를 생성하는 Native Root 모드로 전환한다. 기존 P0-1~6 진단·개인정보·UNKNOWN·검증 계약과 자율 GitHub 소스 개발/CI/PR은 보존한다. P0-G는 폐기 유지. 외부 protected Worker, 5개 Worker 계정, 이중 Python Rootfs, Worker release/approval 서명 및 Attestor는 기본 설치의 선행조건이 아니다. 기존 코드는 선택적 고급 모드로 보존하되 신규 자동 배포 승인·활성화 없음. Native root 코드 변경은 운영자 별도 검토·정확한 SHA/서명·승인 및 복구 계획 필수; 기존 L0~L2 비특권 Worker 예외를 root에 확장하지 않는다. AI root shell, 임의 명령, host/guest/PBS 설정 변경, 자동 복구·수리 금지 유지. Codex CLI/OAuth/API 키는 PVE root에 설치하지 않는다. 외부 AI는 검증된 최소화 보고서와 고정 검사 ID만 사용한다. 실제 원격 연동·게스트 전송은 EVIDENCE_DEPENDENT. Native Install Kit는 아직 미제작, 기존 Operator Kit v2는 기본 경로에서 대체 예정이며 PVE에서 실행 금지. 이번 전환은 설계 및 첫 의존성 경계 구현; 기존 비운영 Worker PASS는 Native 인수 증거가 아니다. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; AUTOMATIC_DEPLOYMENT=DISABLED. 아래 과거 Worker 전제·요구사항은 Native 기본 경로에 적용되지 않는다. [새 아키텍처 및 로드맵](docs/governance/NATIVE_ROOT_ARCHITECTURE.md).

## Current development stage and first-install decision

**Current stage: PREDEPLOY_P0_IN_PROGRESS; miniPC not installed.**
All `P0-1` through `P0-6` offline source/CI and required P0-5/6 runtime safety acceptance criteria must pass
**before** the initial operator-approved miniPC installation. This intentionally
moves the first-install milestone after full predevelopment of the common
collector/evidence/reporting safety contracts, without claiming actual host
configuration or vulnerability results before inspection.

[Fixed predeployment P0 roadmap](docs/ROADMAP_PREDEPLOY_P0.md) ·
[Latest development status and P0 issues](docs/DEVELOPMENT_STATUS.md) ·
[Next-chat handoff instructions](docs/NEXT_CHAT_HANDOFF.md) ·
[Operator acceptance](docs/governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md).

**Security note:** P0-G / independent GitHub governance verification is retired (#79, not planned). Use the existing account and ordinary CI; CODEOWNERS and any existing rules are optional defense in depth. Preserve signed provenance, least privilege, isolation, privacy, rollback and explicit first-install approval under P0-5/6 (#84).

## Final project objective and autonomous change boundaries

**Canonical end-state specification:** [Final audit goal, report deliverables, PREDEVELOPABLE vs EVIDENCE_DEPENDENT work, feature admission and stop rules](docs/PROJECT_CHARTER.md).

The goal is a **read-only, evidence-backed, detailed technical audit of the actual Proxmox host, every discovered VM/LXC and accessible in-guest OS packages, runtimes, Docker/services, dependencies, backup, security and storage**. AI code fixes and collector additions are subordinate to closing a demonstrated audit/coverage/reporting gap, not an independent race to implement upstream features. Per-host, per-guest and per-service detailed Markdown/JSON technical documentation, verified coverage, explicitly UNKNOWN findings and reproducible evidence form the final deliverable.

Source-green or merge-success is not a live guest audit. The project is *not* an autonomous hypervisor repair or generalized monitoring/platform-management product. See the mission/acceptance gate **before** starting any new optional feature or broad refactor. Operator authorization for new privileges or modifying the mission remains separate.

Evidence-first, **read-only by default** Proxmox VE single-host audit, written in Python 3.11+.

The scanner inventories the host and every discovered QEMU VM/LXC and records individual probe outcomes. It does not start, stop, reset, migrate, remove, or configure guests. Full internal inspection is **not** claimed when no safe access is available. Findings cite evidence IDs; missing or failed checks remain explicit.

## Standing read-only audit and independent non-root worker deployment (v0.5.41)

The independent operator-owned gate in `ops/worker/autodeploy.py` classifies
source changes L0–L4 and verifies separately signed CI/approval statements
against actual before/after signed release manifests. It can atomically
select a **non-root worker version only** when change level ≤L2 and every
gate passes; changes to the root broker, SSH gateway, policy or host are
never automatically deployed. This is source/CI implementation, **not**
an installed miniPC service or continuously running AI workflow.
The approval issuer, trusted worker runner and OS sandbox require separate
operator bootstrap.

[Formal standing authorization, signed attestation and rollout contract](docs/audits/STANDING_AUTHORIZATION_AUTODEPLOY_V0541.md).

## Pre-installation compatibility check (no Proxmox changes)

The standalone `ops/preflight/readonly_preflight.py` can be streamed over an
**already authorized operator SSH session** into `/usr/bin/python3 -I -B -`.
It uses fixed read-only metadata queries; it neither installs DeepAudit nor
changes SSH/systemd/VM/LXC/storage settings. It reports only minimized
PASS/BLOCK/PREPARE/WARN/UNKNOWN outcomes, and it **does not establish live
Proxmox guest/SMART/USB diagnostic correctness**. The old SSH ForceCommand
example and the new root broker service example are aligned to the same
operator-selected immutable release; these are **repository examples only**.

[No-install miniPC preflight command and acceptance matrix](docs/audits/HOST_PREFLIGHT_V0540.md).

## Operator-signed immutable release lifecycle (v0.5.40)

The **optional, manual-only** lifecycle provides `release-build` (clean Git
commit and tracked-source validation), `release-verify` (whole-bundle SHA-256
and OpenSSH detached signature), `release-stage` (root-owned versioned
installation), `release-plan`, and `release-switch` (explicit stopped-service
activation or strictly earlier-version rollback). The current and target
broker/SSH policy schemas must match; a private root-owned nonblocking file lock
prevents competing switches.

**No installation, online fetching, systemctl stop/start, automatic upgrade,
rollback, or host modification is ever triggered by Work or GitHub Actions.**
The release commands are **not** among the SSH gateway's seven accepted verbs.
An operator must separately bootstrap the trusted management CLI, provision
the pinned public-key trust anchor, and control root host service operations.

[Immutable release signing, deployment and manual rollback runbook](docs/audits/IMMUTABLE_RELEASE_V0540.md).
[Optional privileged root collection broker](docs/audits/PRIVILEGED_BROKER_V0539.md).

## Work Local dedicated SSH forced-command gateway (v0.5.38)

A dedicated OpenSSH forced-command key and `pve-deepaudit ssh-gateway --config
/etc/pve-deepaudit/ssh-gateway.json` permit **only seven exact, source-registered
remote verbs**: `capabilities`, `audit-stdio`, `audit-deterministic`,
`latest-findings`, `latest-coverage`, `latest-verify`, `latest-bundle`.
No remote shell, arbitrary flags/paths, service restart, file write outside
private audit evidence, raw evidence export or source auto-update is accepted.

Each remote audit holds a private nonblocking `flock`, so two SSH
sessions cannot concurrently execute the bounded scan. The gateway
reports `requires_sshd_disableforwarding=true` and
`sshd_forwarding_policy_verified=false` until an administrator
verifies actual SSH server configuration.

The gateway uses a **root-managed 0640** or self-owned 0600 operator JSON
policy; audit outputs and enum-only SSH invocation ledger remain in an
owner-only 0700 path. A local Work agent can interact with
`audit-stdio` using source-bounded JSON next-action decisions; verified
minimized results are fetched separately via `latest-bundle`.
The gateway cannot establish a private SSH connection or create an SSH key
by itself.

**Proxmox `pvesh` is root-only**. The recommended non-root account
cannot cover VM/LXC/PVE storage GETs through local `pvesh`; such results
remain UNKNOWN until the optional v0.5.39 root-owned read-only broker is
separately installed and verified by an operator, or a scoped Proxmox HTTPS API token exists. The gateway refuses root execution
unless a private operator policy **explicitly** enables `allow_root`.
No root SSH access is automatically enabled and no `sudo ALL` exemption
is added. ForceCommand alone cannot disable TCP or agent forwarding:
the supplied OpenSSH Match/authorized_keys examples must be applied
and verified by the miniPC administrator.

[SSH gateway implementation, negative tests and PVE installation steps](docs/audits/SSH_WORK_GATEWAY_V0538.md).

## Adaptive Work-driven dynamic read-only audit (v0.5.37)

v0.5.37 adds an 8-family adaptive audit tool with **source-discovered**
VM/LXC, SMART/USB SAT/RAID, Docker, PVE storage/content, backup, network and
optional PBS read-only metadata scopes. A trusted external AI model may decide
the **next family only**, not VM IDs, device paths, storage selectors, shell
arguments, PBS endpoints or credentials.

```bash
# Owner-only dedicated audit directory must exist before starting.
pve-deepaudit ai-audit-loop --output /var/lib/pve-deepaudit/audits \
  --rounds 8 --decision-provider deterministic
# Work Local/SSH external AI can stream JSON action decisions over stdio:
pve-deepaudit ai-audit-loop --output /var/lib/pve-deepaudit/audits \
  --rounds 8 --decision-provider stdio
```

The stdio protocol requests `{"next_action":"inventory"}`, then another
strict one-key JSON response every round. Requests disclose **only** completed,
pending family names, explicit statuses, aggregate inventory counts,
and fixed registered diagnostic rule/severity counts. Each domain has its own
`autonomous-<family>` coverage record. Arbitrary report prose, host paths and
source identifiers are **not** passed to the model. After the last turn,
stdio prints a minimized `audit-complete` summary without a report path;
retrieving a report requires an operator-side verified export.
Decision events are persisted through the mandatory
`direct_evidence.record_direct` projector, with run-local HMAC. It is not an
always-on LLM daemon: without a connected Work/Codex worker,
`deterministic` is a bounded policy-based fallback, **not AI inference**.

Key limits: up to 8 rounds, 96 read probes and 600 seconds wall time.
Local identity confidence and incomplete/failed source coverage remain
UNKNOWN; PBS requires separately pre-provisioned private operator JSON.
Root/guest host writes, SMART self-test, PBS restore or arbitrary shell
are never introduced. Read-only storage/PBS checks can still cause I/O.

**Work↔miniPC live SSH credentials/connection and automatic re-deployment
have not been configured by the repository**; GitHub CI is synthetic.

[Work/GitHub connection and autonomous source-fix/re-audit procedure](docs/audits/WORK_GITHUB_LIVE_LOOP_V0537.md).

## AI autonomy with explicit separation of host and source permissions (v0.5.36)

The operator authorizes **AI-guided observation** without one-by-one probe
approvals and full **add/update/delete/refactor** rights to the Git *project*,
not to a live Proxmox host, guests, PBS, services, disks or configurations.

```bash
# Safe static metadata: can run offline. Inspect allowable targets and I/O risks.
pve-deepaudit ai-probe-catalog
# The dedicated output parent must be pre-created, owner-only, mode 0700.
# Example on authorized audit execution host: records a new private evidence run.
pve-deepaudit ai-probe --probes pveversion cpu free failed-services \
  --output /var/lib/pve-deepaudit/audits --timeout 20
# After the run, use verify, ai-tool and export-safe-bundle from v0.5.35.
```

- Agent chooses named fixed read-only probes, order and follow-up batches
  autonomously (up to 16 per batch). Execution still passes immutable
  `SafeRunner` policy, evidence routes, HMAC privacy projector and private
  report persistence. It cannot supply arbitrary shell text or host write
  operations; `ai-probe` does not accept QEMU/LXC dynamic selectors, guest
  execution or PBS tokens. Read-only can cause storage I/O or spinup.
- `AGENTS.md` provides standing authorization to an **already connected**
  source-code agent to edit or delete repository files, run RED/GREEN CI,
  create PRs and merge when both Python checks pass. Source edit rights
  **never authorize live host changes or self-deployment**.
- This release is a **safe execution interface**, not a continuously running
  AI decision engine. A separate authorized Work/Codex worker must actually
  connect to the CLI and GitHub to make independent decisions.

[Scope and runtime limitations](docs/audits/AUTONOMOUS_READONLY_V0536.md).

## Pre-live AI audit P0 tools (v0.5.35)

v0.5.35 provides a **nonexecuting**, externally usable interface above the
existing read-only evidence layer. It does **not** grant AI direct host access,
invoke arbitrary shell commands, or make the current `scan` zero-I/O.

```bash
# Safe on any machine: source-only advisory, NEVER runs any probes.
pve-deepaudit plan-scan --profile baseline
pve-deepaudit ai-tool get_capabilities
# After an independently approved/finished scan:
pve-deepaudit verify /absolute/private/run
mkdir -m 700 /absolute/private/ai-export
pve-deepaudit export-safe-bundle /absolute/private/run --output-dir /absolute/private/ai-export
pve-deepaudit ai-tool verify_run --run-dir /absolute/private/run
pve-deepaudit ai-tool get_findings --run-dir /absolute/private/run --limit 50
pve-deepaudit ai-tool get_coverage --run-dir /absolute/private/run --limit 50
pve-deepaudit ai-tool read_evidence --run-dir /absolute/private/run --evidence-id 0001
```

- `plan-scan` reports the **known categories and possible storage/guest/API effects** of a default scan; discovery-dependent commands cannot be listed exactly before contacting a live host. It is advisory and *not* an automatic safety gate for `scan`.
- `export-safe-bundle` writes exactly one 0600 `ai-safe-bundle.json` file to an **existing absolute directory outside the run**, refuses overwrites/symlinks, and verifies the evidence manifest before writing. Dynamic labels, findings prose, raw stdout/stderr and command arguments are withheld. The output contains finding rule code (only if source-registered), severity, bounded counts/status, canonical run-local evidence IDs and integrity hashes. **It does not copy raw evidence files.**
- `ai-tool` exposes only six closed read functions (capabilities, plan, findings, coverage, evidence *metadata*, verification). It never runs `SafeRunner.run`, `pvesh`, `pct exec`, Codex, SSH, or an API write. This first release intentionally has **no** arbitrary probe method or autonomous analysis/execution.
- `verify_run` proves local evidence hash and reference integrity, **not** third-party authenticity; externally anchored authenticity requires a separately controlled attestation key. AI export intentionally minimizes diagnosable detail and cannot independently prove the operating system, disk health or backup restorability.
- The existing `scan` may perform storage-backend reads and wake idle devices despite `--wake-disks` being disabled; obtain operator approval for physical-host execution. This release executes no actual PVE/PBS/HDD probes.

[Detailed P0 security/accuracy audit](docs/audits/AI_P0_SAFE_TOOLS_V0535.md).

## Whole-report typed envelope contracts and runtime differential (v0.5.34)

- [v0.5.34 security and accuracy audit](docs/audits/REPORT_SCHEMA_RUNTIME_V0534.md): the five remaining top-level envelopes (`summary`, `findings`, `coverage`, `adapters`, `evidence_manifest`) now have **source-anchored, typed contracts (45 declared field/type pairs)** and a mandatory CI schema-inventory gate. They are tracked separately from the **existing 29 metric/topology areas and 768 AST-derived field cases**, which have not been removed.
- The guarded projector rejects Boolean/float guest identifiers rather than leaking an ambiguous numeric value. Canonical guest evidence references are preserved **only when they refer to an ID in the current report's evidence manifest**; unrelated free text continues through per-run HMAC projection.
- **16 synthetic, externally inert scenarios** invoke the actual CLI collector/analyzer pipeline, capture its in-memory result, and compare it to the durable JSON and evidence references. A separate audit summary records only **observed typed field paths and actually called production functions**; these counters are not inferred from static registrations. Diagnostic 0, False, None, missing and UNKNOWN are differentiated.
- Python 3.11/3.13 CI checks the typed contract, original 29-domain schema drift, full unittest suite, command allowlist and persistence AST inventory, JSON/Markdown/HTML, and mock CLI smoke. These tests do not grant broader data-read permissions, attest hardware accuracy, exercise live PVE/PBS endpoints, or prove every non-executed analyzer branch.

## Automatically generated source-backed report differential tests (v0.5.33)

- [Independent v0.5.33 audit](docs/audits/AUTO_REPORT_SCHEMA_DIFFERENTIAL_V0533.md): all **27 current CLI metric producers plus storage and network topologies** have a pinned, source-checked schema registry; **31 producer modules / 29 report domains / 768 per-field automatically generated differential tests**. CI rejects new or stale statically emitted fields and any new unregistered report domain.
- The production report projector retains reviewed source-scoped structural keys without leaking untrusted string values, numeric guest IDs or dynamic JSON keys. Distinct run-private graph HMAC domains preserve links between block-device nodes/edges and interface/bridge graph references. Legacy v0.5.32 source declarations remain compatible.
- **75 production Python modules / 39 classified persistence-or-process AST candidates / zero unclassified**, plus 29-domain field registry verification. The existing 39-site persistence baseline remains pinned.
- Python 3.11/3.13 each pass **1,534 unittest cases** including the auto-generated field cases and an entirely inert, network/subprocess-blocked invocation of the real `cli.scan()` analyzer and report writer; the JSON/Markdown/HTML and offline verifier boundaries remain tested.
- Scope: AST-derived field declarations can include source input keys as well as output keys; they do not certify that every runtime branch emitted those fields. The inert mock exercises actual production analyzer/report code in unavailable-source conditions, not real PVE/PBS/HDD success, failure, or permission branches. External Codex caches and OS-level persistence remain unverified.

## Privacy × diagnostic semantic parity and indirect persistence audit (v0.5.32)

- The new [v0.5.32 independent privacy/diagnostic and indirect-sink audit](docs/audits/PRIVACY_SEMANTIC_PARITY_AND_INDIRECT_SINKS_V0532.md) documents synthetic RED/GREEN differential tests, schema preservation, and unresolved external-executor risks.
- **74 production modules / 39 AST I/O or process candidates / 0 unclassified.** The 39-callsite baseline is also pinned, so a second call within an already registered function requires review. Compared with the v0.5.31 baseline of 32 candidates, the inventory now accounts for import aliases, bound writers, selected dynamic `getattr` and `functools.partial`, `io`/`shutil`/`tempfile`/`logging` and subprocess boundaries. This is *not* runtime I/O or branch coverage.
- Smart-device thresholds, PBS verification and UNKNOWN-versus-zero, backup proof, guest runtime/pending, network and storage-risk metrics keep reviewed source-specific semantic keys, not a global arbitrary-field allowlist. Numeric/boolean diagnostic facts and valid evidence references remain intact.
- Direct evidence now HMAC-protects numeric VMID/CTID and principal selectors, sharing the run key with the command/report boundary for same-run joins. Source-defined static finding explanations retain meaning; untrusted free text/dynamic JSON names stay pseudonymized. Offline verifier errors withhold arbitrary injected labels but retain valid internal evidence IDs.
- Tested in GitHub Actions on Python 3.11 and 3.13, 759 unit tests each, plus inventory and mock CLI scan/verify. Actual PVE/PBS devices, runtime logging/caches of Codex or other subprocesses, host filesystem/swap and third-party code remain unverified and require separate operator-led testing.

## Pre-persistence privacy boundary for every local file sink (v0.5.31)

- Full production AST inventory: **74 modules, 32 file-I/O/persistence callsites, zero unclassified**; new callsites fail CI unless explicitly registered (`tools/audit_persistence_sinks.py`). Static inventory does not prove 100% runtime branch coverage.
- Project JSON, Markdown, HTML, directly-written EvidenceStore metadata, and AI analysis through schema-aware pre-persistence projections. Unknown free text and dynamic JSON keys are HMAC-pseudonymized; bounded numeric/bool statuses, SMART attributes, evidence links, and source-owned rule identifiers remain interpretable.
- AI model free-text output is not persisted. Only constrained observation codes with valid evidence IDs are accepted; otherwise the saved state is UNKNOWN.
- No actual PVE/PBS/HDD side effects were exercised. For the per-module write map, trust limits, tests, and schema compatibility, see [v0.5.31 persistence audit](docs/audits/ALL_PERSISTENCE_PATHS_V0531.md).

## Source-wide UNKNOWN anti-promotion regression matrix (v0.5.26)

- Classifies **all 71 Python source modules**: 44 deterministic analyzers, seven untrusted import/acceptance boundaries, six cross-layer analyzers/report functions and 14 supporting infrastructure files. The source-inventory test fails CI on any unclassified new source file.
- Runs **45 empty/unavailable-source probes** over the 44 direct analyzer families, **25 malformed projector cases** and **eight invalid external input boundary cases**, plus targeted red/green tests against actual false-positive results. This is a source-family safety baseline, not 100% function/branch or real-host certification.
- **No data is unavailable, not healthy:** repaired storage activation/trend, Docker source status, cumulative network/disk counters and their CLI coverage, over-budget network topology, invalid mdstat and disk-by-id source strings.
- **Backup status is tri-state:** malformed/conflicting enabled/disable/calendar values now yield UNKNOWN, not enabled or unscheduled. Unknown counts stay null in backup proof and explicit UNKNOWN findings; unrequested inclusion and empty expectation policy cannot masquerade as partial success.
- Offline report diff now recognizes `partial → unavailable` as coverage degradation, not resolution. Existing read-only allowlist, disk standby behavior and HMAC evidence boundaries remain unchanged.
- Code-level trace, counterexamples and limits: [v0.5.26 UNKNOWN audit](docs/audits/UNKNOWN_ALL_ANALYZERS_V0526.md).

## Cross-domain UNKNOWN integrity (v0.5.25)

- **UNKNOWN never implies success:** PVE current status that is only `unknown`, invalid pending summaries, failed/omitted guest GETs, and unsupported P0 source states cannot increment semantically verified coverage. An unknown runtime state with observed gauges generates a separate UNKNOWN finding.
- **Cross-domain PVE coverage:** disagreeing `/cluster/resources` and `qm/pct list` inventories cannot coexist with a `guests=complete` domain. Backup semantic UNKNOWN findings prevent command-level `backup=complete`.
- **PBS metadata:** all-denied/failed GET collections are `unavailable`, not `partial`; incomplete group counts remain `null` with `PBS_GROUP_SNAPSHOT_COUNT_UNKNOWN`, `observed`/ `incomplete` counters and `successful=0` for count verification.
- **Portable reports:** JSON `null` and false completeness assertions survive HMAC projection and appear alongside UNKNOWN findings in Markdown/HTML; no restore or integrity proof is inferred.
- Test-first cross-domain audit: [P0 UNKNOWN propagation notes](docs/P0-UNKNOWN-PROPAGATION-V0525.md), including initial red and full green CI evidence. No new Proxmox/PBS commands or additional system access.

## P0 read-only counterexamples and fail-closed repair (v0.5.24)

- **PVE pending and runtime:** malformed dict entries, conflicting keys and unsupported deletion markers fail closed instead of being reported as zero pending changes; a current-status payload without recognized state/gauges is UNKNOWN.
- **Guest coverage at safe limits:** the bounded first-256 pending/current GET budget is unchanged; omitted guests appear as `not-collected:limit` with explicit attempted/success/failed/skipped counts and `GUEST_RUNTIME_COVERAGE_LIMIT` (UNKNOWN). Full-guest coverage is not claimed.
- **PBS group counts:** missing or malformed `backup-count` no longer becomes zero. Reports distinguish exact `reported_snapshots` from `known_reported_snapshots`, unknown-group counts and caller-visible completeness; ACL-hidden namespaces are never asserted complete.
- Synthetic red tests failed on [CI 43385171520](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43385171520), before fixes; green regression passed on [CI 43385429274](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43385429274). See [source and test audit](docs/P0-READONLY-CONFIDENCE-V0524.md).
- No new external requests, tests on production hardware, storage writes or restore/verify operations.

## Official Proxmox source P0 parity (v0.5.19)

- **Backup job disks:** bounded read-only `GET /cluster/backup/{id}/included_volumes` for up to 16 jobs; report observed excluded disk slots without retaining raw job IDs, guest names, volume IDs or arbitrary inclusion reasons.
- **Storage plugin semantics:** read-only caller-visible per-node status and guest references; pinned `pbs`, `lvmthin`, `zfspool`, and `dir` content capability rules. An inactive referenced store is a warning; missing or hidden stores, LVM-thin linked clone ancestry and volume deletion safety are **not proven**.
- **PBS snapshot last verification:** optional `--pbs-snapshot-target DATASTORE[/NAMESPACE]` up to 8. Strict TLS, bounded GET, per-scan snapshot HMAC, no raw namespace identifiers. Stores last **reported** verification status; does **not** execute verify jobs, chunk checks or restores.
- **PBS API version:** for optional snapshot targets, read-only GET /version with major.minor family recorded. PBS 4.2 current documentation is the primary reference; the `proxmox/proxmox-backup` GitHub mirror is historical PBS 3.2. **Live PBS 4.x API compatibility is still unverified without real host testing.**

No mutating Proxmox operations or automatic USB disk wakeups were added.
[Official source comparison, supported fields, open acceptance gates](docs/P0-OFFICIAL-SOURCE-PARITY-V0519.md).

## Pre-persistence source privacy and per-scan HMAC (v0.5.18)

Based on an explicit four-domain data-provenance audit:
- **lsblk / smartctl (+ udev, NVMe CLI and PVE node disks):** persist only
  schema-allowlisted health, transport, numerical SMART/ATA/NVMe evidence.
  Raw serial, WWN, disk-by-id aliases and nonstandard mountpoint strings
  are replaced by per-scan HMAC or removed *before* writing evidence.
- **QEMU/LXC configuration:** preserve a transient in-memory analysis
  view for volume references, LXC mount types, backup=0, VLAN and other
  read-only detections. Persist/export an independently projected config
  with volume/host/device paths and free-form tags HMACed.
- **Backup jobs, uncovered guests, task pages and task logs:** persist
  HMAC job/pool/storage/node and VMID selectors, HMAC UPIDs, and
  HMAC guest IDs for normalized finished/failed log events. Runtime
  selection and UPID association use the transient view only.
- **Report export:** separate HMAC-reduced copy of guests/disks/topology/
  finding targets with an explicit fail-closed identifier-leak audit.
  The source privacy key is generated per run and not saved.

**Compatibility/security tradeoff:** per-run private IDs cannot prove that
two separately generated reports describe the same physical disk, so
cross-run serial/WWN SMART trends remain **UNKNOWN**, not silently treated
as observed continuity. Device model/firmware labels, node/VM IDs and
kernel device names can remain as non-secret operational identifiers, and
other PVE/Linux/third-party adapters are **not certified anonymous**.
Never publish evidence or reports without a separate privacy review.

[Source-to-evidence-to-report provenance matrix and limitations](docs/PII-PROVENANCE-AND-HMAC-BOUNDARIES-V0518.md).

## Independent security and cross-feature correctness audit (v0.5.17)

Security hardening after v0.5.16: path-to-projection binding for all
allowlisted Proxmox API GETs and sensitive fixed commands; pre-persistence
redaction of per-account token GET arguments; HMAC minimization of
Administrator ACL principals and paths; complete nested P0/P1 metric
evidence-reference integrity; conservative mixed pool-selection behavior;
and explicit failed-guest warning even with conflicting completion log lines.
Malformed pool VMIDs now remain UNKNOWN rather than raising TypeError.

All changes remain **read-only**. Important residual privacy exposure:
other generic PVE/SMART/lsblk evidence can contain raw serials, WWNs,
guest identifiers or storage paths. Reports and evidence files should
**not be shared publicly** without a separate redaction review.
[Pinned audit, tests and residual risk register](docs/INDEPENDENT-SECURITY-CROSS-AUDIT-V0517.md).

## P1 ZFS by-id and Pool.Audit evidence (v0.5.16)

Two additional **bounded, read-only** P1 capabilities:
- **P1-09 / F07:** fixed `ls -l /dev/disk/by-id` directory-metadata
  probe with per-run HMAC minimization of WWN/serial symlink aliases.
  Correlates ZFS HMAC vdev aliases with uniquely corroborated SMART disk
  identities; collisions or missing identity remain UNKNOWN. It does
  **not** prove replug stability, pool integrity or restore success.
- **P1-10 / F09:** authenticated Proxmox `GET /pools --poolid ...`
  capped to 16 job-referenced pools; Pool.Audit-denied results stay UNKNOWN.
  Exact command options and per-run pool HMAC binding are mandatory.
  Raw pool names, member names, comments, and storage metadata are
  discarded before evidence persistence. The selected member list can
  qualify guest **schedule intent**, never prove backup execution.

The scanner does not automatically run ZFS scrub/repair or spin up disks
for SMART tests. `--volume-inventory` remains disabled by default.
OpenZFS `-j` JSON schema parity, stable by-id aliases across UASP
replug, PVE calendar/DST parity, and real PVE/PBS verification remain
outstanding.

[Source-backed P1 iteration 2–3 report](docs/P1-ITERATIONS-V0516.md).

## P1 staged read-only source-accuracy improvements (v0.5.15)

- **P1-07 / F08:** new bounded `guest_backup_log_samples` report and
  `BACKUP_SAMPLED_GUEST_LOG_FAILURE`. Only samples whose task UPID digest
  matches the projected log are associated with a QEMU/LXC guest. A
  `Finished Backup` line is never an artifact or successful restore proof.
  Conflicting lines and absent task terminal status remain uncertain.
- **P1-08 / F05:** PVE node/guest config, Linux bridge VLAN membership,
  nftables structural data, and effective firewall/packet forwarding are
  independent evidence layers. A VNet whose zone is absent from the
  caller-visible SDN view produces an UNKNOWN warning, not an asserted
  broken network. No rule simulation, packet injection or VM modification.

The diagnostic remains read-only and does not claim complete task coverage,
effective firewall enforcement, SDN dataplane success, or restored backups.
[Regression tests](tests/test_p1_f08_f05_followups.py) use synthetic data
and do not run physical PVE/USB/SDN acceptance.

## P1 evidence-correctness wave 1 (v0.5.14)

P1 development began from the v0.5.13 pinned upstream re-audit.
Implemented four source-bounded, read-only improvements: **PBS visible
per-artifact last verification failure warning (F03)**, **HMAC-sanitized
linked-clone parent-volume references (F04)**, **task page total/terminal
mismatch and impossibly short/extra pages (F08)**, and **PVE scheduled
next-run/repeat-missed declaration parsing (F09)**. Task page evidence is
never treated as global gap-free history, and no last-verify success is
treated as restore proof. Extra image/rootdir volume GETs remain
explicitly opt-in through `--volume-inventory` (may wake disk hardware).

[14-item ranked P1 roadmap and implementation ledger](docs/P1-REPRIORITIZATION-V0514.md).
Physical PVE/PBS, USB SAT/UASP, packet reachability, and restore
acceptance remain unverified. 14 candidates are tracked; only the
first four code-oriented items are implemented in this wave.

## Source-audited P0 semantics (v0.5.13)

Seven P0 features were re-audited against **pinned Proxmox official source,
selected upstream functions, data models, and upstream test cases**.
Four material corrections resulted: single-content PVE storage inventory
GETs for `images` and `rootdir` (never the invalid comma-joined filter);
sanitized PBS backup-per-artifact last-verification state without a restore
claim; node-constrained vzdump guest selection; independent OpenZFS
`errors: N data errors` detection and **pre-persistence removal of raw
ZFS error-file paths and opaque vdev identifiers**. The former P0 read-only
policy and opt-in `--volume-inventory` remain unchanged.

[Full pinned function/data model/test source comparison](docs/P0-SEVEN-UPSTREAM-SOURCE-PARITY-V0513.md).
No upstream Perl/Rust/Go tests or physical PVE/PBS/USB acceptance was
executed; generic CI exercises synthetic evidence fixtures only.

## Previously implemented scope (v0.5.12)

**P0 assurance release:** This version adds seven bounded native diagnostics:
(1) backup schedule/task/artifact/PBS verify/restore proof ladder;
(2) optional HMAC-minimized PVE image/rootdir volume-reference candidates;
(3) VLAN guest port membership and explicit firewall configuration contradictions;
(4) ZFS vdev historical counters with md RAID/LVM context;
(5) backup task pagination order, range and total-hint uncertainty;
(6) per-guest backup schedule versus sampled execution/freshness evidence;
(7) SMART device-reported normalized thresholds, collision warning and
model/firmware-gated ATA raw trend comparisons.

The scanner remains **read-only**. Storage volume inventory is **disabled by
default** because even a read-only API metadata enumeration may wake sleeping
USB DAS drives. To explicitly opt in, use `--volume-inventory`. Any
unreferenced volume is only an **unknown-risk candidate**, never a safe deletion
target. ZFS reported vdev error-row sums may double count parent/pool counters;
backup verification and restore, network reachability, real kernel isolation,
and PVE 8/9/USB acceptance remain unproven.

See [v0.5.12 P0 implementation and regression audit](docs/P0-SEVEN-IMPLEMENTATION-V0512.md).

## Previously implemented scope (v0.5.11)

**Upstream function-level implementation:** The [v0.5.11 Top-10 implementation ledger](docs/UPSTREAM-TOP10-IMPLEMENTATION-V0511.md) records 40 source-inspired behavioral regression transpositions and their live acceptance limitations. This release adds strict backup task response validation and frozen cutoffs; caller-visible per-account MFA correlation with ephemeral HMAC; SMART normalized/raw/threshold and same-firmware history observations; static LXC ID-map checks; sanitized QGA metadata; and configuration-only SDN/VNet/trunk observations. A passing CI suite does **not** prove real backup integrity, restore success, complete task/user inventory, actual guest mount permissions, network reachability or Codex kernel sandbox enforcement.

| Area | Native collection |
| --- | --- |
| CPU / RAM | PVE node status, lscpu, uname, free, sensors (if installed) |
| Disk / storage | lsblk, df, pvesm, SMART by discovered device |
| NVMe / ZFS / LVM / RAID | nvme smart-log, zpool/zfs, pvs/vgs/lvs, md RAID resync/recovery state and SMART standby separation |
| Network / USB | ip address/route, listening sockets, lsusb -t, UAS provenance limits, USB disk identity and observed md RAID member ancestry |
| Errors / services | journal warnings, failed systemd units |
| PVE HA / replication / Ceph | Fixed read-only official GETs, permission-scoped status counts and explicit error/health signals; pre-persistence redaction of node/resource/FSID identifiers |
| Docker | host docker ps -a, opt-in running LXC docker ps -a |
| PVE security | legacy/nft service and sanitized nft table/hook/rule counts, certificate file and GET metadata, loopback TLS SHA-256, optional expected SAN match, time sync, core services, projected active/disabled TFA and token scope |
| Backups | jobs and artifacts, Sys.Audit-scoped tasks with 90-day bounded pagination (5 × 200), duplicate UPID/incomplete page detection, optional offline PBS/host configuration/restore assurance |
| Guests | cluster resources + qm/pct fallback, guest configs |
| VM internal | QEMU Guest Agent OS, filesystem and network metadata if running and accessible |
| LXC internal | fixed read-only os-release, uname, df, services, Docker probes (opt-in) |
| External results | Generic, data-only JSON finding adapter |
| AI | Optional non-root Codex CLI with ChatGPT OAuth, no OpenAI API key |
| Output | Hashed private evidence, JSON, Markdown, self-contained HTML |

This is an **initial functional foundation**, not a verified full security benchmark, disaster recovery test, continuous performance monitor, or guarantee of full guest visibility. SMART tests are not initiated and a SMART query may wake disks. Successful backup tasks do not prove restorability.

## Installation on the PVE host

Review SECURITY.md first. Clone this private repository onto the PVE host and review the source before execution.

~~~bash
git clone https://github.com/mozzibara/PVE-DeepAudit.git
cd PVE-DeepAudit
# Remain on main; feature branches are not required for installation
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/pve-deepaudit doctor
~~~

On a Proxmox host with audited permissions, run a baseline collection. Root permissions may be necessary for SMART, local system logs, and guest configuration visibility. **Do not run Codex as root.**

~~~bash
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs
~~~

Optional extended LXC inspection, *only with explicit authorization*:

~~~bash
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs --guest-probes
~~~

The scanner writes the returned unique report directory with mode 0700 and evidence files 0600. No network services are opened. Do not commit audit reports to Git.

## Offline integrity verification

After scanning, verify that evidence files still match the SHA-256 manifest and that finding IDs resolve:

~~~bash
sudo .venv/bin/pve-deepaudit verify /var/lib/pve-deepaudit/runs/YOUR-RUN-ID
~~~

This checks the integrity of **saved, redacted** evidence only; it is not a signature of the original machine state. It does not assert that any diagnostic is healthy.

## PVE 8/9 acceptance (real hardware pending)

After scanning independently on each real PVE 8 and PVE 9 host, run:

~~~bash
sudo .venv/bin/pve-deepaudit acceptance \
  /var/lib/pve-deepaudit/runs/YOUR-RUN-ID --expect-pve-major 8
# Change 8 to 9 for the PVE 9 host.
~~~

The command rechecks saved evidence hashes, reported version, read-only
command consistency and required probe presence. A successful result has
state=needs-operator-review: it is **not** an actual PVE integration pass.
Physical USB/UASP, externally served TLS, permission-scoped task visibility and
backup recovery require operator validation. v0.5.1 adds stricter optional
offline gates:

~~~bash
# Scan on an actual PVE host; use the name used in its browser URL.
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs \
  --management-host pve.example.invalid

# Check exact report_dir returned by scan:
sudo .venv/bin/pve-deepaudit acceptance /var/lib/pve-deepaudit/runs/YOUR-RUN-ID \
  --expect-pve-major 9 --require-sys-audit --require-live-tls \
  --require-tls-san-match --require-usb --require-usb-smart
~~~

These flags reject insufficient evidence, not grant a real-host certificate.
See docs/VERIFICATION-PLAN.md.

## Codex OAuth analysis (separate unprivileged account)

Use a **dedicated non-root, no-sudo** OS user with no access to the PVE management socket, Docker socket, or guest control commands. Install Codex CLI there, authenticate interactively with ChatGPT OAuth using the official Codex login flow, and check that login works. The scan phase itself is fully independent of Codex.

~~~bash
codex login
codex login status
~~~

Copy the newly generated report.json to a private, unprivileged working directory owned by that dedicated user (do not copy raw evidence or other secrets). Install this Python package in that user's own environment, then run:

~~~bash
pve-deepaudit analyze /home/pveaudit-ai/reports/report.json
~~~

The wrapper invokes codex exec with read-only sandboxing, no user config, an ephemeral session, and only a bounded summary on stdin. Authentication comes from local Codex CLI ChatGPT OAuth: no OPENAI_API_KEY is required or passed. The LLM receives a redacted, limited report summary over the network; review it before transmitting. Codex sandboxing alone is **not an operating-system privilege boundary**; enforce the dedicated unprivileged user.

The result is ai-analysis.md and should be interpreted as a *proposal*, not an independently validated fact. Results never trigger a modifying action.

## Optional offline PBS, host-configuration and restore evidence

The read-only scanner never invokes PBS authentication, backup creation,
verification jobs, garbage collection, pruning or restore. If independently
collected status records exist, they can be supplied using a **strict,
data-only, unverified operator schema**:

~~~bash
sudo .venv/bin/pve-deepaudit scan \
  --output /var/lib/pve-deepaudit/runs \
  --recovery-evidence nas=/absolute/private/recovery-status.json
~~~

The input is limited to 256KB and a fixed allowlist of fields; free-text,
credentials, notes and arbitrary nested values are rejected. It stores a
SHA-256 source digest and projected status, **not the original file**. A
reported restore-test success is an external claim and never an assertion
that DeepAudit ran or independently verified a restore. See
[the recovery evidence specification](docs/RECOVERY-ASSURANCE-V051.md).

## Optional adapters

Create a JSON file locally containing findings. Only JSON data is read; no plugins or executables are loaded.

~~~json
{
  "findings": [
    {
      "severity": "warning",
      "title": "Third-party observation",
      "detail": "Independently verify this imported finding"
    }
  ]
}
~~~

~~~bash
sudo .venv/bin/pve-deepaudit scan \
  --output /var/lib/pve-deepaudit/runs \
  --adapter cv4pve-diag=/root/external/cv4pve-findings.json
~~~

Imported findings are explicitly labeled as unverified third-party data. This generic schema is *not* a claim that upstream cv4pve-diag or Lynis output formats are already supported; export/conversion to the generic schema is currently required. See docs/ADAPTERS.md.

## Tests and development

~~~bash
python -m pip install -e .
python -m unittest discover -s tests -v
pve-deepaudit --version
~~~

CI runs tests on Python 3.11 and 3.13. CI does not connect to Proxmox or ChatGPT. Real PVE collection and Codex OAuth must be validated on the target environment without production-changing commands.

## Research catalog

The complete list of **27 third-party candidates and six official references**, with adoption tiers and explicit verification gates, is maintained in [docs/UPSTREAM-CATALOG.md](docs/UPSTREAM-CATALOG.md).

## v0.2 — deeper evidence-backed checks

This release extends the v0.1 proof of concept with:

- SMART JSON (ATA and NVMe) parsing, pending/reallocated/uncorrectable sector indicators, failure exit bits, NVMe spare/endurance and USB bridge unknown states.
- SMART `-n standby` **best effort** by default; `--wake-disks` enables opt-in deeper collection. It is not guaranteed that every USB bridge will honor standby checks.
- Stable disk fingerprints derived from hashes of disk serial numbers (raw serials excluded from portable disk metrics), and a per-disk evidence pointer.
- md RAID degradation, ZFS data errors, SSH effective settings, LXC privileged/nesting state, excluded guest volumes, PVE Administrator ACL review, Docker unhealthy/restart loops, USB resets and storage I/O warning patterns.
- Best-effort guest backup selection coverage and recent task status, **not** an assertion of successful restore.
- Cross-source API/qm/pct guest inventory comparison and explicit unverified probes.
- Data-only Lynis `lynis-report.dat` and Trivy JSON vulnerability/misconfiguration parsers, without executing upstream code.
- Historical report comparisons, including increasing SMART counters. Disappeared findings are labeled *no longer observed*, not *resolved*.
- More explicit rule IDs, target identities, source evidence links and disk-health tables in reports.

### Typical operator commands

~~~bash
# Safe default: do not intentionally wake disks
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs

# Optional, potentially wakes HDDs behind USB bridges
sudo .venv/bin/pve-deepaudit scan --wake-disks --output /var/lib/pve-deepaudit/runs

# Import an existing Lynis report (does not run Lynis)
sudo .venv/bin/pve-deepaudit scan --lynis-report host=/absolute/lynis-report.dat

# Compare two portable report files offline
.venv/bin/pve-deepaudit compare /path/old/report.json /path/new/report.json
~~~

The comparator uses serial-hashed disk identity where available; it does not assume `/dev/sdX` is stable between boots. Metrics such as SMART 197 or NVMe media errors are reported as *observed increases*, not as statistically calibrated disk failure probabilities. See [UPSTREAM-METHODS](docs/UPSTREAM-METHODS.md) and [VERIFICATION-PLAN](docs/VERIFICATION-PLAN.md).

## Safety and limitations

- Read-only is enforced by a strict command allowlist with subprocess shell disabled, never by prompt instructions alone.
- The collector still performs **observational operations** with side effects such as access logging, temporary guest process creation with --guest-probes, disk spin-up, and writing the local evidence directory.
- Some commands may be missing or require administrator permissions. Such failures are reported, never imputed as healthy.
- All guest inventory is attempted, but discovery can be incomplete when underlying Proxmox commands/API fail; review coverage.
- No hypervisor-grade sandbox for the Python collector is claimed; use host-level security boundaries and review the exact allowlist before use.
- Sources, upstream dependencies, and implementation roadmap: docs/ADAPTERS.md and docs/ARCHITECTURE.md.

Official references: https://pve.proxmox.com/pve-docs/pve-admin-guide.html · https://pve.proxmox.com/wiki/Proxmox_VE_API · https://developers.openai.com/codex/cli/reference · https://github.com/openai/codex

## v0.3: convergent read-only audit enhancements

After examining Pulse, PVE-Backup-Proofing, Backup Sentinel, Scrutiny,
cv4pve-diag and official PVE/QEMU/LXC sources, the convergence pass fixed:
duplicate finding loss, false complete guest inventory, unbounded stdout
capture, misleading limited guest internals, and evidence-reference gaps.

New collection includes PVE backup storage content and up to eight recent
task logs/statuses, guest snapshot metadata, USB udev provenance and observed
block-device/md RAID topology. Recovery points, schedules, task results and
restore proof are separate concepts. Missing collections never certify health.

### Additional CLI options and commands

    pve-deepaudit scan --backup-max-age-hours 336 --snapshot-max-age-days 30
    pve-deepaudit verify /path/to/run
    pve-deepaudit compare /path/to/old/report.json /path/to/new/report.json

Optional keyed HMAC integrity checking requires a secret held outside the run
directory, with mode 0600 or tighter:

    umask 077
    sudo mkdir -p /root/.config/pve-deepaudit
    sudo openssl rand -out /root/.config/pve-deepaudit/attest.key 48
    sudo chmod 600 /root/.config/pve-deepaudit/attest.key
    sudo pve-deepaudit attest /path/to/run --key-file /root/.config/pve-deepaudit/attest.key
    sudo pve-deepaudit verify-attestation /path/to/run --key-file /root/.config/pve-deepaudit/attest.key

The HMAC authenticates saved report/evidence integrity relative to the
separately protected key; it does not prove actual host health, correct PVE
API behavior, or successful restoration.

See docs/CONVERGENCE-AUDIT.md and docs/VERIFICATION-PLAN.md.


## v0.3.3: snapshot and USB/RAID accuracy fixes

- Snapshot metadata list parsing treats malformed entries as partial,
  never as silently absent or healthy. The special 'current' pseudo-entry
  does not require a creation timestamp.
- Snapshot risks are evaluated even if an independent config fetch fails.
  Future timestamps are unknown and older snapshots produce independent
  rule/target evidence.
- Stable disk identity uses complete, canonical WWN data rather than the
  vendor-only smartctl identifier fragment. Collision-safe fallback remains.
- Inactive md arrays without a level are recognized, health indicators
  attach to individual md devices, and md degraded findings cite /dev/mdN.
- Udev interface descriptors alone cannot prove that USB Attached SCSI
  (UAS) is the actively used driver.
- No destructive or state-changing PVE calls were added.


## Follow-up: stacked md RAID topology and member fault flags (v0.3.4)

Real mdstat may contain inactive md arrays built from other md devices, for example md0 : inactive md6[5] md5[4] md1[0]. Previous parsing ignored nested md member edges.

- Nested md-array member relationships and placeholder nodes are now represented; node types are upgraded when their own RAID level is observed.
- Explicit (F) faulty and (S) spare markers are kept distinct. Faulty markers trigger a critical finding with evidence ID.
- Self-referential member edges mark topology partial rather than producing misleading graphs.
- Missing mdstat, USB drivers or udev bus metadata remain unknown or partial.

This graph is observation only. No mdadm recovery, assembly, stop or configuration changes are permitted.


## v0.4: privilege-aware backup and storage policy assessment

The reference-driven v0.4 pass reviews cv4pve-diag's backup, storage,
permission and negative-test designs. New PVE GET-only probes collect
effective permissions and backup storage configuration.

- Missing backup artifacts are only claimed for a guest after the collected
  effective permission map confirms VM.Audit, VM.Backup, Datastore.Audit and
  Datastore.AllocateSpace (or Datastore.Allocate) on all relevant storage.
- Restricted or absent permissions yield BACKUP_VISIBILITY_UNKNOWN, not
  BACKUP_ARTIFACT_MISSING. PVE may silently return filtered empty content.
- Backup jobs without schedules, schedule collisions, explicitly unlimited
  local retention, and disabled storage dependencies are reported.
- An optional external PBS prune job is not inferred from PVE configuration.
  This remains unknown unless independently verified.
- Newest task log outcomes supersede older outcomes; WARNINGS:n is considered
  completed with warnings, not a failed or unknown task.

These rules do not run backups, prune data, restore guests or change storage.

LVM-thin pools are additionally checked from existing `lvs --reportformat json`
for data/metadata usage at 90% (warning) and 95% (critical). Missing
thin-pool metadata is unknown, never a pass. No LVM write operation runs.


## v0.4.1 PVE capacity and historical trend reporting

The existing PVE node-storage GET now supplies evidence-linked per-storage
total/used bytes and capacity warnings at >=85% (warning) / >=95% (critical).
Storage reporting also distinguishes inactive and unverified capacity.

    pve-deepaudit compare /path/old/report.json /path/new/report.json
    pve-deepaudit trends /path/older/report.json /path/middle/report.json /path/latest/report.json

Two-run comparison reports observed signed used-byte delta only. The trends
command uses offline regression across 3+ valid reports spanning >=48h.
It emits no days-to-full estimate unless storage capacity is unchanged and
observed positive growth fits R² >=0.80. This remains a rough forecast,
never proof that backups or the storage are healthy.


## v0.4.2: PVE management access and SSH policy

Read-only additional observations:
- Effective sshd default context permitting root/password combination;
  MaxAuthTries above 6 is a warning.
- Local pveproxy host access rules in /etc/default/pveproxy (fixed read,
  no shell execution). An unrestricted rule is an observation, NOT evidence
  that the API is accessible from the Internet.
- The saved report preserves only the four pveproxy access directives:
  ALLOW_FROM, DENY_FROM, POLICY, LISTEN_IP. Unrelated environment variables
  are not retained. Sourced/dynamic policy yields UNKNOWN.
- Missing/errored pveproxy collection yields UNKNOWN; no automatic changes.


## v0.4.3: kernel pressure and optional snapshot/vCPU policy

References: check_pve_health.sh v1.8.0, focusing on PSI, running QEMU vCPU
overcommit, and explicit snapshot count thresholds.

- All three native Linux /proc/pressure/{cpu,memory,io} files are collected
  through fixed, read-only argv. CPU/memory/IO pressure avg10 values trigger
  warning >=20% and critical >=50%. Missing/malformed data is UNKNOWN.
  This avoids assuming PVE 8.x node-status and PVE 9.x RRD shapes match.
- Report JSON has metrics.pressure with observed or unknown point-in-time
  avg10 values, and metrics.vcpu_allocation from visible running QEMU
  maxcpu assignments relative to the local logical CPU count.
- vCPU allocation does not measure CPU demand. API ACL filtering can hide
  guests, so the result always says "visible only". Overcommit policy is
  disabled by default; enable separately by choosing thresholds.
- Snapshot-count severity is disabled by default and requires a fully
  enumerated guest snapshot list. Partial lists produce UNKNOWN.

Example:

    sudo pve-deepaudit scan --output /var/lib/pve-deepaudit/runs \
      --vcpu-warn-ratio 2 --vcpu-critical-ratio 4 \
      --snapshot-warn-count 5 --snapshot-critical-count 10

All checks remain read-only. No external API token, curl --insecure, or
automated remediation borrowed from upstream.


## v0.4.4: ATA/SAT, NVMe and SCSI SMART inventories

Disk report JSON, Markdown and HTML include supported firmware revision,
rotation rate, observed power-on hours, power-cycle count, interface protocol
and SCSI defect count. Unavailable values remain absent/unknown; they are not
invented as zero.

SCSI/SAS defects and uncorrected read/write errors are flagged with evidence;
NVMe error-log and data-unit counters are preserved for longitudinal analysis.
ATA 199 UDMA CRC errors are **historical**: a nonzero count is informational
and changing counts should be investigated with USB UASP/kernel logs, rather
than treated as proof of present cabling failure. Explicit smartctl
FAILING_NOW attributes remain critical.

No SMART long/short self-test is initiated, and reading a drive may cause a
USB bridge to wake it despite the best-effort standby guard.


## v0.4.5: stronger SMART exit status and disk identity provenance

- Interpret all eight smartctl exit-status bits independently.
  Device/command access failure (bits 0-1) invalidates a healthy result,
  even if a partial SMART JSON document is present.
- Nonfatal command/checksum issues and historical prefail, device-error
  and failed self-test history are tracked separately. They never trigger
  a SMART test or remediation operation.
- Store a secondary hashed model+serial identity when possible.
  If the primary WWN remains constant but secondary identity changes,
  historical counter comparison is suspended and a disk_identity_conflicts
  entry is added to the offline compare JSON. Legacy reports without
  secondary identifiers remain compatible, but lack this protection.


## v0.4.6: safer Lynis offline report ingestion

Pre-existing Lynis report.dat imports now recognize named checks LYNIS
and NONE in addition to numeric test IDs, distinguish malformed advisory
records, and require the upstream finish=true marker before treating the
input as a completed report. Incomplete reports produce an explicit
unknown-severity finding. Imported findings remain third-party unverified
observations; no Lynis command is executed automatically.


## v0.4.7: cluster/quorum and backup policy cross-evidence

Read-only GET probes include /cluster/status and
/cluster/backup-info/not-backed-up, following PVE exporter data models.

- PVE quorum loss is critical only when a cluster record explicitly
  reports quorate=0; standalone hosts with no cluster record are not flagged.
- Running guests' lock state is distinguished: suspended/suspending is a
  warning; temporary operation locks are informational only.
- A guest positively listed as not backed up by Proxmox's native endpoint
  raises BACKUP_POLICY_UNCOVERED_PVE. An empty result or failed GET is
  never sufficient to prove backup coverage. Conflict with static job scope
  is UNKNOWN, preserving both source references.

Proxmox version/ACL behavior of the added endpoints still requires real
on-device read-only verification.


## v0.5.43 — Guest-local minimum-privilege package, Python, systemd and Docker image inventory

The optional `pve_deepaudit.guest_readonly_collector` executes **inside one authorized Linux VM/LXC as an existing non-root user**. It queries installed dpkg/RPM/APK package metadata, current Python interpreter and bounded explicitly authorized venv directories, installed/running systemd service lists, and (only with a separate operator-provisioned root-owned GET-only Unix proxy) Docker image metadata. It does not start or stop guests, call arbitrary QGA/pct exec, install packages, touch Docker's privileged daemon socket, or send detailed data to an AI.

Run `python3 -I -B -m pve_deepaudit.guest_readonly_collector --private-output /ABSOLUTE/OWNER-ONLY-0700-OUTPUT/guest-run.json` from inside an already provisioned guest. It writes **normalized private 0600 JSON**, returns aggregate-only CLI stdout, and explicitly marks inventory incompleteness. Current code has **no automated guest deployment, complete VM Python discovery, Docker image SBOM, advisory matching, verified package-service linkage, trusted EvidenceStore import or domain report integration**. This is source+CI, not miniPC acceptance.

[Full v0.5.43 guest-local read-only collection security contract](docs/audits/GUEST_READONLY_COLLECTOR_V0543.md).

## v0.4.8: Docker service inventory (host and opted-in LXC)

Single-shot Docker ps -a metadata is included in metrics.docker and in
offline Markdown/HTML reports. No Docker API socket is mounted or exposed.

- Host Docker is checked if installed. Docker inside a running LXC is
  collected only with --guest-probes and permitted predeclared pct exec
  commands; no unrestricted host/guest command execution.
- Running containers without healthchecks are UNKNOWN health, not HEALTHY.
  The docker ps "unhealthy" verdict and restarting states are already
  handled by warning rules; an exited container with nonzero exit is only
  informational because its restart policy is not verified.
- Run-to-run compare includes docker_changes: state changes, disappeared
  names (not proved failures) and replacement identity mismatches.
  Missing, unavailable or truncated source collection prevents claims
  that any given container was removed or went down.
- Raw container IDs are hashed and output fields are bounded and sanitized.
  Image names and service names are still operational metadata: preserve
  report directory permissions (0700) and file permissions (0600).

## v0.5.1 independent security and accuracy review (2026-11-12)

A post-release independent audit corrected archived PVE task results from the
official `status` field, task-log UPID attribution after pagination,
malformed task timestamp handling, secret-bearing JSON keys, bounded file
imports and Codex outputs, SMART process/JSON bit disagreements, and missing
integrity references. The backup coverage label is partial whenever the
90-day time bound prevents full history claims; inactive expired certificate
files are no longer misclassified as a critical *served* TLS failure.

The verification gate still cannot independently validate an actual PVE 8/9
node, full-datastore PBS restore or remote firewall enforcement. For the
change-level threat model, reproducible fixtures, limitations and acceptance
criteria, see [independent v0.5.1 audit](docs/INDEPENDENT-SECURITY-ACCURACY-AUDIT-V051-2026-11-12.md).


## v0.5.2 — 53-upstream iterative gap convergence

The new source-by-source verification report (docs/UPSTREAM-53-IMPLEMENTATION-LOOP-V052-2026-11-12.md) compares each reference with the newly implemented feature modules and regression tests. Partial implementations are not upstream replacements.

### Newly implemented observations

- PVE node-network and minimized guest configs: interface–bond–bridge–guest NIC–VLAN adjacency without IP/MAC values.
- Opt-in CA-validated PBS metadata GET for verify, garbage collection and prune job lists. Only permission-scoped aggregate status counts persist, never the token, job IDs, store names or raw API responses.
- Root account API token count, explicitly insecure NFS/CIFS mount options, and read-only host reboot-required sentinel.
- Kernel /proc/net/dev and /proc/diskstats cumulative counters; time-bounded two-report delta calculations when disk IDs are stable.
- Docker Compose project/service identifiers hashed during pre-persistence projection and explicit unavailable-source reasons.
- Optional pre-existing host-config archive SHA-256 + second-file byte equality, not restore or offsite evidence.
- Optional CA-trusted remote management TLS handshake from the scan host, no HTTP.
- Strict offline OSV, Grype, XCCDF and osquery report parsers; no external scanner executed or vulnerability database fetched.
- Offline missing scheduled-audit check and source-scoped PVE backup history pagination quality metadata.

### New optional commands

~~~bash
# Default still runs host-local read-only PVE/OS probes.
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs

# Only if explicitly authorized for this PBS server and private 0600 token:
sudo .venv/bin/pve-deepaudit scan --pbs-url https://pbs.example.invalid:8007 --pbs-token-file /absolute/private/pbs-token --pbs-ca-file /absolute/private/pbs-ca.pem --output /var/lib/pve-deepaudit/runs

# Import pre-existing third-party results without executing their tools:
sudo .venv/bin/pve-deepaudit scan --osv-report a=/absolute/osv.json --grype-report b=/absolute/grype.json --scap-report c=/absolute/xccdf.xml --osquery-report d=/absolute/packages.json --output /var/lib/pve-deepaudit/runs

# Local existing archive integrity checks, no archive restore:
sudo .venv/bin/pve-deepaudit scan --host-config-archive pve=/absolute/private/config.tar --host-config-copy pve=/absolute/private/copy.tar --output /var/lib/pve-deepaudit/runs

# CA-verified, operator-approved TLS hostname probe from scan host only:
sudo .venv/bin/pve-deepaudit scan --management-probe-host pve.example.invalid:8006 --management-probe-ca-file /absolute/pve-ca.pem --output /var/lib/pve-deepaudit/runs

# Offline missing-run detection from the last verified audit:
.venv/bin/pve-deepaudit schedule-check /absolute/RUN_DIR --expected-hours 24 --grace-hours 2
~~~

**Operational boundaries:** Neither real PVE 8/9 hardware acceptance nor a PBS restore has been run. No guest lifecycle change, backup creation, restore, prune/GC execution, RAID modification, SMART self-test or active internet-facing scan is part of this tool. Secrets and operational metadata must remain in private output directories.


### XCCDF/ComplianceAsCode policy inventory (v0.5.2)

--compliance-benchmark LABEL=/absolute/benchmark.xml imports bounded external XCCDF Benchmark/Profile metadata. Only hashed profile identifiers and explicitly selected rule counts are retained. No OVAL evaluation, generated Bash/Ansible remediation, verified Debian/PVE policy applicability, or CIS compliance certification occurs.

## v0.5.3 — HA/replication/Ceph non-mutating discovery

Four fixed Proxmox API GET calls now observe caller-visible `/cluster/ha/status/current`, `/cluster/ha/resources`, `/nodes/{node}/replication`, and `/cluster/ceph/status`. The probe never enables HA, starts/stops guests, triggers replication, initializes Ceph, alters firewall rules, or modifies the host. A missing optional service or insufficient ACL returns `PVE_RESILIENCE_SOURCE_UNKNOWN`, **not healthy**; a successful GET never claims complete cluster scope. Only structured counts and explicit HEALTH_WARN/HEALTH_ERR are saved, not raw Ceph FSID, resource names, node names or task errors. To see the new result, inspect `metrics.resilience` and `coverage.resilience` in `report.json` after an authorized scan. Actual PVE 8/9 integration remains pending.

Details: [v0.5.3 read-only resilience verification](docs/RESILIENCE-ASSURANCE-V053.md).

## v0.5.4 — source-tree revalidation and bounded network/Ceph correctness

All 53 pinned upstream default-branch root tree SHAs were queried again: 50 unchanged, three updated (Oxidized, Pulse agent identity, Codex internals). Detailed source-by-source gaps, immutable tree evidence, and retained limits are in [v0.5.4 53-source revalidation](docs/UPSTREAM-53-REVALIDATION-V054.md) and [machine-readable matrix](docs/UPSTREAM-53-REVALIDATION-V054.json).

The native network graph now projects **configuration-only** bridge VLAN declaration ranges, guest VLAN-tag declaration consistency and bounded bridge→bond→physical-NIC uplink candidates; it never claims actual VLAN forwarding or network reachability. Incorrect declarations and cyclic dependencies are **UNKNOWN/partial**, not host outage proof. The Ceph health projection compares reported total/up/in OSD counts, warns for explicitly down/out OSDs and marks contradictory counters as UNKNOWN without persisting Ceph identifiers. No cluster, storage or guest state is changed.

Physical PVE 8/9, USB SAT/UASP and recovery acceptance is still required. Successful Python fixture CI does not establish live correctness.

## v0.5.5 — PVE archived task privacy and multi-page sampling

The task index, task status, and task log GET responses are now strictly
**projected before evidence persistence**. Task UPIDs (which encode host,
user, guest and timing metadata) are persisted only as SHA-256 identifiers;
arbitrary task error text and unfiltered log lines are discarded. Up to eight
status/log pairs are sampled across observed pages (up to five), rather than
being confined to page zero; the association is verified by the UPID digest.
Sample selection is deterministic, bounded and **not a representative random
sample**. PVE API permissions, pagination drift, and all restore evidence
limitations remain in force. Never upload old pre-v0.5.5 evidence directories
without independently checking for raw UPIDs.

See [v0.5.5 task evidence security boundary](docs/TASK-EVIDENCE-V055.md).

## v0.5.6 — md RAID progress change between offline reports

The existing `compare` command now returns `mdraid_progress` from two
read-only `/proc/mdstat` snapshots. It compares only the same named
node, `/dev/mdN`, supported RAID level, required-member count and
active operation over 60 seconds to 24 hours. The result shows percentage-point
change without estimating an ETA or asserting a stalled, recovered or healthy
array. md names can be reassigned; `identity_verified` remains false.
No SMART self-test, RAID rebuild/scrub or guest action is invoked.

Details: [v0.5.6 md RAID observation limitations](docs/MDRAID-HISTORY-V056.md).

## v0.5.7 — feature-level follow-up for the 34 partially adopted upstreams

The [34-reference / 141-feature tracker](docs/PARTIAL-34-FEATURE-GAPS-V057.md) is now maintained in the shipped, read-only JSON registry `src/pve_deepaudit/data/feature_gaps_v1.json`. Each individually stable `UPxx-slug` feature contains a status, P0–P2 priority, exact source-tree SHA, relevant implementation/test paths (when already supported), next action, and explicit acceptance criterion.

Current breakdown: **37 bounded implemented**, **19 partial**, **38 missing**, **13 blocked on external/physical acceptance**, and **34 deliberately excluded**. Thus **70 open feature records** and no assertion that all 34 upstream projects are feature-complete. Evidence-path validation proves files exist, not that a feature is functionally equivalent to its upstream.

```bash
# Static inventory: no PVE host commands and no write/remote actions.
.venv/bin/pve-deepaudit feature-gaps --open-only
.venv/bin/pve-deepaudit feature-gaps --open-only --priority P0
.venv/bin/pve-deepaudit feature-gaps --repo rcourtman/Pulse --format markdown
.venv/bin/pve-deepaudit feature-gaps --status missing --format json
```

**Important:** Original v0.5.2 gap text remains as historical evidence and may be stale after v0.5.3–0.5.6 corrections. Review actual selected upstream source and local code before promoting a feature status. PVE 8/9, USB/SAT/UASP, PBS recovery, and non-root Codex sandbox require real operator evidence; GitHub Actions fixtures never close those blockers.

## v0.5.8 — ranked 70-feature development backlog, security wave 1

The 70 unresolved feature records in the 34-upstream tracker are now individually scored on **importance (1–5)**, **practicality for a single PVE node (1–5)**, and **implementation difficulty (1 easy–5 hard)**. Weighted score = `8 × importance + 8 × practicality + 4 × (6 − difficulty)` (maximum 100). The score is an expert planning judgment, not evidence that the capability works. Thirteen external blockers remain isolated from the 57 code-trackable items regardless of score. The [full priority report](docs/OPEN-70-PRIORITY-V058.md) links each ID to the implementation plan.

```bash
pve-deepaudit feature-priorities --lane buildable --top 20 --format markdown
pve-deepaudit feature-priorities --lane external --top 13 --format json
pve-deepaudit feature-priorities --lane all --top 70 --format json
```

The first code iteration adds (1) **projected LXC bind/device-mount risk analysis** from already visible container configuration and (2) **root-principal PVE API token policy attribution** using only hashed user selectors and pre-minimized token counts. Both are passive observations: they do not inspect arbitrary host paths, access token secrets, modify mount state, change ACLs, start containers, or prove runtime container isolation. `UP51-privileged-mount` and `UP04-token-policy` remain **partial** until their explicit acceptance criteria are met on actual PVE hosts. `root@pam` visibility is permission-scoped and zero visible tokens cannot prove global absence.

Current registry: 37 implemented-bounded, **20 partial**, **37 missing**, 13 real-world blocked, 34 policy-excluded, **70 open**. Tests validate syntactic evidence and mock behavior only; physical PVE8/9, USB/SAT, backup restore and Codex sandbox acceptance still require operator evidence.

## v0.5.9 — operator-defined per-guest backup freshness

Provide an **optional private 0600 JSON policy** with a maximum backup age
for each VM/LXC. Existing PVE storage-content evidence is compared against
the declared expectation. It does not launch any backup job or inspect archive
content. A recent visible archive is a recovery point observation, **not**
a verified restore. An old/absent visible archive only produces a warning
when storage enumeration and required effective ACLs are sufficiently
established; otherwise the outcome remains UNKNOWN.

```bash
# See docs/BACKUP-FRESHNESS-V059.md for the bounded schema.
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs \
  --backup-expectations-file /root/backup-expectations.json
```

Details: [v0.5.9 scoped freshness and operator boundary](docs/BACKUP-FRESHNESS-V059.md).
The tracker now records 37 bounded implemented, **21 partial**, **36 missing**,
13 external blocked, 34 excluded: **70 open feature IDs**. The weighted scoring
file retains all 70 prior scores, and UP48-sentinel-dates now has a concrete,
still-partial data-only implementation.

## v0.5.10 — opt-in-free, read-only Linux bridge VLAN cross-observation

The native scan now runs a single fixed `bridge -j vlan show` read-only
command. JSON fields are projected to interface names and VLAN ranges
**before evidence storage**. The topology report compares a guest NIC's
declared PVE VLAN tag against observed kernel bridge self-membership when
both are available; it does **not** prove guest tap forwarding, VLAN
reachability or packet filtering. Missing/unsupported `bridge` output
remains unavailable, and even a successful runtime probe has **partial**
coverage.

[Runtime VLAN source, safety model and remaining acceptance](docs/LINUX-BRIDGE-VLAN-V0510.md).
Feature `UP02-vlan-semantics` remains partially implemented pending actual
PVE 8/9 bridge/veth and SDN checks. Priority ledger still tracks all 70
open features (37 bounded, 21 partial, 36 missing, 13 external blockers,
34 policy exclusions).

## Source-level audit: 10 largest functional gaps (v0.5.10 baseline)

The [top-10 upstream function/data-model/test gap report](docs/UPSTREAM-TOP10-CODE-MODEL-TEST-AUDIT-V0510.md)
compares **selected confirmed code symbols and tests** from 10 of the
34 previously partially adopted sources against the pinned v0.5.10 main
commit, including exact upstream commit links and DeepAudit locations.
A [machine-readable audit ledger](docs/UPSTREAM-TOP10-CODE-MODEL-TEST-AUDIT-V0510.json)
contains 10 ranked, evidence-linked entries and **40 proposed regression
fixtures with expected outcomes**.

Ranking reflects expert-judged read-only functional divergence, data-model
gaps, test gaps, single-node impact and adoption risk. It is **not** a
computed LOC/code-similarity diff or proof of full source-code parity.
The 40 proposed cases are not yet implemented or executed. The upstream
projects' tests and actual PVE 8/9/PBS/Codex/USB integration remain outside
this documentation-only audit; mutating source behaviors are intentionally
excluded from automatic DeepAudit execution.

## v0.5.20: bounded official PVE runtime and PBS 4.2 inventory

The single-node PVE scan now collects exact allowlisted QEMU/LXC `pending`
and `status/current` GETs for up to 256 discovered guests. It records
unapplied-setting categories and conflicts between inventory and runtime status.
It also compares up to 32 node-storage entries with
`/nodes/{node}/storage/{storage}/status`, without the `identity` GET.
Per-storage status **may** access a remote backend; this is not a zero-I/O probe.

Capture runs through per-endpoint field allowlists **before evidence
persistence**. Storage selectors in stored command arguments and labels are
redacted or run-local HMACs; guest disk selectors, addresses, names and pending
values are never written. An unavailable API is UNKNOWN, not proof of health.
Collection of optional QGA guest metadata remains separate.

PBS inventory is **off by default**. To inspect a specifically authorized
PBS 4.2-or-later server using its independently authenticated read-only
token, run (token file must be a regular 0600 file):

```sh
pve-deepaudit scan --output ./audits \
  --pbs-url https://pbs.example.invalid:8007 \
  --pbs-token-file /secure/path/pbs-readonly-token \
  --pbs-inventory \
  --pbs-snapshot-target authorized-store/authorized-namespace
```

The `--pbs-inventory` flag adds the permission-scoped datastore list,
per-datastore status and one-level namespace metadata. Group metadata and
sampled snapshot-file manifests are inspected **only** under up to eight
explicit `--pbs-snapshot-target` selectors (at most eight file inventories).
A 4.2+ version match is required. The output cannot prove every namespace,
every file, successful verification or restore readiness. No backup verify,
restore, prune, identity discovery or other mutation is executed.

For the exact privacy assumptions and unresolved endpoint-by-endpoint gaps,
see `docs/P0-RUNTIME-PBS-V0520.md`.

### Private typed expected-versus-observed comparison (MVP03 candidate)

The existing `local-compare` and `local-compare-verify` two-run mode remains
unchanged. The opt-in mode takes an owner-private (0700) directory containing
only `expected.json` (0600), an exact source-pinned sealed C06 run, and a
separate private output directory. Use absolute paths. It does not collect,
retrieve, export, sign, repair, or apply a desired configuration.

```sh
pve-deepaudit local-compare --expected /private/expected /private/run-id --output /private/comparisons
pve-deepaudit local-compare-verify --expected /private/comparisons/comparison-id /private/expected /private/run-id
```

`expected.json` has schema `pve-deepaudit-local-expected-v1`, `session` (exact
run directory name), `manifest_sha256` (exact manifest file digest),
`admission_sha256` (independently supplied Native admission digest),
`fixture_only` (false for Native; true and null admission only for synthetic
C06 fixtures), `node`, and `checks` (1–64 distinct entries). Example check:

```json
{"kind":"storage","selector":"example-store","generation":null,"field":"disabled","phase":"declared","unit":null,"value":false}
```

The fixed check families are guest (approved W2 typed fields, phases declared,
current, pending, runtime), workload (local CPU/memory control values),
network/volume (declared slot labels), Docker (exact container ID, approved
Inspect resources, privileges, caps, restart/health), storage/backup-job
(explicit declarations), firewall (cluster options), ZFS dataset (exact
byte-valued properties), zpool (display strings, not exact bytes), disk
(reported model without physical identity), PBS (version, visible capacity,
visible snapshot/protected/verification counts), and host PVE version. Guest
selectors use `lxc:100` or `qemu:100` and the exact report generation; Docker
uses `lxc:100/<full container ID>`. PBS `store-N` and `target-N` are labels only
within the bound session. Effective state is UNKNOWN when not established.
Absent, incompatible, unqualified, conflicting or unmatched evidence stays
UNKNOWN, not deletion or repair. A matching label does not prove physical
identity. A pool display match does not establish byte equality. Results use
`pve-deepaudit-local-comparison-v3` with exact input digests and evidence
references, and stay private. The existing 64 KiB limit applies to both input
and output; split oversized expectations. Use the matching source version for
historical sealed replay; the old v1/v2 comparison verifier remains supported.

## v0.5.21: P1 optional-source read-only diagnostics

Default read-only collection includes bounded, source-projected node RRD daily
aggregates, up to 32 running guest QGA disk statistics and LXC interface
counts, up to 16 snapshot-specific guest configuration summaries, and up to
16 backup job detail comparisons. Every dynamic snapshot/job selector is
redacted from persisted command paths and HMAC-bound to the approved evidence
slot. All absent or denied API observations remain UNKNOWN. The QGA values
are a single sample, **not** a benchmark or disk integrity check.

The official Proxmox `GET /nodes/{node}/apt/update` may update its package
status cache and is therefore **not enabled** in this strict read-only
allowlist, despite the GET verb. See `docs/P1-SOURCE-VERIFIED-V0521.md`.

## v0.5.23: PBS verification/prune configuration and flattened job status

The PBS 4.2+ optional `--pbs-job-config` flag adds only two ACL-filtered,
bounded HTTPS GETs: `/config/verify` and `/config/prune`. It reports
aggregate verification policy and explicit retention settings without
persisting datastore names, job IDs, namespace paths, schedules or comments.
It never executes jobs. The separate `--pbs-namespace-children` option
requires `--pbs-inventory` and non-root explicit `--pbs-snapshot-target`
selectors; it enumerates only one depth beneath each selected parent (max
8 targets). This GET can perform datastore read I/O and stays disabled by
default. Snapshot HMAC identities are now scoped by datastore/namespace.
The baseline `/admin/verify` and
`/admin/prune` parsers now recognize the official flattened
`last-run-state` field; unsuccessful/unknown executions remain distinct.
Visibility is token-permission-scoped, never proof of global backup health
or restore ability. See [PBS v0.5.23 source and safety review](docs/P1-PBS-JOBS-V0523.md).

## v0.5.22: explicitly selected volume metadata and prune preview

New safe-by-default CLI flags (both OFF unless supplied):

```sh
pve-deepaudit scan --output ./audit-results \
  --volume-detail 'local-lvm:vm-101-disk-0'

pve-deepaudit scan --output ./audit-results \
  --prune-preview 'local:qemu:101'
```

Each flag supports up to eight unique, explicitly identified targets.
A volume detail GET records only projected size, used bytes, recognized
format, protection and per-run HMAC identity. A prune-preview GET uses the
**configured** storage retention policy and the single specified guest;
output stores preview counts for `keep/remove/protected/renamed` and HMAC
identities. There is no archive deletion, automatic all-guest scan or
free-form retention override. PVE permissions, backend availability and
missing settings can yield UNKNOWN.

**Important:** Official PVE `GET /prunebackups` calls
`PVE::Storage::prune_backups(..., 1)` but still invokes
`activate_storage()`; remote storage access or mounting may happen.
Volume metadata GETs can likewise call storage-specific backends. These are
*not passive or zero-I/O* commands; always obtain operator approval before
enabling on production/storage hardware. See
`docs/P1-STORAGE-VOLUME-PRUNE-V0522.md` for official source, permissions,
exact whitelist, HMAC privacy boundaries and limitations.


**2026-12-10 current verification governance:** [UC-R1-2026-12-10](docs/governance/UNIVERSAL_LOCAL_GOVERNANCE_AMENDMENT_2026-12-10.md) applies to new Local source-development sequencing and acceptance. Existing UC safety, prior Legacy contracts and operational HOLD remain unchanged. STEP01-D/02 are still PARTIAL; STEP03 remains BLOCKED pending actual common acceptance.


### Personal Local v2 (UC-R2)

The standard personal-server CLI is `pve-deepaudit personal-audit --output <private-raw-base> --report-output <private-report-base>`. Use existing separate owner-only directories and Host Native root where required. It selects the reviewed bounded Host/Guest profile, preserves sealed Raw and verifies the derived private report. Default Raw budget 1024 MiB, per-command 256 MiB, reserve 64 MiB, 30 s per command and 1800 s total. `--usb-smart` and `--mounted-backup-metadata` are opt-in and may wake disks; `--safe-output` is optional and separate. Exit 0 means bounded successful observation, not all devices or a healthy server; 1 is explicit partial coverage; 2 invalid input/preflight; 3 required collection, execution or publication failure; 4 integrity/projection verification failure; 130 interruption. Inspect `audit_status`, `coverage_reasons`, and private reports. Existing `local-audit` and explicit candidate/Preview options retain their semantics. STEP10 acceptance is an external exact-baseline Register decision; this implementation increment is pending final CI and Kit acceptance and does not authorize installation or real audit.


Expanded private Host/Combined reports retain their existing inline `operations` and `allocations` when the metadata document fits. If the existing per-document 64 KiB cap would be exceeded, `coverage_indexes` instead references `host-operations-index.json` and `host-allocations-index.json`; reconstruct operation rows in page-offset order and allocations by operation ID. The existing page byte counts and SHA-256 references plus Raw-derived report verification protect all rows. No cap increase, evidence removal, or Safe export requirement.


## 2026-12-11 — current UC-R2 closure and STEP11/12 handoff

Current authoritative status: **STEP10 COMPLETE_UC_R2_OFFLINE** on accepted product `d37e8f67a54af0a0f149579231896811a213626c` / tree `07fb646cba1f4a23fb29a898819f7ba580d177ac`; 16/16 product workflows, 23/23 jobs, 12/12 required Local workflows, all ten G10 gates PASS_UC_R2_BOUNDED. Closure record `a3e4f757782ef296393b2678175f13817265937c` is documentation-only. The standard personal profile is personal-local-v2 via personal-audit; full_inventory_verified=false. Earlier pending or blocked text is historical, not current status. See [final acceptance evidence](docs/governance/UNIVERSAL_LOCAL_STEP10_UC_R2_EVIDENCE_2026-12-11.md) and [STEP11/STEP12 handoff](docs/governance/UNIVERSAL_LOCAL_STEP11_STEP12_HANDOFF_2026-12-11.md).

STEP11 NOT_AUTHORIZED; STEP12 NOT_STARTED; production HOLD; automatic deployment DISABLED. Existing Native install/update contract and trust anchors unchanged. Actual source review: release_management.native_exec invokes scan/native-family-scan; native_operator/native_enrollment audit-update therefore does not automatically exercise personal-audit. Do not count a Legacy scan as Personal Local acceptance; select and verify an authorized exact-source execution route before actual installation/audit. Existing Native installation instructions require reviewed merged source and signed bundles; no bypass or Main merge approval in this handoff. Review-only Ubuntu artifact 16487290929 remains pinned to d37e8f67, not a later documentation HEAD. README and this Native Kit document are manifest inputs; these explanatory document changes do not change the accepted product executable source or retroactively alter that archived Kit. A new Kit from a new commit has its own identity. No live access, signing, install, merge, deploy, or visibility change. No new product code or test changes.
