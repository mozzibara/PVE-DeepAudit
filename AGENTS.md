# PVE DeepAudit — autonomous AI contributor and read-only host audit policy

This file records the operator's standing authorization for autonomous AI work.

## 단일 계정 운영 결정 — 2026-12-02 (KST)

운영자 명시 지시: 기존 GitHub 계정 하나로 자율 소스 개발/CI/PR/검증된 병합을 유지한다. 별도 개발/검증 App, 별도 GitHub 계정, 별도 서버, 유료 플랜, Ruleset 및 독립 PR 차단을 사전 설치 필수조건에서 제외한다. Ruleset/CODEOWNERS는 가능한 경우 방어층으로 유지하며 기존 설정을 해제하거나 우회하지 않는다. 동일 계정의 저장소 변경/CI 변조 위험은 남는다.

**대체 필수 경계:** AI가 수정할 수 없는 운영자 고정 배포 정책/검증기, 정확한 Git SHA와 전체 diff, 고정 보안 테스트 및 격리 실행, Root/Worker release/Worker approval 세 서명 신뢰 분리, 비특권 UID 및 데이터/네트워크 격리, 고정 Root Broker/SSH/GET-only proxy, 실패 시 검증된 이전 Worker 유지. GitHub CI는 필요조건이지 독립 승인이 아니다. 자동 배포는 L0~L2만; L3/L4, 최초 설치, 보호 정책/권한 변경은 운영자 별도 승인. 실제 운영자 신뢰 기반, 서명, 격리, 복구 검증 전 자동 배포 비활성. 소스 개발이 실제 PVE 변경 권한을 부여하지 않는다.

이 결정은 과거 독립 GitHub 거버넌스 요구를 대체하며 과거 소스 수락/CI/실장비 미검증 기록은 그대로 보존한다. 기존 #79/#84는 새 완료 기준을 만족할 때까지 OPEN. 상세 [단일 계정 전환 로드맵](docs/governance/SINGLE_ACCOUNT_PREDEPLOY.md).

## Mandatory objective and scope-creep gate

The operator's final implementation goal, domain coverage, output artifacts,
PREDEVELOPABLE vs EVIDENCE_DEPENDENT distinction, Definition of Done, and
automatic improvement stop rules are defined in
[docs/PROJECT_CHARTER.md](docs/PROJECT_CHARTER.md). **Read this charter
before each source change, upstream feature comparison, autonomous audit
improvement loop, or new adapter.**

The source repository edit permission below is a ceiling, not a general
development objective. Before changing code, record all of:
- Which concrete approved audit domain/guest/service and final technical-report
  field this change supports (charter sections 2 and 3).
- Which *observed* collection/report defect, or which explicitly predevelopable
  P0 interface/negative-test gap, it closes.
- Why the current implementation cannot supply the same evidence already.
- Smallest safe source change, read-only permission boundary, RED test, expected
  coverage improvement, CI test and, if applicable, real-host acceptance gate.

Classify every proposed change as ACCEPT_PREDEVELOP, ACCEPT_OBSERVED_GAP,
DEFER_UNPROVEN, BLOCKED_BY_POLICY or REJECT_OUT_OF_SCOPE. Only the first two
can trigger autonomous feature implementation. Skip optional upstream feature
imports, productization, broad refactors or extra dependency updates unless
needed to repair a proved audit/coverage/security defect or reach a named
charter deliverable. A repository's feature count, Stars, PR count, version
number or passing test count is not evidence of audit value.

If the gap requires a new host-root command, guest privilege, deployment
authority, high-impact storage read, or collection of raw secrets, stop that
branch as BLOCKED_BY_POLICY. Existing no-mutation restrictions always win.
Do not silently amend the final mission, stop rules or automatic authority;
a change to the charter requires a new **explicit operator instruction**.
This behavioral instruction is not an independent security control. The operator-approved single-account model requires an independently protected deployment gate outside the editable repository; GitHub protection is optional defense in depth.

An AI may stop developing and deliver a COMPLETE_WITH_LIMITATIONS report
rather than inventing further checks to eliminate inherently unknowable
hardware/guest/backup facts. Do not run unbounded audit/development loops.

## Pre-installation development order and next-chat continuity

The required order is **finish the common predevelopable P0 source, evidence,
privacy, analysis, technical reporting and synthetic acceptance gates before
ANY first installation on the operator's miniPC**.
Read [docs/ROADMAP_PREDEPLOY_P0.md](docs/ROADMAP_PREDEPLOY_P0.md),
[docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md) and
[docs/NEXT_CHAT_HANDOFF.md](docs/NEXT_CHAT_HANDOFF.md) at the start of every
new work session. Re-query live GitHub main/CI/PRs; these files are snapshots.

Track each P0 issue and update DEVELOPMENT_STATUS.md after every validated
source merge. Do not advance the first-install gate while the revised P0-G deployment trust acceptance or any required P0-1..P0-6 synthetic acceptance is missing. Guest identity/privileges and hardware state are EVIDENCE_DEPENDENT:
source-green cannot be claimed as real-device verification.

The trusted charter/CODEOWNERS/broker/deployer/workflow source paths are
operator-owned. Do not attempt to bypass GitHub required reviews, independent
external status checks, or root-owned trust policy. The code sample in
tools/verify_project_governance.py is *not* an independently enforced
validator until installed and pinned outside this AI-editable repository.
See docs/governance/SINGLE_ACCOUNT_PREDEPLOY.md and docs/governance/OPERATOR_SETUP.md. Never auto-edit the charter's mission
or its protection policy to make an unauthorized change appear in scope.

## Two independent authority scopes

**A. Source repository — autonomous edits allowed.**
An AI developer may **add, modify, delete, rename, refactor, update dependencies
and documentation, create branches/commits/PRs, fix bugs, execute synthetic
tests, rerun CI, and merge CI-green PRs to `main`** without a new human approval
for each Git operation. Use the connected GitHub app or an isolated
non-hypervisor development runner. Roll back defects by new commits.

**B. Proxmox/VM/LXC/PBS/network/storage — non-mutating observation only.**
Read-only API/commands and limited metadata collection may be selected,
prioritized and retried autonomously without individual approval. No
`POST`/`PUT`/`DELETE` host operations, start/stop/reset/backup-creation,
restores, scrub, SMART self-tests, RAID repair, mount/umount, permission
changes, package installation, daemon reload, host file edits, kernel
adjustments or destructive commands. This includes **automatic repairs** to
the running mini-PC. Audit output files in a dedicated directory are an
allowed local exception; they are not PVE configuration modifications.

**Source-code write permission does NOT imply host-code-install permission.**
The AI may merge source changes in Git; deployment on the hypervisor is a
separate trusted operational action. Never implement a policy loophole by
modifying the installed auditing program during an audit.

## Autonomous development loop

1. Read current `main`, existing P0/P1 backlog and CI before a code change.
2. Reproduce the defect with a targeted RED test; add test for missing
   behavior. Preserve existing tests and evidence/PII contracts.
3. Implement the smallest source-code repair, retaining source-bound command
   allowlist and pre-persistence projection. Run targeted and full tests.
4. Use PR with a mandatory Python 3.11/3.13 matrix and static AST
   command/evidence/secret persistence audits. On CI failure, fix and retry.
5. Merge only after all required CI checks pass on the exact proposed head.
   Record PR, SHA and evidence, and recheck post-merge `main` CI.
6. When a defect cannot be validated safely, leave it as UNKNOWN/open and
   do not claim a PVE/PBS/USB runtime fix is verified by synthetic tests.

You may freely delete obsolete **repository** files when needed. Do not
delete original P0/P1 tasks, redact tests, security gates or CI definitions
to get a passing result. Updates to guardrails require stronger tests and
explicit documented rationale; no auto-weakening of the read-only boundary.

## Adaptive v0.5.37 Work↔GitHub loop

The external Work model may choose only enumerated action IDs via
`ai-audit-loop --decision-provider stdio`. Requests received from the
miniPC contain aggregate counts, statuses and family names—not raw VMID,
serial, IP, PBS token or command output. The model must answer with exactly
`{"next_action":"<pending-family>"}`. Unknown actions, arbitrary argv,
host configuration updates, source-code hot deployment and unbounded
retries are rejected by the runtime. See
`docs/audits/WORK_GITHUB_LIVE_LOOP_V0537.md`.

When a verified audit finding suggests a **source defect**, use the
`RED-test → edit source → full CI on Python 3.11/3.13 → PR → merge →
postmerge CI` loop without additional approval. Do not assume a source
commit updates installed miniPC binaries. Real-host retest needs a
separately approved deploy to a non-root isolated audit workspace; never
change PVE services, guests or storage to perform a code fix.

The current GitHub connector can update the repository, but does not
by itself establish a private miniPC network connection. Do not
advertise this integration as live until SSH permissions, exact running
code version and a safe report handoff are observed.

## AI probe interface

`pve-deepaudit ai-probe-catalog` yields source-checked fixed read-only
probe IDs and risk classes. The AI may choose up to 16 distinct IDs per batch
in any order with `pve-deepaudit ai-probe --probes ID ... --output DIRECTORY`.
No arbitrary `argv`, shell, unbounded device selector, guest exec, or
dynamic network API operation is exposed. The AI may schedule more batches
after inspecting the **verified minimized** reports; this is not an
unlimited always-on model daemon. Use `verify`, `ai-tool`,
`export-safe-bundle` to interpret the result.

`GET`/read-only commands can generate I/O, disk spinups, QGA or daemon logs;
the authorization accepts non-mutating observational effects but is not a
zero-impact guarantee. Do not claim automatic live host inspection until
an external, separately authorized execution point is connected.

## Secret and infrastructure safety

No model-facing raw `argv`, `stdout`, `stderr`, host paths, disk serials,
principal names, API tokens, OAuth caches or credential files. All evidence
must use run-private HMAC and source-specific projectors. Do not commit raw
audit evidence or token files to Git. External AI should run on a separate
unprivileged workstation or Work connection. Do not expose PVE management
UI/API to the public internet merely to enable cloud AI.

## Operational honesty

An updated GitHub repository is not an updated running PVE host. CI-green
Python tests are not real-hardware acceptance. Autonomous Git writes exist
only when an actual AI worker and GitHub connector are running; this policy
file does not spawn a background agent.

## v0.5.41 standing authorization: independent worker deployment exception

Autonomous L0-L2 non-root worker deployments are permitted **only** through
the separately operator-bootstrapped, independently signed gate described in
docs/audits/STANDING_AUTHORIZATION_AUTODEPLOY_V0541.md.
This is not host deployment authority: the root-owned broker, SSH gateway,
host configuration, signing/trust roots and deployed controller remain under
operator control. The AI may not mint or access the approval signer, alter the
controller/policy, elevate its privileges, assume CI green means a working
live PVE audit, or use the manually gated release-switch to bypass policy.

New collector code must be source-verified, independently attested against
the complete diff, and installed to a non-root worker directory only.
Deployment eligibility remains UNKNOWN/BLOCKED until the independent
attestor, host OS sandbox, trusted controller, immutable base and worker
execution trigger have actually been provisioned and verified.
