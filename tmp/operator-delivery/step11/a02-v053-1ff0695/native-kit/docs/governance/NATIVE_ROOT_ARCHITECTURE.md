# PVE Native Root — architecture and transition roadmap (2026-12-02)

Status: operator-directed architecture transition; no host or install authorization. Baseline main ed4f6f56d9fba3d4022986fdda5e6805611c96a0, v0.5.43. Existing diagnostic P0-1~6 source and bounded nonproduction evidence retained; P0-G retired. #84 tracks migration and actual operator/live gates. Do not treat legacy Worker acceptance as Native acceptance.

## Runtime boundaries

Native root runs only operator-approved, exact-commit signed immutable releases, fixed no-shell SafeRunner, fixed PVE GETs and scoped read-only utilities. Private run directory 0700, files 0600; pre-persistence allowlist/HMAC, verified evidence, explicit UNKNOWN. Root is not inherently read-only: operating-system resource/mount/capability/device/network restrictions must be verified with compatible collection. No VM/LXC lifecycle or storage/config/SSH changes, arbitrary root commands, SMART self-test, repair, restore or broad privilege grant. Guest collection retains least privilege, identity/time/nonce/signature and Docker GET-only separation. Root privilege on PVE is not guest OS access.

AI runs outside PVE root: ChatGPT Work or an unprivileged workstation with optional Codex. Existing ai.py analyze rejects root and uses compact projected input, bounded read-only subprocess and constrained observations. Prefer verified AI-safe export, never full private report or raw evidence. The existing ai-audit-loop permits only registered families (not shell, argv, device/path or credential selectors); SSH gateway and broker are optional for remote requests and use a nonroot account, verified limited verbs, peer UID, root-owned policy and no forwarding. Native full-scan/remote handoff integration remains incomplete; no claim of current live connection. No model credentials or Codex/Node.js dependency on PVE. AI may develop and merge source after exact CI, but cannot approve or install new root code. Manual operator-signed updates only, no automatic root promotion. Offline Root release signing trust remains distinct from guest, report HMAC and SSH keys.

## First dependency partition

- Native production package: src/pve_deepaudit (all 89 current Python modules and package data). Existing signed release builder already selects only that subtree; no ops/worker payload. Preserve every diagnostic and privacy/verification test. Optional broker/gateway/AI code remains in package for compatibility; no service or model installation implied.
- Legacy protected Worker: ops/worker (36 files), dedicated CI and 11 identified Worker-centric test files. Retain source and historical evidence, do not provision or enable by default. Keep existing CI intact during separation to prevent regressions. Future CI split requires reviewed dependency graph, explicit Native baseline and green tests; no blind deletion.
- Native dependency guard: tools/audit_native_boundary.py audits all package Python modules for explicit operations imports and literal dynamic imports. Regression tests include deny fixtures, signed release file selection and isolated CLI execution with no ops import. This is a static dependency check, not a security proof or full function/call-graph audit. The package cannot be made safe solely by a path check.
- Common/optional ops: existing readonly preflight, broker and SSH examples. Native preflight and service examples need mode-aware compatibility; keep legacy Worker bootstrap's PVE denial unchanged. Existing Operator Kit v2 remains review-only legacy; do not run on PVE. No final Native kit yet.

## N-02/N-03 development continuation

Native test partition stages a source tree with no ops/worker directory, excludes only the 11 explicitly Worker-centric test files, and executes all remaining tests using isolated Python. Mixed Docker/guest gate classification checks move to the legacy Worker test file; the diagnostic assertions remain Native. Full legacy regression stays in CI. Source and signed package selection remain independent of Worker. N-03 adds opt-in scan --technical-report and in-process signed input join to the existing report path, using existing private writer and explicit partial/unknown coverage; missing guest transport does not synthesize detail. Actual profile/transport integration, receipt/technical artifact verification, default Native install path and live acceptance remain open. [External AI orchestration protocol](NATIVE_AI_PROTOCOL.md).

## Roadmap and acceptance

| ID | Scope | State / exit condition |
|---|---|---|
| N-01 | Charter and architecture policy | This change, accepted only on merged exact CI |
| N-02 | Worker runtime dependency split | First guard + package/import smoke; remaining full dependency graph, optional CI and artifact partition |
| N-03 | Native integrated full scan | Connect signed guest import and technical reports to actual scan; same-run evidence, incomplete guest handling, private and safe reports |
| N-04 | Native root safety | Fixed privilege boundary, no arbitrary command, root-owned release/paths, audit lock, resource/time limits, compatible negative tests |
| N-05 | Install/update/rollback | Reuse release_management, add Native-wide audit lock, safe first install recovery, exact immutable signature verification and operator approval |
| N-06 | External AI/optional remote | Verified safe export and explicit nonroot fixed request interface; no root Codex; actual transport remains evidence-dependent |
| N-07 | Disposable Linux Native acceptance | Real OS resource/permission, signed release, failure/recovery, synthetic host/guest evidence; no actual PVE writes |
| N-08 | CI separation | Preserve Python 3.11/3.13, all diagnostic tests/AST; separate optional Worker jobs only after coverage and CI identity compatibility verified |
| N-09 | Native Install Kit | Exact source and manifest, independently reviewed operator trust, install/update/rollback plan; no installation authority |
| N-10 | Operator read-only PVE preflight | Existing authenticated access, actual versions/paths/storage/permissions and minimized evidence |
| N-11 | Separately approved first installation / Phase A | Actual root-owned release, approved service/optional remote checks, failure recovery; no automatic root deploy |
| N-12 | Actual audit and technical documents | Verified scope, normal/risk/UNKNOWN, per-host/guest/service evidence, stop rules |

The Native path has no external Worker prerequisite. An operator workstation for offline signing and optional external analysis is not an additional persistent server. Do not install a new runtime, modify repository visibility, change PVE or generate real keys in source CI. No actual installation until Native gates pass and separate operator approval is recorded.
