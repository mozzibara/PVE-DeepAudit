# Independent deployment boundary review (2026-12-02)

Scope: bounded source review of the PR #103/#104 deployment boundary, not full 39-file audit acceptance. Baseline main ae96f92faaf20393fcd7a0cbc93b8ec8bf53359b, CI #46792237867: 1,891 tests on each interpreter. No live host changes, production keys, or repository visibility changes.

## Reproduced and corrected (PR #105)

- CI attempt-specific jobs and run/main re-observation: test-only RED #46793843790 (three failures); first GREEN #46794040854. Foreign and duplicate job IDs are denied; identity is pinned within each observation, not persisted across independent observations.
- Worker-root ancestors above updater-owned root must be root-owned; approval validity must be current and at most 15 minutes. RED #46794223989 (three targeted failures); valid signature alone is insufficient. Historical seven-day contract superseded. Current validity is checked during candidate verification.
- Final HEAD c2679c3484c955eeb7b5c938a1467b13b33dad9e: push #46794563607 and PR #46794568864, both matrix jobs 21/21 and 1,897 PASS. Squash main e480bb57af9659c784f97ef0f780163629e9e3b0, tree 51babca862ee6a379dbd7a8d00912ed03226e979 matches exact HEAD, postmerge #46794788691 same results. Persistence inventory 89 modules, 95 sites, 0 unclassified, 0 stale.

## Remaining acceptance gaps

| Boundary | Observed source / limitation | Required evidence |
|---|---|---|
| Linux sandbox | Fixed bwrap/prlimit argv, separate UID, empty rootfs mounts and nested mount rejection; no runtime evidence here | Non-production actual UID mapping, no-new-privileges, capability, namespace, write/read/network negative tests, cgroup and timeout tests |
| Rootfs / fixed suite | Pinned digests and source snapshots; actual compatible dual Python rootfs and permissions absent | Build reviewed rootfs, verify symlinks, mount points, special files, executability and hash reproduction; run actual fixed suite |
| Candidate tests | In-process tests can be influenced by candidate code | Independently pinned checks and externally observed isolation, never assert arbitrary-code safety |
| Health | health_fixed checks CLI version output; not projected advisory behavior | Exercise actual bounded advisory runtime with synthetic normal/UNKNOWN/warning fixtures and denial of invalid output |
| Signers and Git | Source separation, exact package/Git checks, ephemeral test keys | Actual non-root roles, directory and key permissions, private repository read-only auth, exact CI identity through handoff |
| IPC/recovery | Private inherited socket, bounded messages, durable journal and rotation | Actual process termination, timeout, interrupted rotation, recovery and second candidate tests; fail closed on ambiguous artifacts |
| Report handoff | Root-protected private report projection, count-only advisory | Actual verified report path and re-audit trigger; no raw evidence exported |
| L0-L2 | Classification exists, only projected-only L1 runtime path implemented | Do not assert automatic L2 collector replacement; keep scope consistent with fixed suite and authority |
| Kit | prepare_kit extracts Git blobs; bootstrap is PLAN_ONLY presence report | Reviewed non-production initialization, immutable trust files, distinct roles, idempotence, rollback, safe result JSON, then final Windows/Linux package |
| Storage | History preserved, pending failures blocked | Bounded resource plan and safe operator-reviewed retention; never delete evidence automatically |

## Environment decision

No protected execution environment accepted yet. Existing OCI may be reused only after independently confirming AI runner cannot gain root or access signer material and has adequate resources. Do not assume independence from service-account names alone. Direct execution on the PVE host is not accepted for untrusted candidate testing. Separate protected Linux environment on existing Windows/WSL2 is a conditional alternative, requiring Windows-admin independence, actual Linux isolation and resource verification. Keep co-located coordinator and Worker unless transport is separately designed and tested. Do not provision additional infrastructure by default. Current review container cannot clone via DNS and lacks bwrap and ssh-keygen; it cannot establish the required non-production runtime chain. GitHub CI success is source/synthetic evidence, not runtime acceptance.

## Gates

SOURCE_READY / SYNTHETIC_VERIFIED for the bounded corrected contracts only. NON_PRODUCTION_RUNTIME_VERIFIED, OPERATOR_SETUP_VERIFIED, LIVE_HOST_VERIFIED are not established. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; automatic deployment disabled. #79 and #84 remain OPEN. Preserve all historical records. No final operator ZIP or installation request before remaining source and non-production acceptance.
