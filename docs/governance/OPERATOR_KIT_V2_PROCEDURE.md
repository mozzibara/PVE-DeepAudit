# Operator Kit v2 — source procedure, review only

This is the predevelopment procedure, not a final issued kit or installation authorization.
P0-G and independent GitHub governance are retired. Use ordinary same-account CI.
No user action, live PVE access, private key generation, installation, privilege change or automatic deployment is authorized by this document.

## Consolidated session 1 (after source and nonproduction acceptance)

1. Obtain the separately supplied reviewed main commit, ZIP SHA-256 and manifest SHA-256. Verify the ZIP before extraction; use a new external directory. Verify the review source/manifest, not an unreviewed checkout or a digest supplied only by the archive.
2. Windows (Python 3.11+, PowerShell): use operator-plan.ps1 -Mode PLAN -Commit COMMIT -ManifestSha256 DIGEST; use -Mode PREPARE with -OutputDirectory NEW_DIRECTORY to prepare a new keyless review copy. No elevation, key generation or host changes.
3. Linux (Python 3.11+): use sh operator-setup.sh plan COMMIT DIGEST, then sh operator-setup.sh prepare COMMIT DIGEST NEW_DIRECTORY. Existing directories, tamper, invalid SHA and aliases fail closed.
4. Only in a separately approved, protected non-PVE Linux environment, with a reviewed Root public key and exact local confirmation, run the existing APPLY_DISABLED path: sh operator-setup.sh apply-disabled COMMIT DIGEST ROOT_PUBLIC_KEY STAGE-DISABLED:COMMIT:DIGEST. This wrapper never invokes sudo. Do not run it now or on the PVE host. It is not installation or activation. Never overwrite an existing or partially created stage.
5. Use existing operator_entry.py initial-rootfs with reviewed root-owned Python 3.11/3.13 inputs and exact BUILD-ROOTFS confirmation. Review the resulting digest. Use initial-baseline with the reviewed rootfs digest, exact offline Root-signed bundle and PIN-INITIAL confirmation. The Root private key remains with the operator, never in the kit, protected host, AI context or Git. The separate Worker release UID signs the disabled baseline. No approval receipt or active pointer is created.
6. Run the existing stdin-only PVE preflight via a pre-existing authenticated admin channel, after host-key pinning, only when explicitly authorized. Return only minimized statuses and digests. No live configuration changes. Verify compatible transport and role/permission boundaries. Missing or uncertain observations stay UNKNOWN/BLOCKED.

## Consolidated session 2 (separate first-install approval required)

- Review exact signed Root release, actual host preflight, installation target, backup/rollback and collision-free fixed paths. Use the existing protected release-stage, release-verify, release-plan and release-switch procedures from ../audits/IMMUTABLE_RELEASE_V0540.md, using a previously trusted operator CLI. Never execute an unreviewed downloaded installer as root.
- Use existing broker and SSH examples only after reviewing actual numeric UID/GID, node, socket and effective SSH Match policy. See ../audits/PRIVILEGED_BROKER_V0539.md and ../audits/SSH_WORK_GATEWAY_V0538.md. Preserve emergency console access, existing SSH configuration and old signed versions. No broad sudo or Docker root socket.
- Use the existing GET-only proxy contract; live transport, actual producer and hardware coverage are EVIDENCE_DEPENDENT. If no approved path exists, leave UNKNOWN rather than add arbitrary execution or privilege.
- Execute Phase A negative/positive acceptance with separately approved operations; no automatic deployment until explicit operator decision and verified rollback/containment. Actual audit results are not claimed in CI.

## Failure and evidence rules

PLAN/PREPARE must never create keys or change system paths. APPLY_DISABLED must leave policies disabled and no active pointer; preserve partial/failure evidence and stop, no overwrite or automatic retry. Return only minimized status, exact SHA/digests, safe counts and UNKNOWN/BLOCKED, never private key, raw diagnostic output, personal identifiers or full private reports.

This file is a source guide only. The final Operator Kit is not yet issued; PREDEPLOY_P0_COMPLETE remains false until the required operator and runtime boundaries are actually accepted. First installation requires separate approval.
