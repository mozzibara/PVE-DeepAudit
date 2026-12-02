# PVE DeepAudit v0.5.41 — Standing Authorization and Non-root Worker Auto-deployment

## 2026-12-02 exact acceptance hardening (PR #105)

The historical seven-day maximum below is superseded for automatic Worker approvals: a signed receipt must be valid now (issued_at <= now < expires_at) and its lifetime must not exceed 15 minutes. Future-issued receipts are denied. All Worker-root ancestors above the updater-owned directory must be root-owned, non-symlink directories without group/other write permission. Source/test changes do not authorize installation.

## 2026-12-02 integrated continuation (supersedes earlier missing-source statements)

See [integrated source and acceptance contract](../governance/SINGLE_ACCOUNT_RUNTIME_ACCEPTANCE_2026-12-02.md). The fixed coordinator now connects pinned tests, separate signer roles, local supervisor, durable recovery, and projected-only Worker advice. Source and synthetic acceptance do not establish real namespace isolation, signing-key protection, operational bootstrap, or PVE access. Policies remain disabled and the direct deploy CLI remains denied. No change to the read-only host authority or L3/L4 restrictions.

**Scope:** Production-source implementation and synthetic testing only. No Proxmox host installation, account configuration or live acceptance is claimed.

## 2026-12-02 Single-account amendment

The operator explicitly replaces mandatory independent GitHub identity/App/ruleset with a separately protected deployment gate. No additional GitHub identity or paid plan is required. GitHub CI remains necessary, not sufficient: independent pinned test policy, isolated candidate execution, complete Git diff and artifact provenance are required. Root release trust remains `/etc/pve-deepaudit/release-allowed-signers`; worker release trust is `/etc/pve-deepaudit/worker-release-signers`. The root, worker release and approval key sets must be disjoint; Root Release Key stays operator-only. Existing installations require an explicit operator migration; never reuse root keys as worker keys. Protected authorization documents and package build configuration are L3, not automatically promotable. No actual deployment approval is implied.

## Decision

Allow autonomous bounded read-only Proxmox audits and corresponding report writes, source corrections and CI, plus **only independently signed and policy-graded L0–L2 unprivileged worker code updates**. A root broker, gateway, SSH server, kernel, storage or running VM/LXC must never be updated automatically. Host operations and SMART self-tests/scrubs/restores are out of scope.

## Control-plane architecture

1. AI Work Local or Codex Local edits source and requests tests; it cannot edit the operator's fixed runtime policy or signing private key.
2. Independent CI performs Python 3.11/3.13 and security checks on the exact commit. A trusted, separately administered attestor derives the entire Git tree diff and issues a short-lived, detached OpenSSH-signed approval for the exact signed release manifest.
3. An operator-bootstrapped, separately root-protected controller (ops/worker/autodeploy.py) runs as a **non-root worker**, checks signature, actual old/new signed release diff, all protected gate results, expiry, privilege class, manifest hash and monotonic version, then stages a new immutable version and atomically switches only a worker-owned active pointer.
4. The privileged broker continues to run from its separate **manually controlled root-owned signed release**; its SafeRunner and independent command/argument/target allowlists never expand automatically. A dedicated worker can request only previously approved read-only broker operations.
5. The auditor preserves local, redacted, owner-only findings and domain reports. Incomplete coverage remains UNKNOWN or BLOCKED_BY_POLICY.

## Change classes and default-deny

| Level | Boundaries | Automatic promotion |
|---|---|---|
| L0 | Reports documentation, test files, version-only package metadata | Yes after all gates |
| L1 | Explicit src/pve_deepaudit/analysis_*.py or report_*.py additions/changes | Yes after all gates |
| L2 | Explicit src/pve_deepaudit/worker_probe_*.py or worker_collector_*.py additions/changes | Yes after all gates |
| L3 | CLI, signed release manager, original SafeRunner, authority/evidence/PII controls, policy data, GitHub workflows, AGENTS.md, unknown source | Never |
| L4 | ops/worker, ops/ssh, ops/broker, deployment to host, privileged/host service files | Never |

The maximum level across all changed paths governs. Rename must be presented as delete plus add. Invalid statuses, duplicate file records, path traversal, incomplete signed diffs and unclassified files reject the candidate. Package version metadata gets L0 only after comparing both **verified signed** versions byte-by-byte after version-literal normalization. Path classification does not prove a Python file safe; enforce non-root OS sandbox and fixed broker authority independently.

## Pinned trusted policy

Preprovision the root-owned, non-writable file /etc/pve-deepaudit/worker-autodeploy-policy.json with EXACT content schema:

~~~json
{
  "schema": "pve-deepaudit-worker-autodeploy-policy-v1",
  "enabled": true,
  "worker_root": "/var/lib/pve-deepaudit/worker",
  "release_signers": "/etc/pve-deepaudit/worker-release-signers",
  "approval_signers": "/etc/pve-deepaudit/worker-approval-signers",
  "max_level": "L2",
  "auto_activate": true
}
~~~

These fixed paths cannot be supplied by the AI client. All three signers files (including the separate root release trust anchor) must be root-protected, and the independent approval signer must be managed outside AI-accessible workflows. The root release signer, worker release signer and attestor must have distinct key material and independent issuance policy.

The directory /var/lib/pve-deepaudit/worker and its versions/ child must already be present as mode 0700 under the dedicated non-root UID. An **operator-bootstrapped signed previous version** must already be selected by a relative active -> versions/vX.Y.Z-12hex pointer. The controller refuses root or SSH_ORIGINAL_COMMAND use; it never creates accounts, configures services, enables SSH, or obtains sudo access.

## Independent approval contract

An approval file must be JSON with exactly these fields:

~~~json
{
  "schema": "pve-deepaudit-worker-autodeploy-approval-v1",
  "from_release": "v0.5.40-aaaaaaaaaaaa",
  "to_release": "v0.5.41-bbbbbbbbbbbb",
  "manifest_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "changes": [
    {"path":"src/pve_deepaudit/__init__.py","status":"M"},
    {"path":"src/pve_deepaudit/worker_probe_zfs.py","status":"A"}
  ],
  "ci":{"python311":"success","python313":"success","security":"success"},
  "issued_at":"2026-11-17T00:00:00Z",
  "expires_at":"2026-11-17T01:00:00Z"
}
~~~

**These values are illustrative, not a valid release authorization.** The private attestor must derive changes from the protected *complete repository* diff and independently verify the exact SHA's mandatory CI statuses. GitHub's editable source tree itself is not authorized to mint an approval. The host cross-checks packaged-source differences against this signed list, but cannot reconstruct non-packaged documentation/workflow diff without the independent attestor. Validity may not exceed seven days.

The independent signer uses principal and namespace pve-deepaudit-worker-approval. OpenSSH detached signature is verified against /etc/pve-deepaudit/worker-approval-signers, distinct from the signed immutable release's pve-deepaudit-release key. Release content is checked by the existing verify_bundle before and after copying. Manifest SHA-256 is checked again **after staging** to deny time-of-check/time-of-use artifact substitution.

## Operator-owned worker command interface

Executed only by a trusted, preinstalled, unprivileged runner; not exposed through the existing seven-verb root/SSH gateway:

~~~sh
python3 -I -B /trusted/ops/worker/autodeploy.py classify --changes /private/changes.json
python3 -I -B /trusted/ops/worker/autodeploy.py check --bundle /private/bundle --receipt /private/approval.json --signature /private/approval.sig
python3 -I -B /trusted/ops/worker/autodeploy.py deploy --bundle /private/bundle --receipt /private/approval.json --signature /private/approval.sig
~~~

The imported pve_deepaudit.release_management package must come from an **independently pinned root-protected install**, not an AI-writable clone or new worker release. The controller is itself part of the control plane and changes to it are always L4, hence operator-controlled.

## Required acceptance and explicit limitations

- Python 3.11/3.13 full unittest suite, existing command/evidence/persistence/PII static inventories, plus tests/test_worker_autodeploy_v0541.py, must pass.
- The controller must reject missing/malformed/expired signatures, missing CI gate, approval-to-bundle mismatch, active version mismatch, manipulated source or manifest, privilege-tier changes, path traversal and concurrent deployment. It leaves active release unchanged on a pre-switch failure.
- Activation is an **atomic worker symlink swap only**; no reboot, root broker restart, PVE write, guest start/stop, backup, scrub or SMART self-test. It intentionally retains previous signed releases. No old-release garbage collection is implemented.
- Atomic pointer activation does **not** constitute an end-to-end hot upgrade or complete rollback. The single-account checked activation helper adds a supervisor-bound pre/post health and rollback contract; the legacy primitive remains source-only, and real isolation, audit draining, health execution, and crash recovery must be verified before activation. Already running worker processes must use pinned immutable versions; an independent health gate and safe worker-runner are needed for automatic post-activation rollback.
- The protected attestation issuer, transport/trigger, worker OS sandbox, initial trust bootstrap and real PVE acceptance have **not** been installed or tested. Do not claim continuous autonomous deployment until these integrations are validated on the intended host.
- Access to external USB and storage content may cause I/O and spin-up even for metadata reads. This standing authorization does not include high-impact diagnostics or secret contents.
- No automated deployment policy may be broadened by code pushed to the same GitHub repository. Explicit operator authorization is still needed to change root broker, SSH, signing/trust or privileges.

## Source anchors

- ops/worker/autodeploy.py
- tests/test_worker_autodeploy_v0541.py
- src/pve_deepaudit/release_management.py (unchanged, manual-only)
- docs/audits/IMMUTABLE_RELEASE_V0540.md
- docs/audits/PRIVILEGED_BROKER_V0539.md
- docs/audits/SSH_WORK_GATEWAY_V0538.md
