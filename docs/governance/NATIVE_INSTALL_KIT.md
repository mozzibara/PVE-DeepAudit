## 2026-12-13 — current UC-R2 v0.5.53 freeze reference (candidate)

STEP10 COMPLETE_UC_R2_OFFLINE; STEP11 COMPLETE_UC_R2_LIVE; A05 APPROVED; STEP12 NOT_COMPLETED pending separate F12-03 approval, F12-04 merge and F12-05 independent stored-state review. R34 five bounded actual corrections verified; actual PARTIAL / exit 1; full_inventory_verified=false; Production HOLD; Auto Deploy DISABLED. Current product commit 1ff0695db48bdb11b8c830d431eeb8c5f72829af and installed release v0.5.53-1ff0695db48b are distinct from document HEAD. See [current freeze record](UNIVERSAL_LOCAL_STEP12_FINAL_FREEZE_2026-12-13.md), [live acceptance](UNIVERSAL_LOCAL_STEP11_LIVE_ACCEPTANCE_2026-12-13.md), [operator manual](PERSONAL_LOCAL_OPERATOR_MANUAL_V053.md), [operator command defaults](OPERATOR_LOCAL_COMMAND_DEFAULTS_2026-12-13.md), and [current residual overlay](UNIVERSAL_LOCAL_UC_R2_RESIDUAL_2026-12-13.csv). All text below is preserved historical material where it describes earlier pending/unauthorized states; no new live action or Main merge authorized by this candidate.

README and Native Kit documentation are manifest inputs: newly generated review artifacts are not the archived accepted Kit. For Personal Local updates use the profile-specific adapter and PERSONAL-AUDIT confirmation, not the historical Legacy route. Do not reinstall the accepted release solely for a document change.

# Native Install Kit v1 — exact-source review only

## 2026-12-07 — v0.5.50 operator-local execution mode

For the next independently reviewed and signed version, native_operator.py install/resume and native_enrollment.py audit-update default to DIRECT_ADMIN (still a supervised transient service, without OS filesystem/cgroup/syscall sandbox). Add --execution-mode SANDBOXED to retain the former restrictions. No automatic fallback. These are operator-local CLI choices, not a new remote gateway capability. Review-only static service examples remain sandboxed alternatives. The result identifies the chosen execution_mode; this is not independent runtime attestation. Existing exact signature, preflight, claim, receipt and verification steps are unchanged. The consumed v0.5.49 audit cannot be replayed; a new version requires a new exact signed plan and separate live authorization.


This kit is a keyless operator review package, not an installer that grants root authority. It contains the exact Git package source and Native instructions, no Legacy Worker payload, private keys, credentials, generated audit reports or model dependencies. It has no INSTALL/APPLY command. N-10 (actual read-only PVE preflight) and separately authorized N-11 (first installation) remain distinct.

## 1. External review workstation

Obtain the exact merged commit, successful required CI, artifact manifest SHA-256 and ZIP digest independently from GitHub. Download the matching Native Install Kit artifact, inspect the ZIP file list before extracting into a fresh directory. Review the verifier and all source changes independently of the AI-writable repository. Run from the extracted kit root:

```text
python -I -B ops/native/native_kit.py verify --kit . --commit EXACT_COMMIT --manifest-sha256 EXACT_MANIFEST_SHA256
```

A verified kit proves the file inventory relative to the supplied independent pins, not trusted operator identity or safe deployment. Do not execute a downloaded root script based solely on its self-verification. If the repository becomes private, use independently authenticated review; the public REST adapter cannot substitute for it.

## 2. Read-only operator session (N-10)

Using existing authenticated PVE SSH access (no new root SSH exposure), inspect the actual environment with the independently reviewed standalone `ops/native/native_preflight.py` on stdin with Python -I -B. No credentials or paths are returned by this metadata-only script. Compare the numbered checks against the source; missing prerequisites are MISSING or UNKNOWN, not normal. Review actual PVE version, available commands, storage/guest access, OS compatibility, dedicated accounts, existing services, backup and rollback plan. The metadata report is NOT a trust or install approval.

## 3. Separately approved local installation (N-11)

Only after the operator explicitly approves the exact reviewed commit and host plan, create separate offline control/release signing trust (never on the PVE host or in GitHub). Use a detached clean Git checkout of the exact commit, compare its package files to the kit manifest, and run the reviewed release-build command twice with distinct external signing keys and distinct new output directories. The existing release-build requires clean Git HEAD; the extracted keyless kit is not a Git checkout. Transfer only signed bundles and the relevant public trust anchors by an independently trusted operator channel. Do not transfer private signing keys to PVE. Root trust files and exact approved control commit under /etc/pve-deepaudit must be independently provisioned and protected.

Review the installed paths, permissions, lock file, owner-private audit/ledger directories and optional guest/gateway policy before applying anything. Use an independently reviewed local bootstrap (not an unverified candidate) to invoke native-stage-control and native-stage-initial with exact explicit confirmations, verify immutable bundles, then native-switch with exact expected-current none and explicit SWITCH confirmation. Keep service/socket examples disabled until compatibility checks and separate approval. Copy only reviewed unit content to the intended systemd names, never install the .example files verbatim or leave placeholders unresolved. Use native-exec with exact approved commit for the initial full scan; confirm private reports and strict verification. Optional fixed guest mTLS and SSH relay require additional operator provisioning; no guest lifecycle changes, public ports, root shell or forwarding. No periodic auto activation.

## 4. Update and recovery

Signed Native release updates: stage, inspect plan, stop all project service/socket instances by operator, explicit native-switch expected-current and target, verify result, rollback to exact retained verified release if necessary. Independent control update: independently pin target approved control SHA and use a separately reviewed offline bootstrap native-control-transition replace with exact current and target; retained old control is not deleted. For rollback retire the current control under its independently approved SHA, independently repin retained old SHA, restore with expected-current none. If interruption leaves absent active control, restore only the exact retained independently approved control. Never delete ledgers to retry approvals. Review manual recovery on power loss; no automatic repair, no automatic root updates.

All flags INSTALLATION_AUTHORIZED, MINIPC_INSTALLED, PREDEPLOY_P0_COMPLETE and AUTOMATIC_DEPLOYMENT_ENABLED remain FALSE until the appropriate actual operator gates. See NATIVE_RUNTIME_CONTRACT_V1.md. Actual live PVE, production keys, guest identity and network compatibility remain evidence-dependent.

## 5. R-01~06 operator workflow (new candidate tools)

After all exact-source and post-main gates pass in #84, use the new kit, not the previous artifact. This remains an operator-reviewed kit, not an automatically trusted installer.

### Session A (read-only; no installation)

From the verified kit directory in PowerShell, set the exact independently confirmed commit and manifest digest, then run:

```powershell
$Commit = 'EXACT_FINAL_COMMIT'
$Manifest = 'EXACT_FINAL_MANIFEST_SHA256'
$Target = Read-Host 'Existing trusted PVE administrator SSH alias'
& .\ops\native\Invoke-NativePreflight.ps1 -Commit $Commit -Manifest $Manifest -Target $Target -Output "$HOME\Downloads\native-preflight-result.json" -ConfirmReadOnly
```

The report is outside the kit, contains only metadata/Boolean/enum/count fields, and will not overwrite any earlier report. Use the existing authenticated SSH path; if root observation is unavailable, do not enable root SSH or weaken host-key checks. Use the operator console for equivalent reviewed preflight. Return only the JSON. MISSING project paths are normal before first installation; unsafe parents, unsupported PVE major, inaccessible inventory, active project services, or insufficient disk space block the installation tool. A 1 GiB free-space floor is an initial gate, not a guarantee of total report retention capacity.

### Session B (explicit approval, local offline signing and root operator install)

An independent operator must review the exact source, verifier and bootstrap outside the AI-writable repository. In existing nonroot Linux/WSL, use a clean detached checkout of the exact commit and the verified kit. Create or select two distinct operator-controlled Ed25519 signing keys outside the checkout and kit; protect and back them up independently. Do not upload keys. Create each allowed-signers file from its own public key, with principal `pve-deepaudit-release` and the public-key line. Do not reuse one key for both purposes. The tool never creates operator keys.

```bash
python3 -I -B "$KIT/ops/native/native_operator.py" prepare \
  --kit "$KIT" --commit "$COMMIT" --manifest-sha256 "$MANIFEST" \
  --checkout "$CHECKOUT" --output "$NEW_TRANSFER_DIR" \
  --preflight "$PREFLIGHT_JSON" \
  --control-key "$CONTROL_PRIVATE" --release-key "$RELEASE_PRIVATE" \
  --control-signers "$CONTROL_PUBLIC_ALLOWED" --release-signers "$RELEASE_PUBLIC_ALLOWED" \
  --confirm "PREPARE:$COMMIT"
```

Use absolute paths; the new transfer directory must not exist. Optional `--guest-tls` is allowed only after separate real guest identity/trust provisioning and approval; this choice is bound to the approval digest. Copy only the verified kit and generated transfer directory to new root-owned, non-writable-by-others directories over a previously authenticated operator channel. Never copy signing keys. On PVE, independently review and protect separate bootstrap copies of native_operator.py, native_kit.py and native_preflight.py before executing any root code. Obtain the exact approval SHA-256 via the independent operator preparation output, not a value supplied by a candidate on the host. The root tool verifies the reviewed package contents, both signatures, both public signer pins, preflight and exact approval. Run from the operator's local root context after explicit install approval:

```bash
/usr/bin/python3 -I -B "$PROTECTED_BOOTSTRAP/native_operator.py" install \
  --kit "$ROOT_OWNED_KIT" --bundles "$ROOT_OWNED_TRANSFER" \
  --commit "$COMMIT" --manifest-sha256 "$MANIFEST" \
  --approval-sha256 "$APPROVAL" --confirm "INSTALL:$COMMIT:$APPROVAL"
```

It provisions only its fixed project paths, verifies/stages control and release, activates the exact release, and performs one resource-limited transient audit. No timer, service enablement, automatic remote SSH setup, PBS or guest policy creation, auto repair or automatic deployment. `LOCAL_FIRST_AUDIT_VERIFIED` is a local report integrity result, not whole-system normality. Return the minimized safe result and keep the private technical report on PVE. If interrupted before the first-acceptance marker exists, a separately approved `resume` command with the same pins and `RESUME:$COMMIT:$APPROVAL` may continue exact already-staged state. Once the marker is consumed, no automatic rerun; inspect local state and independently authorize further audit or exact native-deactivate/recovery. Never erase trust/ledger files to force a retry.

Live guest mTLS and PBS require separate operator-provisioned policies with real identities, endpoints, read-only authority, CA and protected credentials; do not assume or create them in the installer. The fixed PBS profile format and targeted guest receipt scope are in [NATIVE_FINAL_GATES.md](NATIVE_FINAL_GATES.md). An unconfigured/inaccessible target remains UNKNOWN. SSH remote Controller deployment remains an optional operator-reviewed live step; the baseline first audit uses a transient local service. All N-10~12 evidence and final installation authorization are still required.


## 6. Existing installation: one reviewed update and integrated audit (GAP-06–08)

Do **not** invoke the initial-install or resume command for an installed host. Keep the existing control/release signer keys and retained releases. All commands below are operator-only; use independently reviewed exact-commit kit and bootstrap copies in protected local locations. The new tool does not create guest keys/accounts/ACLs, provision trust, repin control approval, start persistent sockets, or change a release pointer.

**U-1: observe and plan.** On the existing PVE local root operator console, use a verified, root-protected kit and independent reviewed bootstrap. Redirect stdout to a NEW owner-private file outside the kit (umask 077, shell noclobber). Example, with independently obtained `KIT`, `BOOTSTRAP`, `NEW`, `MANIFEST` and private output path:

```bash
umask 077
set -o noclobber
python3 -I -B "$BOOTSTRAP/native_enrollment.py" observe \
  --kit "$KIT" --commit "$NEW" --manifest-sha256 "$MANIFEST" \
  --confirm "OBSERVE:$NEW" > "$PRIVATE_OBSERVATION"
```

Bootstrap includes independently reviewed native_enrollment.py, native_operator.py, native_kit.py and native_preflight.py. Review actual old control and release signature, installed manifests, signer anchors, all discovered VM/LXC identities and states, local transport profile and PBS metadata policy. The observation is **private** (raw structural guest IDs, private IPs, public certificate pins); never send it to GitHub/AI. Local protected credential metadata is fingerprinted for change detection; no credential content or credential-content hash is exported. No network probe, live guest identity, PBS version/ACL or Docker daemon availability is established. Use an already trusted nonroot guest access path to run `observe-guest` with the same kit pins and `--confirm OBSERVE-GUEST:$NEW` on each accessible guest, with private stdout. Unreachable guests remain UNKNOWN. Confirm guest identity/pin, local scope, UID, Python roots and proxy status independently. A socket being present does not prove proxy authorization.

Use nonroot Linux/WSL for preparation (from PowerShell, launch existing Ubuntu WSL; keep private output on its Linux filesystem, not unprotected shared folders). Transfer only private observation through an existing trusted operator channel. `plan` emits `enrollment-plan.private.json`, `enrollment-preflight.safe.json`, and `preflight.json` in a new 0700 directory; files are 0600. Return only the safe JSON if assistance is needed.

```bash
python3 -I -B "$KIT/ops/native/native_enrollment.py" plan \
  --observation "$PRIVATE_OBSERVATION" --output "$NEW_PLAN_DIR"
```

Missing guest/PBS configuration or running unregistered guests requires explicit `--allow-limited`; a malformed or stale binding blocks. No subset of already registered guests is silently selected. For planned manual enrollment, create an operator-private intent with schema `pve-deepaudit-native-enrollment-intent-v1`, `guests` rows containing exactly type, vmid, address, certificate_sha256, collection_policy_sha256 (null for explicit legacy default), and `pbs_profile_sha256` (null for absent PBS). Use only independently verified discovered identities, expected public cert pins and exact reviewed fixed policy-file digests. Existing endpoint rotation/removal or configured PBS scope change is outside this minimal tool. Do not include keys or tokens. Run `propose --observation ... --intent ... --output NEW_PRIVATE_FILE`, then `review-proposal --proposal ... --confirm PROVISION:NEW:PROPOSAL_SHA256`. This is a review-only record, not execution authority. Separately approve actual targeted changes, try one representative guest, then remaining explicitly approved targets; no arbitrary guest exec, Docker group membership, direct daemon socket, elevated PBS roles or auto-generated trust. Repeat observe and plan after manual provisioning so update scope reflects actual local state.

**U-2: sign once.** On WSL, use a clean exact detached checkout and existing independently protected distinct signing keys/allowed signers; current anchor bytes must match the observation. Use the final plan digest from plan output. The update-only approval schema is not accepted by initial install.

```bash
python3 -I -B "$KIT/ops/native/native_enrollment.py" prepare-update \
  --kit "$KIT" --commit "$NEW" --manifest-sha256 "$MANIFEST" \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --confirm "SIGN:$NEW:$PLAN_SHA" \
  --checkout "$CHECKOUT" --output "$NEW_TRANSFER_DIR" \
  --control-key "$CONTROL_PRIVATE" --release-key "$RELEASE_PRIVATE" \
  --control-signers "$CONTROL_ALLOWED" --release-signers "$RELEASE_ALLOWED" \
  --preflight "$PLAN_DIR/preflight.json"
```

Transfer only verified kit, private plan, and signed transfer directory (no private signing keys) to protected root locations. On PVE, after operator independently approves exact old/new/plan and bundle approval digest, run:

```bash
python3 -I -B "$BOOTSTRAP/native_enrollment.py" reserve-update \
  --kit "$KIT" --commit "$NEW" --manifest-sha256 "$MANIFEST" \
  --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --bundles "$BUNDLES" \
  --bundle-approval-sha256 "$BUNDLE_APPROVAL" \
  --confirm "UPDATE_AND_AUDIT:$OLD:$NEW:$PLAN_SHA"
```

The command re-observes current signed installed source and local profiles, verifies both new signatures against unchanged installed trust anchors, compares signed file contents to the reviewed kit and reserves one attempt for the exact new commit in the existing root-private ledger parent. No actual update occurs. Under exclusive operator maintenance (no concurrent changes), use existing independently reviewed primitives: stage signed release; review release plan; separately pin exact new approved control SHA using operator's independently protected procedure; invoke native-control-transition replace with exact old/new confirmation and signed control; invoke native-switch activate with exact previous/current release IDs. See §4 and the verified CLI help. Do not invoke candidate root scripts merely because they are in a review kit; use protected independently reviewed bootstrap, and retain existing trust anchors and old releases. The tool does not automate repinning or transition; no automatic rollback.

**U-3: one integrated audit.** When exact signed control and release are both active, and guest/PBS local scope remains unchanged, run the same arguments as reserve-update but use `audit-update` and `--confirm "AUDIT:$NEW:$PLAN_SHA"`. Before launch it re-verifies signatures, manifests, reservation and observed scope, then exclusively consumes the per-commit audit marker. Existing transient Native service performs the full audit (guest TLS if selected, fixed PBS if configured), verifies Manifest and private technical digest, and returns only validated safe result. A failure consumes the attempt; no marker deletion, auto retry, auto repair or auto rollback. Stop and review retained local evidence. A new operator-authorized recovery is separate from this one-use workflow.

The plan digest binds the observed host scope, not a remote guest's mutable state; independently verify guest policies and actual endpoint identities at the operator-controlled boundary. Host-local file metadata checks are change detectors, not remote authority proofs. A verified report can contain UNKNOWN/partial outcomes; check actual PVE, guest and PBS coverage before final acceptance. No claim of successful restore without an authorized real restore test. Never treat this document or passing CI as production approval.


## 2026-12-11 — current UC-R2 closure and STEP11/12 handoff

Current authoritative status: **STEP10 COMPLETE_UC_R2_OFFLINE** on accepted product `d37e8f67a54af0a0f149579231896811a213626c` / tree `07fb646cba1f4a23fb29a898819f7ba580d177ac`; 16/16 product workflows, 23/23 jobs, 12/12 required Local workflows, all ten G10 gates PASS_UC_R2_BOUNDED. Closure record `a3e4f757782ef296393b2678175f13817265937c` is documentation-only. The standard personal profile is personal-local-v2 via personal-audit; full_inventory_verified=false. Earlier pending or blocked text is historical, not current status. See [final acceptance evidence](UNIVERSAL_LOCAL_STEP10_UC_R2_EVIDENCE_2026-12-11.md) and [STEP11/STEP12 handoff](UNIVERSAL_LOCAL_STEP11_STEP12_HANDOFF_2026-12-11.md).

STEP11 NOT_AUTHORIZED; STEP12 NOT_STARTED; production HOLD; automatic deployment DISABLED. Existing Native install/update contract and trust anchors unchanged. Actual source review: release_management.native_exec invokes scan/native-family-scan; native_operator/native_enrollment audit-update therefore does not automatically exercise personal-audit. Do not count a Legacy scan as Personal Local acceptance; select and verify an authorized exact-source execution route before actual installation/audit. Existing Native installation instructions require reviewed merged source and signed bundles; no bypass or Main merge approval in this handoff. Review-only Ubuntu artifact 16487290929 remains pinned to d37e8f67, not a later documentation HEAD. README and this Native Kit document are manifest inputs; these explanatory document changes do not change the accepted product executable source or retroactively alter that archived Kit. A new Kit from a new commit has its own identity. No live access, signing, install, merge, deploy, or visibility change. No new product code or test changes.
