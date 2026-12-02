# Native Install Kit v1 — exact-source review only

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
