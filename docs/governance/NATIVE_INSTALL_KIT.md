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
