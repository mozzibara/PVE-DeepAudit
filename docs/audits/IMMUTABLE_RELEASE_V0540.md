# PVE DeepAudit v0.5.40 — immutable, signed, manual-only releases

## Implemented scope

This release adds three **opt-in** functions in the operator CLI:

1. **Immutable root-owned release staging:** source-only, dependency-free Python package (normal `.py` files + data JSON + fixed entrypoint) installed as a *new* version directory under `/opt/pve-deepaudit/releases`. No overwrite of existing version and no auto-activation.
2. **Full-file integrity + provenance:** every file is SHA-256 checked against a manifest, and the manifest has a real OpenSSH Ed25519 detached signature verified with a pinned, separately provisioned allowed-signers trust anchor. Packaging checks the named commit against clean Git HEAD. Signer identity and namespace are fixed to `pve-deepaudit-release`.
3. **Manual rollback:** read-only `release-plan` and operator-only `release-switch`, requiring the exact expected current version, the literal `SWITCH:<target>` confirmation, a stopped root broker service, a valid trusted candidate and an atomic root-owned active symlink. **Neither switch nor stage calls start/stop/restart**. Rollback must select a strictly earlier signed version.

No network downloader, GitHub Actions host write, Work Local release verb, shell escalation, systemctl mutation or Proxmox configuration mutation was introduced. The existing seven-verb SSH ForceCommand list is unchanged.

**Status:** GitHub source and CI simulation only. No real Proxmox host connection, root account provisioning, root-owned install, signing-key creation, signing of real releases, or rollback on the mini-PC has been performed.

## Security and reproducibility properties

- Only `src/pve_deepaudit/*.py`, `src/pve_deepaudit/data/*.json` and the static `entrypoint.py` enter the bundle. No `/etc`, `/var/lib`, git credentials, SSH keys, audit logs, cache files, virtual environments, private runtime policy, or external source symlinks.
- The signed `manifest.json` contains release ID, full 40-hex Git commit SHA, code version, source-bound broker/gateway policy schema interfaces, zero third-party runtime dependencies, sorted file paths/sizes and SHA-256 digests. The `manifest.sig` is a detached OpenSSH signature over the **exact manifest bytes**.
- `release-build` demands clean Git HEAD equal to `--commit`; every shipped source file must match Git's tracked-file inventory, and the source package's `__version__` must match `--version`. Python bytecode caches are excluded, never shipped. Unit tests only bypass Git provenance for isolated synthetic fixtures; the CLI never exposes this bypass.
- Root staging double-verifies before and after copying and re-checks root-protected parents. The target must not exist. Temporary directories are root-private (0700); installed files are read-only to non-root (0444) with non-writable directories (0555).
- An exact single host trust anchor `/etc/pve-deepaudit/release-allowed-signers` is required for host stage/plan/switch. Signing private keys remain **off the Proxmox host**. Rotating or revoking an allowed signer is an operator operation.
- A root-owned private `/opt/pve-deepaudit/.release-switch.lock` (0600) prevents competing operator link switches.\n- `/opt/pve-deepaudit/active` must be a root-owned relative symlink `releases/vX.Y.Z-<12 hex>`; untrusted targets, extra files, symlinked release contents and group/world-writable paths are denied.
- The new launcher is intended for `/usr/bin/python3 -I -B /opt/pve-deepaudit/active/entrypoint.py ...`. `-I` isolates ambient Python environment; `-B` suppresses bytecode writes. This source-directory format preserves AST/source-file inspections that a zipapp would break.
- Signed broker/gateway policy interface schemas must match between current and candidate versions; incompatible schema upgrades or downgrades require a separate operator migration. This does not by itself prove full config compatibility.\n- The service must be stopped before switching the pointer. The operator must also drain or disable new gateway sessions during a maintenance window to prevent overlapping old/new code imports.
- Keeping multiple versions uses more disk space. The tool intentionally does not delete old releases, audit evidence or private settings.
- Root file ownership/modes are not absolute tamper resistance against a compromised root process, and verified file contents do not prove code correctness or live host behavior. This is an independent policy layer, not a substitute for secure boot, OS access controls or full live acceptance.

## One-time human-owned host provisioning — NOT automated

An administrator with independent console/SSH administration access prepares root-owned `/opt/pve-deepaudit`, `/opt/pve-deepaudit/releases`, `/etc/pve-deepaudit`, and root-owned allowed-signers file. Protect every ancestor directory against group/other write, and do not allow the restricted Work/SSH auditor to edit these paths. Example for *human review only*:

```sh
sudo install -d -o root -g root -m 0755 /opt/pve-deepaudit /opt/pve-deepaudit/releases
sudo install -d -o root -g root -m 0755 /etc/pve-deepaudit
# Copy and review the public-key allowed-signers file from a separate trusted device:
sudo install -o root -g root -m 0644 /path/to/operator-reviewed-allowed-signers \
  /etc/pve-deepaudit/release-allowed-signers
```

On a separate signing machine, generate an **Ed25519** signing key with a passphrase; retain only the public key in the Proxmox allowed-signers file. A single line of that file has the shape:

```text
pve-deepaudit-release ssh-ed25519 AAAA... operator-release-key
```

The first field above is the trusted principal used by `ssh-keygen -Y verify`. Do not place the signing private key in the Git repository, root host release, or AI context.

**Bootstrap prerequisite:** the operator must install and independently verify the release-manager CLI itself using a separate trusted procedure. Do **not** execute a newly downloaded unverified `release_management.py` as root merely to install its own first copy. The normal stage/switch commands are for future operator-approved versions from an already trusted installation.

## Offline build and preflight on developer workstation

After code review/CI and on a **clean checked-out Git commit**:

```sh
COMMIT="$(git rev-parse HEAD)"
pve-deepaudit release-build --source "$PWD" --output "$PWD/../release-v0.5.40" \
  --commit "$COMMIT" --version 0.5.40 --signing-key /secure/operator-release-key
pve-deepaudit release-verify --bundle "$PWD/../release-v0.5.40" \
  --trusted-signers /secure/operator-allowed-signers
```

Export only the signed bundle to the host via a separately authorized **operator-controlled** transfer channel. The Work ForceCommand account cannot SCP/SFTP, run the release CLI, or select paths. Manifest and signature must travel with all files. Do not rely on Git tags, version strings or hash files alone as an independent trust anchor.

## Operator-only staging and first-time activation (procedural example)

```sh
# Use the independently installed, previously trusted operator CLI, NOT an AI worktree.
sudo pve-deepaudit release-stage --bundle /path/to/operator-transferred-release
sudo pve-deepaudit release-verify \
  --bundle /opt/pve-deepaudit/releases/v0.5.40-<12hex> \
  --trusted-signers /etc/pve-deepaudit/release-allowed-signers --installed
sudo pve-deepaudit release-plan --target v0.5.40-<12hex> --action activate

# Independently drain auditor sessions and stop the service at the console.
sudo systemctl stop pve-deepaudit-broker.service
sudo pve-deepaudit release-switch --target v0.5.40-<12hex> \
  --action activate --expected-current none --confirm 'SWITCH:v0.5.40-<12hex>'
# Install or verify separately reviewed systemd unit (ops/broker/privileged-broker.service.example).
sudo systemctl start pve-deepaudit-broker.service
sudo systemctl status pve-deepaudit-broker.service --no-pager
```

The installed service unit is an **example**, not deployed by GitHub. Operator must validate actual PVE node, Python version, account IDs, binary paths, PVE permissions, root broker socket, trust anchor, systemd hardening and SSH access before enabling it.

## Manual rollback — never an AI-triggered operation

A signed and installed older version must already exist. If the old release was created before v0.5.40 and never independently repackaged/signed, it is **not** a valid rollback candidate.

```sh
sudo pve-deepaudit release-plan --target v0.5.40-<old12hex> --action rollback

# Operator stops root service and drains restricted SSH gateway sessions.
sudo systemctl stop pve-deepaudit-broker.service
sudo pve-deepaudit release-switch --target v0.5.40-<old12hex> \
  --action rollback --expected-current v0.5.41-<new12hex> \
  --confirm 'SWITCH:v0.5.40-<old12hex>'
sudo systemctl start pve-deepaudit-broker.service
sudo systemctl status pve-deepaudit-broker.service --no-pager
```

The switch operation changes only the root-owned active symlink. Existing host configuration and audit evidence remain in `/etc` and `/var/lib`. After restart, rerun the same allowed audit family and compare evidence against the previous run. Incompatible root/gateway config schema changes, known vulnerable historical releases, missing signed candidates or unverifiable services require an **operator-led recovery outside this CLI**. Missing data are not promoted to a healthy state.

## Verification commands and acceptance

```sh
python -m unittest discover -s tests -p 'test_release_management_v0540.py' -v
python -m unittest discover -s tests -v
python tools/audit_persistence_sinks.py --format summary
python tools/audit_command_evidence_routes.py --format summary
python tools/audit_direct_evidence.py --format summary
python tools/audit_report_semantics.py --format summary
```

New RED/GREEN regression probes include real OpenSSH signing/verification, modified code/manifest, signer mismatch, extra file/symlink, source secrets, invalid release identity, nonroot operation, staged-nonactive invariant, no partial stage on failure, untrusted previous release, confirmation and expected-current mismatch, stopped service requirement, manual switch/no auto-restart, installed owner/mode, rollback semver/unchanged plan, actual operator-authorized rollback. The complete existing evidence/semantic/source persistence CI remains mandatory.

A successful mock/CI is **not** a claim of live PVE/SMART/USB gateway or rollback correctness.
