## 2026-12-13 — current UC-R2 v0.5.53 freeze reference (candidate)

STEP10 COMPLETE_UC_R2_OFFLINE; STEP11 COMPLETE_UC_R2_LIVE; A05 APPROVED; STEP12 NOT_COMPLETED pending separate F12-03 approval, F12-04 merge and F12-05 independent stored-state review. R34 five bounded actual corrections verified; actual PARTIAL / exit 1; full_inventory_verified=false; Production HOLD; Auto Deploy DISABLED. Current product commit 1ff0695db48bdb11b8c830d431eeb8c5f72829af and installed release v0.5.53-1ff0695db48b are distinct from document HEAD. See [current freeze record](UNIVERSAL_LOCAL_STEP12_FINAL_FREEZE_2026-12-13.md), [live acceptance](UNIVERSAL_LOCAL_STEP11_LIVE_ACCEPTANCE_2026-12-13.md), [operator manual](PERSONAL_LOCAL_OPERATOR_MANUAL_V053.md), [operator command defaults](OPERATOR_LOCAL_COMMAND_DEFAULTS_2026-12-13.md), and [current residual overlay](UNIVERSAL_LOCAL_UC_R2_RESIDUAL_2026-12-13.csv). All text below is preserved historical material where it describes earlier pending/unauthorized states; no new live action or Main merge authorized by this candidate.

For subsequent personal operator commands use approved WSL/Downloads defaults, one copy/paste block, no repeated manual download hashes or destination prompts; existing signed product verification and SSH host identity remain mandatory. The separate command policy is linked above; its original branch record remains historical.

# Operator workflow — GitHub direct execution and result retrieval

Effective 2026-12-11; operator-directed delivery convention for UC-R2 and subsequent PVE DeepAudit development. This is a delivery procedure, not an authorization to access a host, install, sign, audit, merge or deploy. Existing Native signed installation and exact approval contracts remain unchanged.

## 1. Development-side preparation

- Prefer no manual ChatGPT attachment download or laptop-to-PVE transfer for non-secret test Python/Shell files or source ZIPs. Put reviewed test artifacts under `tmp/<step>/<gate>/` on a dedicated temporary branch, e.g. `tmp/step11-l11-01-20261211`. Do not mix test delivery files with product branches, Main, release manifests or acceptance source.
- Check the artifact contains no personal/server data, credentials, private keys, signed private approval material, private Raw/Report, private plan or returned operational evidence. This repository is public. A temporary branch or folder is NOT private. Never publish those materials or change visibility to facilitate delivery.
- Prepare and test the artifact offline; verify the exact bytes, size, SHA-256, Git Blob and final commit. Re-fetch the saved artifact and compare with the reviewed original. For ZIPs also validate contents, safe relative paths, duplicate entries and intended extraction. Use a new temporary path/commit for changed artifacts; no implicit latest or silent replacement.
- Give the operator a complete copy/paste command block for the intended environment, exact commit, path, hash, execution scope, expected output path and exit-code handling. Check current access and relevant approvals; do not assume an SSH address or disclose it in public docs. Existing authenticated operator access only. No new SSH exposure, credentials or host-key exceptions.
- Use exact commit-pinned HTTPS Raw URLs for public test artifacts; use a reviewed exact GitHub Actions artifact if appropriate. Do not use `curl | bash`, mutable branch URLs, remote arbitrary execution, automatic rerun, or root execution of an unreviewed candidate. Explicit live operator authorization remains necessary. A review-only Native Install Kit cannot be used as a root installer.

## 2. PVE console — example for the already reviewed L11-01 observation

This is the historical delivery example for the single approved read-only L11-01 script, not a new execution authorization. Do not repeat the completed observation without a concrete need. The exact artifact is [pve-step11-l11-01-preflight.py](https://github.com/mozzibara/PVE-DeepAudit/blob/0399fc909d16c0bfdaa892c55f6b5e35688868b8/tmp/step11/l11-01/pve-step11-l11-01-preflight.py), Git Blob 0604f14f490614679d8bc5d095a87734f72292b7, 23419 bytes. The script is standalone, not a Native installer.

```bash
(
    set -eu
    set -o noclobber
    umask 077
    COMMIT="0399fc909d16c0bfdaa892c55f6b5e35688868b8"
    SHA256="e58f3d35bed621f9eba4eedda188732d560c0ddf6ae7e118d8e8385d9a8c5c0f"
    WORK="/root/pve-step11-l11-01-0399fc90"
    SCRIPT="$WORK/pve-step11-l11-01-preflight.py"
    OUTPUT="$WORK/L11-01-result.json"
    URL="https://raw.githubusercontent.com/mozzibara/PVE-DeepAudit/$COMMIT/tmp/step11/l11-01/pve-step11-l11-01-preflight.py"
    mkdir -m 700 "$WORK"
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 60 --output "$SCRIPT" "$URL"
    printf '%s  %s\n' "$SHA256" "$SCRIPT" | sha256sum -c -
    if /usr/bin/python3 -I -B "$SCRIPT" > "$OUTPUT"; then
        RC=0
    else
        RC=$?
    fi
    printf 'EXIT_CODE=%s\nRETURN_FILE=%s\n' "$RC" "$OUTPUT"
    sha256sum "$OUTPUT"
    exit "$RC"
)
```

Use an exclusive new owner-private work directory and output path. Stop on any download, integrity or input error. Never delete an earlier result or consumed ledger to retry. Only fixed reviewed commands within the approved gate may be run. Return only the minimized result; no need to print private diagnostic payloads to the terminal. For changed files use new exact pins and work paths. No service, cgroup, release, signing or installation modification is authorized by this example.

## 3. Windows notebook — retrieve the exact result

Use existing authenticated SSH target (substitute locally, never record the real address in the public repository). Keep strict host-key verification. The result stays off GitHub; compare the downloaded digest with the server's displayed digest when available.

```powershell
$ErrorActionPreference = "Stop"
$Target = Read-Host "Existing authenticated SSH target (user@host)"
$Remote = "/root/pve-step11-l11-01-0399fc90/L11-01-result.json"
$Output = Join-Path $HOME "Downloads\PVE-DeepAudit-L11-01-result.json"
if (Test-Path -LiteralPath $Output) { throw "Output already exists." }
scp.exe -P 22 `
    -o StrictHostKeyChecking=yes -o UpdateHostKeys=no `
    -o ForwardAgent=no -o ClearAllForwardings=yes `
    -o ConnectTimeout=10 "${Target}:${Remote}" "$Output"
if ($LASTEXITCODE -ne 0) { throw "SCP download failed." }
Get-Content -LiteralPath $Output -Raw | ConvertFrom-Json | Out-Null
Get-FileHash -LiteralPath $Output -Algorithm SHA256
Write-Host $Output
explorer.exe "/select,$Output"
```

Use the existing port instead of 22 if the existing connection uses another port. If strict host-key checking fails, stop and independently validate the existing host identity; do not disable it. Do not transfer private keys to PVE or GitHub. For private signing bundles and actual Native installation continue to use the existing separately approved trusted transfer and signing procedure; this convention does not replace it.

## 4. Review and closure

- Review the returned minimized JSON locally/in the approved chat; do not commit the original or operational identifiers to the public repository. Record only necessary non-sensitive gate dispositions in project docs. Distinguish file receipt from actual verification, bounded observations from complete inventory, candidate recovery from actual recovery and historical product CI from a new doc/artifact commit.
- Preserve temporary artifacts until their evidence is no longer required; delete/retire temporary references only under the agreed cleanup policy. Do not delete historical evidence or ledgers. No automatic deployment, rollback or repeat.
- If network access is unavailable, report the blocker and use the existing approved trusted transfer method only if needed; do not open firewall rules or provision credentials to force direct delivery.
- This convention is the default for subsequent test-file delivery and operator command writing. It changes no product, CI acceptance, signing, install or live authorization contract.
