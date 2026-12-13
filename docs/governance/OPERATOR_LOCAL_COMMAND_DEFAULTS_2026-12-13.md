# PVE DeepAudit — personal operator command defaults (2026-12-13 KST)

Status: operator-requested command-presentation policy; separate from product release, live acceptance and deployment authority. Persistent reference branch: `operator/local-command-defaults`. Consult this record before generating future PVE DeepAudit operator commands, including A03/A04 and later handoffs. Keep the approved v0.5.53 Main and existing delivery commits unchanged during reconciliation.

## Operator defaults

- PVE SSH destination: `root@192.168.80.100`
- SSH port: `22`
- WSL is the default workstation shell. Use the existing authenticated SSH route and local `~/.config/pve-deepaudit/pve-target` (two lines: destination, port). No repeated destination/port prompts. An explicit operator override takes precedence.
- The operator explicitly requested that this exact private-LAN destination and port be recorded in this public repository. This is a narrow exception for these two values only; no private Plan/Approval digest, credentials, key paths, host/guest inventory, raw evidence or other operational identifiers may be published.
- Automatically locate named downloaded files in the current Windows user's Downloads directory (WSL mount); prefer an exact basename, then a uniquely matching browser-numbered copy. Do not ask the operator to type a path when it can be found automatically. Stop on ambiguous matches or absence rather than choosing an unrelated file.
- Provide one copy/paste-ready command block; avoid repetitive confirmation prompts, repeated manual downloads, separate manual SHA-256/sha256sum commands for downloaded scripts, and duplicate checks with no distinct acceptance value.
- Do not add discretionary security layers, new safety gates, repeated historical audits or speculative checks. Remove redundant presentation-level checks; distinguish these from required functional evidence.

## Boundaries

No manual download hash check in future operator instructions. Existing product-required signature, Plan/Approval binding, exact product identity and transfer-evidence verification remain functional acceptance checks, not optional download checks. Do not weaken the installed trust anchor or existing official verifier, or convert an unverified result to PASS. Do not remove SSH host identity verification. Existing pinned launcher-internal checks remain until an explicitly reviewed compatible change is made. This presentation policy does not authorize a new signing attempt, transfer, installation, update, reservation, audit, rollback, deployment, merge or production release. A03 historical signing count remains UNKNOWN until evidence reconciliation. Preserve all existing private evidence and historical records.

## Shell defaults (WSL, Bash)

```bash
PVE_TARGET=root@192.168.80.100
PVE_PORT=22
ssh -p "$PVE_PORT" "$PVE_TARGET"
```

For locating a known download filename, resolve the Windows profile using `powershell.exe -NoProfile -Command '[Environment]::GetFolderPath("UserProfile")'`, remove CR, translate with `wslpath -u`, and check its Downloads directory; account for redirected Downloads where necessary. Use exact filename and deterministic ambiguity handling. Do not execute arbitrary files selected by extension or recency alone. Do not overwrite an existing target configuration during an evidence-reconciliation run.

## Release preservation

This record is not incorporated into the currently accepted Main tree or existing Native Kit; it is a separate durable operator-policy reference. Link it into the next separately approved governance freeze if appropriate. It does not change the existing release, acceptance or residual registers.
