# Personal Local v2 — installed v0.5.53 operator manual

Current installed release v0.5.53-1ff0695db48b, exact product commit `1ff0695db48bdb11b8c830d431eeb8c5f72829af`, tree `9c56eb0946706243a30144eed3904df77674a348`. UC-R2-2026-12-11; DIRECT_ADMIN. This is a future-use guide, not a new actual execution authorization. No action is needed to finish STEP12.

## Connect and run (only when separately intended/authorized)
Use WSL and existing authenticated SSH, with SSH host identity verification. Default destination and port are the narrow operator-approved public exception; see [command defaults](OPERATOR_LOCAL_COMMAND_DEFAULTS_2026-12-13.md). Example connection: `ssh -p 22 root@192.168.80.100`. Use the existing protected installed Control entrypoint, not review-only Kit code. The source CLI contract is [cli.py](../../src/pve_deepaudit/cli.py); see [personal adapter](UNIVERSAL_LOCAL_STEP11_PERSONAL_ADAPTER_2026-12-11.md). The actual entrypoint location is resolved privately from the installed signed Control (not a guessed path). Under exclusive operator control, with required cgroup and private output space ready, invoke that entrypoint with:
```bash
"$CONTROL_ENTRYPOINT" native-personal-exec --expected-commit 1ff0695db48bdb11b8c830d431eeb8c5f72829af --confirm PERSONAL:1ff0695db48bdb11b8c830d431eeb8c5f72829af
```
Here CONTROL_ENTRYPOINT denotes the existing executable installed trusted Control CLI; if it is a Python file, invoke with the existing trusted Python launcher. It verifies the exact active signed pair, lock, inactive Native services and manifest, and invokes the signed personal-audit once, not the Legacy scan. Do not repeat A04 audit-update or reuse its consumed reservation. Optional USB SMART, mounted backup metadata and Safe Export remain off by default.

## Interpret output
Exit 0: completed within reported scope, never automatic proof of full inventory. Exit 1 with verified PARTIAL: inspect coverage/unknowns; bounded results are valid, not a full inventory. Other exits or unverified outputs: stop and reconcile. Keep exclusive owner-private Host Raw, Guest Raw, origin and report directories; never publish contents or actual paths. Read existing report documents locally. Do not run fresh probes just to verify a sealed report.

Using an exact reviewed v0.5.53 CLI for offline replay, with private paths resolved from the existing receipt (variables are placeholders):
```bash
"$AUDIT_CLI" local-verify "$HOST_RUN"
"$AUDIT_CLI" local-verify "$GUEST_RUN" --host-run "$HOST_RUN"
"$AUDIT_CLI" local-combined-report-verify "$REPORT_DIR" "$HOST_RUN" "$GUEST_RUN"
```
For a host-only report use `local-report-verify REPORT_DIR HOST_RUN`; for separate guest technical report use `local-guest-report-verify REPORT_DIR GUEST_RUN`. Only use the command appropriate to the actual report schema. Check returned verification flags; exit alone is insufficient. Preserve old Raw and Report; do not regenerate in place. Verify linked origin, private report projection and integrity, not health by counting operation successes.

## Resource and coverage limits
1800 s audit deadline, 30 s command, cumulative CPU 300 s, memory 1 GiB, PID 64, total Raw 1 GiB, per-command Raw 256 MiB, preflight free space 2 GiB, reserve 64 MiB. A04 recorded RESOURCE_LIMIT and Guest UNCERTAIN_EXECUTION / execution_uncertain=true; cumulative Guest CPU includes Host and is not summed again. Stop affected uncertain execution; do not assume complete guest task termination. Full inventory, all disks/guests/PBS, packet reachability, actual restore, rollback and physical power-loss recovery remain unverified. Legacy guest TLS/PBS registration not mandatory for Personal Local.

## Future manual update (new approval required)
Use a genuinely newer independently reviewed merged product and exact matching Native Kit (not a regenerated document-HEAD Kit). Follow [Native Kit sections 4 and 6](NATIVE_INSTALL_KIT.md) and the [Personal adapter](UNIVERSAL_LOCAL_STEP11_PERSONAL_ADAPTER_2026-12-11.md) for profile-specific overrides. Observe once on current signed installation; on WSL use plan with --personal-local --allow-limited and exact observation/output arguments. Approve exact private Plan; prepare-update with existing distinct Control/Release keys, unchanged allowed signers, exact checkout and manifest, and official preflight. Verify signatures and transfer only the verified kit/plan/bundles through existing trusted channel. Reserve once, stage, separately approve exact new Control commit, transition, activate exact release. If authorized for one audit, audit-update uses the reserve-update binding arguments and --confirm PERSONAL-AUDIT:NEW:PLAN_SHA, DIRECT_ADMIN. Never use the Legacy AUDIT confirmation for this profile. Keep previous signed pair. Verify active pair and sealed outputs. If failure occurs preserve files, logs, markers and receipts; read-only reconcile before separate recovery approval. No auto retry, ledger deletion, auto rollback or automatic deployment. Retention supports recovery planning but actual rollback has not been tested; use exact retained signed pair and reviewed recovery procedure only under separate authorization.

## Operator delivery
Default WSL; resolve Windows profile with powershell.exe and wslpath, use Downloads (including redirected location if needed); exact basename first, unique browser-numbered match second; ambiguous/missing stops. Provide a single copy/paste block without repeated target/port prompts or manual download hash commands. Preserve product signature, Plan/Approval binding, identity, transfer evidence, trust anchors, ledger and SSH host verification. No new discretionary layers. Production HOLD; Auto Deploy DISABLED; full_inventory_verified=false.
