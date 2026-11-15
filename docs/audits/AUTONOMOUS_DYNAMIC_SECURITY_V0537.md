# v0.5.37 — Dynamic Autonomous Read-only Loop: Security, Accuracy and CI Notes

**Source baseline:** `main@8977fe1145cb84d6ee02c65592bb2c8961fd095d` (v0.5.36). This version extends bounded source-verified audit tools; no live miniPC, Proxmox, PBS, LXC, USB disk, SSH or physical restoration test was run from CI.

## Implementation overview

- `autonomous_runtime.py`: closed 8-family `inventory / guests / smart-raid / docker / storage / backup / network / pbs` model-selectable audit. Each AI turn receives a copy of **source-enumerated counts, prior family status, emitted diagnostic finding counts and still-permitted action names**. No secret or raw identifiers. Strict `{"next_action":"<family>"}` JSON: no duplicate keys, extra keys, unregistered family, arbitrary `argv`, body, path, URL, VMID or disk selector.
- External Work can use `ai-audit-loop --decision-provider stdio` to provide a fresh decision after each outcome; **no external model is invoked by default**. Without connection, `deterministic` fallback chooses a safe order from detected inventory, and must not be represented as model intelligence.
- `SafeRunner.run()` and `command.allowed()` remain the **only host command executor**. `pvesh get` paths are bound by `_bound_pve_probe_name` and existing privacy projectors. The AI never provides a raw selector. Dynamic IDs are drawn from PVE `/nodes`, `/cluster/resources --type vm`, `/nodes/<node>/storage`, local `lsblk`, `/proc/mdstat`.
- Per-session limits: at most **8 rounds, 96 SafeRunner calls, 600 s wall time, 8 s per command**, max **16 VM/LXC guests, 16 disks, 12 storages, 8 mdRAID arrays**, and one bounded retry per family only after actual attempted source reads. Remaining scope is marked unknown/partial.
- Docker from fixed host `docker ps -a`; LXC Docker uses only fixed `pct exec VMID -- docker ps -a ...` when an operator opts in with `--lxc-process-read`. Guest process probes are excluded otherwise.
- SMART uses device-generated read-only `smartctl -j -a -n standby`; USB `-d sat` only after observed bridge-related failure and not explicit standby. NVMe and mdRAID use existing immutable collectors. No SMART self-test or RAID repair commands.
- PBS uses the existing TLS-verified, no-redirect, GET-only `collect_pbs_readonly` with an **operator pre-provisioned private 0600 profile**. Model JSON never supplies URL/token/file paths. Snapshot integrity, namespace completeness and restore validation remain unproven.
- Reuses actual `disk_metrics`, `smart_model_assurance`, `mdraid_metrics/mdraid_checks`, `docker_inventory/docker_inventory_checks`, `health.runtime_checks` and `storage_metrics`. Findings and metrics pass `write_reports` portable HMAC boundary, not direct stdout writes.
- Every accepted model decision (source-enumerated family, step number, attempted/successful/diagnosis counts) is stored via **`record_direct`→`EvidenceStore.record`**, linked to report evidence manifest. Rejected model output yields an error record with no attacker text; no host command executes in that turn.
- Offline `verify_run`, `ai-tool` and `export_safe_bundle` are reused. Source report integrity is not external third-party authenticity.

## Recovered PR #69 hardening (2026-11-15)

- Added targeted RED/GREEN coverage for **Docker health finding signals**, per-family report coverage, PBS job failure findings/metrics, producer analyzer exceptions, and model decision EOF/timeouts.
- A registered source rule/severity summary, without arbitrary free text or host identifiers, now feeds the next Work decision. All eight static families retain separate `autonomous-*` coverage in addition to the aggregate report.
- PBS producer findings are not discarded; any unavailable authenticated source remains UNKNOWN, not healthy. Failing producer analysis yields a verifiable partial report instead of a raw exception.
- Work final stdout now uses a strictly projected completion that omits local report paths; the operator must separately export verified minimized evidence.
- Work stdio line reads now enforce a total deadline for the entire 256-byte request, even when the peer sends partial bytes and stalls, and reject malformed UTF-8.
- CI tests remain **mock-based** with no actual miniPC or PBS connection; passing these tests does not prove SSH Work transport, Proxmox API permissions, USB SAT/UASP behavior or restore viability.

## Accuracy and safety gaps

| Area | Proven in synthetic CI | Still UNKNOWN on real miniPC |
|---|---|---|
| QEMU/LXC | URI/name contracts, bounded ID scope, no arbitrary guest exec | local API ACL, PVE 8/9 fields, real QGA timeouts |
| Docker | fixed metadata and existing producer interpretations | live container healthchecks, restart policy, Docker Compose graph, full VM Docker |
| SMART/USB/mdRAID | statically allowed CLI shapes, JSON and prior source parsing | USB bridge wake behavior, drive firmware, SMART raw units, actual RAID1 health |
| Storage | active list and bound status/content metadata GETs | remote backend activation, idle disk spinup, restoration and delete safety |
| PBS | pinned TLS/token config and existing GET-only method | actual ACL, namespace enumeration, chunk integrity and recovery tests |
| Security | source-verified family action and report/privacy validation | effective host privilege separation and full network isolation |
| Model Work | strict bounded stdio protocol with injectable mock model | Work Local/Cloud host connection, SSH credentials and operator deployment |
| GitHub repair | repository-wide CI/PR workflow and standing source edit permission | automatically deployed changed code or real-host followup verification |

## Negative tests and policy boundary

- Malicious proposal: shell text, duplicate JSON key, additional argv/path fields, non-JSON, repeated action after exhausted budget → rejected.
- Malicious source selector: invalid VMID, node, disk name, storage ID; cross-node guest and inactive storage → never considered safe target.
- Output path must be a pre-created owner-only absolute `pve-deepaudit/audits` directory, with no symlink or system-config ancestor. Raw source/data are not persisted via alternate path.
- Direct evidence source/category/operation registry and AST exact-callsite baselines updated to cover the new decision recorder. Existing original P0/P1 priorities remain unchanged.
- Python 3.11/3.13 full `unittest` and deterministic CI CLI smoke; **real hardware scenarios executed: 0**.

## Work GitHub SSH integration

Use [WORK_GITHUB_LIVE_LOOP_V0537.md](WORK_GITHUB_LIVE_LOOP_V0537.md) for the Work model decision protocol and RED→GREEN→PR→CI→re-audit division of responsibility. This PR does not create SSH accounts, install on PVE or authorize host mutation.
