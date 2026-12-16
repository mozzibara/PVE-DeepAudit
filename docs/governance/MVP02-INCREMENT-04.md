# MVP02 Increment 04 — executable C06 offline supervisor

Status: EXECUTABLE_FIXTURE_INTEGRATION_PASS / LIVE_ADAPTER_PENDING / HOSTED_CGROUP_PENDING.
Parent: 87ab05859140f8dfaff36c77fdf543cdc520c9dd; tree a4d5e8e32dca2e797216b3318a13b98378d201a2.
Scope: MVP02-SCOPE-V2 blob c9d14300235bd33263f43160d6d7a95d15ee490e; Main unchanged at 3a0a73f4ecfce6ba5ddd919d83247b0345be5bce.

## Actual implementation

- mvp02_execution.py: a separate executable offline fixture engine using SessionDeadline, FairPlan, BatchBudget, fixed subprocess workers and the existing private segmented Raw writer. It does not accept arbitrary argv or actual PVE endpoints. PVE environment denied; no CLI/Native production admission. It is not the completed personal-local-v3 runtime. The I03 adapter still denies default capture.
- CLOCK_BOOTTIME session 86400s, collection cutoff 82800s, 3600s reserved by the existing session policy. Admission reserves whole work timeout and TERM/KILL margin before launch. Batch 600s, CPU 60s soft/90s hard sampled guard, cumulative CPU accounting across rollovers, no 300s session CPU stop. A 64-unit per-batch fixture limit is a checkpoint grouping bound, not a total guest/operation limit. Absolute timeout and 60s no-semantic-progress guard do not reset on stdout.
- Dedicated predelegated cgroup v2 parent only; unique own leaf, CPU quota 25000/100000, memory.high 256 MiB, memory.max 512 MiB, swap 0, OOM group 1, pids.max 32. Exact control readback and gated child attachment before releasing fixed work. No controller activation or migration of unrelated services. TERM/KILL own process group before reaping; cgroup.kill for own remaining descendants. Nice +10. CPU hard guard is sampled, not exact kernel cumulative CPU enforcement.
- Explicit non-cgroup fixture-only mode is not fallback containment and never claims CPU measurement/host containment. Uncertain shared containment blocks further collection. Fixed detached fixture is finite; group mode never claims escaped descendants were killed. Existing cgroup CI service extended with C06 fixture, no new workflow or production delegation.
- Private immutable plan rows, source/profile and boot binding, started/result records, segmented stream hashes, batch checkpoint chains, closure and independent verification receipt. Nonblocking output lock; no overwrite/resume/retry. Missing or pending closure is UNSEALED_NO_REPLAY. R5 runs a distinct fixed verifier child with bounded 4096-byte receipt and absolute remaining deadline. Failure leaves raw available, not an accepted replay receipt.
- 16 MiB command cap, 4 MiB segments, 4 GiB raw and 6 GiB total candidate ceilings, metadata accounting and max(2GiB, 10% FS) reserve. Memory headroom 768 MiB selected for the fixture (512 MiB hard + 256 MiB reserve); bounded pressure wait max 900s. 100000 finite plan entries and 32 dependencies per unit are explicit fixture implementation bounds. No automatic deletion.
- Existing local_audit.py (014d53320c2ca24d1f8edb0158b41baf2294bd9b) and mvp02_local_audit.py (301ad62fc70e2bc1b12f22d91bffe69314ff723d) unchanged.

## Executed tests (non-PVE, Linux, unprivileged)

| Verification | Result |
| --- | --- |
| New C06 unittest methods | 12/12 PASS in three final groups (10.080s, 13.901s, 11.636s) |
| Existing I01-I03 projection/scheduler/v2 boundary | 14/14 PASS |
| Existing I03 sealed integration | 5/5 PASS |
| Cumulative new/previous suite | 31/31 PASS |
| Fixed successful processes | 6/6 in exactly 3 batches, 48 bytes, deterministic replay and independent receipt |
| Watchdog | actual hang, ignored TERM with SIGKILL, output flood, detached uncertainty, continuous meaningless heartbeat, replay timeout |
| Journal | no automatic resume, incomplete checkpoint rejection, tamper rejection, boot change and lock conflict |
| Storage | exact raw limit, resource pressure timeout, 4 MiB segment boundary plus next segment, streaming hash verification |
| Static persistence audit | 190/190 reviewed, 0 unclassified, 0 stale |
| Native / command registry / direct evidence audits | PASS |
| Actual cgroup kernel enforcement | NOT_RUN: local mount read-only, dedicated parent absent. Existing hosted disposable test extended, result pending. |

An initial accelerated test timeout was too short under sandbox CPU pressure; corrected admission to reserve the entire intended operation and cleanup, using realistic accelerated test bounds. Final groups all passed. Initial run failures are not counted as final passes. No actual PVE commands, credentials, audit archives or real target details were used or published.

## Exact tested blobs

- src/pve_deepaudit/mvp02_execution.py: 823409352f28cf9d54e60ca42e5a010fb4825ace
- tests/test_mvp02_execution.py: 979dd26c6db0717ee717c069510b94b4b5fbc278
- tools/ci_local_cgroup.py: 07e71b19a17bceba2b7b8e9d78ca8c68d310d9ec
- tools/audit_persistence_sinks.py: 52c870c5626fad1df8bcf3d4e3cc4889bc4bd577

## Remaining C06 and acceptance gates

T17/T18/T20/T21/T22 partial executed evidence; T19 local accounting/negative predelegation tests only. Hosted actual quota/PID/memory pressure tests for the new engine, actual resource peak measurements, full 24h outer supervisor (including blocked filesystem I/O in the coordinator), PSI/load and reduced-rate policy, actual host/guest discovery and generation guards, signed plan identity, large-source 256 MiB pagination, full production Raw/Report finalization and trusted I03 collector adapter remain open. The fixture R5 verifier is independently bounded, but is not the full I03 combined-report writer/replay. Host cgroup cannot prove remote guest task termination. No automatic reboot resume; physical D-state termination not guaranteed. No live audit or installation authority. T23-T25 and full T06/V06 remain pending. C07-C16 not started. Earlier 260 historical local regression cases, private TEST-01 replay and exact-head artifact acceptance remain pending. Production HOLD; MVP01 FROZEN; STEP12 COMPLETE; Auto Deploy DISABLED.
