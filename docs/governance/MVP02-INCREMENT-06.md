# MVP02 Increment 06 — shared resource boundary and isolated fixture repair

- Parent: `90cf4bc33dced5759a9b80e30d4d2ec7b5081443` (I05).
- Scope: unchanged MVP02-SCOPE-V2; C06 remains PARTIAL. Fixture-only; no production adapter or live admission.
- I05 Worker runtime run 49209563065 failed in independent candidate test (job 151385826571); sandbox deliberately has 256 MiB tmpfs and no required cgroup mount. The exact failing fixed-suite assertions were not exported. A separate 256 MiB synthetic geometry reproduction confirmed the old serial fixture ends SEALED_PARTIAL instead of SEALED_FIXTURE. This is a confirmed test incompatibility, not proof that it is the only CI failure.

## Changes and acceptance evidence

| ID | Change | Verified offline |
|---|---|---|
| I06-F01 | Force cgroup control readback before and after units and replay; sample during execution at 1s intervals. On mismatch/readback error, preserve CGROUP_LIMIT_DRIFT, never OBSERVED. | Simulated CPU/PID drift and readback failure; no actual cgroup write in local tests. Sampling does not prove uninterrupted enforcement. |
| I06-F02 | Shared Supervisor/cgroup error stops all collection even if owned process cleanup succeeds. Independent replay rejects a subsequent launch, inconsistent closure, or a shared error recorded as success. | Actual fixed harmless worker with simulated boundary; independent RED on I05 rechained continuation, GREEN on I06. |
| I06-F03 | Explicit synthetic filesystem geometry in execution tests only; keep product 2 GiB/10% reserve. Test 256 MiB storage denial, missing unified mount and missing delegated parent. | RED on I05 constrained geometry; GREEN on I06 normal fixture and negative storage tests. Hosted delegated fixture still uses actual filesystem and controls. |

- All six fixed-suite static audit commands pass with repository PYTHONPATH; persistence sinks 190/190. AST/UNKNOWN regression 7/7; exact I06 MVP02 suite 36/36 (46.409 s). No change to Worker isolation, fixed-suite resource restrictions, or production resource limits.
- I05 historical compatibility rerun: exact Main tree 68ce75bd62001bc3cde86a957fc7f9244ceec6b2 reconstructed from independently checked artifact 16678039751; same synthetic Raw, 41 files / 75,122 bytes, Host/Guest/combined report bytes equal, no Collector launch during replay. I06 does not change the historical engine or I03 report code.
- C01–C05 SYNTHETIC_INTEGRATION_PASS; C06 OFFLINE_FIXTURE_PASS / PARTIAL; M02-02 and T06/T17–T25 full acceptance remain UNVERIFIED. R0 production discovery, exact Host/Guest source adapter, R5 production report linkage, pressure telemetry/rate, independent outer Supervisor deadline, real delegated pressure tests, full CI and TEST-01 replay remain open. C07–C16 and Native/CLI/download integration NOT_STARTED.
- Main/MVP01 frozen, Production HOLD, Auto Deploy DISABLED; zero actual PVE access, operations, installation, signing, key creation, transfer, Main merge or release. Only draft PR development is authorized.
