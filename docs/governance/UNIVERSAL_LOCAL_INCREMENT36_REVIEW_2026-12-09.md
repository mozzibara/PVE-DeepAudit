# Increment 36 — exact I35 acceptance evidence and G03 guard identity correction

## Scope and baseline
I35 exact head 999636b7ce23cb37ced7f2e9b42eefa27ff553a3: 16/16 workflows and 23/23 jobs PASS; all 23 logs retrieved and targeted summaries reviewed; full 2419 and Native 2333 each four executions, zero suite failures/errors/skips. Seven artifact ZIPs independently verified (outer/inner SHA256, CRC, 484/548 source trees, four 133-entry Native manifests, 601-entry Operator manifest and 593 source mappings). G03 ACCEPT_OBSERVED_GAP UC09/11/13/17, R02/R07/R09/R10/R24/R29: retain creation stamp for publication guard, detect observed replacement during checkpoint and before unlink; verify initial derived staging stamp. RED 5 subcases across 2 methods; nonroot GREEN 24/24 related tests, seven static audits PASS. No new command, scope, privilege or authority. Exact I36 hosted CI pending; no inherited PASS. R25/R32/R33 OPEN, R28 PARTIAL; STEP01-D/02 PARTIAL, STEP03 BLOCKED. All six completion/release flags FALSE, PR158 DRAFT, main unchanged, production HOLD, automatic deployment DISABLED; installed v0.5.51 unchanged. R32 original individual ledger found by search but raw-byte materialization denied; no original ZIP recovered and no new individual-ID closure credit. Canonical 123 R33 pairs unchanged; no new feature closure credit.

Parent: `999636b7ce23cb37ced7f2e9b42eefa27ff553a3`; parent tree `e0cf7be4b7c4c2e3538af9dd4e273f26a0be7eb1`; PR merge fixture `324a2e7ce870e11e8463bef9f14635d132bb5d7c`. Historical tree `93f28cd1f6b704ffd2fd7690c518838f4a1b7570`. Do not infer I36 acceptance from I35.

## Verified I35 outer ZIPs
| Artifact ID | Bytes | SHA256 |
|---|---:|---|
|16295074385|5127485|b8971f89819eabdfcaffafc831e2bc7e354d6188985a4f2bead964686edf8ad4|
|16297826960|5127485|b8f3a66c7ed35ea399effb086c5b289274ae05767a2d14696ce8c2b12693b8b0|
|16297860398|695785|5a4fb764a0ef007c03cb5e725960d149991d142b4e63fb13d851653d066e9350|
|16297481134|695787|58582eebc31e26312f2d17688559778c162fd32c547104b87a0a72534e9988a7|
|16297660669|695786|26a5a78491bfafa543ffbc5361dda43a80b214648b6ff61e57df324324d03c4b|
|16295224121|695785|a3f3fb5b56fbcffb88c304f3f43ec0f3cc573d0e5221a75593c360b851bcf378|
|16295588763|2403212|a323b9ea7e46816d0a58773fec4bb10f3798302ef864080138851e3f559275d2|

Native manifest SHA256 871affbd04d2804a8db54936eddc64bb830d91ba5143e223ef2c075142cddb00. Operator manifest SHA256 e8e0485c5f0173c60381c277979cf9b1e7084e17619066455e8e431ebee47569. Operator fixed suite and trusted review digests independently recomputed. Native maps exact candidate blobs; Operator reconstructed source tree equals candidate. Four Native kit platform-only skip branches are expected, not test-suite skips (12 steps).

## G03
Existing _publication_guard did not propagate created-file identity. _publish could unlink an observed foreign inode after checkpoint; derived writer could accept substituted initial guard. Fix: record fstat stamp before file fsync, compare path stamp after directory fsync and return stamp; compare before unlink and when establishing initial derived snapshot. Fail closed; preserve guard and Raw. Nonroot RED: 4 Raw v1/v2 manifest/result cases and one Safe case failed on parent; GREEN: 24 tests including these two methods and existing final/persistence contracts, no errors/skips. Regression also verifies original Raw unchanged, no following operation, incomplete/unverified state, and positive Safe export. Seven static audits pass, including 173 classified persistence sites, 95 modules, no ops imports and no unprojected direct sinks. This detects observed replacement, not an atomic defense against hostile privileged writers or physical power-loss proof. No mutation-suite claim for I36.

Exact locally tested product and test blobs (remote blob objects independently matched):
- src/pve_deepaudit/local_audit.py: 0fd853671b005e2cd856b7f923eebcfd0b3a56b7
- tests/test_local_persistence_branches.py: 92e59623e95733f89397ffaa83ae195f9d748cc0
- tests/test_local_final_contracts.py: 04b6c5a01902e23150fc725debfb2cca12dbf773

## Remaining evidence
No whole residual promoted. Additional compound fault combinations, physical storage and actual device/guest identity, privacy sink semantics, historical 5453 occurrence semantics and transitive contexts, and applicable R33 common obligations remain open. R32 search hits are not a byte-identical recoverable ledger; no synthetic ID replacement or count increment. R33 123-pair scope dispositions unchanged: G03 is a required existing common boundary correction, not upstream parity. No excluded feature implemented. Exact I36 hosted CI and new artifact acceptance are required before any gate decision.
