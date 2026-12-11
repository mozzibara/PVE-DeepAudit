# G10 pre-promotion review — 2026-12-11

Parent 680a11887af28bef2111a3deb585e1575eac80a0 / tree 371e7fdf0fe2ffa0c0eb602ee773c5183e1edcaf. No default promotion, operational authority, or scope expansion. This is an evidence overlay, not a replacement for the Charter, Governance Amendment, existing STEP10 Acceptance CSV or canonical R32/R33 registers.

## Parent evidence and corrections

Parent final CI: 11/16 workflows and 18/23 jobs successful. Failed Fixed Suite push/PR 48671739378/48671748639; Worker Runtime 48671739348/48671748560; Bootstrap 48671748670. Fixed suite failure preceded a 180-second diagnostic timeout; Worker and Bootstrap fail closed. Bootstrap no longer reaches outer 40-minute cancellation. Rootfs omits prlimit; two added synthetic backup tests required it. This is a verified fixture incompatibility, not yet proven the sole cause of all failures. Keep product prlimit mandatory, explicitly test missing executable refusal, then run only the synthetic fixture in the enclosing sandbox. Diagnostic rerun verbose/failfast and bounded timeout tail; no acceptance timeout or security relaxation.

New parent Acceptance artifacts 16466579488 and 16468926092: size 6561815 each; outer SHA256 4610ab4664a5b36806078b303469c16d20749b4868694e91e6a4e5f431a8e1e3 and 683dfac75d27e63d5b43f2706a010ebb031a76cf480e957695fc69cb12446212. Both inner archive hashes/CRC, 484 historical and 609 candidate Git files and tree, and 272 AST source paths per archive independently verified. Parent seven artifacts verified in combination with prior five; not new-candidate acceptance.

Changed actual Preview path: one absolute cooperative deadline inherited by guarded collection; checks at derived read, verify and publication boundaries. On expiry preserve raw, refuse successful publication/return, retain pending guard where applicable. Offline replay separately invoked remains unchanged. No blocked syscall preemption guarantee or proof of all collection-internal postprocessing bounds. New private LXC named volume labels from sealed host storage config and guarded guest mountinfo: strict ZFS/LVM/LVM-thin declaration and matching source, explicit unavailable/mismatch/ambiguous states. No new command or actual backing/membership/attachment proof, no new Safe fields. Targeted nonroot Python 3.13.5 12/12 PASS 141.753s; 7 static audits PASS; 148 Local test methods by source count. No actual device/PVE/PBS access. New exact CI and artifacts required.

## Remaining contract ownership (no new closure)

| Gate | State | Remaining obligation |
|---|---|---|
| G10-01 | BLOCKED | Discovery-to-FD/transport and no-wake health, physical USB identity; safe directory/artifact access, actual local backend membership and task/volume relations; QEMU effective process/disk/TAP and complex firewall/VLAN/SDN; generic Guest service/application/config/data relations and OS coverage. Remote routes remain governed, not waived. |
| G10-02 | BLOCKED | Only after G10-01, reviewed all-domain default; explicit Preview v5 remains non-acceptance. |
| G10-03 | PARTIAL | Actual FD execution identity, drift and target guard negatives; no physical proof from label matches. |
| G10-04 | PARTIAL | Cooperative derived deadline added; bound collection-internal postprocessing, blocked I/O and resource/failure paths. |
| G10-05 | PARTIAL | Mandatory route coverage, explicit missing reasons, inventory completeness limits. |
| G10-06 | PARTIAL | Independent reachable-domain and cross-domain oracles; R32/R33 below. |
| G10-07 | PARTIAL | Dynamic collector raw origin, interruption/space/partial recovery. |
| G10-08 | PARTIAL | All-domain independent sealed replay. |
| G10-09 | PARTIAL | Final all-domain private/safe dataflow and canaries. |
| G10-10 | PENDING | Exact candidate full CI and seven independent artifact checks, including worker and Bootstrap. |

R32 exact restored ledger 5453 unique IDs; risk register 5191 unique subset; 262 historical bounded evidence retained without expansion. Remaining 4346 legacy/fixture/caller regression responsibilities (4275+44+27), 845 current applicable grouped responsibilities. No new per-ID semantic credit. Current groups: GUEST_TYPED_ROUTE_GUARD 229; HOST_TECHNICAL 185; FIXED_HOST_TASK 178; SHARED_LEGACY_ONLY_BRANCH 54; GUEST_ROUTE_LEGACY_NORMALIZATION 53; OFFLINE_COMPARISON 51; GUEST_ROUTE_NORMALIZATION 32; GUEST_NORMALIZATION 27; COMPARISON_HOST_TECHNICAL 21; LEGACY_BRANCH_NORMALIZATION 7; GUEST_ROUTE_LEGACY_BRANCH 5; FIXED_HOST_TECHNICAL 3. Legacy exact regression includes changed shared paths; current groups require independent reachable-domain oracles, negative controls, raw origin and privacy. Counts do not prove semantics. Per-ID overlay generated from exact ledger and risk CSV: SHA256 1c9e607b0178a3305d8df749198ba593b61eb3ec07d51f87b08872ba258152a1.

R33 canonical 123 unique pairs: 37 excluded/reference/data-only, 18 external/remote deferred not waived, 55 applicable later-domain, 8 common plus later-domain, 2 conditional, 3 mapping-open. Preserve original scope limits. Relevant remaining groups: F02/F14 device/health; F03 backup; F04/F07 volume and actual membership (new label-only partial); F05 network; F13/F21 Guest runtime; F08 task pagination; F17 counter identity/reset/rate, mapping open; F01 API, F06 authz observation, F09 schedule, F10 patch/restart observation, F11 replication, F18 logs, F19 drift and conditional F23 Ceph. Per-pair ownership overlay SHA256 b3d6ddbf9fc9c887609bd7f1e108453c93962f644a2ca0bb16ac3c7f606d7620. No new per-pair functional closure. R34 live limitations remain STEP11 only; do not defer an otherwise mandatory offline implementation merely because live evidence is unavailable.

STEP01-D/02 prior bounded acceptance retained, STEP03-09 PARTIAL, STEP10 BLOCKED, STEP11 NOT_AUTHORIZED, STEP12 NOT_STARTED. full_inventory_verified=false; step10_complete=false; default_profile_promoted=false. Production HOLD, auto deploy DISABLED, PR158 DRAFT. No real installation, signing, credentials, device access, main merge or operation authorized.
