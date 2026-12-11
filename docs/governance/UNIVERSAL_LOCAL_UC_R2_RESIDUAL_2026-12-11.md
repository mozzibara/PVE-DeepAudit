# UC-R2 Local essential-scope implementation overlay — 2026-12-11

Baseline 5264f43216c56f859af0adb3099a8010eb552961 / tree 8000584b575f8daf1d7b16227a0771866ac891a2. Operator directed UC-R2 residual reclassification and implementation. This is an applicable Local-only exit overlay, not historical evidence or closure credit. Read with the Charter and UC-R2. No Main merge, installation, real device/guest/PBS access, or production authorization. Existing Legacy and installed controls remain.

## Residual reclassification

The [34-row residual overlay](UNIVERSAL_LOCAL_UC_R2_RESIDUAL_2026-12-11.csv) covers R01–R34 exactly, preserves previous responsibility/closure and is the controlling practical Local exit interpretation. REUSE means reuse evidence with affected regression; ESSENTIAL means actual implementation and representative tests; ESSENTIAL_LIMITATION means essential bounded behavior plus a reported limitation; CONDITIONAL_SAFE means mandatory private protection and Safe-specific tests if invoked/changed; GROUPED_ESSENTIAL means no per-ID/pair closure requirement; SPLIT_ESSENTIAL_OPTIONAL distinguishes actual safety from enhanced proof; OUTSIDE_LOCAL_EXIT and LIVE_SEPARATE are not default offline blockers. No item is upgraded to PASS by this table.

R32: keep 5,453 canonical IDs; historical bounded evidence 262, outstanding overlay 5,191 = 4,346 legacy/fixture/caller responsibilities + 845 current grouped responsibilities (as documented in G10 prepromotion). Do not individually close historical assertions; retain existing regression, test affected shared or reachable Local behavior. No speculative exhaustive oracle work. R33: preserve 123 pairs, including 37 excluded/reference/data-only, 18 remote/external deferred, 55 later-domain applicable, 8 common + later-domain, 2 conditional, 3 mapping-open per prior prepromotion review. The latter groups require actual applicable core functionality, not universal upstream parity; mapping alone, external/remote, unused enterprise and authenticated service-specific operations are not independent Local gates. R32/R33 closure credit unchanged.

## Practical G10 acceptance

| Gate | Required now | Removed from unconditional Local exit |
|---|---|---|
| G10-01 | Applicable core read-only inventory, safe fixed routes, explicit unavailable and partial coverage, no known material defect | Exact physical, temporal, universal backend and application ownership proof; unused or unsafe optional routes |
| G10-02 | Reviewed one-launch default and useful private report | Per-target approval, new signing infrastructure, mandatory Safe export |
| G10-03 | Target correctness and injection prevention | Independent physical identity for every field |
| G10-04 | Reasonable existing time/output/memory/process/disk bounds and ordinary failure isolation | Universal hard I/O preemption and exhaustive races |
| G10-05 | Accurate coverage, partial results, explicit reasons | Full snapshot or universal inventory claim |
| G10-06 | Representative actual changed-path positive and negative tests | Per-ID R32 and per-pair R33 closure, duplicate oracles |
| G10-07 | Protected Raw integrity and ordinary recovery | Physical power-loss and hostile root proofs |
| G10-08 | Verified sealed replay of actual relevant sources | Redundant independent all-domain proof |
| G10-09 | Private credential/content protection; Safe fail closed when used | Mandatory Safe output and repeated all-sink tests when unchanged |
| G10-10 | Exact final relevant full regression and actual installation artifact verification | All seven archives per increment, unused Worker/Operator release certification |

## WP01–WP08 reachable source review and implementation status

| WP | Reuse and applicable required implementation | Remaining practical gap / optional proof |
|---|---|---|
| WP01 | Existing lsblk transport, passive USB/kernel instance, mdstat, health findings | Real SMART/NVMe safely reviewed route remains a core gap where feasible; never wake unknown USB/disk solely to obtain a result; exact media authenticity optional |
| WP02 | Existing storage declarations, mount correlation, backup jobs, adaptive task pages, guarded task logs and fixture artifact parser; report explicit live artifact/backend limitation | Disk-backed directory access and actual applicable backup/backend query remain unimplemented, PBS remote authenticated inspection is not default; restore action excluded |
| WP03 | Existing volume labels, LXC dev_t, mounted ZFS and QEMU declared owner comparison; add passive configured VG/dataset label counts using sealed lsblk/mountinfo | Actual ZFS/LVM membership and backing status when safely available; no proof from label count, exact GUID/physical/time proof optional |
| WP04 | Existing guest config, LXC veth, QEMU MAC/TAP, firewall chain, QGA and bridge VLAN source; add declared single VLAN tag vs prior observed bridge-port membership for guarded LXC/QEMU config | Effective attachment and actual firewall rules, trunk/SDN/OVS if applicable; no reachability claim |
| WP05 | Existing package/systemd/process/runtime paths category, Linux metadata/QGA | Actual service/application/config/data-path relationships, additional applicable guest OS coverage; arbitrary credential/body collection excluded |
| WP06 | Existing fixed argv, per-command/total bounds, raw, cgroup, deadline, partial isolation | Review real changed paths, representative normal and adverse tests; no duplicate proof system |
| WP07 | Reuse existing tests and hosted CI; add focused positive/negative cases for passive storage/VLAN and existing host integration | New exact candidate CI and final relevant complete regression pending; prior 3e84e8a4 16/16 workflows succeeded |
| WP08 | Existing explicit maximum-available Preview and Native kit | Default profile not promoted; final actual installation candidate and verification remain |

## This increment

Derived Private-only storage observations are based on already sealed lsblk and mountinfo plus PVE storage declarations, count distinct observed LVM mapper or ZFS mounted dataset labels without returning backing labels or asserting actual membership. VLAN observation uses already sealed host bridge VLAN and link inventories and guarded guest config; only reviewed single tag membership on a reported direct port or classic firewall outer port. Missing, malformed, contradictory and trunk routes are explicit. No new commands, target access, credentials, device opens or live authority. Existing Safe constructors unchanged. Raw plan/digest contract unchanged. Existing report projection may add new fields on replay with the new analyzer source; this does not retroactively change raw evidence. Explicit live route limits are added to the host control report. New unit and integration assertions are included; full execution not performed in this connector-only development environment, exact CI pending. No closure credit or flag promotion.

STEP10 BLOCKED until real core gaps and revised acceptance are resolved; STEP11 NOT_AUTHORIZED; STEP12 NOT_STARTED; production HOLD; auto-deploy DISABLED; full_inventory_verified=false; step10_complete=false; default_profile_promoted=false. No actual PVE/PBS, disk, install, key creation, Main merge or deployment performed.

## UC-R2 personal candidate v1 — subsequent implementation

Parent 1d40ae752296af97772524eaeddbec22bee384cf. Previous Hosted CI 16/16 success. Additive candidate only, preserves earlier Preview/Legacy raw plans, signed commands and existing live artifact fence. One launch via local-audit --personal-local-candidate --output <private-raw> --report-output <private-report>; optional --safe-output and --mounted-backup-metadata. The latter explicitly permits metadata reads on configured, already-mounted local dir filesystem candidates (tmpfs/ext4/xfs/btrfs/zfs), may cause disk I/O/wake; no storage activation, archive body read, restore or automatic export. Existing path/mount identity, O_NOFOLLOW/O_NOATIME, regular-file metadata and 8 x 256 limits retained. Remote/shared/ambiguous and unreviewed paths skipped. Filesystem declaration does not prove physical backing. No live invocation authorized here.

WP01: fixed bounded helper with sealed lsblk/kernel disk identity, sysfs boot/dev/diskseq and runtime-state check; internal ATA/SATA explicit SAT smartctl -j -a -d sat -n standby,3,5; NVMe smartctl -j -a -d nvme only reported active PCI controller/live state, may change APST power state; no no-wake claim. Unknown, suspended, USB, conflicting identity, unsupported and missing targets skipped. No self-test, settings, writes or fallback. Reuse Legacy disk_metrics/smart_checks (native SMART bitmask, standby, ATA and NVMe metrics), reject target/protocol/serial/WWN contradictions. Parent capture enforces existing bounds. Actual device access remains untested.

WP02: optional actual local mounted backup metadata route reuses earlier fixed directory reader and sealed task/archive correlation. WP03: imported ZFS pool status/capacity via Legacy zpool list, health.storage_checks, no import or activation. LVM active membership remains passive until reviewed non-waking access. WP04: Legacy nft table structural counts, existing bridge/veth/TAP/VLAN relations; no ruleset packet reachability claim. WP05: fixed systemctl show for ten common PVE/runtime/PBS/firewall services, selected fields only, prior PID/exe correlation reported not verified; no env/args or arbitrary service config read. Generic Guest application/data-path association still partial. WP06: use same cgroup, bounded capture, deadline, raw seal and replay with new plan/digest. WP07: two focused tests added; full execution pending. WP08: explicit personal one-launch candidate with separate report and optional Safe; not default promoted, return code 1 pending acceptance. Final installation kit verification and actual PVE/PBS compatibility remain unperformed. No operational authority or closure promotion.

Subsequent targeted correction: require PCIe NVMe sysfs transport and actual ATA sysfs ancestry; no NVMe-over-fabrics or USB auto-probe. For mounted metadata, reject covering-root fallback for arbitrary configured paths (canonical /var/lib/vz exception only). Reject malformed ATA attribute tables before Legacy interpretation. Add sealed host route/replay/Safe fixture, argv tamper negative and explicit CLI tests; correct Legacy finding rule_id field in the unit test. New CI pending. No execution or acceptance promotion.

## UC-R2 personal v2 host extension

Parent b15295b700dac70192f9e44646b52e349d787ab6. Additive host extended registry preserves v1 raw contract. Kernel ZFS vdev counters and dataset metadata, device-mapper info/dependencies and --noflush thin-pool status, and Legacy nft structural ruleset projection. No LVM disk scan (lvs --readonly may read sleeping disks or invalidate hints); active LVM mapping and thin capacity are reported, not complete PV/VG metadata. USB SAT SMART is explicit --usb-smart opt-in, may wake bridge/device, requires stable sealed disk and USB sysfs ancestry, runtime active, fixed SAT guard, no fallback. Standard profile does not opt in. Mounted backup metadata remains independent opt-in. No live disk access performed. CLI --personal-local-v2 is a one-launch candidate, not yet promoted; new tests and CI pending. Guest PBS and application extension still pending. No Main merge, install, deployment, or live authority.

## UC-R2 personal v2 guest appliance extension

Parent d080b08f669ba4bd9fa3f6a10cef91fa30ed161d. Extended host provenance admits an additive Debian LXC guest appliance plan: observed package gates for PBS datastore/task/verify/prune/GC/sync and Docker/PBS systemd show. Uses fixed guarded vectors and existing PBS projection; private configured datastore paths and selected service paths, no snapshot bodies, credential extraction, remote login, job execution or restore. Safe v5 retains fixed coverage states only. Unavailable package/platform/permissions remain explicit. Generic application config/data paths and QEMU appliance routes remain limited. New fixture and regression pending; no operational authority or promotion.
