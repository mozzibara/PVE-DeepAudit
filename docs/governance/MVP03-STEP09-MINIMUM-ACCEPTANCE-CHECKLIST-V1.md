# MVP03-STEP09-MINIMUM-ACCEPTANCE-CHECKLIST-V1

2026-12-21 KST. Status: OWNER_APPROVED / CHECKLIST_FROZEN / LIVE_EVIDENCE_PENDING. Effective upon canonical publication and readback. Owner exact instruction: "`MVP03-STEP09-MINIMUM-ACCEPTANCE-CHECKLIST-V1`을 공식 Governance 및 BAK-25에 반영하고 검수 기준을 동결". This freezes acceptance criteria, not product, live authority, STEP09 actual acceptance, or release.

## 1. 목적 및 기준선
MVP03의 초기 목표인 개인 HomeLab 상세 감사, 기존 미확보 Field 개선, 동일 버전 독립 반복 감사, 로컬 의미 비교, 안전한 저자원 운영을 실제 환경에서 확인한다. [Universal Scope V1](./MVP03-UNIVERSAL-SCOPE-V1.md), [initial approval and 38-field selection](./MVP03-STEP00-01-APPROVAL-AND-REQUIRED-SCOPE-2026-12-18.md), [Minimum Operational Acceptance V2](./MVP03-MINIMUM-OPERATIONAL-ACCEPTANCE-V2.md), Native-first V2, UC-R2, approved privacy allowlist and LEAN remain binding. Main v0.5.56 2ac217bbe4e273177b26d26e9faef1291f8b478c/tree c4e223ddf30c5d1c230fc54c3485d6867f1cef2b ACCEPTED_BOUNDED_EQUIVALENT. STEP08 and mandatory RR06 CLOSED_BOUNDED; M05 direct Native3.13 timeout and R-BAK19-01 OPEN_CI_LIMITATION retained. MVP01/02 immutable. No new C/T/R IDs, no new product development unless proven material defect.

## 2. 최소 실제 운영 경로
1. Separately approved read-only existing-host preflight: installed product, supported PVE8/9, target identity, Trust, ledger/history, storage reserve and applicable sources.
2. Separately approved signed install/update of exact existing Linux Native Kit17429147778; verify actual bytes at use, 139 payloads, commit/tree/manifest and existing authorized key/Trust; no automatic key creation, permission expansion or alternative install route.
3. First qualifying real detailed audit, proposed label TEST-03 only if consistent with existing naming; qualifying first audit from update can be reused.
4. Second independently approved standalone same-version real audit, proposed label TEST-04 only if no conflict, no reinstall/update/reset/reuse of previous approval. New independent Session and complete terminal reconciliation.
5. Existing local evidence/replay/comparison and 38-field review, scope-qualified conclusions, separate actual STEP09 owner acceptance.
Normal target two qualifying actual results, not automatic execution quota; reuse eligible evidence. No auto retry, unsafe resume, forced live negative tests or service disruption. Each live action, private retrieval/export and final acceptance retains distinct authority.

## 3. 실제 상세 감사 확인 범위
All rows below are verification subjects in the already approved source/field scope, not a promise of a value for every field or an authorization to collect new data. Supported, applicable and accessible sources only; qualify observed/declared/partial/unknown, no inference from missing. C03/C04 access and applicability qualified; C11/C12 conditional, T15 existing tests retained.
| Existing contracts | Actual review |
|---|---|
| C02/C05/C08/C09 T04–07/T13–14 | PVE version/kernel/OS, CPU model/core/thread/resource, memory/swap, permitted PCI/USB/disk/NIC, dynamic VM/LXC discovery and run state, supported Linux/FreeBSD/HAOS, packages, actual service units, process/executable metadata; no hardcoded personal identifiers or startup of stopped guests. |
| C02/A01/A02 T06–07 | QEMU/LXC typed CPU/NUMA, memory/balloon/swap, OS/BIOS/machine, boot/onboot/startup/agent, disk slot/storage/bus/cache/discard, NIC/bridge/VLAN/approved MAC/firewall, USB/PCI, LXC rootfs/mount/features/privilege, backup flags; current/pending/snapshot/observed distinction. |
| C03/A01/A02 T08–09 | Existing active Docker fixed GET, container/image/network/volume/ports, safe mounts, approved Compose project/service, restart/resource/privilege/capability/health; access/failed/unsupported/bounded/visible-empty distinction. No daemon activation, socket privilege change, env, full inspect or unapproved labels/options. |
| C04/A03 T10 | Authorized PBS version/datastore/capacity/namespace/group/snapshot/time/protected/verification/owner/ACL/retention and existing visible prune/GC/verify/sync/task metadata. Distinguish config, official result, visibility, integrity, actual inclusion and restore; no new token/ACL or action. |
| C06/C09/A01/A03 T11/T14 | Disk model/capacity, ZFS pool/dataset/snapshot/property/state/capacity/used/referenced/creation, LVM PV/VG/LV/thin, mount capacity/inode, PVE storage type/disabled, volume backing; exact bytes vs display units, explicit/default/unknown, no mount/activate/scrub. |
| C07 T12 | NIC driver/firmware/link, approved IP/route/bridge/bond/VLAN/DNS, guest-host relationships, firewall declaration/default/observed state and SDN if applicable; no active scan or external endpoint test. |
| C11/C12 T15 | Conditional SMART/USB identity and power guard, supported sensors, backup artifact size/time, allowed account/group/security/kernel/cron/cert/SSH/language metadata only if previously approved and applicable. No forced tools, wake, privilege changes, new adapters or data expansion. |

## 4. Blueprint A01–04 and local comparator
A01: service→mount/volume/rootfs→filesystem/dataset/storage relations, approved RO/backup flags, declared vs observed and unavailable vs empty; no physical identity from string matching; Samba only existing supported approved route where applicable. A02: declared CPU/memory/swap/balloon vs safely attributable current cgroup and ancestor constraints, pressure/OOM where observed; startup/restart/health declaration not readiness or lineage proof. A03: configured backup scope/retention, visible job results, latest recovery point, Protected/Verification/scrub evidence and ACL/owner, qualified backing identity; no restore or input inclusion guarantee. A04/C10/T16: existing local typed expected manifest, approved small representative values, MATCH/DIFFERENT/UNKNOWN with explicit target binding, old/new schemas, units and declaration/runtime semantics, false/zero vs missing, unknown != deletion. No entire Blueprint conversion, arbitrary config crawl, business file data, policy engine, database or external endpoint probes.

## 5. Historical 38-field comparison
MVP02 baseline 179 fixed fields,141 qualified/38 unqualified or unavailable; not product-wide coverage %. Reuse existing comparison and private retained evidence, no repeat audit merely to recover missing historical inputs. Review all 38 historical field dispositions (not force 38 new values or 179/179); comparison TEST-02→first→repeat where eligible. Cohort/identity, version, unit and semantic differences must remain qualified. Original P9/D7/I12/L10:
- P9: host-block model1, ZFS pool size/allocated/free3, host executable rows/qualified/unqualified paths3, QEMU declared disk/passthrough slots2. Check structural/projection correction; absolute-path count not identical to old lexical qualification.
- D7: storage disabled1, firewall enable/ebtables/nftables/policy in/out/forward6. Explicit vs version default vs unknown.
- I12: ZFS snapshot used/referenced/creation3, Docker bounded unplanned inspect count1, PBS ACL scope/principal_type/role/propagate4, PBS snapshot type/time/protected/verification4. Diagnose available receipt/projection/access/visible-empty evidence, never fabricate exact rejected inputs.
- L10: USB SMART id/flags/current/worst4, backup artifact size/mtime2, NIC firmware1, HAOS unit load/active/sub3. Qualify support/identity/power/access/capability; no unsupported source forced.
For each fixed field record existing baseline/current outcome, evidence or explicit unavailable reason, applicability, unit/semantics/target and one primary summary disposition: newly qualified; representation improved without value; justified limitation; demonstrated product defect; unresolved. Sum38, no duplicate count; 38/38 classified is not 38/38 values or automatic acceptance. Unresolved items individually assess materiality, do not claim cause known. No automatic fail for accurate HomeLab configuration/backup/drift findings.

## 6. C01/C05 repeat and evidence safety
First audit primarily validates C02–10/A01–04 and historical gaps. Second audit primarily proves same exact product/version and active Trust, fresh independently signed one-use approval (target/pair/expiry), matching immutable reservation/consumption and terminal reconciliation, no pending/mismatch, new independent Session, preserved previous history/ledger without reinstall/update/deletion/reset. Use existing offline T01/T03 denial evidence, no intentional live corrupt ledger, replay old approval, wrong-target or forced failure. Compare reports semantically, not byte equality across distinct live sessions. Deterministic replay concerns each same sealed Raw and applicable version/schema; preserve original v2/v3 bytes and history (T18), existing local replay mechanism; no re-execution of old audits.

## 7. Operational safety / privacy (T17/Z)
24h total/23h collection/1h finalization, serial1, CPU25% of one logical CPU, batch wall600s CPU soft60/hard90s, memory.high256MiB/max512MiB swap0 PID32, Raw4GiB/session6GiB, free reserve max(2GiB,10%), metadata64KiB. Check recorded configured and observed evidence using existing receipts; no unsupported claim of measured limits or remote termination, no induced OOM/pressure/network/service interruption. Read-only audited services (separately approved product installation and evidence writes only), target-stop and fail-closed, no auto retry. Existing field-level allowlist only, no password/token/private key/env/whole config/arbitrary business content even in Raw; private technical evidence local, no public/AI/Safe export or private retrieval without applicable separate approval, Z excluded surface contract unchanged. No unauthorized permission/service change.

## 8. Minimal evidence and 17-item closure checklist
Use existing product outputs and names, no new schemas/collectors/frameworks. Minimum evidence: exact kit/install receipt, preflight, both separate approvals/execution receipts, both sealed evidence sets, existing local replay and comparison, 38-field summary, final acceptance record. Evidence-backed checklist (all initially pending; a check mark is not authority):
Installation/execution:
1. Exact v0.5.56 Main/Native Kit integrity at use.
2. Separate actual approvals, existing Trust/target identity.
3. First actual qualifying detailed audit result.
4. Second independently approved same-version repeat success.
Initial purpose:
5. PVE Host/VM/LXC detailed scope review.
6. Docker/PBS applicable detail and limitations review.
7. Storage/network/hardware/guest scope review.
8. A01–04 relationship and comparator review.
9. All 38 historical field dispositions reviewed.
Safety/privacy/evidence:
10. Actual read-only and low-resource contracts review.
11. Privacy allowlist and Z review.
12. Existing approval ledger and historical evidence preserved.
13. Sealed evidence integrity and same-Raw replay review.
14. TEST-02/first/repeat semantic comparison and remaining limits.
Final acceptance:
15. No blocking mandatory defect or actual minimal correction verified.
16. Separate owner STEP09 actual acceptance.
17. Governance/Registers/BAK25 closure and remote readback after actual acceptance.

## 9. Acceptance and stop criteria
Pass actual detailed audit plus independent same-version repeat and mandatory safety/evidence contracts with supported scope accurately qualified. Accurate unsupported/denied/empty outcomes may be acceptable bounded limitations, not fake PASS; actual HomeLab drift/backup failure/capacity findings not themselves product defect. Proven mandatory parser/projection/functional issue assessed for materiality and corrected minimally if blocking. Block on repeat failure, absent required actual evidence, unsafe operation/authorization/Trust/identity/privacy/integrity/replay/resource/fail-closed violation or material unexplained mandatory gap. Preserve prior CI failures and retained limitations; no automatic promotion to full coverage or release. Separate owner acceptance of bounded actual scope. BAK25 open until actual acceptance and persisted closure, BAK26 blocked; STEP10 actual rebuilt-host acceptance and product freeze separate.

## 10. Exclusions and frozen criteria
No B helper change/execution, new WSL2/VM, new CI workflow or whole regression rerun, forced 179 fields, guest startup, permission change, backup/restore, all-policy automation, long-term monitoring, forced PVE rebuild, speculative fix. Existing V2 scoped reassessment only for actual defect or relevant changed evidence/contract. Checklist frozen at this revision; any substantive future change requires explicit approved amendment, historical criteria preserved. Production HOLD / Auto Deploy DISABLED / optional Worker disabled. This approval does not permit PVE/PBS/SSH access, signing, install/update/audit, private retrieval/export, permission/service changes, CI execution, release or final product freeze.
