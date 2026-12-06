# RO — SESSION C/D minimum operator workflow (review-only)

## Current verified and pending baseline
Historical installed and frozen v0.5.47 remains unchanged. RO-01 #152 merged, exact-main 6eb883a17d271ecfc532905f41ab77ae2e4235bc, 10/10 workflows and 14/14 jobs success. Both actual Native Kits independently validated 130/130 files; manifest 335beb203071a4530f39c42b96bf0fcec5ae96489c4f9f3043d290b2f635aa58. This is source policy, not an operational release or approval.

Existing Session A signed update/audit consumed its original one-shot approval; do not reuse it. Session B operator observation and its one bounded targeted review are complete with limitations. Retain all prior receipts and report bytes locally, including private instance register. No routine repeat, no raw host data in GitHub, no extra credential issuance or collector installation solely for redundant inventory.

## RO incremental acceptance status
- RO-02: typed candidate routing and bounded synthetic LXC rehearsal; fixed registry, snapshot drift rejection, no arbitrary argv, no retries. Authoritative discovery and independent signed Native caller/guest incarnation checks still open. QGA capability-based execution not enabled.
- RO-03: shared Linux package and systemd pure projections, same existing nonroot collector guard; synthetic fixed LXC OS/kernel/package/service/timer calls. Actual root route, Python/environment discovery and private source integration open.
- RO-04: shared Docker list projections and explicit active-daemon/activation guard inputs. No live root socket access or proof of race-free guard.
- RO-05: FreeBSD package epoch/revision projection, HMAC process labels and bounded PF counters, QGA completion parsing; actual fixed appliance command/response contract and integration open.
- RO-06: HA component and add-on projections; actual authenticated CLI/API transport and optional integration/backup fields open.
- RO-07: distinct cached APT/dpkg/CLI version sources, existing verify/prune config projection reused; local target binding, fixed commands, datastore/task/snapshot/history integration open.
- RO-08: rehearsal outputs expressly synthetic, HMAC references and separate source flags; actual source/target/release/time-bound receipt and verification open.
- RO-09: existing Native technical document/portable digest pipeline must be extended with a separate, validated administrative evidence input. Never insert administrative rows into the nonroot mTLS/HMAC envelope or mark its receipt verified. Existing technical report and Safe Bundle unchanged for now.
- RO-10: offline instance-preserving exact-reference grouping; no closure claimed, cross-run HMAC and incarnation limitations remain.
- RO-11/12: targeted synthetic regression and mixed LXC/running/stopped/QEMU planning; exact-head/full CI required. Real signed execution, no-mutation acceptance and all-route mixed fixture/report roundtrip open.

## Fixed remaining acceptance scope — no new feature expansion

These are release-blocking function/test contracts, not additional feature requests.
Pass the existing boundary tests and every row before source freeze. A supported
actual route and an explicitly blocked route are distinct; synthetic tests never
prove a real guest or restore. Tests named below are required even when absent
at the start of this increment.

| Gate | Existing functions / required connection | Mandatory acceptance |
| --- | --- | --- |
| AC-01 | build_admin_approval, validate_admin_approval, verify_admin_review_signatures, admin_registry | test_every_registry_family_is_bound; test_actual_dual_openssh_signature_and_tampering; expiry, exact metadata and independent keys |
| AC-02 | native_release_session, _claim_admin_update_approval, native_exec, native_enrollment.consume_audit | test_existing_update_slot_consumed_once_even_with_new_signed_nonce; actual installed caller under release lock, no unsigned or review-only launch; failure retains consumed slot |
| AC-03 | plan_admin_routes, fixed_lxc_argv, bounded_capture, existing shared Linux projectors | exact authoritative inventory and single-node state before/after, stopped/locked skipped, no arbitrary argv, bounded capture, drift/uncertainty stop, Python/approved environment visibility |
| AC-04 | fixed_qga_argv, project_qga_capabilities, decode_qga_completion, fixed_appliance_candidate, existing projectors | supported/denied/malformed/unfinished/truncated QGA; exact appliance detection and output contracts; no raw configs; no implicit fallback |
| AC-05 | fixed_docker_get_candidate, project_admin_docker, existing PBS local/remote projectors | prove activation excluded or block; exact GET and relations; PBS target linkage, distinct versions and job/history/snapshot scope, no TLS/restore promotion |
| AC-06 | write_native_technical, technical_digest, verify_run, existing Safe Bundle | separate live admin receipt, exact run/target/source/time/approval and evidence IDs; all guest docs; tamper/omit/extra/private leak rejection; no fake native guest authentication |
| AC-07 | plan_finding_crosschecks, final private evidence comparison | preserve every instance, same-evidence grouping, no false resolved or cross-run identity claim; unknown on insufficient independent evidence |
| AC-08 | existing exact-head/main CI and Kit verification | all prior tests plus full mixed-route fixture roundtrip, actual dual signatures, both independent Kits, expected-head merge, exact-main CI, newer version freeze; real acceptance separately approved |

No additional platform integrations, new general-purpose remote executor, new key,
new credential enrollment, optional metrics, or further review-only command
catalog expansion. Complete these exact acceptance contracts or retain BLOCKED
with the remaining function and test named. In particular AC-02's protected
claim is not a completed operational caller until native_exec holds the release
lock throughout the actual execution and checks the final source receipt.
No new deployment or user action is authorized.

## Gate 0 — source and offline acceptance; no user operation
1. Recover and verify exact original read-only script bytes/argv and actual output contracts, or independently verify equivalent fixed commands against upstream and disposable tests. No speculative QGA/HA/PBS commands, dynamic shell, daemon start or unrestricted root access.
2. Complete reviewed fixed execution route, protected one-shot independent Control/Release approval, durable reservation, per-route budget/cancellation and source/target revalidation. Explicitly bind the admin mode and its bounds to the newly signed plan; never infer from old guest_tls/allow_limited flags. Existing Native transient systemd sandbox must not be weakened to make pct/QGA work; prove compatibility or document blocked route.
3. Integrate separate private administrative receipt and all target/coverage outcomes into existing technical documents, technical_digest and verify_run; portable report/Safe Bundle only allowlisted counters/HMAC. No replay of old Session B data as new observations. Source-specific private reports may reference preserved historical evidence distinctly.
4. Exact PR CI 8 workflows/12 jobs and independent Windows/Ubuntu Kit verification; expected-head merge; exact main 10 workflows/14 jobs, independent Kits and source tree. New version strictly newer than installed version for update contract. Freeze exact new version/commit/tree/manifest only after verification. No actual deployment authorization.

## SESSION C — one operator update and one integrated audit
Approval proposal (not yet authorized): exactly one new signed update, one full integrated audit, at most one bounded targeted recheck per newly observed gap only where necessary under the approved round; no automatic retry/rollback/repair; prior failed or consumed markers retained. All actual operations blocked until Gate 0 passes.
- WSL/review workstation: reuse existing independent Control and Release keys; verify frozen source and both Kits using independently pinned hashes, compare existing trust anchors and prior release/plan/ledger. Prepare the exact private new plan with the administrative mode and fixed bounded collection list, existing authenticated paths if already provisioned, and explicit no provisioning/no destructive action. Display a minimized plan summary; operator confirms and signs exact new artifacts. Use existing reviewed SSH transfer route; no network discovery or key rotation.
- PVE root local session: verify staged bytes, existing v0.5.47 current Control/Release and signed trust/credential lineage, verify no policy drift; reserve the exact update/audit once. Stage new signed Control and Release, transition with existing explicit independent guards, preserve old versions and audit evidence. On any mismatch/interruption stop and retain state, do not automatically retry or roll back.
- After successful verified pointer transition, consume the new one-use audit slot; execute exactly one integrated full audit via trusted signed runtime. Reuse PVE inventory and original private findings; automatically choose eligible fixed read-only routes; all stopped/denied/unsupported/uncertain targets have explicit outcomes. Existing authenticated routes may coexist but administrative evidence is not authentication. No extra live enrollment, TLS tokens, per-guest scripts, backup/verify/restore jobs, or service starts unless independently approved.
- Verify exact run identity, report and technical digest, per-target coverage, evidence reference completeness, privacy, Safe Bundle. Export only verified safe JSON and a minimized final crosscheck summary. Private technical documents and prior evidence remain local. Return failure state without rerunning on failure.

## SESSION D — offline conclusion, same operator packet where possible
Read existing baseline and Session B summaries as historical operator evidence. Use the original private crosscheck register by finding instance (same rule can have multiple instances), group shared exact evidence references, compare new observed data only with independently supportable same-instance links. A missing finding is not resolved. Distinguish CONFIRMED, RESOLVED, NOT_APPLICABLE, UNKNOWN_RETAINED, BLOCKED_BY_POLICY. If per-run HMAC prevents cross-run mapping, keep UNKNOWN. No additional guest login required for offline report review. Any truly necessary additional live observation is a bounded explicitly approved exception, not a repeat of Session A/B. 
Judge SL-05–07 and Charter verdict from actual verified scope. Admin inventory can substitute for redundant inventory collection but does not prove native mTLS/HMAC, remote PBS TLS/ACL, verified backup restoration, or complete coverage. Keep those separate and open where still mandatory; never issue new credentials solely to make a status green. Final result COMPLETE_WITHIN_VERIFIED_SCOPE / COMPLETE_WITH_LIMITATIONS / INCOMPLETE / BLOCKED. No actual script is published until exact new source/Kit/approval are known.


## 2026-12-04 — Consolidated acceptance packet (review-only; not execution authority)

The original fixed AC table above remains in force. Source candidate only; no
release freeze, new installed version, or additional live authority is implied.

- AC-03: Linux fixed pct/QGA and installed Python interpreter package metadata;
  venv/pipx/conda reuse only an existing verified envelope, not arbitrary root
  discovery. Package versions are not runtime versions.
- AC-04: OPNsense bounded projections; HAOS advertised QGA get-osinfo can
  identify OS without invoking its Docker-wrapped CLI. Core/supervisor/add-on
  observations remain blocked unless an already approved safe route is proven.
- AC-05: local PBS LXC read-only lists only after same-target package and active
  service checks, then installed-version recheck. Separate dpkg, apt, CLI
  package/running versions; bounded datastore/job/task counts. No configured
  PVE storage identity, snapshot scope, remote TLS/ACL or restore promotion.
  Docker direct socket access remains blocked; reuse existing authenticated GET
  proxy evidence only. No daemon activation.
- AC-02/06: exact plan/bundle/admin digests, independent signatures, exclusive
  staging/reservation/consumption; private per-target receipts and portable
  aggregate coverage. Fixtures are not proof of an actual installed caller.
- AC-07: verify old and new report bytes and full critical/warning/unknown
  instance multiset. Preserve duplicate-rule instances, keep unknown without
  independent identity. Never resolve on absence or reused run-local IDs.

### Single packet: two trust environments, one new audit

**Do not execute until AC-08 exact main/Kit freeze and separately approved
exact update+audit are available.** This is the workflow specification, not a
runnable production packet. No placeholder pin grants authority.

1. Existing offline signing environment: use the exact frozen Native Kit,
   approved current-state observation, existing independent control/release
   keys, and explicit admin-mode plan. Prepare the existing update bundles
   and detached admin approval. No new keys or guest credentials. Keep
   signing material offline. Existing fresh observation and signatures remain
   necessary; do not replace them with the historic A/B report.
2. Existing protected PVE local root environment: transfer only signed bundles,
   exact plan and reviewed Kit. Reuse the locally preserved historic Native
   run and original private register; provide a normalized instance list
   containing exactly instance/rule/evidence_ids, without guessing identities.
   The reserve-update and audit-update commands both require
   --admin-approval-sha256, --baseline-run-id, --baseline-report-sha256,
   --baseline-register, --baseline-register-sha256, in addition to their
   existing exact source/manifest/plan/bundle pins and confirmation. Before
   reservation verify baseline bytes, register multiplicity, fresh inventory,
   independent signatures and scope. Use the existing approved update
   transition only. Then consume the existing slot and perform one
   audit-update. The collector returns one safe result; the same audit-update
   verifies the new exact report and writes the private crosscheck exclusively
   to integration-update-<commit>.crosscheck.private.json, returning counters
   and a comparison SHA-256. Do not send the private register/report/guest
   details to GitHub or an external service.

No repeat Session A/B, no separate D recollection, no duplicate post-audit
operator command, no automatic retry, no automatic rollback and no credential
or daemon changes. A blocked gate, budget stop, mismatch, missing evidence,
or failed finalization is a stop, not a request to repeat the consumed slot.
Actual storage relation/snapshot scope, HAOS richer data, approved Python
environments and Docker evidence can be accepted only when the existing
safe authorized route supplies them; otherwise explicit UNKNOWN/BLOCKED
remains. Do not infer success from CI or a synthetic report.


## Final bounded source review — 2026-12-04

AC-04/05/06: the metadata-only QGA capability guest-get-osinfo does not
require guest-exec; a guest with no execution capability cannot fall through
to a guest command. Each administrative projected field must now have its
own observed operation and correct source/target family, including every PBS
version, datastore, job and history subsource. The validator runs at report
attachment and technical digest verification. Blocked HAOS/Docker operations
cannot appear as observed administrative operations.

AC-02/07: the private admin-mode plan now includes the exact original run ID,
report SHA-256 and register SHA-256. Both independent signatures bind this
plan digest through the existing admin approval. The reserve and audit steps
must match the same pinned baseline; unsigned baseline substitution is
rejected. Non-admin plan schema and digest remain unchanged. Provide these
three pins at the plan step as well as at reserve/audit; keep the register
local and private. There is no new key or approval kind.

Official contract review:
- QGA guest-get-osinfo is a separate optional metadata capability:
  https://github.com/qemu/qemu/blob/master/qga/qapi-schema.json
  and https://github.com/proxmox/pve-docs/blob/master/generated/qm.1-synopsis.adoc.
- HAOS host ha may execute the CLI container through Docker; the documented
  Supervisor endpoints require an appropriately authorized existing route:
  https://github.com/home-assistant/epics/issues/146 and
  https://contributors.home-assistant.io/apps/supervisor-api/.
  Do not extract tokens, add credentials, enable SSH or execute Docker to
  obtain them. Core/Supervisor/add-on transport remains evidence-dependent.
- systemd socket activation can occur on connection, so an earlier service
  state observation is not an atomic activation exclusion:
  https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.
  The existing docker_proxy_guard is a policy/one-request handler, not a
  deployed daemon-facing connector; never treat its synthetic success or
  mere socket existence as activation proof. No direct Docker socket route.
- PBS manager list and bounded task list are documented read-only:
  https://pbs.proxmox.com/docs/proxmox-backup-manager/man1.html.
  GC list includes datastore rows even when no GC job is scheduled; visible
  GC row count is not a scheduled-job count. Existing remote authenticated
  GET scope remains distinct from local observations. Snapshot and namespace
  targets require existing authorized repository scope. No guessed local
  identity or restoration proof.

### Source vs evidence disposition (no change to fixed AC table)

| Item | Disposition | Remaining acceptance evidence |
| --- | --- | --- |
| Linux/OPNsense fixed reads, HAOS metadata-only | source implemented; CI required | actual fixed binaries, QGA response and sandbox compatibility |
| Python approved environment inventory | existing collector reused; conditional | existing verified envelope and roots; no new root discovery |
| HAOS rich metadata | BLOCKED pending existing authorized safe transport | proof of installed supported API and already approved identity; no credential extraction |
| Docker direct GET | BLOCKED_BY_POLICY without activation exclusion | existing independently approved GET proxy and daemon-facing safety proof |
| PBS local version/job/history | source implemented; CI required | local CLI response/active services, correct source and bounded completeness |
| PBS configured PVE target relation and snapshot scope | evidence-dependent, not satisfied by local count | existing approved profile, independent target identity and actual scoped remote observations |
| Original instance register / installed caller | offline contracts implemented; CI required | original register bytes, actual installed trust/lock, actual report and same-instance evidence |
| AC-08 | not frozen | all mandatory source conditions and exact-head/main/independent Kit checks; separate actual update approval |

No assumption that all required source or live conditions are satisfied. In
particular there is no production HAOS rich adapter if a verified approved
route exists, and no independent proof of the PBS local-to-configured-target
relation. These cannot be closed by a synthetic flag. Do not weaken policy
or publish executable update commands until the existing freeze gate passes.


## 2026-12-05 — SESSION B-FINAL closed with limitations (operator evidence)

The operator supplied the completed safe summary from the exact standalone
preflight script (SHA-256
`3c9157e3e8c4b8deb2a18a234c6117d003b5e02b795acf331149e17d44b8426f`).
Both transfer-side checks were reported OK. Independent isolated execution
of the uploaded script's --self-test: 29/29 passed, no failures/errors/skips,
zero PVE commands, no production acceptance. The private receipt remains on
the operator's host; operator-reported receipt SHA-256
`0db40c4e093131b25d8738b170666bf6af0d5d4d109f05a54ee6d580f306abfe`.
Neither private receipt bytes nor live host state were independently obtained
by this source review. No raw target identifiers, paths, addresses,
fingerprints, credentials, historical scripts or private report content are
published.

- Status: PREFLIGHT_COMPLETED_WITH_LIMITATIONS; inventory stable; exact
  Control pin and shared release lock observed; 32/32 bounded commands;
  no uncertain execution, stop, retry, new full audit, update or approval
  consumption. SESSION B-FINAL is closed; no repeat of A/B/B-FINAL.
- Baseline: historical report hash and safe report reference match; primary
  script hashes match (two primary scripts, not proof of every historic
  file); three recognized summaries. Full verify_run and installed release
  byte verification were not performed by this preflight.
- Docker: active daemons and sockets, socket trigger relationships observed
  on all scoped targets; passive listener checks completed only within
  budget. No designated read-only proxy listener observed on checked
  targets; remaining listener check deliberately skipped, not negative.
  No verified activation exclusion or proxy authority. BLOCKED_BY_POLICY;
  no direct socket connection, new proxy, or daemon change. Existing safe
  authenticated evidence paths retained.
- HAOS: historical summary recognized; no literal HA query candidate in
  the bounded AST recognizer. Not proof that the command or route is absent.
  Actual argv, existing authorized route and activation exclusion remain
  unverified. BLOCKED_PENDING_SAFE_TRANSPORT for rich metadata; existing
  supported QGA OS metadata path is a distinct conditional observation.
- PBS: stable target and matching storage configuration, server address,
  local certificate fingerprint, active services, datastore, configured
  bind and runtime mount relation. LOCAL_RELATION_CORROBORATED (operator
  historical evidence), not independent configured-target identity, remote
  TLS/ACL, namespace/snapshot scope or restoration verification. Neither
  tested protected legacy-profile nor universal-runtime metadata path was
  observed; not proof of credential absence elsewhere. No token issuance.
- The standalone script hardcodes source_conditions_all_met=false and
  release_gate=BLOCKED; it cannot grant release authority. Do not modify
  those flags or rerun the completed preflight to obtain a green verdict.

AC-05 gains corroborating local PBS evidence, AC-02 gains an observation of
the old Control pin/shared lock, AC-06 gains a historical hash/receipt
reference. No fresh Native admin receipt, authenticated guest proof,
same-instance closure, full audit, or release gate is promoted by this
evidence. Preserve original report and private instance register locally.
The deployed historical v0.5.47 remains unchanged. PR #153 remains a draft
candidate until its required source gates, exact CI, independent Kits and
newer-version freeze are verified. Existing signed policy, keys and
approval ledger must be preserved. #84 remains OPEN; automatic deployment,
retry and rollback remain disabled.

### SESSION C/D review packet prerequisites (not an executable packet)

Use existing signed update workflow and independent Control/Release keys.
Require a strictly newer version, exact merged commit/tree, independently
verified Windows/Ubuntu Kit manifests/artifacts and exact-main CI. Bind
fresh current-state observation, admin registry, signed plan and approval
to the existing baseline run/report/register pins. Obtain separate explicit
approval for one update and one integrated audit; no inferred authority.
Use only the established transfer and root-local Native operator path.
Stop and preserve state on mismatch or consumed failure. Compare existing
findings by instance using the verified new report; retain UNKNOWN unless
independent identity and evidence support a stronger verdict. Return only
verified Safe Bundle and minimized comparison counters. No additional
SESSION D collection. No executable commands or placeholder source pins
are authorized by this record.


### 2026-12-05 — AC-05/06 installed-version settlement defect

ACCEPT_PREDEVELOP (Charter PBS metadata and exact source binding): exact
pre-change _collect_local_pbs checked installed package identity before lists
but not after the last history read. A package change during collection
could retain a stale local PBS projection. Isolated reproduction using the
exact retrieved function with synthetic capture/projector stubs: 3/3 cases
failed the required final check; the minimal repaired function passed 3/3.
This is not a real PBS observation or full repository test. The candidate
reuses the same already registered read-only dpkg-query argv as a distinct
pbs-installed-final operation within the unchanged budget, discards the PBS
projection on mismatch/unavailable, and requires both observed operations in
the report/detail verification path. Repository regression:
test_pbs_final_installed_version_must_match_or_discard; existing dispatcher
and per-field evidence tests extended without removing cases. Exact-head
CI must still pass. No new privilege, transport, target selector, or
approval. LOCAL_RELATION_CORROBORATED remains historical only; generic
configured-target identity and remote TLS/ACL remain unverified.

### 2026-12-05 — AC-02/06 stop settlement defect

ACCEPT_PREDEVELOP: the exact verified review Kit for 0847a315fab5afea1068f94f5d659d6ad887a619
was used in an isolated Linux fixture with a real temporary release lock,
synthetic claim/child/report verifier and no host commands. Before repair,
native_exec returned SCAN_EXITED_ZERO for all four invalid cases (unstable
inventory, uncertain execution, collection stop, missing stop marker).
After the minimal candidate repair all five cases passed including the
normal case. Preserve verified private partial report bytes and the existing
consumed claim; do not settle the operator update as an integrated success
if the collection stopped, inventory drifted, uncertainty arose, or the
explicit stop marker is absent. Carry a strictly validated collection_stopped
boolean in the new administrative observation receipt. This changes the
unreleased #153 candidate schema only; the installed historical v0.5.47
report and non-admin contract remain unchanged. Added caller-order regression
with synthetic dependencies; no real installed caller or production
acceptance claimed. No retry or rollback; release gate remains BLOCKED.

### Exact predecessor evidence (not transferable to this new candidate)

0847a315fab5afea1068f94f5d659d6ad887a619: all 8 PR workflows success.
Native Kit run 47468570060, Ubuntu artifact 15909713966, Windows artifact
15911066230 independently downloaded: both 132/132 file sizes, SHA-256,
Git blob IDs and complete expected Git tree path/blob/size inventory matched.
Tree fc8b4fd7c599533eb9ce365ebaccd41511302023; manifest
ef57e0a49ebf1de1e7335f4a16693d25e4dd891ba3895a3364151b3054df8fca.
The isolated exact verified artifact's PBS final-version fixture passed 3/3.
New exact-head CI and both new Kits are required. Neither candidate is an
operational release or deployment approval.


## 2026-12-05 — AC-05/06 bounded PBS local target association

Classification ACCEPT_OBSERVED_GAP (Charter PBS coverage and source binding).
Predecessor 5cd52cbfd79094ed8d531ccda8b1979ec7690f9c passed 8/8 workflows,
12/12 jobs and both independently verified 132-file Kits (#84 comment
7430556162). Exact standalone B-FINAL bytes show a local comparison of
configured server, certificate, datastore, bind and mount namespace; it
hardcodes deployment-specific selectors and cannot serve as a product
collector or proof of remote identity. No repeat of that preflight.

RED 802601f80d3ced4342f306082fc23d8ff9095f40 run 47470936544:
2006 tests, two expected missing-function errors. Candidate f92a400256e30aa5dd02c2411a5c19aa1bf8fbfc
adds environment-independent read-only local correlation. Reuse authoritative
signed running LXC scope, installed package and two active service checks,
the existing datastore list and target recheck. Extra fixed budgeted reads:
PVE storage configuration before/after, local IP metadata, local certificate
info, guest and current host-process mountinfo, and datastore list recheck.
No dynamic storage/guest/path command selector, DNS, connection, data traversal,
new credentials or activation; existing max calls/time/output unchanged.
Use configured literal IP, pin, datastore/path, exact unique bind mount,
device/root/fs/source match. Fail closed on ambiguous, malformed, drifted,
missing or unsupported metadata. Do not infer storage content, host mount
namespace equality, exclusive identity, snapshot/namespace scope, TLS/ACL
or restore. Multiple links may be represented; a storage reference
corroborated by multiple guests is discarded. Persist only same-run HMAC
storage/datastore references with LOCAL_RELATION_CORROBORATED or UNKNOWN.
Require each exact operation, datastore reference, receipt detail digest and
unique storage-to-guest association at attachment and technical_digest.
Old installed v0.5.47 has no administrative receipt; no old schema promotion.
Separate configured_pve_storage_link_verified remains false, since local
corroboration cannot prove independent remote identity.

Upstream contracts reviewed:
https://github.com/proxmox/pve-storage/blob/master/src/PVE/API2/Storage/Config.pm
(GET index returns storage config, no activation call);
https://pbs.proxmox.com/docs/proxmox-backup-manager/man1.html
(datastore list, cert info);
https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html
(mount namespace observation). Original B-FINAL fixed argv evidence supports
the local reads; actual compatibility of full list output, namespace and
installed binaries remains evidence-dependent.

Added synthetic dispatcher with exact argv, source binding and drift/ambiguity
negative cases, and extended existing mixed authenticated/admin full
report/Safe Bundle roundtrip with positive local relation and tamper rejection.
All new exact-head CI and independent Kit evidence required. Source-side
local association is implemented; actual identity of configured remote target,
existing approved transport, scoped snapshots/ACL, HAOS rich metadata,
Docker activation exclusion, actual installed caller and original instance
comparison remain unverified. No gate weakening or automatic operations.
AC-08 remains BLOCKED until exact source acceptance, newer version, merge,
exact main CI and independently verified Kits; no executable packet now.


## 2026-12-05 — v0.5.48 source freeze candidate (not an installed release)

Operator approved preparation of v0.5.48 and conditional PR #153 merge/freeze.
The prior exact candidate 79bc78682fc4fc23115d02ea76862762a6120bb9
completed 8/8 PR workflows and 12/12 jobs, Python 3.11/3.13 2093 tests each,
Native Worker-free 2007 tests each, and two independently verified 132-file
Native Kits; see issue #84 comment 7430852267. AC-01–07 source/fixture
disposition is recorded there. The supported PBS local relation contract is
implemented and tested; local corroboration is not authenticated remote
identity. Existing safe authenticated paths are preserved. Actual installed
caller, runtime compatibility, authorized Python/Docker/HAOS routes, scoped
PBS TLS/ACL and snapshot evidence, and actual instance comparison remain
conditional on live evidence. This is a bounded source candidate, not
a declaration that AC-01–08 live acceptance or P0 is complete.

Only the canonical version literal and these status records change.
Retain the fixed AC table, no safety or CI relaxation. Require exact new PR
8 workflows/12 jobs and independent Windows/Ubuntu review Kits, expected-head
merge, exact main 10 workflows/14 jobs and both independent Kits before
recording a source/nonproduction freeze in #84. No source freeze until those
checks are actually complete; no deployment, new signatures, new credentials,
PVE commands or approval consumption. Historical installed v0.5.47 remains
unchanged. SESSION B-FINAL remains closed; SESSION C/D requires separate
exact approved packet; no replay of consumed approvals. All actual acceptance
and release authority remain separate, and #84 remains open.


## 2026-12-06 — v0.5.49 OFF-04 review-only operator packet contract

The exact independently accepted functional predecessor is `4fef0b626d328ab4cfdd6229de1a4a816e3a64e9`. The operator reported installed v0.5.48, a consumed stopped audit (196 evidence, six calls, zero guest reads), and preserved evidence in #84 comment 7435143152. The historical original register was not recovered; preserve the adopted reconstructed 18-instance register and its provenance, not a claim of recovered bytes. All previous claims, receipts, signatures, trust pins, policy pins, installation state and historical records remain intact. Do not replay A/B/B-FINAL or the consumed audit.

Review delivery must include both original exact-main Windows/Ubuntu Native review artifacts, independently verified commit/tree/version, manifest and file inventory pins, exact PR/main CI evidence, SHA-256 checksums and an offline verification guide. External #84 freeze record binds the final commit without a circular self-hash. This document does not authorize running any production command. No old pinned helper may be used blindly with the new release.

For later separately authorized LIVE stages only: use the existing Native operator observe, plan, prepare-update, reserve-update and audit-update contracts and existing independent protected Control transition, explicit repin and switch. Observe current state without mutating it; compare against the known installed baseline and preserve original evidence. Bind an exact private plan to the current observations, fixed registry, adopted register provenance and baseline report/run/register digests. Require independent existing Control/Release identities and explicit exact approval; no key generation, credential issuance or automatic policy migration. Preparation, reserve, transition, switch and audit must use exact candidate source/manifest, plan and signed approval digests and existing verification gates; stop on any divergence or expiration. The proposed future operation is at most one independently authorized update and one independently authorized integrated audit, no automatic retry, rollback, deployment or additional Session D collection. No approvals are issued, consumed or renewed here.

Signed capacity v3: maximum 512 calls, 360 s overall, at most 13 active targets; LXC 32/QEMU 20 per target, inventory reserved four calls/32 s, minimum 24 s target allocation and two calls/16 s target reserve. Time formula min(360,max(120,32+48*n)); per call 8 s, existing output limits unchanged. Receipt v3 binds exact source, run, approved registry/capacity, required operations, calls and guard/coverage outcomes, allowlisted QGA OS identity and verified direct evidence. No successful settlement for contradictory identity, partial projection, missing required evidence, uncertain/stopped execution, or failed inventory recheck. Preserve partial evidence privately. Historical v1/v2 remain readable, not authority for new successful audits. HAOS detailed observation, PBS remote TLS/ACL/restore and actual runtime compatibility require live evidence; local PBS relation is not proof of remote identity. No claim of production readiness or final P0 completion.

OFF-05 and OFF-06 require fresh exact versioned PR and merged-main gates. Before those gates pass this is only a candidate packet specification. The delivered packet is verification/review-only even after source freeze; separate explicit operational authorization remains necessary. Issue #84 remains open.
