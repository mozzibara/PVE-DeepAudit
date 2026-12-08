> 2026-12-08 — UC STEP 02-A development candidate: PR #157 merged f79de1177bc085a9b3a4cc4d067968e12e7134b0 (8/8 PR workflows, 12/12 jobs; exact main tree same, 10/10 workflows completed successful at observation). New independent local raw runner and 19 isolated synthetic tests, fixed baseline AST index tool; no CLI activation, actual PVE access, production release, signing or deployment. See [STEP 02 design](governance/UNIVERSAL_LOCAL_STEP02_DESIGN.md). Full semantic review and STEP 02-B remain open. New candidate exact CI pending. Installed v0.5.51 and prior evidence/ledgers unchanged.

# 2026-12-08 — Universal Local audit direction (operator-approved)

**Current governing policy:** [UC-2026-12-08](governance/UNIVERSAL_LOCAL_CHARTER_2026-12-08.md) and [migration register](governance/UNIVERSAL_LOCAL_MIGRATION_2026-12-08.md). Host-native root, fixed read-only probes, one operator launch, immediate private raw persistence, separate Safe Bundle; service-specific authentication/commands deferred. This supersedes conflicting historical active scope/approval/privacy gates ONLY for the future local mode. Existing legacy contracts, installed v0.5.51, consumed records, prior evidence, read-only/no mutation, source integrity and CI remain preserved. Source/design work permitted; actual PVE audit/deploy/sign/credential changes not authorized. Automatic deployment DISABLED, production HOLD. STEP 00 scope approved; STEP 01 file inventory/disposition complete, semantic review incomplete. No implementation or live acceptance claimed. The remainder of this file is historical and must not override UC for new local mode.

---

# PVE DeepAudit — 현재 개발 상태 및 후속 작업 추적

> 2026-12-07 — v0.5.51 narrow identifier correction, operator-authorized ACCEPT_OBSERVED_GAP (Charter §§2(3),3,5). Actual v0.5.50 DIRECT_ADMIN audit returned 2; reservation/Claim consumed, 185 parseable stored Evidence rows, guest-import metadata present, final report and technical directory absent. Exact actual exception and admin calls UNKNOWN. Offline RED: two projection regressions reproduced; GREEN: four targeted tests passed against verified Kit source copy. Only private report systemd exact static names and bounded Debian architecture-qualified package identities are corrected; generic label/secret rules, transport, privileges, signed policy, receipts, ledger and existing tests retained. Mixed synthetic report roundtrip/privacy regression extended. Exact candidate full/Native CI and both Kits, then expected-head main gates required before freeze. Installed v0.5.50 remains unchanged, no signing/reservation/replay/deploy or actual audit authorized. #84 OPEN; production HOLD. No other feature development.

> 2026-12-07 — v0.5.50 source candidate, two-change operator authorization only. v0.5.49 installed/recovered; actual integrated audit STOPPED with verified partial report, existing reservation/Claim consumed and preserved. Standalone fixed LXC kernel command subsequently returned zero; exact historical cause UNKNOWN. DIRECT_ADMIN default (optional SANDBOXED) and proven-safe per-target failure continuation are the only candidate changes. Local targeted RED/GREEN and optional-Sandbox regression exercised; exact PR/main CI and independent Kits still required. No new operational approval, signing, deployment, replay or actual audit. Preserve historical evidence and stop further feature work. LIVE remains 0/9.


> 2026-12-06 — v0.5.49 source-freeze candidate, PR #154. OFF-01–03 independently verified at exact predecessor `4fef0b626d328ab4cfdd6229de1a4a816e3a64e9`: 8/8 workflows, 12/12 jobs, 2149 full and 2063 Native tests on each Python 3.11/3.13; both 132-file Kits verified against Git tree. No new runtime changes in this version/documentation commit. OFF-04 review-only packet contract ready; OFF-05 exact candidate CI/Kits and OFF-06 expected-head merge/main CI/Kits plus packet delivery remain gates. Exact final freeze evidence is recorded externally in [issue #84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) to avoid changing the attested commit. This file is a pre-freeze snapshot, not proof of final freeze. Operator-reported installed v0.5.48 and stopped consumed audit remain unchanged (#7435143152); prior historical entries below are retained, not current installation claims. No production approval, installation, signing, replay or live collection. Stop speculative offline development after successful freeze; LIVE gates remain separate. See [exit contract](governance/ADMIN_OFFLINE_EXIT_CONTRACT_2026-12-06.md) and [Session C/D](governance/ADMIN_READONLY_SESSION_CD.md).

> 2026-12-05 — v0.5.48 candidate: operator approved conditional merge and source/nonproduction freeze. Predecessor 79bc7868 CI 8/8, jobs 12/12, full 2093 and Native 2007 tests on both Python versions, independent 132-file Kits. New exact PR and main gates must pass; no operational approval or installed version change. See [SESSION C/D contract](governance/ADMIN_READONLY_SESSION_CD.md) and #84. B-FINAL closed, live acceptance remains pending.


> 2026-12-05 — PBS local target association: bounded generic source, signed registry, private HMAC links, drift/ambiguity rejection, source binding and mixed-report acceptance tests added; see [SESSION C/D contract](governance/ADMIN_READONLY_SESSION_CD.md). Exact-head CI/Kit pending. Local correlation is not remote TLS/ACL/restore or independent identity. No repeat B-FINAL, no host operations or new approval. AC-08 BLOCKED.


> 2026-12-05 — AC-02/06 settlement correction: verified partial reports are retained but stopped/uncertain/drifted admin collection cannot settle as an integrated audit success. Exact predecessor CI and both 132-file Kits verified; new candidate requires fresh exact CI and both Kits. See [SESSION C/D contract](governance/ADMIN_READONLY_SESSION_CD.md). No new PVE commands, approval, or deployment. AC-08 BLOCKED.


> 2026-12-05 — SESSION B-FINAL CLOSED_WITH_LIMITATIONS: operator safe observation recorded in [ADMIN_READONLY_SESSION_CD](governance/ADMIN_READONLY_SESSION_CD.md). Uploaded exact script independently verified, 29/29 isolated tests PASS; no repeat, no new host access or approval consumption. PBS local relationship corroborated historically; Docker/HAOS blocked as documented. AC-05/06 candidate adds final installed-version recheck and receipt binding, full CI pending. PR #153 remains draft; v0.5.47 unchanged, AC-08 BLOCKED, no executable Session C packet until exact newer source/Kit freeze.


> 2026-12-04 PR #153 update: bounded PBS local CLI, HAOS QGA OS metadata, installed Python package projection, private receipt integration, exact baseline crosscheck and consolidated review-only acceptance packet are implemented on the draft branch. See [ADMIN_READONLY_SESSION_CD](governance/ADMIN_READONLY_SESSION_CD.md). Actual PVE acceptance and AC-08 release freeze remain blocked; do not repeat A/B or deploy this candidate. Existing installed v0.5.47 remains unchanged.

## 2026-12-04 — RO-01 merged; RO bounded projection/rehearsal increment

#152 merged 6eb883a17d271ecfc532905f41ab77ae2e4235bc, exact main 10/10 workflows and 14/14 jobs successful, Ubuntu/Windows 130-file Kits independently verified (manifest 335beb203071a4530f39c42b96bf0fcec5ae96489c4f9f3043d290b2f635aa58). Installed historical v0.5.47 unchanged. #153 is bounded data projection and synthetic LXC route rehearsal only, no production wiring or authentication/TLS/restore claim. RED 8052b20343f8284c8b27ae2fff993088d2f5e0f3; new module count/classification corrected, shared Linux parsers preserve existing nonroot boundary. Read [SESSION C/D gate and remaining RO scope](governance/ADMIN_READONLY_SESSION_CD.md). Exact final PR CI and Kit required. No new update/audit/provisioning approval. #84 OPEN.


## 2026-12-04 — RO-01 policy candidate / SESSION B targeted review

Existing exact v0.5.47 main freeze and SL-04 baseline update/audit evidence retained in #84. Operator targeted review returned partial projection without uncertain execution. FreeBSD package epoch gap recovered in standalone review, process-label gap remains; PBS installed/candidate semantics distinct. [RO contract](governance/ADMIN_READONLY_COLLECTION_2026-12-04.md) records scoped authorization and pending RO-02–12 source integration/acceptance. No host-specific evidence published, no new actual update, full audit, authentication, TLS/ACL or restore proof. Exact PR and main CI/Kit required. #84 OPEN.


## 2026-12-04 — 감사 중심 범위 재분류 및 종료 기준 확정

[Scope Lock](governance/AUDIT_SCOPE_LOCK_2026-12-04.md)이 현재 개발 우선순위 정본이다. 핵심 감사 소스의 이전 수락과 v0.5.46 freeze를 보존하며, 실제 보고서 완성에 기여하지 않는 신규 운영 제어 계층 확대를 보류/폐기한다. 기존 main fc07c97f1b634a78c83d4eba0cdda5aceb3123b4: 8 push workflows PASS after reruns, two Worker downstream CI observations failed on missing step metadata; exact main acceptance remains blocked. #150 draft 3237c073460ff136e0ef2a6c6abcbb84e5ee45fb: 8/8 workflows, 12/12 jobs and 130-file Kit evidence in [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7398316079). No production change or merge of #150 by this scope update. Active SL-01–03 minimal acceptance then separate authorization for SL-04–07 real reports. Migration engine DEFERRED, additional Worker expansion DEFERRED, recursive recovery RETIRED. 44 historical F/AI/service and 70 upstream open IDs classified individually in Scope Lock; status and evidence unchanged. v0.5.45 reported installed, v0.5.46 historical freeze, v0.5.47 NOT_FROZEN. #84 OPEN. No install, live acceptance or automatic deployment authority. Below entries are historical.

## 2026-12-04 — PR #149 strict transport and inventory candidate

#148 exact main 20092966d35b35f7b9911838d8d849564d43d8fc, all 10 workflows successful. #149 implements receiver-initiated pinned read-only keyless SFTP, strict double fixed host guest/storage list revalidation and explicit replacement review, not independent incarnation proof or migration apply. See [scope and gates](governance/UNIVERSAL_OFFLINE_WORKFLOW.md). Prior signed marker-only recovery and dual-signed migration review preserved. Remaining pre-publication recovery and populated policy/source/trust migration apply remain open. No final freeze, live provisioning or automatic deployment authorization. Recheck exact CI and artifact evidence before any promotion.

## 2026-12-04 — PR #148 recovery and transition candidate

#147 exact main d28956fd4e6c6326a1ae6a5353dce546f9eb742b fully verified: 10/10 workflows, 14/14 jobs; [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7396544658). #148 adds bounded independently signed post-publication marker recovery, dual-signed migration review (not migration apply), explicit stale reconciliation, exact private local Kit transfer. See [scope and remaining gates](governance/UNIVERSAL_OFFLINE_WORKFLOW.md). Prior #147 separately signed runtime publication is implemented and verified in disposable fixtures only. No actual PVE/guest/PBS access or changes, no operational keys, installation authorization, automatic deployment or full UVE closure. Recheck exact PR/main CI and independent artifacts; source baseline not finally frozen until required gates complete.

## 2026-12-04 — UVE signed desired-policy authority (PR #147 candidate)

#146 exact main 737c9a7aa95a770b4f31fa77eaf18a59f8c61c3f 10/10 workflows, 14/14 jobs, both 121-file Native Kits independently verified. [#84 evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7395035403). PR #147 adds independent signed desired-policy state and credential preparation checks, not runtime activation. See [contract and remaining limitations](governance/UNIVERSAL_OFFLINE_WORKFLOW.md). Actual installation v0.5.45 historical, v0.5.46 frozen, v0.5.47 source candidate. #84 OPEN; no production key use, enrollment, service or ACL changes, installation or automatic deployment. Query exact PR/main CI and artifact evidence before claiming acceptance.

## 2026-12-03 — UVE-03–13 offline lifecycle source increment (PR #144 candidate)

Previous #143 merged fc9187c0db58ca6cfaafd6170886c1101a8e93f1; exact-main 10/10 workflows, 14/14 jobs [#84 evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7375482573). UVE-01/02 SOURCE_READY/SYNTHETIC_VERIFIED. PR #144 implements bounded offline review/planning portion of UVE-03–13: [workflow and limitations](governance/UNIVERSAL_OFFLINE_WORKFLOW.md). RED test-only 8d13305b26e839d1d3a90c4f9ee1d26a0f6e8d15 / Native Worker-free 47096725923: 11 errors (missing module); two earlier test syntax errors corrected. Candidate 268cc0b7bae70ccc00226c7172aaee4d16a6bebe exposed semantic registry drift (PBS config parser in report producer); fixed by retaining shared pure parser in configuration layer, not weakening registry. Candidate 2f9888683ffc2be4c1dab759a708cd63982c2fbd Native Kit CI 47097507494: actual nonroot offline CLI on two synthetic environment profiles, exact checkout/kit, rendered units, replay denial and rebuilt state PASS; Windows existing preflight stub PASS. Native Worker-free 47097507573 PASS. All UVE-03–13 partial, no installed-state authority, live discovery/provisioning, key/account/ACL changes, signed guest deployment, actual transport/recovery. Existing Native gates mandatory. v0.5.47 development candidate retained, prior v0.5.46 frozen evidence and installed v0.5.45 unchanged. #84 OPEN. Recheck final exact-head and main before accepting this source increment. Next close independently reviewed operator-local provisioning and authoritative state/evidence interfaces under separate approval; no runtime mutation from AI.

## 2026-12-03 — UVE 범용화 개발 시작 (PR #143 candidate)

운영자 승인 [범용화 계약](governance/UNIVERSAL_OPERATOR_CONTRACT.md): UVE-01~19. 기준 main v0.5.46 c945ae33b99a24c427124d43fce69b4977ee781f; [#84 동결 증거](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7371063036). v0.5.45 실제 설치 보존, review1/2 증거 보존, 등록/업데이트 보류. 실제 PVE 관측은 12 guests, 9 running, 0 registered, one PVE PBS storage configured and no audit profile; no real guest/PBS authentication. RED a3556e4e28b3a42ad8b96e4e18bc2361eb0878bc CI 47085643768 Python 3.11 1999 tests / errors=16 (subtest errors, valid package labels and no-applicable-target plan; new parser absent). Candidate a1613625781cca7c4a39fc3e4b35742dd4bd1488 implements narrow structured package-name exception in private docs and bounded PVE PBS count/applicability with legacy conservative semantics. Candidate version 0.5.47. UVE-01/02 require final exact-head and exact-main CI evidence; UVE-03–19 designs only, OPEN. Actual operator changes not authorized. #84 OPEN, automatic deployment disabled. Do not use the previously generated v0.5.46 one-time wrapper to update now.

## 2026-12-03 — GAP-06–08 complete; final required predevelopment review (#142 candidate)

- #140 merged `ffb4ab0a3eb619671048fd90cf0a5c8d5fe53bd4`: 10/10 exact-main workflows PASS (47051952642, 47051952587, 47051952654, 47051952602, 47051952608, 47051952626, 47051952633, 47051952631, 47052061615, 47052061451). Ubuntu Native kit 15693860505 independently checked, 115/115 files; manifest `36879106f09fe02737241f2cd10526a083f202c3a405facce3df4ce3eb985e01`.
- GAP-06–08 ACCEPT_PREDEVELOP: #141 RED `f623e8f15aca8a8e9e62d0700190c2cc43bfde41` (47053867008); final PR head `588be14a8350a2b236d71791bce42e956a8ed036` 8/8 workflows, 12/12 jobs PASS. Merged `e909593586e8d26128afd428b2d0ddc0ae77ed54`: 10/10 exact-main PASS (47055819956, 47055819949, 47055819926, 47055820062, 47055819953, 47055819972, 47055819963, 47055819933, 47055946621, 47055946512). Existing primitives reused; new Native enrollment CLI performs observation, private exact scope/intent, safe summary, offline signing with existing keys, exclusive update reservation, and one-use post-switch audit. No automatic provisioning, control repin, switch, rollback, or retry. Actual non-production distinct signer, exact plan, and transient audit tests PASS; prior installation observation in this fixture is synthetic. Follow NATIVE_INSTALL_KIT.md §6, not first-install instructions.
- #142 RED `86f25408ab8aea979bc9ce1f86615c6131a07e2d` CI 47056083300: 4 reproduced errors/failures (Compose replicas, OS and multiarch, 1200 directory entries read despite 100 cap, RPM epoch). Candidate `8de65f15f1623d82109cbb20734b4292c9c77998` fixes logical Compose service + instances, bounded explicit-root/venv/Conda directory reads (cap+1, partial), fixed OS metadata allowlist and uname fields, exact nonroot RPM query epoch, private OS architecture/version rows, unresolved multiarch graph rather than false dependency/advisory attribution, authenticated guest receipt references. Existing graph completeness stays false. Python 3.11/3.13 1992 each PASS (47056780714), Native Worker-free 47056780653 and actual Native runtime 47056780722 PASS. Candidate kit 15693624851 independently checked 116/116 files, manifest `6f7f52a8544199dc5b79588fdfffea656480d6dc66ec86356a444bf518f07bb0`. Final exact head and merged-main gates still must be independently checked; do not treat candidate kit as release.
- Scope lock: GAP-09/10/13/19 and bounded discovery accepted for reproduced required contracts; GAP-11 graph identity correctness improved, direct/constraint/actual usage not asserted. GAP-12, 14–18 require actual independently verified operating evidence; existing advisory input engine remains offline, no fabricated official advisory, CVE, reachability, or restore evidence. GAP-20–22 DEFER_UNPROVEN. No new special runtime/service adapters without observations.
- Single next reviewed update from previously operator-verified installed v0.5.45. Source version remains v0.5.46; use exact final approved commit/tree/manifest/kit and existing independent signer keys. Host and authorized guest collector must match exact released source/version, with guest enrollment separately approved. Review-only artifact is not signed/installed. Complete exact-main CI and independent artifact verification before operator signing; real PVE/VM/LXC/PBS access, local credentials, service activation, private policy, and acceptance remain EVIDENCE_DEPENDENT. #84 OPEN, P0-G RETIRED, automatic deployment disabled. No production operation or key creation performed.

## 2026-12-03 — Guest Native GAP-01–04 integration (PR #140 candidate)

- GAP-05 PR #139 exact head `c826cb0468cbec5498f92eb2f3d62254c70c92d5`: 8/8 workflows, 12/12 jobs PASS; merged `e29830c2d1df6fb62f52f20d4dc73a8a9a9a33b6` 10/10 exact-main workflows PASS. Ubuntu review kit artifact 15690779570: actual outer/inner ZIP, manifest and 115/115 files (size, SHA-256, Git blob) independently verified; manifest `034d36c4867ac7a151e9303edf1f0e0141c5af4ab12e8a4686ce4526df8aa3f3`. Actual PBS version, TLS, ACL and live metadata acceptance remain EVIDENCE_DEPENDENT.
- GAP-01–04 ACCEPT_PREDEVELOP, #140. RED `d92e53e24166568e189929fdbd0cb448b0db7827` CI 47049737081 reproduced missing fixed policy and outcome API. Initial GREEN candidate `b3b3216098e9457631493db23bc3b7e9736bc118` passed Python and Worker-free but actual Native runtime failed scoped receipt verification: discovered rows no longer equal attempted count. Fix `de41faea125726f0caf02bd9838bcec0968c0314`, actual Native runtime CI 47050327356 PASS (actual root-owned policy forwarded via nonroot mTLS, signed child, full/scoped, PBS and safe result). Legacy receipt verification retained.
- `ff14004a05ad6db436506ae4d0a0391b15a25499`: 8/8 workflows PASS, Python 3.11/3.13 1975 tests each PASS, actual 14 discovered/12 attempted/9 verified synthetic complete Native scan with projected receipt, technical digest, Safe Bundle and tamper denial; concurrent 12 challenges issued/12 consumed/12 duplicate attempts rejected. Real transport exercised separately on disposable loopback with a synthetic guest, not 12 live devices.
- GAP-02 additional RED `0b562ec501195224a553c6005c9613ed951320d9` CI 47050925549: structurally valid >10000 combined package rows accepted despite downstream cap; 12 × 4000 package reports exceeded writer/reader capacity. Actual local original system.json 33,026,182 bytes (12 × 595,670-byte envelopes, independent baseline fixture). Fix `44d1a4bef0fbc91a1197dcc0ebb09a8b429475d5`: both Python versions 1978 tests PASS (47051070280), including 48,000 total package records preserved in individual documents and indexed system overview; persistence AST 91 modules, 125/125 sites, 0 unclassified/stale. Native Worker-free and actual Native runtime PASS. Existing 10,000 aggregate package analysis limit now enforced in collector and importer; source rows clipped only with explicit partial status. Technical write preflight uses 20 MB per file, 126 MB component total (reserves 2 MB receipt within 128 MB verification cap); old embedded format retained if it fits, compact JSON then indexed guest/service detail fallback, exact references verified. Oversize beyond supported bounds fails closed, no claim all theoretical maximum envelopes can be represented.
- Final candidate extends explicit deadline/byte-cap tests, mixed guest metadata over actual loopback mTLS and document-index negative test. Verify final exact PR head and postmerge main independently. No host operations, production keys, deployment or version bump. Installed v0.5.45 remains prior operator-verified; P0-G RETIRED; #84 OPEN. GAP-06–08, reproducible required P1 items, actual guest/PBS enrollment/access and final integration acceptance remain open. Use existing signer keys and one later reviewed update; no real deployment from CI.

## 2026-12-03 — Guest/PBS Native integration continuation (PR #138 merged; #139 candidate at time of writing)

- Exact v0.5.46 starting baseline `52b51123e90f2e9fdb149a138c6fbd1524efce78`: 10/10 main workflows PASS. Both review-only Native kit artifacts (15688693583 / 15690156114) downloaded; outer/inner ZIP and manifest SHA-256 checked; 115/115 size, SHA-256 and Git blob checks for each. Shared manifest `5da40c6d3f1efdfeaaaff64389012397bdfaf308b0efc98f28bc509dcac8551a`.
- GAP-02 ACCEPT_PREDEVELOP: PR #138 RED `f95c5547a4c0c98ae35a6770903e099af336c6d3` (CI run 47046219231; actual 150000-byte synthetic subprocess stdout truncated); exact GREEN `12a7bc4a3c130b0738369a5f7736737f549abe78` 8/8 workflows, 12/12 jobs PASS. Merged `2e24d11979518d8f3c618673287d0319da7a5b22` 10/10 exact-main workflow PASS; tree `3af82e6e161d93204126af2b94c043b7cef213c5`. Existing exact nonroot guest command set now gets independent 4 MB stdout ceiling; unchanged default host, broker, stderr, persistence limits and existing v0.5.46 special host probes. Local synthetic 4000-package capture → parser → HMAC seal/verify → private technical report passed (657442-byte envelope). Full maximum mixed-source envelope, TLS batch/manifest/Safe Bundle acceptance remains open; no live guest proof.
- GAP-05 ACCEPT_PREDEVELOP: PR #139 RED `12cabdfcc8214de7c2250781f911bc14c6233c4d`; candidate fixes explicit v2 operator policy, 1–8 distinct metadata selectors, strict namespace children bool, existing v1 and GET allowlist retained, full/scoped forwarding, caller overrides denied. Local profile/propagation/denial tests PASS. Initial candidate AST audit failed 126 vs reviewed 125 due new dynamic getattr; replaced with static named selectors (no audit baseline relaxation). Exact-head full CI and merged main must be queried independently; this is not a source-acceptance assertion.
- Actual installed version remains previously operator-verified v0.5.45. New release number not assigned; no actual PVE/guest/PBS connection, deployment, keys, ACL, service, backup, restore or model operations. Keep #84 OPEN and automatic deployment disabled. Source milestones and real operating evidence remain distinct.

Active work: GAP-01 fixed root-controlled guest collection scope; GAP-03 per-guest failure/untested states; GAP-04 bounded fair scheduling; GAP-06–08 integrated read-only preflight, enrollment/trust planning and exact approval ledger; GAP-02 combined-size acceptance; GAP-05 live/version/ACL validation and integrated acceptance. P1/GAP-09–19 only reproducible charter-critical gaps, P2/GAP-20–22 defer until real observation. Use existing signed v0.5.45, existing operator signing keys and separate guest/PBS trust; one reviewed next release/update instead of repeated installs. See [Issue #84 evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7369372007). Do not reinterpret old NOT_INSTALLED snapshots as current.

## 2026-12-02/03 — R-01~06 Native preinstall closure (PR #134 candidate)

PR #133 exact head `a985d34095369c61d7a7617dcc8100bb98c64515` 14/14 PASS, merged main `f3a11d406f3744d97cacd3b6318ca5cc5729a305` 10/10 main CI PASS; [#84 evidence](https://github.com/mozzibara/PVE-DeepAudit/issues/84#issuecomment-7345116782). User supplied a matching local Windows ZIP SHA-256 and VERIFIED_REVIEW_ONLY JSON for that exact commit, 111 files. That historical verification is not transferable to PR #134 or later kits.

R-01 fixed operator PBS profile connected to signed full and scoped child; authenticated disposable HTTPS GET fixture PASS. R-02 fresh mTLS scoped guest recollection and bound minimized receipt, separate from full private technical report; actual second challenge PASS. R-03 single Windows preflight wrapper and bounded Native PVE metadata checks; initial Windows JSON newline RED [#46899048988](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46899048988), corrected with strict field validation and Python JSON interchange test. R-04 independent two-key offline preparation, pinned signed kit package, protected first install, exact resume and one-use first audit. Actual Linux disposable fixture [#46899049065](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46899049065) PASS (actual offline distinct signatures, non-PVE denial, protected root install, transient first audit and replay denial). The initial hosted /opt metadata rejection was corrected only in CI fixture; actual host unsafe parents block, no automatic changes. R-05/06 require all 14 exact-head CI and all 10 exact-main workflow runs green, exact merged tree match, Windows/Linux matching manifest and new artifact pins; final evidence recorded in [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84), no source completion by document assertion alone.

See [R-01~06 contract](governance/NATIVE_FINAL_GATES.md) and [Native Install Kit operator workflow](governance/NATIVE_INSTALL_KIT.md). No actual miniPC changes, no production keys, no new root diagnostic command authority, no model calls, no automatic deployment. N-10~12, operator trust and real PBS/guest/SSH configuration remain EVIDENCE_DEPENDENT. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; MINIPC_INSTALLED=FALSE; LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE; AUTOMATIC_DEPLOYMENT_ENABLED=FALSE. #84 stays OPEN; P0-G RETIRED.

## 2026-12-02 — Native execution and pre-install closure candidate (PR #131–132, latest)

PR #131 final head `7278ba10a29b81751bbbee8dc376739293fe7fe3` 10/10 CI PASS, merged main `c6df453726d81449ade393cec2e2fb4eabdfa521` and all 8/8 main-branch workflow runs PASS. Native full scan, mTLS guest join, strict technical digest, signed root child, nonroot Unix relay and one-use session verified in actual disposable Linux. PR #132 adds distinct targeted family execution, signed control replacement/retirement/restore, separate Native regression matrix within existing Tests identity and exact-head keyless Native Install Kit Windows/Linux artifact workflow. Evidence: RED [#46844581789](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46844581789); targeted actual Linux [#46845026201](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845026201); control lifecycle RED [#46845414966](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845414966) and GREEN [#46845659219](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845659219); kit Windows/Linux [#46845026076](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845026076). Cancellation RED [#46845899820](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46845899820) fixture source inaccessible under ProtectHome, corrected to installed signed fixture path without loosening sandbox. Exact final head/main and kit artifact evidence must be rechecked in [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84). No previous Legacy security test or permission gate removed.

| Gate | Current source candidate / acceptance boundary |
|---|---|
| N-01/02 | Architecture/Native dependency partition accepted; Legacy optional and preserved |
| N-03/04 | Integrated signed full scan and fixture guest mTLS accepted in nonproduction; real PVE command/device/guest identity and permissions remain evidence-dependent |
| N-05 | Independent control replace/retire/restore and interruption recovery actual fixture PASS; actual operator trust and power-loss durability not verified |
| N-06 | Eight bounded family routes, separate exact family reports, one-use approval, semantic no-progress, fixed nonroot relay and disconnect cancellation source; exact final cancellation acceptance pending. PBS without independently provisioned policy unavailable; no implicit guest execution or Docker privilege expansion. Actual OpenSSH connection/systemd socket unit install not yet verified; STOP only between calls, disconnect or unsolicited input cancels own child, systemd terminates descendants. |
| N-07 | Actual nonproduction integrated acceptance candidate, final exact-head/main results in #84. No live PVE claims. |
| N-08 | Separate Native runtime and kit workflows; Native Worker-free Python 3.11/3.13 job matrix separated under existing Tests workflow identity; full Legacy and other existing CI preserved. Exact final CI gate pending. |
| N-09 | Keyless Native Install Kit generation and Windows/Linux review verification implemented; PR artifacts review only. Exact merged main artifact and independent manifest pins required before handoff. No INSTALL/APPLY command. |
| N-10~12 | Actual operator read-only preflight, independent trust provisioning, separately approved first installation and live technical audit remain unexecuted. |

Source limitations: full PVE scan and scoped family results are distinct. Targeted guests are host-side PVE observations, not fresh guest-local package inventory. No approved live PBS endpoint or token is configured. No automatic root approval/update, arbitrary root command, actual model call or host/guest/PBS mutation. Do not use Legacy Operator Kit v2 as a Native installer. Review [Native Install Kit](governance/NATIVE_INSTALL_KIT.md) and [runtime contract](governance/NATIVE_RUNTIME_CONTRACT_V1.md).

All source-complete/nonproduction-complete/final-kit flags remain pending until exact final evidence; OPERATOR_TRUST_VERIFIED=FALSE; LIVE_PVE_PREFLIGHT_VERIFIED=FALSE; PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; MINIPC_INSTALLED=FALSE; LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE; AUTOMATIC_DEPLOYMENT_ENABLED=FALSE; P0-G RETIRED. #84 remains OPEN.

## 2026-12-02 — N-03~06 통합 개발 PR #128~130 (최신 기준)

PR #128 main `4feb113fefda3f1f783e46b2884f284a56cb59dc`, exact reviewed tree `416ae0095214fac1801cec4acc622ab080c7d041`, 8/8 exact-head push/PR and 10/10 exact-main workflow runs PASS. PR #129 head `d2185cb9d679a66e52c9e54ca7169006be98a759` 10/10 push/PR PASS, main `7fcb478f4d2fabefc3777bae469fdd26e7493c6e`, tree `20fbf7ebeea667d0a3c6715fcff8b1df78adf4ff` identical, 12/12 exact-main workflow runs PASS at observation. [Tests #46837268877](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837268877): Python 3.11/3.13 each 1,930 full / 1,844 Worker-free Native, 90 modules, 115 persistence sites, 0 unclassified/0 stale. [Actual Native OS #46837268762](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837268762) and [main #46837809794](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837809794) PASS. [Actual remote main #46837956735](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46837956735) PASS. RED /run write escape corrected by explicit ReadOnlyPaths=/run and mount-syscall filter; TLS actual certificate generation relocated to Native OS CI rather than expanding the legacy Worker rootfs. No old safety tests removed.

| 단계 | 수락 범위 및 남은 차단 조건 |
|---|---|
| N-01/02 | Native architecture and Worker-free test/runtime source partition accepted |
| N-03 | PARTIAL: hardlink/same-report snapshot checks, protected durable challenge/consume ledger, expiry and guest/run binding; actual mTLS with disposable fixture credentials, signed synthetic inventory and wrong pin/replay denial. Fixed operator endpoint policy, actual nonroot guest service and scan connection remain incomplete. Ledger restore/reset/physical power-loss trust remains evidence-dependent. |
| N-04/05 | PARTIAL: independent signed control initial stage, atomic Native first-stage recovery, exact signed release update/rollback/deactivation, real concurrent lock denial; actual disposable systemd cgroup 2 GiB/128 tasks/200% CPU, NoNewPrivileges, PrivateTmp, read-only write denial, detached descendant termination. Fixture executor/keys only; independent control update/removal, real full executor and PVE compatibility remain incomplete. |
| N-06 | PARTIAL: actual SO_PEERCRED connected socket frame, bounded state machine, safe semantic no-progress (not evidence of remediation), exact merged PR/tree/current-main/workflow verification. PR #130 adds external-only fixed public HTTPS GET adapter and tests; acceptance requires exact PR/main CI, recorded in #84. No credentials, no arbitrary URL/method, no deployment authority. Actual listener/ForceCommand, principal/job ledger, durable budgets, cancellation and registered family-to-Native-executor connection remain incomplete. |
| N-07/08/09 | Native-only actual OS CI introduced; full integrated acceptance, final CI/artifact partition and Native Install Kit incomplete. |
| N-10/11/12 | Operator trust/live PVE required, not executed. |

Next source work: approved endpoint profile and guest/host connection with per-run receipt; independent control lifecycle and full signed executor; actual fixed Gateway/Controller job and family orchestration; N-07/08 full integration; N-09 kit only after source acceptance. Do not close #84 or start the operator sessions yet. Preserve Legacy CI and all diagnostic/privacy tests. PR #130 uses public repository read only; a private repository adapter or live external workstation invocation is not claimed verified. See [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) for exact later evidence.

`NATIVE_SOURCE_IMPLEMENTATION_COMPLETE=FALSE`; `NATIVE_NON_PRODUCTION_ACCEPTANCE_COMPLETE=FALSE`; `NATIVE_INSTALL_KIT_CREATED=FALSE`; `NATIVE_INSTALL_KIT_VERIFIED=FALSE`; `OPERATOR_TRUST_VERIFIED=FALSE`; `LIVE_PVE_PREFLIGHT_VERIFIED=FALSE`; `PREDEPLOY_P0_COMPLETE=FALSE`; `INSTALLATION_AUTHORIZED=FALSE`; `MINIPC_INSTALLED=FALSE`; `LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE`; `AUTOMATIC_DEPLOYMENT_ENABLED=FALSE`; P0-G RETIRED. Actual model calls: zero. No production host/guest/PBS changes.

## 2026-12-02 — PR #126 Native 무결성 독립 재감사 (최신 상태)

Native Root 정책과 N-01~12 로드맵이 우선한다. 아래 과거 Worker Kit/Worker 설치 인수 문구는 Legacy 이력이며 현재 기본 Native 설치 승인이나 완료 증거가 아니다.

PR #125 main `6b6f3902c8fbfbad74d3140c33c74357b64254f4`의 실제 postmerge 7/7 성공 확인. [PR #126](https://github.com/mozzibara/PVE-DeepAudit/pull/126)에서 기술 보고서 coverage 삭제 우회, 동적 오류 필드 노출, NativeSession의 일반 Portable 보고서 수락을 RED로 재현하고 수정. 첫 GREEN에서 Legacy P0-5/6 회귀 5건 발견 후 보완; 시험 삭제 없음. 최종 PR Head `00722997a41e2c61a1503d745f50f112be3da43c`, [CI #46833910686](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46833910686): Python 3.11/3.13 각각 1,922 full PASS / 1,836 Worker-free Native PASS, 90 modules / 0 ops import / 103 persistence sites / 0 unclassified / 0 stale. 5/5 PR workflows SUCCESS. 병합 main `ba3b12b69c48248d591130414641b4685ff43362`, exact reviewed tree `04c837814229306cfd4c5b15d8cad35dc3ec9f06`. [Postmerge Tests #46834208871](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46834208871) SUCCESS; 나머지 실행의 최종 결과는 [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) 및 exact SHA API에서 재확인한다. Native scan 및 NativeSession은 require_native=True; Legacy portable 검증은 기술 문서 자체를 인증하지 않는다. 외부 신뢰 없이 동시 변조 방지/TOCTOU 전역 해결을 주장하지 않는다.

| 단계 | 상태 및 남은 개발 |
|---|---|
| N-01/02 | 기존 아키텍처 및 Worker 없는 실행/시험 분리 완료 |
| N-03 | 부분 수락: 보고서 검증 강화. 지속 challenge/replay ledger, 인증된 VM/LXC 전송, 실제 신원 바인딩 미완료 |
| N-04/05 | 부분 수락: control 최초 설치/갱신 inventory, 부분 실패 복구, 실제 Native service/cgroup/잠금/롤백 실증 미완료 |
| N-06 | 프로토콜/모의시험 부분 수락: 실제 UID/principal gateway, job/예산/replay/취소, family collector, safe semantic no-progress 및 실제 CI 증거 adapter 미완료 |
| N-07/08/09 | Native 비운영 인수, CI/artifact 분리, 최종 Native Install Kit 미완료 |
| N-10/11/12 | 실제 PVE 및 운영자 승인 필요; 미실행 |

다음 개발: N-03 인증된 challenge/transport와 보고서 descriptor/TOCTOU 검증 → N-04/05 lifecycle 및 disposable OS 안전 시험 → N-06 고정 Gateway/Controller 및 semantic no-progress → N-07/08 → N-09. 소스 전체 전역 감사 완료로 판정하지 않는다. Legacy Worker CI는 계속 보존. 최종 Native Kit 생성 전 운영자 작업을 시작하지 않는다. 실제 환경 검증은 이후 두 세션(읽기 전용 사전점검/신뢰 준비, 별도 승인된 최초 설치 및 인수)으로 통합한다.

`NATIVE_SOURCE_IMPLEMENTATION_COMPLETE=FALSE`; `NATIVE_NON_PRODUCTION_ACCEPTANCE_COMPLETE=FALSE`; `NATIVE_INSTALL_KIT_CREATED=FALSE`; `NATIVE_INSTALL_KIT_VERIFIED=FALSE`; `OPERATOR_TRUST_VERIFIED=FALSE`; `LIVE_PVE_PREFLIGHT_VERIFIED=FALSE`; `PREDEPLOY_P0_COMPLETE=FALSE`; `INSTALLATION_AUTHORIZED=FALSE`; `MINIPC_INSTALLED=FALSE`; `LIVE_PVE_ACCEPTANCE_COMPLETE=FALSE`; `AUTOMATIC_DEPLOYMENT_ENABLED=FALSE`; P0-G RETIRED. 실제 모델 호출 없음.

## 2026-12-02 — Native Root 기본 아키텍처 전환 (운영자 명시 결정, 최우선)

기본 배포는 PVE 호스트의 운영자 승인·서명된 불변 릴리스에서 root로 읽기 전용 수집·결정론적 분석·증거 및 기술 보고서를 생성하는 Native Root 모드로 전환한다. 기존 P0-1~6 진단·개인정보·UNKNOWN·검증 계약과 자율 GitHub 소스 개발/CI/PR은 보존한다. P0-G는 폐기 유지. 외부 protected Worker, 5개 Worker 계정, 이중 Python Rootfs, Worker release/approval 서명 및 Attestor는 기본 설치의 선행조건이 아니다. 기존 코드는 선택적 고급 모드로 보존하되 신규 자동 배포 승인·활성화 없음. Native root 코드 변경은 운영자 별도 검토·정확한 SHA/서명·승인 및 복구 계획 필수; 기존 L0~L2 비특권 Worker 예외를 root에 확장하지 않는다. AI root shell, 임의 명령, host/guest/PBS 설정 변경, 자동 복구·수리 금지 유지. Codex CLI/OAuth/API 키는 PVE root에 설치하지 않는다. 외부 AI는 검증된 최소화 보고서와 고정 검사 ID만 사용한다. 실제 원격 연동·게스트 전송은 EVIDENCE_DEPENDENT. Native Install Kit는 아직 미제작, 기존 Operator Kit v2는 기본 경로에서 대체 예정이며 PVE에서 실행 금지. 이번 전환은 설계 및 첫 의존성 경계 구현; 기존 비운영 Worker PASS는 Native 인수 증거가 아니다. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; AUTOMATIC_DEPLOYMENT=DISABLED. 아래 과거 Worker 전제·요구사항은 Native 기본 경로에 적용되지 않는다. [새 아키텍처 및 로드맵](governance/NATIVE_ROOT_ARCHITECTURE.md).

## 2026-12-02 최종 사전 개발 인수 및 인계 기준 (최우선)

P0-G/#79는 폐기되었다. #80~83 CLOSED/COMPLETED; #84만 운영 환경 및 최초 설치 승인까지 추적한다. PR #120 main `be87c66445b83c9c6d47db0c08d1ae5a53499d77` (exact tree와 동일): [Windows/Linux Kit #46816942628](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816942628), [1,904 tests each #46816942643](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816942643), [실제 격리 전체 시험 #46816942757](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816942757), [actual remote CI + initial signing #46817585221](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46817585221) PASS. PR #121 main `ac424d559521bac26316b8c78f21cbaa62fae429`: [actual service cgroup and bwrap #46817726057](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46817726057) PASS (memory.max=2GiB, pids.max=128, cpu.max=200%, NoNewPrivs, trusted RO, attestor RW). PR #122 adds actual timeout descendant cleanup and PrivateTmp/ProtectHome probes; acceptance only on successful exact head and postmerge main logs. No production service or PVE access.

Final predevelopment handoff = bounded source/synthetic and non-production acceptance of the current exact main, plus a manifest-verified review-only Operator Kit v2. It is not a signed production install authorization. The exact main artifact SHA, manifest hash and CI evidence are recorded in #84 after final CI. Operator sessions use [OPERATOR_KIT_V2_PROCEDURE.md](governance/OPERATOR_KIT_V2_PROCEDURE.md) and [two-session contract](governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md). Actual protected Linux selection, private repository credential/visibility, offline operator Root signature, actual producer/transport, live PVE compatibility and separate installation approval remain evidence-dependent. Full post-bootstrap update uses real local signed fixture CI; do not claim a real remote L0-L2 candidate update or hardware power-loss durability. PREDEPLOY_P0_COMPLETE=FALSE until actual pre-install trust gates; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; AUTOMATIC_DEPLOYMENT=DISABLED. Earlier descriptions of #79 OPEN or absent non-production evidence below are historical.

## 2026-12-02 최신 통합 인수 (우선 적용)

PR #118 P0-G 삭제 main `fef484ac5c07661d87e58358d1b89f4660945d40`, #79 CLOSED/NOT_PLANNED. PR #119 merged `ef53978c71768a82e7c5080c17ec68e5787bd8bd`: actual remote GitHub CI plus actual local fixed tests/rootfs/role signing in one disabled initial baseline acceptance [#46816316780](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46816316780), all seven main workflows PASS. PR #120 portable review kit scripts and procedure: see exact PR/main CI for acceptance, not installation approval. Remaining live operator/transport/producer/systemd resource boundaries remain evidence-dependent; no final install-authorized ZIP, no actual installation, no automatic deployment. #84 OPEN. Earlier #79 OPEN references below are historical only.


## 2026-12-02 운영자 최신 결정 — P0-G 폐기 (최우선)

P0-G 및 독립 GitHub 거버넌스 검증 기능은 개발·설치 필수조건에서 삭제한다. Issue #79는 NOT_PLANNED로 종료하며 대체 P0-G 단계는 없다. 단일 계정의 일반 CI/PR/검증된 병합을 유지한다. 기존 Ruleset/CODEOWNERS는 선택적 방어층이며 실제 설정을 해제하거나 우회하지 않는다. P0-1~6만 활성 로드맵으로 유지하며, 실제 실행에 필요한 서명 출처·권한 분리·격리·개인정보·복구 및 최초 설치 승인은 P0-5/6(#84)의 운영 안전 계약이다. 과거 P0-G/#79 요구사항·검증 결과는 당시의 역사적 기록일 뿐이며 현재 차단 조건이 아니다. 실제 설치 및 자동 배포는 여전히 금지한다.


**PR #116 비운영 Linux 인수:** exact head `732bb810e1897543f543b510b908307900dc890a`, [actual bootstrap CI #46814885845](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46814885845) verifies exact Git fixture ref, actual rootfs/digest, complete fixed tests, distinct release UID signing, cross-trust denial, repeat denial, disabled initial baselines. [Tests #46814885904](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46814885904) Python 3.11/3.13 each 1,915 PASS; AST 89/95/0/0. All five PR workflows GREEN; merged `ddf44eb87a2372312180cd5d8db2e2611390f4a1`. Remote CI in initial baseline workflow is a fixture; real observer is separate. Final combined main/CI, actual producer/transport and operator gates remain to be checked. No production execution. 

## 2026-12-02 최신 사전 P0 통합 및 운영자 두 세션 (우선 적용)

PR #109 CI identity v2 signed approval: RED #46798248471, GREEN #46798405798/#46798411479, merge 6b3dce16831f97373038b321f6a2bab038110b32. PR #110 exact-object review kit manifest/PLAN/PREPARE: RED #46798750136, merge b17dcd075afde7a73315179f4bce0391a02de774; main #46799420245 ZIP reverify. PR #111 full fixed suite inside real Bubblewrap both Python versions incl dpkg oracle: #46799709440/#46799715253 PASS, merge 526d82197e7ee4e343973862a7b16b61bded9440. PR #113 APPLY_DISABLED actual nonproduction Linux root staging with five nonlogin roles, two worker keys, separate offline Root public key, no enabled policies: RED #46807518580, GREEN #46807701186/#46807708189, merge 1da1d040507bc8bbf93de3b964ae62343b118d25, main #46807955114 PASS. PR #112 root-private local report handoff and real coordinator local pipeline: RED #46806809705, initial actual signer Git traversal failure #46808049773, fixed fixture-only bare root permission; exact head 562cb6794c8d6c9484f3cdf2c12e56eea24e6596, actual push #46808236495 / PR #46808242643 PASS, merge 60640cf8f51e80a35452270f8f3234ce972c4ac8. Actual local coordinator uses synthetic remote observations only. Latest main/postmerge CI must be queried live. Separate actual remote observation workflow and two-session operator acceptance plan are added for further bounded verification. See [two-session contract](governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md). All historical source/CI evidence preserved. #79/#84 OPEN, PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED, automatic deployment disabled. Do not distribute a final install-authorized kit or request user execution before remaining source and trust gates; review artifact only.

## 2026-12-02 비운영 Linux 인수시험 및 승인 만료 경계 (우선 적용)

PR #108: 승인 영수증이 초기 검증 이후 건강 검사 중 만료되면 실제 활성 포인터 전환까지 허용하던 결함을 RED #46796968330에서 재현 (ACTIVATED != RECOVERED); GREEN push #46797062893 / PR #46797071458, Python 3.11/3.13 each 1,898 PASS; 병합 소스 `ac7e7115f64ed861ed748b5608d0ecc3e9950509`. PR #107: 실제 projected advisory 기능 건강 검사(정상/UNKNOWN/누락/잘림/warning/critical), RED #46795840898 두 실패, GREEN #46795953062 1,900 PASS. 별도 GitHub-hosted Ubuntu 24.04 workflow: rootfs와 UID 권한, Bubblewrap 0.9.0 및 배포판 AppArmor 전용 프로파일, 실제 키 접근 거부·격리·IPC·서명·활성화·기준선 회전·건강 실패 복구를 [push #46796883621](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46796883621) 및 [PR #46796889756](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46796889756)에서 확인. 후속 시험은 실제 중단 저널 및 포인터 복귀까지 포함; 최신 정확한 main과 CI는 실시간 확인. [시험 범위](audits/P0_NON_PRODUCTION_WORKER_RUNTIME.md). GitHub CI fixture는 독립 운영자 환경이 아니며, full fixed suite 격리/실제 원격 CI 승인 결합/전원 장애/운영자 환경/보고서 인계는 별도 미검증. #79/#84 OPEN, PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED, automatic deployment disabled.

## 2026-12-02 PR #105 독립 재감사 결과 (우선 적용)

PR #104 병합 기준 `ae96f92faaf20393fcd7a0cbc93b8ec8bf53359b`에서 기존 CI 1,891 PASS/버전 재확인. [PR #105](https://github.com/mozzibara/PVE-DeepAudit/pull/105)는 정확한 CI attempt 및 Job 소속 검사, 승인 최대 15분 및 미래 발행 거부, Worker 상위 디렉터리 Root 소유 검사 보강. RED 6개 실제 실패; final HEAD `c2679c3484c955eeb7b5c938a1467b13b33dad9e`, push #46794563607 / PR #46794568864 GREEN. 병합 소스 `e480bb57af9659c784f97ef0f780163629e9e3b0`, [main CI #46794788691](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46794788691) Python 3.11/3.13 각 1,897 PASS, 21/21 steps/job, AST 89/95/0/0, 동일 Git Tree. 이후 문서-only main은 실시간 확인. 전체 39파일 독립 재감사 및 실제 Linux 인수는 아직 미완료. [잔여 검증과 환경 선택](audits/P0_DEPLOYMENT_BOUNDARY_REVIEW_2026-12-02.md). #79/#84 OPEN; PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED/BLOCKED, 자동 배포 disabled. 운영자 작업 요청 및 최종 Kit 배포는 실제 비운영 검증 이후로 보류.

## 2026-12-02 후속 통합 개발 (우선 적용)

[독립 Worker 통합 인수 계약](governance/SINGLE_ACCOUNT_RUNTIME_ACCEPTANCE_2026-12-02.md). 이전 PR #103 소스 수락(각 1,870 PASS) 보존. 후속 개발은 독립 시험 실행/고정 rootfs/정확한 Git·CI 확인, Worker release 및 approval의 분리된 UID 서명, 고정 IPC supervisor, 영속 전환·회복·기준선 갱신, projected-only L1 Worker, portable Kit v2를 연결했다. 소스 검증 후보 `c1ccf6f8474de99146f62cdf83839507c86e975b`, CI #46791514867 Python 3.11/3.13 각 1,890 PASS, 21/21, AST 89/95/0. 최신 커밋과 병합 후 CI는 실시간 확인. 실제 rootfs/Bubblewrap/UID/key/transport/서비스/미니PC는 미구축·미검증이다. 자동 배포 정책 예제는 disabled; 기존 GitHub 계정 단독 유지. #79/#84 OPEN. PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED/BLOCKED. 다음 작업은 운영자 독립 검토 및 보호된 Linux 환경의 rootfs/UID/key/초기 서명 준비와 실제 격리 부정 시험이다. 실패한 준비 후보 또는 불명확한 상태는 자동 삭제/반복하지 않고 보존·차단한다.

## 2026-12-02 단일 계정 전환 — 우선 적용

운영자 승인으로 #79의 독립 GitHub 계정/App/Ruleset 필수조건을 독립 배포 통제로 대체한다. [WP1~WP9 및 정확한 게이트](governance/SINGLE_ACCOUNT_PREDEPLOY.md). 기존 2026-12-01 소스/합성 수락 및 역사적 이력은 유지한다. 신규 소스 후보의 Git 객체 검증·세 서명 신뢰 분리·보호된 승인 발행 계약·건강/복구 helper의 합성 테스트가 통과했다. PR #103 source candidate `b2c38f219ddc3dd949070c2c49c50d95269e55f1`: push #46787545628 and PR #46787552459 GREEN, Python 3.11/3.13 each 1,870 PASS, each 21 steps, persistence unclassified/stale 0. RED #46785976402 (trust/classification), #46786538463 (missing exact-object planner), #46786999344 (health-gated activation). Actual deployment remains disabled. 독립 시험 실행자, Worker release 발행, 실제 OS 격리, durable crash recovery, 운영자 통합 초기화 및 설치 후보 서명은 미완료. #79/#84 OPEN, PREDEPLOY_P0_COMPLETE=FALSE, NOT_INSTALLED/BLOCKED. 과거 문서의 독립 GitHub 보호 필수/다음 작업 문구는 역사적 기록으로만 읽는다.

**상태 기준일:** 2026-12-02 (KST)
**최상위 목표:** [PROJECT_CHARTER.md](PROJECT_CHARTER.md)
**개발 순서:** [ROADMAP_PREDEPLOY_P0.md](ROADMAP_PREDEPLOY_P0.md)
**새 채팅 인계:** [NEXT_CHAT_HANDOFF.md](NEXT_CHAT_HANDOFF.md)

**전체 상태: SOURCE_READY / SYNTHETIC_VERIFIED (bounded P0-1~6) / BLOCKED_OPERATOR_SETUP / NOT_INSTALLED.**

2026-12-01 KST: 기존 Private CI 러너 미할당 장애 후 운영자가 개발 기간에만 Public으로 전환. 정확한 PR #100 HEAD의 push/PR CI가 복구되었고 PR #100 및 합성 통합 검증 PR #101을 main에 병합했다. 최신 검증 소스 `6750ca9b87126806285eb55fd6e5af271a95c261`, [main CI #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088), Python 3.11/3.13 각 **1,852 PASS**, 21/21 steps/job, AST 88 modules/95 persistence sites/0 unclassified. **P0-1~P0-6의 명시된 bounded source/synthetic 계약은 수락**하되 P0-G 독립 관리자 보호 및 설치용 독립 서명/권한·복구 계약 실증은 미완료. 설치 후보는 위 소스 SHA(서명된 설치 승인은 아님); 실제 배포 대상은 최종 승인에서 별도 고정. `PREDEPLOY_P0_COMPLETE=FALSE`, `NOT_INSTALLED/BLOCKED`. [최종 소스 수락 기록](audits/P0_PREDEPLOY_SOURCE_ACCEPTANCE_2026-12-01.md). 아래 과거 PR 기록은 역사적 스냅샷이다.

## 기준 GitHub/장비 상태

| 정보 | 확인 결과 |
|---|---|
| 기준 main 버전 | v0.5.43 |
| 본 계획 시작 직전 main SHA | 9e5d5e5a2d505c758fe03422e68e10d3afc7c2b3 (PR #78, 역사적 기준) |
| 최신 검증 소스 main SHA | **6750ca9b87126806285eb55fd6e5af271a95c261** (PR #101 squash, postmerge CI GREEN; 후속 문서 커밋은 실시간 재확인) |
| PROJECT_CHARTER.md SHA-256 | 9ce6d67db4882facd926b74b3884aa1b5a70998d8e222e51fdada64f3e0dc7d3 |
| 최신 확인 소스 CI | [#46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088) Python 3.11/3.13 **각 1,852 PASS**, 21/21 steps, AST 88/95/0 |
| 미니PC 최초 설치 | 미실행 |
| 실장비 VM/LXC 데이터 수집 | 미실행 |
| SSH 게이트웨이/특권 브로커 | 소스·합성 테스트 구현, 미설치 |
| v0.5.41 비특권 자동 배포 | 서명 검증 코드 일부 구현, 독립 검증/실행/실배포 미연결 |
| v0.5.42 패키지 분석 | 오프라인 기초 분석 구현 |
| 게스트 로컬 수집 | P0-2 PR #88: 기존 OS 패키지·venv에 pipx/Conda, systemd timers, Docker 고정 GET 컨테이너·볼륨·네트워크·Compose 관계를 합성 확장. 실제 게스트 검증은 NOT_ASSESSED |
| 게스트 전체 통합/보고서 | **P0-1 오프라인 증거/호스트 인벤토리 결합·중앙 HMAC 최소화 구현** (PR #87); P0-4 PR #94에서 게스트별 운영자 전용 기술 보고서 SOURCE_READY / SYNTHETIC_VERIFIED (실장비 NOT_ASSESSED) |
| GitHub 거버넌스 | **RETIRED / NOT_PLANNED** (#79); 기존 CODEOWNERS 선택적 유지 |
| 설치 가능 여부 | BLOCKED: P0-5/6 실행 안전 및 별도 설치 승인 미완료 |

새 채팅에서는 GitHub 실시간 main 및 이슈/PR/CI를 다시 확인한다. 이 표는 기록 시점의 스냅샷이다.

## P0 개발 현황 (GitHub Issues)

| 단계 | 작업 이슈 | 사전 개발 상태 | 남은 완료 조건 |
|---|---|---|---|
| P0-1 | [#80](https://github.com/mozzibara/PVE-DeepAudit/issues/80) | **SOURCE_READY / SYNTHETIC_VERIFIED** (PR #87, 합성 테스트 21개) | **EVIDENCE_DEPENDENT:** 실제 게스트 독립 신원·키/nonce 전달, 권한·실장비 검증은 미완료 |
| P0-2 | [#81](https://github.com/mozzibara/PVE-DeepAudit/issues/81) | **SOURCE_READY / SYNTHETIC_VERIFIED (고정 GET 클라이언트·수집기, PR #88)** | **EVIDENCE_DEPENDENT / P0-5 연계:** 실제 독립 강제 GET-only Docker 프록시 설치·검증 및 게스트별 런타임 검수는 미완료 |
| P0-3 | [#82](https://github.com/mozzibara/PVE-DeepAudit/issues/82) | **SOURCE_READY / SYNTHETIC_VERIFIED (PR #90 + #92, 제한 비교기/외부 pinned claim)** | **EVIDENCE_DEPENDENT:** 실제 게스트 릴리스/백포트, 공식 issuer 신원·공지 검수·서비스 실사용 검증. 미지원 버전은 UNKNOWN |
| P0-4 | [#83](https://github.com/mozzibara/PVE-DeepAudit/issues/83) | SOURCE_READY / SYNTHETIC_VERIFIED | PR #94 main 병합·Python 3.11/3.13 1,827 PASS; 세부 보고서·증거·UNKNOWN·비식별화 합성 검증. 실장비 NOT_ASSESSED |
| P0-5/6 | [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) | **SOURCE_READY / SYNTHETIC_VERIFIED (bounded source contracts; PR #96/#98/#100/#101)** | 실제 root-owned transport, 독립 signing/OS sandbox/SSH trust 및 설치 승인 EVIDENCE_DEPENDENT/BLOCKED; #84 OPEN |

## 최근 완료된 거버넌스 소스 작업

PR #85를 main에 병합함: 커밋 bb1c7ab22992f15d89dadcdf20b0db908bc4d3e6. Python 3.11·3.13 각각 1,739 PASS. **병합 후 CI는 별도로 확인 필요**.

포함 내용: .github/CODEOWNERS, 독립 정책 기반 검증기와 부정 테스트, 외부 신뢰 정책 예시, GitHub Ruleset 운영자 설치 가이드, 사전 개발 로드맵·개발 현황·새 채팅 인계.

**주의:** 연결된 GitHub 계정은 저장소 운영자 계정이다. 소유자를 CODEOWNERS로 지정하는 것만으로 AI 작성자와 독립 승인자를 분리하지 못한다. GitHub App을 별도 개발자 신원으로 분리하고, 관리자에게만 관리 규칙 권한을 부여해야 한다. GitHub 관리 정책 API는 현재 연결에서 실행 불가. 실제 보호 활성화를 주장하면 안 된다.

## 자율 개발 통제

- 변경 승인 범위: PROJECT_CHARTER.md의 감사 영역/상세 기술 보고서 필드에 기여하는 확인된 P0 계약 또는 실제 감사 오류에 필요한 최소 변경.
- 판단 상태: ACCEPT_PREDEVELOP / ACCEPT_OBSERVED_GAP / DEFER_UNPROVEN / BLOCKED_BY_POLICY / REJECT_OUT_OF_SCOPE.
- 금지: 참고 저장소 기능 수 따라가기, 무관 리팩터링, 범용 모니터링 플랫폼 개발, 새 root 권한, 임의 게스트 셸/비밀값 수집, 운영 장비 자동 수정.
- 테스트 및 GitHub PR 통과는 실장비 기능 검증이 아니다. 원시 게스트 상세 결과의 AI·GitHub 노출 금지.
- 각 P0 변경 완료 시 이 문서의 상태/테스트/PR, 관련 이슈의 검증 기록 갱신.

## 다음 작업(우선순위 고정)

**2026-12-01 현재:** 아래 목록은 기존 개발 이력이다. 새로운 관찰된 사전 계약 공백이 없으면 기능 추가 중단. 다음 필수 작업은 #79 운영자 독립 보호(별도 개발 identity·App·Ruleset·부정 PR 검증), 독립 설치 후보 서명 및 권한/복구 경계 확인. 실제 장비 검증은 설치 게이트 및 별도 승인 이후.

1. PR #85는 병합됐으나 독립 브랜치 보호 적용은 아직 없다. P0-G 소스 검증 완료와 BLOCKED_OPERATOR_SETUP(관리자 설정)을 분리 유지. 병합 후 CI/실제 Ruleset을 재확인.
2. GitHub Ruleset은 외부 관리자 단계가 남으므로 **P0-1 #80의 소스/테스트는 진행 가능**. 미니PC 설치는 금지 유지.
3. P0-1: PR #87에서 기존 Collector VM/LXC 인벤토리와 게스트 로컬 수집 결과를 오프라인으로 연결, HMAC/nonce/시간/신원/스키마 검증과 개인정보 사전 저장 투영 및 합성 거부 테스트를 구현. 실제 키 배포·게스트 접속은 미실행·EVIDENCE_DEPENDENT.
4. 신규 분석기/명령을 추가하기 전에 ROADMAP_PREDEPLOY_P0.md의 명시된 근거, RED/GREEN, 전체 CI, 보고서 가치 확인.
5. **P0-3 PR #90 및 #92 source-ready, 병합 후 main 1,814 PASS 검증 완료.** P0-5/6 오프라인 서명 증거→보고서 연결 PR #96 검증 완료. 다음 소스 후보는 P0-5 독립 GET-only 프록시 계약과 미검증 범위의 최소 합성 E2E이며, 기존 운영 신뢰 설정은 EVIDENCE_DEPENDENT. 미지원 비교/공식 발행자 실인증·실장비 적용은 UNKNOWN/EVIDENCE_DEPENDENT. P0-G 운영자 Ruleset 적용과 모든 합성 E2E 완료 전 미니PC 최초 설치 금지.

## 완료 상태 표기

NOT_STARTED / PARTIAL / SOURCE_READY / SYNTHETIC_VERIFIED / LIVE_VERIFIED / BLOCKED_OPERATOR_SETUP / UNKNOWN / NOT_ASSESSED.

SOURCE_READY·SYNTHETIC_VERIFIED를 LIVE_VERIFIED로 승격하려면 실제 VM/LXC 독립 관찰과 권한 차단 검증이 필요하다.

## P0-1 증거 계약 구현 기록 — PR #87 (2026-11-17)

- **범위 결정:** ACCEPT_PREDEVELOP. 헌장 §2~§4와 Issue #80에 지정된 최소 소스 작업. 기존 `Collector.scan()`, `guest_readonly_collector`, `EvidenceStore.json()`을 재사용했으며 새로운 PVE root 명령, guest exec, 자동 설치, Docker root 소켓 접근은 추가하지 않았다.
- **RED:** 테스트 우선 커밋 `1309f7d`, Actions [44026105817](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44026105817)에서 신규 모듈 부재로 실패. 저장 경로 AST 미등록도 후속 RED로 감지하여 보안 감사 목록에 명시 등록.
- **GREEN:** 구현 중간 커밋 `2080879d`에 대해 [Actions 44026575725](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44026575725) Python 3.11·3.13 전체 테스트 성공. 최종 PR HEAD의 성공 여부는 병합 직전 GitHub에서 재확인할 것.
- **수락 범위:** 모의 가동 VM/LXC 2개, 중지 게스트, 누락·만료·미래·위조·VMID 바꿔치기·중복·비밀 필드·중복 패키지·변조된 호스트 증거·구 버전 수집기·기존 Collector 호출 등을 포함한 합성 테스트. 완료 지위는 **SOURCE_READY / SYNTHETIC_VERIFIED**이며 실제 출처 신원/키·nonce 배포는 별도 운영 수락, 실제 VM/LXC는 **NOT_ASSESSED**이다.
- **개인정보:** 원본 상세/키/nonce 저장 없이 출처별 상태/집계와 실행별 HMAC 게스트 참조만 중앙 `metadata/guest-import.json`로 투영. 상세 계약: [P0_1_GUEST_EVIDENCE_CONTRACT.md](audits/P0_1_GUEST_EVIDENCE_CONTRACT.md).
- **P0-G:** GitHub Ruleset/독립 승인/외부 정책 검증은 **BLOCKED_OPERATOR_SETUP** 그대로. 최초 미니PC 설치는 **BLOCKED**.

## P0-2 게스트 내부 bounded collector 소스 계약 — PR #88 (2026-11-17)

- **적합성:** ACCEPT_PREDEVELOP. 헌장 §2(3), §3의 개별 게스트 OS/패키지/실행 환경/systemd/Docker 구성 및 상태 보고서에 직접 필요. 기존 `guest_readonly_collector.py`의 비특권·읽기 전용 경계만 확장, 신규 Proxmox root·임의 guest exec/패키지 변경 없음.
- **RED:** 신규 `tests/test_guest_readonly_p0_2.py` 테스트 우선 커밋 `c625b75d`, [Actions 44027781403](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44027781403) 실패로 누락 재현.
- **최종 GREEN/병합:** PR #88 최종 head `9785f9bbbf68e274bb33da649db4c13d50266a8b`, [Actions 44028819300](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44028819300) 및 [44028826249](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44028826249) Python 3.11/3.13 **각 1,778 PASS**. main squash 병합 SHA `a43dd024eb47f69b50e13073655b9f9a1b2e0290`, [postmerge CI 44028952991](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44028952991) **GREEN**.
- **OS/Python:** dpkg/RPM/APK 메타데이터, APK 리비전 분리; 승인·깊이 제한된 경로의 pipx·Conda 패키지 이름/버전, 민감 URL/채널·임의 파일 탐색 금지.
- **systemd/Docker:** 서비스·타이머 고정 조회와 실패/부분 관찰, root-owned 운영자 프록시 소켓의 네 개 GET 경로로 이미지·컨테이너·볼륨·네트워크·Compose 관계의 제한된 메타데이터만 관찰. P0-1 중앙 EvidenceStore는 Docker 4개 경로별 UNKNOWN/부분 커버리지를 별도 보전하고 비식별화된 구조만 저장.
- **운영 차단:** 실제 Docker GET-only 프록시의 독립 차단 검증과 운영 배포는 P0-5로 연계. 수집기/권한/프록시/실장비 검수는 `EVIDENCE_DEPENDENT / NOT_ASSESSED`. P0-G #79 독립 관리자 Ruleset·외부 App은 `BLOCKED_OPERATOR_SETUP`. 미니PC는 `NOT_INSTALLED` 유지.
- 상세: [P0-2 오프라인 계약](audits/P0_2_GUEST_READONLY_CONTRACT.md). 소스 P0가 늘어도 실장비 성공·전체 P0 완료를 주장하지 않는다.

## P0-3 의존성·보안 공지·서비스 근거 모델 — PR #90 (2026-11-17)

- **범위 결정:** ACCEPT_PREDEVELOP. PROJECT_CHARTER §2(4)·§3의 게스트별 패키지/의존성·실사용 증거·보안 공지 정확성. 기존 오프라인 `guest_package_assurance.py`만 확장. 새 호스트 root 명령, guest exec, 다운로드/네트워크, 서명키 배포, 시스템 변경 없음.
- **RED:** 테스트 우선 커밋 `4cce077360e7b1649286f6c12378ee1ada260f5e`, [Actions 44030993990](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44030993990) 실패. 신규 합성 거부·의존성·서명/시각·서비스/PII 테스트 **20개**(P0-2→P0-3 비공개 어댑터·Conda/UNKNOWN 4개 포함).
- **첫 GREEN:** 커밋 `f8c4e1327c26508c9fa08f47d96157d1c94a2e87`, [Actions 44031253812](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44031253812) Python 3.11/3.13 **각 1,794 PASS**, persistence AST 85 모듈/91 site, 미분류 0. 추가 RED는 P0-2→P0-3 호환 어댑터 커밋 `d96c9b1`, [Actions 44031605940](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44031605940) 실패로 누락 재현. 구현 커밋 `2a92470`; 문서 추가 후 최종 PR HEAD·병합 후 main CI는 별도 확인.
- **P0-2 연결:** `build_guest_package_input()`은 P0-1의 구조/시간 검증을 재사용해 승인된 OS/pypi/Conda 패키지를 비공개 데이터로 정규화한다. `direct="unknown"`, `inventory_complete=False`, service/package 연결 미관찰을 유지해 가짜 직접 설치/실사용 확정을 차단한다.
- **검사 범위:** 직접/전이/역의존성 기존 모델 유지, 대체 후보·extras·플랫폼 marker의 의미를 불확실성 집합으로 분리; 실행·포트 외부 보고와 독립 증명의 차이를 유지. HMAC 인증된 배포판·릴리스·아키텍처·정확한 설치 패키지 버전의 공급자 주장만 연결하며 잘못된 대상/만료/위조/중복·비밀 필드 거부.
- **필수 제한:** 단순 upstream 버전·발행자 문자열/HMAC만으로 취약함·백포트 적용·취약점 해결을 확인하지 않는다. 정확한 버전이 불일치하거나 출처가 없으면 **UNKNOWN**, 외부 scanner 주장은 계속 `reported-*-unverified`. 일반 `dpkg/rpm/apk` 비교·실제 공급자 신뢰 앵커·OS identity·CVE 최신성·PID/파일 소유 및 인터넷 노출 독립 검수는 **EVIDENCE_DEPENDENT/NOT_ASSESSED**. 기존 `safe_guest_package_summary`에는 정수 통계만 전달.
- **P0-G/설치:** Rulesets GET `[]`, Issue #79 **BLOCKED_OPERATOR_SETUP**. 실제 미니PC 최초 설치 **NOT_INSTALLED/BLOCKED**. 후속 P0-4 PR #94 상세 보고서에서 실사용/취약점 UNKNOWN과 서비스 근거 출처 보전을 합성 검증했다.
- **최종 PR #90 병합:** HEAD `e9af5faac4ccbafd485293a6247e96d5b819f295`, [PR CI #44031827706](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44031827706) Python 3.11/3.13 성공. `main` squash SHA `9cc171e3d00d2e188b2ecb2c6a5c35156f502446`, [병합 후 CI #44031948625](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44031948625) Python 3.11/3.13 **각 1,798 PASS**. **PR #90 시점에는 Issue #82 PARTIAL**이었으며 후속 PR #92로 bounded 비교기·외부 SHA 핀을 구현하여 source-ready 수락. 실제 발행자 신원/게스트 검증은 별도 운영 게이트.
- 자세한 계약: [P0-3 오프라인 근거/판정](audits/P0_3_PACKAGE_ASSURANCE_CONTRACT.md).

## P0-3 공식 버전 비교/공급자 주장 SHA 핀 — Issue #82, PR #92 (2026-11-17)

- **변경 심사:** ACCEPT_PREDEVELOP. PROJECT_CHARTER §2(4)/§3의 배포판별 CVE/backport 근거와 정확한 버전 연결, 기존 PR #90의 명시 소스 누락을 해결한다. 코드 변경은 `guest_package_assurance.py`의 순수 데이터 비교·검증 함수, 합성 테스트에만 한정. 추가 root 명령/실장비 실행/취약점 API 네트워크 요청 없음.
- **첫 RED:** `tests/test_guest_native_versions_p0_3.py` 테스트 선행 커밋 `014880087c546b3b4ccb9ea34cedbdd1184411b6`, [Actions 44033079308](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44033079308) 실패. Debian Policy epoch/tilde/revision, RPM EVR tilde/caret, APK suffix/revision 및 malformed 입력, 외부 핀 필수 보안 공지 fixed-version 임계값·환경 분리·개인정보 포함.
- **구현:** 순수 Python `compare_distribution_versions(deb/rpm/apk, installed, reference)` (-1/0/+1/None), unsupported syntax UNKNOWN. Debian은 CI 전용 native `dpkg --compare-versions` fixture와 교차 비교 (운영 게스트 호출 금지), RPM/Alpine은 공식 문서 기반 고정 예제와 경계 테스트. `pinned_advisory_sha256`는 제공자가 **별도 신뢰 경로에서 고정해야 하는 값**으로, 이 값과 실제 전체 JSON 바이트의 SHA-256, 기존 HMAC·issuer·distro/arch/시간·패키지 버전을 모두 대조. `fixed_version` 범위는 **외부 출처의 주장**으로만 분류; 실제 `vulnerability_status=unknown-not-live-verified` 보존.
- **추가 호환:** P0-2 Python PEP440 epoch `1!2.3`도 P0-3 설치 버전 문자열로 정확히 보전하며 OS 버전 비교의 허용 형식은 확장하지 않았다. 미지원 APK commit hash/leading-zero/릴리스 비대칭 입력은 `None`, 비정상 공지·잘못된 외부 SHA 핀은 거부한다.
- **운영·신뢰 제한:** HMAC/해시 자체는 벤더 공식 서명/독립 issuer 신원을 보증하지 않으며 소스 테스트는 합성 수락이다. 공식 공지 출처 독립 승인/실제 게스트 OS·백포트, 서비스의 PID/파일 소유/노출은 EVIDENCE_DEPENDENT. P0-G Issue #79 Ruleset/독립 운영 계정은 BLOCKED_OPERATOR_SETUP, 최초 미니PC 설치 BLOCKED. 후속 P0-4 PR #94 보고서는 지원 범위와 UNKNOWN 및 source claim을 별도 표현한다.
- **최종 수락 검증:** PR #92 정확 HEAD `8cdededb6f2e8cde56c4a21edb12dc830f251923`, [PR CI #44034089948](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44034089948) Python 3.11/3.13 **각 1,814 PASS**. `main` squash 병합 `87fb469a2bdfb3fb197bf8ca684d280857c88554`, [postmerge CI #44034250672](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44034250672) Python 3.11/3.13 **각 1,814 PASS**, AST 85/91 미분류 0. **P0-3 SOURCE_READY / SYNTHETIC_VERIFIED** (지원하는 bounded 문법만). 미지원 입력·실제 벤더 신원·실장비 취약/백포트 검증은 UNKNOWN/EVIDENCE_DEPENDENT. 상세: [P0-3 보수적 버전/신뢰 계약](audits/P0_3_PACKAGE_ASSURANCE_CONTRACT.md).


## P0-4 호스트·게스트·서비스 독립 기술 보고서 — Issue #83 (2026-11-17)

- **개발 적합성:** ACCEPT_PREDEVELOP. `PROJECT_CHARTER.md` §2~§4의 사전 Markdown/JSON/다이어그램, 개인정보 보호·UNKNOWN·증거 참조 요구에 직접 해당. 새 root/게스트 임의 명령·Docker root 소켓·실장비 설치·확장 프레임워크 없음.
- **최신 확인 기준 main:** `b733cc852fbc99cef64841c91e0a6908a8f1cb31`; GitHub Rulesets `[]`, main `protected=false` 확인. P0-G #79 독립 관리자 보호는 **BLOCKED_OPERATOR_SETUP**, 최초 miniPC 설치는 **NOT_INSTALLED/BLOCKED**.
- **RED:** 테스트 우선 커밋 `f85e954aae73d4b54d0f2a9156ca5bd7df452592`, [Actions #44036767949](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44036767949) 실패로 신규 기술 보고서 계약 누락 재현.
- **RED→GREEN 및 최종 병합:** RED 커밋 `f85e954a`, Actions #44036767949 실패. 첫 GREEN `f2f57b167b3f3a3dc3421dab89cf0b7112d918b7` / Actions #44037446270 성공. **최종 PR #94 HEAD `a4d5f0fbc3b4d2176a45e3212e8303c918978ad9`, [push CI #44038091589](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44038091589) 및 [PR CI #44038137325](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44038137325) Python 3.11·3.13 각 1,827 PASS; squash main `74a241fe7ed257953fb2301d92fa5b9b391144ed`, [병합 후 main CI #44038336349](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44038336349) 각 1,827 PASS. SOURCE_READY / SYNTHETIC_VERIFIED 수락**. 전체 P0 완료/실장비 수락과는 구분한다.
- **실제 구현:** `technical_reports.build_technical_bundle`는 한 노드와 모든 발견된 VM/LXC 인벤토리, P0-2 구조 검증, P0-3 의존성·reported-runtime-use·외부 취약점 주장, 시스템/호스트/게스트/서비스별 JSON+Markdown 및 Mermaid 관계도를 연결한다. 중지/접근 불가/미수집 게스트, 외부 스캐너 미검증/미지원 버전/인터넷 접근·복원 성공 여부는 UNKNOWN 유지. 상세 구성은 0700 운영자 전용 디렉터리/0600 파일에만 기록; 외부 `external_summary`는 HMAC guest ref+정수 집계만 보유.
- **최종 회귀 검증:** 13개 P0-4 표적 테스트를 포함하여 Python 3.11/3.13 **각 1,827 PASS**, GitHub PR/main CI 및 AST 분류 86/95·미분류 0. 합성 호스트+VM/LXC·보고서 파일 생성·외부 요약·비밀 필드/교차 게스트·advisory UNKNOWN 부정 검증. 실제 하드웨어 시나리오 **0건**.
- **영속 저장 감사:** 신설 파일 쓰기 4개 `os.open/os.fdopen/output.write/dest.mkdir`를 AST 등록, 감사 기준 **86 modules / 95 sites**로 변경. 신규 테스트는 P0-1~3 정확성/비밀 필드/중복·변조/참조 무결성/세부 보고서 문법과 출력 권한에 대한 합성 부정 검증을 추가하며 기존 테스트 삭제·약화 없음.
- **EVIDENCE_DEPENDENT:** 실제 PVE API·게스트 출처/서명/nonce 운송, 서비스 실사용·독립 PID/파일 소유, 공식 벤더 키/백포트·보안 공지 최신성, 실제 볼륨·인터넷 접근·백업 복원. P0-5/6 #84 운영자 독립 신뢰·최종 end-to-end 종합 수락 전에는 실장비 설치 금지.
- **기술 계약:** [P0-4 상세 보고서](audits/P0_4_TECHNICAL_REPORT_CONTRACT.md).


## P0-5/6 signed evidence→technical reports 오프라인 통합 (Issue #84, 2026-11-17)

- **변경 분류:** ACCEPT_PREDEVELOP / 헌장 §2·§3·§4-A. 기존 `Collector.scan`과 P0-1 인증/HMAC 출처·P0-2 상세 메타데이터·P0-3 의존성/UNKNOWN·P0-4 운영자 비공개 문서 결과를 동일 실행에서 증거 기반으로 연결하는 검증 가능한 합성 공백만 보완.
- **RED:** 테스트 선행 커밋 `14a5f74ca13902bd41d6312e26fa33ddeb6f97df`, [Actions #44042165531](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44042165531) 미구현 통합 모듈로 실패. 새 `tests/test_predeploy_p0_5_6.py`는 위조 서명·nonce, 중복/교차 VMID, 중지/미수집, host manifest/증거 바꿔치기, 개인정보·외부 export, 브로커/SSH·승인 등급 차단, 실제 `Collector.scan` 합성 호출을 포함.
- **GREEN 중간 검증:** `257f647f3b611b8e9110dae8d9af9146b4551224`, [CI #44042558395](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44042558395) Python 3.11/3.13 성공. 이후 전체 `Collector.scan` 경로의 합성 API 응답·증거 매니페스트를 추가 교차 검증.
- **발견·수정 중인 의미론 결함:** QEMU 내부 `internal_evidence` 리스트의 실제 증거 ID가 `portable_persistence.project_report`에서 일반 문자열로 HMAC 치환되어 `verify_run`이 orphan 참조로 거부. 목록 내 각 ID를 실제 manifest와 연결하여 보전하고 누락 ID는 저장 전에 거부하는 최소 수정 + RED 추가. 이 변경은 검사 완화가 아닌 참조 무결성 강화.
- **소스 범위:** 신규 `predeploy_integration.assemble_signed_reports`에서 기존 Collector/Store와 호스트 매니페스트·해시를 검증하고, P0-1 `correlate_guest_evidence`가 ACCEPT한 guest payload만 P0-4 private bundle에 연결. EvidenceStore와 portable report는 동일 실행별 HMAC을 사용. 외부 출력은 집계/상태/HMAC으로만 제한; 원본 stdout/stderr·게스트 암호·서명키·개인 경로 저장 금지.
- **기존 운영 통제 유지:** 브로커, SSH, guest collector, 서명 배포기, GitHub workflow/charter 정책 소스는 변경하지 않음. 신규 통합 소스의 자동 배포 등급은 L3 (자동 불허). 실제 root-owned broker, Docker GET-only 프록시·독립 서명 발행자/nonce 운송·OS sandbox·SSH 강제 명령·소켓 권한은 **EVIDENCE_DEPENDENT / OPERATOR_SETUP**으로 유지.
- **검증된 소스 변경 수락:** PR #96 정확 HEAD `54970032bb4363f2033c7ef55386aa2d8b7d4448`, [push CI #44043559163](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043559163) / [PR CI #44043640615](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043640615) Python 3.11/3.13 각 **1,837 PASS**, AST **87 modules/95 sites/0 unclassified**. `main` squash `d589eaf5e377439cb6dfcf6eb683321695f188e9`, [postmerge CI #44043854728](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043854728) 두 버전 **GREEN**. 새 통합/내부 증거 참조 수정 부분은 **SOURCE_READY / SYNTHETIC_VERIFIED**, P0-5/6 이슈 전체는 **PARTIAL / OPEN**. 실장비 시험 0건, `PREDEPLOY_P0_COMPLETE` 금지. P0-G #79 Rulesets `[]`, main `protected=false`, 최초 미니PC 설치 BLOCKED.
- **상세:** [P0-5/6 오프라인 통합 계약](audits/P0_5_6_SIGNED_OFFLINE_INTEGRATION_CONTRACT.md).


## P0-5 Docker GET-only 서버 측 차단 계약 및 P0-6 게스트/서비스 E2E 확장 (Issue #84)

- **변경 분류:** ACCEPT_PREDEVELOP / 헌장 §2(3) 게스트 Docker·Compose·볼륨·네트워크 메타데이터 및 §3 VM/LXC별·서비스별 기술 문서. 기존 `guest_readonly_collector._docker_get()`의 4개 고정 GET은 *클라이언트* 제한이고 운영자가 별도 제공해야 할 root-owned 프록시 자체의 요청 거부·민감정보 전송 최소화 소스 계약이 없었던 공백을 보완.
- **최소 소스 범위:** `docker_proxy_guard.py` 신규: 4개 정확한 HTTP/1.1 GET·헤더·본문 없음만 허용, POST/DELETE/exec/inspect/요청 파이프라이닝/비정상 JSON 거부, Docker 이미지·컨테이너·볼륨·네트워크의 보고서 필요 필드만 최소화. AF_UNIX 한 요청·SO_PEERCRED 고정 비root UID 검사, 위조/오류 시 generic 403/503. `ops/worker`, `ops/ssh`, `ops/broker`, charter/workflow/자동 배포 통제 변경 없음. 신규 소스는 기존 자동 worker 정책상 **L3/자동 배포 금지** 확인.
- **RED:** 테스트 우선 커밋 `d75be49908d93b6a9d3a44cf1c3ead7a81bfa4c1`, [Actions #44049317453](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44049317453) 신규 프록시 모듈 미구현으로 실패.
- **P0-6 보강:** 고정 GET→응답 PII 투영→기존 `docker_inventory`→서명된 P0-1 VM 증거→`assemble_signed_reports`→Docker/Compose 서비스·볼륨·네트워크 관계 Private MD/JSON→`write_reports`/`verify_run`/`export_safe_bundle` 종합 합성 E2E 검증. 컨테이너 GET 실패 시 `None/UNKNOWN` 보전, 외부 요약에서는 서비스·이미지·볼륨 이름 및 원본 키/환경변수·호스트 경로 비노출. 아직 실제 스토리지/RAID/SMART/PBS 복원 E2E 범위를 완료했다고 주장하지 않는다.
- **GREEN:** PR [#98](https://github.com/mozzibara/PVE-DeepAudit/pull/98) 정확 HEAD `be13503a92bc11bb6379eb18842d123d8a273268`, [push CI #44050161260](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050161260), [PR CI #44050170155](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050170155) Python 3.11/3.13 각 **1,848 PASS**. squash main `de0a4d01866709e1bbbaf9e0ff191abd83d15373`, [postmerge #44050320426](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050320426) GREEN. AST **88 production modules/95 persistence sites/unclassified 0**.
- **수락:** 새 proxy guard의 요청/응답/UID 보안 계약 및 연동 E2E는 **SOURCE_READY / SYNTHETIC_VERIFIED**. *실제 Docker API root socket을 여는 독립 upstream backend·root-owned listener/OS sandbox·실제 권한·서명·전송·Docker API 응답·운영자 설치*는 소스에 구현/설치하지 않음. 별도 운영자 검수 없이 전체 GET-only 프록시가 운영 강제 중이라고 표시 금지.
- **차단 상태:** GitHub Rulesets `[]`, main `protected=false`; P0-G #79 **BLOCKED_OPERATOR_SETUP**. Issue #84 **PARTIAL/OPEN**, `PREDEPLOY_P0_COMPLETE=FALSE`, 실제 미니PC 최초 설치 **NOT_INSTALLED/BLOCKED**. 운영 PVE/게스트/스토리지 변경·실측 0건. [세부 계약](audits/P0_5_DOCKER_PROXY_GUARD_CONTRACT.md).


## P0-6 RED/GREEN 복구 및 통합 소스 수락 (2026-12-01)

2026-12-01 KST: 기존 Private CI 러너 미할당 장애 후 운영자가 개발 기간에만 Public으로 전환. 정확한 PR #100 HEAD의 push/PR CI가 복구되었고 PR #100 및 합성 통합 검증 PR #101을 main에 병합했다. 최신 검증 소스 `6750ca9b87126806285eb55fd6e5af271a95c261`, [main CI #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088), Python 3.11/3.13 각 **1,852 PASS**, 21/21 steps/job, AST 88 modules/95 persistence sites/0 unclassified. **P0-1~P0-6의 명시된 bounded source/synthetic 계약은 수락**하되 P0-G 독립 관리자 보호 및 설치용 독립 서명/권한·복구 계약 실증은 미완료. 설치 후보는 위 소스 SHA(서명된 설치 승인은 아님); 실제 배포 대상은 최종 승인에서 별도 고정. `PREDEPLOY_P0_COMPLETE=FALSE`, `NOT_INSTALLED/BLOCKED`. [최종 소스 수락 기록](audits/P0_PREDEPLOY_SOURCE_ACCEPTANCE_2026-12-01.md). 아래 과거 PR 기록은 역사적 스냅샷이다.

- PR #100: RED `0ba4fef689dbf1704251f9cf7a3e72f9711b6aa9` [#44051892738 attempt 2](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44051892738/attempts/2) 실제 단언 실패; 3.13 fail-fast 취소. 정확 HEAD `c34a49a6df12226d6fbe638a10e0fea157029a50` [push #44055043985](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44055043985/attempts/2) / [PR #44055052269](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44055052269/attempts/2) GREEN. Squash `bceb127275d8ad615d8c52211481a19892fe3a59`, [postmerge #46671751925](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46671751925) 각 1,851 PASS.
- PR #101: 기존 테스트 보존, production PBS/network/Docker projection을 동일 storage/SMART/RAID/backup + signed VM/LXC run에 연결하는 추가 테스트만 작성. 첫 CI GREEN(재현된 신규 production defect 없음). HEAD `e458be8340d7db6177680dde7ebd75ba6fbb9818`, [PR CI #46672255998](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672255998), main `6750ca9b87126806285eb55fd6e5af271a95c261`, [postmerge #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088) 각 1,852 PASS.
