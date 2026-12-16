# MVP02 Increment 07 — C06 offline fixed collector integration

Parent: c0771a0f40c029b0cf2ee801afe2c835cbe8565e (I06 independent CI accepted; PR #161 receipt 7687999815). Scope V2 unchanged. MVP01 frozen; STEP12 complete; production HOLD; auto deploy DISABLED.

## Implemented

- Separate C06 finite plan and private session ledger. Fixed registered Host vectors and guarded Guest vectors are the only evidence identities. R0 captures node/resource inventory and generation guards; R1 gives all eligible targets a round-first opportunity without the old 8-Guest/900-operation admission cut; R2 and R3 schedule the existing detail and appliance probes; R4 schedules existing bounded backup pages; R5 emits Host, Guest and combined summary reports. No arbitrary argv admission.
- Work identity binds profile, target, generation, source and page. Guest pre/read/post checks deny generation drift; uncertain targets are blocked without stopping unaffected targets. Non-running or unavailable targets keep explicit dispositions.
- Private append-only metadata, segmented streams, per-command digest, chain, output and storage limits; independent fixed child verifier recomputes plan, captures, dispositions and reports from Raw, rejecting mismatched or extra files. No replay collection. I03 guest projection helper reused; legacy raw entry rejects C06 plans. MVP01 engine unchanged.
- Optional bounded synthetic transport uses I06 gated subprocess with a fixed byte-echo program; it does not execute the registered PVE vectors. Default synthetic transport uses fixture bytes. Report explicitly marks fixture-only, actual_pve=false, full_inventory_verified=false. No operational admission or Native/CLI activation.

## Local evidence

41/41 MVP02 tests passed (5 new collector tests, 58.313 s for entire suite); seven static audits passed: source inventory, command evidence routes, direct evidence, persistence sinks, Native boundary, report contract v0534 and report semantics. Persistence 191/191, 100 modules, zero stale/unclassified. New tests cover two eligible plus one stopped Guest with projection and Raw tamper rejection, 64 eligible Guest and >900 plan units with fair R1 opportunity, generation drift without blocking unaffected targets, gated fixture transport and legacy rejection. Storage geometry is mocked in tests, not relaxed in product. Hosted CI for this candidate is not yet accepted.

## Remaining boundaries

C06 PARTIAL / OFFLINE_INTEGRATION_PASS. Fixed production vector dispatch, trusted admission, real delegated cgroup binding for the integrated path, outer deadline/watchdog, dynamic pressure/rate and batch checkpoint contracts, sealed partial/interrupted capture, fuller paging/discovery and combined cross-links remain open. R0 inherits a 256-target inventory bound; R4 is fixed bounded Host backup pages, not arbitrary complete pagination. The bounded fixture worker accepts at most 16 KiB synthetic bytes. QEMU large-plan coverage is not live QGA completion evidence. Existing Host and Guest projectors are reused, not full new domain coverage. Real TEST-01 replay unverified; M02-02 OPEN; C07-C16 and Native production profile/download pending. No actual PVE access, installation, operational signing/key creation/evidence transfer, Main merge or release authorized or performed.
