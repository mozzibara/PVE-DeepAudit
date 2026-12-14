# MVP02 Increment 03 — C01–C05 versioned offline integration

Status: SYNTHETIC_INTEGRATION_PASS / FULL_REGRESSION_PENDING / NOT_OPERATIONALLY_ADMITTED.

## Baseline and authority

- Development parent: 9c05fab93de3a8d5141302f40ab29a92fbbdac35 (tree 2bb2dad448c9dbbbd7092e4dd55d3a3e58fab375).
- Historical Main: 3a0a73f4ecfce6ba5ddd919d83247b0345be5bce (tree 68ce75bd62001bc3cde86a957fc7f9244ceec6b2).
- Scope: MVP02-SCOPE-V2, blob c9d14300235bd33263f43160d6d7a95d15ee490e. Existing approval boundaries unchanged.
- Historical source recovered from Main Actions run 49118762740, artifact 16678039751, outer SHA-256 f03b24a81d6c6d8c894a12797b632c3f4152889880add9ee15d6958b766bd148. Inner archive checks passed; reconstructed Git tree matched Main.
- No PVE access, installation, signing, release, merge, production action or actual audit. All new Raw and Report data were synthetic local fixtures; no private evidence uploaded.

## Implementation

- Keep historical local_audit.py byte-identical (blob 014d53320c2ca24d1f8edb0158b41baf2294bd9b, SHA-256 c24cdfebe5fcf7727366603cbe10719ede2a967d4c0860130ac29937bc8de4eb). Historical reports include the source digest; editing that file directly would break report identity.
- mvp02_local_audit.py specializes the version-dependent reachable functions while sharing reviewed fixed registry, identity guards, segmented sinks and paging machinery. New manifest/report schemas, profile mvp02-projection-v1, registry contract and composite analysis source digest. This separated path includes substantial copied version-sensitive logic and must be kept under differential review in C06.
- C01: explicit PVE text QGA completion parser used in guest read and follow-up routing; missing optional truncation flags accepted only when other completion evidence qualifies. Truncation and target guard denial retained.
- C02/C04: opt-in typed unit validation and independent source projection in Host and Guest; legacy parser default unchanged. Malformed or ambiguous units are rejected; service failure does not downgrade an observed timer source.
- C03: recognized package-gated route applicability, not a global application absence claim. Complete package evidence can mark an unlaunched denied route NOT_APPLICABLE; incomplete evidence stays UNKNOWN; actual denial/budget/launch failure retained. Original raw capture disposition remains visible.
- C05: reported block inventory and evidence-linked report pages retain virtual classes, size, reported parent, flags and alias contradictions; no physical identity or SMART authorization implied.
- Only SYNTHETIC_FIXTURE admission, no bound runtime context, no live CLI/Native dispatch. Default capture raises; tests explicitly inject synthetic stdout. No new command vectors or execution authority. Safe export for the new profile is not implemented.
- Persistence sink audit registers the separate nonblocking directory flock call site; no new raw data sink.

## Executed offline evidence

| Verification | Result |
| --- | --- |
| Exact historical C01–C05 RED | 5 expected assertion failures, 0 errors |
| New integrated tests | 5 passed |
| All I01–I03 tests, including two historical boundary tests | 19 passed, final run 19.974 seconds |
| Historical same-Raw independent replay | Host, Guest and combined Report: 47 files / 77,184 bytes exactly equal; original reports verified by candidate legacy engine |
| Affected existing shared regression | 133 executed, 131 passed, 2 skipped |
| Existing test_local_*.py discovery | 324 discovered; 61 passed before explicit interruption, remaining not accepted |
| Separate targeted historical tests | 3 passed (R34 Systemd, R34 QGA optional OS identity, personal coverage) |
| Persistence AST | 176/176 reviewed, zero unclassified/stale |
| Native, command route, direct evidence audits | Passed |
| Semantic fields / envelope | 768 / 34 checked, zero missing/unproven |

The RED and independent equality checks used the restored historical source and synthetic fixtures in separate local processes. The private actual TEST-01 archive was not available for new replay; original evidence acceptance is not extended. Partial test execution is not full CI PASS.

## Candidate blobs verified against local tested files

- src/pve_deepaudit/mvp02_local_audit.py: 301ad62fc70e2bc1b12f22d91bffe69314ff723d
- src/pve_deepaudit/mvp02_projection.py: 0e9bbeae9ae380279afeabd130727ee0a43adb06
- src/pve_deepaudit/guest_readonly_collector.py: 8666bfcab8182a0ae97fa216a22ce03c9504055c
- tests/test_mvp02_integration.py: a304ddaf66411c2b9ca376604316378668a0c04f
- tools/audit_persistence_sinks.py: e7db3b4b1582ef7fddbf46d4cb122e201e05ec21

## Residual and next gate

C01–C05 offline synthetic integration is implemented; final T01–T05/V acceptance, full legacy suite, exact-head hosted CI, actual TEST-01 replay and real environment validation remain open. C06 is not connected to this engine; the copied legacy budget/scheduling internals do not constitute the 24-hour low-resource runtime. Native/CLI/profile dispatch, signed plan binding, safe export and C07–C16 remain pending. Production HOLD; MVP01 FROZEN; STEP12 COMPLETE. No change to Main or authorization.
