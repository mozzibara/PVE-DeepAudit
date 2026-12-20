# MVP03-W2-MINIMUM-PRIVACY-ALLOWLIST-V1 — Owner approval record

- Date: 2026-12-20 KST
- Decision: APPROVED_FIELD_POLICY_BOUNDED / NO_LIVE_AUTHORITY
- Scope: W2 C02/A01/A02, T06/T07/T14/T17 only; DEEPAUDIT-LEAN-DELIVERY-V1, UC-R2, existing Native admission and resource contracts remain binding.
- Product reference: 03510c9ef824d9f0405349727d483319407e23b3 / tree 2b731d9df0bf2364d3c829b4eb613138dbd89d6d.
- Governance parent: 6cef917954e01e11de36af5154a58413cdf78234

## Owner approval (verbatim)

> MVP03-W2-MINIMUM-PRIVACY-ALLOWLIST-V1의 P 및 T 항목과 S1/S2/M/Z 제한을 승인합니다. E 기존 계약과 X/D 차단을 보존하고 공식 Governance에 반영하세요. 실제 운영 승인은 별도로 유지하세요.

## Normative field table and exact identity

The complete [original reviewed proposal](./MVP03-W2-MINIMUM-PRIVACY-ALLOWLIST-V1-PROPOSED.md) is incorporated by reference, unchanged, including every field row, fixed source, type, projection, qualification, size bound and exclusion in sections 1–9. Original UTF-8 bytes: 23,220; 147 lines; SHA-256 `af4bd2ed36f2be9484f6a49e210e745358c7e78360299f540cca91fb690d3d61`; Git blob `5c6b4c2a6d1525351c8b2c5e638a9eca55698e4e`. Its historical PROPOSED / OWNER_FIELD_APPROVAL_PENDING wording records the pre-approval state; this approval record supersedes only that pending decision status, not the field list or any implementation, version, acceptance, export or live gate.

| Class | Binding disposition |
|---|---|
| P | APPROVED_BOUNDED for the exact normalized fields, scope and fixed sources specified in the original. S1→S2 only; Z applies. Code/schema/route/replay/synthetic and exact CI acceptance still required before activation; no actual collection authority. |
| T | APPROVED_TRANSIENT_ONLY as specified, M only; no persistent raw identity, raw values, alias/hash of disallowed identity, or export. |
| E | PRESERVED, original route-specific existing permission and export contract only, no expansion. |
| X | DENIED, unchanged; no new capture/persistence permission except the explicitly narrow T distinction in the approved text. |
| D | DEFERRED, unchanged; conditions not established, no implied authorization. |
| S1/S2 | Exact existing private C06 projected capture and private report sinks, restrictive permissions and ledger/replay provenance, no new sink. |
| M | Bounded in-memory processing only, no raw logging/temp files/diagnostics/artifacts. |
| Z | No Safe/Public/AI Export, GitHub, Linear, external transfer or telemetry of actual P/T values. Actual R07 private archive retrieval remains separately gated; R07 is not a redaction mechanism. |

Existing approved identities, E values, and current source projection are not widened by inference. The new CC/G route design remains subject to version-specific official schema/source, fixed invocation registration, guard and safety review, negative tests and relevant exact-candidate acceptance. Approving this field list is not route activation, proof of installed-version support, or permission to obtain actual data. Unsupported, absent, ambiguous, stopped, locked, changed and deferred values remain explicitly qualified. No new approval of secrets, raw paths, MAC/IP, opaque identifiers, full config or arbitrary commands. New field/type/route/export expansion requires separate owner approval.

## Execution and acceptance boundary

Only the field-policy decision is approved. Offline implementation and synthetic validation remain within existing W2 development scope; actual PVE/PBS/SSH access, install/update/audit/signing, permissions, actual replay/export/retrieval, Main merge and release require separate authority. No automatic deployment. Existing one collector, 24h/23h/1h, CPU25%, 600s batch, CPU60/90s, memory256/512MiB, swap0, PID32, raw4GiB/total6GiB, reserve max(2GiB,10%), metadata64KiB retained.

Current W2 implementation is PARTIAL_IMPLEMENTATION / Acceptance OPEN / BAK-20 In Progress. Exact 03510c9e CI 8/9 workflows and 12/14 jobs success, dedicated Python 3.13 tests WALL_TIMEOUT 600003/600000ms and dependent Python 3.11 not executed. RR06 OPEN; existing W1 equivalent acceptance applies only to its exact candidate, not this one. [Independent review](https://github.com/mozzibara/PVE-DeepAudit/pull/164#issuecomment-7883893243). MVP01/MVP02 frozen, W1 bounded acceptance, Main 9cda842fd0dfcc6d60aa2d960796c7686d25240c unchanged. Production HOLD; Auto Deploy DISABLED.

This document is an owner-approved Governance decision, not a product or operational acceptance. The original proposal is retained byte-for-byte for verification.
