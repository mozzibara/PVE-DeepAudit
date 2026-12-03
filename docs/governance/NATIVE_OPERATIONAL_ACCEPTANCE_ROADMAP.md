# Native operational acceptance roadmap — post v0.5.45

This is a post-install plan under PROJECT_CHARTER.md sections 2–7; it supersedes
historical NOT_INSTALLED statements only for the reported v0.5.45 installation.
Issue #84 stays OPEN; P0-G remains RETIRED. Prior records are immutable.

| Gate | Work and acceptance evidence | Authority/status |
|---|---|---|
| O-0 | Exact source/CI, signed release and single baseline audit; local report integrity and safe export | v0.5.45 reported PASS; v0.5.46 candidate not deployed |
| O-1 | Resolve observed collector gaps; fixed commands and bounded raw capture, strict projector, distinct unavailable/unknown; compare same probe contracts, reject any metadata mismatch | source candidate; CI then separately approved signed live audit |
| O-2 | Enumerate every discovered guest including stopped guests; compare configuration/current/pending with bound inventory; explicitly record not collected or unavailable per guest | existing host inventory plus real guest evidence required |
| O-3 | Use existing signed, authenticated challenge-bound guest evidence protocol and minimal nonprivileged collector; verify identity, replay rejection, package/runtime/service/storage relationships and per-guest technical documents; no arbitrary agent exec, no automatic installation or starting guests | EVIDENCE_DEPENDENT; operator must approve access/profile |
| O-4 | Verify authenticated PBS read-only profile, TLS trust, exact datastore/namespace scope, jobs and snapshot/group/file metadata; cross-check PVE backup scope and history; no secret export | EVIDENCE_DEPENDENT; separate operator approval, no writes |
| O-5 | Correlate backup schedule, inclusion, storage content, history, retention, verification and independent copy; record restore proof only from authorized independent evidence; no automated restore/prune/verify job creation | EVIDENCE_DEPENDENT; actual restore outside automatic authority |
| O-6 | Complete host and guest/service report scope; local restricted detailed documents, safe external summaries; separate package presence, active use, applicability of versioned advisories, and unknowns | EVIDENCE_DEPENDENT; no unverified CVE/health claim |
| O-7 | External AI off host, only verified minimal safe bundle and closed request IDs; independent local verification, finite rounds, refusal on malformed response, no arbitrary commands/credential exposure/model install | EVIDENCE_DEPENDENT; separate operator authorization, no autonomous production deployment |
| O-8 | Inspect every coverage area and deliver architecture, host/guest/service Markdown+JSON, evidence integrity, observed contradictions, normal/risks/unknowns and limits; assign charter final verdict | INCOMPLETE until actual gates or explicit scoped limitations |

At each gate keep separate source-ready, synthetic-verified, live-observed and
accepted scope. Stop on missing evidence, scope drift or security boundaries;
do not repeatedly scan without new information. Do not change PVE/guest/PBS settings
or broaden root authority. Use one signed transition and one audit only when
separately authorized. Do not infer backups are restorable, unknowns are healthy,
or external AI attestation from local hashes. Final classification must be
COMPLETE_WITHIN_VERIFIED_SCOPE / COMPLETE_WITH_LIMITATIONS / INCOMPLETE / BLOCKED
with explicit outstanding limitations. No actual operational action authorized here.
