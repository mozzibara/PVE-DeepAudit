# v0.5.25 — Cross-domain UNKNOWN propagation audit and repair

Baseline: `main@d91a48cac9a00ef78e09c41b7fef3ecf9289cb4f`, v0.5.24.
Goal: **UNKNOWN is not SAFE, COMPLETE or a successful diagnostic observation**.
Scope: bounded PVE guest pending/current, PVE backup/guest coverage,
PBS GET and group metadata, derived P0 status metrics, and portable
JSON/Markdown/HTML. This audit does not change Proxmox commands or expand
read privileges.

## Method and evidence

1. Trace collectors to in-process projections, source-specific findings,
   `checks.findings_for`, `cli.scan`, `privacy_projection.project_portable_report`,
   then `reports.write_reports`.
2. Add synthetic counterexamples **before** production corrections:
   `tests/test_unknown_propagation_v0525.py`.
3. RED CI: [run 43387001303](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43387001303)
   reached unit tests and failed while the original implementations remained
   unchanged. Intermediate failed runs include tests that used a non-HMAC
   pseudo-key (correctly redacted as private) and asserted unescaped Markdown
   rule IDs; these synthetic fixtures were corrected without relaxing either
   security feature.
4. GREEN pre-release CI: [run 43387971396](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43387971396)
   passed the full Python 3.11/3.13 suite including original privacy and
   immutable-command-allowlist tests. Final release HEAD and post-merge main CI
   require independent verification.

## Confirmed propagation defects

| Source | v0.5.24 failure | v0.5.25 invariant |
| --- | --- | --- |
| PVE guest inventory | All command GETs `ok` could give domain `guests=complete` while `guest-inventory=partial` and API/qm/pct identifiers disagree | Downgrade `guests` domain to `partial` when inventory reconciliation fails |
| Backup analysis | `BACKUP_JOBS_UNKNOWN` or similar UNKNOWN rule could coexist with `backup=complete` if source commands succeeded | All `BACKUP_*`/`PBS_*` semantic UNKNOWN findings from host analysis downgrade backup coverage |
| PVE current | `{"status":"unknown"}` or `{"qmpstatus":"unknown"}` projected as successful runtime metadata | Unknown-only status is rejected; recognized state or numeric gauge required |
| PVE runtime evaluator | HTTP `ok` plus incomplete projected summary could increment success and suppress unknown findings | Counts valid semantic data; invalid/failed/omitted results produce `GUEST_RUNTIME_PROBE_UNKNOWN`; gauges-only state produces `GUEST_RUNTIME_STATE_UNKNOWN` |
| PBS collector | Top-level `pbs_readonly.status=partial` was constant even when every GET failed | Reconcile status against validated collected metadata, producing `unavailable` when nothing is observed |
| PBS group inventory | `snapshot_count_complete=false` retained in JSON but no dedicated UNKNOWN finding | Emit `PBS_GROUP_SNAPSHOT_COUNT_UNKNOWN` with counts only, no identities |
| PBS coverage | Entries existed but all had `status=unknown`: `partial` incorrectly suggested an observation; group with missing `backup-count` was counted successful | Only validated group totals increment `successful`; missing counts increment `incomplete` but remain observed metadata. All failed items are `unavailable` |
| Derived P0 sources | A source `status=None`, `unavailable`, or unexpected string could increment `successful=1` through `not in ("unknown","not-collected")` | Enumerated observation states only; missing/unsupported states count zero success |

The `successful` counter means a **schema-valid observation of that
specific metadata field**, not a healthy VM, successful backup job or
restore/integrity proof. The status `partial` is an explicitly bounded
observation; it never means complete access to other ACL principals or
datastores.

## Propagation contract

- Raw response fails, schema rejected, ACL denied, or unsupported format:
  `unknown/unavailable` source; **no invented zero/healthy value**.
- Source has valid metadata but a nested count is missing: `observed`
  metadata, `incomplete > 0`, `successful=0` for that count-specific
  coverage, and explicit UNKNOWN finding.
- The PVE 256-guest cap remains enforced; omitted guest probes are explicitly
  marked and cannot produce full-guest coverage.
- PBS job state, verify state, chunk integrity and restore outcome remain
  logically distinct; none is inferred from a metadata GET.
- `project_portable_report` keeps actual JSON nulls and false uncertainty
  flags. Markdown rule IDs are escaped as Markdown, not removed. Reports
  preserve UNKNOWN severity and evidence references.
- Preserve report-time per-execution HMAC pseudonyms, output redaction,
  strict TLS/credential handling, bounded response size and all read-only
  command guards.

## Regression scope and limits

Tested: mismatched guest inventories; semantic backup UNKNOWN; pending/current
partial success; malformed pending summary; unknown-only QGA/PVE state;
PBS all-GET failure; incomplete PBS snapshot counts; unsupported P0 source
statuses; rendered JSON/Markdown/HTML showing UNKNOWN and null; prior tests.

Not tested here: a live PVE 8/9 host, actual PBS 4.2+, all possible ACL
combinations, server-specific unexpected schema variants, real guest-agent
timing, storage I/O, restore drills or host safety side effects. This audit
does **not** certify all ~70 modules have zero future UNKNOWN-conversion bugs;
it verifies the scoped P0 and directly connected report paths described above.
