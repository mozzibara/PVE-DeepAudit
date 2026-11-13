# PBS 4.2 read-only verification and prune job metadata (v0.5.23)

## Source-level scope

Baseline: main after PR #53, commit `a0a185e09fec2ad81ce8af694425be96f0e21592`.
This release corrects one existing PBS last-run parsing defect and adds a
separately opted-in configuration-only view. It does not run backup,
verification, pruning, GC, restore, or any mutating API.

| Upstream implementation | Method/path | ACL and behavior | DeepAudit |
| --- | --- | --- | --- |
| `src/api2/admin/verify.rs::list_verification_jobs` | GET `/admin/verify` | `Datastore.Audit` or `Datastore.Verify` on each job's datastore/namespace; reads configured jobs and job state files | Existing, corrected flattened `last-run-state` parsing |
| `src/api2/admin/prune.rs::list_prune_jobs` | GET `/admin/prune` | `Datastore.Audit` or `Datastore.Modify`; ACL-filtered; reads state files, does not execute prune | Existing, corrected flattened `last-run-state` parsing |
| `src/api2/config/verify.rs::list_verification_jobs` | GET `/config/verify` | `Datastore.Audit` or `Datastore.Verify`; config read only, permission-filtered list | New optional aggregate projection |
| `src/api2/config/prune.rs::list_prune_jobs` | GET `/config/prune` | `Datastore.Audit` or `Datastore.Modify`; config read only, permission-filtered list | New optional aggregate projection |
| `pbs-api-types/src/jobs.rs::VerificationJobStatus` / `PruneJobStatus` | N/A | Both `config` and `status` use Serde `flatten`. `last-run-state` is a top-level property | Parser fix and regression |
| `src/api2/admin/namespace.rs::list_namespaces` | GET `/admin/datastore/{store}/namespace?parent={ns}&max-depth=1` | ACL-filtered `DataStore::lookup_datastore(..., Operation::Read)` may touch datastore or perform I/O | Existing root one-level metadata; new explicit parent-scoped one-level opt-in, no auto-recursion |

Official sources:
- https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/verify.rs
- https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/prune.rs
- https://github.com/proxmox/proxmox-backup/blob/master/src/api2/config/verify.rs
- https://github.com/proxmox/proxmox-backup/blob/master/src/api2/config/prune.rs
- https://github.com/proxmox/proxmox-backup/blob/master/pbs-api-types/src/jobs.rs
- https://github.com/proxmox/proxmox-backup/blob/master/src/api2/admin/namespace.rs

These are source-level checks against upstream master as inspected on
2026-11-13. PBS version 4.2+ is required for additional config endpoints.
Versions, ACLs and serialization must still be rechecked on an actual PBS 4.2
installation. No live PVE/PBS acceptance was performed here.

## Implementation and semantics

`--pbs-job-config` is **off by default**. It requires `--pbs-url` and a
private `--pbs-token-file`, and optionally a trusted `--pbs-ca-file`.
The existing three admin GETs remain the baseline.

When enabled, the collector first calls `GET /version` and requires the
`4.2+` family. On a mismatch or failure, **neither config endpoint is called**
and coverage is UNKNOWN. If compatible, it makes exactly two additional GETs:
`/config/verify` and `/config/prune`. The URLs, HTTP methods, query options,
timeout, response size (256000 bytes), redirects and accepted payload shape
are constrained. No arbitrary per-job path, POST/PUT/DELETE or file downloads.

Only the following aggregate information is emitted:
- Visible job count, scheduled count, root vs scoped namespace count, and
  explicitly zero-depth count.
- Verify config: count effectively configured to ignore already verified
  snapshots and count with an explicit outdated-after value.
- Prune config: disabled count, counts of explicitly configured `keep-*`
  fields, count of jobs without explicit retention fields.

The separate `--pbs-namespace-children` flag requires `--pbs-inventory`
and at least one explicit, non-root `--pbs-snapshot-target`. At most eight
caller-selected parent namespaces can be inspected. Each query is constrained
to exact `GET /admin/datastore/{store}/namespace?parent={ns}&max-depth=1`.
No recursion, discovery-driven next-stage dispatch, or unapproved query
options are allowed. Returned children must either be the chosen parent or
one direct child, otherwise UNKNOWN is recorded. Datastore lookup with
`Operation::Read` can incur disk or remote I/O even though no mutation
is requested; the option is disabled by default. Returned names are
discarded before evidence persistence; any sensitive scope label is
execution-scoped HMAC. Root-only namespace inventory remains unchanged.

The optional per-snapshot HMAC now includes the selected datastore and
namespace scope in its preimage, preventing the same backup group and
timestamp in different namespaces from sharing a report identity.
This does not provide cross-server or cross-run identity continuity.
The PBS endpoint pseudonym also now uses a fresh execution-local HMAC;
the previous stable unsalted SHA-256 of an HTTPS origin could be enumerated
against candidate hostnames.

Task identifiers, job IDs, datastore names, namespace names, schedules,
free-text comments, auth header and TLS host names are never persisted.
The configuration projection stores neither a raw response digest nor a
reversible identifier. Existing evidence IDs are used for provenance.

A job without `keep-*` settings is reported as **UNKNOWN / review required**;
it is not interpreted as proof of immediate deletion or permanent retention.
Similarly, a returned empty list is never proof that all datastores or jobs
are visible. Permission-filtered lists are partial, including when 0 jobs
are returned. A successful job's last-run state is a historical task result,
not proof of the integrity of every backup chunk or a successful restore.

Unknown, partial or rejected schemas lead to UNKNOWN findings; raw exceptions
are suppressed. Flattened official PBS job states and older nested test
fixtures are both handled. If both representations appear together, the
ambiguous record is rejected. The existing snapshot metadata projection
remains independent and no cross-datastore or cross-namespace matching is
attempted without explicit, proven identity relationships.

## Validation

New tests: `tests/test_pbs_jobs_v0523.py` and `tests/test_pbs_namespace_children_v0523.py`.
They exercise the exact read-only allowlist, hidden identifiers, official
Serde-flattened statuses, strict validation, opt-in default, version gating,
ACL/transport failures, malformed data and persisted evidence leak scanning.
Existing `tests/test_upstream_pbs_readonly.py` and
`tests/test_pbs_inventory_v0520.py` remain regression gates.

Run locally:
```bash
python -m unittest discover -s tests -p 'test_pbs_jobs_v0523.py' -v
python -m unittest discover -s tests -v
pve-deepaudit scan --output ./audit-results \
  --pbs-url 'https://pbs.example.invalid:8007' \
  --pbs-token-file /absolute/path/to/readonly-token \
  --pbs-job-config
```
Replace the example origin with a trusted PBS host and review the token's
minimal `Datastore.Audit` grants. Never use a production credential in CI.

## Deferred and excluded

- **P1 / implemented, explicit-only:** one-level children beneath a caller-selected parent namespace, bounded at eight selectors and requiring inventory opt-in; no automatic walking.
- **P1 / deferred:** automatic multi-depth namespace traversal, verified complete namespace-specific group/snapshot coverage, scoped correlation to PVE backup records, and bounded historical tasks with pagination. These require additional datastore I/O, correct ACL scope and conservative incomplete-range handling.
- **Deferred:** declarative orphan/coverage comparison between PVE job
  policies and PBS namespaces. PVE storage IDs are not PBS datastore IDs,
  and PVE guest IDs alone cannot establish backup group identity.
- **Excluded:** manual `run` endpoints, `verify` execution, `prune`
  execution, backup/restore/download and all writes.
- **Live verification needed:** actual PBS 4.2 response schemas, effective
  token ACLs, slow/large job lists, TLS trust and PVE-to-PBS topology.

## Minimum live acceptance checklist

1. Use a deliberately scoped PBS 4.2 token with datastore audit privilege
   only, and a verified CA. Confirm host/namespace ACL filters.
2. Inspect all successful and denied GET results without logging credentials,
   datastore or backup names.
3. Confirm a known failed verify job appears as a warning, a never-run job
   remains UNKNOWN, and neither status is inferred as restore proof.
4. Confirm read-only semantics on the target PBS version and monitor I/O
   and datastore access, particularly for the separate inventory option.
5. Run evidence verification and inspect saved reports for raw identifiers.
