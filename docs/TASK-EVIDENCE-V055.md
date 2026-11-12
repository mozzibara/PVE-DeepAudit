# v0.5.5 — PVE task evidence pre-persistence privacy boundary

**Source reviews:** PVE `pve-manager` task index/status/log GET API and
`rcourtman/Pulse` bounded history/agent identity behavior (upstream current tree SHA
`c5a0fa930d351a6661e200d4556e16cbe0898e8a`). Continued from
`main@92ed439e0055e52a690e30c883f29f2a99298419`.

## Previous defect

Prior releases issued only allowed read-only `pvesh get` commands, but
`EvidenceStore.record` serialized **raw command arguments**. For
`/nodes/{node}/tasks/{UPID}/status` or `log`, this included the UPID
with node, user realm, VM ID and timestamp metadata. The raw task-index
response itself also carried UPIDs, and generic secret scrubbing did not
remove them. The previous claim that UPIDs never entered saved evidence was
therefore not fully justified.

## Updated boundary

1. Task index responses are projected to a fixed schema: SHA-256 task ID,
   known type, safe start timestamp and normalized status/exitstatus. User,
   free-text errors, token-like metadata and unrecognized keys are excluded.
2. Task status and log GET responses are minimized to known exit codes and
   limited backup completion/failure event phrases. Arbitrary log lines are
   not persisted.
3. All persisted evidence `argv`, `stdout` and `stderr` have a final
   raw-UPID sanitizer even if another command produces a task identifier.
4. Raw task identifiers are retained in a **process-memory-only** private
   collection field solely to issue the next read-only PVE GET. They are
   not in the evidence manifest, raw JSON, report or reproducible scanner
   outputs. Note that a privileged process memory dump can still reveal them.
5. A maximum of eight task GET status/log pairs are selected from up to
   five visible task pages. Newest page receives first four candidates,
   each other visible page one candidate, then remaining slots are filled
   from newest unselected tasks. Repeated UPIDs are deduplicated. Data
   remains strictly permission-scoped and bounded to 90 days/5x200 rows.
6. Task index SHA-256 identifiers are used to attribute observations to the
   correct task. Legacy fixture behavior remains only as backwards-compatible
   in-memory decoding.

## Limits and acceptance

The reduced log projection deliberately loses diagnostic context: operators
must inspect original logs through PVE's authorized UI when needed.
No independent backup restore, complete task history, or full-PBS
verification is implied. If a task page is malformed, it fails closed and
coverage stays incomplete/unknown. Old evidence generated before v0.5.5
may still contain raw UPIDs and must not be treated as sanitized.

Regression: `tests/test_upstream_private_task_evidence.py`.
CI must pass on Python 3.11 and 3.13, including mock unprivileged scans.
Actual PVE 8/9 data-minimization and guest/operator permissions must
still be evaluated on a real host before production acceptance.
