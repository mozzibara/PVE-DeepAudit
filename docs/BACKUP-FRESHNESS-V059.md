# v0.5.9 — Per-guest operator-defined backup freshness (UP48-sentinel-dates)

## What is verified

A private, explicit **per VM/LXC** recovery-point age threshold is compared
against time-stamped backups visible to the current PVE caller. This extends
the prior global default age rule and prevents a backup schedule configuration
from being interpreted as actual successful backup data.

A current visible artifact is **not** evidence of backup integrity,
PBS data verification, offsite replication, successful restore, or full PVE
backup visibility. Restricted `/storage` or `/vms` effective ACL, disabled
storage, missing/failed storage content, incomplete VM inventory, stale
visible artifact with possible hidden newer archives and bad clock timestamps
all produce UNKNOWN rather than a confident overdue/missing verdict.

## Private opt-in policy file

Create a non-symlink regular JSON file with mode **0600**, at an absolute path
on the scanning host:

```json
{
  "schema": "pve-deepaudit-backup-expectations-v1",
  "guests": [
    { "type": "qemu", "vmid": "101", "max_age_hours": 24 },
    { "type": "lxc", "vmid": "102", "max_age_hours": 48 }
  ]
}
```

```bash
chmod 600 /root/backup-expectations.json
sudo .venv/bin/pve-deepaudit scan \
  --output /var/lib/pve-deepaudit/runs \
  --backup-expectations-file /root/backup-expectations.json
```

Limits: 1–64 unique guest entries; `max_age_hours` 1–8760.
The scanner reads the file once through descriptor-backed, non-symlink,
regular-file validation. It saves the SHA-256 and declared guest count,
not the original file or path; persisted reports include only VMID,
policy age threshold, observed age/status, and cited evidence IDs.

## Decision table

| Evidence | Output | Severity |
| --- | --- | --- |
| Current valid visible backup artifact | `observed-within-window` | No new finding; restore NOT proven |
| Old visible artifact, complete enumerated storages and required effective ACL | `visible-recovery-point-overdue` | Warning in caller-observed scope |
| No visible backup, complete enumerated storages and required effective ACL | `no-visible-recovery-point` | Warning in caller-observed scope |
| ACL incomplete, malformed timestamps, future timestamps, missing storage, or guest inventory gap | `unknown` | UNKNOWN |
| No operator-provided policy | `not-collected` | No policy finding |
| Malformed/inaccessible private policy | `unknown` | UNKNOWN + fixed, non-sensitive error |

Regression tests: `tests/test_upstream_v059_backup_expectations.py`; CI includes
installed CLI, 0600 private policy mock scan, and saved evidence hash check.

## What remains partial

- No independent archived backup restore, no PBS verification truth, no
  cross-datastore/namespace/offsite copy proof.
- PVE 8/9 live privilege/format acceptance remains P0 pending.
- Per-guest policy is an operator-supplied assertion; it does not prove that
  the requested backup schedule was actually enabled or correctly executed.
- The feature tracker remains at 70 open: `UP48-sentinel-dates` moved
  **missing → partial**, not fully implemented.
