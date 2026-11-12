# PVE DeepAudit v0.5.1 — external recovery assurance format

This is an **operator-provided evidence declaration**, not a backup, a real
PBS API integration, a cryptographically signed statement, or a performed
restore test. It contains **no credentials, comments, file paths, keys, notes
or arbitrary metadata**.

## Example input

~~~json
{
  "schema": "pve-recovery-assurance-v1",
  "source": "operator-attested",
  "observed_at": "2026-11-12T00:00:00Z",
  "host_config": {
    "latest_archive_at": "2026-11-10T00:00:00Z",
    "second_copy_at": "2026-11-10T01:00:00Z",
    "encrypted": true,
    "restore_plan_at": "2026-11-01T00:00:00Z"
  },
  "pbs": [
    {
      "datastore": "backup-pbs",
      "verify_result": "ok",
      "last_verify_at": "2026-11-10T01:00:00Z",
      "last_gc_at": "2026-11-10T02:00:00Z",
      "last_prune_at": "2026-11-10T03:00:00Z",
      "second_copy_at": "2026-11-10T04:00:00Z"
    }
  ],
  "restore_tests": [
    {
      "target": "qemu/101",
      "result": "pass",
      "last_success_at": "2026-10-01T03:00:00Z"
    }
  ]
}
~~~

These values are a **non-operational illustration**, not observed host data.
A host configuration archive may contain access keys; only record its
timestamp/coverage metadata here, never the archive or its location.

## Import

~~~bash
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs \
  --recovery-evidence nas=/absolute/private/recovery-status.json
~~~

The JSON parser enforces a 256,000-byte cap, UTC-aware ISO 8601 timestamps
and exact key allowlists. Invalid, duplicated, oversized or symlinked inputs
are rejected. The scanner stores only a validated projection and SHA-256
of original input. Source authenticity cannot be inferred from its hash.

## Interpretation

- Host configuration backup: age over 30 days triggers an externally
  reported warning; missing status remains unknown.
- PBS verify: last successful verification over 30 days is reported stale;
  failed results are warnings; no result stays unknown.
- PBS prune and GC: missing dates are unknown; age over 45 days is
  externally reported stale, not proof that cleanup is needed.
- Secondary copy: missing is unknown. An observed time does not prove the
  second copy can be used for a disaster recovery.
- Restore drills: last success over 180 days is stale; a missing attempt
  cannot be treated as a successful restore.

No PBS authentication, backup creation, prune, garbage collection, restore,
QGA execution, guest lifecycle, SMART self-test, RAID mutation or host
configuration change occurs through this importer.

**Actual Proxmox 8/9 and independent PBS restore verification remain pending.**
