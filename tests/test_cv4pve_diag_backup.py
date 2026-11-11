"""Regressions from cv4pve-diag backup privilege and retention models.

Proxmox can return successful but permission-filtered empty storage results;
that must never be presented as proof of absence. Snapshot/restoration operations
are deliberately outside the allowlist.
"""
import json
import unittest
from datetime import datetime, timezone

from pve_deepaudit.backup import backup_checks, _parse_retention, _task_results
from pve_deepaudit.command import allowed

NOW = datetime(2026, 11, 11, tzinfo=timezone.utc)
UPID1 = "UPID:pve:00001234:00000012:673387C4:vzdump:101:root@pam:"
UPID2 = "UPID:pve:00001235:00000013:673387C4:vzdump:101:root@pam:"


def rec(eid, body):
    return {"id": eid, "status": "ok", "truncated": False,
            "_stdout": json.dumps(body)}


def scenario(storage="local", kind="dir", archive_list=None):
    return {
        "node-storage": rec("1", [{"storage": storage, "type": kind,
                                   "content": "backup", "active": 1}]),
        f"backup-content-{storage}": rec("2", archive_list if archive_list is not None else []),
        "backup-jobs": rec("3", [{"id": "schedule-1", "all": 1,
                                  "storage": storage, "schedule": "daily 02:00"}]),
        "backup-tasks": rec("4", [{"type": "vzdump", "exitstatus": "OK"}]),
        "cluster-storage-config": rec("5", [{"storage": storage, "type": kind,
                                            "prune-backups": "keep-last=3"}]),
    }


def ids(records):
    return {f["rule_id"] for f in backup_checks(records,
            [{"vmid": "101", "type": "qemu"}], now=NOW)}


class BackupPrivilegesTests(unittest.TestCase):
    def test_missing_permissions_cannot_prove_absence(self):
        records = scenario()
        rules = ids(records)
        self.assertIn("BACKUP_VISIBILITY_UNKNOWN", rules)
        self.assertNotIn("BACKUP_ARTIFACT_MISSING", rules)

    def test_partial_permission_does_not_allow_missing_claim(self):
        records = scenario()
        records["pve-effective-permissions"] = rec("6", {
            "/vms": {"VM.Audit": 1},  # VM.Backup absent
            "/storage": {"Datastore.Audit": 1,
                         "Datastore.AllocateSpace": 1},
        })
        self.assertIn("BACKUP_VISIBILITY_UNKNOWN", ids(records))
        self.assertNotIn("BACKUP_ARTIFACT_MISSING", ids(records))

    def test_all_effective_privileges_allow_missing_claim(self):
        records = scenario()
        records["pve-effective-permissions"] = rec("6", {
            "/vms": {"VM.Audit": 1, "VM.Backup": 1},
            "/storage": {"Datastore.Audit": 1,
                         "Datastore.AllocateSpace": 1},
        })
        self.assertIn("BACKUP_ARTIFACT_MISSING", ids(records))
        self.assertNotIn("BACKUP_VISIBILITY_UNKNOWN", ids(records))

    def test_storage_specific_grant_cannot_prove_no_hidden_backup_stores(self):
        records = scenario()
        records["pve-effective-permissions"] = rec("6", {
            "/vms": {"VM.Audit": 1, "VM.Backup": 1},
            "/storage/local": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
        })
        self.assertIn("BACKUP_VISIBILITY_UNKNOWN", ids(records))
        self.assertNotIn("BACKUP_ARTIFACT_MISSING", ids(records))

    def test_list_shaped_effective_permissions(self):
        records = scenario()
        records["pve-effective-permissions"] = rec("6", {
            "/vms": ["VM.Audit", "VM.Backup"],
            "/storage": ["Datastore.Audit", "Datastore.AllocateSpace"],
        })
        self.assertIn("BACKUP_ARTIFACT_MISSING", ids(records))

    def test_more_specific_acl_overrides_inherited_permission(self):
        records = scenario()
        records["pve-effective-permissions"] = rec("6", {
            "/": {"VM.Audit": 1, "VM.Backup": 1,
                  "Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
            "/vms/101": {"VM.Audit": 1, "VM.Backup": 0},
        })
        self.assertIn("BACKUP_VISIBILITY_UNKNOWN", ids(records))

    def test_allowed_apis_are_get_only(self):
        for url in ("/storage", "/access/permissions"):
            self.assertTrue(allowed(("pvesh", "get", url, "--output-format", "json")))
            self.assertFalse(allowed(("pvesh", "set", url, "--output-format", "json")))


class BackupPolicyTests(unittest.TestCase):
    def test_retention_parser_both_object_and_text(self):
        self.assertTrue(_parse_retention({"keep-last": 7}))
        self.assertTrue(_parse_retention("keep-daily=7,keep-last=3"))
        self.assertFalse(_parse_retention("keep-all=1"))
        self.assertFalse(_parse_retention(None, 0))
        self.assertIsNone(_parse_retention(None, None))
        self.assertIsNone(_parse_retention(None, "invalid"))

    def test_inherited_storage_retention_prevents_warning(self):
        records = scenario()
        self.assertNotIn("BACKUP_RETENTION_UNLIMITED", ids(records))
        self.assertNotIn("BACKUP_RETENTION_UNKNOWN", ids(records))

    def test_explicit_keep_all_on_local_storage_warns(self):
        records = scenario()
        records["backup-jobs"] = rec("3", [{
            "id": "job", "storage": "local", "all": 1,
            "schedule": "daily", "prune-backups": {"keep-all": 1},
        }])
        self.assertIn("BACKUP_RETENTION_UNLIMITED", ids(records))

    def test_pbs_keep_all_does_not_prove_no_external_pruning(self):
        records = scenario("pbs", "pbs")
        records["backup-jobs"] = rec("3", [{
            "id": "job", "storage": "pbs", "schedule": "daily",
            "all": 1, "prune-backups": {"keep-all": 1},
        }])
        self.assertIn("BACKUP_RETENTION_UNKNOWN", ids(records))
        self.assertNotIn("BACKUP_RETENTION_UNLIMITED", ids(records))

    def test_job_without_schedule_does_not_protect_vms(self):
        records = scenario()
        records["backup-jobs"] = rec("3", [{
            "id": "disabled-schedule", "enabled": 1,
            "storage": "local", "all": 1,
        }])
        rules = ids(records)
        self.assertIn("BACKUP_JOB_NO_SCHEDULE", rules)
        self.assertIn("BACKUP_POLICY_GAP", rules)

    def test_duplicate_schedule_detected_without_claiming_failure(self):
        records = scenario()
        records["backup-jobs"] = rec("3", [
            {"id": "a", "schedule": "daily 02:00",
             "storage": "local", "all": 1},
            {"id": "b", "schedule": " DAILY 02:00 ",
             "storage": "local", "all": 1},
        ])
        self.assertIn("BACKUP_SCHEDULE_OVERLAP", ids(records))

    def test_unavailable_config_is_unknown_not_unlimited(self):
        records = scenario()
        del records["cluster-storage-config"]
        self.assertIn("BACKUP_RETENTION_UNKNOWN", ids(records))
        self.assertNotIn("BACKUP_RETENTION_UNLIMITED", ids(records))


class BackupHistoryTests(unittest.TestCase):
    def test_latest_guest_success_supersedes_older_failure(self):
        records = scenario()
        records["backup-tasks"] = rec("4", [
            {"upid": UPID1, "type": "vzdump", "starttime": 200},
            {"upid": UPID2, "type": "vzdump", "starttime": 100},
        ])
        records["backup-task-log-0"] = rec("7", [
            {"t": "INFO: Finished Backup of VM 101"}])
        records["backup-task-log-1"] = rec("8", [
            {"t": "ERROR: Backup of VM 101 failed"}])
        _, _, _, _, _, outcomes = _task_results(records)
        self.assertEqual(outcomes.get("101"), "finished")

    def test_warnings_task_does_not_become_unverified(self):
        records = scenario()
        records["backup-tasks"] = rec("4", [{
            "type": "vzdump", "exitstatus": "WARNINGS: 1",
        }])
        rules = ids(records)
        self.assertIn("BACKUP_TASK_WARNINGS", rules)
        self.assertNotIn("BACKUP_RECENT_SUCCESS_UNVERIFIED", rules)


if __name__ == "__main__":
    unittest.main()
