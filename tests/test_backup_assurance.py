"""Backup assurance fixtures from PVE task / storage content response shapes."""
from datetime import datetime, timezone
import json
import unittest

from pve_deepaudit.backup import backup_checks
from pve_deepaudit.command import allowed


NOW = datetime(2026, 11, 11, 10, 0, tzinfo=timezone.utc)
NOW_TS = int(NOW.timestamp())
UPID = "UPID:pve:00001234:00000012:673387C4:vzdump:101:root@pam:"


def r(eid, payload, status="ok"):
    return {
        "id": eid, "status": status,
        "truncated": False, "_stdout": json.dumps(payload)
    }


class BackupsTests(unittest.TestCase):
    def sources(self, content, tasks=None):
        return {
            "node-storage": r("1", [{"storage": "pbs-local", "type": "pbs",
                                     "content": "backup,images", "active": 1}]),
            "backup-content-pbs-local": r("2", content),
            "backup-jobs": r("3", [{"id": "daily", "enabled": 1, "all": 1,
                                    "schedule": "daily 02:00"}]),
            "pve-effective-permissions": r("6", {
                "/vms": {"VM.Audit": 1, "VM.Backup": 1},
                "/storage": {"Datastore.Audit": 1,
                             "Datastore.AllocateSpace": 1},
            }),
            "cluster-storage-config": r("7", [{
                "storage": "pbs-local", "type": "pbs",
            }]),
            "backup-tasks": r("4", tasks or []),
        }

    def test_scoped_task_get_downgrades_backup_coverage(self):
        from pve_deepaudit.checks import findings_for
        class Collector:
            collected = self.sources([], [{"type": "vzdump", "exitstatus": "OK"}])
            guests = []
            node_name = "pve"
        result = findings_for(Collector())
        self.assertIn("BACKUP_HISTORY_VISIBILITY_UNKNOWN",
                      {f.get("rule_id") for f in result["findings"]})
        self.assertEqual(result["coverage"]["backup"]["status"], "partial")
        self.assertEqual(result["coverage"]["backup"]["semantic_scope"],
                         "permission-scoped-or-bounded")

    def test_real_guest_artifact_confirmed_and_no_missing_finding(self):
        records = self.sources([
            {"vmid": "101", "subtype": "qemu", "ctime": NOW_TS - 3600,
             "volid": "pbs-local:backup/vm/101/...",
             "size": 100000000, "encrypted": True},
        ], [{"type": "vzdump", "id": "101", "exitstatus": "OK"}])
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}],
                                 now=NOW)
        rules = {x["rule_id"] for x in findings}
        self.assertNotIn("BACKUP_ARTIFACT_MISSING", rules)
        self.assertNotIn("BACKUP_ARTIFACT_STALE", rules)
        self.assertNotIn("BACKUP_RECENT_SUCCESS_UNVERIFIED", rules)

    def test_complete_listing_zero_backup_for_guest_is_warning(self):
        records = self.sources([], [{"type": "vzdump", "exitstatus": "OK"}])
        findings = backup_checks(records, [{"type": "lxc", "vmid": "102"}],
                                 now=NOW)
        matching = [f for f in findings if f["rule_id"] == "BACKUP_ARTIFACT_MISSING"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["target"], "lxc/102")
        self.assertEqual(set(matching[0]["evidence_ids"]), {"1", "2"})

    def test_partial_storage_listing_never_claims_missing_backup(self):
        records = self.sources([])
        records["backup-content-pbs-local"]["status"] = "timeout"
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}],
                                 now=NOW)
        rules = {f["rule_id"] for f in findings}
        self.assertIn("BACKUP_ARTIFACT_COVERAGE_UNKNOWN", rules)
        self.assertNotIn("BACKUP_ARTIFACT_MISSING", rules)

    def test_backup_age_is_distinct_from_backup_presence(self):
        records = self.sources([
            {"vmid": 101, "subtype": "qemu",
             "ctime": NOW_TS - 30 * 24 * 3600}
        ])
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}],
                                 max_age_hours=336, now=NOW)
        self.assertIn("BACKUP_ARTIFACT_STALE", {f["rule_id"] for f in findings})
        self.assertNotIn("BACKUP_ARTIFACT_MISSING", {f["rule_id"] for f in findings})

    def test_stopped_is_not_exitstatus(self):
        records = self.sources([], [{"type": "vzdump", "status": "stopped"}])
        findings = backup_checks(records, [], now=NOW)
        self.assertIn("BACKUP_RECENT_SUCCESS_UNVERIFIED",
                      {f["rule_id"] for f in findings})

    def test_task_status_exit_and_guest_log(self):
        records = self.sources([], [{
            "upid": UPID, "type": "vzdump", "status": "stopped",
            "starttime": NOW_TS - 1000,
        }])
        records["backup-task-status-0"] = r("5",
            {"status": "stopped", "exitstatus": "ERROR: partial failure"})
        records["backup-task-log-0"] = r("6", [
            {"n": 1, "t": "INFO: Starting Backup of VM 101"},
            {"n": 2, "t": "ERROR: Backup of VM 101 failed - timeout"},
        ])
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}], now=NOW)
        rules = {f["rule_id"] for f in findings}
        self.assertIn("BACKUP_RECENT_FAILURE", rules)
        self.assertIn("BACKUP_GUEST_LOG_FAILURE", rules)

    def test_pool_based_policy_is_unknown(self):
        records = self.sources([])
        records["backup-jobs"] = r("3", [{"pool": "prod", "enabled": 1, "schedule": "daily"}])
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}], now=NOW)
        rules = {f["rule_id"] for f in findings}
        self.assertIn("BACKUP_POLICY_AMBIGUOUS", rules)
        self.assertNotIn("BACKUP_POLICY_GAP", rules)

    def test_task_storage_get_only(self):
        self.assertTrue(allowed(("pvesh", "get",
            "/nodes/pve/storage/pbs-local/content", "--content", "backup",
            "--output-format", "json")))
        self.assertTrue(allowed(("pvesh", "get",
            "/nodes/pve/tasks/" + UPID + "/status", "--output-format", "json")))
        self.assertFalse(allowed(("pvesh", "delete",
            "/nodes/pve/storage/pbs-local/content", "--content", "backup",
            "--output-format", "json")))
        self.assertFalse(allowed(("pvesh", "get",
            "/nodes/pve/storage/../../content", "--content", "backup",
            "--output-format", "json")))


if __name__ == "__main__":
    unittest.main()
