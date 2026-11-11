"""Proxmox exporter-derived cluster status, guest locks and backup scope tests."""
import json
import unittest
from datetime import datetime, timezone

from pve_deepaudit.command import allowed
from pve_deepaudit.pve_status import cluster_status, cluster_checks, guest_lock_checks
from pve_deepaudit.backup import backup_checks


NOW = datetime(2026, 11, 11, tzinfo=timezone.utc)


def rec(eid, data, status="ok"):
    return {"id": eid, "status": status, "truncated": False,
            "_stdout": json.dumps(data)}


class ClusterTests(unittest.TestCase):
    def test_get_only_api(self):
        for url in ("/cluster/status", "/cluster/backup-info/not-backed-up"):
            self.assertTrue(allowed(("pvesh", "get", url,
                                     "--output-format", "json")))
            self.assertFalse(allowed(("pvesh", "set", url,
                                      "--output-format", "json")))

    def test_quorum_failure_only_with_explicit_cluster_record(self):
        records = {"cluster-status": rec("001", [
            {"type": "node", "name": "pve", "online": 1},
            {"type": "cluster", "name": "test", "quorate": 0, "nodes": 2},
        ])}
        meta = cluster_status(records)
        self.assertEqual(meta["status"], "observed")
        self.assertEqual(meta["members"], 2)
        findings = cluster_checks(meta)
        self.assertEqual(findings[0]["rule_id"], "PVE_CLUSTER_QUORUM_LOST")
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(findings[0]["evidence_ids"], ["001"])

    def test_standalone_without_cluster_not_claimed_quorum_failure(self):
        meta = cluster_status({"cluster-status": rec(
            "001", [{"type": "node", "name": "pve", "online": 1}])})
        self.assertEqual(meta["status"], "no-cluster-record")
        self.assertEqual(cluster_checks(meta), [])

    def test_missing_and_malformed_data_unknown(self):
        self.assertEqual(cluster_status({})["status"], "unknown")
        self.assertEqual(cluster_status({"cluster-status": rec(
            "001", [{"type": "cluster", "quorate": "unexpected"}])})["status"],
            "unknown")

    def test_quorate_cluster_not_flagged(self):
        meta = cluster_status({"cluster-status": rec(
            "001", [{"type": "cluster", "quorate": 1, "nodes": 1}])})
        self.assertEqual(meta["quorate"], True)
        self.assertEqual(cluster_checks(meta), [])


class GuestLockTests(unittest.TestCase):
    def test_suspended_lock_is_warning_with_independent_resource_ref(self):
        findings = guest_lock_checks([{
            "type": "qemu", "vmid": "101", "lock": "suspended",
            "config": None, "inventory_source": "002",
        }])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "warning")
        self.assertEqual(findings[0]["evidence_ids"], ["002"])

    def test_temporary_backup_lock_is_info(self):
        findings = guest_lock_checks([{
            "type": "lxc", "vmid": "102", "lock": "backup",
            "config": {"lock": "backup"}, "config_evidence": "003",
            "inventory_source": "002",
        }])
        self.assertEqual(findings[0]["rule_id"], "PVE_GUEST_OPERATION_LOCK")
        self.assertEqual(findings[0]["severity"], "info")

    def test_unrecognized_or_absent_lock_not_assumed_failed(self):
        self.assertEqual(guest_lock_checks([
            {"type": "qemu", "vmid": "101", "lock": "unknown"},
            {"type": "qemu", "vmid": "102", "lock": None},
        ]), [])


class NativeBackupScopeTests(unittest.TestCase):
    def base(self, backend):
        return {
            "backup-jobs": rec("1", []),
            "backup-policy-not-backed-up": rec("2", backend),
            "backup-tasks": rec("3", []),
            "node-storage": rec("4", []),
        }

    def test_native_positive_uncovered_guest(self):
        records = self.base([{"vmid": 101, "type": "qemu"}])
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}],
                                 now=NOW)
        rules = {f["rule_id"] for f in findings}
        self.assertIn("BACKUP_POLICY_UNCOVERED_PVE", rules)
        self.assertNotIn("BACKUP_POLICY_GAP", rules)
        self.assertNotIn("BACKUP_ARTIFACT_MISSING", rules)

    def test_native_source_disagreement_is_unknown(self):
        records = self.base([{"vmid": 101, "type": "qemu"}])
        records["backup-jobs"] = rec("1", [{
            "id": "backup", "schedule": "daily", "all": 1,
        }])
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}],
                                 now=NOW)
        self.assertIn("BACKUP_POLICY_SOURCES_DISAGREE",
                      {f["rule_id"] for f in findings})
        self.assertEqual(next(f for f in findings
                              if f["rule_id"] == "BACKUP_POLICY_SOURCES_DISAGREE")["severity"],
                         "unknown")

    def test_empty_not_backed_up_list_does_not_certify_covers(self):
        records = self.base([])
        findings = backup_checks(records, [{"type": "lxc", "vmid": "102"}],
                                 now=NOW)
        self.assertIn("BACKUP_POLICY_GAP", {f["rule_id"] for f in findings})

    def test_backend_fail_closed(self):
        records = self.base([{"vmid": 101, "type": "qemu"}])
        records["backup-policy-not-backed-up"]["status"] = "error"
        findings = backup_checks(records, [{"type": "qemu", "vmid": "101"}],
                                 now=NOW)
        self.assertIn("BACKUP_POLICY_BACKEND_UNKNOWN",
                      {f["rule_id"] for f in findings})
        self.assertNotIn("BACKUP_POLICY_UNCOVERED_PVE",
                         {f["rule_id"] for f in findings})


if __name__ == "__main__":
    unittest.main()
