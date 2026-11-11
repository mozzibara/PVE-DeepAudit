"""Disabled storage dependency checks adapted from cv4pve-diag storage rules."""
import json
import unittest
from pve_deepaudit.health import storage_dependency_checks


def rec(eid, obj, *, status="ok"):
    return {"id": eid, "status": status, "truncated": False,
            "_stdout": json.dumps(obj)}


class StorageDependencyTests(unittest.TestCase):
    def test_disabled_storage_used_by_guest_and_active_backup(self):
        records = {
            "cluster-storage-config": rec("1", [
                {"storage": "disabled", "type": "dir", "disable": 1},
                {"storage": "local", "type": "dir", "disable": 0},
            ]),
            "backup-jobs": rec("2", [
                {"id": "bad", "storage": "disabled", "schedule": "daily"},
                {"id": "ignored", "storage": "disabled", "disable": 1},
            ]),
        }
        guests = [{"type": "qemu", "vmid": "101", "config_evidence": "3",
                   "config": {"scsi0": "disabled:vm-101-disk-0,size=20G",
                              "scsi1": "local:vm-101-disk-1,size=10G"}}]
        findings = storage_dependency_checks(records, guests)
        self.assertEqual(
            {f["rule_id"] for f in findings},
            {"BACKUP_STORAGE_DISABLED", "GUEST_STORAGE_DISABLED"},
        )
        self.assertEqual(
            {f["target"] for f in findings},
            {"backup/storage/disabled", "qemu/101/scsi0"},
        )
        self.assertTrue(all(f["evidence_ids"] for f in findings))

    def test_missing_storage_config_never_asserts_disabled(self):
        records = {"cluster-storage-config": rec("1", {}, status="error")}
        self.assertEqual(storage_dependency_checks(records, [
            {"type": "lxc", "vmid": "102",
             "config": {"rootfs": "unavailable:vm-102-disk-0"}},
        ]), [])

    def test_disabled_backup_job_does_not_report_storage_dependency(self):
        records = {
            "cluster-storage-config": rec("1", [
                {"storage": "disabled", "disable": "1"}]),
            "backup-jobs": rec("2", [
                {"id": "skipped", "storage": "disabled", "enabled": 0},
            ]),
        }
        self.assertFalse(storage_dependency_checks(records, []))


if __name__ == "__main__":
    unittest.main()
