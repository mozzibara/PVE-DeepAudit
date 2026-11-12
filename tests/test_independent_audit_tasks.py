"""Independent audit: PVE task final statuses and cross-page UPID attribution."""
import hashlib
import json
import unittest

from pve_deepaudit.backup import _task_results, backup_checks
from pve_deepaudit.collect import Collector

A = "UPID:pve:00001234:00000012:673387C4:vzdump:101:root@pam:"
B = "UPID:pve:00001235:00000012:673387C4:vzdump:102:root@pam:"

def rec(eid, obj, **extra):
    return {"id": eid, "status": "ok", "truncated": False,
            "_stdout": json.dumps(obj), **extra}

def task(upid, start, status=""):
    return {"type": "vzdump", "upid": upid, "starttime": start, "status": status}


class ArchivedTaskStatus(unittest.TestCase):
    def test_official_archived_status_only_counts_success_warning_failure(self):
        records = {"backup-tasks": rec("1", [
            task(A, 1790000400, "OK"),
            task(B, 1790000300, "WARNINGS: 1"),
            {"type": "vzdump", "starttime": 1790000200, "status": "ERROR: backup failed"},
            {"type": "vzdump", "starttime": 1790000100, "status": "stopped"},
            {"type": "vzdump", "starttime": 1790000000, "status": "RUNNING"}])}
        _, _, failed, ok, warned, _ = _task_results(records)
        self.assertEqual((failed, ok, warned), (1, 2, 1))
        codes = {f["rule_id"] for f in backup_checks(
            {**records, "backup-jobs": rec("2", [])}, [], node_name="pve")}
        self.assertIn("BACKUP_RECENT_FAILURE", codes)
        self.assertIn("BACKUP_TASK_WARNINGS", codes)
        self.assertNotIn("BACKUP_RECENT_SUCCESS_UNVERIFIED", codes)

    def test_swapped_status_log_indices_do_not_attribute_other_guest(self):
        records = {
            "backup-tasks": rec("1", [task(A, 1790000000, "OK"),
                                      task(B, 1790000100, "OK")]),
            # Collected A then B, but analyzer sorts B then A.
            "backup-task-status-0": rec("2", {"exitstatus": "ERROR: VM101"},
                 _task_upid_sha256=hashlib.sha256(A.encode()).hexdigest()),
            "backup-task-status-1": rec("3", {"exitstatus": "OK"},
                 _task_upid_sha256=hashlib.sha256(B.encode()).hexdigest()),
            "backup-task-log-0": rec("4", [{"t": "ERROR: Backup of VM 101 failed"}],
                 _task_upid_sha256=hashlib.sha256(A.encode()).hexdigest()),
            "backup-task-log-1": rec("5", [{"t": "Finished Backup of VM 102"}],
                 _task_upid_sha256=hashlib.sha256(B.encode()).hexdigest()),
        }
        _, _, failed, ok, warned, runs = _task_results(records)
        self.assertEqual((failed, ok), (1, 1))
        self.assertEqual(runs, {"102": "finished", "101": "failed"})

    def test_no_unmatched_sample_can_contaminate_task_outcome(self):
        records = {
            "backup-tasks": rec("1", [task(A, 1790000000)]),
            "backup-task-status-0": rec("2", {"exitstatus": "OK"},
                 _task_upid_sha256=hashlib.sha256(B.encode()).hexdigest()),
            "backup-task-log-0": rec("3", [{"t": "Finished Backup of VM 102"}],
                 _task_upid_sha256=hashlib.sha256(B.encode()).hexdigest())}
        _, _, _, good, _, runs = _task_results(records)
        self.assertEqual(good, 0)
        self.assertEqual(runs, {})

    def test_non_numeric_task_timestamp_does_not_abort_collection(self):
        class Runner:
            guest_enabled = False
            def __init__(self): self.calls = []
            def run(self, category, name, argv):
                self.calls.append((name, argv))
                response = ([{"type": "vzdump", "upid": A, "starttime": "not-an-int"}]
                            if name == "backup-tasks" else [])
                return rec(str(len(self.calls)), response)
        collector = Collector(Runner())
        collector._node("pve")
        self.assertIn("backup-task-status-0", collector.collected)
        self.assertIn("backup-task-log-0", collector.collected)
        self.assertEqual(collector.collected["backup-task-status-0"]["_task_upid_sha256"],
                         hashlib.sha256(A.encode()).hexdigest())


if __name__ == "__main__":
    unittest.main()
