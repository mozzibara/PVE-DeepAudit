"""PVE task GET privacy, bounded cross-page sampling and digest attribution."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.backup import _task_results
from pve_deepaudit.collect import select_backup_task_sample_upids
from pve_deepaudit.command import SafeRunner, _safe_task_index, _safe_task_detail
from pve_deepaudit.evidence import EvidenceStore

SECRET = "UPID:pve:00001234:00000012:673387C4:vzdump:101:root@pam:"


def rec(name, tasks, **extra):
    return {"id": name, "status": "ok", "truncated": False,
            "_stdout": json.dumps(tasks), **extra}


def upid(i, vmid=101):
    return f"UPID:pve:{i+1:08X}:00000012:673387C4:vzdump:{vmid}:root@pam:"


class PrivateTaskEvidenceTests(unittest.TestCase):
    def test_task_projection_drops_operator_identity_and_exception_content(self):
        projected = _safe_task_index(json.dumps([{
            "upid": SECRET, "type": "vzdump", "starttime": 1790000000,
            "status": "ERROR: password=DO-NOT-SAVE",
            "user": "root@pam", "notes": "PRIVATE-DATA"
        }]))
        self.assertIsNotNone(projected)
        safe, private = projected
        self.assertEqual(private[0]["upid"], SECRET)
        self.assertNotIn(SECRET, safe)
        self.assertNotIn("root@pam", safe)
        self.assertNotIn("DO-NOT-SAVE", safe)
        self.assertNotIn("PRIVATE-DATA", safe)
        self.assertEqual(json.loads(safe)[0]["status"], "ERROR")
        self.assertEqual(json.loads(safe)[0]["upid_sha256"],
                         hashlib.sha256(SECRET.encode()).hexdigest())

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_full_runner_persists_no_raw_upid_in_index_argv_status_or_log(
            self, bounded, which):
        responses = [
            json.dumps([{"upid": SECRET, "type": "vzdump",
                         "starttime": 1790000000, "status": "OK",
                         "password": "PRIVATE-LIST-SECRET"}]),
            json.dumps({"status": "stopped", "exitstatus": "ERROR: key=PRIVATE-STATUS"}),
            json.dumps([{"t": "INFO: Finished Backup of VM 101"},
                        {"t": "password=PRIVATE-LOG"},
                        {"t": "UPID:" + SECRET + " PRIVATE-AGENT"}]),
        ]
        bounded.side_effect = [(body, "token=PRIVATE-STDERR", 0, False, False)
                               for body in responses]
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            index = runner.run("host", "backup-tasks", (
                "pvesh", "get", "/nodes/pve/tasks",
                "--typefilter", "vzdump", "--source", "all",
                "--limit", "200", "--start", "0", "--since",
                "1790000000", "--output-format", "json"))
            self.assertEqual(index["status"], "ok")
            self.assertEqual(index["_private_task_index"][0]["upid"], SECRET)
            suffix = f"/nodes/pve/tasks/{SECRET}"
            status = runner.run("host", "backup-task-status-0", (
                "pvesh", "get", suffix + "/status", "--output-format", "json"))
            log = runner.run("host", "backup-task-log-0", (
                "pvesh", "get", suffix + "/log",
                "--start", "0", "--limit", "3000", "--output-format", "json"))
            self.assertEqual(json.loads(status["_stdout"])["exitstatus"], "ERROR")
            self.assertEqual(json.loads(log["_stdout"]),
                             [{"t": "Finished Backup of VM 101"}])
            combined = " ".join(
                (store.path / item["path"]).read_text()
                for item in store.manifest())
            for secret in [SECRET, "root@pam", "PRIVATE-LIST-SECRET",
                           "PRIVATE-STATUS", "PRIVATE-LOG", "PRIVATE-AGENT"]:
                self.assertNotIn(secret, combined)
            self.assertNotIn("_private_task_index", combined)
            self.assertIn("[REDACTED: task identifier]", combined)

    def test_error_path_and_malformed_task_response_fail_closed(self):
        self.assertIsNone(_safe_task_index('{"data":{"user":"secret"}}'))
        self.assertIsNone(_safe_task_detail("backup-task-log-0", '{"data":"bad"}'))
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            store.record("host", "legacy", [SECRET], "error",
                         SECRET, "the " + SECRET, 1, 0, 1000)
            serialized = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn(SECRET, serialized)
            self.assertIn("[REDACTED: task identifier]", serialized)

    def test_five_pages_each_contribute_and_duplicate_upids_do_not_repeat(self):
        records = {}
        for page in range(5):
            rows = [{"type": "vzdump", "upid": upid(page * 200 + k),
                     "starttime": 1790000000 - page * 200 - k}
                    for k in range(200)]
            if page:
                rows[-1]["upid"] = upid(0)
            key = "backup-tasks" if page == 0 else f"backup-task-page-{page}"
            records[key] = rec(str(page+1), rows)
        chosen = select_backup_task_sample_upids(records)
        self.assertEqual(len(chosen), 8)
        self.assertEqual(len(set(chosen)), 8)
        for page in range(5):
            self.assertTrue(any(token == upid(page * 200 + k)
                                for token in chosen for k in range(4)),
                            f"page {page} missing")
        self.assertFalse(any(token == upid(0) for token in chosen[4:]))

    def test_digest_only_pages_join_status_and_log_to_correct_task(self):
        digest = hashlib.sha256(SECRET.encode()).hexdigest()
        other = hashlib.sha256(upid(12, 222).encode()).hexdigest()
        records = {
            "backup-tasks": rec("1", [{"type": "vzdump", "upid_sha256": other,
                                      "starttime": 1790000001, "status": "OK"},
                                     {"type": "vzdump", "upid_sha256": digest,
                                      "starttime": 1790000000, "status": "OK"}]),
            "backup-task-status-0": rec("2", {"exitstatus": "ERROR"},
                                        _task_upid_sha256=digest),
            "backup-task-log-0": rec("3", [{"t": "Backup of VM 101 failed"}],
                                     _task_upid_sha256=digest),
        }
        tasks, _, failed, succeeded, _, results = _task_results(records)
        self.assertEqual(len(tasks), 2)
        self.assertEqual((failed, succeeded), (1, 1))
        self.assertEqual(results["101"], "failed")


if __name__ == "__main__":
    unittest.main()
