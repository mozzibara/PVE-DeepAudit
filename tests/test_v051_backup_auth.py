"""v0.5.1: paginated backup task confidence and active TFA scope tests."""
import json
import unittest
from pve_deepaudit.backup import backup_checks, _task_results
from pve_deepaudit.command import allowed, _safe_auth_response
from pve_deepaudit.management_security import management_security_checks


def rec(num, payload, status="ok"):
    return {"id": str(num), "status": status, "truncated": False,
            "_stdout": json.dumps(payload)}


def task(n):
    return {"type": "vzdump", "starttime": 1800000000 - n, "exitstatus": "OK",
            "upid": f"UPID:pve:{n+1:08X}:00000012:673387C4:vzdump:101:root@pam:"}


class TaskPageTests(unittest.TestCase):
    def test_only_five_pages_with_valid_time_offset_and_safe_get(self):
        base = ("pvesh", "get", "/nodes/pve/tasks",
                "--typefilter", "vzdump", "--source", "all", "--limit", "200")
        for offset in (0, 200, 400, 600, 800):
            self.assertTrue(allowed((*base, "--start", str(offset), "--since",
                                     "1790000000", "--output-format", "json")))
        self.assertFalse(allowed((*base, "--start", "1000", "--since", "1790000000",
                                  "--output-format", "json")))
        self.assertFalse(allowed((*base, "--start", "200", "--since", "not-a-date",
                                  "--output-format", "json")))
        self.assertFalse(allowed((*base, "--start", "200", "--until", "1790000000",
                                  "--output-format", "json")))

    def test_two_pages_success_dedup_and_finite_window(self):
        rows = [task(n) for n in range(200)]
        rest = [task(199), task(200), task(201)]
        records = {"backup-tasks": rec("a", rows),
                   "backup-task-page-1": rec("b", rest),
                   "pve-effective-permissions": rec("c", {
                       "/nodes/pve": {"Sys.Audit": 1}}),
                   "backup-jobs": rec("d", [])}
        gathered, refs, failed, ok, warnings, _, q = _task_results(records, with_quality=True)
        self.assertEqual(len(gathered), 202)
        self.assertEqual(ok, 202)
        self.assertEqual(q["duplicates"], 1)
        self.assertFalse(q["bounded"])
        codes = {f["rule_id"] for f in backup_checks(
            records, [], node_name="pve", history_since=1790000000)}
        self.assertIn("BACKUP_HISTORY_PAGE_DRIFT", codes)
        self.assertIn("BACKUP_HISTORY_TIME_WINDOW", codes)
        self.assertNotIn("BACKUP_HISTORY_WINDOW_LIMIT", codes)

    def test_missing_and_malformed_page_not_complete(self):
        records = {"backup-tasks": rec("a", [task(n) for n in range(200)]),
                   "backup-jobs": rec("b", [])}
        codes = {x["rule_id"] for x in backup_checks(records, [], node_name="pve")}
        self.assertIn("BACKUP_HISTORY_PAGE_INCOMPLETE", codes)
        self.assertIn("BACKUP_HISTORY_WINDOW_LIMIT", codes)
        records["backup-task-page-1"] = rec("d", {"not": "a-list"})
        codes = {x["rule_id"] for x in backup_checks(records, [], node_name="pve")}
        self.assertIn("BACKUP_HISTORY_PAGE_INCOMPLETE", codes)

    def test_upid_log_guest_attribution_not_regressed(self):
        upid = "UPID:pve:00001234:00000012:673387C4:vzdump:101:root@pam:"
        data = {"backup-tasks": rec("a", [{"type": "vzdump", "upid": upid}]),
                "backup-task-log-0": rec("b", [{"t": "ERROR: Backup of VM 101 failed"}]),
                "backup-jobs": rec("c", [])}
        _, _, _, _, _, outcomes = _task_results(data)
        self.assertEqual(outcomes["101"], "failed")


class TFAActivationTests(unittest.TestCase):
    def test_tfa_enabled_disabled_unknown_and_secret_projection(self):
        source = [{"userid": "root@pam", "entries": [
            {"type": "totp", "enable": True, "secret": "never-persist"},
            {"type": "webauthn", "enable": 0, "credential_id": "never-persist"},
            {"type": "recovery", "data": "never-persist"}]}]
        safe = _safe_auth_response("pve-tfa-metadata", json.dumps(source))
        result = json.loads(safe)
        self.assertEqual(result["entries_total"], 3)
        self.assertEqual([result[x] for x in
                         ("enabled_total", "disabled_total", "uncertain_total")], [1, 1, 1])
        self.assertNotIn("never-persist", safe)
        codes = {f["rule_id"] for f in management_security_checks({
            "pve-tfa-metadata": rec("1", result)})}
        self.assertIn("PVE_TFA_DISABLED_ENTRIES", codes)
        self.assertIn("PVE_TFA_ACTIVATION_UNKNOWN", codes)

    def test_disabled_enrollment_does_not_count_as_active(self):
        safe = _safe_auth_response("pve-tfa-metadata",
                                   json.dumps([{"userid": "root@pam",
                                                "entries": [{"type": "totp", "enable": 0}]}]))
        codes = {f["rule_id"] for f in management_security_checks({
            "pve-tfa-metadata": rec("tfa", json.loads(safe))})}
        self.assertIn("PVE_TFA_NO_ACTIVE_VISIBLE", codes)
        self.assertIn("PVE_TFA_DISABLED_ENTRIES", codes)


if __name__ == "__main__":
    unittest.main()
