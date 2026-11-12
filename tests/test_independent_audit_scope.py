"""Independent audit: semantic scope vs complete collection and TLS candidates."""
import json
import unittest
from datetime import datetime, timezone

from pve_deepaudit.backup import backup_checks
from pve_deepaudit.checks import findings_for
from pve_deepaudit.management_security import management_security_checks

def r(eid, obj):
    return {"id": eid, "status": "ok", "truncated": False, "_stdout": json.dumps(obj)}

class TemporalScopeTests(unittest.TestCase):
    def test_invalid_backup_timestamp_is_not_silent(self):
        records = {"backup-jobs": r("1", []),
                   "backup-tasks": r("2", [{"type": "vzdump", "status": "OK"}]),
                   "pve-effective-permissions": r("3", {"/nodes/pve": {"Sys.Audit": 1}})}
        ids = {x["rule_id"] for x in backup_checks(records, [], node_name="pve")}
        self.assertIn("BACKUP_HISTORY_ORDER_UNKNOWN", ids)
    def test_time_limited_history_prevents_unqualified_complete_claim(self):
        class C:
            node_name = "pve"
            backup_task_since = 1790000000
            guests = []
            collected = {
                "backup-jobs": r("1", []),
                "backup-tasks": r("2", []),
                "pve-effective-permissions": r("3", {"/nodes/pve": {"Sys.Audit": 1}}),
            }
        view = findings_for(C())
        self.assertIn("BACKUP_HISTORY_TIME_WINDOW",
                      {x.get("rule_id") for x in view["findings"]})
        self.assertEqual(view["coverage"]["backup"]["status"], "partial")

class TLSCandidateTests(unittest.TestCase):
    def test_expired_inactive_file_not_critical_served_tls(self):
        now = datetime(2026, 11, 12, tzinfo=timezone.utc)
        records = {"pve-certificates-info": r("a", [
            {"file": "pve-ssl.pem", "sha256": "a"*64, "notafter": 1700000000},
            {"file": "pveproxy-ssl.pem", "sha256": "b"*64, "notafter": 1800000000}]),
            "pve-live-tls": r("b", {"sha256": "b"*64})}
        results = management_security_checks(records, now=now)
        targets = [x for x in results if x["rule_id"] in
                   ("PVE_CERT_API_EXPIRED", "PVE_TLS_LIVE_EXPIRED")]
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["severity"], "warning")
        self.assertEqual(targets[0]["rule_id"], "PVE_CERT_API_EXPIRED")
    def test_root_ca_only_is_not_a_valid_pveproxy_candidate(self):
        records = {
            "pve-certificates-info": r("a", [
                {"file": "pve-root-ca.pem", "sha256": "a"*64, "notafter": 1800000000}]),
            "pve-live-tls": r("b", {"sha256": "a"*64})}
        rules = {x["rule_id"] for x in management_security_checks(records)}
        self.assertIn("PVE_TLS_CERT_MISMATCH", rules)


if __name__ == "__main__":
    unittest.main()
