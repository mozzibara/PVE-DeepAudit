"""Corsinvest cv4pve-diag reboot-required passive observation contract."""
import unittest
from pve_deepaudit.command import allowed
from pve_deepaudit.health import reboot_request_checks


class RebootSentinelTests(unittest.TestCase):
    def test_exact_allowlist_only(self):
        self.assertTrue(allowed(("test", "-f", "/run/reboot-required")))
        self.assertFalse(allowed(("test", "-f", "/etc/shadow")))
        self.assertFalse(allowed(("reboot",)))

    def test_no_reboot_diagnosis_without_positive_sentinel(self):
        self.assertEqual(reboot_request_checks({}), [])
        self.assertEqual(reboot_request_checks({"reboot-required": {
            "id": "0001", "status": "error", "returncode": 1}}), [])
        findings = reboot_request_checks({"reboot-required": {
            "id": "0001", "status": "ok", "returncode": 0}})
        self.assertEqual(findings[0]["rule_id"], "PVE_REBOOT_SENTINEL_PRESENT")
        self.assertEqual(findings[0]["severity"], "warning")

if __name__ == "__main__":
    unittest.main()
