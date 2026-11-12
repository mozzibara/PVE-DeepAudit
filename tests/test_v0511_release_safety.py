"""Privacy, normalized SMART evolution and public-facing legacy assertions."""
import hashlib
import json
import unittest

from pve_deepaudit.command import _safe_auth_response
from pve_deepaudit.auth_assurance import tfa_principal_coverage
from pve_deepaudit.history import diff_reports
from pve_deepaudit.smart_attribute_assurance import project_ata_attribute_details


class ReleaseSafetyTests(unittest.TestCase):
    def test_per_scan_hmac_joins_two_sources_without_dictionary_digest(self):
        users = [{"userid": "root@pam", "enable": 1}]
        tfa = [{"userid": "root@pam", "entries": [
            {"type": "totp", "enable": 1, "secret": "PRIVATE"}]}]
        key_a = b"A" * 32
        key_b = b"B" * 32
        a = json.loads(_safe_auth_response("pve-users", json.dumps(users),
                                            principal_key=key_a))
        b = json.loads(_safe_auth_response("pve-tfa-metadata", json.dumps(tfa),
                                            principal_key=key_a))
        c = json.loads(_safe_auth_response("pve-users", json.dumps(users),
                                            principal_key=key_b))
        self.assertEqual(tfa_principal_coverage(a, b)["enabled_factor_confirmed"], 1)
        self.assertNotEqual(a[0]["principal_sha256"], c[0]["principal_sha256"])
        self.assertNotEqual(a[0]["principal_sha256"],
                            hashlib.sha256(b"root@pam").hexdigest())
        self.assertNotIn("root@pam", json.dumps(a) + json.dumps(b))
        self.assertNotIn("PRIVATE", json.dumps(a) + json.dumps(b))

    def test_raw_ata_unit_not_inferred_and_device_reported_threshold_explicit(self):
        metrics = project_ata_attribute_details([{
            "id": 187, "value": 5, "thresh": 10,
            "raw": {"value": 120000000}}])
        self.assertTrue(metrics["187"]["device_threshold_crossed"])
        self.assertIsNone(metrics["187"]["transformed_value"])
        self.assertIsNone(metrics["187"]["comparable_value"])

    def test_normalized_comparison_requires_same_firmware_and_device(self):
        def disk(value, fw):
            return {"identity": "wwn-sha256:001",
                    "identity_secondary": "model-serial-sha256:001",
                    "firmware": fw, "evidence_id": "disk",
                    "ata_attribute_details": {
                        "5": {"normalized_value": value}}}
        a = {"findings": [], "coverage": {}, "metrics": {"disks": [disk(100, "fw1")]}}
        b = {"findings": [], "coverage": {}, "metrics": {"disks": [disk(98, "fw1")]}}
        change = diff_reports(a, b)["disk_ata_normalized_changes"]
        self.assertEqual(len(change), 1)
        self.assertEqual(change[0]["delta"], -2)
        b["metrics"]["disks"][0]["firmware"] = "fw2"
        self.assertEqual(diff_reports(a, b)["disk_ata_normalized_changes"], [])


if __name__ == "__main__":
    unittest.main()
