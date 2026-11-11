"""Conservative LVM-thin pool safety diagnostics from lvs JSON evidence."""
import json
import unittest

from pve_deepaudit.health import lvm_thin_checks


def r(obj, status="ok", truncated=False):
    return {"id": "0009", "status": status, "truncated": truncated,
            "_stdout": json.dumps(obj)}


class LvmThinTests(unittest.TestCase):
    def test_critical_metadata_and_data_thresholds(self):
        records = {"lvs": r({"report": [{"lv": [
            {"lv_name": "data", "vg_name": "pve", "lv_attr": "twi-aotz--",
             "metadata_percent": "95.01", "data_percent": "99.00"},
        ]}]})}
        findings = lvm_thin_checks(records)
        self.assertEqual({f["rule_id"] for f in findings},
                         {"LVM_THIN_METADATA_HIGH", "LVM_THIN_DATA_HIGH"})
        self.assertTrue(all(f["severity"] == "critical" for f in findings))
        self.assertTrue(all(f["target"] == "lvm/pve/data" for f in findings))
        self.assertTrue(all(f["evidence_ids"] == ["0009"] for f in findings))

    def test_warning_threshold_and_non_thin_excluded(self):
        records = {"lvs": r({"report": [{"lv": [
            {"lv_name": "pool", "vg_name": "vg", "lv_attr": "twi-a-tz--",
             "metadata_percent": "90.5", "data_percent": "10.2"},
            {"lv_name": "root", "vg_name": "vg", "lv_attr": "-wi-ao----",
             "metadata_percent": "99.9", "data_percent": "99.9"},
        ]}]})}
        findings = lvm_thin_checks(records)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "warning")
        self.assertEqual(findings[0]["rule_id"], "LVM_THIN_METADATA_HIGH")

    def test_unknown_missing_metadata(self):
        records = {"lvs": r({"report": [{"lv": [
            {"lv_name": "data", "vg_name": "pve", "segtype": "thin-pool",
             "data_percent": "40.4"},
        ]}]})}
        findings = lvm_thin_checks(records)
        self.assertEqual([f["rule_id"] for f in findings],
                         ["LVM_THIN_METADATA_UNKNOWN"])

    def test_bad_float_not_treated_healthy(self):
        records = {"lvs": r({"report": [{"lv": [
            {"lv_name": "data", "vg_name": "pve", "lv_attr": "twi",
             "metadata_percent": "nan"},
        ]}]})}
        self.assertIn("LVM_THIN_METADATA_UNKNOWN",
                      [f["rule_id"] for f in lvm_thin_checks(records)])

    def test_partial_or_invalid_result_never_reports_normal(self):
        for status, truncated in [("error", False), ("ok", True)]:
            self.assertEqual(lvm_thin_checks({"lvs": r(
                {"report": [{"lv": [{"lv_attr": "t", "metadata_percent": "99"}]}]},
                status=status, truncated=truncated)}), [])


if __name__ == "__main__":
    unittest.main()
