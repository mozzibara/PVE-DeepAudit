"""Scrutiny-inspired smartctl exit-status and disk identity regressions.

Observational only. No SMART tests, disk spin-up requests, or host mutation.
"""
import json
import unittest

from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.health import smart_checks
from pve_deepaudit.history import diff_reports


def record(identifier, value, rc=0, status="ok"):
    return {"id": identifier, "status": status, "returncode": rc,
            "truncated": False, "_stdout": json.dumps(value)}


def status_record(rc, status="error", body=None):
    return {"smart-sda": record(
        "0012", body if body is not None else {
            "smartctl": {"exit_status": rc},
            "smart_status": {"passed": True},
        }, rc=rc, status=status)}


def disk(serial, count):
    return {
        "lsblk": record("0001", {"blockdevices": [{
            "name": "sda", "type": "disk", "tran": "usb",
            "wwn": "0x5000c500673e6b5f", "model": "Enclosure",
        }]}),
        "smart-sda": record("0002", {
            "model_name": "WD Purple", "serial_number": serial,
            "firmware_version": "FW1",
            "smart_status": {"passed": True},
            "ata_smart_attributes": {"table": [
                {"id": 197, "raw": {"value": count}},
            ]},
        }),
    }


class ExitStatusTests(unittest.TestCase):
    def test_nonfatal_smart_command_checksum_bit(self):
        findings = smart_checks(status_record(4))
        ids = {item["rule_id"] for item in findings}
        self.assertIn("SMART_COMMAND_CHECKSUM_ISSUE", ids)
        self.assertNotIn("SMART_FAILED", ids)
        self.assertNotIn("SMART_UNAVAILABLE", ids)

    def test_past_prefail_bit_is_warning_not_current_failure(self):
        findings = smart_checks(status_record(32))
        self.assertIn("SMART_PAST_PREFAIL", {x["rule_id"] for x in findings})
        self.assertNotIn("SMART_FAILED", {x["rule_id"] for x in findings})

    def test_history_bits_independent(self):
        findings = smart_checks(status_record(64 | 128))
        self.assertEqual({x["rule_id"] for x in findings}, {
            "SMART_ERROR_LOG_HISTORY", "SMART_SELFTEST_LOG_HISTORY",
        })
        self.assertEqual({x["severity"] for x in findings},
                         {"info", "warning"})

    def test_unavailable_device_in_standby_is_not_failing_disk(self):
        records = {"smart-sda": {
            "id": "0012", "status": "error", "returncode": 2,
            "truncated": False, "_stdout": "",
        }}
        ids = {x["rule_id"] for x in smart_checks(records)}
        self.assertIn("SMART_UNAVAILABLE", ids)
        self.assertNotIn("SMART_FAILED", ids)

    def test_nonempty_json_with_device_open_failure_is_still_unknown(self):
        findings = smart_checks(status_record(2, body={
            "smartctl": {"exit_status": 2},
            "smart_status": {"passed": True},
        }))
        self.assertIn("SMART_UNAVAILABLE", {x["rule_id"] for x in findings})
        self.assertNotIn("SMART_FAILED", {x["rule_id"] for x in findings})

    def test_fatal_and_nonfatal_combination_stays_unknown(self):
        findings = smart_checks(status_record(1 | 4))
        ids = {x["rule_id"] for x in findings}
        self.assertIn("SMART_UNAVAILABLE", ids)
        self.assertIn("SMART_COMMAND_CHECKSUM_ISSUE", ids)

    def test_simultaneous_failure_and_history_bits(self):
        findings = smart_checks(status_record(8 | 64, body={
            "smart_status": {"passed": False},
            "smartctl": {"exit_status": 8 | 64},
        }))
        levels = {x["rule_id"]: x["severity"] for x in findings}
        self.assertEqual(levels["SMART_FAILED"], "critical")
        self.assertEqual(levels["SMART_ERROR_LOG_HISTORY"], "info")

    def test_output_from_nonzero_returncode_still_parsed(self):
        findings = smart_checks(status_record(4 | 16, status="error"))
        self.assertEqual({x["rule_id"] for x in findings}, {
            "SMART_COMMAND_CHECKSUM_ISSUE", "SMART_PREFAIL",
        })


class IdentityRegressionTests(unittest.TestCase):
    def test_same_wwn_different_serial_blocks_delta(self):
        first = disk_metrics(disk("SERIAL-A", 1))[0]
        second = disk_metrics(disk("SERIAL-B", 5))[0]
        self.assertEqual(first["identity"], second["identity"])
        self.assertNotEqual(first["identity_secondary"],
                            second["identity_secondary"])
        history = diff_reports({"findings": [], "coverage": {},
                                "metrics": {"disks": [first]}},
                               {"findings": [], "coverage": {},
                                "metrics": {"disks": [second]}})
        self.assertEqual(history["disk_metric_increases"], [])
        self.assertEqual(len(history["disk_identity_conflicts"]), 1)
        self.assertNotIn("SERIAL-A", json.dumps(history))
        self.assertNotIn("SERIAL-B", json.dumps(history))

    def test_same_primary_and_secondary_allows_counter_increase(self):
        first = disk_metrics(disk("SERIAL-A", 1))[0]
        second = disk_metrics(disk("SERIAL-A", 4))[0]
        history = diff_reports({"findings": [], "coverage": {},
                                "metrics": {"disks": [first]}},
                               {"findings": [], "coverage": {},
                                "metrics": {"disks": [second]}})
        self.assertEqual(history["disk_identity_conflicts"], [])
        self.assertEqual(history["disk_metric_increases"][0]["increase"], 3)

    def test_secondary_identity_never_persists_plain_serial(self):
        value = disk_metrics(disk("PRIVATE-SECRET-SERIAL", 1))[0]
        self.assertTrue(value["identity_secondary"].startswith(
            "model-serial-sha256:"))
        self.assertNotIn("PRIVATE-SECRET-SERIAL", json.dumps(value))

    def test_missing_secondary_in_legacy_report_disables_raw_delta(self):
        first = disk_metrics(disk("SERIAL-A", 1))[0]
        second = disk_metrics(disk("SERIAL-B", 4))[0]
        first.pop("identity_secondary")
        history = diff_reports({"findings": [], "coverage": {},
                                "metrics": {"disks": [first]}},
                               {"findings": [], "coverage": {},
                                "metrics": {"disks": [second]}})
        self.assertEqual(history["disk_identity_conflicts"], [])
        self.assertEqual(history["disk_metric_increases"], [])
        self.assertEqual(len(history["disk_ata_trend_uncertainties"]), 1)


if __name__ == "__main__":
    unittest.main()
