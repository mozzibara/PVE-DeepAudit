import json
import unittest
from pve_deepaudit.evidence import redact
from pve_deepaudit.health import runtime_checks
from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.history import diff_reports


def rec(eid, value, status="ok", rc=0):
    return {"id": eid, "status": status, "returncode": rc,
            "_stdout": value, "truncated": False}


class MetricTests(unittest.TestCase):
    def test_smart_metrics_and_stable_fingerprint(self):
        records = {
            "lsblk": rec("1", json.dumps({"blockdevices": [
                {"name": "sda", "type": "disk", "tran": "usb", "size": 4000000000000}]})),
            "smart-sda": rec("2", json.dumps({
                "serial_number": "PRIVATE-SERIAL", "model_name": "WD",
                "smart_status": {"passed": True}, "ata_smart_attributes": {
                    "table": [{"id": 197, "raw": {"value": 1}}]}}))
        }
        disk = disk_metrics(records)[0]
        self.assertEqual(disk["ata_attributes"]["197"], 1)
        self.assertEqual(disk["smart_status"], "passed")
        self.assertEqual(disk["transport"], "usb")
        self.assertEqual(disk["size_bytes"], 4000000000000)
        self.assertNotIn("PRIVATE-SERIAL", json.dumps(disk))
        self.assertTrue(disk["identity"].startswith("serial-sha256:"))

    def test_smart_sat_fallback_evidence(self):
        records = {
            "lsblk": rec("1", json.dumps({"blockdevices": [
                {"name": "sdb", "type": "disk", "tran": "usb"}]})),
            "smart-sdb": rec("2", "", "error", 2),
            "smart-sat-sdb": rec("3", json.dumps({
                "smart_status": {"passed": False},
                "serial_number": "private", "ata_smart_attributes": {"table": []}}))
        }
        disk = disk_metrics(records)[0]
        self.assertEqual(disk["smart_status"], "failed")
        self.assertEqual(disk["evidence_id"], "3")

    def test_history_detects_increment(self):
        before = {"findings": [], "coverage": {}, "metrics": {
            "disks": [{"identity": "serial-sha256:ABCD", "identity_secondary": "model-serial-sha256:TEST",
                       "model": "WD", "firmware": "FW1",
                       "ata_attributes": {"197": 1}}]}}
        after = {"findings": [], "coverage": {}, "metrics": {
            "disks": [{"identity": "serial-sha256:ABCD", "device": "/dev/sdb", "identity_secondary": "model-serial-sha256:TEST",
                       "model": "WD", "firmware": "FW1",
                       "evidence_id": "3", "ata_attributes": {"197": 3}}]}}
        changes = diff_reports(before, after)["disk_metric_increases"]
        self.assertEqual(changes[0]["increase"], 2)
        self.assertEqual(changes[0]["current_device"], "/dev/sdb")

    def test_history_does_not_compare_path_only_disks(self):
        before = {"findings": [], "coverage": {}, "metrics": {
            "disks": [{"identity": "device:sda", "ata_attributes": {"197": 1}}]}}
        after = {"findings": [], "coverage": {}, "metrics": {
            "disks": [{"identity": "device:sda", "ata_attributes": {"197": 3}}]}}
        self.assertFalse(diff_reports(before, after)["disk_metric_increases"])


class RuntimeAndRedactionTests(unittest.TestCase):
    def test_docker_unhealthy(self):
        f = runtime_checks({"host-docker": rec(
            "4", '{"Names":"db","State":"running","Status":"Up 3 hours (unhealthy)"}')})
        self.assertIn("DOCKER_UNHEALTHY", [x["rule_id"] for x in f])

    def test_usb_and_io_logs(self):
        f = runtime_checks({"kernel-warnings": rec(
            "5", "usb 1-1: reset SuperSpeed USB device\nBuffer I/O error on dev sda")})
        self.assertEqual({x["rule_id"] for x in f}, {"KERNEL_IO_ERROR", "USB_LINK_RESET"})

    def test_nested_json_string_redacted(self):
        obj = {"nested": [{"message": "password=very-secret"},
                          {"Config": {"Env": ["API_KEY=another-secret"]}}]}
        safe = redact(json.dumps(obj))
        self.assertNotIn("very-secret", safe)
        self.assertNotIn("another-secret", safe)
        self.assertIsInstance(json.loads(safe), dict)


if __name__ == "__main__":
    unittest.main()
