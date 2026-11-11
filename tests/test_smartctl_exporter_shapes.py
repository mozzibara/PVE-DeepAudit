"""SMART exporter fixture-shape regressions: ATA-SAT, SCSI, and NVMe.

Examples shaped after prometheus-community/smartctl_exporter testdata; no
upstream binaries or monitor daemons are executed on the audited host.
"""
import json
import unittest

from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.health import smart_checks
from pve_deepaudit.history import diff_reports
from pve_deepaudit.reports import render_html, render_markdown


def rec(eid, obj, rc=0, status="ok"):
    return {"id": eid, "status": status, "returncode": rc,
            "truncated": False, "_stdout": json.dumps(obj)}


def dev(name, smart):
    return {
        "lsblk": rec("001", {"blockdevices": [
            {"name": name, "type": "disk", "tran": "usb"}]}),
        f"smart-{name}": rec("002", smart),
    }


class SmartDiversityTests(unittest.TestCase):
    def test_ata_sat_firmware_rotation_and_powercycles(self):
        records = dev("sda", {
            "device": {"protocol": "ATA", "type": "sat"},
            "model_name": "HGST HUS726040ALE614",
            "firmware_version": "APGNW7JH",
            "rotation_rate": 7200, "power_cycle_count": 121,
            "logical_block_size": 512, "physical_block_size": 4096,
            "power_on_time": {"hours": 42454},
            "serial_number": "PRIVATE-SERIAL",
            "smart_status": {"passed": True},
            "ata_smart_attributes": {"table": [
                {"id": 5, "raw": {"value": 0}},
                {"id": 199, "raw": {"value": 1}},
            ]},
        })
        metric = disk_metrics(records)[0]
        self.assertEqual(metric["smart_protocol"], "ATA")
        self.assertEqual(metric["firmware"], "APGNW7JH")
        self.assertEqual(metric["rotation_rpm"], 7200)
        self.assertEqual(metric["power_on_hours"], 42454)
        self.assertEqual(metric["power_cycle_count"], 121)
        self.assertEqual(metric["logical_block_bytes"], 512)
        self.assertEqual(metric["physical_block_bytes"], 4096)
        self.assertNotIn("PRIVATE-SERIAL", json.dumps(metric))
        rules = {f["rule_id"]: f for f in smart_checks(records)}
        self.assertIn("SMART_ATA_LINK_CRC_HISTORY", rules)
        self.assertEqual(rules["SMART_ATA_LINK_CRC_HISTORY"]["severity"], "info")
        self.assertNotIn("SMART_FAILED", rules)

    def test_scsi_grown_defects_and_uncorrected_errors(self):
        records = dev("sdb", {
            "device": {"protocol": "SCSI", "type": "scsi"},
            "scsi_model_name": "SEAGATE ST373453LC",
            "firmware_version": "0004", "rotation_rate": 15015,
            "scsi_grown_defect_list": 260,
            "scsi_error_counter_log": {
                "read": {"total_uncorrected_errors": 1},
                "write": {"total_uncorrected_errors": 535},
            },
            "smart_status": {"passed": True},
        })
        metric = disk_metrics(records)[0]
        self.assertEqual(metric["model"], "SEAGATE ST373453LC")
        self.assertEqual(metric["scsi"]["grown_defect_list"], 260)
        self.assertEqual(metric["scsi"]["read_uncorrected"], 1)
        self.assertEqual(metric["scsi"]["write_uncorrected"], 535)
        rules = smart_checks(records)
        self.assertEqual({f["rule_id"] for f in rules},
                         {"SMART_SCSI_GROWN_DEFECTS", "SMART_SCSI_UNCORRECTED"})
        self.assertTrue(all(f["evidence_ids"] == ["002"] for f in rules))

    def test_nvme_telemetry_keeps_counters(self):
        records = dev("nvme0n1", {
            "device": {"protocol": "NVMe", "type": "nvme"},
            "model_name": "INTEL SSDPE2KX020T7",
            "power_cycle_count": 90, "smart_status": {"passed": True},
            "nvme_smart_health_information_log": {
                "media_errors": 0, "percentage_used": 18,
                "available_spare": 100, "available_spare_threshold": 10,
                "num_err_log_entries": 11,
                "data_units_read": 15000, "data_units_written": 7000,
            },
        })
        metric = disk_metrics(records)[0]
        self.assertEqual(metric["nvme"]["num_err_log_entries"], 11)
        self.assertEqual(metric["nvme"]["data_units_written"], 7000)
        self.assertEqual(metric["power_cycle_count"], 90)
        self.assertNotIn("SMART_NVME_MEDIA_ERRORS",
                         {f["rule_id"] for f in smart_checks(records)})

    def test_failing_now_attribute_is_critical(self):
        records = dev("sdc", {
            "smart_status": {"passed": True},
            "ata_smart_attributes": {"table": [
                {"id": 5, "raw": {"value": 2}, "when_failed": "FAILING_NOW"},
            ]},
        })
        findings = smart_checks(records)
        self.assertIn("SMART_ATTRIBUTE_FAILING_NOW",
                      {f["rule_id"] for f in findings})
        self.assertEqual(next(f for f in findings
                              if f["rule_id"] == "SMART_ATTRIBUTE_FAILING_NOW")["severity"],
                         "critical")

    def test_scsi_defects_and_nvme_error_counters_historical_delta(self):
        before = {"findings": [], "coverage": {}, "metrics": {
            "disks": [
                {"identity": "wwn-sha256:abc", "scsi": {
                    "grown_defect_list": 1, "read_uncorrected": 2},
                    "nvme": {"num_err_log_entries": 9}}
            ]}}
        after = {"findings": [], "coverage": {}, "metrics": {
            "disks": [
                {"identity": "wwn-sha256:abc", "scsi": {
                    "grown_defect_list": 3, "read_uncorrected": 2},
                    "nvme": {"num_err_log_entries": 10},
                    "evidence_id": "002"}]}}
        changes = diff_reports(before, after)["disk_metric_increases"]
        self.assertEqual({x["metric"] for x in changes},
                         {"scsi.grown_defect_list", "nvme.num_err_log_entries"})

    def test_disk_report_has_smart_metadata(self):
        disk = disk_metrics(dev("sda", {
            "model_name": "WD RED", "firmware_version": "82.00A82",
            "rotation_rate": 5400, "power_cycle_count": 20,
            "power_on_time": {"hours": 14000},
            "smart_status": {"passed": True},
        }))[0]
        r = {"summary": {"node": "pve", "guests": []},
             "created_at": "2026-11-12", "coverage": {}, "findings": [],
             "metrics": {"disks": [disk]}, "topology": {}}
        md = render_markdown(r)
        html = render_html(r)
        self.assertIn("82\\.00A82", md)
        self.assertIn("82.00A82", html)
        for out in (md, html):
            self.assertIn("14000", out)
            self.assertIn("5400", out)


if __name__ == "__main__":
    unittest.main()
