"""Adjacent PVE disk/source leakage and same-run UPID privacy regression."""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.history import diff_reports
from pve_deepaudit.privacy_projection import (
    project_udev, project_node_disks, project_nvme_cli,
    project_portable_report,
)

KEY = b"L" * 32
UPID = "UPID:pve:00000111:00000122:00000133:vzdump:101:root@pam:"


def raw_udev():
    return ("ID_BUS=usb\n"
            "ID_USB_DRIVER=uas\n"
            "ID_PATH=pci-0000:00:14.0-usb-0:3:1.0-scsi-0:0:0:0\n"
            "ID_SERIAL=SECRET-DISK-SERIAL-AAAA\n"
            "ID_SERIAL_SHORT=SECRET-DISK-SERIAL-BBBB\n"
            "ID_WWN=SECRET-DEVICE-WWN\n"
            "ID_USB_INTERFACES=:080650:\n"
            "SUDO_USER=PRIVATE-HOST-USER\n")


class AdjacentDiskSourceTests(unittest.TestCase):
    def test_udev_projector_retains_uas_not_real_path_or_serial(self):
        minimized = project_udev(raw_udev(), KEY)
        self.assertIn("ID_USB_DRIVER=uas", minimized)
        self.assertIn("ID_BUS=usb", minimized)
        self.assertIn("ID_PATH_HMAC=", minimized)
        for private in ("SECRET-DISK", "PRIVATE-HOST-USER", "pci-0000"):
            self.assertNotIn(private, minimized)
        self.assertNotEqual(minimized, project_udev(raw_udev(), b"M"*32))

    def test_pve_node_disks_persist_only_structural_disk_fields(self):
        source = json.dumps([{
            "devpath": "/dev/sda", "type": "hdd", "model": "WD40",
            "serial": "SECRET-NODE-DISK-SERIAL", "wwn": "5000c5001234abcd",
            "size": 4000000000000, "by_id": "SECRET-BY-ID-PATH",
            "health": "PASSED", "notes": "PRIVATE-NOTE",
        }])
        redacted = project_node_disks(source, KEY)
        self.assertIsNotNone(redacted)
        for token in ("SECRET-NODE", "5000c5001234abcd", "SECRET-BY-ID",
                      "PRIVATE-NOTE"):
            self.assertNotIn(token, redacted)
        body = json.loads(redacted)[0]
        self.assertEqual(body["devpath"], "/dev/sda")
        self.assertEqual(body["size"], 4000000000000)
        self.assertIn("serial_hmac", body)
        self.assertIn("wwn_hmac", body)

    def test_nvme_cli_output_only_retains_numeric_health_counters(self):
        source = ("NVMe device: /dev/nvme0n1\n"
                  "serial: SECRET-NVME-USER-9999\n"
                  "critical_warning : 0\n"
                  "percentage_used : 11%\n"
                  "media_errors : 4\n"
                  "power_on_hours : 1000\n")
        minimized = project_nvme_cli(source, KEY)
        self.assertNotIn("SECRET-NVME", minimized)
        self.assertNotIn("/dev/nvme0n1", minimized)
        assert json.loads(minimized)["counters"]["media_errors"] == 4

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/udevadm")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_udev_prerecord_projection_preserves_transient_topology(self, cap, which):
        cap.return_value = (raw_udev(), "SECRET-ERR", 0, False, False)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            row = SafeRunner(store).run(
                "host", "udev-sda",
                ("udevadm", "info", "--query=property", "--name=/dev/sda"))
            self.assertEqual(row["status"], "ok")
            self.assertEqual(row["_stdout"], raw_udev())
            raw = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertIn("ID_USB_DRIVER=uas", raw)
            self.assertNotIn("SECRET-DISK", raw)
            self.assertNotIn("SECRET-ERR", raw)

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_task_page_raw_upid_is_per_run_hmac_and_never_stored(self, cap, which):
        cap.return_value = (json.dumps([{
            "upid": UPID, "type": "vzdump", "starttime": 1790000000,
            "status": "OK", "user": "SECRET-ACCOUNT-ALIAS",
        }]), "", 0, False, False)
        args = ("pvesh", "get", "/nodes/pve/tasks",
                "--typefilter", "vzdump", "--source", "all",
                "--limit", "200", "--start", "0", "--since", "1790000000",
                "--output-format", "json")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            state = runner.run("host", "backup-tasks", args)
            body = json.loads((store.path / store.manifest()[0]["path"]).read_text())
            projected = json.loads(body["stdout"])
            self.assertIn("upid_hmac", projected[0])
            self.assertNotIn("upid_sha256", projected[0])
            self.assertEqual(projected[0]["upid_hmac"], hmac.new(
                runner._volume_join_key, ("task-upid\0" + UPID).encode(),
                hashlib.sha256).hexdigest())
            for private in (UPID, "SECRET-ACCOUNT-ALIAS", "root@pam"):
                self.assertNotIn(private, json.dumps(body))
            self.assertEqual(state["_private_task_index"][0]["upid"], UPID)

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_backup_task_log_persists_hmac_not_guest_vmid(self, cap, which):
        cap.return_value = (json.dumps([{
            "t": "INFO: Finished Backup of VM 101"
        }, {"t": "Backup of CT 102 failed"}]), "", 0, False, False)
        args = ("pvesh", "get", f"/nodes/pve/tasks/{UPID}/log",
                "--start", "0", "--limit", "3000", "--output-format", "json")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            row = runner.run("host", "backup-task-log-0", args)
            self.assertEqual(row["status"], "ok")
            self.assertEqual(json.loads(row["_stdout"]), [
                {"t": "Finished Backup of VM 101"},
                {"t": "Backup of CT 102 failed"}])
            evidence = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("Finished Backup of VM 101", evidence)
            self.assertNotIn("Backup of CT 102", evidence)
            self.assertNotIn(UPID, evidence)
            body = json.loads(json.loads(evidence)["stdout"])
            self.assertEqual({x["outcome"] for x in body}, {"finished", "failed"})
            self.assertTrue(all(len(x["guest_hmac"]) == 32 for x in body))

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_not_backed_up_policy_hides_guest_ids_from_evidence(self, cap, which):
        cap.return_value = (json.dumps([
            {"type": "qemu", "vmid": 101, "name": "PERSONAL-POLICY-GUEST"},
            {"type": "lxc", "vmid": 102, "notes": "SECRET-POLICY-NOTE"},
        ]), "", 0, False, False)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            row = SafeRunner(store).run(
                "backup", "backup-policy-not-backed-up",
                ("pvesh", "get", "/cluster/backup-info/not-backed-up",
                 "--output-format", "json"))
            self.assertEqual(row["status"], "ok")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("PERSONAL-POLICY-GUEST", body)
            self.assertNotIn("SECRET-POLICY-NOTE", body)
            payload = json.loads(json.loads(body)["stdout"])
            self.assertEqual([x["type"] for x in payload], ["qemu", "lxc"])
            self.assertTrue(all("vmid_hmac" in x and "vmid" not in x
                                for x in payload))
            self.assertEqual(len(json.loads(row["_stdout"])), 2)

    def test_rendered_disk_and_smart_finding_identity_use_identical_hmac(self):
        original = "serial-sha256:" + "a" * 24
        report = {
            "summary": {"guests": []},
            "findings": [{"severity": "critical", "rule_id": "SMART_DEVICE",
                          "title": "threshold", "detail": "per disk",
                          "target": original, "evidence_ids": []}],
            "metrics": {"disks": [{
                "identity": original, "identity_secondary": None,
                "device": "/dev/sda"}]},
            "topology": {"nodes": [{"identity": original, "device": "/dev/sda"}]},
        }
        projected = project_portable_report(report, KEY)
        new = projected["metrics"]["disks"][0]["identity"]
        self.assertEqual(new, projected["topology"]["nodes"][0]["identity"])
        self.assertEqual(new, projected["findings"][0]["target"])
        self.assertNotIn(original, json.dumps(projected))

    def test_history_never_computes_cross_scan_ata_trend_for_hmac_identity(self):
        def report(ident):
            return {"metrics": {"disks": [{
                "identity": ident, "identity_confidence": "serial",
                "cross_run_identity_comparable": False,
                "firmware": "FW1", "model": "WD40",
                "ata_attributes": {"5": 50},
                "ata_attribute_details": {"5": {
                    "normalized_value": 90}}}],
                "storages": []},
                "findings": [], "coverage": {}}
        old = report("serial-hmac:" + "a" * 32)
        new = report("serial-hmac:" + "b" * 32)
        delta = diff_reports(old, new)
        self.assertTrue(delta["disk_identity_comparison_unavailable_per_run_hmac"])
        self.assertEqual(delta["disk_metric_increases"], [])
        self.assertEqual(delta["disk_ata_normalized_changes"], [])


if __name__ == "__main__":
    unittest.main()
