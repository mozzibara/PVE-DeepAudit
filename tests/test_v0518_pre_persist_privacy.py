"""Privacy boundary regression: pre-disk source projectors and in-memory joins.

Fixtures are synthetic and contain deliberately non-secret marker strings.
Every mock run must preserve rule semantics while keeping sensitive values
out of evidence and exported artifacts. No real device or PVE is accessed.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.backup import _selection, backup_checks
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.lxc_mount_assurance import inspect_lxc_config
from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.privacy_projection import (
    project_lsblk, project_smartctl, project_guest_config,
    project_backup_jobs, project_portable_report,
)
from pve_deepaudit.reports import write_reports

KEY = b"Q" * 32
OTHER = b"W" * 32
LSBLK_ARGS = ("lsblk", "-b", "-J", "-o",
              "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME")


def fixture_lsblk():
    return json.dumps({"blockdevices": [{
        "name": "sda", "type": "disk", "size": "4000000000000",
        "tran": "usb", "serial": "PERSONAL-SERIAL-9999",
        "wwn": "0x5000c5001234abcd",
        "mountpoint": "/mnt/USER-PERSONAL-FILES",
        "model": "MyHDD", "children": [{
            "name": "sda1", "type": "part", "size": "4000000000000",
            "mountpoint": "/home/SECRET-MOUNT-PATH", "pkname": "sda",
        }],
    }]})


def fixture_smart():
    return json.dumps({
        "smartctl": {"exit_status": 8, "messages": [
            {"string": "WARNING username=PERSONAL-PASSWORD"},
        ]},
        "serial_number": "PERSONAL-SERIAL-9999",
        "wwn": {"naa": 5, "oui": 0xc50012, "id": 0x34abcd},
        "model_name": "WDC-WD40TEST", "firmware_version": "FW1",
        "user_capacity": {"bytes": 4000000000000},
        "vendor_private": "SECRET-SMART-DEVICE",
        "smart_status": {"passed": False},
        "ata_smart_attributes": {"table": [{
            "id": 5, "name": "SECRET_ATTRIBUTE_NAME",
            "value": 90, "worst": 90, "thresh": 36, "when_failed": "now",
            "raw": {"value": 7, "string": "SERIAL-USER-NOTE"},
        }]},
        "ata_smart_self_test_log": {"standard": {"table": [{
            "status": {"string": "Completed: read failure at /mnt/PRIVATE-DOCUMENT"},
        }]}},
        "nvme_smart_health_information_log": {"media_errors": 5, "percentage_used": 3},
        "temperature": {"current": 41}, "power_on_time": {"hours": 2100},
    })


def fixture_config():
    return json.dumps({
        "unprivileged": 0, "onboot": 1, "tags": "PERSONAL-SECRET-TAG",
        "description": "PRIVATE-CONFIG-NOTE",
        "scsi0": "local-lvm:vm-101-PERSONAL-DISK,size=8G,backup=0",
        "mp0": "/home/PRIVATE-HOST-SOURCE,mp=/PRIVATE-GUEST-TARGET,ro=1",
        "net0": "virtio=00:11:22:33:44:55,bridge=vmbr0,firewall=1,tag=25",
        "hostpci0": "0000:00:02.0",
    })


def fixture_jobs():
    return json.dumps([{
        "id": "PERSONAL-JOB-ABCD", "pool": "PERSONAL-POOL-IDENTIFIER",
        "storage": "PERSONAL-STORAGE-TARGET", "node": "PRIVATE-NODE-NAME",
        "comment": "SECRET-BACKUP-COMMENT", "vmid": "101",
        "schedule": "daily", "enabled": 1, "next-run": 1794510000,
        "repeat-missed": 1, "prune-backups": "keep-last=7",
    }])


class SourceProjectionUnitTests(unittest.TestCase):
    def test_lsblk_hmac_removes_serial_wwn_and_mounts(self):
        projected = project_lsblk(fixture_lsblk(), KEY)
        self.assertIsNotNone(projected)
        for secret in ("PERSONAL-SERIAL-9999", "5000c5001234abcd",
                       "USER-PERSONAL-FILES", "SECRET-MOUNT-PATH"):
            self.assertNotIn(secret, projected)
        row = json.loads(projected)["blockdevices"][0]
        self.assertEqual(row["type"], "disk")
        self.assertEqual(row["tran"], "usb")
        # Independent domain/value expectations, including normalized WWN.
        def expected(domain, value):
            return hmac.new(KEY, (domain + "\0" + value).encode("utf-8"),
                            hashlib.sha256).hexdigest()[:32]
        self.assertEqual(row["serial_hmac"], expected("serial", "PERSONAL-SERIAL-9999"))
        self.assertEqual(row["wwn_hmac"], expected("wwn", "5000c5001234abcd"))
        self.assertEqual(row["mountpoint"], "mount-hmac:" + expected("mount", "/mnt/USER-PERSONAL-FILES"))
        self.assertEqual(row["children"][0]["mountpoint"],
                         "mount-hmac:" + expected("mount", "/home/SECRET-MOUNT-PATH"))
        self.assertEqual(row["children"][0]["pkname"], "sda")
        self.assertNotEqual(projected, project_lsblk(fixture_lsblk(), OTHER))

    def test_smart_schema_retains_health_counters_not_private_text(self):
        projected = project_smartctl(fixture_smart(), KEY)
        self.assertIsNotNone(projected)
        for secret in ("PERSONAL-SERIAL-9999", "SECRET-SMART-DEVICE",
                       "SECRET_ATTRIBUTE_NAME", "PRIVATE-DOCUMENT",
                       "SERIAL-USER-NOTE", "PERSONAL-PASSWORD"):
            self.assertNotIn(secret, projected)
        data = json.loads(projected)
        self.assertEqual(data["smartctl"]["exit_status"], 8)
        self.assertIs(data["smart_status"]["passed"], False)
        self.assertEqual(data["ata_smart_attributes"]["table"][0]["raw"]["value"], 7)
        self.assertEqual(data["ata_smart_self_test_log"]["standard"]["table"][0]["status"]["string"],
                         "Completed: read failure")
        self.assertEqual(data["nvme_smart_health_information_log"]["media_errors"], 5)
        self.assertNotEqual(data["serial_hmac"], json.loads(project_smartctl(
            fixture_smart(), OTHER))["serial_hmac"])

    def test_guest_config_never_serializes_raw_volume_host_paths_mac_or_tags(self):
        projected = project_guest_config(fixture_config(), KEY)
        self.assertIsNotNone(projected)
        for raw in ("PERSONAL-DISK", "PRIVATE-HOST-SOURCE", "PRIVATE-GUEST-TARGET",
                    "PERSONAL-SECRET-TAG", "SECRET-BACKUP-COMMENT",
                    "00:11:22:33:44:55", "PRIVATE-CONFIG-NOTE"):
            self.assertNotIn(raw, projected)
        cfg = json.loads(projected)
        self.assertEqual(cfg["onboot"], 1)
        self.assertIn("backup=0", cfg["scsi0"])
        self.assertIn("ro=1", cfg["mp0"])
        self.assertTrue(cfg["mp0"].startswith("/by-hmac/"))
        self.assertTrue(cfg["scsi0"].startswith("local-lvm:volume-hmac-"))
        self.assertIn("bridge=vmbr0", cfg["net0"])
        self.assertIn("firewall=1", cfg["net0"])

    def test_backup_job_projector_minimizes_descriptions_and_selectors(self):
        projected = project_backup_jobs(fixture_jobs(), KEY)
        self.assertIsNotNone(projected)
        for secret in ("PERSONAL-JOB-ABCD", "PERSONAL-POOL-IDENTIFIER",
                       "PERSONAL-STORAGE-TARGET", "PRIVATE-NODE-NAME",
                       "SECRET-BACKUP-COMMENT"):
            self.assertNotIn(secret, projected)
        job = json.loads(projected)[0]
        self.assertEqual(job["schedule"], "daily")
        self.assertEqual(len(job["vmid_hmac"]), 1)
        self.assertNotIn("vmid", job)
        self.assertTrue(job["pool"].startswith("pool-hmac:"))
        self.assertEqual(_selection(json.loads(fixture_jobs())[0], "101"), "yes")
        self.assertNotEqual(projected, project_backup_jobs(fixture_jobs(), OTHER))

    def test_fail_closed_on_malformed_or_oversized_source(self):
        for project, payload in (
            (project_lsblk, '{"blockdevices":"not-list"}'),
            (project_smartctl, '{"ata_smart_attributes":{"table":"not-list"}}'),
            (project_guest_config, '["not","dict"]'),
            (project_backup_jobs, '{"data":"not-list"}'),
        ):
            self.assertIsNone(project(payload, KEY))
        self.assertIsNone(project_lsblk("x" * 120001, KEY))


class PreDiskRunnerTests(unittest.TestCase):
    def _run(self, name, args, raw, rc=0):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/example"), patch(
                    "pve_deepaudit.command.bounded_capture",
                    return_value=(raw, "PRIVATE-STDERR-NOTE", rc, False, False)):
                runner = SafeRunner(store)
                rec = runner.run("host", name, args)
                body = (store.path / store.manifest()[0]["path"]).read_text()
                manifest = json.dumps(store.manifest())
                self.assertNotIn("PRIVATE-STDERR-NOTE", body)
                self.assertEqual(rec["_stdout"], raw)
                self.assertTrue(rec["_privacy_projected"])
                return rec, body, manifest, runner

    def test_lsblk_persisted_projected_while_internal_analysis_stays_full(self):
        rec, body, manifest, runner = self._run(
            "lsblk", LSBLK_ARGS, fixture_lsblk())
        self.assertNotIn("PERSONAL-SERIAL-9999", body + manifest)
        self.assertNotIn("USER-PERSONAL-FILES", body)
        self.assertIn("serial_hmac", body)
        state = disk_metrics({"lsblk": rec})
        self.assertEqual(len(state), 1)
        self.assertEqual(state[0]["identity_confidence"], "wwn")

    def test_smart_nonzero_exit_keeps_counters_and_redacts_evidence(self):
        rec, body, _, runner = self._run(
            "smart-sda", ("smartctl", "-j", "-a", "-n", "standby", "/dev/sda"),
            fixture_smart(), rc=8)
        self.assertEqual(rec["returncode"], 8)
        self.assertEqual(rec["status"], "error")
        self.assertNotIn("SECRET-SMART-DEVICE", body)
        self.assertIn("ata_smart_attributes", body)
        rec_lsblk = {"id": "L", "status": "ok", "truncated": False,
                     "_stdout": fixture_lsblk()}
        metrics = disk_metrics({"lsblk": rec_lsblk, "smart-sda": rec})
        self.assertEqual(metrics[0]["smart_status"], "failed")
        self.assertEqual(metrics[0]["ata_attributes"]["5"], 7)

    def test_guest_config_analysis_and_report_have_disjoint_privacy_views(self):
        args = ("pvesh", "get", "/nodes/pve/lxc/101/config",
                "--output-format", "json")
        rec, body, _, runner = self._run("lxc-101-config", args, fixture_config())
        self.assertNotIn("PERSONAL-DISK", body)
        self.assertNotIn("PRIVATE-HOST-SOURCE", body)
        self.assertNotIn("PERSONAL-SECRET-TAG", body)
        original = json.loads(rec["_stdout"])
        guest = {"type": "lxc", "vmid": "101", "config": original,
                 "name": "PRIVATE-PERSON-NAME", "config_evidence": "0001"}
        state = inspect_lxc_config(guest)
        self.assertEqual(state["mounts"][0]["kind"], "bind")
        self.assertTrue(any(x["readonly_configured"] for x in state["mounts"]))
        report = {"summary": {"guests": [guest]}, "findings": [], "coverage": {},
                  "metrics": {"disks": []}, "topology": {"nodes": []}}
        projected = project_portable_report(report, runner._volume_join_key,
                                            runner._privacy_values)
        encoded = json.dumps(projected)
        for secret in ("PERSONAL-DISK", "PRIVATE-HOST-SOURCE", "PRIVATE-PERSON-NAME",
                       "PERSONAL-SECRET-TAG"):
            self.assertNotIn(secret, encoded)
        self.assertEqual(report["summary"]["guests"][0]["name"], "PRIVATE-PERSON-NAME")
        self.assertIn("backup=0", encoded)

    def test_backup_jobs_store_minimized_and_analysis_retention_is_unchanged(self):
        args = ("pvesh", "get", "/cluster/backup", "--output-format", "json")
        rec, body, _, runner = self._run("backup-jobs", args, fixture_jobs())
        self.assertNotIn("PERSONAL-JOB-ABCD", body)
        self.assertNotIn("PERSONAL-POOL-IDENTIFIER", body)
        self.assertEqual(_selection(json.loads(rec["_stdout"])[0], "101"), "yes")
        report = {"summary": {"guests": []}, "findings": [{
            "rule_id": "BACKUP_JOB_DISABLED",
            "detail": "configured job PERSONAL-JOB-ABCD on PERSONAL-STORAGE-TARGET",
            "target": "backup/job/PERSONAL-JOB-ABCD",
            "severity": "info", "evidence_ids": ["0001"],
        }], "metrics": {"disks": []}, "topology": {"nodes": []}}
        hidden = project_portable_report(
            report, runner._volume_join_key, runner._privacy_values)
        self.assertNotIn("PERSONAL-JOB-ABCD", json.dumps(hidden))
        self.assertNotIn("PERSONAL-STORAGE-TARGET", json.dumps(hidden))
        self.assertEqual(hidden["findings"][0]["rule_id"], "BACKUP_JOB_DISABLED")

    def test_no_sensitive_probe_can_use_wrong_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            with patch("pve_deepaudit.command.shutil.which") as which:
                with self.assertRaises(ValueError):
                    runner.run("host", "raw-lsblk", LSBLK_ARGS)
                with self.assertRaises(ValueError):
                    runner.run("host", "smart-raw",
                               ("smartctl", "-j", "-a", "/dev/sda"))
                which.assert_not_called()
            self.assertEqual(store.manifest(), [])


class PortableReportIdentityTests(unittest.TestCase):
    def test_identity_hashes_are_run_local_and_device_metrics_retained(self):
        base = {
            "summary": {"guests": []}, "findings": [], "coverage": {},
            "metrics": {"disks": [{
                "device": "/dev/sda", "identity": "serial-sha256:" + "a" * 24,
                "identity_secondary": "model-serial-sha256:" + "b" * 24,
                "smart_status": "passed", "ata_attributes": {"5": 0},
                "model": "WDC-WD40TEST", "firmware": "FW1",
            }]},
            "topology": {"nodes": [{
                "device": "/dev/sda", "identity": "serial-sha256:" + "a" * 24,
                "mountpoint": "/mnt/PERSONAL-HOME-BACKUP"}]},
        }
        before = copy.deepcopy(base)
        first = project_portable_report(base, KEY)
        second = project_portable_report(base, OTHER)
        disk1 = first["metrics"]["disks"][0]
        self.assertTrue(disk1["identity"].startswith("serial-hmac:"))
        self.assertFalse(disk1["cross_run_identity_comparable"])
        self.assertNotEqual(disk1["identity"], second["metrics"]["disks"][0]["identity"])
        self.assertEqual(disk1["ata_attributes"], {"5": 0})
        self.assertEqual(disk1["model"], "WDC-WD40TEST")
        self.assertNotIn("PERSONAL-HOME-BACKUP", json.dumps(first))
        self.assertEqual(base, before)

    def test_numeric_counter_equal_to_serial_is_not_string_identifier_leak(self):
        report = {"summary": {"guests": []}, "findings": [],
                  "metrics": {"disks": [], "counter": 1234,
                              "system_counters": {"disks": {"nvme0n1": {"read": 1234}}}},
                  "topology": {"nodes": []}}
        safe = project_portable_report(
            report, KEY, {"1234": "serial-hmac:synthetic",
                          "nvme0n1": "serial-hmac:synthetic2"})
        self.assertEqual(safe["metrics"]["counter"], 1234)
        self.assertIn("nvme0n1", safe["metrics"]["system_counters"]["disks"])

    def test_unexpected_dynamic_report_key_is_rejected_if_raw_identifier(self):
        report = {"summary": {"guests": []}, "findings": [],
                  "metrics": {"disks": [],
                              "private": {"PRIVATE-SENSITIVE-ID": 1}},
                  "topology": {"nodes": []}}
        with self.assertRaisesRegex(ValueError, "sensitive selector"):
            project_portable_report(
                report, KEY,
                {"PRIVATE-SENSITIVE-ID": "serial-hmac:safe"})

    def test_more_than_256_sensitive_values_are_all_projected(self):
        aliases = {f"PRIVATE-LABEL-{i:04d}": f"alias-hmac:{i:04d}"
                   for i in range(300)}
        report = {"summary": {"guests": []}, "metrics": {"disks": []},
                  "topology": {"nodes": []}, "findings": [{
                      "title": "PRIVATE-LABEL-0299",
                      "detail": "PRIVATE-LABEL-0000",
                      "target": "backup/job/PRIVATE-LABEL-0257",
                  }]}
        safe = project_portable_report(report, KEY, aliases)
        self.assertNotIn("PRIVATE-LABEL-", json.dumps(safe))
        self.assertIn("alias-hmac:0299", json.dumps(safe))

    def test_reports_written_after_projection_contain_no_raw_source_markers(self):
        report = {
            "schema_version": "1",
            "created_at": "2026-11-13T00:00:00Z",
            "summary": {"node": "pve", "guests": [{
                "type": "qemu", "vmid": "101", "status": "running",
                "name": "PERSONAL-GUEST-LABEL",
                "config": json.loads(fixture_config()),
                "internal_probe": "skipped",
            }]},
            "metrics": {"disks": []}, "topology": {"nodes": []},
            "findings": [], "coverage": {}, "adapters": [],
            "evidence_manifest": [],
        }
        minimized = project_portable_report(report, KEY)
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(Path(tmp), minimized)
            combined = "\n".join((Path(tmp) / name).read_text()
                                 for name in ("report.json", "report.md", "report.html"))
            for secret in ("PERSONAL-GUEST-LABEL", "PERSONAL-DISK",
                           "PRIVATE-HOST-SOURCE", "PERSONAL-SECRET-TAG"):
                self.assertNotIn(secret, combined)


if __name__ == "__main__":
    unittest.main()
