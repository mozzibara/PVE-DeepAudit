"""Source-bound P1 API allowlist, privacy and regression tests."""
from __future__ import annotations

import json
import hashlib
import hmac
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, allowed
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.p1_api_assurance import (
    project_rrd, project_lxc_interfaces, project_qga_disk,
    project_snapshot_summary, evaluate_p1_sources,
)

PVE_FORMAT = ("--output-format", "json")


class P1ReadOnlyAPITests(unittest.TestCase):
    def test_new_allowlist_exact_and_no_updates(self):
        for path in (
            "/nodes/pve/qemu/101/snapshot/SnapSecret-12/config",
            "/nodes/pve/lxc/102/snapshot/longSecret/config",
            "/nodes/pve/lxc/102/interfaces",
            "/nodes/pve/qemu/101/agent/get-disks",
            "/nodes/pve/qemu/101/agent/get-diskstats",
        ):
            self.assertTrue(allowed(("pvesh", "get", path, *PVE_FORMAT)), path)
        self.assertTrue(allowed(("pvesh", "get", "/nodes/pve/rrddata",
                                 "--timeframe", "day", "--cf", "AVERAGE",
                                 *PVE_FORMAT)))
        for args in (
            ("pvesh", "get", "/nodes/pve/apt/update", *PVE_FORMAT),
            ("pvesh", "get", "/nodes/pve/storage/local/identity", *PVE_FORMAT),
            ("pvesh", "get", "/nodes/pve/rrddata", *PVE_FORMAT),
            ("pvesh", "get", "/nodes/pve/rrddata", "--timeframe", "year",
             "--cf", "AVERAGE", *PVE_FORMAT),
            ("pvesh", "set", "/nodes/pve/qemu/101/agent/get-disks", *PVE_FORMAT),
            ("pvesh", "get", "/nodes/pve/qemu/101/snapshot/../../secret/config",
             *PVE_FORMAT),
            ("pvesh", "get", "/nodes/pve/qemu/101/agent/exec", *PVE_FORMAT),
        ):
            self.assertFalse(allowed(args), args)

    def test_numeric_rrd_series_never_keep_private_text(self):
        raw = json.dumps([{"time": 1760000000, "cpu": 0.9, "mem": 2048,
                           "private_name": "USER_SECRET"},
                          {"time": 1760000060, "cpu": 0.7, "mem": 1024,
                           "host": "/home/SECRET"}])
        stats = json.loads(project_rrd(raw))
        self.assertEqual(stats["rows"], 2)
        self.assertEqual(stats["gauges"]["cpu"]["peak"], 0.9)
        self.assertEqual(stats["gauges"]["cpu"]["mean"], 0.8)
        self.assertNotIn("SECRET", json.dumps(stats))
        self.assertIsNone(project_rrd("not-json"))
        self.assertIsNone(project_rrd('["not-a-row"]'))

    def test_private_lxc_and_qga_device_names_are_never_emitted(self):
        interfaces = json.dumps([{"name": "private-eth0",
                                  "hwaddr": "12:34:56:78:90:12",
                                  "inet": "10.1.2.3/24",
                                  "ip-addresses": [
                                      {"ip-address": "2001:db8::abc",
                                       "ip-address-type": "ipv6"}]}])
        reduced = project_lxc_interfaces(interfaces)
        for bad in ("private-eth0", "12:34:56:78", "10.1.2.3", "db8"):
            self.assertNotIn(bad, reduced)
        self.assertEqual(json.loads(reduced)["interfaces_observed"], 1)
        disks = json.dumps([{"name": "/dev/SECRET", "serial": "SERIAL-PRIVATE",
                             "stats": {"read-bytes": 1200, "write-errors": 1}},
                            {"name": "/dev/SECRET2", "stats": {"read-bytes": 800}}])
        observed = json.loads(project_qga_disk(disks, "diskstats"))
        self.assertEqual(observed["devices_observed"], 2)
        self.assertEqual(observed["counter_totals"]["read-bytes"], 2000)
        self.assertEqual(observed["counter_totals"]["write-errors"], 1)
        self.assertNotIn("SECRET", json.dumps(observed))
        self.assertIsNone(project_qga_disk("{}", "diskstats"))
        self.assertIsNone(project_qga_disk(disks, "unknown"))

    def test_snapshot_summary_uses_guest_privacy_projector(self):
        raw = json.dumps({
            "scsi0": "local-lvm:vm-101-PRIVATE,size=40G",
            "mp0": "/home/SECRET-MOUNT,mp=/var/PRIVATE",
            "net0": "virtio=12:34:56:78:90:AB,bridge=vmbr0",
            "description": "SECRET-NOTES",
        })
        result = project_snapshot_summary(raw, b"k" * 32)
        self.assertIsNotNone(result)
        self.assertEqual(json.loads(result)["disk_fields"], 2)
        self.assertEqual(json.loads(result)["net_fields"], 1)
        self.assertNotIn("SECRET", result)

    def test_bound_evidence_name_hmac_and_no_private_args(self):
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            runner = SafeRunner(store)
            runner._volume_join_key = b"x" * 32
            digest = hmac.new(b"x" * 32, b"pve-snapshot-name\0SecretSnapshot",
                              hashlib.sha256).hexdigest()[:24]
            probes = [
                ("node-rrd-day", "/nodes/pve/rrddata",
                 ("--timeframe", "day", "--cf", "AVERAGE", *PVE_FORMAT),
                 [{"cpu": 0.1, "server": "SECRET"}]),
                ("qemu-101-snapshot-config-" + digest,
                 "/nodes/pve/qemu/101/snapshot/SecretSnapshot/config",
                 PVE_FORMAT, {"scsi0": "local-lvm:PRIVATE,size=20G"}),
                ("lxc-102-runtime-interfaces", "/nodes/pve/lxc/102/interfaces",
                 PVE_FORMAT, [{"name": "SECRET_IF", "inet": "192.0.2.1"}]),
                ("qemu-101-agent-diskstats",
                 "/nodes/pve/qemu/101/agent/get-diskstats",
                 PVE_FORMAT, [{"name": "SECRET_DISK", "read-bytes": 200}]),
            ]
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh"):
                for name, path, opts, body in probes:
                    argv = ("pvesh", "get", path, *opts)
                    with patch("pve_deepaudit.command.bounded_capture",
                               return_value=(json.dumps(body), "", 0, False, False)):
                        with self.assertRaises(ValueError):
                            runner.run("guest", "wrong-label", argv)
                        record = runner.run("guest", name, argv)
                        self.assertEqual(record["status"], "ok")
            blob = "\n".join((store.path / record["path"]).read_text()
                             for record in store.manifest())
            for secret in ("SecretSnapshot", "SECRET", "192.0.2.1", "local-lvm:PRIVATE"):
                self.assertNotIn(secret, blob)
            self.assertIn("<redacted-snapshot>", blob)

    def test_backup_job_detail_is_hmac_bound_and_projected(self):
        from pve_deepaudit.official_backup_inclusion import job_token
        from pve_deepaudit.p1_api_assurance import (
            project_backup_job_detail, evaluate_backup_job_detail,
        )
        secret = b"x" * 32
        raw = json.dumps({"id": "PRIVATE-JOB", "pool": "PRIVATE-POOL",
                          "storage": "PRIVATE-STORAGE", "schedule": "daily",
                          "vmid": "101,102", "comment": "PRIVATE-COMMENT"})
        projected = project_backup_job_detail(raw, secret)
        self.assertIsNotNone(projected)
        for word in ("PRIVATE-JOB", "PRIVATE-POOL", "PRIVATE-STORAGE",
                     "PRIVATE-COMMENT"):
            self.assertNotIn(word, projected)
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            runner = SafeRunner(store)
            runner._volume_join_key = secret
            label = "backup-job-detail-" + job_token(secret, "PRIVATE-JOB")
            argv = ("pvesh", "get", "/cluster/backup/PRIVATE-JOB", *PVE_FORMAT)
            self.assertTrue(allowed(argv))
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh"):
                with patch("pve_deepaudit.command.bounded_capture",
                           return_value=(raw, "", 0, False, False)):
                    with self.assertRaises(ValueError):
                        runner.run("host", "backup-detail-unbound", argv)
                    rec = runner.run("host", label, argv)
                    self.assertEqual(rec["status"], "ok")
            blob = "\n".join((store.path / x["path"]).read_text()
                             for x in store.manifest())
            for word in ("PRIVATE-JOB", "PRIVATE-POOL", "PRIVATE-STORAGE",
                         "PRIVATE-COMMENT"):
                self.assertNotIn(word, blob)
            self.assertIn("<redacted-job>", blob)
        coverage, findings = evaluate_backup_job_detail([{
            "status": "ok", "evidence": "test",
            "divergent_options": ["schedule"]}])
        self.assertEqual(coverage["successful"], 1)
        self.assertEqual(findings[0]["rule_id"],
                         "PVE_BACKUP_JOB_LIST_DETAIL_MISMATCH")

    def test_high_cpu_rule_requires_sustained_samples(self):
        class Fixture:
            node_rrd_info = {"rows": 10, "gauges":
                             {"cpu": {"mean": 0.93, "samples": 10}}}
            node_rrd_evidence = "rrd"
            snapshot_config_probes = []
            p1_guest_probes = [
                {"area": "diskstats", "status": "ok", "evidence": "qga",
                 "summary": {"counter_totals": {"write-errors": 2}}}]
        coverage, findings = evaluate_p1_sources(Fixture())
        self.assertEqual(coverage["pve-node-rrd-day"]["successful"], 1)
        self.assertEqual({x["rule_id"] for x in findings},
                         {"NODE_RRD_SUSTAINED_CPU_USAGE", "QGA_DISK_IO_ERRORS_REPORTED"})


if __name__ == "__main__":
    unittest.main()
