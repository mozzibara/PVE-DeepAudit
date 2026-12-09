"""P0 Proxmox read-only endpoint and pre-persistence privacy regression."""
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
from pve_deepaudit.runtime_api_assurance import (
    project_guest_pending, project_guest_current, project_storage_status,
    evaluate_guest_runtime, evaluate_storage_status,
)


class P0RuntimeStorageTests(unittest.TestCase):
    def test_allowlist_is_exact_and_read_only(self):
        for suffix in ("qemu/101/pending", "qemu/101/status/current",
                       "lxc/102/pending", "lxc/102/status/current",
                       "storage/local/status"):
            self.assertTrue(allowed((
                "pvesh", "get", "/nodes/pve/" + suffix,
                "--output-format", "json")), suffix)
        for path in ("/nodes/pve/qemu/101/agent/get-users",
                     "/nodes/pve/qemu/101/status/start",
                     "/nodes/pve/storage/local/identity",
                     "/nodes/pve/storage/../../etc/status",
                     "/nodes/pve/lxc/102/exec"):
            self.assertFalse(allowed(("pvesh", "get", path,
                                      "--output-format", "json")), path)
        self.assertFalse(allowed(("pvesh", "set",
                                  "/nodes/pve/qemu/101/pending",
                                  "--output-format", "json")))

    def test_pending_runtime_and_storage_strip_sensitive_fields(self):
        raw = json.dumps([
            {"key": "net0", "value": "virtio=PRIVATE-MAC-1234",
             "pending": "virtio=PRIVATE-MAC-5678"},
            {"key": "mp0", "value": "/home/PRIVATE-PATH",
             "delete": 1}])
        result = project_guest_pending(raw)
        self.assertEqual(json.loads(result)["pending_changes"], 2)
        self.assertEqual(json.loads(project_guest_pending(json.dumps([{"key": "scsi1", "delete": 2}])))["pending_changes"], 1)
        for word in ("PRIVATE", "virtio", "/home"):
            self.assertNotIn(word, result)
        current = project_guest_current(json.dumps({
            "status": "running", "mem": 42, "pid": 100,
            "name": "PRIVATE-HOSTNAME", "ip": "PRIVATE-ADDRESS"}))
        self.assertEqual(json.loads(current), {"status": "running", "mem": 42})
        storage = project_storage_status(json.dumps({
            "active": 0, "total": 9000, "used": 500,
            "storage": "PRIVATE-STORE", "path": "/home/PRIVATE-PATH",
            "type": "pbs", "content": "backup,images"}))
        self.assertEqual(json.loads(storage),
                         {"total": 9000, "used": 500, "active": 0,
                          "type": "pbs", "content": "backup,images"})
        for invalid in ("not-json", "x" * 120001):
            self.assertIsNone(project_guest_pending(invalid))
        self.assertIsNone(project_guest_current("[]"))
        self.assertIsNone(project_storage_status("[]"))

    def test_evidence_bound_name_and_raw_data_never_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            runner._volume_join_key = b"z" * 32
            h = hmac.new(b"z" * 32, b"pve-storage-selector\0PRIVATE-STORE",
                         hashlib.sha256).hexdigest()[:24]
            probes = [
                ("storage-status-" + h,
                 "/nodes/pve/storage/PRIVATE-STORE/status",
                 {"active": 1, "total": 1024, "storage": "PRIVATE-STORE",
                  "path": "/home/PRIVATE"}),
                ("qemu-101-pending", "/nodes/pve/qemu/101/pending",
                 [{"key": "net0", "value": "PRIVATE-ADDR",
                   "pending": "OTHER-PRIVATE-ADDR"}]),
                ("qemu-101-current", "/nodes/pve/qemu/101/status/current",
                 {"status": "running", "name": "PRIVATE-VM",
                  "pid": 2345, "mem": 128}),
            ]
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh"):
                for name, path, payload in probes:
                    argv = ("pvesh", "get", path, "--output-format", "json")
                    with patch("pve_deepaudit.command.bounded_capture",
                               return_value=(json.dumps(payload), "", 0, False, False)):
                        with self.assertRaises(ValueError):
                            runner.run("guest", "arbitrary", argv)
                        record = runner.run("guest", name, argv)
                        self.assertEqual(record["status"], "ok")
            entire = "\n".join((store.path / r["path"]).read_text()
                               for r in store.manifest())
            for term in ("PRIVATE-STORE", "PRIVATE-ADDR", "PRIVATE-VM",
                         "PRIVATE", "OTHER-PRIVATE"):
                self.assertNotIn(term, entire)
            self.assertIn("<redacted-storage>", entire)

    def test_mismatch_and_pending_diagnostics_are_bounded(self):
        gs = [{"type": "qemu", "vmid": "101", "status": "running",
               "pending_status": "ok", "pending_evidence": "p",
               "pending_info": {"pending_changes": 2},
               "runtime_status": "ok", "runtime_evidence": "r",
               "runtime_info": {"status": "stopped"}}]
        metric, findings = evaluate_guest_runtime(gs)
        self.assertEqual(metric["mismatched"], 1)
        self.assertEqual(metric["pending"], 1)
        self.assertEqual({r["rule_id"] for r in findings},
                         {"GUEST_PENDING_CONFIG_NOT_APPLIED",
                          "GUEST_RUNTIME_INVENTORY_MISMATCH"})
        metric, findings = evaluate_storage_status([{
            "evidence": "s", "status": "ok", "list_active": 1,
            "detail_active": 0}])
        self.assertEqual(metric["successful"], 1)
        self.assertEqual(findings[0]["rule_id"], "PVE_STORAGE_STATUS_MISMATCH")


if __name__ == "__main__":
    unittest.main()
