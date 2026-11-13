"""PVE storage volume metadata and prune-preview safety/PII regression.

All PVE calls are synthetic and intercepted before process execution.
The preview GET must require explicit opt-in; DELETE is never permitted.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, allowed
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.storage_detail_preview import (
    volume_target, preview_target, volume_evidence_name, preview_evidence_name,
    project_volume_detail, project_prune_preview, evaluate_storage_detail,
)

KEY = b"X" * 32
VOL = "local:backup/vzdump-qemu-101-2026_11_12-00_00_00.vma.zst"
VOLUME_ARGS = ("pvesh", "get",
    "/nodes/pve/storage/local/content/backup/vzdump-qemu-101-2026_11_12-00_00_00.vma.zst",
    "--output-format", "json")
PRUNE = "local:qemu:101"
PRUNE_ARGS = ("pvesh", "get", "/nodes/pve/storage/local/prunebackups",
              "--type", "qemu", "--vmid", "101", "--output-format", "json")


class StorageSelectedGETTests(unittest.TestCase):
    def test_exact_opt_in_command_policy_and_no_delete(self):
        self.assertFalse(allowed(VOLUME_ARGS))
        self.assertFalse(allowed(PRUNE_ARGS))
        self.assertTrue(allowed(VOLUME_ARGS, volume_detail_enabled=True))
        self.assertTrue(allowed(PRUNE_ARGS, prune_preview_enabled=True))
        self.assertFalse(allowed(PRUNE_ARGS, volume_detail_enabled=True))
        self.assertFalse(allowed(VOLUME_ARGS, prune_preview_enabled=True))
        for argv in (
            ("pvesh", "delete", PRUNE_ARGS[2], "--type", "qemu",
             "--vmid", "101", "--output-format", "json"),
            ("pvesh", "create", PRUNE_ARGS[2], *PRUNE_ARGS[3:]),
            ("pvesh", "get", PRUNE_ARGS[2], "--type", "qemu",
             "--vmid", "101", "--prune-backups", "keep-last=0",
             "--output-format", "json"),
            ("pvesh", "get", PRUNE_ARGS[2], "--output-format", "json"),
            ("pvesh", "get", "/nodes/pve/storage/local/identity",
             "--output-format", "json"),
            ("pvesh", "get", "/nodes/pve/storage/local/content",
             "--output-format", "json"),
            ("pvesh", "get", "/nodes/pve/storage/local/content/../backup",
             "--output-format", "json"),
            ("pvesh", "get", "/nodes/pve/storage/local/content/backup/file%2Fsecret",
             "--output-format", "json"),
        ):
            with self.subTest(argv=argv):
                self.assertFalse(allowed(argv,
                    volume_detail_enabled=True, prune_preview_enabled=True))

    def test_selector_parsing_fails_closed(self):
        self.assertEqual(volume_target(VOL)[0], "local")
        self.assertEqual(preview_target(PRUNE), ("local", "qemu", "101"))
        for selector in (
            "local:/etc/shadow", "local:../root", "local:backup/../root",
            "local:backup//file", "local:backup/./file",
            "local:backup%2Ffile", "local:backup/file?x=1",
            "local:backup/file\nAuthorization", "local:backup\\file",
            "local:backup/space name", "local:backup/file:more",
        ):
            self.assertIsNone(volume_target(selector), selector)
        for selector in (
            "local:qemu:0", "local:qemu:001", "local:vm:101",
            "local:qemu:101:extra", "local/../x:qemu:101",
            "local:qemu:101?unsafe",
        ):
            self.assertIsNone(preview_target(selector), selector)

    def test_volume_projection_hmac_links_to_list_without_private_paths(self):
        private = json.dumps({"size": 1073741824, "used": 1024,
                              "format": "vma.zst", "protected": 1,
                              "path": "/home/PRIVATE-NAS-MOUNT",
                              "notes": "PRIVATE-USER-NOTE"})
        info = project_volume_detail(private, KEY, VOL)
        self.assertIsNotNone(info)
        obj = json.loads(info)
        self.assertEqual(obj["size_bytes"], 1073741824)
        self.assertEqual(obj["used_bytes"], 1024)
        self.assertTrue(obj["protected"])
        self.assertEqual(obj["format"], "vma.zst")  # allowlisted backup format
        self.assertEqual(len(obj["volume_hash"]), 64)
        self.assertNotIn("PRIVATE", info)
        self.assertNotIn("local:", info)
        self.assertNotEqual(obj["volume_hash"],
                            json.loads(project_volume_detail(private, b"Y" * 32, VOL))
                            ["volume_hash"])
        for malformed in ('[]', '{"size":"1000","format":"raw"}',
                          '{"size":100,"format":20}', 'x' * 120001):
            self.assertIsNone(project_volume_detail(malformed, KEY, VOL))

    def test_prune_dryrun_projection_and_multiple_marks(self):
        raw = json.dumps([
            {"volid": VOL, "mark": "remove", "ctime": 1790000000,
             "vmid": 101, "type": "qemu", "description": "PRIVATE-COMMENT"},
            {"volid": "local:backup/vzdump-qemu-101-2026_11_11.vma.zst",
             "mark": "keep", "ctime": 1789900000, "vmid": 101},
            {"volid": "local:backup/vzdump-qemu-101-2026_11_10.vma.zst",
             "mark": "protected", "ctime": 1789800000, "vmid": 101},
            {"volid": "local:backup/vzdump-qemu-101-2026_11_09.vma.zst",
             "mark": "renamed", "ctime": 1789700000, "vmid": 101},
        ])
        safe = project_prune_preview(raw, KEY, PRUNE)
        self.assertIsNotNone(safe)
        obj = json.loads(safe)
        self.assertEqual(obj["mark_counts"],
                         {"keep": 1, "remove": 1, "protected": 1, "renamed": 1})
        self.assertTrue(obj["dry_run_only"])
        self.assertEqual(obj["archives_removed"], 0)
        self.assertTrue(obj["preview_not_future_prune_guarantee"])
        for secret in ("local", "PRIVATE-COMMENT", "vzdump", "101-2026"):
            self.assertNotIn(secret, safe)
        self.assertIsNone(project_prune_preview(
            json.dumps([{"volid": VOL, "mark": "remove", "ctime": 1790000000,
                         "vmid": 102}]), KEY, PRUNE))
        self.assertIsNone(project_prune_preview(
            json.dumps([{"volid": VOL, "mark": "WILL_DELETE", "ctime": 1790000000}]),
            KEY, PRUNE))
        self.assertIsNone(project_prune_preview(
            json.dumps([{"volid": VOL, "mark": "keep", "ctime": 1790000000}] * 257),
            KEY, PRUNE))

    def test_no_process_before_opt_in_or_wrong_evidence_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            with patch("pve_deepaudit.command.subprocess.Popen") as proc:
                for name, argv in (("probe", VOLUME_ARGS), ("probe", PRUNE_ARGS)):
                    with self.assertRaises(ValueError):
                        runner.run("host", name, argv)
                proc.assert_not_called()
            runner.enable_volume_detail = True
            runner.enable_prune_preview = True
            runner.allowed_volume_targets = frozenset((VOL,))
            runner.allowed_prune_targets = frozenset((PRUNE,))
            with patch("pve_deepaudit.command.subprocess.Popen") as proc:
                for name, argv in (("wrong-name", VOLUME_ARGS),
                                   ("wrong-name", PRUNE_ARGS)):
                    with self.assertRaises(ValueError):
                        runner.run("host", name, argv)
                proc.assert_not_called()

    def test_runner_rejects_unrequested_target_after_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            runner._volume_join_key = KEY
            runner.enable_volume_detail = True
            runner.enable_prune_preview = True
            runner.allowed_volume_targets = frozenset(("local:images/101/vm-101-disk-0.raw",))
            runner.allowed_prune_targets = frozenset(("local:lxc:102",))
            with patch("pve_deepaudit.command.subprocess.Popen") as proc:
                with self.assertRaisesRegex(ValueError, "not explicitly requested"):
                    runner.run("host", volume_evidence_name(KEY, VOL), VOLUME_ARGS)
                with self.assertRaisesRegex(ValueError, "not explicitly requested"):
                    runner.run("host", preview_evidence_name(KEY, PRUNE), PRUNE_ARGS)
                proc.assert_not_called()

    def test_collector_skips_disabled_or_nonbackup_storage(self):
        from pve_deepaudit.collect import Collector

        class Dummy:
            _volume_join_key = KEY
            guest_enabled = False

            def __init__(self):
                self.calls = []

            def run(self, category, name, argv):
                self.calls.append(argv)
                if "/prunebackups" in argv[2]:
                    data = project_prune_preview("[]", KEY, PRUNE)
                else:
                    data = project_volume_detail(
                        json.dumps({"size": 512, "used": 0, "format": "raw"}),
                        KEY, VOL)
                return {"id": "synthetic-evidence", "status": "ok",
                        "_stdout": data, "_stderr": "", "truncated": False}

        dummy = Dummy()
        collector = Collector(dummy)
        collector.requested_volume_targets = (VOL,)
        collector.requested_prune_targets = (PRUNE,)
        collector._storage_selected_details("pve", [])
        self.assertFalse(dummy.calls)
        self.assertEqual(collector.volume_detail_probes[0]["status"], "unknown")
        self.assertEqual(collector.prune_preview_probes[0]["status"], "unknown")

        collector.volume_detail_probes.clear()
        collector.prune_preview_probes.clear()
        collector._storage_selected_details("pve", [
            {"storage": "local", "active": 1, "content": "images"}])
        self.assertEqual(len(dummy.calls), 1)
        self.assertEqual(collector.volume_detail_probes[0]["status"], "ok")
        self.assertEqual(collector.prune_preview_probes[0]["status"], "unknown")

        collector.volume_detail_probes.clear()
        collector.prune_preview_probes.clear()
        collector._storage_selected_details("pve", [
            {"storage": "local", "active": 1, "content": "images,backup"}])
        self.assertEqual(len(dummy.calls), 3)
        self.assertEqual(collector.prune_preview_probes[0]["status"], "ok")
        self.assertEqual(collector.prune_preview_probes[0]["summary"]["archives_removed"], 0)

    def test_evidence_manifest_and_report_never_store_volume_or_vmid(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            runner._volume_join_key = KEY
            runner.enable_volume_detail = True
            runner.enable_prune_preview = True
            runner.allowed_volume_targets = frozenset((VOL,))
            runner.allowed_prune_targets = frozenset((PRUNE,))
            samples = [
                (volume_evidence_name(KEY, VOL), VOLUME_ARGS,
                 {"size": 3000, "used": 200, "format": "raw",
                  "path": "/home/PRIVATE-PATH", "notes": "SECRET-NOTE",
                  "protected": True}),
                (preview_evidence_name(KEY, PRUNE), PRUNE_ARGS,
                 [{"volid": VOL, "mark": "remove", "ctime": 1790000000,
                   "type": "qemu", "vmid": 101,
                   "comment": "PRIVATE-SNAPSHOT-COMMENT"}]),
            ]
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh"):
                for name, argv, payload in samples:
                    with patch("pve_deepaudit.command.bounded_capture",
                        return_value=(json.dumps(payload), "", 0, False, False)):
                        record = runner.run("host", name, argv)
                    self.assertEqual(record["status"], "ok")
                    self.assertNotIn("PRIVATE", record["_stdout"])
                    self.assertTrue(json.loads(record["_stdout"]))
            text = "\n".join((store.path / rec["path"]).read_text()
                             for rec in store.manifest())
            for fragment in ("PRIVATE", "SECRET-NOTE", "vzdump-qemu",
                             "/home/PRIVATE", "/nodes/pve/storage/local/content/backup",
                             "--vmid 101", "local:qemu:101"):
                self.assertNotIn(fragment, text)
            self.assertIn("<redacted-volume>", text)
            self.assertIn("<redacted-vmid>", text)

    def test_fail_closed_on_unsafe_response_and_unknown_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            runner._volume_join_key = KEY
            runner.enable_prune_preview = True
            runner.allowed_prune_targets = frozenset((PRUNE,))
            name = preview_evidence_name(KEY, PRUNE)
            bad = [{"volid": VOL, "mark": "unexpected", "ctime": 1790000000}]
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh"):
                with patch("pve_deepaudit.command.bounded_capture",
                           return_value=(json.dumps(bad), "PRIVATE-SECRET-ERROR",
                                         0, False, False)):
                    record = runner.run("host", name, PRUNE_ARGS)
            self.assertEqual(record["status"], "error")
            self.assertEqual(record["_stdout"], "")
            content = "\n".join((store.path / rec["path"]).read_text()
                                for rec in store.manifest())
            self.assertNotIn("PRIVATE-SECRET-ERROR", content)
            self.assertNotIn(VOL, content)
            coverage, findings = evaluate_storage_detail(
                [{"status": "unknown", "evidence": None}], [])
            self.assertEqual(coverage["pve-volume-detail"]["successful"], 0)
            self.assertEqual(findings[0]["severity"], "unknown")


if __name__ == "__main__":
    unittest.main()
