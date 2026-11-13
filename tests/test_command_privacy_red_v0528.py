"""v0.5.28 RED: closed command, pre-persist privacy, disk wake boundaries.

No host commands run. subprocess, executable discovery and capture are mocked.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.health import runtime_checks


def run_stub(runner: SafeRunner, name: str, argv: tuple[str, ...], stdout: str):
    with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/mock"):
        with patch("pve_deepaudit.command.bounded_capture",
                   return_value=(stdout, "", 0, False, False)):
            return runner.run("host", name, argv)


class CommandPrivacyRedCases(unittest.TestCase):
    def test_resource_guest_identifiers_are_transient_not_evidence(self):
        source = json.dumps([
            {"type": "qemu", "vmid": 101, "name": "PRIVATE-GUEST-ALIAS-42",
             "status": "running", "node": "pve",
             "pool": "PRIVATE-CUSTOMER-POOL-73"},
            {"type": "lxc", "vmid": 102, "name": "PRIVATE-CT-NAME-21",
             "status": "stopped", "description": "PRIVATE-TEXT-91"},
        ])
        argv = ("pvesh", "get", "/cluster/resources",
                "--type", "vm", "--output-format", "json")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            row = run_stub(runner, "resources", argv, source)
            self.assertEqual(row["status"], "ok")
            self.assertIn("PRIVATE-GUEST-ALIAS-42", row["_stdout"])
            persisted = (store.path / row["path"]).read_text(encoding="utf-8")
            for marker in ("PRIVATE-GUEST-ALIAS-42", "PRIVATE-CUSTOMER-POOL-73",
                           "PRIVATE-CT-NAME-21", "PRIVATE-TEXT-91"):
                self.assertNotIn(marker, persisted)
            body = json.loads(json.loads(persisted)["stdout"])
            self.assertEqual([(x["type"], x["vmid"]) for x in body],
                             [("qemu", 101), ("lxc", 102)])
            self.assertTrue(all("name" not in item for item in body))

    def test_journal_private_lines_cannot_reach_evidence_but_warning_survives(self):
        scenarios = (
            ("kernel-warnings",
             ("journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200"),
             "kernel: reset SuperSpeed USB device | PRIVATE-DIAGNOSTIC-9J42",
             "USB_LINK_RESET"),
            ("journal",
             ("journalctl", "--no-pager", "-p", "warning", "-n", "200"),
             "kernel: Buffer I/O error | PRIVATE-LOG-ACCOUNT-99",
             "KERNEL_IO_ERROR"),
        )
        for name, argv, source, expected_rule in scenarios:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                runner = SafeRunner(store)
                row = run_stub(runner, name, argv, source)
                self.assertEqual(row["status"], "ok")
                findings = runtime_checks({name: row})
                self.assertIn(expected_rule, {f["rule_id"] for f in findings})
                persisted = (store.path / row["path"]).read_text(encoding="utf-8")
                self.assertNotIn("PRIVATE-", persisted)

    def test_journal_label_alias_fails_before_capture(self):
        argv = ("journalctl", "--no-pager", "-p", "warning", "-n", "200")
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            with patch("pve_deepaudit.command.bounded_capture") as capture:
                with self.assertRaises(ValueError):
                    runner.run("host", "unbound-log-name", argv)
                capture.assert_not_called()

    def test_smartctl_without_standby_guard_requires_explicit_wakeup_opt_in(self):
        argv = ("smartctl", "-j", "-a", "/dev/sda")
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            with patch("pve_deepaudit.command.bounded_capture") as capture:
                with self.assertRaises(ValueError):
                    runner.run("host", "smart-sda", argv)
                capture.assert_not_called()
            runner.wake_disks = True
            row = run_stub(runner, "smart-sda", argv,
                           json.dumps({"smart_status": {"passed": True}}))
            self.assertEqual(row["status"], "ok")

    def test_guest_exec_name_alias_cannot_bypass_docker_projector(self):
        argv = ("pct", "exec", "101", "--", "docker", "ps", "-a",
                "--format", "{{json .}}")
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)), guest_enabled=True)
            with patch("pve_deepaudit.command.bounded_capture") as capture:
                with self.assertRaises(ValueError):
                    runner.run("guest", "unbound-guest-probe", argv)
                capture.assert_not_called()

    def test_openssl_certificate_subject_and_san_never_persist(self):
        argv = ("openssl", "x509", "-in",
                "/etc/pve/local/pveproxy-ssl.pem", "-noout", "-text")
        raw = "\n".join([
            "Certificate:",
            "    Signature Algorithm: sha256WithRSAEncryption",
            "    Subject: CN=PRIVATE-CERT-FQDN",
            "    X509v3 Subject Alternative Name:",
            "        DNS:PRIVATE-CERT-ALT-NAME",
            "    Public-Key: (2048 bit)",
        ]) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            row = run_stub(runner, "pve-custom-cert", argv, raw)
            self.assertEqual(row["status"], "ok")
            self.assertIn("PRIVATE-CERT-FQDN", row["_stdout"])
            saved = (store.path / row["path"]).read_text(encoding="utf-8")
            self.assertNotIn("PRIVATE-CERT-FQDN", saved)
            self.assertNotIn("PRIVATE-CERT-ALT-NAME", saved)
            self.assertIn("2048", saved)

    def test_guarded_smartctl_remains_available_without_wakeup_opt_in(self):
        argv = ("smartctl", "-j", "-a", "-n", "standby", "/dev/sda")
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            row = run_stub(runner, "smart-sda", argv,
                           json.dumps({"smart_status": {"passed": True}}))
            self.assertEqual(row["status"], "ok")


if __name__ == "__main__":
    unittest.main()
