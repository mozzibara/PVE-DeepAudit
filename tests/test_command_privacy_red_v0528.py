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
    def test_private_report_selector_budget_never_silently_drops_identifier(self):
        source = json.dumps([{"type": "qemu", "vmid": 101,
                              "name": "PRIVATE-OVERFLOW-IDENTIFIER"}])
        argv = ("pvesh", "get", "/cluster/resources",
                "--type", "vm", "--output-format", "json")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            runner._privacy_values = {
                f"seed-{number:04d}": "seed-hmac"
                for number in range(4096)
            }
            with patch("pve_deepaudit.command.shutil.which",
                       return_value="/usr/bin/mock"):
                with patch("pve_deepaudit.command.bounded_capture",
                           return_value=(source, "", 0, False, False)):
                    with self.assertRaises(ValueError):
                        runner.run("host", "resources", argv)
            self.assertEqual(store.manifest(), [])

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

    def test_journal_event_projection_preserves_actual_error_class(self):
        argv = ("journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200")
        cases = (
            ("nvme0: timeout PRIVATE-BUS-ALIAS", "nvme timeout",
             "Buffer I/O error"),
            ("uas_eh_abort_handler PRIVATE-DEVICE-SERIAL", "uas_eh_abort_handler",
             "reset SuperSpeed USB device"),
            ("EXT4-fs error PRIVATE-VOLUME", "EXT4-fs error",
             "Buffer I/O error"),
        )
        for raw, expected, forbidden in cases:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                row = run_stub(SafeRunner(store), "kernel-warnings", argv, raw)
                self.assertEqual(row["status"], "ok")
                saved = json.loads((store.path / row["path"]).read_text())
                self.assertIn(expected, saved["stdout"])
                self.assertNotIn(forbidden, saved["stdout"])
                self.assertNotIn("PRIVATE-", saved["stdout"])

    def test_journal_label_alias_fails_before_capture(self):
        argv = ("journalctl", "--no-pager", "-p", "warning", "-n", "200")
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            with patch("pve_deepaudit.command.bounded_capture") as capture:
                with self.assertRaises(ValueError):
                    runner.run("host", "unbound-log-name", argv)
                capture.assert_not_called()

    def test_docker_name_image_and_compose_are_per_run_hmac_in_evidence(self):
        argv = ("docker", "ps", "-a", "--format", "{{json .}}")
        source = json.dumps({
            "ID": "d" * 12, "Names": "PRIVATE-CUSTOMER-CONTAINER",
            "Image": "private-registry/PRIVATE-CUSTOMER-IMAGE:latest",
            "Status": "Up 2 hours (healthy)", "State": "running",
            "Labels": ("com.docker.compose.project=PRIVATE-COMPOSE-PROJECT,"
                       "com.docker.compose.service=PRIVATE-COMPOSE-SERVICE")
        })
        saved_rows = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                row = run_stub(SafeRunner(store), "host-docker", argv, source)
                self.assertEqual(row["status"], "ok")
                self.assertIn("PRIVATE-CUSTOMER-CONTAINER", row["_stdout"])
                serialized = (store.path / row["path"]).read_text()
                for marker in ("PRIVATE-CUSTOMER", "PRIVATE-COMPOSE", "private-registry"):
                    self.assertNotIn(marker, serialized)
                projected = json.loads(json.loads(serialized)["stdout"])
                for key in ("Names", "Image", "ComposeProjectHash", "ComposeServiceHash"):
                    self.assertIn(key, projected)
                saved_rows.append(projected)
        self.assertNotEqual(saved_rows[0]["ComposeProjectHash"],
                            saved_rows[1]["ComposeProjectHash"])
        self.assertNotEqual(saved_rows[0]["Names"], saved_rows[1]["Names"])

    def test_storage_config_and_node_storage_private_fields_not_persisted(self):
        scenarios = (
            ("cluster-storage-config",
             ("pvesh", "get", "/storage", "--output-format", "json"),
             [{"storage": "private-store", "type": "nfs",
               "server": "PRIVATE-SERVER-PROFILE", "path": "/mnt/PRIVATE-DATA",
               "content": "backup,images", "disable": 0}]),
            ("node-storage",
             ("pvesh", "get", "/nodes/pve/storage", "--output-format", "json"),
             [{"storage": "private-store", "type": "nfs",
               "active": 1, "used": 1, "total": 10,
               "content": "backup", "path": "/mnt/PRIVATE-DATA"}]),
        )
        for name, argv, source in scenarios:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                row = run_stub(SafeRunner(store), name, argv, json.dumps(source))
                self.assertEqual(row["status"], "ok")
                self.assertIn("private-store", row["_stdout"])
                data = json.loads((store.path / row["path"]).read_text())
                self.assertNotIn("private-store", json.dumps(data))
                self.assertNotIn("PRIVATE-", json.dumps(data))
                items = json.loads(data["stdout"])
                self.assertEqual(len(items), 1)
                self.assertIn("storage_hmac", items[0])

    def test_snapshot_name_description_and_parent_not_persisted(self):
        argv = ("pvesh", "get", "/nodes/pve/qemu/101/snapshot",
                "--output-format", "json")
        raw = json.dumps([
            {"name": "PRIVATE-SNAPSHOT-ALIAS", "description": "PRIVATE-NOTE",
             "parent": "PRIVATE-PARENT", "snaptime": 1790000000}
        ])
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            row = run_stub(SafeRunner(store), "qemu-101-snapshots", argv, raw)
            self.assertEqual(row["status"], "ok")
            self.assertIn("PRIVATE-SNAPSHOT-ALIAS", row["_stdout"])
            data = json.loads((store.path / row["path"]).read_text())
            for secret in ("PRIVATE-SNAPSHOT-ALIAS", "PRIVATE-NOTE",
                           "PRIVATE-PARENT"):
                self.assertNotIn(secret, json.dumps(data))
            entry = json.loads(data["stdout"])[0]
            self.assertIn("name_hmac", entry)
            self.assertEqual(entry["snaptime"], 1790000000)

    def test_api_network_config_private_addresses_not_persisted(self):
        path = "/nodes/pve/network"
        argv = ("pvesh", "get", path, "--output-format", "json")
        raw = json.dumps([{
            "iface": "vmbr0", "type": "bridge", "active": 1,
            "address": "192.0.2.123", "gateway": "192.0.2.1",
            "comments": "PRIVATE-OWNER-NETWORK"
        }])
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            row = run_stub(runner, "node-network", argv, raw)
            self.assertEqual(row["status"], "ok")
            self.assertIn("192.0.2.123", row["_stdout"])
            saved = (store.path / row["path"]).read_text(encoding="utf-8")
            self.assertNotIn("192.0.2.123", saved)
            self.assertNotIn("PRIVATE-OWNER-NETWORK", saved)
            self.assertEqual(json.loads(json.loads(saved)["stdout"])["items_observed"], 1)

    def test_host_ip_json_private_addresses_and_macs_not_persisted(self):
        scenarios = (
            ("ip-address", ("ip", "-j", "addr"), [{
                "ifname": "eth0", "address": "192.0.2.22",
                "address_info": [{"local": "192.0.2.22",
                                  "label": "PRIVATE-USER-NIC"}],
                "address": "aa:bb:cc:dd:ee:ff"}]),
            ("ip-route", ("ip", "-j", "route"), [{
                "dst": "default", "gateway": "198.51.100.1",
                "dev": "eth0", "prefsrc": "192.0.2.22",
                "owner": "PRIVATE-PROFILE-ROUTE"}]),
            ("ip-links", ("ip", "-j", "-d", "link", "show"), [{
                "ifname": "eth0", "address": "aa:bb:cc:dd:ee:ff",
                "ifalias": "PRIVATE-LINK-NOTE"}]),
        )
        for name, argv, obj in scenarios:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                runner = SafeRunner(store)
                raw = json.dumps(obj)
                row = run_stub(runner, name, argv, raw)
                self.assertEqual(row["status"], "ok")
                self.assertEqual(row["_stdout"], raw)
                saved = (store.path / row["path"]).read_text(encoding="utf-8")
                for private in ("PRIVATE-", "192.0.2.", "198.51.100.",
                                "aa:bb:cc:dd:ee:ff"):
                    self.assertNotIn(private, saved)
                self.assertEqual(json.loads(json.loads(saved)["stdout"])["items_observed"], 1)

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
