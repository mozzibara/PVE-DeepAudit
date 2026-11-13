"""v0.5.29 RED: every allowed command has a bound evidence identity and safe sink.

All calls are mocked; tests must never spawn host/PVE/guest processes.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, STATIC, GUEST_PROBES
from pve_deepaudit.evidence import EvidenceStore


RAW = "PRIVATE-OPAQUE-DIAGNOSTIC-FROM-HOST-4827"
STDERR = "PRIVATE-STDERR-PRINCIPAL-8528"


def mock_probe(runner, name, argv, raw=RAW, stderr="", returncode=0):
    with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/mock"):
        with patch("pve_deepaudit.command.bounded_capture",
                   return_value=(raw, stderr, returncode, False, False)):
            return runner.run("host", name, argv)


class EvidenceRoutingRedCases(unittest.TestCase):
    def test_all_static_allowlisted_commands_reject_alias_before_execution(self):
        for argv in sorted(STATIC):
            if argv[0] == "tls-local":
                continue
            with self.subTest(argv=argv), tempfile.TemporaryDirectory() as temp:
                runner = SafeRunner(EvidenceStore(Path(temp)))
                with patch("pve_deepaudit.command.shutil.which") as which:
                    with patch("pve_deepaudit.command.bounded_capture") as capture:
                        with self.assertRaises(ValueError):
                            runner.run("host", "INJECTED-ARBITRARY-ALIAS", argv)
                        which.assert_not_called()
                        capture.assert_not_called()

    def test_local_tls_probe_also_rejects_name_alias_without_network(self):
        with tempfile.TemporaryDirectory() as temp:
            runner = SafeRunner(EvidenceStore(Path(temp)))
            with patch("pve_deepaudit.tls_probe.local_tls_fingerprint") as tls:
                with self.assertRaises(ValueError):
                    runner.run("host", "UNBOUND-TLS-NAME",
                               ("tls-local", "127.0.0.1:8006"))
                tls.assert_not_called()

    def test_unprojected_fixed_and_pve_sources_fail_closed_at_evidence_sink(self):
        candidates = (
            ("pveversion", ("pveversion", "-v")),
            ("hostname", ("hostname",)),
            ("cpu", ("lscpu", "-J")),
            ("services", ("systemctl", "list-units", "--type=service",
                          "--all", "--no-pager", "--plain")),
            ("pvs", ("pvs", "--reportformat", "json")),
            ("zfs-list", ("zfs", "list", "-H", "-o",
                          "name,used,avail,mountpoint")),
            ("firewall", ("pvesh", "get", "/cluster/firewall/options",
                          "--output-format", "json")),
            ("cluster-firewall-rules", ("pvesh", "get", "/cluster/firewall/rules",
                                        "--output-format", "json")),
            ("pve-effective-permissions",
             ("pvesh", "get", "/access/permissions", "--output-format", "json")),
            ("cluster-status", ("pvesh", "get", "/cluster/status",
                                "--output-format", "json")),
        )
        for name, argv in candidates:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                store = EvidenceStore(Path(temp))
                runner = SafeRunner(store)
                row = mock_probe(runner, name, argv, RAW, STDERR)
                self.assertEqual(row["status"], "ok")
                self.assertEqual(row["_stdout"], RAW)
                body = json.loads((store.path / row["path"]).read_text())
                self.assertNotIn(RAW, json.dumps(body))
                self.assertNotIn(STDERR, json.dumps(body))
                self.assertEqual(body["status"], "ok")
                self.assertIn("projection", json.loads(body["stdout"]))

    def test_arbitrary_caller_category_cannot_be_persisted_as_raw_metadata(self):
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            runner = SafeRunner(store)
            with patch("pve_deepaudit.command.shutil.which",
                       return_value="/usr/bin/mock"):
                with patch("pve_deepaudit.command.bounded_capture",
                           return_value=("sample", "", 0, False, False)):
                    row = runner.run(
                        "PRIVATE-OPERATOR-PROJECT-5528", "hostname", ("hostname",))
            saved = (store.path / row["path"]).read_text()
            self.assertNotIn("PRIVATE-OPERATOR-PROJECT-5528", saved)
            self.assertIn("caller-category-hmac:", saved)

    def test_failed_stderr_never_persists_unstructured_error_text(self):
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            row = mock_probe(SafeRunner(store), "hostname", ("hostname",),
                             "PRIVATE-HOSTNAME-100", STDERR, 2)
            body = json.loads((store.path / row["path"]).read_text())
            self.assertNotIn(STDERR, json.dumps(body))
            self.assertNotIn("PRIVATE-HOSTNAME-100", json.dumps(body))
            self.assertEqual(row["status"], "error")

    def test_dynamic_node_path_not_persisted_in_argv(self):
        argv = ("pvesh", "get", "/nodes/PRIVATE-NODE-ALIAS/status",
                "--output-format", "json")
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            row = mock_probe(SafeRunner(store), "node-status", argv,
                             '{"PRIVATE-OPAQUE-NODE-COMMENT":"sample"}')
            self.assertEqual(row["status"], "ok")
            body = (store.path / row["path"]).read_text()
            self.assertNotIn("PRIVATE-NODE-ALIAS", body)
            self.assertNotIn("PRIVATE-OPAQUE-NODE-COMMENT", body)

    def test_guest_commands_are_bound_and_failed_stderr_is_minimized(self):
        for suffix, expected in (
            (("cat", "/etc/os-release"), "os"),
            (("uname", "-a"), "uname"),
            (("df", "-P"), "df"),
            (("systemctl", "--failed", "--no-pager", "--plain"), "services"),
            (("docker", "ps", "-a", "--format", "{{json .}}"), "docker"),
        ):
            self.assertIn(suffix, GUEST_PROBES)
            argv = ("pct", "exec", "101", "--", *suffix)
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temp:
                store = EvidenceStore(Path(temp))
                runner = SafeRunner(store, guest_enabled=True)
                if expected == "docker":
                    payload = json.dumps({
                        "ID": "d" * 12, "Names": "PRIVATE-CONTAINER",
                        "Image": "private:latest", "State": "running",
                        "Status": "Up (healthy)",
                    })
                else:
                    payload = RAW
                row = mock_probe(runner, f"lxc-101-{expected}", argv,
                                 payload, STDERR)
                self.assertEqual(row["status"], "ok")
                saved = (store.path / row["path"]).read_text()
                self.assertNotIn(RAW, saved)
                self.assertNotIn(STDERR, saved)
                self.assertNotIn("PRIVATE-CONTAINER", saved)

    def test_collected_node_name_is_hmac_in_portable_report(self):
        from pve_deepaudit.privacy_projection import project_portable_report
        report = {
            "summary": {"node": "PRIVATE-NODE-IDENTIFIER-987", "guests": []},
            "metrics": {"disks": [], "cluster": {
                "node_name": "PRIVATE-NODE-IDENTIFIER-987"}},
            "findings": [{"detail": "At PRIVATE-NODE-IDENTIFIER-987",
                          "target": "PRIVATE-NODE-IDENTIFIER-987"}],
        }
        safe = project_portable_report(report, b"K" * 32)
        encoded = json.dumps(safe)
        self.assertNotIn("PRIVATE-NODE-IDENTIFIER-987", encoded)
        self.assertTrue(safe["summary"]["node"].startswith("node-hmac:"))
        self.assertEqual(report["summary"]["node"], "PRIVATE-NODE-IDENTIFIER-987")

    def test_guest_opaque_evidence_name_does_not_retain_vmid(self):
        argv = ("pct", "exec", "101", "--", "uname", "-a")
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            runner = SafeRunner(store, guest_enabled=True)
            with patch("pve_deepaudit.command.shutil.which",
                       return_value="/usr/bin/mock"):
                with patch("pve_deepaudit.command.bounded_capture",
                           return_value=("PRIVATE-GUEST-HOSTNAME", "", 0,
                                         False, False)):
                    row = runner.run("guest", "lxc-101-uname", argv)
            body = json.loads((store.path / row["path"]).read_text())
            self.assertNotIn("lxc-101-uname", json.dumps(body))
            self.assertTrue(body["name"].startswith("probe-hmac:"))

    def test_storage_probe_name_does_not_persist_raw_storage_id(self):
        argv = ("pvesh", "get",
                "/nodes/pve/storage/private-tenant-store/content",
                "--content", "backup", "--output-format", "json")
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            row = mock_probe(SafeRunner(store),
                             "backup-content-private-tenant-store", argv,
                             "[]", returncode=2)
            body = (store.path / row["path"]).read_text()
            self.assertNotIn("private-tenant-store", body)


if __name__ == "__main__":
    unittest.main()
