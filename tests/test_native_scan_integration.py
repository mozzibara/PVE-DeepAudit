"""Native CLI integration, inert host fixtures only."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from pve_deepaudit import cli
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.verify import verify_run
from pve_deepaudit.ai_audit_tools import export_safe_bundle
from pve_deepaudit.predeploy_integration import assemble_signed_reports, write_native_technical
from test_predeploy_p0_5_6 import host_document, signed_payload, KEY_Q, KEY_L, NONCE_Q, NONCE_L
from pve_deepaudit.collect import Collector
from pve_deepaudit.evidence import EvidenceStore
from test_guest_evidence_import_p0_1 import NOW


class NativeIntegrationTests(unittest.TestCase):
    def test_native_scan_without_guest_transport_reports_unknown(self):
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with (patch.object(SafeRunner, "run", inert),
                  patch("subprocess.Popen", side_effect=AssertionError("no host execution")),
                  patch("socket.create_connection", side_effect=AssertionError("no network")),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(["scan", "--output", str(root), "--technical-report"]), 0)
            run = next(root.iterdir())
            self.assertTrue(verify_run(run)["ok"])
            report = json.loads((run / "report.json").read_text())
            row = report["coverage"]["guest-inventory"]
            self.assertEqual(row["status"], "not-collected")
            self.assertIsNone(row["attempted"])
            self.assertEqual(row["successful"], 0)
            self.assertTrue((run / "technical/system.json").is_file())
            self.assertTrue((run / "technical/host.md").is_file())
            target = root / "export"
            target.mkdir(mode=0o700)
            data = json.loads(export_safe_bundle(run, target).read_text())
            self.assertTrue(any(x["area"] == "guest-inventory" and x["status"] == "not-collected"
                                for x in data["coverage"]))

    def test_native_signed_input_details_private_and_coverage_partial(self):
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            collector.guests = host["summary"]["guests"]
            row = write_native_technical(collector, host,
                [signed_payload("qemu", "101"), signed_payload("lxc", "102")],
                {("qemu","101"): KEY_Q, ("lxc","102"): KEY_L},
                {("qemu","101"): NONCE_Q, ("lxc","102"): NONCE_L}, now=NOW)
            self.assertEqual(row["status"], "partial")
            self.assertEqual(row["successful"], 2)
            docs = json.loads((store.path / "technical/system.json").read_text())
            self.assertIsNotNone(docs["guests"]["qemu:101"]["packages"])
            self.assertIsNone(docs["guests"]["qemu:103"]["packages"])
            self.assertEqual(docs["guests"]["qemu:103"]["evaluation"], "UNKNOWN")
            self.assertNotIn("qemu:101", json.dumps(row))
            self.assertNotIn("app.service", json.dumps(row))
            with self.assertRaises((ValueError, OSError)):
                write_native_technical(collector, host, [], {}, {}, now=NOW)

    def test_reject_untrusted_host_before_creating_technical_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            collector.guests = host["summary"]["guests"]
            host["evidence_manifest"] = []
            with self.assertRaises(ValueError):
                write_native_technical(collector, host, [], {}, {}, now=NOW)
            self.assertFalse((store.path / "technical").exists())


if __name__ == "__main__":
    unittest.main()
