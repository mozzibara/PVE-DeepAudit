"""Regression: full-scan two-stage projection must preserve store equality links."""
import json
import contextlib
import io
from pve_deepaudit import cli
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.privacy_projection import project_portable_report
from pve_deepaudit.reports import write_reports
from pve_deepaudit.verify import verify_run
from pve_deepaudit.portable_persistence import ProjectionFailure
from pve_deepaudit.ai_audit_tools import export_safe_bundle
from pve_deepaudit.native_protocol import validate_safe_result


class ManifestProjectionV0545(unittest.TestCase):
    def test_actual_cli_native_scan_with_static_label_collision(self):
        def inert(runner, category, name, args):
            hostname = name == "hostname"
            row = runner.store.record(category, name, ["synthetic-inert-source"],
                                      "ok" if hostname else "unavailable",
                                      "", "", 0 if hostname else None, 0.0, 8192,
                                      probe_type="hostname" if hostname else "unknown",
                                      failure_kind="none" if hostname else "unavailable")
            if hostname:
                row["_stdout"] = "host"
            return row
        with tempfile.TemporaryDirectory() as tmp:
            with (patch.object(SafeRunner, "run", inert),
                  patch("subprocess.Popen", side_effect=AssertionError("No host execution")),
                  patch("socket.create_connection", side_effect=AssertionError("No network")),
                  contextlib.redirect_stdout(io.StringIO()),
                  contextlib.redirect_stderr(io.StringIO()) as errors):
                rc = cli.main(["scan", "--output", tmp, "--technical-report",
                               "--native-run-id", "native-" + "a" * 32])
            run = Path(tmp) / ("native-" + "a" * 32)
            self.assertTrue((run / "report.json").is_file())
            verdict = verify_run(run, require_native=True)
            self.assertEqual(rc, 0, (errors.getvalue(), verdict["problems"]))
            self.assertTrue(verdict["ok"], verdict["problems"])

    def test_full_scan_projection_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = EvidenceStore(root / "runs")
            runner = SafeRunner(store)
            with (patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/sensors"),
                  patch("pve_deepaudit.command.bounded_capture",
                        return_value=("PRIVATE_SYNTHETIC_RAW", "PRIVATE_SYNTHETIC_ERROR",
                                      -9, False, True))):
                rec = runner.run("host", "sensors", ("sensors", "-j"))
            manifest = store.manifest()
            report = {"schema_version": "1", "read_only_policy": True,
                      "summary": {"node": "host", "guests": []},
                      "findings": [], "coverage": {"hardware": {"status": "partial",
                         "attempted": 1, "successful": 0, "evidence_ids": [rec["id"]]}},
                      "metrics": {}, "topology": {}, "network_topology": {}, "adapters": [],
                      "evidence_manifest": manifest}
            # "host" is both a synthetic hostname and a fixed evidence category;
            # it must remain protected in the summary, not mutate a store record.
            projected = project_portable_report(report, runner._volume_join_key,
                                                runner._privacy_values,
                                                trusted_manifest=manifest)
            self.assertNotEqual(projected["summary"]["node"], "host")
            self.assertEqual(projected["evidence_manifest"], manifest)
            self.assertEqual(report["summary"]["node"], "host")
            write_reports(store.path, projected, secret=runner._volume_join_key,
                          trusted_manifest=manifest)
            verdict = verify_run(store.path)
            self.assertTrue(verdict["ok"], verdict["problems"])
            target = root / "out"
            target.mkdir()
            safe = json.loads(export_safe_bundle(store.path, target).read_text())
            self.assertEqual(safe["evidence"][0]["probe_type"], "sensors")
            self.assertEqual(safe["evidence"][0]["failure_kind"], "timeout")
            self.assertNotIn("PRIVATE_SYNTHETIC", json.dumps(safe))
            validate_safe_result(safe, safe["source_integrity"]["report_sha256"])

    def test_mismatching_manifest_fails_before_report_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = {"evidence_manifest": [{"id": "0001", "name": "PRIVATE"}]}
            with self.assertRaises((ValueError, ProjectionFailure)):
                project_portable_report(report, b"K" * 32, trusted_manifest=[])
            with self.assertRaises((ValueError, ProjectionFailure)):
                write_reports(root, report, secret=b"K" * 32, trusted_manifest=[])
            self.assertEqual(list(root.iterdir()), [])

    def test_untrusted_projection_has_no_manifest_exemption(self):
        report = {"summary": {"node": "PRIVATE-SYNTHETIC", "guests": []},
                  "evidence_manifest": [{"name": "PRIVATE-SYNTHETIC"}]}
        out = project_portable_report(report, b"K" * 32)
        self.assertNotIn("PRIVATE-SYNTHETIC", json.dumps(out))


if __name__ == "__main__":
    unittest.main()
