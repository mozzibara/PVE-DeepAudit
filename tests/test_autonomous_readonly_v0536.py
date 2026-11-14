"""RED/GREEN v0.5.36: model-selected Proxmox read-only command execution.

Only Git repo source modifications are permitted. No live PVE/PBS/HDD calls.
"""
from __future__ import annotations
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.autonomous_probes import (
    get_probe_catalog, run_probe_batch, select_probes, RISK_CLASSES,
)
from pve_deepaudit.ai_audit_tools import invoke_read_tool
from pve_deepaudit.verify import verify_run


class AutonomousReadOnlyTests(unittest.TestCase):
    def test_catalog_covers_only_verified_immutable_safe_routes(self):
        from pve_deepaudit.command import STATIC, allowed
        from pve_deepaudit.evidence_routes import STATIC_ROUTES, projection_route
        catalog = get_probe_catalog()
        self.assertGreaterEqual(len(catalog["probes"]), 30)
        self.assertEqual(len(catalog["probes"]), len(STATIC))
        self.assertEqual(len({r["id"] for r in catalog["probes"]}), len(STATIC))
        self.assertEqual(catalog["proxmox_write_operations_allowed"], False)
        for row in catalog["probes"]:
            self.assertIn(row["risk_class"], RISK_CLASSES)
            args = tuple(row["argv"])
            self.assertIn(args, STATIC)
            self.assertTrue(allowed(args))
            self.assertEqual(STATIC_ROUTES[args][0], row["id"])
            self.assertEqual(projection_route(args, row["id"]), row["projector"])
            self.assertFalse(any(word in args for word in ("set", "delete", "destroy", "stop", "start")))

    def test_unrecognized_duplicates_and_budget_excess_rejected_before_calls(self):
        for probes in ([], ["not-on-the-catalog"], ["hostname", "hostname"],
                       ["hostname"] * 17, "hostname", ["hostname", "rm"]):
            with self.subTest(probes=probes):
                with self.assertRaises(ValueError):
                    select_probes(probes)
        with self.assertRaises(ValueError):
            select_probes(["hostname"], timeout=0)
        with self.assertRaises(ValueError):
            select_probes(["hostname"], timeout=500)
        self.assertEqual(select_probes(["hostname"])[0][0], "hostname")

    def test_stored_evidence_projected_and_replay_verifiable(self):
        with tempfile.TemporaryDirectory() as root:
            audit = Path(root) / "pve-deepaudit" / "audits"
            audit.mkdir(parents=True, mode=0o700)
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/true"), patch("pve_deepaudit.command.bounded_capture", return_value=(
                  "PRIVATE-AUDIT-CREDENTIAL-PASSWORD=example", "", 0, False, False)):
                result = run_probe_batch(["hostname", "pveversion"], audit, timeout=4)
            self.assertEqual(result["attempted"], 2)
            self.assertEqual(result["success"], 2)
            run = Path(result["report_dir"])
            self.assertTrue(verify_run(run)["ok"])
            data = (run / "report.json").read_text()
            self.assertNotIn("PRIVATE-AUDIT-CREDENTIAL", data)
            self.assertIn("autonomous-readonly", data)
            evidence = list((run / "evidence").glob("*.json"))
            self.assertEqual(len(evidence), 2)
            for path in evidence:
                self.assertNotIn("PRIVATE-AUDIT-CREDENTIAL", path.read_text())
            coverage = invoke_read_tool("get_coverage", run_dir=run)
            names = [entry["area"] for entry in coverage["coverage"]]
            self.assertIn("autonomous-readonly", names)

    def test_failed_probe_is_not_marked_healthy(self):
        with tempfile.TemporaryDirectory() as root:
            audit = Path(root) / "pve-deepaudit" / "audits"
            audit.mkdir(parents=True, mode=0o700)
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/true"), patch("pve_deepaudit.command.bounded_capture", return_value=(
                 "", "private-password=wrong", 1, False, False)):
                result = run_probe_batch(["hostname"], audit, timeout=2)
            self.assertEqual(result["success"], 0)
            data = json.loads((Path(result["report_dir"]) / "report.json").read_text())
            self.assertNotEqual(data["coverage"]["autonomous-readonly"]["status"], "complete")
            self.assertTrue(verify_run(Path(result["report_dir"]))["ok"])
            self.assertEqual(len(data["findings"]), 1)

    def test_no_command_execution_on_invalid_selection(self):
        with tempfile.TemporaryDirectory() as root:
            with (patch.object(subprocess, "Popen", side_effect=AssertionError("exec")),
                  patch.object(socket, "create_connection", side_effect=AssertionError("net"))):
                with self.assertRaises(ValueError):
                    run_probe_batch(["hostname", "fake-command"], Path(root))
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_dedicated_private_output_is_required_without_any_execution(self):
        with tempfile.TemporaryDirectory() as root:
            public = Path(root) / "pve-deepaudit" / "audits"
            public.mkdir(parents=True, mode=0o700)
            public.chmod(0o755)
            with patch("pve_deepaudit.command.bounded_capture",
                       side_effect=AssertionError("executed")):
                with self.assertRaises(ValueError):
                    run_probe_batch(["hostname"], public)
                public.chmod(0o700)
                with self.assertRaises(ValueError):
                    run_probe_batch(["hostname"], Path(root))
                alias = Path(root) / "alias"
                alias.symlink_to(public, target_is_directory=True)
                with self.assertRaises(ValueError):
                    run_probe_batch(["hostname"], alias)

    def test_probe_output_is_bounded_and_has_no_command_source_text(self):
        with tempfile.TemporaryDirectory() as root:
            audit = Path(root) / "pve-deepaudit" / "audits"
            audit.mkdir(parents=True, mode=0o700)
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/true"), patch("pve_deepaudit.command.bounded_capture", return_value=(
                 "PERSONAL-UNSTRUCTURED-SECRET", "", 0, False, False)):
                result = run_probe_batch(["hostname"], audit)
            self.assertNotIn("PERSONAL", json.dumps(result))
            run = Path(result["report_dir"])
            bundle = invoke_read_tool("read_evidence", run_dir=run, evidence_id="0001")
            self.assertNotIn("PERSONAL", json.dumps(bundle))
            self.assertNotIn("argv", json.dumps(bundle))


if __name__ == "__main__":
    unittest.main()
