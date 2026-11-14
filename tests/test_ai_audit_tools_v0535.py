"""v0.5.35 RED/GREEN: passive plan, minimized export and closed AI read interface."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.reports import write_reports
from pve_deepaudit.ai_audit_tools import (
    plan_scan, export_safe_bundle, invoke_read_tool, TOOL_NAMES,
)


class AiAuditP0ToolsTests(unittest.TestCase):
    def fixture(self, root):
        store = EvidenceStore(Path(root) / "runs")
        e = store.record("host", "hostname", ["hostname"], "ok",
                         "synthetic-untrusted-host-A", "", 0, 0.1, 1000)
        report = {
            "schema_version": "1", "read_only_policy": True,
            "summary": {"node": "synthetic-untrusted-host-A",
                        "guests": [{"vmid": 101}]},
            "findings": [{"severity": "warning", "rule_id": "EXTERNAL-PRIVATE",
                          "title": "private_service_host_name",
                          "detail": "literal sensitive description",
                          "evidence_ids": [e["id"]]}],
            "coverage": {"synthetic_secret_domain": {
                "status": "unknown", "successful": 0, "attempted": 1,
                "reconciled": False, "complete": None,
                "evidence_ids": [e["id"]]}},
            "metrics": {}, "topology": {}, "network_topology": {}, "adapters": [],
            "evidence_manifest": store.manifest(),
        }
        write_reports(store.path, report, secret=b"M" * 32,
                      trusted_manifest=store.manifest())
        return store.path, e["id"]

    def test_plan_scan_has_no_host_command_or_network(self):
        with (patch.object(subprocess, "Popen", side_effect=AssertionError("host execution")),
              patch.object(subprocess, "run", side_effect=AssertionError("host execution")),
              patch.object(socket, "create_connection", side_effect=AssertionError("network"))):
            plan = plan_scan("baseline")
        self.assertFalse(plan["executes_commands"])
        self.assertFalse(plan["ready_to_execute_without_approval"])
        self.assertFalse(plan["complete_exact_command_plan"])
        self.assertIn("storage_backend_access", plan["risks"])
        self.assertNotIn("password", json.dumps(plan).lower())

    def test_plan_rejects_unknown_profile(self):
        with self.assertRaises(ValueError):
            plan_scan("full-unrestricted")

    def test_bundle_preserves_zeros_and_refs_but_never_raw_strings(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, eid = self.fixture(tmp)
            target = Path(tmp) / "export"
            target.mkdir()
            out = export_safe_bundle(run, target)
            text = out.read_text()
            obj = json.loads(text)
            self.assertNotIn("synthetic-untrusted-host-A", text)
            self.assertNotIn("private_service_host_name", text)
            self.assertNotIn("literal sensitive description", text)
            self.assertNotIn("synthetic_secret_domain", text)
            self.assertNotIn("stdout", text)
            self.assertNotIn("argv", text)
            self.assertEqual(obj["source_integrity"]["verified"], True)
            self.assertEqual(obj["findings"][0]["evidence_ids"], [eid])
            self.assertEqual(obj["coverage"][0]["successful"], 0)
            self.assertIs(obj["coverage"][0]["reconciled"], False)
            self.assertIsNone(obj["coverage"][0]["complete"])
            with self.assertRaises(FileExistsError):
                export_safe_bundle(run, target)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_bundle_refuses_tampered_evidence_and_leaves_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, eid = self.fixture(tmp)
            (run / "evidence" / (eid + ".json")).write_text("{}")
            target = Path(tmp) / "export"
            target.mkdir()
            with self.assertRaises(ValueError):
                export_safe_bundle(run, target)
            self.assertEqual(list(target.iterdir()), [])

    def test_bundle_refuses_symlinked_output_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self.fixture(tmp)
            output = Path(tmp) / "real"
            output.mkdir()
            alias = Path(tmp) / "alias"
            alias.symlink_to(output, target_is_directory=True)
            with self.assertRaises(ValueError):
                export_safe_bundle(run, alias)

    def test_read_tools_do_not_invoke_host_commands_or_network(self):
        from pve_deepaudit.command import SafeRunner
        with tempfile.TemporaryDirectory() as tmp:
            run, eid = self.fixture(tmp)
            with (patch.object(SafeRunner, "run", side_effect=AssertionError("host")),
                  patch.object(subprocess, "Popen", side_effect=AssertionError("host")),
                  patch.object(socket, "create_connection", side_effect=AssertionError("network"))):
                for tool in ("get_findings", "get_coverage", "verify_run", "read_evidence"):
                    result = invoke_read_tool(tool, run_dir=run, evidence_id=eid)
                    self.assertTrue(result)

    def test_bundle_rejects_output_inside_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self.fixture(tmp)
            with self.assertRaises(ValueError):
                export_safe_bundle(run, run)

    def test_closed_read_tool_registry_and_evidence_metadata_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, eid = self.fixture(tmp)
            self.assertIn("get_findings", TOOL_NAMES)
            self.assertIn("read_evidence", TOOL_NAMES)
            with self.assertRaises(ValueError):
                invoke_read_tool("shell", run_dir=run)
            with self.assertRaises(ValueError):
                invoke_read_tool("run_named_probe", run_dir=run)
            with self.assertRaises(ValueError):
                invoke_read_tool("read_evidence", run_dir=run, evidence_id="../etc")
            data = invoke_read_tool("read_evidence", run_dir=run, evidence_id=eid)
            body = json.dumps(data)
            self.assertNotIn("synthetic-untrusted-host-A", body)
            self.assertNotIn("stdout", body)
            self.assertNotIn("argv", body)
            self.assertEqual(data["evidence"]["id"], eid)

    def test_tool_results_are_bounded_and_have_no_free_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            run, _ = self.fixture(tmp)
            findings = invoke_read_tool("get_findings", run_dir=run, limit=1)
            self.assertEqual(len(findings["findings"]), 1)
            self.assertNotIn("private_service_host_name", json.dumps(findings))
            coverage = invoke_read_tool("get_coverage", run_dir=run)
            self.assertEqual(coverage["coverage"][0]["status"], "unknown")
            self.assertEqual(coverage["coverage"][0]["successful"], 0)
            with self.assertRaises(ValueError):
                invoke_read_tool("get_findings", run_dir=run, limit=1000000)


if __name__ == "__main__":
    unittest.main()
