"""Regression hardening for v0.5.37 adaptive audit and Work decision boundary."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.autonomous_runtime import (
    _safe_finding_signals, run_autonomous_audit, work_safe_completion,
    read_model_json_line,
)
from pve_deepaudit.ai_audit_tools import invoke_read_tool
from pve_deepaudit.verify import verify_run


def audit_root(parent: str) -> Path:
    root = Path(parent) / "pve-deepaudit" / "audits"
    root.mkdir(parents=True, mode=0o700)
    return root


class AdaptiveFeedbackHardeningTests(unittest.TestCase):
    def test_signal_summary_only_exposes_registered_rule_and_severity(self):
        findings = [
            {"rule_id": "DOCKER_RESTART_LOOP", "severity": "warning",
             "detail": "PRIVATE_SERVICE_OWNER_SECRETS"},
            {"rule_id": "FAKE_PRIVATE_RULE", "severity": "critical",
             "detail": "secret-123"},
            {"rule_id": "DOCKER_RESTART_LOOP", "severity": "warning"},
        ]
        signal = _safe_finding_signals(findings)
        self.assertEqual(signal["by_severity"]["warning"], 2)
        self.assertEqual(signal["by_severity"]["critical"], 1)
        self.assertIn("DOCKER_RESTART_LOOP", json.dumps(signal))
        self.assertNotIn("PRIVATE_SERVICE", json.dumps(signal))
        self.assertNotIn("FAKE_PRIVATE_RULE", json.dumps(signal))
        self.assertNotIn("secret-123", json.dumps(signal))

    def test_live_docker_result_informs_followup_and_per_family_coverage(self):
        import pve_deepaudit.command as command
        frames = []
        def model(frame):
            frames.append(frame)
            action = "docker" if len(frames) == 1 else "backup"
            return json.dumps({"next_action": action})
        def capture(argv, timeout, cap):
            if argv[0].endswith("docker"):
                return ('{"ID":"abc123abc123","Names":"PRIVATE_CONTAINER_SECRET",'
                        '"Image":"PRIVATE_IMAGE","State":"restarting",'
                        '"Status":"Restarting (1)"}', "", 0, False, False)
            return ("[]", "", 0, False, False)
        with tempfile.TemporaryDirectory() as temp:
            with (patch.object(command.shutil, "which",
                               side_effect=lambda n, **k: "/usr/bin/" + n),
                  patch.object(command, "bounded_capture", side_effect=capture)):
                result = run_autonomous_audit(audit_root(temp), decide=model,
                                              max_rounds=2)
            self.assertTrue(verify_run(Path(result["report_dir"]))["ok"])
            self.assertEqual(len(frames), 2)
            self.assertEqual(frames[1]["finding_signals"]["by_severity"]["warning"], 1)
            self.assertNotIn("PRIVATE_CONTAINER_SECRET", json.dumps(frames))
            self.assertNotIn("PRIVATE_IMAGE", json.dumps(frames))
            report = json.loads((Path(result["report_dir"]) / "report.json").read_text())
            self.assertEqual(report["coverage"]["autonomous-docker"]["attempted"], 1)
            self.assertEqual(report["coverage"]["autonomous-backup"]["attempted"], 2)
            info = invoke_read_tool("get_coverage", run_dir=Path(result["report_dir"]))
            self.assertIn("autonomous-docker",
                          [x["area"] for x in info["coverage"]])

    def test_producer_analysis_error_degrades_unknown_and_preserves_integrity(self):
        import pve_deepaudit.command as command
        with tempfile.TemporaryDirectory() as temp:
            with (patch.object(command.shutil, "which", return_value="/usr/bin/docker"),
                  patch.object(command, "bounded_capture",
                               return_value=("", "", 0, False, False)),
                  patch("pve_deepaudit.autonomous_runtime.docker_inventory",
                        side_effect=ValueError("PRIVATE_ERROR_FROM_ANALYZER"))):
                result = run_autonomous_audit(
                    audit_root(temp), decide=lambda _: '{"next_action":"docker"}',
                    max_rounds=1)
            self.assertIn("docker", result["unknown_domains"])
            root = Path(result["report_dir"])
            self.assertTrue(verify_run(root)["ok"])
            self.assertNotIn("PRIVATE_ERROR_FROM_ANALYZER",
                             (root / "report.json").read_text())
            self.assertEqual(json.loads((root / "report.json").read_text())
                             ["coverage"]["autonomous-docker"]["status"], "partial")

    def test_Work_completion_never_discloses_run_dir_or_unknown_fields(self):
        original = {
            "schema": "pve-deepaudit-autonomous-loop-v1",
            "read_only_policy": True,
            "rounds": 1, "calls": 2, "status": "partial",
            "actions": ["inventory"], "unknown_domains": ["inventory"],
            "report_dir": "/PRIVATE/LOCAL/secret-path",
            "raw_source_identifiers_exposed": False,
            "host_secret": "NEVER_COPY_TO_MODEL",
            "stopped_due_to_invalid_model_decision": False,
        }
        projected = work_safe_completion(original)
        content = json.dumps(projected)
        self.assertNotIn("LOCAL", content)
        self.assertNotIn("secret-path", content)
        self.assertNotIn("report_dir", content)
        self.assertNotIn("NEVER_COPY", content)
        self.assertFalse(projected["run_path_disclosed"])
        self.assertEqual(projected["actions"], ["inventory"])
        for tamper in (
            {**original, "actions": ["inventory", "rm"]},
            {**original, "unknown_domains": ["PRIVATE"]},
            {**original, "calls": True},
        ):
            with self.assertRaises(ValueError):
                work_safe_completion(tamper)

    def test_bounded_Work_stdio_rejects_partial_line_and_oversize(self):
        def once(data: bytes) -> str:
            rfd, wfd = os.pipe()
            try:
                os.write(wfd, data)
                with os.fdopen(rfd, "rb", buffering=0) as stream:
                    return read_model_json_line(stream, timeout=1)
            finally:
                os.close(wfd)
        self.assertEqual(once(b'{"next_action":"docker"}\\n'),
                         '{"next_action":"docker"}')
        with self.assertRaises(ValueError):
            once(b"\\xff\\n")
        with self.assertRaises(ValueError):
            once(b"x" * 258)
        rfd, wfd = os.pipe()
        try:
            os.write(wfd, b"{")
            with os.fdopen(rfd, "rb", buffering=0) as stream:
                with patch("pve_deepaudit.autonomous_runtime.select.select",
                           side_effect=[([rfd], [], []), ([], [], [])]):
                    with self.assertRaises(TimeoutError):
                        read_model_json_line(stream, timeout=0.05)
        finally:
            os.close(wfd)

    def test_work_timeout_is_safe_rejection_with_zero_host_commands(self):
        import pve_deepaudit.command as command
        def bad_model(_):
            raise TimeoutError("PRIVATE_WORK_SESSION_SECRET")
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(command, "bounded_capture",
                              side_effect=AssertionError("Host command prohibited")):
                result = run_autonomous_audit(
                    audit_root(temp), decide=bad_model, max_rounds=2)
            self.assertEqual(result["calls"], 0)
            self.assertTrue(result["stopped_due_to_invalid_model_decision"])
            self.assertTrue(verify_run(Path(result["report_dir"]))["ok"])
            self.assertNotIn("PRIVATE_WORK_SESSION_SECRET",
                             (Path(result["report_dir"]) / "report.json").read_text())

    def test_pbs_findings_and_metrics_are_not_silently_discarded(self):
        from pve_deepaudit import autonomous_runtime as runtime
        def fake_pbs(*args, **kwargs):
            return ({"status": "partial", "jobs": {"verify": {"visible_jobs": 1}},
                     "restore_proven": False, "endpoint_hash": "PRIVATE_ENDPOINT"},
                    [{"rule_id": "PBS_LIVE_JOB_LAST_RUN_FAILURE",
                      "severity": "warning",
                      "title": "PBS job metadata signals failure",
                      "detail": "PRIVATE_PBS_DATA",
                      "evidence_ids": [], "source": "native:pbs-authenticated-get"}])
        with tempfile.TemporaryDirectory() as temp:
            with patch("pve_deepaudit.pbs_readonly.collect_pbs_readonly",
                       side_effect=fake_pbs):
                result = run_autonomous_audit(
                    audit_root(temp), decide=lambda _: '{"next_action":"pbs"}',
                    pbs_config={"url": "https://pbs.example.invalid:8007",
                                "token_file": "/nonexistent/test/token"},
                    max_rounds=1)
            root = Path(result["report_dir"])
            self.assertTrue(verify_run(root)["ok"])
            report = json.loads((root / "report.json").read_text())
            self.assertIn("pbs_readonly", report["metrics"])
            self.assertFalse(report["metrics"]["pbs_readonly"]["restore_proven"])
            self.assertTrue(any(f.get("severity") == "warning"
                                for f in report["findings"]))
            self.assertNotIn("PRIVATE_PBS_DATA", (root / "report.json").read_text())
            self.assertNotIn("PRIVATE_ENDPOINT", (root / "report.json").read_text())


if __name__ == "__main__":
    unittest.main()
