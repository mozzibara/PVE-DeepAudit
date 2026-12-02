"""Worker sees only projected counts; its advice never establishes host health."""
import unittest
from unittest.mock import patch
from pathlib import Path

from ops.worker import projection_bridge as bridge
from pve_deepaudit.analysis_projected import advise


class ProjectedWorkerTests(unittest.TestCase):
    def test_projection_removes_all_free_text_and_identity(self):
        body = {"overview": {"finding_count": 1, "coverage_area_count": 1},
                "source_integrity": {"evidence_count": 2, "report_sha256": "private"},
                "findings": [{"severity": "warning", "message": "PRIVATE"}],
                "coverage": [{"status": "permission-denied", "area": "SECRET"}],
                "truncated": {"findings": False, "coverage": False, "evidence": False}}
        with patch.object(bridge.safe, "_verified_report", return_value=({}, b"", {})), \
                patch.object(bridge.safe, "_bundle", return_value=body):
            result = bridge.project_for_worker(Path("/unused"))
        self.assertNotIn("PRIVATE", str(result))
        self.assertNotIn("SECRET", str(result))
        self.assertNotIn("report_sha256", result)
        self.assertEqual(result["unknown_observed"], 1)
        final = bridge.validate_advice(advise(result), result)
        self.assertEqual(final["status"], "REVIEW_REQUIRED")
        self.assertFalse(final["host_health_established"])

    def test_advice_cannot_erase_unknown_or_inject_free_text(self):
        data = {"schema": bridge.SCHEMA, "finding_count": 0, "coverage_area_count": 1,
                "evidence_count": 1, "critical_observed": 0, "warning_observed": 0,
                "unknown_observed": 1, "truncated": False}
        forged = {"schema": bridge.ADVICE, "status": "NO_ADDITIONAL_FINDINGS", "advisory": True}
        self.assertEqual(bridge.validate_advice(forged, data)["status"], "UNKNOWN")
        forged["text"] = "untrusted"
        with self.assertRaises(ValueError):
            bridge.validate_advice(forged, data)

    def test_root_private_handoff_rejects_world_readable_run(self):
        import tempfile
        import os
        from ops.worker import supervisor
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "private-run"
            run.mkdir()
            run.chmod(0o755)
            with patch.object(supervisor.issuer, "_protected_dir"), \
                    patch.object(supervisor.os, "geteuid", return_value=0), \
                    patch.object(bridge, "project_for_worker") as projector:
                with self.assertRaises(ValueError):
                    supervisor.project_private_run(run)
                projector.assert_not_called()
