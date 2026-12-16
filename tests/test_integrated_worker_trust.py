"""P0 independent pipeline acceptance, never a live installation."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ops.worker import isolated_runner, recovery, pipeline, bootstrap


class IsolationTests(unittest.TestCase):
    def test_command_has_closed_mounts_and_no_network(self):
        cmd = isolated_runner.sandbox_command(
            Path("/rootfs"), Path("/candidate"), Path("/fixed"),
            "python311", "tests")
        self.assertIn("--unshare-all", cmd)
        self.assertIn("--die-with-parent", cmd)
        self.assertIn("--clearenv", cmd)
        self.assertNotIn("--share-net", cmd)
        self.assertNotIn("--bind", cmd)
        self.assertNotIn("/var/run/docker.sock", cmd)
        self.assertEqual(cmd.count("--ro-bind"), 3)
        self.assertEqual(cmd[-1], "/fixed/run_fixed.py")

    def test_fixed_failure_diagnostics_are_hosted_only(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}, clear=True), \
                patch("builtins.print") as log:
            for reason, status in (("WALL_TIMEOUT", None), ("SIGNAL", -9), ("NONZERO_EXIT", 1), ("OS_ERROR", None)):
                self.assertFalse(isolated_runner._fixed_failure("python311", "tests", reason, status))
                log.assert_called_with("FIXED_SUITE_FAILURE", "python311", "tests", reason,
                                       status if status is not None else "-", flush=True)
        with patch.dict(os.environ, {}, clear=True), patch("builtins.print") as log:
            self.assertFalse(isolated_runner._fixed_failure("python311", "tests", "OS_ERROR"))
            log.assert_not_called()

    def test_fixed_timing_is_hosted_only_and_preserves_limit(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}, clear=True), \
                patch.object(isolated_runner.time, "monotonic_ns", return_value=601_000_000_000), \
                patch("builtins.print") as log:
            isolated_runner._fixed_timing("python311", "tests", 1_000_000_000, "WALL_TIMEOUT")
            log.assert_called_once_with("FIXED_SUITE_TIMING", "python311", "tests", "WALL_TIMEOUT", 600000, 600000, flush=True)
        with patch.dict(os.environ, {}, clear=True), patch("builtins.print") as log:
            isolated_runner._fixed_timing("python311", "tests", 0, "PASS")
            log.assert_not_called()

    def test_unknown_runtime_or_action_denied(self):
        for version, action in (("python", "tests"), ("python311", "shell")):
            with self.assertRaises(ValueError):
                isolated_runner.sandbox_command(
                    Path("/rootfs"), Path("/candidate"), Path("/fixed"), version, action)

    def test_ci_requires_exact_jobs_and_all_required_steps(self):
        jobs = []
        for name in pipeline.JOBS:
            jobs.append({"name": name, "head_sha": "a"*40, "status": "completed",
                         "conclusion": "success", "steps": [
                             {"name": step, "status": "completed", "conclusion": "success"}
                             for step in pipeline.STEPS]})
        run = {"id": 123, "head_sha": "a"*40, "head_branch": "main",
               "event": "push", "status": "completed", "conclusion": "success",
               "path": ".github/workflows/tests.yml"}
        self.assertEqual(pipeline.validate_ci(run, jobs, "a"*40)["security"], "success")
        jobs[0]["steps"].pop()
        with self.assertRaises(ValueError):
            pipeline.validate_ci(run, jobs, "a"*40)


class RecoveryTests(unittest.TestCase):
    def test_pending_journal_survives_and_blocks_resume(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            old, new = "v0.5.43-"+"a"*12, "v0.5.44-"+"b"*12
            record = recovery.transition(old, new, "a"*64, "b"*64)
            recovery.write_pending(root, record)
            self.assertEqual(recovery.read_pending(root), record)
            with self.assertRaises(ValueError):
                recovery.require_idle(root)
            recovery.finish(root, record)
            recovery.require_idle(root)

    def test_wrong_journal_or_symlink_denied(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "transition.json").symlink_to("/dev/null")
            with self.assertRaises((ValueError, OSError)):
                recovery.read_pending(root)


class BootstrapTests(unittest.TestCase):
    def test_disabled_plan_never_authorizes_install(self):
        result = bootstrap.plan_status()
        self.assertFalse(result["installation_authorized"])
        self.assertFalse(result["automatic_deployment_enabled"])
        self.assertFalse(result["predeploy_p0_complete"])
        self.assertEqual(result["mode"], "PLAN_ONLY")


if __name__ == "__main__":
    unittest.main()
