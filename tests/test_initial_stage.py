"""Initial baseline setup is not installation or policy enablement."""
import unittest
from pathlib import Path
from unittest.mock import patch
from ops.worker import initial_stage


class InitialStageTests(unittest.TestCase):
    def test_reviewed_rootfs_includes_c06_fixed_platform_binary(self):
        from ops.worker import rootfs_builder, ci_runtime_acceptance
        from pve_deepaudit import local_audit
        window = {"node": "fixture", "since": 1700000000, "until": 1700000000+90*86400}
        vector = local_audit._fixed_host_vectors("host-platform", v2=False, window=window)[0]
        self.assertEqual(vector, ("/usr/bin/uname", "-srm"))
        self.assertIn(vector[0], rootfs_builder.TOOLS)
        self.assertIs(ci_runtime_acceptance.rootfs_builder.TOOLS, rootfs_builder.TOOLS)
        self.assertEqual(len(rootfs_builder.TOOLS), len(set(rootfs_builder.TOOLS)))

    def test_rootfs_requires_exact_operator_confirmation_before_host_access(self):
        with patch.object(initial_stage, "_stage", side_effect=AssertionError("stage read")):
            with self.assertRaises(ValueError):
                initial_stage.build("a"*40, "b"*64, Path("/not-read"), Path("/not-read"), confirmation="wrong")

    def test_finalize_requires_exact_commit_manifest_and_reviewed_rootfs(self):
        with patch.object(initial_stage, "_stage", side_effect=AssertionError("stage read")):
            with self.assertRaises(ValueError):
                initial_stage.finalize("a"*40,"b"*64,"c"*64,Path("/not-read"),confirmation="wrong")

    def test_confirmation_not_valid_for_other_rootfs(self):
        with patch.object(initial_stage, "_stage", side_effect=AssertionError("stage read")):
            with self.assertRaises(ValueError):
                initial_stage.finalize("a"*40,"b"*64,"d"*64,Path("/not-read"),
                    confirmation="PIN-INITIAL:"+"a"*40+":"+"b"*64+":"+"c"*64)


    def test_actual_remote_run_identity_is_bound_to_reviewed_commit_and_run(self):
        from unittest.mock import Mock
        from ops.worker.ci_initial_stage import observe_expected_run
        sha = "a"*40
        identity = {"head_sha": sha, "run_id": 42}
        observe = Mock(return_value=identity)
        self.assertEqual(observe_expected_run(observe, sha, None, sha, 42), identity)
        observe.assert_called_once_with(sha, token=None)
        observe.reset_mock()
        with self.assertRaises(ValueError):
            observe_expected_run(observe, "b"*40, None, sha, 42)
        observe.assert_not_called()
        for wrong in ({"head_sha": sha, "run_id": 43},
                      {"head_sha": "b"*40, "run_id": 42},
                      {"head_sha": sha, "run_id": True}):
            observe.return_value = wrong
            with self.assertRaises(ValueError):
                observe_expected_run(observe, sha, None, sha, 42)
