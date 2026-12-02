"""Initial baseline setup is not installation or policy enablement."""
import unittest
from pathlib import Path
from unittest.mock import patch
from ops.worker import initial_stage


class InitialStageTests(unittest.TestCase):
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
