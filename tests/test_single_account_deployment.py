"""Single-account P0: deny cross-purpose signing and unsigned receipt substitution."""
import unittest
from pathlib import Path
from ops.worker import autodeploy as gate


class SingleAccountPolicyTests(unittest.TestCase):
    def test_worker_release_anchor_is_not_host_anchor(self):
        self.assertEqual(gate.RELEASE_SIGNERS,
                         Path("/etc/pve-deepaudit/worker-release-signers"))
        self.assertNotEqual(gate.RELEASE_SIGNERS, gate.ROOT_RELEASE_SIGNERS)

    def test_protected_authorization_never_auto_promoted(self):
        for path in ("docs/audits/STANDING_AUTHORIZATION_AUTODEPLOY_V0541.md",
                     "pyproject.toml"):
            with self.subTest(path=path):
                self.assertFalse(gate.classify_changes(
                    [{"path": path, "status": "M"}])["automatic"])


if __name__ == "__main__":
    unittest.main()
