"""Exact-object attestation planning, using real local Git and synthetic keys."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from ops.worker import attestation_plan as plan
from pve_deepaudit.release_management import build_bundle


@unittest.skipUnless(shutil.which("git") and shutil.which("ssh-keygen"), "Git and OpenSSH required")
class AttestationPlanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Synthetic")
        self.git("config", "user.email", "synthetic@example.invalid")
        self.src = self.repo / "src/pve_deepaudit"
        self.src.mkdir(parents=True)
        (self.src / "data").mkdir()
        (self.src / "__init__.py").write_text('__version__ = "0.5.43"\n')
        (self.src / "cli.py").write_text("def main(): return 0\n")
        (self.src / "privileged_broker.py").write_text(
            'SCHEMA = "pve-deepaudit-privileged-broker-policy-v1"\n')
        (self.src / "ssh_gateway.py").write_text(
            'SCHEMA = "pve-deepaudit-ssh-gateway-config-v1"\n')
        (self.repo / "docs").mkdir()
        (self.repo / "docs/PROJECT_CHARTER.md").write_text("read-only\n")
        self.old_sha = self.commit()
        self.key = self.root / "worker-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-f", str(self.key)], check=True, capture_output=True)
        self.signers = self.root / "worker-signers"
        self.signers.write_text("pve-deepaudit-release " +
                                self.key.with_suffix(".pub").read_text())
        self.old = self.root / "old"
        build_bundle(self.repo, self.old, self.old_sha, "0.5.43", self.key)
        (self.src / "__init__.py").write_text('__version__ = "0.5.44"\n')
        (self.src / "worker_probe_zfs.py").write_text("def read(): return True\n")
        self.new_sha = self.commit()
        self.new = self.root / "new"
        build_bundle(self.repo, self.new, self.new_sha, "0.5.44", self.key)
        import hashlib
        self.charter = hashlib.sha256(b"read-only\n").hexdigest()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-m", "synthetic")
        return self.git("rev-parse", "HEAD")

    def check(self, candidate=None, head=None):
        return plan.plan_candidate(self.repo, self.old, candidate or self.new,
                                   self.signers, anchor=self.old_sha,
                                   charter_sha256=self.charter,
                                   expected_head=head or self.new_sha)

    def test_exact_git_candidate_is_advisory_only(self):
        result = self.check()
        self.assertEqual(result["level"], "L2")
        self.assertEqual(result["candidate_commit"], self.new_sha)
        self.assertFalse(result["approval_issued"])
        self.assertFalse(result["deployment_authorized"])

    def test_stale_head_denied(self):
        with self.assertRaises(ValueError):
            self.check(head=self.old_sha)

    def test_signed_bundle_cannot_lie_about_git_bytes(self):
        (self.src / "worker_probe_zfs.py").write_text("def read(): return False\n")
        forged = self.root / "forged"
        build_bundle(self.repo, forged, self.new_sha, "0.5.44", self.key,
                     verify_git=False)
        with self.assertRaises(ValueError):
            self.check(candidate=forged)

    def test_protected_nonpackage_diff_denied(self):
        (self.repo / "pyproject.toml").write_text("[build-system]\n")
        new_sha = self.commit()
        candidate = self.root / "protected"
        build_bundle(self.repo, candidate, new_sha, "0.5.44", self.key)
        with self.assertRaises(ValueError):
            self.check(candidate, new_sha)

    def test_charter_drift_denied(self):
        (self.repo / "docs/PROJECT_CHARTER.md").write_text("changed\n")
        new_sha = self.commit()
        candidate = self.root / "changed-charter"
        build_bundle(self.repo, candidate, new_sha, "0.5.44", self.key)
        with self.assertRaises(ValueError):
            self.check(candidate, new_sha)

    def test_file_mode_only_change_denied(self):
        self.git("update-index", "--chmod=+x", "docs/PROJECT_CHARTER.md")
        self.git("commit", "-m", "mode only")
        new_sha = self.git("rev-parse", "HEAD")
        candidate = self.root / "mode-changed"
        build_bundle(self.repo, candidate, new_sha, "0.5.44", self.key)
        with self.assertRaises(ValueError):
            self.check(candidate, new_sha)


if __name__ == "__main__":
    unittest.main()
