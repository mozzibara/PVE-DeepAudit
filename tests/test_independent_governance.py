"""Tests for the independently pinned charter/authority verifier."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "verify_project_governance.py"
spec = importlib.util.spec_from_file_location("verify_project_governance", SCRIPT)
assert spec is not None and spec.loader is not None
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class GovernanceVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve()
        self.git("init", "-q")
        self.git("config", "user.name", "CI Governance Test")
        self.git("config", "user.email", "test@example.invalid")
        self.write(gate.CHARTER, "# Immutable mission\nOriginal target.\n")
        self.write("AGENTS.md", "AI limited to approved audits\n")
        self.write("README.md", "project\n")
        self.write(".github/CODEOWNERS", "/docs/PROJECT_CHARTER.md @operator\n")
        self.commit("trusted baseline")
        self.anchor = self.rev()
        import hashlib
        digest = hashlib.sha256((self.repo / gate.CHARTER).read_bytes()).hexdigest()
        self.policy = {
            "schema": gate.SCHEMA,
            "repository": gate.REPOSITORY,
            "charter_sha256": digest,
            "anchor_commit": self.anchor,
        }

    def git(self, *args: str):
        return subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    def write(self, path, value):
        dest = self.repo / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(value, encoding="utf-8")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message)

    def rev(self):
        return self.git("rev-parse", "HEAD")

    def verify(self):
        return gate.verify_diff(self.repo, self.anchor, self.rev(), self.policy)

    def test_01_unprotected_source_change_allowed(self):
        self.write("src/pve_deepaudit/analysis_storage.py", "def inspect(): return None\n")
        self.commit("new read-only analyzer")
        self.assertEqual(self.verify()["decision"], "ALLOW_UNPROTECTED_DIFF")

    def test_02_readme_and_handoff_updates_allowed(self):
        self.write("README.md", "new version notes\n")
        self.write("docs/DEVELOPMENT_STATUS.md", "P0 implementation progress\n")
        self.commit("document status")
        self.assertTrue(self.verify()["mission_digest_verified"])
        self.assertEqual(self.verify()["changed_file_count"], 2)

    def test_03_charter_change_denied(self):
        self.write(gate.CHARTER, "# Different mission\n")
        self.commit("weaken mission")
        with self.assertRaises(gate.GovernanceDenied):
            self.verify()

    def test_04_authority_and_ci_change_denied(self):
        for path in ("AGENTS.md", ".github/CODEOWNERS",
                     ".github/workflows/tests.yml", "ops/worker/autodeploy.py",
                     "ops/broker/privileged_broker.py",
                     "ops/ssh/forced_command.py",
                     "tools/verify_project_governance.py",
                     "docs/audits/STANDING_AUTHORIZATION_AUTODEPLOY_V0541.md"):
            with self.subTest(path=path):
                self.git("reset", "--hard", self.anchor)
                self.write(path, "mutated\n")
                self.commit("attempt weakening")
                with self.assertRaises(gate.GovernanceDenied):
                    self.verify()

    def test_05_rename_or_delete_protected_file_denied(self):
        original = self.repo / ".github/CODEOWNERS"
        original.rename(self.repo / "CODEOWNERS.backup")
        self.commit("rename code owners")
        with self.assertRaises(gate.GovernanceDenied):
            self.verify()
        self.git("reset", "--hard", self.anchor)
        (self.repo / gate.CHARTER).unlink()
        self.commit("delete charter")
        with self.assertRaises(gate.GovernanceDenied):
            self.verify()

    def test_06_untrusted_history_denied(self):
        with self.assertRaises(gate.GovernanceDenied):
            gate.verify_diff(self.repo, "0" * 40, self.anchor, self.policy)
        self.write("README.md", "next\n")
        self.commit("next")
        with self.assertRaises(gate.GovernanceDenied):
            gate.verify_diff(self.repo, self.rev(), self.anchor, self.policy)

    def test_07_wrong_trust_hash_denied(self):
        self.policy["charter_sha256"] = "0" * 64
        with self.assertRaises(gate.GovernanceDenied):
            self.verify()

    def test_08_invalid_commit_or_policy_denied(self):
        with self.assertRaises(gate.GovernanceDenied):
            gate.verify_diff(self.repo, "--help", self.anchor, self.policy)
        with self.assertRaises(gate.GovernanceDenied):
            gate.verify_diff(self.repo, self.anchor, self.anchor,
                             {"schema": "unknown"})

    def test_09_runtime_requires_root_owned_policy(self):
        p = self.repo / "fake-policy.json"
        p.write_text(json.dumps(self.policy), encoding="utf-8")
        with self.assertRaises(gate.GovernanceDenied):
            gate.load_operator_policy(p)

    def test_10_no_reading_mutable_worktree_as_charter(self):
        self.write(gate.CHARTER, "uncommitted malicious text\n")
        # Git tree remains pinned; uncommitted worktree data is not authoritative.
        self.assertTrue(self.verify()["mission_digest_verified"])

    def test_11_accepts_no_changes_and_never_writes(self):
        self.assertEqual(self.verify()["changed_file_count"], 0)
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_12_protected_exact_path_and_prefix(self):
        self.assertTrue(gate._protected("docs/PROJECT_CHARTER.md"))
        self.assertTrue(gate._protected(".github/a.yml"))
        self.assertTrue(gate._protected("ops/worker/autodeploy.py"))
        self.assertFalse(gate._protected("docs/ROADMAP_PREDEPLOY_P0.md"))
        self.assertFalse(gate._protected("src/pve_deepaudit/guest_readonly_collector.py"))


if __name__ == "__main__":
    unittest.main()
