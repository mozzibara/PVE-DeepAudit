"""Unsigned evidence composition and real ephemeral approval signatures."""
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ops.worker import approval_issuer as issuer, autodeploy as gate


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)
        self.policy = "d" * 64
        self.plan = {
            "schema": "pve-deepaudit-attestation-plan-v1",
            "base_commit": "a" * 40, "candidate_commit": "b" * 40,
            "manifest_sha256": "c" * 64,
            "from_release": "v0.5.43-" + "a" * 12,
            "to_release": "v0.5.44-" + "b" * 12,
            "level": "L2", "changes": [
                {"path": "src/pve_deepaudit/worker_probe_zfs.py", "status": "A"}],
            "approval_issued": False, "deployment_authorized": False,
        }
        self.evidence = {
            "schema": issuer.EVIDENCE_SCHEMA, "base_commit": "a" * 40,
            "candidate_commit": "b" * 40, "manifest_sha256": "c" * 64,
            "test_policy_sha256": self.policy, "github_ci": {**issuer.CI, "head_sha": "b" * 40, "run_id": 1, "run_attempt": 1,
                     "job_ids": dict(zip(gate.CI_JOB_NAMES, (10, 11)))},
            "fixed_tests": dict(issuer.CI), "sandbox": dict(issuer.SANDBOX),
            "tested_at": self.now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def receipt(self):
        return issuer.compose_receipt(self.plan, self.evidence, self.policy, now=self.now)

    def test_bound_short_receipt(self):
        value = json.loads(self.receipt())
        self.assertEqual(value["schema"], gate.SCHEMA)
        self.assertEqual(value["manifest_sha256"], "c" * 64)
        self.assertEqual(value["ci"], self.evidence["github_ci"])
        self.assertEqual(gate._utc(value["expires_at"]) - gate._utc(value["issued_at"]),
                         timedelta(minutes=15))

    def test_status_only_or_foreign_ci_cannot_issue(self):
        self.evidence["github_ci"] = dict(issuer.CI)
        with self.assertRaises(gate.DeploymentDenied):
            self.receipt()
        self.evidence["github_ci"] = {**issuer.CI, "head_sha": "f" * 40, "run_id": 1, "run_attempt": 1,
                     "job_ids": dict(zip(gate.CI_JOB_NAMES, (10, 11)))}
        with self.assertRaises(gate.DeploymentDenied):
            self.receipt()

    def test_missing_independent_tests_denied(self):
        self.evidence["fixed_tests"]["security"] = "failure"
        with self.assertRaises(gate.DeploymentDenied):
            self.receipt()

    def test_sandbox_and_binding_denied(self):
        self.evidence["sandbox"]["candidate_no_signing_keys"] = False
        with self.assertRaises(gate.DeploymentDenied):
            self.receipt()
        self.evidence["sandbox"] = dict(issuer.SANDBOX)
        self.evidence["candidate_commit"] = "f" * 40
        with self.assertRaises(gate.DeploymentDenied):
            self.receipt()

    def test_stale_evidence_and_protected_diff_denied(self):
        self.evidence["tested_at"] = "2026-11-01T00:00:00Z"
        with self.assertRaises(gate.DeploymentDenied):
            self.receipt()
        self.evidence["tested_at"] = self.now.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.plan["changes"].append({"path": "AGENTS.md", "status": "M"})
        with self.assertRaises(gate.DeploymentDenied):
            self.receipt()

    def test_disabled_fixed_policy_does_not_sign(self):
        with patch.object(issuer, "_root_bytes", return_value=json.dumps({
            "schema": issuer.POLICY_SCHEMA, "enabled": False, "signer_uid": 1001,
            "anchor": "a" * 40, "charter_sha256": "a" * 64,
            "test_policy_sha256": "a" * 64}).encode()), \
                patch.object(issuer, "_sign_receipt") as signer:
            with self.assertRaises(gate.DeploymentDenied):
                issuer.issue_from_protected_snapshot()
            signer.assert_not_called()

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH required")
    def test_detached_signature_verified_by_existing_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            key = root / "approval"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-f", str(key)], check=True, capture_output=True)
            signers = root / "signers"
            signers.write_text(gate.APPROVAL_ID + " " + key.with_suffix(".pub").read_text())
            raw = self.receipt()
            with patch.object(gate, "APPROVAL_SIGNERS", signers):
                sig = issuer._sign_receipt(raw, key)
                f = root / "signature"
                f.write_bytes(sig)
                gate._verify_approval(raw, f)
                with self.assertRaises(gate.DeploymentDenied):
                    gate._verify_approval(raw + b" ", f)


if __name__ == "__main__":
    unittest.main()
