"""v0.5.41 RED/GREEN controls: classification and real signed worker activation."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone

from ops.worker import autodeploy as gate
from pve_deepaudit.release_management import build_bundle, verify_bundle

BASE_SHA = "a" * 40
NEXT_SHA = "b" * 40


class ClassificationTests(unittest.TestCase):
    def check_level(self, name, expected, status="M"):
        self.assertEqual(gate.classify_changes([{"path": name, "status": status}])["level"],
                         expected)

    def test_01_allowed_analysis_report_and_worker_probe(self):
        self.check_level("docs/reports/storage.md", "L0")
        self.check_level("src/pve_deepaudit/analysis_zfs.py", "L1", "A")
        self.check_level("src/pve_deepaudit/report_storage.py", "L1", "A")
        self.check_level("src/pve_deepaudit/worker_probe_zfs.py", "L2", "A")
        self.check_level("src/pve_deepaudit/worker_collector_pbs.py", "L2", "A")

    def test_02_privilege_and_policy_changes_fail_closed(self):
        for name in ("ops/ssh/sshd-pve-audit.conf.example", "ops/broker/policy.json",
                     "ops/worker/autodeploy.py", "proxmox/host/network.sh"):
            self.check_level(name, "L4")
        for name in ("AGENTS.md", ".github/workflows/tests.yml",
                     "src/pve_deepaudit/privileged_broker.py",
                     "src/pve_deepaudit/ssh_gateway.py",
                     "src/pve_deepaudit/command.py",
                     "src/pve_deepaudit/release_management.py",
                     "src/pve_deepaudit/cli.py",
                     "src/pve_deepaudit/data/commands.json",
                     "src/pve_deepaudit/unexpected.py"):
            self.check_level(name, "L3")

    def test_native_security_modules_never_auto_promote(self):
        for path in ("src/pve_deepaudit/predeploy_integration.py",
                     "src/pve_deepaudit/docker_proxy_guard.py"):
            result = gate.classify_changes([{"path": path, "status": "A"}])
            self.assertEqual(result["level"], "L3")
            self.assertFalse(result["automatic"])

    def test_03_init_is_high_risk_unless_independently_diffed(self):
        self.check_level("src/pve_deepaudit/__init__.py", "L3")
        graded = gate.classify_changes(
            [{"path": "src/pve_deepaudit/__init__.py", "status": "M"}],
            version_only=True)
        self.assertEqual(graded["level"], "L0")

    def test_04_reject_path_traversal_duplicates_unknown_status(self):
        bad = ["/etc/shadow", "../x", "src//x", "src/../x",
               "src\\privileged_broker.py", "x\x00y", "a/./b"]
        for name in bad:
            with self.subTest(name=name), self.assertRaises(gate.DeploymentDenied):
                gate.classify_changes([{"path": name, "status": "M"}])
        for changes in (
            [],
            [{"path": "a", "status": "U"}],
            [{"path": "a", "status": "M", "reason": "safe"}],
            [{"path": "a", "status": "M"}, {"path": "a", "status": "A"}],
            [{"path": "a", "status": True}],
        ):
            with self.subTest(changes=changes), self.assertRaises(gate.DeploymentDenied):
                gate.classify_changes(changes)

    def test_05_highest_risk_wins_and_unknown_not_auto(self):
        changes = [{"path": "src/pve_deepaudit/analysis_disks.py", "status": "A"},
                   {"path": "ops/worker/autodeploy.py", "status": "M"}]
        result = gate.classify_changes(changes)
        self.assertEqual(result["level"], "L4")
        self.assertFalse(result["automatic"])
        self.assertEqual(result["counts"]["L4"], 1)

    def test_06_duplicate_json_keys_and_nonobject_rejected(self):
        for payload in (b'{"changes":[],"changes":[]}', b'["x"]', b'{}{}'):
            with self.assertRaises(gate.DeploymentDenied):
                gate._strict_json(payload, 100)

    def test_07_date_rejects_invalid_and_impossible(self):
        for raw in ("today", "2026-13-20T00:00:00Z", "2026-11-01+00:00"):
            with self.assertRaises(gate.DeploymentDenied):
                gate._utc(raw)

    def test_08_old_pointer_escape_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "active").symlink_to("../../etc/passwd")
            with self.assertRaises(gate.DeploymentDenied):
                gate._current(root)

    def test_09_root_execution_not_authorized_for_worker(self):
        with patch.object(gate.os, "geteuid", return_value=0):
            with self.assertRaises(gate.DeploymentDenied):
                gate._worker_dirs(gate.WORKER_ROOT)

    def test_worker_parent_must_be_owned_by_root(self):
        from types import SimpleNamespace
        import stat
        root = gate.WORKER_ROOT
        def metadata(path):
            uid = 1234 if path in {root, root / "versions"} else 0
            mode = 0o700 if uid else 0o755
            if path == root.parent:
                uid = 5678  # owner can replace the entire worker subtree
            return SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | mode)
        with patch.object(gate.os, "geteuid", return_value=1234), \
                patch.object(gate.os, "environ", {}), \
                patch.object(Path, "lstat", metadata), \
                patch.object(Path, "is_symlink", return_value=False):
            with self.assertRaises(gate.DeploymentDenied):
                gate._worker_dirs(root)

    def test_10_readonly_classify_cli(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "changes.json"
            path.write_text(json.dumps({"changes": [
                {"path": "src/pve_deepaudit/worker_probe_zfs.py", "status": "A"}]}))
            self.assertEqual(gate.main(["classify", "--changes", str(path)]), 0)
            self.assertFalse((Path(temp) / "active").exists())


    def test_11_same_public_key_different_comments_is_not_independent(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            p = directory / "policy.json"
            a = directory / "approval_signers"
            r = directory / "release_signers"
            root_signers = directory / "root_signers"
            root_signers.write_text("pve-deepaudit-release ssh-ed25519 R0hJ root\\n")
            a.write_text("pve-deepaudit-worker-approval ssh-ed25519 QUJD comment-A\\n")
            r.write_text("pve-deepaudit-release ssh-ed25519 QUJD comment-B\\n")
            data = {"schema": gate.POLICY_SCHEMA, "enabled": True,
                    "worker_root": str(gate.WORKER_ROOT),
                    "release_signers": str(r), "approval_signers": str(a),
                    "max_level": "L2", "auto_activate": True}
            p.write_text(json.dumps(data))
            with (patch.object(gate, "POLICY_PATH", p),
                  patch.object(gate, "ROOT_RELEASE_SIGNERS", root_signers),
                  patch.object(gate, "RELEASE_SIGNERS", r),
                  patch.object(gate, "APPROVAL_SIGNERS", a),
                  patch.object(gate, "_trusted_root_file")):
                with self.assertRaises(gate.DeploymentDenied):
                    gate.load_policy()
                a.write_text("pve-deepaudit-worker-approval ssh-ed25519 REVG comment\\n")
                self.assertEqual(gate.load_policy()["max_level"], "L2")
                root_signers.write_text(r.read_text())
                with self.assertRaises(gate.DeploymentDenied):
                    gate.load_policy()


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH required")
class SignedWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.t = Path(self.temp.name)
        self.source = self.t / "source"
        src = self.source / "src/pve_deepaudit"
        src.mkdir(parents=True)
        (src / "data").mkdir()
        (src / "__init__.py").write_text('__version__ = "0.5.40"\n')
        (src / "cli.py").write_text("def main(): return 0\n")
        (src / "privileged_broker.py").write_text(
            'SCHEMA = "pve-deepaudit-privileged-broker-policy-v1"\n')
        (src / "ssh_gateway.py").write_text(
            'SCHEMA = "pve-deepaudit-ssh-gateway-config-v1"\n')
        self.release_key = self.t / "release-key"
        self.approval_key = self.t / "approval-key"
        for key in (self.release_key, self.approval_key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-f", str(key)], capture_output=True, check=True)
        self.release_signers = self.t / "release-signers"
        self.release_signers.write_text(
            "pve-deepaudit-release " + self.release_key.with_suffix(".pub").read_text())
        self.approval_signers = self.t / "approval-signers"
        self.approval_signers.write_text(
            gate.APPROVAL_ID + " " + self.approval_key.with_suffix(".pub").read_text())
        self.before = self.t / "before"
        self.base_id = build_bundle(self.source, self.before, BASE_SHA,
                                    "0.5.40", self.release_key, verify_git=False)
        (src / "__init__.py").write_text('__version__ = "0.5.41"\n')
        (src / "worker_probe_zfs.py").write_text("def read_only(): return True\n")
        self.candidate = self.t / "candidate"
        self.next_id = build_bundle(self.source, self.candidate, NEXT_SHA,
                                    "0.5.41", self.release_key, verify_git=False)
        self.root = self.t / "worker"
        (self.root / "versions").mkdir(parents=True)
        shutil.copytree(self.before, self.root / "versions" / self.base_id)
        (self.root / "active").symlink_to("versions/" + self.base_id)
        now = datetime.now(timezone.utc)
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        self.receipt_data = {
            "schema": gate.SCHEMA, "from_release": self.base_id,
            "to_release": self.next_id,
            "manifest_sha256": hashlib.sha256(
                (self.candidate / "manifest.json").read_bytes()).hexdigest(),
            "changes": [{"path": gate.METADATA_FILE, "status": "M"},
                        {"path": "src/pve_deepaudit/worker_probe_zfs.py", "status": "A"}],
            "ci": {**gate.CI_STATUS, "head_sha": NEXT_SHA, "run_id": 1, "run_attempt": 1,
                   "job_ids": dict(zip(gate.CI_JOB_NAMES, (10, 11)))},
            "issued_at": (now - timedelta(minutes=2)).strftime(fmt),
            "expires_at": (now + timedelta(minutes=13)).strftime(fmt),
        }
        self.receipt = self.t / "receipt.json"
        self.signature = self.t / "receipt.sig"
        self.sign_receipt()
        self.patches = [
            patch.object(gate, "RELEASE_SIGNERS", self.release_signers),
            patch.object(gate, "APPROVAL_SIGNERS", self.approval_signers),
            patch.object(gate, "load_policy", return_value={"max_level": "L2"}),
            patch.object(gate, "_worker_dirs"),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def sign_receipt(self):
        raw = json.dumps(self.receipt_data, separators=(",", ":")).encode()
        self.receipt.write_bytes(raw)
        proc = subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(self.approval_key),
             "-n", gate.APPROVAL_ID],
            input=raw, capture_output=True, check=True)
        self.signature.write_bytes(proc.stdout)

    def check(self):
        return gate.check_candidate(self.candidate, self.receipt, self.signature,
                                    root=self.root)

    def test_11_true_signed_positive_and_bound_actual_diff(self):
        result = self.check()
        self.assertTrue(result["approved"])
        self.assertEqual(result["level"], "L2")
        self.assertEqual(result["to"], self.next_id)
        self.assertFalse(result["host_or_broker_modified"])

    def test_signed_status_only_and_foreign_ci_denied(self):
        original = dict(self.receipt_data["ci"])
        for ci in (dict(gate.CI_STATUS), {**original, "head_sha": "f" * 40},
                   {**original, "run_attempt": True},
                   {**original, "job_ids": dict.fromkeys(gate.CI_JOB_NAMES, 10)}):
            self.receipt_data["ci"] = ci
            self.sign_receipt()
            with self.assertRaises(gate.DeploymentDenied):
                self.check()

    def test_12_signed_missing_true_change_rejected(self):
        self.receipt_data["changes"] = [{"path": gate.METADATA_FILE, "status": "M"}]
        self.sign_receipt()
        with self.assertRaises(gate.DeploymentDenied):
            self.check()

    def test_13_signed_privilege_path_rejected(self):
        self.receipt_data["changes"].append(
            {"path": "ops/worker/autodeploy.py", "status": "M"})
        self.sign_receipt()
        with self.assertRaises(gate.DeploymentDenied):
            self.check()

    def test_14_tampered_receipt_rejected(self):
        self.receipt.write_bytes(self.receipt.read_bytes() + b" ")
        with self.assertRaises(gate.DeploymentDenied):
            self.check()

    def test_15_tampered_payload_rejected(self):
        (self.candidate / "src/pve_deepaudit/worker_probe_zfs.py").write_text(
            "def read_only(): return False\n")
        with self.assertRaises(ValueError):
            self.check()

    def test_16_expired_attestation_rejected(self):
        now = datetime.now(timezone.utc)
        self.receipt_data["issued_at"] = (now - timedelta(days=3)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        self.receipt_data["expires_at"] = (now - timedelta(days=2)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        self.sign_receipt()
        with self.assertRaises(gate.DeploymentDenied):
            self.check()

    def test_valid_signature_cannot_extend_approval_beyond_fifteen_minutes(self):
        now = datetime.now(timezone.utc)
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        self.receipt_data["issued_at"] = (now - timedelta(minutes=1)).strftime(fmt)
        self.receipt_data["expires_at"] = (now + timedelta(minutes=15)).strftime(fmt)
        self.sign_receipt()
        with self.assertRaises(gate.DeploymentDenied):
            self.check()

    def test_future_dated_approval_rejected(self):
        now = datetime.now(timezone.utc)
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        self.receipt_data["issued_at"] = (now + timedelta(minutes=2)).strftime(fmt)
        self.receipt_data["expires_at"] = (now + timedelta(minutes=17)).strftime(fmt)
        self.sign_receipt()
        with self.assertRaises(gate.DeploymentDenied):
            self.check()

    def test_17_ci_missing_or_failed_rejected(self):
        for bad in ({"python311": "success", "python313": "success"},
                    {"python311": "success", "python313": "failed",
                     "security": "success"}):
            self.receipt_data["ci"] = bad
            self.sign_receipt()
            with self.assertRaises(gate.DeploymentDenied):
                self.check()

    def test_18_manifest_digest_must_match(self):
        self.receipt_data["manifest_sha256"] = "0" * 64
        self.sign_receipt()
        with self.assertRaises(gate.DeploymentDenied):
            self.check()

    def test_19_approval_replay_wrong_active_refused(self):
        (self.root / "active").unlink()
        (self.root / "active").symlink_to("versions/v0.5.40-" + "f" * 12)
        with self.assertRaises((gate.DeploymentDenied, ValueError)):
            self.check()

    def test_20_real_atomic_worker_activation_and_no_service_action(self):
        result = gate.deploy_candidate(self.candidate, self.receipt, self.signature,
                                       root=self.root)
        self.assertTrue(result["activated"])
        self.assertFalse(result["service_restarted"])
        self.assertEqual(os.readlink(self.root / "active"),
                         "versions/" + self.next_id)
        self.assertTrue(verify_bundle(self.root / "versions" / self.next_id,
                                      self.release_signers)["signature_valid"])
        self.assertTrue((self.root / "versions" / self.base_id).exists())
        with self.assertRaises(gate.DeploymentDenied):
            gate.deploy_candidate(self.candidate, self.receipt, self.signature,
                                  root=self.root)

    def test_21_no_mutation_when_policy_denies(self):
        self.receipt_data["changes"].append(
            {"path": "src/pve_deepaudit/privileged_broker.py", "status": "M"})
        self.sign_receipt()
        with self.assertRaises(gate.DeploymentDenied):
            gate.deploy_candidate(self.candidate, self.receipt, self.signature,
                                  root=self.root)
        self.assertEqual(os.readlink(self.root / "active"),
                         "versions/" + self.base_id)
        self.assertFalse((self.root / "versions" / self.next_id).exists())

    def test_22_concurrent_deploy_denied(self):
        with gate._deployment_lock(self.root):
            with self.assertRaises(gate.DeploymentDenied):
                gate.deploy_candidate(self.candidate, self.receipt,
                                      self.signature, root=self.root)

    def test_23_candidate_modified_after_signing_denied(self):
        (self.candidate / "manifest.json").write_bytes(
            (self.candidate / "manifest.json").read_bytes() + b" ")
        with self.assertRaises(ValueError):
            self.check()

    def test_checked_activation_retains_candidate_only_after_health(self):
        def health(release, digest, phase):
            return {"release_id": release, "manifest_sha256": digest,
                    "phase": phase, "healthy": True}
        result = gate.deploy_candidate_checked(
            self.candidate, self.receipt, self.signature,
            health_check=health, root=self.root)
        self.assertEqual(result["status"], "ACTIVATED")
        self.assertEqual(os.readlink(self.root / "active"), "versions/" + self.next_id)

    def test_checked_activation_rolls_back_on_unhealthy_candidate(self):
        def health(release, digest, phase):
            return {"release_id": release, "manifest_sha256": digest,
                    "phase": phase, "healthy": phase != "post_activate"}
        result = gate.deploy_candidate_checked(
            self.candidate, self.receipt, self.signature,
            health_check=health, root=self.root)
        self.assertEqual(result["status"], "ROLLED_BACK")
        self.assertEqual(os.readlink(self.root / "active"), "versions/" + self.base_id)

    def test_checked_activation_denies_before_switch_on_bad_health_identity(self):
        def health(release, digest, phase):
            return {"release_id": "wrong", "manifest_sha256": digest,
                    "phase": phase, "healthy": True}
        with self.assertRaises(gate.DeploymentDenied):
            gate.deploy_candidate_checked(
                self.candidate, self.receipt, self.signature,
                health_check=health, root=self.root)
        self.assertEqual(os.readlink(self.root / "active"), "versions/" + self.base_id)

    def test_worker_release_cannot_verify_with_distinct_root_trust(self):
        root_key = self.t / "root-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-f", str(root_key)], check=True, capture_output=True)
        root_signers = self.t / "root-trust"
        root_signers.write_text("pve-deepaudit-release " +
                                root_key.with_suffix(".pub").read_text())
        with self.assertRaises(ValueError):
            verify_bundle(self.candidate, root_signers)


if __name__ == "__main__":
    unittest.main()
