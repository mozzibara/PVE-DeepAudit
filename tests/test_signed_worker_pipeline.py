"""Real Git/OpenSSH synthetic end-to-end; no production credentials or host."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from ops.worker import approval_issuer as issuer, autodeploy as gate
from ops.worker import coordinator as co, pipeline, recovery, supervisor, rotation
from pve_deepaudit.release_management import build_bundle, verify_bundle


@unittest.skipUnless(shutil.which("git") and shutil.which("ssh-keygen"), "Git/OpenSSH required")
class SignedPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Synthetic")
        self.git("config", "user.email", "synthetic@example.invalid")
        src = self.repo / "src/pve_deepaudit"
        (src / "data").mkdir(parents=True)
        (src / "__init__.py").write_text('__version__ = "0.5.43"\n')
        (src / "cli.py").write_text("def main(): return 0\n")
        (src / "privileged_broker.py").write_text(
            'SCHEMA = "pve-deepaudit-privileged-broker-policy-v1"\n')
        (src / "ssh_gateway.py").write_text(
            'SCHEMA = "pve-deepaudit-ssh-gateway-config-v1"\n')
        (self.repo / "docs").mkdir()
        (self.repo / "docs/PROJECT_CHARTER.md").write_text("read-only\n")
        self.old_sha = self.commit()
        self.key = self.root / "worker-key"
        self.approval_key = self.root / "approval-key"
        self.root_key = self.root / "root-key"
        for key in (self.key, self.approval_key, self.root_key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-f", str(key)], check=True, capture_output=True)
        self.signers = self.root / "worker-signers"
        self.approval = self.root / "approval-signers"
        self.root_signers = self.root / "root-signers"
        self.signers.write_text("pve-deepaudit-release " + self.key.with_suffix(".pub").read_text())
        self.approval.write_text(gate.APPROVAL_ID + " " + self.approval_key.with_suffix(".pub").read_text())
        self.root_signers.write_text("pve-deepaudit-release " + self.root_key.with_suffix(".pub").read_text())
        self.old = self.root / "old"
        self.old_id = build_bundle(self.repo, self.old, self.old_sha, "0.5.43", self.key)
        (src / "__init__.py").write_text('__version__ = "0.5.44"\n')
        (src / "analysis_projected.py").write_text("def advise(d): return d\n")
        self.head = self.commit()
        self.source = self.root / "source"
        self.candidate = self.root / "candidate"
        self.charter = hashlib.sha256(b"read-only\n").hexdigest()
        pipeline.materialize_package(self.repo, self.head, self.source)
        self.policy_digest = "d"*64
        self.policy = {"anchor": self.old_sha, "charter_sha256": self.charter,
                       "test_policy_sha256": self.policy_digest,
                       "test_uid": 1010, "test_gid": 2010,
                       "runtime_uid": 1011, "runtime_gid": 2011}
        self.patches = [
            patch.object(gate, "RELEASE_SIGNERS", self.signers),
            patch.object(gate, "APPROVAL_SIGNERS", self.approval),
            patch.object(gate, "ROOT_RELEASE_SIGNERS", self.root_signers),
            patch.object(gate, "load_policy", return_value={"max_level": "L2"}),
            patch.object(gate, "_worker_dirs"),
        ]
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-m", "synthetic")
        return self.git("rev-parse", "HEAD")

    def pretest(self, ok=True):
        with patch.object(co.os, "geteuid", return_value=0), \
                patch.object(issuer, "_protected_dir"), \
                patch.object(co, "verify_test_policy", return_value={"fixed": "pinned"}), \
                patch.object(pipeline, "observe_ci", return_value={**issuer.CI, "head_sha": self.head, "run_id": 1, "run_attempt": 1,
                     "job_ids": dict(zip(gate.CI_JOB_NAMES, (10, 11)))}), \
                patch.object(co.isolated_runner, "run_fixed", return_value=ok) as run:
            result = co.run_pretest(self.policy, self.repo, self.old, self.source, self.head, None)
            self.assertEqual(run.call_count, 8)
            self.assertEqual({c.kwargs["uid"] for c in run.call_args_list}, {1010, 1011})
            return result

    def prepare(self):
        pre = self.pretest()
        exact = pipeline.build_worker_bundle(
            self.repo, self.old, self.source, self.candidate, self.key, self.signers,
            anchor=self.old_sha, charter_sha256=self.charter, head=self.head)
        evidence = co.bind_evidence(pre, exact, pipeline.package_digest(self.candidate),
                                   self.policy_digest, now=datetime.now(timezone.utc))
        raw = issuer.compose_receipt(exact, evidence, self.policy_digest,
                                     now=datetime.now(timezone.utc))
        receipt, signature = self.root / "receipt.json", self.root / "receipt.sig"
        receipt.write_bytes(raw)
        signature.write_bytes(issuer._sign_receipt(raw, self.approval_key))
        self.worker = self.root / "worker"
        (self.worker / "versions").mkdir(parents=True)
        shutil.copytree(self.old, self.worker / "versions" / self.old_id)
        (self.worker / "active").symlink_to("versions/" + self.old_id)
        return exact, receipt, signature

    @staticmethod
    def healthy(rid, digest, phase):
        return {"release_id": rid, "manifest_sha256": digest,
                "phase": phase, "healthy": True}

    def test_full_signed_transition_and_replay_denial(self):
        exact, receipt, signature = self.prepare()
        with self.assertRaises(ValueError):
            verify_bundle(self.candidate, self.root_signers)
        result = recovery.deploy_durable(self.candidate, receipt, signature,
                                         health_check=self.healthy, root=self.worker)
        self.assertEqual(result["status"], "ACTIVATED")
        self.assertEqual(gate._current(self.worker), exact["to_release"])
        self.assertIsNone(recovery.read_pending(self.worker))
        with self.assertRaises(ValueError):
            recovery.deploy_durable(self.candidate, receipt, signature,
                                    health_check=self.healthy, root=self.worker)

    def test_receipt_expiring_during_pre_activation_health_cannot_switch(self):
        from datetime import timedelta
        exact, receipt, signature = self.prepare()
        clock = [datetime.now(timezone.utc)]

        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock[0].astimezone(tz) if tz else clock[0].replace(tzinfo=None)

        def health(rid, digest, phase):
            if phase == "pre_activate":
                clock[0] += timedelta(minutes=16)
            return self.healthy(rid, digest, phase)

        with patch.object(gate, "datetime", Clock):
            result = recovery.deploy_durable(self.candidate, receipt, signature,
                                             health_check=health, root=self.worker)
        self.assertEqual(result["status"], "RECOVERED")
        self.assertEqual(gate._current(self.worker), self.old_id)
        self.assertIsNone(recovery.read_pending(self.worker))

    def test_post_activation_failure_restores_signed_previous(self):
        exact, receipt, signature = self.prepare()
        def health(rid, digest, phase):
            return {**self.healthy(rid, digest, phase), "healthy": phase != "post_activate"}
        result = recovery.deploy_durable(self.candidate, receipt, signature,
                                         health_check=health, root=self.worker)
        self.assertEqual(result["status"], "RECOVERED")
        self.assertEqual(gate._current(self.worker), self.old_id)
        self.assertIsNone(recovery.read_pending(self.worker))

    def test_interrupted_pointer_switch_recovery(self):
        exact, receipt, signature = self.prepare()
        old_digest = gate._verified_digest(self.worker / "versions" / self.old_id, self.old_id)
        record = recovery.transition(self.old_id, exact["to_release"], old_digest,
                                     exact["manifest_sha256"])
        recovery.write_pending(self.worker, record)
        shutil.copytree(self.candidate, self.worker / "versions" / exact["to_release"])
        (self.worker / "active").unlink()
        (self.worker / "active").symlink_to("versions/" + exact["to_release"])
        with self.assertRaises(ValueError):
            recovery.require_idle(self.worker)
        result = recovery.recover(root=self.worker, health_check=self.healthy)
        self.assertEqual(result["status"], "RECOVERED")
        self.assertEqual(gate._current(self.worker), self.old_id)

    def test_failed_fixed_tests_and_different_package_cannot_sign(self):
        with self.assertRaises(ValueError):
            self.pretest(ok=False)
        self.assertFalse(self.candidate.exists())
        pre = self.pretest()
        exact = pipeline.build_worker_bundle(
            self.repo, self.old, self.source, self.candidate, self.key, self.signers,
            anchor=self.old_sha, charter_sha256=self.charter, head=self.head)
        with self.assertRaises(ValueError):
            co.bind_evidence(pre, exact, "f"*64, self.policy_digest,
                             now=datetime.now(timezone.utc))

    def test_protected_diff_denied_before_worker_key_use(self):
        (self.repo / "pyproject.toml").write_text("[build-system]\n")
        head = self.commit()
        source = self.root / "protected-source"
        pipeline.materialize_package(self.repo, head, source)
        with self.assertRaises(ValueError):
            pipeline.build_worker_bundle(self.repo, self.old, source, self.candidate,
                self.key, self.signers, anchor=self.old_sha,
                charter_sha256=self.charter, head=head)
        self.assertFalse(self.candidate.exists())

    def test_doc_only_or_unchanged_main_does_not_need_worker_bundle(self):
        self.assertFalse(pipeline.package_changed(self.repo, self.old_sha, self.old_sha))
        self.assertTrue(pipeline.package_changed(self.repo, self.old_sha, self.head))
        (self.repo / "README.md").write_text("review only\n")
        later = self.commit()
        self.assertFalse(pipeline.package_changed(self.repo, self.head, later))

    def test_rotation_advances_baseline_and_preserves_old_signed_release(self):
        exact, receipt, signature = self.prepare()
        result = recovery.deploy_durable(self.candidate, receipt, signature,
                                         health_check=self.healthy, root=self.worker)
        self.assertEqual(result["status"], "ACTIVATED")
        work = self.root / "coord"
        work.mkdir()
        shutil.copytree(self.old, work / "previous")
        shutil.copytree(self.candidate, work / "candidate")
        shutil.copytree(self.source, work / "source")
        ready = work / "ready"
        ready.mkdir()
        shutil.copy2(receipt, ready / "receipt.json")
        shutil.copy2(signature, ready / "receipt.sig")
        (ready / "complete.json").write_bytes(co._json_bytes({
            "schema": "pve-deepaudit-ready-candidate-v1",
            "candidate_commit": self.head, "manifest_sha256": exact["manifest_sha256"],
            "release_id": exact["to_release"]}))
        for name in ("pretest.json", "test-evidence.json"):
            (work / name).write_bytes(b"{}")
        for name in ("worker-outbox", "approval-outbox"):
            (work / name).mkdir(mode=0o700)
            (work / name / "old").write_bytes(b"archived")
        uid, gid = os.geteuid(), os.getegid()
        policy = {"updater_uid": uid, "release_uid": uid, "release_gid": gid,
                  "approval_uid": uid, "approval_gid": gid}
        with patch.object(co, "ROOT", work), patch.object(gate, "WORKER_ROOT", self.worker), \
                patch.object(co.os, "geteuid", return_value=0), \
                patch.object(issuer, "_protected_dir"), \
                patch.object(issuer, "_root_bytes", side_effect=lambda p, cap: p.read_bytes()), \
                patch.object(rotation.os, "chown"), patch.object(co, "_private_outbox"):
            self.assertTrue(rotation.reconcile_success(policy))
            self.assertFalse(rotation.reconcile_success(policy))
        self.assertEqual(verify_bundle(work / "previous", self.signers)["commit"], self.head)
        self.assertEqual(verify_bundle(work / "history" / exact["to_release"] / "previous",
                                       self.signers)["commit"], self.old_sha)
        self.assertFalse((work / "rotation.json").exists())
        self.assertFalse((work / "candidate").exists())
        self.assertEqual(list((work / "worker-outbox").iterdir()), [])


class SupervisorPolicyTests(unittest.TestCase):
    def test_fixed_ipc_request_denies_path_and_wrong_operation(self):
        request = {"kind": "health", "release_id": "v0.5.44-"+"a"*12,
                   "manifest_sha256": "b"*64, "phase": "pre_activate"}
        self.assertEqual(supervisor.validate_request(request, "deploy"), request)
        with self.assertRaises(ValueError):
            supervisor.validate_request(request, "audit")
        with self.assertRaises(ValueError):
            supervisor.validate_request({**request, "path": "/etc/shadow"}, "deploy")

    def test_disabled_or_overlapping_role_policy_denied(self):
        p = {"schema": co.SCHEMA, "enabled": False, "anchor": "a"*40,
             "charter_sha256": "b"*64, "test_policy_sha256": "c"*64}
        for i, name in enumerate(co.ROLES):
            p[name+"_uid"], p[name+"_gid"] = 1000+i, 2000+i
        with self.assertRaises(ValueError):
            co.validate_policy(p)
        p["enabled"] = True
        self.assertEqual(co.validate_policy(p), p)
        p["runtime_uid"] = p["test_uid"]
        with self.assertRaises(ValueError):
            co.validate_policy(p)


if __name__ == "__main__":
    unittest.main()
