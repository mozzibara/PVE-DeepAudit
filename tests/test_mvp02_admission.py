"""Disposable v3 signed plan and admission boundary tests; no live PVE."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import asdict
from unittest.mock import patch

from pve_deepaudit import mvp02_admission as a, release_management as rm, mvp02_execution as ex
from pve_deepaudit.mvp02_scheduler import SessionDeadline


class DeepAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.signature = self.folder / "signature"
        self.signers = self.folder / "signers"
        self.signature.write_bytes(b"fixture")
        self.signers.write_bytes(b"fixture")
        self.review = {"schema": "pve-deepaudit-deep-profile-review-v1", "profile": rm.DEEP_PROFILE,
                       "commit": "a" * 40, "release_id": "v0.5.53-" + "a" * 12,
                       "manifest_sha256": "b" * 64, "registry_sha256": "c" * 64,
                       "requested_options": {"usb_smart": True, "mounted_backup_metadata": True, "safe_export": False},
                       "budget": {"session_seconds": 86400, "collection_seconds": 82800, "finalization_seconds": 3600,
                                  "policy": asdict(ex.Policy()), "cgroup": dict(ex.LIMITS)}, "signature_valid": True, "review_only": True,
                       "installation_authorized": False, "execution_authorized": False,
                       "actual_options_verified": False, "actual_pve": False}
        self.review["review_sha256"] = a._sha(a._canonical(self.review))
        self.binding = {"review": self.review, "control_commit": "d" * 40,
                        "control_manifest_sha256": "e" * 64, "target_sha256": "f" * 64}
        self.raw = a.make_plan(**self.binding, approval_id="1" * 32, issued_at=100, expires_at=200)

    def verify(self, data=None, now=150, **changes):
        return a.verify_plan(self.raw if data is None else data, self.signature, self.signers,
                             **{**self.binding, **changes}, now=now)

    def test_exact_signature_binding_and_manifest(self):
        with patch.object(rm, "_command") as command:
            verified = self.verify()
            self.assertIn(a.NAMESPACE, command.call_args.args[0])
            self.assertEqual(command.call_args.kwargs["data"], self.raw)
        deadline = SessionDeadline(clock_ns=lambda: 10)
        m = a.start_manifest(verified, session="run-" + "2" * 32,
                             boot="12345678-1234-1234-1234-123456789abc", deadline=deadline)
        self.assertEqual(m["deadline_boottime_ns"], 86400 * 10**9 + 10)
        self.assertEqual(m["collection_cutoff_boottime_ns"], 82800 * 10**9 + 10)
        self.assertFalse(m["actual_pve"])
        self.assertIsNone(m["actual_options"])
        self.assertNotEqual(m["schema"], a.PLAN_SCHEMA)

    def test_tampered_or_expired_plan_never_reaches_signature(self):
        with patch.object(rm, "_command") as command:
            for field, value in (("schema", "old"), ("profile", "personal-local-v2"), ("commit", "0" * 40),
                                 ("manifest_sha256", "0" * 64), ("registry_sha256", "0" * 64),
                                 ("options", {"usb_smart": False}), ("budget", {"session_seconds": 86401}),
                                 ("target_sha256", "0" * 64), ("control_commit", "0" * 40),
                                 ("scope", "other"), ("approval_id", "invalid"), ("issued_at", True)):
                with self.subTest(field=field), self.assertRaises(rm.ReleaseDenied):
                    self.verify(a._canonical({**json.loads(self.raw), field: value}))
            for now in (99, 200, 201):
                with self.assertRaises(rm.ReleaseDenied):
                    self.verify(now=now)
            with self.assertRaises(rm.ReleaseDenied):
                self.verify(self.raw.replace(b'"scope":', b'"scope":"bad","scope":'))
            command.assert_not_called()

    def test_failed_signature_and_fixture_manifest_rejected(self):
        with patch.object(rm, "_command", side_effect=rm.ReleaseDenied("bad signature")):
            with self.assertRaises(rm.ReleaseDenied):
                self.verify()
        with patch.object(rm, "_command"):
            verified = self.verify()
        verified["plan"]["schema"] = "fixture"
        with self.assertRaises(rm.ReleaseDenied):
            a.start_manifest(verified, session="run-" + "2" * 32,
                             boot="12345678-1234-1234-1234-123456789abc", deadline=SessionDeadline(clock_ns=lambda: 0))

    def test_lock_and_durable_consume_before_yield_no_refund(self):
        ledger = self.folder / "ledger"
        ledger.mkdir(mode=0o700)
        events = []
        release = {"commit": "a" * 40, "release_id": self.review["release_id"], "manifest_sha256": "b" * 64}

        @contextmanager
        def locked(commit):
            self.assertEqual(commit, release["commit"])
            events.append("locked")
            try:
                yield release
            finally:
                events.append("unlocked")

        with patch.object(rm, "_require_root"), patch.object(rm, "_verify_control_origin"), \
             patch.object(rm, "native_release_session", side_effect=locked), \
             patch.object(rm, "_control_anchor", return_value=(self.signers, "d" * 40)), \
             patch.object(rm, "verify_bundle", return_value={"commit": "d" * 40, "manifest_sha256": "e" * 64}), \
             patch.object(rm, "review_deep_profile", return_value=self.review), \
             patch.object(rm, "native_services_inactive", return_value=True), patch.object(rm, "_protected_parent"), \
             patch.object(rm, "NATIVE_SESSION_LEDGER", ledger), patch.object(rm, "_command"), \
             patch.object(a.time, "time", return_value=150), \
             patch.object(a.ex, "_boot_id", return_value="12345678-1234-1234-1234-123456789abc"):
            # Only the fixture's signature metadata is mocked; the O_EXCL/fsync claim is real.
            from types import SimpleNamespace
            original = Path.lstat
            def metadata(path):
                return SimpleNamespace(st_mode=0o100600, st_uid=0, st_gid=0, st_nlink=1) if path == self.signature else original(path)
            with patch.object(Path, "lstat", metadata):
                with self.assertRaisesRegex(RuntimeError, "interrupted"):
                    with a._native_admission(release["commit"], self.raw, self.signature,
                                             target_sha256="f" * 64, session="run-" + "2" * 32) as (manifest, _):
                        self.assertEqual(events, ["locked"])
                        self.assertEqual(len(list(ledger.glob("*.used"))), 1)
                        self.assertEqual(manifest["state"], "ADMITTED_NOT_STARTED")
                        raise RuntimeError("interrupted")
                with self.assertRaises(rm.ReleaseDenied):
                    with a._native_admission(release["commit"], self.raw, self.signature,
                                             target_sha256="f" * 64, session="run-" + "3" * 32):
                        self.fail("consumed plan yielded twice")
        self.assertEqual(events, ["locked", "unlocked", "locked", "unlocked"])

    def test_concurrent_claim_only_one_winner(self):
        from concurrent.futures import ThreadPoolExecutor
        ledger = self.folder / "race"
        ledger.mkdir(mode=0o700)
        def claim(_):
            try:
                rm._claim_native_session(ledger, "1" * 32, receipt=b"v3 fixture")
                return True
            except rm.ReleaseDenied:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(claim, range(2))), [False, True])
        self.assertEqual(len(list(ledger.glob("*.used"))), 1)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH signing tool required")
    def test_real_disposable_signature_and_namespace(self):
        key = self.folder / "test-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        self.signers.write_text(rm.SIGNER_IDENTITY + " " + key.with_suffix(".pub").read_text())
        for namespace in (a.NAMESPACE, rm.NAMESPACE):
            self.signature.write_bytes(subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace],
                                                      input=self.raw, capture_output=True, check=True).stdout)
            if namespace == a.NAMESPACE:
                self.assertEqual(self.verify()["plan_sha256"], a._sha(self.raw))
            else:
                with self.assertRaises(rm.ReleaseDenied):
                    self.verify()
