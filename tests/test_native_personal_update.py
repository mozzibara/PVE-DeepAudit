"""Offline Personal Local update and trusted-executor contracts; no PVE access."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
import sys
from contextlib import nullcontext

from pve_deepaudit import release_management as rm
from pve_deepaudit import local_audit as local
from test_native_enrollment_gap06_08 import fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops/native"))
import native_enrollment as en
import native_operator as op

COMMIT = "b" * 40
VERIFIED = {"commit": COMMIT, "release_id": "v0.5.52-" + COMMIT[:12],
            "manifest_sha256": "c" * 64}


class NativePersonalUpdateTests(unittest.TestCase):
    def test_personal_plan_is_explicit_bound_and_does_not_need_legacy_registration(self):
        ob = fixture()
        legacy = en.make_plan(ob, allow_limited=True)
        personal = en.make_plan(ob, allow_limited=True, personal_local=True)
        self.assertNotIn("audit_profile", legacy)
        self.assertNotEqual(en.plan_digest(legacy), en.plan_digest(personal))
        self.assertFalse(personal["guest_tls"])
        self.assertFalse(personal["pbs_enabled"])
        self.assertEqual({r["action"] for r in personal["targets"]}, {"PERSONAL_LOCAL_ELIGIBILITY"})
        for change in ("legacy", "bad"):
            bad = dict(personal)
            if change == "legacy":
                bad.pop("audit_profile")
            else:
                bad["audit_profile"] = "legacy"
            with self.assertRaises(ValueError):
                en.plan_digest(bad)
        with self.assertRaises(ValueError):
            en.make_plan(ob, allow_limited=False, personal_local=True)
        with self.assertRaises(ValueError):
            en.make_plan(ob, allow_limited=True, personal_local=True, admin_mode=True,
                         admin_baseline={})

    def test_personal_confirmation_denies_before_release_session(self):
        with patch.object(rm, "_require_root"), patch.object(rm, "native_release_session") as session:
            with self.assertRaises(rm.ReleaseDenied):
                rm.native_personal_exec(COMMIT, "AUDIT:" + COMMIT)
            session.assert_not_called()

    def test_control_mismatch_denies_before_child(self):
        with patch.object(rm, "_require_root"), \
             patch.object(rm, "native_release_session", return_value=nullcontext(VERIFIED)), \
             patch.object(rm, "_verify_control_origin"), \
             patch.object(rm, "verify_bundle", return_value={**VERIFIED, "manifest_sha256": "d"*64}), \
             patch.object(rm.subprocess, "run") as run:
            with self.assertRaises(rm.ReleaseDenied):
                rm.native_personal_exec(COMMIT, "PERSONAL:" + COMMIT)
            run.assert_not_called()

    def test_exact_active_entrypoint_once_and_child_codes(self):
        for code in (0, 1, 2, 3, 4, 130, -9):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                expected = code if code >= 0 else 3
                with patch.object(rm, "_require_root"), \
                     patch.object(rm, "native_release_session", return_value=nullcontext(VERIFIED)), \
                     patch.object(rm, "_verify_control_origin"), \
                     patch.object(rm, "verify_bundle", return_value=VERIFIED), \
                     patch.object(rm, "native_services_inactive", return_value=True), \
                     patch.object(rm, "native_audit_root", return_value=root), \
                     patch.object(rm.subprocess, "run", return_value=Mock(returncode=code, stdout=b"{}")) as run, \
                     patch.object(rm, "_personal_verified_result", return_value={"exit_code": expected}) as replay:
                    result = rm.native_personal_exec(COMMIT, "PERSONAL:" + COMMIT)
                self.assertEqual(result["exit_code"], expected)
                run.assert_called_once()
                argv = run.call_args.args[0]
                self.assertEqual(argv[:5], ["/usr/bin/python3", "-I", "-B",
                    str(rm.BASE / "releases" / VERIFIED["release_id"] / "entrypoint.py"), "personal-audit"])
                self.assertEqual(argv[5::2], ["--output", "--report-output"])
                self.assertEqual(len(list(root.iterdir())), 1)
                self.assertEqual(replay.call_count, int(code in (0, 1)))

    def test_host_only_partial_replay_and_no_raw_path_export(self):
        raw, report = Path("/private/raw"), Path("/private/report")
        outcome = {"audit_status": "PARTIAL", "exit_code": 1, "coverage_reasons": ["GUEST_STAGE_PARTIAL"]}
        payload = {"host_run": str(raw/"host"), "guest_run": None, "state": "HOST_INVENTORY_UNAVAILABLE",
            **outcome, "profile": "personal-local-v2", "private_report": str(report/"result"),
            "safe_bundle": None, "safe_export_state": "NOT_REQUESTED", "full_inventory_verified": False,
            "default_profile_promoted": True, "step10_acceptance": "EXTERNAL_REGISTER"}
        host = {"schema": local.SCHEMA_V2, "integrity_verified": True, "source_matches_current": True,
                "execution_mode": "LOCAL_HOST", "outcomes": [("kernel", "SUCCESS")]}
        with patch.object(local, "verify_local", return_value=host), \
             patch.object(local, "verify_local_report", return_value={"projection_verified": True,
                 "raw_integrity_verified": True, "personal_outcome": outcome}):
            result = rm._personal_verified_result(VERIFIED, 1, json.dumps(payload).encode(), raw, report)
            self.assertIsNone(result["verification"]["guest_origin"])
            self.assertNotIn("/private", json.dumps(result))
            for key, value in (("host_run", "/other/run"), ("exit_code", 0), ("safe_bundle", "/secret"),
                               ("full_inventory_verified", True)):
                with self.subTest(key=key), self.assertRaises(rm.ReleaseDenied):
                    rm._personal_verified_result(VERIFIED, 1,
                        json.dumps({**payload, key: value}).encode(), raw, report)

    def test_operator_calls_personal_not_legacy(self):
        result = rm._personal_result(VERIFIED, 3)
        with patch.object(rm, "native_services_inactive", return_value=True), \
             patch.object(op.subprocess, "run", return_value=Mock(returncode=3, stdout=json.dumps(result).encode())) as run:
            self.assertEqual(op.accept_personal(rm, COMMIT), result)
        self.assertIn("native-personal-exec", run.call_args.args[0])
        self.assertNotIn("native-exec", run.call_args.args[0])

