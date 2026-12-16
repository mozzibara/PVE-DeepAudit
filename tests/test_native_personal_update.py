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

    def test_i44_deep_review_binds_source_and_preserves_v2_admission(self):
        # Signature verifier is mocked here; a real disposable OpenSSH
        # signature test lives in test_release_management_v0540.
        import hashlib
        root=Path(__file__).resolve().parents[1]
        entries=[]
        for name,path in sorted(rm._files(root,bundle=False,skip_cache=True).items()):
            payload=path.read_bytes()
            entries.append({"path":name,"size":len(payload),"sha256":hashlib.sha256(payload).hexdigest()})
        manifest={"files":entries}
        data=json.dumps(manifest,sort_keys=True).encode()
        digest=hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            bundle=Path(directory)
            (bundle/"manifest.json").write_bytes(data)
            verified={**VERIFIED,"manifest_sha256":digest}
            with patch.object(rm,"verify_bundle",return_value=verified) as verify, patch.object(rm,"_manifest",return_value=manifest):
                review=rm.review_deep_profile(bundle,bundle/"signers",expected_commit=COMMIT,expected_manifest_sha256=digest)
                self.assertEqual(verify.call_count,2)
                self.assertEqual(review["budget"]["session_seconds"],86400)
                self.assertEqual(review["budget"]["collection_seconds"],82800)
                self.assertFalse(review["execution_authorized"])
                self.assertFalse(review["installation_authorized"])
                self.assertFalse(review["actual_options_verified"])
                with self.assertRaises(rm.ReleaseDenied):
                    rm.review_deep_profile(bundle,bundle/"signers",expected_commit="d"*40,expected_manifest_sha256=digest)
                entries[0]["sha256"]="0"*64
                with self.assertRaises(rm.ReleaseDenied):
                    rm.review_deep_profile(bundle,bundle/"signers",expected_commit=COMMIT,expected_manifest_sha256=digest)
        with self.assertRaises(ValueError):
            en.plan_digest({**en.make_plan(fixture(),allow_limited=True,personal_local=True),"audit_profile":rm.DEEP_PROFILE})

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
                self.assertEqual(run.call_args.kwargs["timeout"], rm.PERSONAL_CHILD_TIMEOUT)
                self.assertEqual(local._DERIVED_DEADLINE.get(), float("inf"))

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
                 "raw_integrity_verified": True, "personal_outcome": outcome,
                 "personal_coverage": {"host": {}, "guest": None}}):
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
        self.assertEqual(run.call_args.kwargs["timeout"], rm.PERSONAL_OPERATOR_TIMEOUT)
        self.assertGreater(rm.PERSONAL_OPERATOR_TIMEOUT, rm.PERSONAL_CHILD_TIMEOUT + rm.PERSONAL_REPLAY_TIMEOUT)

    def test_deep_update_record_version_and_one_shot_reservation(self):
        from pve_deepaudit import mvp02_admission as deep
        ob = fixture()
        old = en.make_plan(ob,allow_limited=True,personal_local=True)
        plan = en.make_plan(ob,allow_limited=True,deep_local=True)
        digest = en.plan_digest(plan)
        self.assertEqual(plan["schema"],en.DEEP_PLAN)
        self.assertEqual(plan["audit_profile"],rm.DEEP_PROFILE)
        self.assertNotEqual(en.plan_digest(old),digest)
        with self.assertRaises(ValueError):
            en.plan_digest({**plan,"schema":en.PLAN})
        with self.assertRaises(ValueError):
            en.make_plan(ob,allow_limited=True,deep_local=True,personal_local=True)
        approval = {"commit":COMMIT,"plan_sha256":digest,"control_manifest_sha256":"d"*64,
                    "release_manifest_sha256":"e"*64}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            confirm = "UPDATE_AND_AUDIT:"+ob["installed"]["commit"]+":"+COMMIT+":"+digest
            record = en.attempt_record(plan,"f"*64,approval=approval)
            self.assertEqual(record["schema"],deep.UPDATE_ATTEMPT)
            marker = en.reserve_attempt(root,plan,"f"*64,confirm,approval=approval)
            self.assertEqual(marker.read_bytes(),deep._canonical(record))
            with self.assertRaises((OSError,ValueError)):
                en.reserve_attempt(root,plan,"f"*64,confirm,approval=approval)
            with self.assertRaises(ValueError):
                en.consume_audit(root,plan,"f"*64)
            with self.assertRaises(ValueError):
                en.consume_audit(root,old,"f"*64)
            self.assertFalse(marker.with_suffix(".audit-consumed").exists())

    def test_deep_operator_checks_reservation_and_receipt_without_retry(self):
        from pve_deepaudit import mvp02_admission as deep
        start = (123,"12345678-1234-1234-1234-123456789abc")
        plan = en.make_plan(fixture(),allow_limited=True,deep_local=True)
        approval = {**VERIFIED,"plan_sha256":en.plan_digest(plan),"control_manifest_sha256":"d"*64,
                    "release_manifest_sha256":VERIFIED["manifest_sha256"]}
        attempt = en.attempt_record(plan,"f"*64,approval=approval)
        doc = {"schema":deep.PLAN_SCHEMA,"profile":rm.DEEP_PROFILE,"update":attempt,"commit":COMMIT,
               "release_id":approval["release_id"],"manifest_sha256":approval["release_manifest_sha256"],
               "control_manifest_sha256":approval["control_manifest_sha256"],"registry_sha256":"c"*64,
               "options":{"usb_smart":True,"mounted_backup_metadata":True,"safe_export":False}}
        data = deep._canonical(doc)
        digest = deep._sha(data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root/("integration-update-"+COMMIT+".reserved")
            marker.write_bytes(deep._canonical(attempt))
            signature = root/"signature"
            signature.write_bytes(b"fixture")
            path = root/"plan"
            path.write_bytes(data)
            receipt = {"schema":"pve-deepaudit-native-deep-receipt-v1","profile":rm.DEEP_PROFILE,
                       "session":"run-"+"1"*32,"admission_sha256":"2"*64,"plan_sha256":digest,
                       "commit":COMMIT,"manifest_sha256":approval["release_manifest_sha256"],"registry_sha256":"c"*64,
                       "actual_options":doc["options"],"actual_options_verified":True,"actual_pve":True,
                       "observation_scope":"recorded-native-discovery-not-live-replay","full_inventory_verified":False,
                       "audit_status":"PARTIAL","exit_code":1,"report_sha256":"3"*64,"integrity_verified":True}
            receipt["replay"] = {"state":"REPLAY_VERIFIED","integrity_verified":True,"result_sha256":deep._sha(deep._canonical(receipt))}
            def child(argv,original):
                self.assertEqual(original,start)
                self.assertIn("native-deep-exec",argv)
                self.assertEqual(argv[-4:],["--update-start-boottime-ns","123","--update-boot",start[1]])
                marker.with_suffix(".audit-consumed").write_bytes(deep._canonical(attempt))
                return 1,deep._canonical(receipt)
            with patch.object(rm,"native_services_inactive",return_value=True), \
                 patch.object(op,"_deep_remaining",return_value=5000), \
                 patch.object(deep,"_private_approval_input",side_effect=lambda p,n:Path(p).read_bytes()), \
                 patch.object(op,"_deep_child",side_effect=child) as execute:
                with self.assertRaises(ValueError):
                    op.accept_deep(rm,COMMIT,attempt,approval,path,signature,"0"*64,start,root)
                execute.assert_not_called()
                result = op.accept_deep(rm,COMMIT,attempt,approval,path,signature,digest,start,root)
                self.assertEqual(result["exit_code"],1)
                self.assertTrue(result["integrity_verified"])
                self.assertTrue(result["update"]["attempt_consumed"])
                with self.assertRaises(ValueError):
                    op.accept_deep(rm,COMMIT,attempt,approval,path,signature,digest,start,root)
                execute.assert_called_once()
            # No verified receipt for an interrupted or unverified child.
            marker.with_suffix(".audit-consumed").unlink()
            with patch.object(rm,"native_services_inactive",return_value=True), \
                 patch.object(op,"_deep_remaining",return_value=5000), \
                 patch.object(deep,"_private_approval_input",side_effect=lambda p,n:Path(p).read_bytes()), \
                 patch.object(op,"_deep_child",side_effect=KeyboardInterrupt) as execute:
                result = op.accept_deep(rm,COMMIT,attempt,approval,path,signature,digest,start,root)
                self.assertEqual(result["exit_code"],130)
                self.assertFalse(result["integrity_verified"])
                self.assertTrue(result["update"]["operator_reconciliation_required"])
                execute.assert_called_once()

    @unittest.skipUnless(sys.platform == "linux", "Linux boot clock and subprocess pipe required")
    def test_deep_operator_bounded_child_pipe(self):
        start = op.deep_clock()
        code,data = op._deep_child([sys.executable,"-I","-c","print('disposable')"],start)
        self.assertEqual((code,data),(0,b"disposable\n"))
        with self.assertRaises(ValueError):
            op._deep_child([sys.executable,"-I","-c","print('x'*9000)"],start)
        with patch.object(op,"deep_clock",return_value=(start[0]+82801*10**9,start[1])), \
             patch.object(op.subprocess,"Popen") as spawn:
            with self.assertRaises(ValueError):
                op._deep_child([sys.executable],start)
            spawn.assert_not_called()

    def test_minimum_domain_counts_do_not_export_identifiers(self):
        host = {"operations": [{"operation": "cpu", "collection_state": "SUCCESS",
                 "normalization_state": "OBSERVED"}], "host_inventory_detail": {"personal_host": {
                 "device_inventory_qualified": True, "observations": {"personal": {"device_health": [
                 {"reported_name": "PRIVATE_SENTINEL", "observation": {"state": "STANDBY_REPORTED"}}]}}}}}
        guest = {"guests": [{"vmid": 919191, "type": "qemu", "state": "GUEST_STOPPED", "operations": {}},
                            {"vmid": 929292, "type": "lxc", "state": "PARTIAL", "operations": {"pbs-tasks": "OBSERVED",
                             "packages": "PRIVATE_SENTINEL"}}]}
        result = local._personal_coverage_summary(host, guest)
        self.assertEqual(result["host"]["hardware"]["OBSERVED"], 1)
        self.assertEqual(result["host"]["internal_storage_health"], {"STANDBY_REPORTED": 1})
        self.assertEqual(result["guest"]["qga"], {"GUEST_STOPPED": 4})
        self.assertEqual(result["guest"]["local_pbs"]["OBSERVED"], 1)
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(result))
        self.assertNotIn("919191", json.dumps(result))
        self.assertIsNone(local._personal_coverage_summary(host, None)["guest"])


