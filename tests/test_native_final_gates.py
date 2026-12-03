"""RED/GREEN pre-install closure; no real PVE or signing keys."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from pve_deepaudit import cli, release_management as rm
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.verify import verify_run

ROOT = Path(__file__).resolve().parents[1]

class FinalNativeGates(unittest.TestCase):
    def test_targeted_backup_is_not_a_full_scan_and_has_distinct_integrity(self):
        calls=[]
        def inert(self, category, name, args):
            calls.append(name)
            return self.store.record(category, name, ["synthetic"], "unavailable", "", "", None, 0, 100)
        with tempfile.TemporaryDirectory() as tmp, patch.object(SafeRunner,"run",inert), contextlib.redirect_stdout(io.StringIO()):
            run_id="native-"+"a"*32
            self.assertEqual(cli.main(["native-family-scan","--family","backup","--output",tmp,"--native-run-id",run_id]),0)
            run=Path(tmp)/run_id
            self.assertTrue(verify_run(run, require_family="backup")["ok"])
            self.assertFalse(verify_run(run, require_native=True)["ok"])
            self.assertFalse(verify_run(run, require_family="network")["ok"])
            self.assertEqual(set(calls),{"backup-jobs","backup-policy-not-backed-up"})
            self.assertFalse((run/"technical").exists())
            report=json.loads((run/"report.json").read_text())
            self.assertEqual(set(report["coverage"]),{"autonomous-readonly","autonomous-backup"})
            from pve_deepaudit.ai_audit_tools import _verified_report, _bundle
            body,raw,verdict=_verified_report(run,require_family="backup")
            self.assertIsNone(_bundle(body,raw,verdict)["overview"]["guest_count"])
            (run/"report.md").write_text("tampered")
            self.assertFalse(verify_run(run,require_family="backup")["ok"])

    def test_cancel_only_owned_child_and_never_launch_when_already_closed(self):
        import subprocess
        from unittest.mock import MagicMock
        with patch.object(rm.subprocess, "Popen") as start:
            with self.assertRaises(rm.ReleaseDenied):
                rm._run_native_child(["fixture"],10,lambda:True)
            start.assert_not_called()
            child=MagicMock()
            child.poll.return_value=None
            child.wait.side_effect=[subprocess.TimeoutExpired("fixture",0.25),0]
            start.return_value=child
            state=iter([False,False,True])
            with self.assertRaises(rm.ReleaseDenied):
                rm._run_native_child(["fixture"],10,lambda:next(state))
            child.kill.assert_called_once_with()
            self.assertFalse(start.call_args.kwargs["shell"])

    def test_all_registered_families_are_separate_portable_scopes(self):
        from pve_deepaudit.autonomous_runtime import ACTIONS
        def inert(self, category, name, args):
            return self.store.record(category,name,["synthetic"],"unavailable","","",None,0,100)
        with tempfile.TemporaryDirectory() as tmp,patch.object(SafeRunner,"run",inert):
            for index,family in enumerate(ACTIONS):
                with self.subTest(family=family):
                    run_id="native-"+format(index,"032x")
                    self.assertEqual(cli.main(["native-family-scan","--family",family,
                                              "--output",tmp,"--native-run-id",run_id]),0)
                    self.assertTrue(verify_run(Path(tmp)/run_id,require_family=family)["ok"])
                    self.assertFalse(verify_run(Path(tmp)/run_id,require_native=True)["ok"])

    def test_native_pbs_v2_operator_metadata_scope(self):
        from pve_deepaudit import autonomous_runtime as ar
        policy = {"schema": "pve-deepaudit-native-pbs-v2",
                  "url": "https://pbs.example:8007",
                  "snapshot_targets": ["fixture-store/fixture-ns"],
                  "namespace_children": True}
        with patch.object(ar.os, "geteuid", return_value=0), patch(
                "pve_deepaudit.predeploy_integration._protected_transport_dir"), patch(
                "pve_deepaudit.predeploy_integration._private_transport_file",
                side_effect=[json.dumps(policy).encode(), b"fixture", b"fixture"]), patch(
                "pve_deepaudit.pbs_readonly._token", return_value="not-returned"):
            config = ar.load_native_pbs_config()
        self.assertEqual(config["snapshot_targets"], ("fixture-store/fixture-ns",))
        self.assertIs(config["namespace_children"], True)

    def test_native_pbs_v2_rejects_unapproved_metadata_scope(self):
        from pve_deepaudit import autonomous_runtime as ar
        base = {"schema": "pve-deepaudit-native-pbs-v2", "url": "https://pbs.example:8007"}
        for targets, children in (
                ([], False), (["store/../bad"], False), (["store"] * 2, False),
                (["store"], True), (["store/ns"], 1),
                (["store/" + "/".join(["a" * 64] * 4)], False),
                (["store-" + str(i) for i in range(9)], False)):
            policy = {**base, "snapshot_targets": targets, "namespace_children": children}
            with self.subTest(targets=targets, children=children), patch.object(
                    ar.os, "geteuid", return_value=0), patch(
                    "pve_deepaudit.predeploy_integration._protected_transport_dir"), patch(
                    "pve_deepaudit.predeploy_integration._private_transport_file",
                    return_value=json.dumps(policy).encode()), patch(
                    "pve_deepaudit.pbs_readonly._token") as token:
                with self.assertRaises(ValueError):
                    ar.load_native_pbs_config()
                token.assert_not_called()

    def test_native_pbs_full_and_scoped_use_same_fixed_metadata_scope(self):
        import argparse
        from unittest.mock import MagicMock
        from pve_deepaudit import autonomous_runtime as ar
        config = {"url": "https://pbs.example:8007", "token_file": "/unused/token",
                  "ca_file": "/unused/ca.crt", "snapshot_targets": ("store/ns",),
                  "namespace_children": True}
        args = argparse.Namespace(native_pbs=True, native_run_id="native-" + "a" * 32,
                                  pbs_url=None, pbs_token_file=None, pbs_ca_file=None,
                                  technical_report=True, output="/unused")
        with patch.object(ar, "load_native_pbs_config", return_value=config), patch.object(
                cli, "EvidenceStore", side_effect=RuntimeError("stop before audit")):
            with self.assertRaisesRegex(RuntimeError, "stop before audit"):
                cli.scan(args)
        self.assertEqual(args.pbs_snapshot_target, config["snapshot_targets"])
        self.assertIs(args.pbs_namespace_children, True)
        session = MagicMock()
        session.pbs_config = config
        session.store.manifest.return_value = []
        with patch("pve_deepaudit.pbs_readonly.collect_pbs_readonly",
                   return_value=({"status": "complete"}, [])) as collect:
            ar._Session._pbs(session)
        self.assertEqual(collect.call_args.kwargs["snapshot_targets"], args.pbs_snapshot_target)
        self.assertIs(collect.call_args.kwargs["namespace_children"], True)

    def test_native_pbs_rejects_caller_scope_overrides(self):
        import argparse
        from pve_deepaudit import autonomous_runtime as ar
        for name, value in (("pbs_snapshot_target", ["other"]),
                            ("pbs_namespace_children", True),
                            ("pbs_inventory", True), ("pbs_job_config", True)):
            args = argparse.Namespace(native_pbs=True, native_run_id="native-" + "a" * 32,
                                      pbs_url=None, pbs_token_file=None, pbs_ca_file=None,
                                      **{name: value})
            with self.subTest(name=name), patch.object(ar, "load_native_pbs_config") as load:
                with self.assertRaises(ValueError):
                    cli.scan(args)
                load.assert_not_called()

    def test_native_pbs_policy_fixed_paths_and_no_credential_return(self):
        from pve_deepaudit import autonomous_runtime as ar
        from unittest.mock import patch
        with patch.object(ar.os,"geteuid",return_value=0), patch(
                "pve_deepaudit.predeploy_integration._protected_transport_dir"), patch(
                "pve_deepaudit.predeploy_integration._private_transport_file",
                side_effect=[b'{"schema":"pve-deepaudit-native-pbs-v1","url":"https://192.168.1.2:8007"}',b"fixture",b"fixture"]), patch(
                "pve_deepaudit.pbs_readonly._token",return_value="not-returned"):
            self.assertEqual(ar.load_native_pbs_config(),{
                "url":"https://192.168.1.2:8007",
                "token_file":"/etc/pve-deepaudit/pbs-readonly/token",
                "ca_file":"/etc/pve-deepaudit/pbs-readonly/ca.crt"})

    def test_native_pbs_rejects_extra_endpoint_fields_and_non_https(self):
        from pve_deepaudit import autonomous_runtime as ar
        for raw in (b'{"schema":"pve-deepaudit-native-pbs-v1","url":"http://192.168.1.2"}',
                    b'{"schema":"pve-deepaudit-native-pbs-v1","url":"https://192.168.1.2","token_file":"/tmp/untrusted"}',
                    b'{"schema":"pve-deepaudit-native-pbs-v1","url":"https://192.168.1.2","url":"https://other"}'):
            with patch.object(ar.os,"geteuid",return_value=0),patch(
                    "pve_deepaudit.predeploy_integration._protected_transport_dir"),patch(
                    "pve_deepaudit.predeploy_integration._private_transport_file",return_value=raw),patch(
                    "pve_deepaudit.pbs_readonly._token") as token:
                with self.assertRaises(ValueError):
                    ar.load_native_pbs_config()
                token.assert_not_called()

    def test_targeted_guest_receipt_is_bound_not_full_report(self):
        from pve_deepaudit.autonomous_runtime import run_native_family
        def inert(self, category, name, args):
            return self.store.record(category,name,["synthetic"],"unavailable","","",None,0,100)
        with tempfile.TemporaryDirectory() as tmp,patch.object(SafeRunner,"run",inert),patch(
                "pve_deepaudit.predeploy_integration.collect_guest_tls_batch",return_value=([],{},{})):
            run=run_native_family(Path(tmp),"guests","native-"+"b"*32,guest_tls=True)
            verdict=verify_run(run,require_family="guests",require_guest_tls=True)
            self.assertTrue(verdict["ok"],verdict["problems"])
            self.assertFalse(verify_run(run,require_native=True)["ok"])
            (run/"metadata/guest-import.json").write_text("{}")
            self.assertFalse(verify_run(run,require_family="guests")["ok"])

    def test_control_transition_denies_unapproved_before_filesystem(self):
        with patch.object(rm,"_require_root"),patch.object(rm,"_control_anchor",return_value=(Path("/unused"),"b"*40)),patch.object(rm,"_operator_lock") as lock:
            with self.assertRaises(rm.ReleaseDenied):
                rm.native_control_transition("replace","a"*40,"c"*40,"wrong")
            lock.assert_not_called()

    def test_kit_has_no_worker_path_and_uses_closed_path_allowlist(self):
        path=ROOT/"ops/native/native_kit.py"
        spec=importlib.util.spec_from_file_location("native_kit",path)
        kit=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kit)
        self.assertTrue(kit.allowed_path("src/pve_deepaudit/cli.py"))
        self.assertFalse(kit.allowed_path("ops/worker/prepare_kit.py"))
        self.assertFalse(kit.allowed_path("src/pve_deepaudit/../secret"))
        self.assertFalse(kit.allowed_path("src/pve_deepaudit/token.key"))

if __name__=="__main__":
    unittest.main()
