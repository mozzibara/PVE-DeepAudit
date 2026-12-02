"""Native integration RED/GREEN: only inert fixtures and disposable files."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from pve_deepaudit import cli
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.verify import verify_run
from pve_deepaudit.ai_audit_tools import export_safe_bundle
from pve_deepaudit.predeploy_integration import load_guest_intake
from pve_deepaudit.native_protocol import NativeSession, ProtocolDenied, run_controller, SCHEMA
from pve_deepaudit.release_management import ReleaseDenied, native_release_session
from test_predeploy_p0_5_6 import signed_payload, KEY_Q, NONCE_Q


class NativeContractTests(unittest.TestCase):
    def test_technical_integrity_detects_tampering_and_refuses_export(self):
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["scan", "--output", tmp, "--technical-report"]), 0)
            run = next(root.iterdir())
            self.assertTrue(verify_run(run)["ok"])
            report = json.loads((run / "report.json").read_text())
            self.assertEqual(len(report["coverage"]["guest-inventory"]["source_sha256"]), 64)
            (run / "technical/host.md").write_text("tampered")
            self.assertFalse(verify_run(run)["ok"])
            dest = root / "export"
            dest.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                export_safe_bundle(run, dest)

    def test_guest_intake_is_owner_only_and_one_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "qemu-101.key"
            key.write_bytes(KEY_Q)
            key.chmod(0o600)
            env = root / "qemu-101.json"
            env.write_bytes(signed_payload("qemu", "101"))
            env.chmod(0o600)
            profile = root / "intake.json"
            profile.write_text(json.dumps({"schema":"pve-deepaudit-native-guest-intake-v1",
                "guests":[{"type":"qemu","vmid":"101","nonce":NONCE_Q}]}))
            profile.chmod(0o600)
            payloads, keys, challenges = load_guest_intake(profile)
            self.assertEqual(payloads, [env.read_bytes()])
            self.assertEqual(keys, {("qemu","101"): KEY_Q})
            self.assertEqual(challenges, {("qemu","101"): NONCE_Q})
            with self.assertRaises((OSError, ValueError)):
                load_guest_intake(profile)

    def test_controller_runs_bounded_requests_and_stops_for_new_root_code(self):
        calls, runs, development = [], {}, []
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        with tempfile.TemporaryDirectory() as tmp:
            def collect(family):
                calls.append(family)
                output = Path(tmp) / str(len(calls))
                with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(["scan", "--output", str(output), "--technical-report"]), 0)
                run = next(output.iterdir())
                digest = hashlib.sha256((run / "report.json").read_bytes()).hexdigest()
                runs[digest] = run
                return digest
            def decide(state):
                safe = state["safe_result"]
                self.assertTrue(safe["source_integrity"]["verified"])
                self.assertNotIn(tmp, json.dumps(safe))
                self.assertTrue(any(r["area"] == "guest-inventory" for r in safe["coverage"]))
                return "backup" if state["rounds"] == 0 else "source-defect"
            def develop(state):
                development.append(state["report_sha256"])
                return {"status": "MERGED_CI_VERIFIED", "commit": "c"*40}
            session = NativeSession("a"*40, collect, runs.__getitem__)
            result = run_controller(lambda req: json.loads(session.handle_json(json.dumps(req).encode())),
                                    "a"*40, decide, develop=develop)
            self.assertEqual(calls, [None, "backup"])
            self.assertEqual(development, [result["report_sha256"]])
            self.assertEqual(result["status"], "WAITING_OPERATOR_RELEASE_APPROVAL")
            self.assertEqual(result["candidate_commit"], "c"*40)
            self.assertFalse(result["automatic_deployment_enabled"])
            self.assertTrue(session.stopped)

    def test_protocol_denies_unknown_extra_and_stale_requests(self):
        s = NativeSession("a"*40, lambda family:"b"*64, lambda digest:digest)
        cap = s.handle({"schema":SCHEMA,"operation":"CAPABILITIES","request_id":"00000001"})
        sid = cap["session_id"]
        with self.assertRaises(ProtocolDenied):
            s.handle_json(b\'{"schema":"pve-deepaudit-native-request-v1","operation":"CAPABILITIES","request_id":"00000008","request_id":"00000009"}\')
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"CAPABILITIES","request_id":"00000001"})
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"REQUEST_SCAN","request_id":"00000002",
                      "session_id":sid,"command":"id","expected_commit":"a"*40})
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"REQUEST_SCAN","request_id":"00000003",
                      "session_id":sid,"expected_commit":"c"*40})
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"REQUEST_FAMILY","request_id":"00000004",
                      "session_id":sid,"family":"backup","expected_report_sha256":"b"*64})

    def test_native_release_session_requires_exact_verified_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with (patch("pve_deepaudit.release_management._require_root"),
                  patch("pve_deepaudit.release_management._root_tree"),
                  patch("pve_deepaudit.release_management._trusted_lock",return_value=True),
                  patch("pve_deepaudit.release_management._current",return_value="v0.5.43-"+"a"*12),
                  patch("pve_deepaudit.release_management.verify_bundle",
                        return_value={"commit":"b"*40,"release_id":"v0.5.43-"+"a"*12})):
                with self.assertRaises(ReleaseDenied):
                    with native_release_session("a"*40, base=base, trusted_signers=base/"trust"):
                        self.fail("must not start mismatched release")


if __name__ == "__main__":
    unittest.main()
