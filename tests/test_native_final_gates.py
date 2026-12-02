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
