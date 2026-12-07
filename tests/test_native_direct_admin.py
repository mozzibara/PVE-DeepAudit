"""Only two v0.5.50 changes: local mode selection and proven-safe continuation."""
import json
from pathlib import Path, PurePosixPath
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops/native"))
sys.path.insert(0, str(ROOT / "src"))
import native_operator as op
from pve_deepaudit import admin_readonly_runtime as r, command as c


class DirectAdminTests(unittest.TestCase):
    def launch(self, **kwargs):
        rm = SimpleNamespace(NATIVE_AUDIT_ROOT=PurePosixPath("/var/lib/pve-deepaudit/audits"),
            BASE=PurePosixPath("/opt/pve-deepaudit"), CONTROL=PurePosixPath("/opt/pve-deepaudit-control"),
            NATIVE_SESSION_LEDGER=PurePosixPath("/var/lib/pve-deepaudit/native-sessions"))
        seen = []
        def stop(args, **options):
            seen.append((args, options))
            raise RuntimeError("synthetic launch boundary")
        with patch.object(op.subprocess, "run", side_effect=stop):
            with self.assertRaisesRegex(RuntimeError, "synthetic launch boundary"):
                op.accept(rm, "a"*40, True, admin_approval_sha256="b"*64, **kwargs)
        self.assertEqual(len(seen), 1)
        return seen[0]

    def test_default_direct_preserves_fixed_supervision(self):
        args, options = self.launch()
        self.assertEqual(args[:6], ["/usr/bin/systemd-run", "--unit=pve-deepaudit-native", "--wait", "--pipe", "--collect", "--quiet"])
        props = {a.split("=",2)[1]:a.split("=",2)[2] for a in args if a.startswith("--property=")}
        self.assertEqual(props, dict(Type="oneshot", User="root", Group="root", UMask="0077",
            TimeoutStartSec="620", TimeoutStopSec="15", KillMode="control-group", MemoryMax="2G", TasksMax="128", CPUQuota="200%"))
        self.assertEqual(args[-9:], ["-I", "-B", "/opt/pve-deepaudit-control/entrypoint.py", "native-exec", "--expected-commit", "a"*40, "--guest-tls", "--admin-approval-sha256", "b"*64])
        self.assertEqual(options["timeout"], 650)
        self.assertFalse(options["shell"])

    def test_explicit_sandbox_retains_old_properties(self):
        args, _ = self.launch(execution_mode="SANDBOXED")
        for p in ("ProtectSystem=strict", "ProtectControlGroups=yes", "SystemCallFilter=~@mount", "ReadOnlyPaths=/run", "NoNewPrivileges=yes", "KillMode=control-group"):
            self.assertIn("--property="+p, args)

    def test_invalid_mode_never_launches(self):
        with patch.object(op.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                op.accept(None, "a"*40, False, execution_mode="AUTO_FALLBACK")
            run.assert_not_called()

    def test_spawn_failure_classified_only_at_popen(self):
        for failure, reason in ((FileNotFoundError(2, "secret-path"), "target-executable-unavailable"),
                                (PermissionError(13, "secret-path"), "target-permission-denied")):
            with self.subTest(reason=reason), patch.object(c.subprocess, "Popen", side_effect=failure):
                try:
                    c.bounded_capture(["/usr/sbin/pct", "exec", "100", "--", "/usr/bin/uname", "-srm"], 8)
                except OSError as exc:
                    self.assertEqual(type(exc).__name__, "CaptureNotStarted")
                    self.assertEqual(exc.reason, reason)
                    self.assertNotIn("secret-path", str(exc))
                else:
                    self.fail("spawn failure not propagated")

    def collect(self, first):
        inventory = [{"type":"lxc", "vmid":v, "status":"running"} for v in ("100", "101")]
        now = int(time.time())
        doc = r.build_admin_approval(inventory, commit="a"*40, control_manifest="b"*64,
            release_manifest="c"*64, prior_plan_sha256="d"*64, approval_id="e"*32,
            issued=now, expires=now+600, old_commit="f"*40, bundle_approval_sha256="0"*64)
        seen = []
        def captured(argv, timeout, cap):
            seen.append(tuple(argv))
            if tuple(argv) == r._NODES: payload = [{"node":"fixture", "status":"online"}]
            elif tuple(argv) == r._RESOURCES: payload = [{**x,"node":"fixture"} for x in inventory]
            elif argv[0] == "/usr/bin/pvesh":
                payload = {"digest":"a"*40} if argv[2].endswith("/config") else {"status":"running", "pid":321, "uptime":123}
            elif argv[0:3] == ["/usr/sbin/pct", "exec", "100"]:
                if isinstance(first, Exception): raise first
                return first
            elif argv[0:3] == ["/usr/sbin/pct", "exec", "101"]:
                # A known non-Linux response is deliberately incomplete; no extra probes.
                return ("OtherOS 1 x86_64", "", 0, False, False)
            else: raise AssertionError("unexpected command")
            return (json.dumps(payload), "", 0, False, False)
        def discover(b):
            return r.project_authoritative_inventory(b.json(r._NODES), b.json(r._RESOURCES), local_node="fixture"), "fixture"
        with patch.object(c,"bounded_capture",side_effect=captured):
            result=r._collect_claimed_linux(doc,inventory,secret=b"z"*32,read_inventory=discover)
        return result, seen

    def test_proven_no_start_continues_next_target(self):
        result, seen = self.collect(c.CaptureNotStarted(FileNotFoundError(2,"private")))
        first, second = result["rows"]
        self.assertEqual(first["reason"], "target-executable-unavailable")
        self.assertEqual(first["operations"], {"linux-kernel":"unavailable"})
        self.assertTrue(first["execution"]["guard_verified"])
        self.assertTrue(second["attempted"])
        self.assertFalse(result["execution_uncertain"])
        self.assertFalse(result["collection_stopped"])
        self.assertEqual(result["completion"], "PARTIAL")
        self.assertEqual(result["inventory_calls"], 4)
        self.assertEqual(sum(a[:3]==("/usr/sbin/pct","exec","100") for a in seen),1)
        self.assertNotIn("private", json.dumps(result))

    def test_ambiguous_wrapper_nonzero_stays_stopped(self):
        result, _ = self.collect(("", "permission denied", 1, False, False))
        self.assertTrue(result["execution_uncertain"])
        self.assertTrue(result["collection_stopped"])
        self.assertEqual(result["completion"], "STOPPED")
        self.assertFalse(result["rows"][1]["attempted"])

    def test_post_spawn_exception_stays_stopped(self):
        result, _ = self.collect(PermissionError(13,"not a proven spawn failure"))
        self.assertTrue(result["execution_uncertain"])
        self.assertFalse(result["rows"][1]["attempted"])

    def test_timeout_and_truncation_stay_stopped(self):
        for result_tuple in (("", "", -9, False, True), ("", "", -9, True, False)):
            with self.subTest(result_tuple=result_tuple):
                result, _ = self.collect(result_tuple)
                self.assertTrue(result["execution_uncertain"])
                self.assertFalse(result["rows"][1]["attempted"])
                self.assertEqual(result["inventory_calls"],4)

    def test_qga_explicit_nonzero_completion_is_not_uncertain(self):
        target={"type":"qemu","vmid":"102","route":"qga-probe","state":"running","reason":"candidate-only"}
        b=r._AdminBudget(capacity=r.admin_capacity_plan([target]))
        b.begin_target(target)
        argv=r.fixed_qga_argv(target,r.Operation.KERNEL,frozenset({"guest-exec","guest-exec-status"}))
        with patch.object(c,"bounded_capture",return_value=(json.dumps({"exited":1,"exitcode":2,"out-truncated":0}),"",0,False,False)):
            self.assertEqual(b.capture(argv,guest=True,qga=True),(None,"unavailable"))
        self.assertFalse(b.stopped)
        self.assertFalse(b.uncertain)

if __name__ == "__main__":
    unittest.main()
