"""Offline regressions for exact fixed administrative collection and settlement."""
import json
import copy
import tempfile
from pathlib import Path
from contextlib import contextmanager, ExitStack
import time
import unittest
from unittest.mock import patch

from pve_deepaudit import admin_readonly_runtime as r


class AdminFailureIsolationTests(unittest.TestCase):
    def collect(self, guests, *, fault=None, final=None):
        inventory = [{"type": kind, "vmid": str(vmid), "status": "running"} for kind, vmid in guests]
        now = int(time.time())
        doc = r.build_admin_approval(inventory, commit="a" * 40, control_manifest="b" * 64,
            release_manifest="c" * 64, prior_plan_sha256="d" * 64, approval_id="e" * 32,
            issued=now-1, expires=now+300, old_commit="1" * 40, bundle_approval_sha256="2" * 64)
        commands = []
        def capture(argv, timeout, cap):
            argv = tuple(argv)
            commands.append(argv)
            self.assertTrue(r._registered_admin_argv(argv))
            if fault:
                result = fault(argv, commands)
                if result is not None:
                    return result
            if argv[0] == "/usr/bin/pvesh":
                raw = json.dumps({"digest": "a" * 40} if argv[2].endswith("/config") else
                                 {"status": "running", "pid": 12, "uptime": 100})
            elif argv[:3] == ("/usr/sbin/qm", "guest", "cmd"):
                raw = json.dumps({"supported_commands": [{"name": name, "enabled": True}
                    for name in ("guest-exec", "guest-exec-status")]})
            else:
                binary = argv[9] if argv[0] == "/usr/sbin/qm" else argv[4]
                raw = {"/usr/bin/uname": "Linux 6.1 x86_64", "/bin/cat": "ID=debian\nVERSION_ID=13",
                       "/usr/bin/dpkg-query": "example\t1.2-1\tamd64\tii \tbase\n"}.get(binary, "")
                if argv[0] == "/usr/sbin/qm":
                    raw = json.dumps({"exited": 1, "exitcode": 0, "out-truncated": 0, "out-data": raw})
            return raw, "", 0, False, False
        def read_inventory(b):
            # Synthetic authoritative inventory adapter accounts for both fixed
            # host reads; the new capacity tests exercise the real capture path.
            b.calls += 2
            return (final if b.finalizing and final is not None else inventory, "fixture")
        with patch("pve_deepaudit.command.bounded_capture", side_effect=capture):
            result = r._collect_claimed_linux(doc, inventory, secret=b"x" * 32,
                read_inventory=read_inventory)
        return result, commands

    def test_missing_pid_isolates_lxc_and_allows_lxc_and_qemu(self):
        def fault(argv, _):
            if argv[0] == "/usr/bin/pvesh" and "/lxc/123/status/current" in argv[2]:
                return '{"status":"running","uptime":100}', "Read-only file system: /private/fixture", 0, False, False
        result, _ = self.collect([("lxc", 123), ("lxc", 124), ("qemu", 125)], fault=fault)
        self.assertFalse(result["collection_stopped"])
        self.assertEqual(result["completion"], "PARTIAL")
        self.assertEqual(result["rows"][0]["reason"], "target-pid-missing-read-only-filesystem")
        self.assertFalse(result["rows"][0]["attempted"])
        self.assertTrue(all(row["attempted"] for row in result["rows"][1:]))
        self.assertNotIn("/private/fixture", json.dumps(result))

    def test_target_api_nonzero_and_duplicate_json_isolate(self):
        for output, error, code, reason in (("", "Permission denied: /private/fixture", 1, "target-permission-denied"),
            ('{"digest":"a","digest":"b"}', "", 0, "target-json-duplicate-key")):
            with self.subTest(reason=reason):
                def fault(argv, _):
                    if argv[0] == "/usr/bin/pvesh" and "/lxc/123/config" in argv[2]:
                        return output, error, code, False, False
                result, _ = self.collect([("lxc", 123), ("qemu", 124)], fault=fault)
                self.assertEqual(result["rows"][0]["reason"], reason)
                self.assertTrue(result["rows"][1]["attempted"])
                self.assertEqual(result["completion"], "PARTIAL")
                self.assertNotIn("/private/fixture", json.dumps(result))

    def test_target_drift_discards_only_affected_target(self):
        def fault(argv, commands):
            if argv[0] == "/usr/bin/pvesh" and "/lxc/123/status/current" in argv[2] and commands.count(argv) > 1:
                return '{"status":"running","pid":13,"uptime":100}', "", 0, False, False
        result, _ = self.collect([("lxc", 123), ("lxc", 124)], fault=fault)
        self.assertEqual(result["rows"][0]["observations"], {})
        self.assertTrue(result["rows"][1]["attempted"])
        self.assertEqual(result["completion"], "PARTIAL")
        self.assertFalse(result["collection_stopped"])

    def test_known_qga_nonzero_is_partial_not_global_stop(self):
        def fault(argv, _):
            if argv[:4] == ("/usr/sbin/qm", "guest", "exec", "123"):
                return '{"exited":1,"exitcode":1,"out-truncated":0}', "", 0, False, False
        result, _ = self.collect([("qemu", 123), ("qemu", 124)], fault=fault)
        self.assertFalse(result["execution_uncertain"])
        self.assertTrue(result["rows"][1]["attempted"])
        self.assertEqual(result["completion"], "PARTIAL")

    def test_uncertain_qga_and_inventory_drift_stop(self):
        def fault(argv, _):
            if argv[:4] == ("/usr/sbin/qm", "guest", "exec", "123"):
                return '{"pid":13}', "", 0, False, False
        result, _ = self.collect([("qemu", 123), ("qemu", 124)], fault=fault)
        self.assertTrue(result["execution_uncertain"])
        self.assertFalse(result["rows"][1]["attempted"])
        self.assertEqual(result["completion"], "STOPPED")
        result, _ = self.collect([("lxc", 123)], final=[])
        self.assertEqual(result["completion"], "STOPPED")
        self.assertFalse(result["inventory_stable"])
        self.assertEqual(result["rows"][0]["observations"], {})

    def test_all_bounded_routes_complete_not_full_audit(self):
        result, _ = self.collect([("lxc", 123), ("qemu", 124)])
        self.assertEqual(result["completion"], "COMPLETED_BOUNDED_ROUTES")
        self.assertFalse(result["native_authenticated_guest_evidence"])
        self.assertFalse(result["restore_verified"])


    def test_lock_invalid_guard_and_local_launch_error_isolate(self):
        for response, expected in (({"lock":"backup", "digest":"a"*40}, "target-locked"),
                                  ({"digest":False}, "target-digest-invalid"),
                                  ([], "target-response-type"), (FileNotFoundError("/private/bin"), "target-executable-unavailable")):
            with self.subTest(reason=expected):
                def fault(argv, _):
                    if argv[0] == "/usr/bin/pvesh" and "/lxc/123/config" in argv[2]:
                        if isinstance(response, Exception):
                            raise response
                        return json.dumps(response), "", 0, False, False
                result, _ = self.collect([("lxc", 123), ("lxc", 124)], fault=fault)
                self.assertEqual(result["rows"][0]["reason"], expected)
                self.assertTrue(result["rows"][1]["attempted"])
                self.assertFalse(result["collection_stopped"])
                self.assertEqual(result["completion"], "PARTIAL")
                self.assertNotIn("/private/bin", json.dumps(result))

    def test_unverified_pct_wrapper_and_budget_stop_no_retry(self):
        def fault(argv, _):
            if argv[:3] == ("/usr/sbin/pct", "exec", "123"):
                return "", "private fixture", 1, False, False
        result, commands = self.collect([("lxc", 123), ("lxc", 124)], fault=fault)
        self.assertTrue(result["execution_uncertain"])
        self.assertEqual(result["completion"], "STOPPED")
        self.assertFalse(result["rows"][1]["attempted"])
        self.assertEqual(sum(cmd[:2] == ("/usr/sbin/pct", "exec") for cmd in commands), 1)
        # An infeasible signed plan is now denied before collection rather
        # than letting early targets consume the global fixed limit.
        with patch.object(r, "DYNAMIC_MAX_CALLS", 13), patch("pve_deepaudit.command.bounded_capture") as capture:
            with self.assertRaises(ValueError):
                self.collect([("lxc", 123), ("lxc", 124)])
            capture.assert_not_called()

    def test_incomplete_projection_cannot_be_promoted(self):
        def fault(argv, _):
            if argv[0] == "/usr/sbin/pct" and argv[4] == "/usr/bin/dpkg-query":
                return "invalid package grammar", "", 0, False, False
        result, _ = self.collect([("lxc", 123)], fault=fault)
        self.assertFalse(result["collection_stopped"])
        self.assertEqual(result["rows"][0]["observations"]["packages"]["status"], "partial")
        self.assertEqual(result["completion"], "PARTIAL")

    def test_receipt_private_digest_and_safe_coverage(self):
        from pve_deepaudit import technical_reports as tr, privacy_projection, ai_audit_tools
        from pve_deepaudit.evidence import EvidenceStore
        def fault(argv, _):
            if argv[0] == "/usr/bin/pvesh" and "/lxc/123/status/current" in argv[2]:
                return '{"status":"running","uptime":100}', "Read-only file system: /private/fixture", 0, False, False
        result, _ = self.collect([("lxc", 123), ("qemu", 124)], fault=fault)
        run_id = "native-" + "a" * 32
        result.update(run_id=run_id, approval_sha256="b" * 64)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp), native_run_id=run_id)
            bundle = tr._PrivateBundle({"schema": tr.SCHEMA, "guests": {}, "services": {}})
            for row in result["rows"]:
                key = row["type"] + ":" + row["vmid"]
                # Synthetic inventory evidence; no actual system read.
                eid = store.record("guests", "fixture", [], "ok", "", "", 0, 0, 4096)["id"]
                bundle["guests"][key] = {"guest": key, "type": row["type"], "state": row["state"], "evidence_ids": [eid]}
            bad = copy.deepcopy(result)
            bad["completion"] = "COMPLETED_BOUNDED_ROUTES"
            count = len(store.records)
            with self.assertRaises(ValueError):
                tr.attach_admin_observation(copy.deepcopy(bundle), bad, run_id=run_id, store=store)
            self.assertEqual(len(store.records), count)
            receipt = tr.attach_admin_observation(bundle, result, run_id=run_id, store=store)
            self.assertEqual(receipt["completion"], "PARTIAL")
            self.assertEqual(receipt["rows"]["lxc:123"]["outcome"], "incomplete")
            self.assertEqual(receipt["rows"]["qemu:124"]["outcome"], "bounded-complete")
            bad = copy.deepcopy(receipt)
            bad["completion"] = "COMPLETED_BOUNDED_ROUTES"
            with self.assertRaises(ValueError):
                tr._validate_admin_observation_receipt(bad, run_id, bundle["guests"])
            folder = store.path / "technical"
            for path in (folder, folder / "guests", folder / "services", store.path / "metadata"):
                path.mkdir(mode=0o700)
            def write(path, value):
                path.write_text(json.dumps(value), encoding="utf-8")
                path.chmod(0o600)
            for path in (folder / "system.md", folder / "host.md", folder / "host.json", store.path / "metadata/guest-import.json"):
                write(path, {})
            for key, detail in bundle["guests"].items():
                write(folder / "guests" / (key.replace(":", "-") + ".json"), detail)
                write(folder / "guests" / (key.replace(":", "-") + ".md"), {})
            write(folder / "system.json", bundle)
            self.assertEqual(len(tr.technical_digest(store.path)), 64)
            # A coherently changed aggregate cannot contradict bound detail.
            bad = copy.deepcopy(bundle)
            bad["admin_observation"]["rows"]["lxc:123"]["outcome"] = "not-applicable"
            bad["admin_observation"]["completion"] = "COMPLETED_BOUNDED_ROUTES"
            write(folder / "system.json", bad)
            with self.assertRaises(ValueError):
                tr.technical_digest(store.path)
            write(folder / "system.json", bundle)
            coverage = tr.admin_observation_coverage(receipt)
            self.assertEqual((coverage["status"], coverage["successful"], coverage["unverified_count"]), ("partial", 1, 1))
            manifest = store.manifest()
            report = privacy_projection.project_portable_report({"coverage": {"admin-observation": coverage},
                "findings": [], "evidence_manifest": manifest}, b"x" * 32, trusted_manifest=manifest)
            safe = ai_audit_tools._bundle(report, b"fixture", {"verified": len(manifest)})
            self.assertEqual(safe["coverage"][0]["unverified_count"], 1)
            for private in ("lxc:123", "target-pid-missing", "/private/fixture", "example"):
                self.assertNotIn(private, json.dumps(safe))
            self.assertNotIn("/private/fixture", json.dumps(bundle))

    def test_native_settlement_only_accepts_completed_signed_v3_receipt(self):
        from pve_deepaudit import release_management as rm, policy_generation as pg, verify
        commit, approval = "a" * 40, "b" * 64
        capacity = r.admin_capacity_plan([])
        for schema, completion, stopped, allowed in (
            ("v3", "COMPLETED_BOUNDED_ROUTES", False, True),
            ("v3", "PARTIAL", False, False), ("v3", "STOPPED", True, False),
            ("v1", None, False, False), ("v2", "COMPLETED_BOUNDED_ROUTES", False, False),
            ("v3", None, False, False)):
            with self.subTest(schema=schema, completion=completion), tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                root = Path(tmp)
                order = []
                @contextmanager
                def session(*args, **kwargs):
                    order.append("lock")
                    try:
                        yield {"commit": commit, "release_id": "fixture"}
                    finally:
                        order.append("unlock")
                def child(argv, *args):
                    order.append("child")
                    run_id = argv[argv.index("--native-run-id") + 1]
                    run = root / run_id
                    run.mkdir(mode=0o700)
                    (run / "technical").mkdir(mode=0o700)
                    (run / "report.json").write_bytes(b"{}")
                    (run / "report.json").chmod(0o600)
                    receipt = {"schema": "pve-deepaudit-admin-observation-receipt-" + schema,
                        "run_id": run_id, "commit": commit, "approval_sha256": approval,
                        "inventory_stable": True, "execution_uncertain": False, "collection_stopped": stopped}
                    if schema == "v3":
                        receipt.update(capacity=capacity, inventory_calls=4)
                    if completion is not None:
                        receipt["completion"] = completion
                    target = run / "technical/system.json"
                    target.write_text(json.dumps({"admin_observation": receipt}), encoding="utf-8")
                    target.chmod(0o600)
                    return 0
                def claim(*args, **kwargs):
                    order.append("claim")
                    return {"capacity":capacity}
                def check(*args, **kwargs):
                    order.append("verify")
                    return {"ok": True}
                for name in ("_require_root", "_verify_control_origin", "_root_tree"):
                    stack.enter_context(patch.object(rm, name))
                stack.enter_context(patch.object(rm, "native_release_session", side_effect=session))
                stack.enter_context(patch.object(rm, "native_audit_root", return_value=root))
                stack.enter_context(patch.object(rm, "_claim_admin_update_approval", side_effect=claim))
                stack.enter_context(patch.object(rm, "_run_native_child", side_effect=child))
                stack.enter_context(patch.object(pg, "resolve_roots", return_value=(None, None)))
                stack.enter_context(patch.object(r, "read_admin_inventory", return_value=([], "fixture")))
                stack.enter_context(patch.object(verify, "verify_run", side_effect=check))
                if allowed:
                    self.assertEqual(rm.native_exec(commit, admin_approval_sha256=approval)["status"], "SCAN_EXITED_ZERO")
                else:
                    with self.assertRaises(rm.ReleaseDenied):
                        rm.native_exec(commit, admin_approval_sha256=approval)
                self.assertEqual(order, ["lock", "claim", "child", "verify", "unlock"])
                self.assertEqual(len(list(root.glob("native-*/report.json"))), 1)


if __name__ == "__main__":
    unittest.main()
