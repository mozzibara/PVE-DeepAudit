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
        audits = self.folder / "audits"
        audits.mkdir(mode=0o700)
        # Opaque historical v2 one-use marker remains compatible.
        old_marker = ledger / (a._sha(("9" * 32).encode("ascii")) + ".used")
        old_marker.touch(mode=0o600)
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
             patch.object(rm, "NATIVE_SESSION_LEDGER", ledger), patch.object(rm, "NATIVE_AUDIT_ROOT", audits), \
             patch.object(rm, "_command"), patch.object(a.time, "time", return_value=150), \
             patch.object(a.ex, "_boot_id", return_value="12345678-1234-1234-1234-123456789abc"):
            # Only signature metadata is mocked; claim publication is real.
            from types import SimpleNamespace
            original = Path.lstat
            def metadata(path):
                return SimpleNamespace(st_mode=0o100600, st_uid=0, st_gid=0, st_nlink=1) if path == self.signature else original(path)
            with patch.object(Path, "lstat", metadata):
                with self.assertRaisesRegex(RuntimeError, "interrupted"):
                    with a._native_admission(release["commit"], self.raw, self.signature,
                                             target_sha256="f" * 64, session="run-" + "2" * 32) as (manifest, _):
                        self.assertEqual(events, ["locked"])
                        self.assertEqual(len(list(ledger.glob("*.used"))), 2)
                        self.assertEqual(old_marker.read_bytes(), b"")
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

    def _admitted_test_manifest(self, deadline):
        """Disposable mock signature and target, never an operating approval."""
        from pve_deepaudit import mvp02_collector as c
        self.review["registry_sha256"] = c._source_sha()
        self.review.pop("review_sha256")
        self.review["review_sha256"] = a._sha(a._canonical(self.review))
        self.raw = a.make_plan(**self.binding, approval_id="1" * 32, issued_at=100, expires_at=200)
        with patch.object(rm, "_command"):
            verified = self.verify()
        return a.start_manifest(verified, session="run-" + "2" * 32, boot=ex._boot_id(), deadline=deadline)

    def test_active_context_cannot_be_copied_changed_or_reused(self):
        deadline = SessionDeadline()
        manifest = self._admitted_test_manifest(deadline)
        self.assertEqual(a.validate_start_manifest(manifest), manifest)
        with self.assertRaises(rm.ReleaseDenied):
            a.require_active(manifest, deadline)
        token = a._ACTIVE.set((manifest, a._canonical(manifest), deadline))
        try:
            a.require_active(manifest, deadline)
            for copied, clock in ((dict(manifest), deadline), (manifest, SessionDeadline())):
                with self.assertRaises(rm.ReleaseDenied):
                    a.require_active(copied, clock)
            manifest["actual_options_verified"] = True
            with self.assertRaises(rm.ReleaseDenied):
                a.require_active(manifest, deadline)
            with self.assertRaises(rm.ReleaseDenied):
                a.validate_start_manifest(manifest)
        finally:
            a._ACTIVE.reset(token)
        with self.assertRaises(rm.ReleaseDenied):
            a.require_active(manifest, deadline)

    def test_native_discovery_failure_seals_and_independently_replays(self):
        # Real private files, forked watchdog and separate isolated Python
        # verifier. The cgroup and actual PVE transport are mocked; this is
        # not evidence of live operation or real cgroup enforcement.
        from pve_deepaudit import mvp02_collector as c, local_audit as raw
        from types import SimpleNamespace
        import os
        deadline = SessionDeadline()
        manifest = self._admitted_test_manifest(deadline)
        base = self.folder / "native"
        base.mkdir(mode=0o700)
        node = "fixture"
        window = {"node": node, "since": 1700000000, "until": 1700000000+90*86400}
        boundary = ex.Leaf(None, lambda: None)
        sample = dict(memory_kib=1024*1024, cpu_psi=0, memory_psi=0, io_psi=0, cpu_busy=0, load_per_cpu=0)
        @contextmanager
        def leaf(**kwargs):
            self.assertIs(kwargs["admission"], manifest)
            self.assertIs(kwargs["deadline"], deadline)
            yield boundary
        def unavailable(fd, **kwargs):
            self.assertIs(kwargs["admission"], manifest)
            self.assertIs(kwargs["budget"].deadline, deadline)
            dispatch = kwargs["expected_dispatch"]
            self.assertEqual(dispatch.operation, "guest-nodes")
            capture = {"state": "PARTIAL", "reason": "ACCESS_UNAVAILABLE", "returncode": None,
                       "released": False, "host_containment_verified": False, "streams": {}}
            return {"dispatch": dispatch, "projection_kind": c.projection_kind(dispatch), "capture": capture,
                    "outcome": ex.production_failure(capture, family=dispatch.family)}
        token = a._ACTIVE.set((manifest, a._canonical(manifest), deadline))
        try:
            with patch.object(a, "native_target_identity", return_value=(node, manifest["target_sha256"])), \
                 patch.object(ex, "delegated_leaf", side_effect=leaf), \
                 patch.object(boundary, "check_limits"), patch.object(boundary, "usage", return_value=0), \
                 patch.object(boundary, "populated", return_value=False), patch.object(boundary, "set_rate"), \
                 patch.object(boundary, "attach"), \
                 patch.object(ex.KernelPressureSampler, "sample", autospec=True, side_effect=lambda self, elapsed: (elapsed, sample)), \
                 patch.object(ex.os, "fstatvfs", return_value=SimpleNamespace(f_blocks=5242880, f_bavail=2621440, f_frsize=4096)), \
                 patch.object(ex, "_capture_registered_candidate", side_effect=unavailable):
                receipt = c._run_native_session(base, manifest, deadline, node=node, window=window)
        finally:
            a._ACTIVE.reset(token)
        path = base / manifest["session"]
        self.assertEqual(receipt["exit_code"], 3)
        self.assertFalse(receipt["actual_pve"])
        self.assertTrue(receipt["integrity_verified"])
        self.assertEqual(receipt["audit_status"], "REQUIRED_COLLECTION_FAILED")
        self.assertEqual(json.loads((base / (path.name+"-native-verification.json")).read_text()), receipt)
        start = json.loads((path/"guest-nodes.start.json").read_text())
        capture = json.loads((path/"guest-nodes.capture.json").read_text())
        self.assertEqual(start["transport"], "registered-native-v3")
        self.assertEqual(start["source_sha256"], capture["source_sha256"])
        self.assertFalse(capture["fixture_only"])
        self.assertLessEqual(start["elapsed_start_ns"], capture["elapsed_end_ns"])
        self.assertEqual(c.verify_native_session(path, expected_admission_sha256=receipt["admission_sha256"]),
                         {k:v for k,v in receipt.items() if k != "replay"})
        with self.assertRaises(raw.LocalAuditError):
            c.verify_native_session(path, expected_admission_sha256="0"*64)
        with self.assertRaises(raw.LocalAuditError):
            c.verify_session(path)
        capture["fixture_only"] = True
        (path/"guest-nodes.capture.json").write_text(json.dumps(capture))
        with self.assertRaises(raw.LocalAuditError):
            c.verify_native_session(path, expected_admission_sha256=receipt["admission_sha256"])

    def test_native_fixed_transport_requires_active_context_and_preserves_gates(self):
        from pve_deepaudit import mvp02_collector as c, local_audit as raw
        deadline = SessionDeadline()
        manifest = self._admitted_test_manifest(deadline)
        leaf = ex.Leaf(None, lambda: None)
        budget = ex.BatchBudget(deadline, ex.Policy(), 0)
        window = {"node": "fixture", "since": 1700000000, "until": 1700000000+90*86400}
        args = dict(node="fixture", window=window, plan=None, boundary=leaf, budget=budget,
                    duration_ns=30*ex.NS, cap=4096, check=lambda: None, admission=manifest)
        with patch.object(ex, "_capture_worker") as worker:
            with self.assertRaises(rm.ReleaseDenied):
                ex._capture_registered_candidate(None, operation="guest-nodes", **args)
            worker.assert_not_called()
        token = a._ACTIVE.set((manifest, a._canonical(manifest), deadline))
        try:
            # Test fixed routes only; the worker and cgroup are mocks.
            for op, kind, eligible in (("guest-nodes", "nodes", True), (ex.P3_NATIVE_PBS, ex.P3_NATIVE_PBS, True),
                ("p3-docker-inventory", ex.P3_DOCKER, True), (raw.PERSONAL_USB_IDS[0], "usb-health", True),
                (ex.P2_LVM_OPERATION, ex.P2_LVM_OPERATION, True), (ex.P3_NIC_IDS[0], "p3-nic-link", True),
                ("p3-nft-rules", "p3-nft-rules", True)):
                with self.subTest(op=op):
                    d = c.Dispatch(op, "guest" if op == "p3-docker-inventory" else "host", ("/usr/bin/true",))
                    capture = dict(state="PARTIAL", reason="ACCESS_UNAVAILABLE", returncode=None,
                                   released=False, host_containment_verified=False, streams={})
                    with patch.object(leaf, "check_limits"), patch.object(c, "production_dispatch", return_value=(d, kind)), \
                         patch.object(ex, "_prepare_registered_worker", return_value=(d, kind, ("/usr/bin/true",))), \
                         patch.object(ex, "_capture_worker", return_value=capture) as worker:
                        ex._capture_registered_candidate(None, operation=op, expected_dispatch=d, **args)
                        self.assertEqual(worker.call_count, int(eligible))
            with patch.object(leaf, "check_limits"), patch.object(ex, "_capture_worker") as worker:
                with self.assertRaisesRegex(raw.LocalAuditError, "dispatch drift"):
                    ex._capture_registered_candidate(None, operation="guest-nodes", expected_dispatch=c.Dispatch("guest-nodes", "discovery", None), **args)
                worker.assert_not_called()
        finally:
            a._ACTIVE.reset(token)

    def test_native_public_entry_checks_exact_private_plan_and_deadline(self):
        commit="a"*40
        digest=a._sha(self.raw)
        confirmation="DEEP:"+commit+":"+digest
        with patch.object(rm,"_require_root"), patch.object(rm,"_verify_control_origin"), \
                patch.object(a,"_private_approval_input",side_effect=[self.raw,b"fixture signature"]) as read, \
                patch.object(a,"_native_deep_exec",return_value={"exit_code":1}) as execute:
            self.assertEqual(a.native_deep_exec(commit,self.folder/"plan",self.signature,digest,"wrong")["exit_code"],2)
            read.assert_not_called()
            execute.assert_not_called()
            self.assertEqual(a.native_deep_exec(commit,self.folder/"plan",self.signature,digest,confirmation)["exit_code"],1)
            self.assertEqual(execute.call_args.args,(commit,self.raw,self.signature))
            self.assertIsInstance(execute.call_args.kwargs["deadline"],SessionDeadline)
        with patch.object(rm,"_require_root"), patch.object(rm,"_verify_control_origin"), \
                patch.object(a,"_private_approval_input",side_effect=[b"changed",b"fixture signature"]), \
                patch.object(a,"_native_deep_exec") as execute:
            self.assertEqual(a.native_deep_exec(commit,self.folder/"plan",self.signature,digest,confirmation)["exit_code"],2)
            execute.assert_not_called()

    def test_native_cli_deep_and_v2_remain_separate(self):
        from pve_deepaudit import cli
        import io
        commit="a"*40
        digest=a._sha(self.raw)
        with patch.object(a,"native_deep_exec",return_value={"exit_code":1}) as execute, \
                patch.object(rm,"native_personal_exec",return_value={"exit_code":0}) as old, \
                patch("sys.stdout",new_callable=io.StringIO):
            self.assertEqual(cli.main(["native-deep-exec","--expected-commit",commit,"--plan",str(self.folder/"plan"),
                "--signature",str(self.signature),"--plan-sha256",digest,"--confirm","DEEP:"+commit+":"+digest]),1)
            execute.assert_called_once()
            old.assert_not_called()
            self.assertEqual(cli.main(["native-personal-exec","--expected-commit",commit,"--confirm","PERSONAL:"+commit]),0)
            old.assert_called_once()
        with patch.object(a,"native_deep_plan",return_value=self.raw) as prepare, \
                patch("sys.stdout",new_callable=io.StringIO) as stdout:
            self.assertEqual(cli.main(["native-deep-plan","--expected-commit",commit,"--approval-id","1"*32,
                "--issued-at","100","--expires-at","200"]),0)
            self.assertEqual(stdout.getvalue().encode("ascii"),self.raw)
            prepare.assert_called_once_with(commit,"1"*32,100,200)

    def test_native_exit_requires_semantic_coverage_not_capture_count(self):
        from pve_deepaudit import mvp02_collector as c, local_audit as raw
        from types import SimpleNamespace
        required = ("host-platform", "cpu", "block-devices", "interfaces", "pve-version", "guest-nodes", "guest-resources",
                    "pve-storage-config", "host-block-transport")
        ledger = SimpleNamespace(fd=None, discovered=0, results={op:{"state":"SUCCESS"} for op in required})
        report = {"stop_reason":"PLAN_EXHAUSTED", "inventory_drift_state":"ENDPOINTS_MATCH", "planned":2, "counts":{"OBSERVED":2}}
        docs = {"host-report.json":{"host_control_detail":{"source_states":{"pve-storage-config":"OBSERVED", "host-block-transport":"OBSERVED"}}},
                "page-coverage.json":{"all_fixed_pages_qualified":True, "coverage":"WINDOW_END_OBSERVED_NOT_SNAPSHOT",
                                      "duplicate_keys":0,"order_inversions_observed":0}}
        with patch.object(raw, "_meta", side_effect=lambda fd, name: docs[name]):
            self.assertEqual(c._native_exit(ledger, report), 0)
            pages = docs["page-coverage.json"]
            for field, value in (("duplicate_keys",1),("order_inversions_observed",1),("coverage","PAGE_LIMIT_REACHED")):
                original = pages[field]
                pages[field] = value
                self.assertEqual(c._native_exit(ledger, report), 1)
                pages[field] = original
            self.assertEqual(c._native_exit(ledger, {**report, "counts":{"OBSERVED":1,"PARTIAL":1}}), 1)
            self.assertEqual(c._native_exit(ledger, {**report, "inventory_drift_state":"UNKNOWN"}), 1)
            self.assertEqual(c._native_exit(ledger, {**report, "stop_reason":"COLLECTION_CUTOFF"}), 1)
            ledger.results["host-platform"]["state"] = "ACCESS_UNAVAILABLE"
            self.assertEqual(c._native_exit(ledger, report), 3)

    def test_deep_update_signature_and_durable_consume_bind_exact_active_pair(self):
        from types import SimpleNamespace
        folder = self.folder / "update"
        folder.mkdir(mode=0o700)
        ledger = self.folder / "claims"
        ledger.mkdir(mode=0o700)
        record = {"schema": a.UPDATE_ATTEMPT, "old_commit": "0"*40, "new_commit": "a"*40,
                  "plan_sha256": "2"*64, "bundle_approval_sha256": "3"*64,
                  "control_manifest_sha256": "e"*64, "release_manifest_sha256": "b"*64}
        reserved = folder / ("integration-update-" + "a"*40 + ".reserved")
        consumed = reserved.with_suffix(".audit-consumed")
        reserved.write_bytes(a._canonical(record))
        reserved.chmod(0o600)
        audits = folder / "audits"
        audits.mkdir(mode=0o700)
        update = a.make_plan(**self.binding, approval_id="1"*32, issued_at=100, expires_at=200, update=record)
        with patch.object(rm,"_command") as command:
            with self.assertRaises(rm.ReleaseDenied):
                self.verify(update)  # not independently reserved
            with self.assertRaises(rm.ReleaseDenied):
                self.verify(self.raw, update=record)  # cannot downgrade
            command.assert_not_called()
            self.assertEqual(self.verify(update, update=record)["plan"]["update"],record)
        with self.assertRaises(rm.ReleaseDenied):
            a.make_plan(**self.binding, approval_id="1"*32, issued_at=100, expires_at=200,
                        update={**record,"release_manifest_sha256":"0"*64})
        release = {"commit":"a"*40,"release_id":self.review["release_id"],"manifest_sha256":"b"*64}
        @contextmanager
        def locked(commit):
            self.assertEqual(commit,release["commit"])
            yield release
        from pathlib import Path
        original = Path.lstat
        def metadata(path):
            return SimpleNamespace(st_mode=0o100600,st_uid=0,st_gid=0,st_nlink=1) if path==self.signature else original(path)
        with patch.object(rm,"_require_root"), patch.object(rm,"_verify_control_origin"), \
             patch.object(rm,"native_release_session",side_effect=locked), \
             patch.object(rm,"_control_anchor",return_value=(self.signers,"d"*40)), \
             patch.object(rm,"verify_bundle",return_value={"commit":"d"*40,"manifest_sha256":"e"*64}), \
             patch.object(rm,"review_deep_profile",return_value=self.review), \
             patch.object(rm,"native_services_inactive",return_value=True), patch.object(rm,"_protected_parent"), \
             patch.object(rm,"NATIVE_AUDIT_ROOT",folder/"audits"),patch.object(rm,"NATIVE_SESSION_LEDGER",ledger), \
             patch.object(a,"_private_approval_input",side_effect=lambda path,cap:Path(path).read_bytes()), \
             patch.object(a.time,"time",return_value=150), patch.object(Path,"lstat",metadata):
            kwargs = {"target_sha256":"f"*64,"session":"run-"+"2"*32}
            with patch.object(rm,"_command",side_effect=rm.ReleaseDenied("bad signature")):
                with self.assertRaises(rm.ReleaseDenied):
                    with a._native_admission(release["commit"],update,self.signature,**kwargs):
                        self.fail("invalid signature admitted")
                self.assertFalse(consumed.exists())
            with patch.object(rm,"_command"):
                with self.assertRaisesRegex(RuntimeError,"interrupted"):
                    with a._native_admission(release["commit"],update,self.signature,**kwargs) as (manifest,deadline):
                        self.assertEqual(a.validate_start_manifest(manifest),manifest)
                        self.assertEqual(consumed.read_bytes(),a._canonical(record))
                        self.assertEqual(len(list(ledger.glob("*.used"))),1)
                        raise RuntimeError("interrupted")
                for data in (update,self.raw):
                    with self.assertRaises(rm.ReleaseDenied):
                        with a._native_admission(release["commit"],data,self.signature,**kwargs):
                            self.fail("consumed update admitted twice")
            # A separate synthetic terminal state, not recovery or a live run.
            # The real collector publishes this receipt only after replay and
            # containment cleanup. Preserve the existing interrupted-state test.
            def finish_fixture(admission):
                session = admission["session"]
                leaf = audits / session
                leaf.mkdir(mode=0o700)
                outer = {"schema": "pve-deepaudit-native-c06-v1", "session": session,
                         "boot": admission["boot"], "node": "fixture",
                         "window": {"node": "fixture", "since": 1, "until": 2},
                         "source_sha256": admission["registry_sha256"], "admission": admission,
                         "collection_started_elapsed_ns": 0}
                report = {**a.native_result_binding(admission, True), "private_only": True,
                          "full_inventory_verified": False, "state": "PARTIAL"}
                closure = {"schema": "pve-deepaudit-native-deep-receipt-v1",
                           **{k: admission[k] for k in ("profile", "session", "commit",
                              "manifest_sha256", "registry_sha256", "plan_sha256")},
                           "admission_sha256": a._sha(a._canonical(admission)),
                           "actual_options": admission["approved_options"], "actual_options_verified": True,
                           "actual_pve": True, "observation_scope": "recorded-native-discovery-not-live-replay",
                           "full_inventory_verified": False, "audit_status": "PARTIAL",
                           "exit_code": 1, "report_sha256": ex._digest(report)}
                body = {**closure, "integrity_verified": True}
                receipt = {**body, "replay": {"state": "REPLAY_VERIFIED", "integrity_verified": True,
                                              "result_sha256": ex._digest(body)}}
                for path, document in ((leaf/"manifest.json", outer), (leaf/"report.json", report),
                                       (leaf/"native-closure.json", closure),
                                       (audits/(session+"-native-verification.json"), receipt)):
                    path.write_bytes(a._canonical(document))
                    path.chmod(0o600)
                return audits/(session+"-native-verification.json")

            receipt_path = finish_fixture(manifest)
            receipt_bytes = receipt_path.read_bytes()
            fresh = a.make_plan(**self.binding, approval_id="3"*32, issued_at=100, expires_at=200)
            with patch.object(rm, "_command"), patch.object(a,"native_target_identity",return_value=("fixture","f"*64)):
                for suffix in (".pending", ".checkpoint.pending"):
                    pending = Path(str(consumed)+suffix)
                    pending.touch(mode=0o600)
                    with self.assertRaises(rm.ReleaseDenied):
                        a.native_deep_plan(release["commit"],"3"*32,100,200)
                    pending.unlink()
                receipt_path.write_bytes(a._canonical({**json.loads(receipt_bytes), "plan_sha256":"0"*64}))
                with self.assertRaises(rm.ReleaseDenied):
                    a.native_deep_plan(release["commit"],"3"*32,100,200)
                receipt_path.write_bytes(receipt_bytes)
                self.assertEqual(a.native_deep_plan(release["commit"],"3"*32,100,200),fresh)
                for digit in ("3","4"):
                    standalone = a.make_plan(**self.binding,approval_id=digit*32,issued_at=100,expires_at=200)
                    with a._native_admission(release["commit"],standalone,self.signature,
                                             target_sha256="f"*64,session="run-"+digit*32) as (next_manifest,_):
                        self.assertNotIn("update",next_manifest["signed_plan"])
                    finish_fixture(next_manifest)
                    for used in (update,standalone):
                        with self.assertRaises(rm.ReleaseDenied):
                            with a._native_admission(release["commit"],used,self.signature,**kwargs):
                                self.fail("used approval admitted")
                self.assertEqual(len(list(ledger.glob("*.used"))),3)
                self.assertEqual(receipt_path.read_bytes(),receipt_bytes)
                # A missing/truncated standalone claim must not be interpreted
                # as clean history or a legacy empty marker. A falsely changed
                # commit must not hide this current terminal session either.
                marker = ledger / (a._sha(("4"*32).encode("ascii")) + ".used")
                original_claim = marker.read_bytes()
                for bad in (None, b"", a._canonical({**json.loads(original_claim), "commit":"0"*40})):
                    with self.subTest(claim=bad):
                        if bad is None:
                            marker.unlink()
                        else:
                            marker.write_bytes(bad)
                        try:
                            with self.assertRaises(rm.ReleaseDenied):
                                a.native_deep_plan(release["commit"],"5"*32,100,200)
                        finally:
                            marker.write_bytes(original_claim)
                            marker.chmod(0o600)
                for suffix in (".pending", ".checkpoint.pending"):
                    pending = Path(str(marker)+suffix)
                    pending.touch(mode=0o600)
                    try:
                        with self.assertRaises(rm.ReleaseDenied):
                            a.native_deep_plan(release["commit"],"5"*32,100,200)
                    finally:
                        pending.unlink()
                self.assertEqual(a.native_deep_plan(release["commit"],"5"*32,100,200),
                                 a.make_plan(**self.binding,approval_id="5"*32,issued_at=100,expires_at=200))
        self.assertEqual(consumed.read_bytes(),a._canonical(record))

    def test_deep_claim_interrupted_checkpoint_stays_blocked(self):
        from pve_deepaudit import local_audit as raw
        ledger = self.folder / "claims"
        ledger.mkdir(mode=0o700)
        audits = self.folder / "audits"
        audits.mkdir(mode=0o700)
        claim = {"schema": a.PLAN_SCHEMA, "plan_sha256": a._sha(self.raw),
                 "session": "run-"+"2"*32, "commit": "a"*40}
        active = a._history_binding(self.review, "d"*40, "e"*64, "f"*64)
        with patch.object(rm, "_protected_parent"), patch.object(rm, "NATIVE_SESSION_LEDGER", ledger), \
             patch.object(rm, "NATIVE_AUDIT_ROOT", audits):
            with patch.object(raw, "_rename_noreplace", side_effect=OSError("interrupted publication")):
                with self.assertRaises(rm.ReleaseDenied):
                    a._publish_deep_claim("1"*32, claim)
            name = a._sha(("1"*32).encode("ascii")) + ".used"
            self.assertFalse((ledger/name).exists())
            self.assertTrue((ledger/(name+".pending")).exists())
            self.assertTrue((ledger/(name+".checkpoint.pending")).exists())
            with self.assertRaises(rm.ReleaseDenied):
                a._terminal_claims("a"*40, active, update=None, deadline=SessionDeadline())
            with self.assertRaises(rm.ReleaseDenied):
                a._publish_deep_claim("1"*32, claim)

    def test_operator_deadline_is_original_boot_clock_not_new_budget(self):
        from pve_deepaudit import mvp02_scheduler as scheduler
        now = 100000*a.NS
        clock = patch.object(scheduler,"_boottime_ns",return_value=now)
        clock.start()
        self.addCleanup(clock.stop)
        boot = a.ex._boot_id()
        start = now - 900*a.NS
        deadline = a._operator_deadline(start,boot)
        self.assertEqual(deadline.absolute_ns(),start+86400*a.NS)
        self.assertEqual(deadline.absolute_ns(collection=True),start+82800*a.NS)
        self.assertGreaterEqual(deadline.elapsed_ns(),900*a.NS)
        for invalid, identity in ((now+86400*a.NS,boot),(now-82801*a.NS,boot),(start,"other-boot"),(True,boot)):
            with self.assertRaises(rm.ReleaseDenied):
                a._operator_deadline(invalid,identity)

    def test_native_full_bounded_success_real_ledger(self):
        self._native_roundtrip(full=True)

    def test_native_partial_real_ledger_and_replay_with_original_operator_start(self):
        self._native_roundtrip(full=False)

    def test_native_full_running_lxc_real_ledger(self):
        self._native_roundtrip(full=True, guest=True)

    def test_native_w2_release_bound_actual_routes_and_z(self):
        self._native_roundtrip(full=True, guest=True, w2=True)

    def test_pbs_capacity_disposition_regression(self):
        from pve_deepaudit import mvp02_collector as c
        cases = (
            ("complete", {"total":100,"used":40,"avail":60}, 1, False, False, False, "OBSERVED"),
            ("missing_capacity", {}, 1, False, False, False, "PARTIAL"),
            ("omitted_stores", {"total":100,"used":40,"avail":60}, 5, False, False, False, "PARTIAL"),
            ("denied", {}, 1, True, False, False, "PARTIAL"),
            ("unknown_count", {"total":100,"used":40,"avail":60}, 1, False, True, False, "PARTIAL"),
            ("deadline", {"total":100,"used":40,"avail":60}, 1, False, False, True, "PARTIAL"),
            ("partial_capacity", {"total":100}, 1, False, False, False, "PARTIAL"),
            ("zero_capacity", {"total":0,"used":0,"avail":0}, 1, False, False, False, "PARTIAL"),
            ("full_disk", {"total":100,"used":100,"avail":0}, 1, False, False, False, "OBSERVED"),
        )
        for label, capacity, stores, denied, missing_count, deadline, expected in cases:
            with self.subTest(case=label):
                calls = []
                def check():
                    if deadline and len(calls)>=2:
                        raise TimeoutError("fixture deadline")
                def get(path):
                    calls.append(path)
                    if path == "version":
                        return {"version":"4.2.0"}
                    if path == "admin/datastore":
                        return [{"store":f"s{i}"} for i in range(stores)]
                    if path.endswith("/status"):
                        if denied:
                            raise PermissionError("fixture ACL")
                        return capacity
                    if "/namespace?" in path or "/snapshots?" in path:
                        return []
                    if "/groups?" in path:
                        return [{"backup-type":"vm", **({} if missing_count else {"backup-count":1})}]
                    raise AssertionError(path)
                receipt = ex._p3_pbs_native_receipt(ex._p3_pbs_native_detail(
                    get, ("s0/approved",), namespace_children=False, check=check))
                self.assertEqual(c._p3_disposition(ex.P3_NATIVE_PBS, receipt)[0], expected)
                self.assertEqual(len(calls),len(set(calls)))
                self.assertFalse(receipt["all_namespaces_visible_proven"])

    def test_native_pbs_missing_capacity_real_ledger_partial(self):
        self._native_roundtrip(full=True, pbs_capacity_missing=True)

    def test_w4_native_incomplete_firewall_is_partial(self):
        self._native_roundtrip(full=True, firewall_incomplete=True)

    def _native_roundtrip(self, *, full, guest=False, pbs_capacity_missing=False, w2=False, firewall_incomplete=False):
        # Disposable fixed transport outputs only; no PVE or real cgroup.
        import hashlib
        from types import SimpleNamespace
        from pve_deepaudit import mvp02_collector as c, local_audit as raw
        from pve_deepaudit import mvp02_scheduler as scheduler
        real_clock = scheduler._boottime_ns
        start = real_clock()
        shifted = lambda: real_clock()+900*a.NS
        for module in (scheduler,ex):
            clock = patch.object(module,"_boottime_ns",side_effect=shifted)
            clock.start()
            self.addCleanup(clock.stop)
        deadline = a._operator_deadline(start,ex._boot_id())
        manifest = self._admitted_test_manifest(deadline)
        base = self.folder/"partial"
        base.mkdir(mode=0o700)
        node = "fixture"
        window = {"node":node,"since":1700000000,"until":1700000000+90*86400}
        boundary = ex.Leaf(None,lambda:None)
        sample = dict(memory_kib=1024*1024,cpu_psi=0,memory_psi=0,io_psi=0,cpu_busy=0,load_per_cpu=0)
        blob = lambda value:json.dumps(value).encode()
        data = {"guest-nodes":blob([{"node":node,"status":"online"}]),"guest-resources":blob([]),
                "host-platform":b"Linux 6.8.12-pve x86_64\n",
                "pve-version":b"proxmox-ve: 8.4.0 (running kernel: 6.8.12-pve)\npve-manager: 8.4.1 (running version: 8.4.1/PRIVATE_SENTINEL)\n",
                "cpu":blob({"lscpu":[{"field":"Architecture:","data":"x86_64"},{"field":"CPU(s):","data":"4"}]}),
                "interfaces":blob([{"ifindex":1,"ifname":"lo"}]),
                "block-devices":blob({"blockdevices":[{"name":"zd0","type":"disk","size":10}]}),
                "host-block-transport":blob({"blockdevices":[{"name":"zd0","type":"disk","size":10}]}),
                "pve-storage-config":blob([{"storage":"local-zfs","type":"zfspool","pool":"tank/vmdata"}])}
        data["guest-nodes-final"] = data["guest-nodes"]
        data["guest-resources-final"] = data["guest-resources"]
        for page in c.PAGES:
            data[page] = b"[]"
        data[c.PAGES[0]] = blob([{"node":node,"type":"vzdump","starttime":window["since"],
            "upid":f"UPID:{node}:00000001:00000002:{window['since']:08X}:vzdump:100:PRIVATE_SENTINEL@pam:",
            "endtime":window["since"]+1,"status":"ERROR PRIVATE_SENTINEL"}])
        if full:
            boot=b"12345678-1234-1234-1234-123456789abc\n"
            snap=blob({"blockdevices":[{"name":"nvme0n1","kname":"nvme0n1","type":"disk","tran":"nvme","maj:min":"259:0","disk-seq":4}]})
            block=blob({"blockdevices":[{"name":"nvme0n1","type":"disk","tran":"nvme","rm":False,"children":[{"name":"nvme0n1p3","type":"part","fstype":"LVM2_member","children":[{"name":"pve-data_tdata","type":"lvm"}]}]}]})
            uid=lambda n:str(n)*6+("-"+str(n)*4)*5+"-"+str(n)*6
            lvm={"report":[{"pv":[{"pv_name":"/dev/nvme0n1p3","pv_uuid":uid(1),"vg_name":"pve","vg_uuid":uid(2),"pv_size":"1000","pv_free":"100","pv_attr":"a--"}],"vg":[{"vg_name":"pve","vg_uuid":uid(2),"vg_attr":"wz--n-","vg_size":"1000","vg_free":"100","pv_count":"1","lv_count":"1"}],"lv":[{"vg_name":"pve","vg_uuid":uid(2),"lv_name":"data","lv_uuid":uid(3),"lv_attr":"twi---tz--","lv_size":"800","pool_lv":""}],"pvseg":[],"seg":[]}]}
            service=b"pveproxy.service loaded active running PRIVATE_SENTINEL\n"
            netdev=b"Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n"
            nft=blob({"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"filter"}}]})
            data.update({"kernel":data["host-platform"],"host-os-release":b"ID=debian\nVERSION_ID=12\n",
                         "device-boot-before":boot,"device-boot-after":boot,"device-instance-before":snap,"device-instance-after":snap,
                         "host-block-transport":block,"block-devices":block,"systemd-units":service,
                         "host-memory":b"total used free shared buff/cache available\nMem: 1000 200 500 0 300 800\nSwap: 0 0 0\n",
                         "pve-node-status":blob({"uptime":123,"cpuinfo":{"cpus":4}}),"mdstat":b"Personalities : \nunused devices: <none>\n",
                         "cluster-status":blob([{"type":"cluster","quorate":1,"nodes":1}]),"ip-route":b"[]","ip-links":blob([{"ifname":"lo","ifindex":1}]),
                         "host-netdev":netdev,"bridge-vlan-runtime":b"[]","kernel-warnings":b"", "host-packages":b"bash\t5.2\tamd64\tii \t\n",
                         "host-service-files":b"pveproxy.service enabled\n","host-service-units":service,"host-timer-files":b"example.timer enabled\n","host-timer-units":b"example.timer loaded active waiting\n",
                         "host-process-names":b"systemd\n","host-listeners":b"tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n",
                         "host-mountinfo":b"1 1 0:1 / / rw - overlay overlay rw\n","host-process-executables":b"1 /usr/lib/systemd/systemd\n",
                         "usb-tree":b"/:  Bus 01.Port 1: Dev 1, Class=root_hub, Driver=xhci_hcd/2p, 480M\n",
                         "p2-dmi":b"Handle 0x0000, DMI type 0, 24 bytes\nBIOS Information\n\tVersion: 1.2\n\tRelease Date: 01/02/2024\nHandle 0x0001, DMI type 17, 40 bytes\nMemory Device\n\tSize: 16 GB\n\tSpeed: 3200 MT/s\n",
                         "p2-pci":b"0000:00:01.0 0106: 8086:1234 (rev 02)\n\tKernel driver in use: ahci\n","p2-usb-ids":b"[]","p2-sensors":blob({"chip":{"temp":{"temp1_input":42.5}}}),
                         "p2-zfs-properties":b"tank/data\tfilesystem\t100\t200\t50\t-\t0\t0\n","p2-zfs-snapshots":b"tank/data@s1\t10\t40\t1700000000\n",
                         "personal-zpool-list":b"tank\t100G\t20G\t80G\tONLINE\n","personal-zpool-status":b"  pool: tank\n state: ONLINE\n  scan: scrub repaired 0B in 00:01:00 with 0 errors\nconfig:\n        tank ONLINE 0 0 0\n          /dev/disk/by-id/PRIVATE_SENTINEL ONLINE 0 0 0\n",
                         "personal-zfs-list":b"tank/data\t10G\t80G\t/tank/data\n","personal-dm-info":b"vg-lv|253|0|LVM-PRIVATE_SENTINEL|L--w\n","personal-dm-deps":b"vg-lv: 1 dependencies : (8, 1)\n","personal-dm-status":b"vg-thin: 0 1024 thin-pool 1 9/10 20/100 - rw PRIVATE_SENTINEL\n",
                         ex.P2_LVM_OPERATION:blob({"state":"CAPTURED","devices":["nvme0n1p3"],"report":lvm}),"pve-backup-jobs":b"[]",
                         "p3-network-config":b'[{"iface":"lo","type":"eth"}]',"p3-dns":b'{"dns1":"192.0.2.53"}',"p3-firewall-options":(b'{"enable":1}' if firewall_incomplete else
                             b'{"enable":1,"ebtables":1,"nftables":0,"policy_in":"DROP","policy_out":"ACCEPT","policy_forward":"DROP"}'),
                         "p3-time":b'{"time":1700000000}',"p3-subscription":b'{"status":"notfound"}',"p3-repositories":b'{"files":[],"errors":[]}',
                         "p3-ipv6-runtime":b"[]","p3-uptime":b"86400.25 100.0\n","p3-time-sync":b"NTP=yes\nNTPSynchronized=yes\n","p3-kernel-log":b"",
                         "p3-nft-rules":nft,"personal-nft-tables":nft,"personal-nft-ruleset":nft,
                         ex.P3_NATIVE_PBS:blob(ex._p3_pbs_native_detail(lambda path:{"version":{"version":"4.2.0"},
                             "admin/datastore":[{"store":"s0"}],
                             "admin/datastore/s0/status":{} if pbs_capacity_missing else {"total":100,"used":40,"avail":60},
                             "admin/datastore/s0/namespace?max-depth=1":[]}[path],[],namespace_children=False,check=lambda:None))})
            for op in ("p3-sdn-vnets","p3-sdn-zones","p3-users","p3-roles","p3-acl","p3-ha","p3-replication"):
                data[op]=b"[]"
            for op in ("pressure-cpu","pressure-memory","pressure-io"):
                data[op]=b"some avg10=0.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
            for op,unit in ex.P3_FIREWALL_UNITS.items():
                data[op]=f"Id={unit}\nLoadState=loaded\nActiveState={'active' if op.endswith('nft') else 'inactive'}\nSubState={'running' if op.endswith('nft') else 'dead'}\n".encode()
            for i,unit in enumerate(raw.PERSONAL_UNITS):
                data[f"personal-unit-{i}"]=f"Id={unit}\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=1\nFragmentPath=/etc/systemd/system/PRIVATE_SENTINEL.service\n".encode()
        if guest:
            self.assertTrue(full)
            data["guest-resources"] = data["guest-resources-final"] = blob([
                {"vmid":100,"type":"lxc","node":node,"status":"running"}])
            data.update({"g000-kernel-read":b"Linux 6.1 x86_64\n",
                         "g000-os-read":b"ID=debian\nVERSION_ID=12\n",
                         "g000-init-kind-read":b"systemd\n",
                         "g000-packages-read":b"bash\t5.2\tamd64\tii \t\nprocps\t1\tamd64\tii \t\niproute2\t1\tamd64\tii \t\ncoreutils\t1\tamd64\tii \t\n",
                         "g000-service-files-read":data["host-service-files"],
                         "g000-service-units-read":data["host-service-units"],
                         "g000-timer-files-read":data["host-timer-files"],
                         "g000-timer-units-read":data["host-timer-units"],
                         "g000-process-names-read":data["host-process-names"],
                         "g000-interfaces-read":data["interfaces"],
                         "g000-listeners-read":data["host-listeners"],
                         "g000-mountinfo-read":data["host-mountinfo"],
                         "g000-process-executables-read":b"1 /opt/PRIVATE_SENTINEL/python3\n",
                         "x000-p3-snapshot":b"[]","x000-p3-pending":b"[]"})
        if w2:
            data["host-packages"] = b"pve-manager\t8.4.1\tall\tii \t\npve-container\t5.2.6\tamd64\tii \t\n"
            data["x000-w2-current-config"] = blob({"digest":"a"*40,"vmid":100,"memory":512,"sshkeys":"PRIVATE_SENTINEL"})
            data["x000-p3-pending"] = blob([{"key":"memory","value":512,"pending":1024}])
        @contextmanager
        def leaf(**kwargs):
            self.assertIs(kwargs["deadline"],deadline)
            yield boundary
        def capture(fd,**kwargs):
            dispatch = kwargs["expected_dispatch"]
            kind = c.projection_kind(dispatch)
            value = data.get(dispatch.operation)
            if guest and kind in ("guard-config","guard-status"):
                value = blob({"digest":"a"*40,"vmid":100, **({"memory":1024,"sshkeys":"PRIVATE_SENTINEL"} if w2 else {})}) if kind=="guard-config" else blob({"vmid":100,"status":"running","pid":10,"uptime":100, **({"mem":1234567} if w2 else {})})
            profile = None
            if w2 and kind in ("guard-config", "guard-status", "p3-pending", ex.W2_CURRENT):
                profile = c._w2_saved_release_profile(fd, "lxc", node=node)
                if kind == "guard-status" and c._w2_status_pid(fd, kwargs["plan"], dispatch.argv, dispatch.operation, kwargs["route_index"]) is None:
                    profile = None
            if w2 and kind == ex.W2_WORKLOAD:
                self.assertEqual(dispatch.argv, ("@w2-workload-native", node, "lxc", "100"))
                checked, projection, command = ex._prepare_registered_worker(fd,node=node,window=window,operation=dispatch.operation,plan=kwargs["plan"],route_index=kwargs["route_index"],native=True,native_boot=manifest["boot"])
                self.assertEqual((checked, projection), (dispatch, kind))
                self.assertIn("_native_w2_workload_worker", command[-2])
                self.assertEqual(json.loads(command[-1]), [["lxc","5.2.6"],["lxc",100],10,manifest["boot"]])
                value = json.dumps({"state":"OBSERVED_RUNTIME", "fixture_only":False,"guest":"lxc","release":"5.2.6",
                    "before_after_match":True,"ancestry_complete":True,"attribution_verified":True,"ancestor_limits_verified":False,
                    "shared_ancestor_quota_dedicated":False,"memory_events_scope":"UNKNOWN",
                    "local_fields":ex._w2_cgroup_fixture({"memory.current":"1234567"})["fields"],
                    "ancestor_hard_controls":[{k: {"state":"NOT_OBSERVED"} for k in ex._W2_HARD_CONTROLS}]},sort_keys=True,separators=(",", ":")).encode()
            receipt = {"state":"PARTIAL","reason":"ACCESS_UNAVAILABLE","returncode":None,
                       "released":False,"host_containment_verified":False,"streams":{}}
            if value is not None:
                try:
                    state, projected = (ex._w2_registered_projection(kind,value,node=node,release=profile,vmid=100,pid=10) if profile else ex._project_stdout(kind,value,node=node))
                except Exception as error:
                    raise AssertionError((dispatch.operation,kind,str(error))) from error
                self.assertEqual(state,"SUCCESS")
                receipt.update(state="OBSERVED",reason="COMMAND_COMPLETE",returncode=0,
                               released=True,host_containment_verified=True)
                for name, payload in (("stdout",projected),("stderr",b"")):
                    sink = raw._SegmentSink(fd,dispatch.operation+"."+name,ex.SEGMENT)
                    try:
                        sink.append(payload)
                        sink.finish()
                    finally:
                        sink.close()
                    receipt["streams"][name] = {"bytes":len(payload),"sha256":hashlib.sha256(payload).hexdigest(),"parts":sink.parts}
                receipt["projection"] = {"kind":kind,"state":state,"input_stdout_bytes":len(value),
                    "input_stderr_bytes":0,"input_stdout_sha256":None if profile else hashlib.sha256(value).hexdigest(),
                    "projected_stdout_sha256":hashlib.sha256(projected).hexdigest(),"source_bytes_retained":False}
            return {"dispatch":dispatch,"projection_kind":kind,"capture":receipt,
                    "outcome":ex.production_failure(receipt,family=dispatch.family)}
        token = a._ACTIVE.set((manifest,a._canonical(manifest),deadline))
        try:
            with patch.object(a,"native_target_identity",return_value=(node,manifest["target_sha256"])), \
                 patch.object(ex,"delegated_leaf",side_effect=leaf), \
                 patch.object(boundary,"check_limits"),patch.object(boundary,"usage",return_value=0), \
                 patch.object(boundary,"populated",return_value=False),patch.object(boundary,"set_rate"), \
                 patch.object(boundary,"attach"), \
                 patch.object(ex.KernelPressureSampler,"sample",autospec=True,side_effect=lambda self,elapsed:(elapsed,sample)), \
                 patch.object(ex.os,"fstatvfs",return_value=SimpleNamespace(f_blocks=5242880,f_bavail=2621440,f_frsize=4096)), \
                 patch.object(ex,"_capture_registered_candidate",side_effect=capture):
                receipt = c._run_native_session(base,manifest,deadline,node=node,window=window)
        finally:
            a._ACTIVE.reset(token)
        path = base/manifest["session"]
        expected_success = full and not pbs_capacity_missing and not firewall_incomplete
        if expected_success and receipt["exit_code"]!=0:
            debug=[]
            for f in sorted(path.glob("disposition-*.json")):
                row=json.loads(f.read_text())
                if row["state"] not in ("OBSERVED","NOT_APPLICABLE"):
                    for p in path.glob("plan-*.json"):
                        plan=json.loads(p.read_text())
                        if plan["unit"]["key"]==row["key"]:debug.append((plan["source"],row["reason"]))
            self.fail(repr(debug))
        self.assertEqual(receipt["exit_code"],0 if expected_success else 1)
        self.assertTrue(receipt["integrity_verified"])
        self.assertFalse(receipt["full_inventory_verified"])
        self.assertEqual(receipt["audit_status"],"BOUNDED_SUCCESS" if expected_success else "PARTIAL")
        if full:
            dispositions = {r["source"]:r for r in (json.loads(f.read_text()) for f in path.glob("disposition-*.json"))}
            self.assertEqual(dispositions[ex.P3_NATIVE_PBS]["state"],"PARTIAL" if pbs_capacity_missing else "OBSERVED")
            self.assertEqual(dispositions["p3-firewall-options"]["state"],"PARTIAL" if firewall_incomplete else "OBSERVED")
        self.assertGreaterEqual(json.loads((path/"manifest.json").read_text())["collection_started_elapsed_ns"],900*a.NS)
        self.assertEqual(json.loads((path/"host-report.json").read_text())["pve_version"]["pve-manager"],"8.4.1")
        pages = json.loads((path/"page-coverage.json").read_text())
        self.assertTrue(pages["all_fixed_pages_qualified"])
        self.assertEqual(pages["coverage"],"WINDOW_END_OBSERVED_NOT_SNAPSHOT")
        self.assertFalse(pages["full_history_verified"])
        self.assertEqual([r["qualified_row_count"] for r in pages["pages"]],[1]+[0]*19)
        report = json.loads((path/"host-report.json").read_text())
        self.assertEqual(report["host_control_detail"]["backup_task_index"]["outcomes"]["FAILED"],1)
        if guest:
            observed = json.loads((path/"guest-000.json").read_text())
            self.assertEqual(observed["operations"]["process-executables"],"OBSERVED")
            runtime = observed["observations"]["runtime_executables"]
            self.assertEqual(runtime["path_categories"],{"OPT":1})
            self.assertEqual(runtime["runtime_basename_counts"],{"python3":1})
            self.assertFalse(runtime["process_identity_verified"])
            self.assertEqual(observed["personal_runtime_paths"]["process_paths"],[])
        if w2:
            w = observed["w2_native"]
            self.assertTrue(w["additional_actual_fields_authorized"])
            self.assertFalse(w["synthetic_schema_only"])
            self.assertEqual(w["declaration"]["typed_fields"]["memory"]["value"],1024*1024**2)
            self.assertEqual(w["current_configuration"]["fields"]["memory"]["value"],512*1024**2)
            self.assertTrue(w["current_configuration_verified"])
            self.assertFalse(w["current_configuration"]["effective_configuration_verified"])
            self.assertEqual(w["workload"]["sample"]["local_fields"]["memory.current"]["value"],1234567)
            self.assertTrue(w["workload"]["cgroup_attribution_verified"])
            self.assertFalse(w["workload"]["ancestor_limits_verified"])
            self.assertEqual(w["runtime_gauges"]["fields"]["mem"]["value"],1234567)
            self.assertEqual(w["pending_typed"]["rows"][0]["state"],"PENDING_CHANGE")
            starts = {f.name:json.loads(f.read_text()) for f in path.glob("*.start.json")}
            self.assertLess(starts["host-packages.start.json"]["sequence"],starts["g000-generation-pre-config.start.json"]["sequence"])
            self.assertEqual(sum(x["operation"]=="host-packages" for x in starts.values()),1)
            for op in ("g000-generation-pre-config","x000-w2-current-config","x000-p3-pending"):
                self.assertIsNone(json.loads((path/(op+".capture.json")).read_text())["projection"]["input_stdout_sha256"])
            import os
            dfd = os.open(path,os.O_RDONLY|os.O_DIRECTORY)
            try:
                self.assertNotIn("_w2",raw._guest_json(dfd,"g000-generation-pre-status",ex.SEGMENT))
            finally:
                os.close(dfd)
            from pve_deepaudit.ai_audit_tools import export_safe_bundle
            safe_dir = self.folder/"safe-denied"; safe_dir.mkdir(mode=0o700)
            with self.assertRaises((ValueError,raw.LocalAuditError,OSError)):
                raw.write_local_safe_bundle(path,safe_dir)
            with self.assertRaises(ValueError):
                export_safe_bundle(path,safe_dir)
            self.assertEqual(list(safe_dir.iterdir()),[])
            # W5 consumes the exact verified Native ledger, with an independently
            # supplied admission digest and explicit guest generation, not a report alone.
            expectation = self.folder/"expected"; expectation.mkdir(mode=0o700)
            output = self.folder/"comparison"; output.mkdir(mode=0o700)
            def check(kind, selector, field, phase, unit, value, generation=None):
                return dict(kind=kind,selector=selector,field=field,phase=phase,unit=unit,value=value,generation=generation)
            generation = observed["generation"]
            checks = [check("guest","lxc:100","memory","declared","bytes",1024**3,generation),
                      check("guest","lxc:100","memory","current","bytes",1024**3,generation),
                      check("guest","lxc:100","memory","pending","bytes",1024**3,generation),
                      check("guest","lxc:100","mem","runtime","bytes",1234567,generation),
                      check("guest","lxc:100","memory","effective","bytes",1024**3,generation),
                      check("workload","lxc:100","memory.current","runtime","bytes",1234567,generation),
                      check("workload","lxc:100","memory.max","effective","bytes",1024**3,generation),
                      check("pbs","server","version","runtime",None,"4.2.0"),
                      check("pbs","store-0","used","runtime","bytes",40),
                      check("firewall","cluster","nftables","declared",None,False),
                      check("host","node","pve-manager","runtime",None,"8.4.1")]
            doc = {"schema":"pve-deepaudit-local-expected-v1", "session":path.name,
                   "manifest_sha256":hashlib.sha256((path/"manifest.json").read_bytes()).hexdigest(),
                   "admission_sha256":receipt["admission_sha256"],"fixture_only":False,"node":node,"checks":checks}
            manifest_path = expectation/"expected.json"
            manifest_path.write_bytes(raw._metadata_bytes(doc)); manifest_path.chmod(0o600)
            result = raw.write_local_comparison(expectation,path,output,expected=True)
            comparison = json.loads((result/"comparison.json").read_text())
            self.assertEqual([row["state"] for row in comparison["checks"]],
                ["MATCH","DIFFERENT","MATCH","MATCH","UNKNOWN","MATCH","UNKNOWN","MATCH","MATCH","MATCH","MATCH"])
            self.assertFalse(comparison["fixture_only"])
            self.assertFalse(comparison["identity_verified"])
            self.assertTrue(raw.verify_local_comparison(result,expectation,path,expected=True)["projection_verified"])
            with self.assertRaises(ValueError):export_safe_bundle(result,safe_dir)
            self.assertEqual(list(safe_dir.iterdir()),[])
            manifest_path.write_bytes(raw._metadata_bytes({**doc,"admission_sha256":"0"*64}))
            with self.assertRaises(raw.LocalAuditError):raw.compare_local_runs(expectation,path,expected=True)
        self.assertEqual(c.verify_native_session(path,expected_admission_sha256=receipt["admission_sha256"]),
                         {k:v for k,v in receipt.items() if k!="replay"})
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(f.read_bytes() for f in path.iterdir()))
        # R07: export the real independently replayed session, not a mock ZIP.
        import zipfile
        snapshot = {f.name: f.read_bytes() for f in path.iterdir()}
        pins = dict(session=receipt["session"],commit=receipt["commit"],
                    admission_sha256=receipt["admission_sha256"],receipt_sha256=ex._digest(receipt))
        with patch.object(ex.os,"fstatvfs",return_value=SimpleNamespace(f_blocks=5242880,f_bavail=2621440,f_frsize=4096)):
            descriptor = c.export_native_session(base,**pins)
            with self.assertRaises(raw.LocalAuditError):
                c.export_native_session(base,**pins)
        archive = base/descriptor["archive_name"]
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),descriptor["archive_sha256"])
        self.assertEqual(archive.stat().st_mode & 0o777,0o600)
        with zipfile.ZipFile(archive) as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(json.loads(z.read("receipt.json")),receipt)
            self.assertEqual({f.removeprefix("session/"):z.read(f) for f in z.namelist() if f.startswith("session/")},snapshot)
        self.assertEqual({f.name:f.read_bytes() for f in path.iterdir()},snapshot)
        if guest:
            import sys
            from types import SimpleNamespace
            with patch.object(sys,"path",[str(Path(__file__).resolve().parents[1]/"ops/native"),*sys.path]):
                import native_remote_transfer as client
            # Transfer only the actual server-generated ZIP; replace the
            # network boundary, not the client receipt/archive verifier.
            stage=base/"pc-fixture";stage.mkdir(mode=0o700)
            descriptor_path=base/(manifest["session"]+"-native-archive.json")
            receipt_path=base/(manifest["session"]+"-native-verification.json")
            args=SimpleNamespace(command="fetch-only",receipt=str(receipt_path),descriptor=str(descriptor_path))
            def receive(doc,folder,desc,end):
                self.assertEqual(desc,descriptor)
                dest=folder/"received.zip"
                shutil.copyfile(archive,dest);dest.chmod(0o600)
                return dest
            with patch.object(client,"private_path"),patch.object(client,"_deep_stage",return_value=({},stage)), \
                 patch.object(client,"deep_download",side_effect=receive),patch.object(client,"_deep_ssh") as ssh:
                result,code=client.deep_run(args)
            self.assertEqual(code,0)
            self.assertEqual(result["status"],"VERIFIED_PRIVATE_AUDIT_DOWNLOAD")
            self.assertEqual((stage/descriptor["archive_name"]).read_bytes(),archive.read_bytes())
            self.assertFalse(result["automatic_audit_retry"])
            ssh.assert_not_called()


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
