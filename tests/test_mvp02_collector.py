"""C06 source identity, round-first planning and sealed offline replay."""
import errno
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pve_deepaudit import local_audit as raw, mvp02_collector as c, mvp02_local_audit as deep
from pve_deepaudit import mvp02_execution as ex
from pve_deepaudit.admin_readonly_runtime import _NODES, _RESOURCES, _target_path, fixed_lxc_argv, Operation
from pve_deepaudit.mvp02_scheduler import FairPlan, SessionDeadline


def blob(obj):
    return json.dumps(obj).encode()


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.window = {"node": "fixture", "since": 1700000000, "until": 1700000000+90*86400}
        geometry = patch.object(ex.os, "fstatvfs", return_value=SimpleNamespace(f_blocks=5242880, f_bavail=2621440, f_frsize=4096))
        geometry.start()
        self.addCleanup(geometry.stop)

    def fixtures(self, running=1, stopped=0, kind="lxc"):
        rows = [{"vmid": 100+i, "type": kind, "node": "fixture", "status": "running" if i < running else "stopped"} for i in range(running+stopped)]
        nodes = [{"node": "fixture", "status": "online"}]
        data = {_NODES: blob(nodes), _RESOURCES: blob(rows)}
        for i, row in enumerate(rows):
            t = {"vmid": str(row["vmid"]), "type": kind, "route": "pct", "state": "running", "reason": "candidate-only"}
            data[_target_path("fixture", t, "config")] = blob({"digest": "a"*40})
            data[_target_path("fixture", t, "status/current")] = blob({"status": "running", "pid": i+1, "uptime": 10, "vmid": row["vmid"]})
            if kind == "lxc":
                data[fixed_lxc_argv(t, Operation.KERNEL)] = b"Linux 6.1 x86_64\n"
                data[fixed_lxc_argv(t, Operation.OS)] = b"ID=debian\nVERSION_ID=12\n"
        data[raw._fixed_host_vectors("host-block-transport", v2=False, window=self.window)[0]] = blob({"blockdevices": [{"name": "zd0", "type": "disk", "size": 10}]})
        return nodes, rows, data

    def run_case(self, data, **kwargs):
        with patch.object(ex, "_memory_ready", return_value=True):
            return c.run_fixture(self.base, node="fixture", window=self.window, fixtures=data, **kwargs)

    def test_projected_backup_task_page_privacy_and_coverage(self):
        kind = ex.BACKUP_TASK_PROJECTION
        start = self.window["since"]+10
        row = {"node":"fixture","type":"vzdump","starttime":start,"endtime":start+1,
               "upid":f"UPID:fixture:00000001:00000002:{start:08X}:vzdump:100:PRIVATE_PRINCIPAL@pam:",
               "status":"ERROR PRIVATE_MESSAGE","extra":"PRIVATE_FIELD"}
        state, page = ex._project_stdout(kind,blob([row]),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(ex._verify_projected_stdout(kind,page,node="fixture"))
        self.assertNotIn(b"PRIVATE_",page)
        self.assertNotIn(b"UPID",page)
        empty = ex._project_stdout(kind,b"[]",node="fixture")[1]
        pages = dict.fromkeys(c.PAGES,empty)
        pages[c.PAGES[0]] = page
        summary, rows, pagination = c._projected_backup_observations(pages,self.window)
        self.assertEqual(summary["coverage"],"WINDOW_END_OBSERVED_NOT_SNAPSHOT")
        self.assertEqual(summary["outcomes"]["FAILED"],1)
        self.assertFalse(summary["snapshot_complete"])
        self.assertEqual(pagination["page_counts_observed"],[1]+[0]*19)
        self.assertEqual(rows[0]["state"],"FAILED")
        for op in c.PAGES:
            dispatch, projected = c.production_dispatch(None,node="fixture",window=self.window,operation=op)
            self.assertIsNotNone(dispatch.argv)
            self.assertEqual(projected,kind)
        pages[c.PAGES[1]] = page
        summary, _, _ = c._projected_backup_observations(pages,self.window)
        self.assertEqual(summary["duplicate_keys"],1)
        self.assertEqual(summary["coverage"],"PARTIAL")
        changed = json.loads(page)
        changed["rows"][0]["starttime"] = self.window["since"]-1
        self.assertRaises(ValueError,ex._backup_task_page_rows, json.dumps(changed,sort_keys=True,separators=(",",":")).encode(),window=self.window)
        with self.assertRaises(ValueError):
            ex._project_stdout(kind,blob([{**row,"node":"other"}]),node="fixture")
        changed = json.loads(page)
        changed["rows"][0]["extra"] = "private"
        self.assertFalse(ex._verify_projected_stdout(kind,json.dumps(changed,sort_keys=True,separators=(",",":")).encode(),node="fixture"))

    def test_canonical_ledger_chain_reuses_exact_normalized_bytes(self):
        fd = raw._private_dir(self.base)
        try:
            record = {2: ["x"], 10: {"z": 1, "a": True}}
            normalized = json.loads(raw._metadata_bytes(record))
            ledger = c.Ledger(fd, fixtures={})
            ledger.put("record.json", record)
            expected = ex._chain("0" * 64, normalized)
            self.assertEqual(ledger.chain, expected)
            self.assertEqual(ledger.stored, ((len(raw._metadata_bytes(normalized))+4095)//4096)*4096+4096)
            self.assertEqual((self.base/"record.json").read_bytes(), raw._metadata_bytes(normalized))
            replay = c.Ledger(fd)
            replay.put("record.json", record)
            self.assertEqual(replay.chain, expected)
            with self.assertRaisesRegex(raw.LocalAuditError, "replay mismatch"):
                c.Ledger(fd).put("record.json", {2: ["changed"], 10: {"z": 1, "a": True}})
        finally:
            os.close(fd)

    def test_c06_row_projection_does_not_construct_discarded_envelope(self):
        _, _, data = self.fixtures(0, 1)
        path = self.run_case(data)
        # Compare the exact same row computation with and without the unused
        # legacy envelope; retain all source reads and the regular C06 replay.
        fd = raw._private_dir(path)
        try:
            manifest = c._read_manifest(fd, path)
            inventory = deep._c06_inventory(raw._guest_json(fd, "guest-nodes", ex.SEGMENT),
                raw._guest_json(fd, "guest-resources", ex.SEGMENT), manifest["node"])
            source = raw._meta(fd, "guest-resources.result.json")["streams"]["stdout"]["sha256"]
            plan = dict(node=manifest["node"], inventory=inventory, origin_run=manifest["session"],
                origin_inventory_sha256=source, projection_profile=deep.PROFILE, collector_profile=c.PROFILE,
                metadata_profile=raw.GUEST_METADATA_PROFILE, qga_metadata_profile=raw.QGA_DIRECT_PROFILE,
                runtime_profile=raw.GUEST_RUNTIME_PROFILE, partition_profile=raw.PARTITION_PROFILE,
                appliance_profile=raw.GUEST_APPLIANCE_PROFILE)
            verdict = {"schema": deep.SCHEMA_GUEST, "guest_plan": plan, "segment_bytes": ex.SEGMENT,
                "outcomes": {}, "integrity_verified": True, "source_observed_sha256": "a" * 64,
                "stop_reason": "PLAN_EXHAUSTED"}
            key = "lxc:100"
            expected = deep._project_guest_ledger(fd, verdict, only=key)["guests"]
            with patch.object(deep, "_source_digest", side_effect=AssertionError("unused envelope digest")):
                self.assertEqual(deep._project_guest_ledger(fd, verdict, only=key, rows_only=True), expected)
            with self.assertRaises(raw.LocalAuditError):
                deep._project_guest_ledger(fd, verdict, rows_only=True)
        finally:
            os.close(fd)

    def test_r0_r5_fixed_routes_and_replay(self):
        _, _, data = self.fixtures(2, 1)
        path = self.run_case(data)
        report = c.verify_session(path)
        self.assertEqual((report["discovered"], report["eligible"], report["block_rows"]), (3, 2, 1))
        self.assertTrue(report["integrity_verified"])
        self.assertFalse(report["full_inventory_verified"])
        self.assertFalse(report["actual_pve"])
        rows = [json.loads(p.read_text()) for p in sorted(path.glob("guest-[0-9][0-9][0-9].json"))]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["observations"]["platform"]["distribution_id"] == "debian" for r in rows[:2]))
        unit_rows = [json.loads(p.read_text()) for p in sorted(path.glob("unit-*.json"))]
        plan = {d["unit"]["key"]: d["unit"] for d in (json.loads(p.read_text()) for p in path.glob("plan-*.json"))}
        self.assertEqual([plan[d["key"]]["stage"] for d in unit_rows], sorted(plan[d["key"]]["stage"] for d in unit_rows))
        part = next(path.glob("g000-kernel-read.stdout.part-*"))
        part.write_bytes(b"changed")
        with self.assertRaises(raw.LocalAuditError):
            c.verify_session(path)

    def test_t18_large_plan_all_targets(self):
        nodes, rows, _ = self.fixtures(64, 3, "qemu")
        inventory = raw._guest_inventory(nodes, rows, "fixture")
        plan = dict(node="fixture", inventory=inventory, origin_run="run-"+"0"*32, origin_inventory_sha256="a"*64,
                    projection_profile=deep.PROFILE, collector_profile=c.PROFILE, metadata_profile=raw.GUEST_METADATA_PROFILE,
                    qga_metadata_profile=raw.QGA_DIRECT_PROFILE, runtime_profile=raw.GUEST_RUNTIME_PROFILE,
                    partition_profile=raw.PARTITION_PROFILE)
        generations = {t["type"]+":"+t["vmid"]: "generation" for t in deep._guest_routes(plan)}
        work = c.build_plan(plan, generations, "boot")
        self.assertGreater(len(work), 900)
        self.assertEqual(len(deep._guest_selected(plan)), 64)
        self.assertEqual(len({w.unit.key for w in work}), len(work))
        fair = FairPlan([w.unit for w in work], deadline=SessionDeadline(clock_ns=lambda: 0))
        first = []
        for _ in range(68):
            unit = fair.next_unit()
            first.append(unit.target)
            fair.settle(unit.key, "OBSERVED")
        self.assertEqual(set(first), {"host", *generations})

    def test_t21_generation_change_blocks_guest_not_host(self):
        _, _, data = self.fixtures(2)
        t = {"type": "lxc", "vmid": "100"}
        data[_target_path("fixture", t, "config")] = (blob({"digest":"a"*40}), blob({"digest":"b"*40}))
        path = self.run_case(data)
        report = c.verify_session(path)
        self.assertGreater(report["counts"]["NOT_ATTEMPTED"], 0)
        self.assertIsNone(json.loads((path/"g000-kernel-read.start.json").read_text())["argv"])
        self.assertIsNotNone(json.loads((path/"g001-kernel-read.start.json").read_text())["argv"])
        self.assertTrue((path/"backup-task-page-19.result.json").exists())

    def test_t21_final_inventory_drift_is_evidence_not_readmission(self):
        _, rows, data = self.fixtures(0, 3)
        final = [dict(rows[0], status="running"), dict(rows[1], type="qemu"),
                 dict(rows[2], vmid=103)]
        data[_RESOURCES] = (blob(rows), blob(final))
        path = self.run_case(data)
        report = c.verify_session(path)
        self.assertEqual(report["inventory_drift_state"], "DRIFT_OBSERVED")
        drift = json.loads((path/"inventory-drift.json").read_text())
        self.assertEqual(drift["counts"], {"STATE_CHANGED":1,"TYPE_CHANGED":1,"REMOVED":1,"ADDED":1})
        self.assertFalse(drift["snapshot_verified"])
        self.assertFalse(drift["new_work_admitted"])
        self.assertEqual(report["eligible"], 0)
        self.assertNotEqual(drift["evidence"]["guest-resources"]["stdout_sha256"],
                            drift["evidence"]["guest-resources-final"]["stdout_sha256"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        page = path/"inventory-drift-page-000000.json"
        doc = json.loads(page.read_text())
        doc["rows"][0]["state"] = "UNCHANGED"
        page.write_text(json.dumps(doc))
        with self.assertRaises(raw.LocalAuditError):
            c.verify_session(path)

    def test_t21_missing_final_inventory_is_unknown(self):
        _, rows, data = self.fixtures(0, 1)
        data[_RESOURCES] = (blob(rows), None)
        path = self.run_case(data)
        self.assertEqual(c.verify_session(path)["inventory_drift_state"], "UNKNOWN")
        drift = json.loads((path/"inventory-drift.json").read_text())
        self.assertIsNone(drift["final_count"])
        self.assertEqual(drift["counts"], {"FINAL_UNKNOWN":1})

    def test_t22_successful_but_malformed_page_not_qualified(self):
        _, _, data = self.fixtures(0)
        for op in c.PAGES:
            data[raw._fixed_host_vectors(op, v2=False, window=self.window)[0]] = blob([])
        data[raw._fixed_host_vectors(c.PAGES[1], v2=False, window=self.window)[0]] = b"invalid"
        path = self.run_case(data)
        page = json.loads((path/"page-coverage.json").read_text())
        self.assertTrue(page["all_fixed_pages_captured"])
        self.assertFalse(page["all_fixed_pages_qualified"])
        self.assertIsNone(page["pages"][1]["qualified_row_count"])
        self.assertEqual(page["coverage"], "PARTIAL")
        self.assertTrue(c.verify_session(path)["integrity_verified"])

    def test_bounded_i06_fixture_transport(self):
        _, _, data = self.fixtures(0)
        path = self.run_case(data, bounded=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        self.assertTrue(json.loads((path/"manifest.json").read_text())["bounded_fixture"])

    def test_delegated_fixture_does_not_fallback(self):
        _, _, data = self.fixtures(0)
        with patch.object(ex, "delegated_leaf", side_effect=raw.LocalAuditError("delegation unavailable")), \
                patch.object(ex, "_fixture_group") as fallback:
            with self.assertRaisesRegex(raw.LocalAuditError, "delegation unavailable"):
                self.run_case(data, bounded=True, delegated=True)
            fallback.assert_not_called()
        with self.assertRaisesRegex(raw.LocalAuditError, "fixture admission denied"):
            self.run_case(data, delegated=True)

    def test_r0_missing_inventory_fails_explicitly(self):
        _, _, data = self.fixtures(0)
        del data[_RESOURCES]
        with self.assertRaisesRegex(raw.LocalAuditError, "C06 authoritative inventory unverified"):
            self.run_case(data)
        path = next(self.base.glob("run-*"))
        self.assertFalse((path / "report.json").exists())
        self.assertEqual(json.loads((path / "guest-resources.result.json").read_text())["state"], "ACCESS_UNAVAILABLE")

    def test_checkpoint_receipt_and_page_evidence(self):
        _, _, data = self.fixtures(0)
        path = self.run_case(data)
        result = c.verify_session(path)
        self.assertGreater(result["batch_count"], 1)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        page = json.loads((path / "page-coverage.json").read_text())
        self.assertEqual(len(page["pages"]), len(c.PAGES))
        self.assertFalse(page["full_history_verified"])
        self.assertFalse(page["all_fixed_pages_captured"])
        records = [json.loads(p.read_text()) for p in path.glob("disposition-*.json")]
        row = next(r for r in records if r["source"] == "host-block-transport")
        self.assertEqual(row["evidence"][0]["sha256"], ex._digest(json.loads((path / row["evidence"][0]["record"]).read_text())))
        checkpoint = next(path.glob("batch-*.json"))
        doc = json.loads(checkpoint.read_text())
        doc["previous_checkpoint"] = "f" * 64
        checkpoint.write_text(json.dumps(doc))
        with self.assertRaises(raw.LocalAuditError):
            c.verify_session(path)

    def test_pressure_policy_cooldown_and_fail_closed(self):
        sample = dict(memory_kib=1024*1024, cpu_psi=0, memory_psi=0, io_psi=0, cpu_busy=0, load_per_cpu=0)
        controller = c.PressureRate()
        self.assertEqual(controller.decide({**sample, "cpu_psi": 2000}, 0), 10)
        for second in (1, 15, 30):
            self.assertEqual(controller.decide(sample, second * ex.NS), 10)
        self.assertEqual(controller.decide(sample, 31 * ex.NS), 25)
        self.assertEqual(controller.decide({**sample, "memory_kib": 1}, 32 * ex.NS), 0)
        self.assertEqual(controller.decide(None, 33 * ex.NS), 0)
        with self.assertRaises(raw.LocalAuditError):
            controller.decide(sample, 0)

    def test_pressure_stop_seals_prefix_without_retry(self):
        _, _, data = self.fixtures(0)
        sample = dict(memory_kib=1024*1024, cpu_psi=2000, memory_psi=0, io_psi=0, cpu_busy=0, load_per_cpu=0)
        path = self.run_case(data, bounded=True, pressure_samples={0: sample})
        result = c.verify_session(path)
        self.assertEqual(result["stop_reason"], "RESOURCE_PRESSURE")
        self.assertEqual(result["completed_operations"], 1)
        self.assertFalse((path / "guest-resources.start.json").exists())
        self.assertFalse((path / "report.json").exists())
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        self.assertEqual(json.loads((path / "pressure-000000.json").read_text())["requested_rate"], 10)
        self.assertFalse(json.loads((path / "pressure-000000.json").read_text())["kernel_readback_recorded"])
        self.assertEqual(json.loads((path / "pressure-000001.json").read_text())["requested_rate"], 0)

    def test_kernel_pressure_admission_and_replay(self):
        _, _, data = self.fixtures(0)
        sample = dict(memory_kib=1024*1024, cpu_psi=0, memory_psi=0,
                      io_psi=0, cpu_busy=0, load_per_cpu=0)
        # Stub fixed summary observations; replay must never sample host.
        with patch.object(ex.KernelPressureSampler, "sample", autospec=True,
                          side_effect=lambda self, elapsed: (elapsed, sample)):
            path = self.run_case(data, bounded=True, kernel_pressure=True)
        report = c.verify_session(path)
        self.assertTrue(report["integrity_verified"])
        self.assertTrue(json.loads((path / "manifest.json").read_text())["kernel_pressure"])
        observation = json.loads((path / "pressure-000000.json").read_text())
        self.assertFalse(observation["synthetic_sample"])
        self.assertEqual(observation["samples"][0]["sample"], sample)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        with self.assertRaises(raw.LocalAuditError):
            self.run_case(data, kernel_pressure=True)
        with self.assertRaises(raw.LocalAuditError):
            self.run_case(data, bounded=True, kernel_pressure=True, pressure_samples={})

    def test_post_plan_pressure_stop_has_all_dispositions(self):
        _, _, data = self.fixtures(0)
        with patch.object(ex, "_memory_ready", side_effect=[True, True, False]):
            path = c.run_fixture(self.base, node="fixture", window=self.window, fixtures=data, bounded=True)
        report = c.verify_session(path)
        self.assertEqual(report["stop_reason"], "RESOURCE_PRESSURE")
        self.assertTrue(report["plan_complete"])
        self.assertEqual(sum(report["counts"].values()), report["planned"])
        self.assertEqual(len(list(path.glob("disposition-*.json"))), report["planned"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_r0_guard_stop_preserves_discovered_target_dispositions(self):
        _, _, data = self.fixtures(2, 1)
        with patch.object(ex, "_memory_ready", side_effect=[True, True, False]):
            path = c.run_fixture(self.base, node="fixture", window=self.window, fixtures=data, bounded=True)
        report = c.verify_session(path)
        self.assertEqual(report["stop_reason"], "RESOURCE_PRESSURE")
        self.assertFalse(report["plan_complete"])
        self.assertEqual(report["discovered"], 3)
        self.assertEqual(report["completed_operations"], 2)
        self.assertEqual(
            {row["target"]: (row["state"], row["reason"]) for row in report["unplanned_targets"]},
            {f"lxc:{i}": ("NOT_ATTEMPTED", "RESOURCE_PRESSURE") for i in range(100, 103)},
        )
        self.assertFalse((path / "g000-generation-pre-config.start.json").exists())
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_t21_t22_enospc_retains_committed_prefix_without_receipt(self):
        _, _, data = self.fixtures(0)
        original = raw._publish
        def publish(fd,name,doc):
            if name == "guest-resources.result.json":
                with patch.object(raw,"_write_all",side_effect=OSError(errno.ENOSPC,"synthetic")):
                    return original(fd,name,doc)
            return original(fd,name,doc)
        with patch.object(raw,"_publish",side_effect=publish):
            with self.assertRaises(ex.StorageInterrupted):
                self.run_case(data, projected=True)
        path = next(self.base.glob("run-*"))
        before = {p.name:p.read_bytes() for p in path.iterdir()}
        self.assertIn("guest-resources.result.json.pending",before)
        self.assertNotIn("guest-resources.result.json",before)
        self.assertFalse((self.base/(path.name+"-verification.json")).exists())
        proof = c.inspect_interrupted_session(path)
        self.assertEqual(proof["state"],"UNVERIFIED_INTERRUPTED")
        self.assertEqual(proof["replayed_results"],1)
        self.assertFalse(proof["resume_authorized"])
        self.assertFalse(proof["integrity_verified"])
        self.assertEqual(before,{p.name:p.read_bytes() for p in path.iterdir()})
        with self.assertRaises((raw.LocalAuditError,OSError)):
            c.verify_receipt(path)

    def test_t21_crash_after_rename_retains_publication_guard(self):
        _, _, data = self.fixtures(0)
        rename = raw._rename_noreplace
        def crash_after_rename(fd, source, destination):
            rename(fd, source, destination)
            if destination == "guest-resources.result.json":
                os._exit(73)
        with patch.object(raw,"_rename_noreplace",side_effect=crash_after_rename):
            with self.assertRaisesRegex(raw.LocalAuditError,"child failed"):
                ex._supervise_fixture(lambda:self.run_case(data,projected=True),
                    boundary=ex.FixtureGroup(),deadline=SessionDeadline(),policy=ex.Policy())
        path = next(self.base.glob("run-*"))
        self.assertTrue((path/"guest-resources.result.json").exists())
        self.assertTrue((path/("guest-resources.result.json"+raw._CHECKPOINT_SUFFIX)).exists())
        before = {p.name:p.read_bytes() for p in path.iterdir()}
        proof = c.inspect_interrupted_session(path)
        self.assertEqual(proof["state"],"UNVERIFIED_INTERRUPTED")
        self.assertEqual(proof["replayed_results"],1)
        self.assertEqual(proof["checkpointed_operations"],0)
        self.assertEqual(proof["validated_uncheckpointed_results"],1)
        self.assertFalse(proof["resume_authorized"])
        self.assertFalse((self.base/(path.name+"-verification.json")).exists())
        self.assertEqual(before,{p.name:p.read_bytes() for p in path.iterdir()})

    def test_t21_interrupted_inspection_denies_active_lock(self):
        import fcntl
        _, _, data = self.fixtures(0)
        path = self.run_case(data,projected=True)
        fd = raw._private_dir(self.base)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                c.inspect_interrupted_session(path)
        finally:
            os.close(fd)

    def test_t17_collection_cutoff_seals_before_first_capture(self):
        _, _, data = self.fixtures(0)
        original = c.SessionDeadline
        def expired(**kwargs):
            deadline = original(**kwargs)
            if not kwargs:
                deadline._start -= 82_800 * ex.NS
            return deadline
        with patch.object(c,"SessionDeadline",side_effect=expired):
            path = self.run_case(data, projected=True)
        proof = c.verify_session(path)
        self.assertEqual(proof["stop_reason"],"COLLECTION_CUTOFF")
        self.assertEqual(proof["completed_operations"],0)
        self.assertFalse((path/"guest-nodes.start.json").exists())
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_t21_report_without_receipt_does_not_promote_success(self):
        _, _, data = self.fixtures(0)
        path = self.run_case(data, projected=True)
        receipt = self.base/(path.name+"-verification.json")
        self.assertTrue(c.inspect_interrupted_session(path)["receipt_verified"])
        receipt.unlink()
        proof = c.inspect_interrupted_session(path)
        self.assertEqual(proof["state"],"SEALED_REPLAYABLE")
        self.assertFalse(proof["receipt_verified"])
        self.assertFalse(proof["integrity_verified"])
        self.assertFalse(receipt.exists())

    def test_storage_admission_stop_and_unsealed_extra_rejected(self):
        _, _, data = self.fixtures(0)
        with patch.object(ex, "_space", return_value=0):
            path = self.run_case(data)
        report = c.verify_session(path)
        self.assertEqual(report["stop_reason"], "STORAGE_LIMIT")
        self.assertEqual(report["completed_operations"], 0)
        self.assertFalse((path / "guest-nodes.start.json").exists())
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        (path / "unexpected.pending").write_bytes(b"interrupted")
        with self.assertRaises(raw.LocalAuditError):
            c.verify_session(path)

    def test_large_discovery_retains_all_target_dispositions(self):
        # Actual sealed collector + independent replay, not only plan construction.
        _, rows, data = self.fixtures(0, 1002)
        rows[-1]["status"] = "running"
        data[_RESOURCES] = blob(rows)
        path = self.run_case(data)
        result = c.verify_session(path)
        self.assertEqual(result["stop_reason"], "PLAN_EXHAUSTED")
        self.assertEqual((result["discovered"], result["guest_reports"], result["eligible"]), (1002, 1002, 1))
        self.assertEqual(result["planned"], result["assigned_sources"])
        self.assertEqual(sum(result["counts"].values()), result["planned"])
        pages = [json.loads(p.read_text()) for p in sorted(path.glob("discovery-page-*.json"))]
        self.assertEqual([(p["first"], p["end"]) for p in pages],
                         [(i,min(i+128,1002)) for i in range(0,1002,128)])
        self.assertEqual(len({r["vmid"] for p in pages for r in p["rows"]}), 1002)
        source = json.loads((path/"guest-resources.result.json").read_text())["streams"]["stdout"]["sha256"]
        self.assertTrue(all(p["source_sha256"] == source for p in pages))
        index = json.loads((path/"inventory.json").read_text())
        self.assertEqual(index["inventory_count"], 1002)
        self.assertNotIn("inventory", index)
        for prefix, count in (("assignment-page",result["assignment_pages"]),
                              ("plan-page",result["plan_pages"]),
                              ("disposition-page",result["disposition_pages"])):
            files = sorted(path.glob(prefix+"-*.json"))
            self.assertEqual(len(files),count)
            docs = [json.loads(p.read_text()) for p in files]
            self.assertEqual(docs[0]["first"], 0)
            self.assertEqual(docs[-1]["end"], result["planned"])
            self.assertTrue(all(a["end"] == b["first"] for a,b in zip(docs,docs[1:])))
            self.assertTrue(all(p.stat().st_size <= raw.META_CAP for p in files))
        self.assertTrue((path/"e1000-config.result.json").exists())
        last = json.loads((path/"guest-1001.json").read_text())
        self.assertEqual(last["vmid"], "1101")
        self.assertEqual(last["observations"]["platform"]["distribution_id"], "debian")
        start = json.loads((path/"g000-kernel-read.start.json").read_text())
        self.assertEqual(start["argv"][2], "1101")
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        page = path/"plan-page-000000.json"
        doc = json.loads(page.read_text())
        doc["rows"][0]["slot"] = "invalid"
        page.write_text(json.dumps(doc))
        with self.assertRaises(raw.LocalAuditError):
            c.verify_session(path)

    def test_large_plan_pressure_stop_keeps_source_assignment(self):
        _, _, data = self.fixtures(513)
        with patch.object(ex, "_space", return_value=4*1024**2):
            path = self.run_case(data)
            report = c.verify_session(path)
        self.assertEqual(report["stop_reason"], "PLAN_STORAGE_LIMIT")
        self.assertFalse(report["plan_complete"])
        self.assertEqual(report["completed_operations"], 2)
        self.assertEqual(report["unadmitted_source_state"], "NOT_ATTEMPTED")
        rows = [row for p in sorted(path.glob("assignment-page-*.json"))
                for row in json.loads(p.read_text())["rows"]]
        self.assertEqual(len(rows), report["assigned_sources"])
        self.assertEqual(len({r["target"] for r in rows}), 514)
        self.assertTrue(any(r["slot"] == "g512-kernel" for r in rows))
        targets = [r for p in sorted(path.glob("unplanned-target-page-*.json"))
                   for r in json.loads(p.read_text())["rows"]]
        self.assertEqual(len(targets),513)
        self.assertTrue(all(r["reason"] == "PLAN_STORAGE_LIMIT" for r in targets))

    def test_four_digit_slots_and_no_legacy_widening(self):
        nodes, rows, _ = self.fixtures(1001, 0, "qemu")
        inventory = deep._c06_inventory(nodes, rows, "fixture")
        plan = dict(node="fixture", inventory=inventory, origin_run="run-"+"0"*32,
                    origin_inventory_sha256="a"*64, projection_profile=deep.PROFILE,
                    collector_profile=c.PROFILE, metadata_profile=raw.GUEST_METADATA_PROFILE,
                    qga_metadata_profile=raw.QGA_DIRECT_PROFILE, runtime_profile=raw.GUEST_RUNTIME_PROFILE,
                    partition_profile=raw.PARTITION_PROFILE)
        generations = {"qemu:"+r["vmid"]: "generation" for r in inventory}
        work = c.build_plan(plan, generations, "host")
        self.assertTrue(any(w.slot == "g1000-kernel" for w in work))
        self.assertEqual(len({w.unit.key for w in work}),len(work))
        fair = FairPlan([w.unit for w in work], deadline=SessionDeadline(clock_ns=lambda: 0))
        first = []
        for _ in range(1002):
            unit = fair.next_unit()
            first.append(unit.target)
            fair.settle(unit.key, "OBSERVED")
        self.assertEqual(set(first), {"host", *generations})
        dispatch = c.fixed_dispatch(None,node="fixture",window=self.window,
                                   operation="g1000-generation-pre-config",plan=plan)
        self.assertEqual(dispatch.argv, _target_path("fixture", {"type":"qemu","vmid":"1100"},"config"))
        self.assertEqual(c.projection_kind(dispatch), "guard-config")
        with self.assertRaises(raw.LocalAuditError):
            c.fixed_dispatch(None,node="fixture",window=self.window,
                             operation="g01000-generation-pre-config",plan=plan)
        with self.assertRaises(raw.LocalAuditError):
            deep._guest_routes({k:v for k,v in plan.items() if k != "collector_profile"})
        stopped = dict(plan, inventory=[dict(row,status="stopped") for row in inventory],
                       metadata_profile=raw.GUEST_METADATA_PROFILE)
        with patch.object(deep,"_guest_fresh",return_value=True):
            dispatch = c.fixed_dispatch(None,node="fixture",window=self.window,
                                       operation="e1000-config",plan=stopped)
        self.assertEqual(dispatch.argv, _target_path("fixture", {"type":"qemu","vmid":"1100"},"config"))

    def test_large_plan_memory_stop_preserves_assignment(self):
        # Real deterministic estimate overflow; the separate verifier
        # must reach the same decision without inheriting any mocks.
        nodes, rows, _ = self.fixtures(1600, 0, "qemu")
        path = self.run_case({_NODES:blob(nodes), _RESOURCES:blob(rows)})
        report = c.verify_session(path)
        self.assertEqual(report["stop_reason"], "PLAN_MEMORY_LIMIT")
        self.assertEqual(report["completed_operations"],2)
        self.assertEqual(report["unadmitted_source_state"],"NOT_ATTEMPTED")
        self.assertGreater(report["assigned_sources"] * c.PLAN_UNIT_ESTIMATE,c.PLAN_MEMORY_BYTES)
        self.assertEqual(report["plan_pages"],0)
        self.assertEqual(report["unplanned_target_pages"],13)

    def test_route_index_rejects_source_change_and_wrong_binding(self):
        _, _, data = self.fixtures(0, 1)
        path = self.run_case(data)
        plan = json.loads((path/"inventory.json").read_text())
        fd = raw._private_dir(path)
        try:
            index = deep.C06RouteIndex(fd, plan, ex.SEGMENT)
            self.assertTrue(index.fresh(fd,plan,ex.SEGMENT))
            with self.assertRaises(raw.LocalAuditError):
                index.fresh(fd,dict(plan),ex.SEGMENT)
            part = next(path.glob("guest-resources.stdout.part-*"))
            original = part.read_bytes()
            part.write_bytes(original+b" ")
            with self.assertRaisesRegex(raw.LocalAuditError,"indexed discovery changed"):
                index.fresh(fd,plan,ex.SEGMENT)
        finally:
            os.close(fd)

    def test_inventory_capture_limit_never_invents_discovery(self):
        _, _, data = self.fixtures(0)
        data[_RESOURCES] = b" " * raw.PARSE_CAP + b"[]"
        path = self.run_case(data)
        report = c.verify_session(path)
        self.assertEqual(report["stop_reason"],"INVENTORY_CAPTURE_LIMIT")
        self.assertIsNone(report["discovered"])
        self.assertFalse(report["plan_complete"])
        self.assertFalse(report["full_inventory_verified"])
        self.assertFalse(list(path.glob("discovery-page-*.json")))
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_discovery_cross_page_duplicate_rejected(self):
        _, rows, data = self.fixtures(257)
        rows[-1]["vmid"] = rows[0]["vmid"]
        data[_RESOURCES] = blob(rows)
        with self.assertRaisesRegex(raw.LocalAuditError, "authoritative inventory unverified"):
            self.run_case(data)
        path = next(self.base.glob("run-*"))
        self.assertFalse((path / "partial-report.json").exists())
        self.assertFalse(list(path.glob("discovery-page-*.json")))

    def test_c06_large_route_plan_keeps_legacy_bound(self):
        nodes, rows, _ = self.fixtures(257)
        inventory = deep._c06_inventory(nodes, rows, "fixture")
        plan = dict(node="fixture", inventory=inventory, origin_run="run-"+"0"*32,
                    origin_inventory_sha256="a"*64, projection_profile=deep.PROFILE,
                    collector_profile=c.PROFILE)
        self.assertEqual(len(deep._guest_selected(plan)), 257)
        self.assertEqual(deep._guest_selected(plan)[-1]["vmid"], "356")
        generations = {"lxc:" + row["vmid"]: "generation" for row in inventory}
        work = c.build_plan(plan, generations, "host")
        self.assertTrue(any(w.slot == "g256-kernel" for w in work))
        with self.assertRaises(raw.LocalAuditError):
            deep._guest_routes({k: v for k, v in plan.items() if k != "collector_profile"})

    def test_c06_plan_space_stop_retains_inventory(self):
        _, _, data = self.fixtures(0)
        # Enough for the small discovery captures, not the full plan reserve.
        with patch.object(ex, "_space", return_value=128*1024):
            path = self.run_case(data)
        report = c.verify_session(path)
        self.assertEqual(report["stop_reason"], "PLAN_STORAGE_LIMIT")
        self.assertFalse(report["plan_complete"])
        self.assertEqual(report["completed_operations"], 2)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_integrated_fixed_platform_capture_and_replay(self):
        _, _, data = self.fixtures(0)
        # Unit-test only: the pinned Worker user namespace need not expose
        # host-root UID 0. Keep real gated execution of the exact reviewed
        # vector and independent replay; hosted delegated acceptance covers
        # the actual, unmocked trusted executable path check.
        vector = ("/usr/bin/uname", "-srm")
        with patch.object(raw, "_trusted_vector", return_value=vector) as trusted:
            path = self.run_case(data, bounded=True, fixed_platform=True)
        trusted.assert_called_once_with(vector)
        start = json.loads((path / "host-platform.start.json").read_text())
        result = json.loads((path / "host-platform.result.json").read_text())
        self.assertEqual(start["transport"], "fixed-platform-fixture")
        self.assertEqual(result["state"], "SUCCESS")
        self.assertGreater(result["streams"]["stdout"]["bytes"], 0)
        projection = json.loads((path / "host-platform.projection.json").read_text())
        self.assertEqual(projection["projected_stdout_sha256"], result["streams"]["stdout"]["sha256"])
        self.assertFalse(projection["source_bytes_retained"])
        self.assertEqual(result["streams"]["stderr"]["bytes"], 0)
        self.assertTrue(c.verify_session(path)["fixed_platform_fixture_recorded"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        with self.assertRaises(raw.LocalAuditError):
            self.run_case(data, fixed_platform=True)
        data[raw._fixed_host_vectors("host-platform", v2=False, window=self.window)[0]] = b"synthetic"
        with self.assertRaisesRegex(raw.LocalAuditError, "Ambiguous"):
            self.run_case(data, bounded=True, fixed_platform=True)

    def test_fixed_platform_trust_failure_never_publishes_verification(self):
        _, _, data = self.fixtures(0)
        with patch.object(raw, "_trusted_vector", side_effect=PermissionError("Untrusted executable path")) as trusted:
            with self.assertRaisesRegex(PermissionError, "Untrusted executable path"):
                self.run_case(data, bounded=True, fixed_platform=True)
        trusted.assert_called_once_with(("/usr/bin/uname", "-srm"))
        sessions = list(self.base.glob("run-*"))
        self.assertEqual(len(sessions), 1)
        self.assertTrue(sessions[0].is_dir())
        self.assertTrue((sessions[0] / "host-platform.start.json").is_file())
        self.assertFalse((sessions[0] / "host-platform.result.json").exists())
        self.assertFalse((self.base / (sessions[0].name + "-verification.json")).exists())
        with self.assertRaises((raw.LocalAuditError, OSError)):
            c.verify_session(sessions[0])

    def test_projected_collector_failure_blocks_guest_and_replays(self):
        _, _, data = self.fixtures(2)
        first = {"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[fixed_lxc_argv(first, Operation.KERNEL)] = c.ProjectedFixtureFailure("TIMEOUT")
        data[_target_path("fixture", first, "config")] = blob({"digest":"a"*40,"password":"PRIVATE_SENTINEL"})
        path = self.run_case(data, projected=True)
        report = c.verify_session(path)
        self.assertTrue(report["projected_fixture_recorded"])
        self.assertFalse(report["actual_pve"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        self.assertEqual(json.loads((path/"g000-kernel-read.result.json").read_text())["state"],"TIMEOUT")
        self.assertFalse((path/"g000-os-read.start.json").exists())
        self.assertEqual(json.loads((path/"g001-kernel-read.result.json").read_text())["state"],"SUCCESS")
        other = json.loads((path/"guest-001.json").read_text())
        self.assertEqual(other["observations"]["platform"]["distribution_id"],"debian")
        self.assertEqual(other["pve_configuration"]["state"],"UNKNOWN")
        self.assertIsNone(other["pve_configuration"]["detail"])
        self.assertIsNone(other["pve_configuration"]["declared_references"])
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))
        evidence = path/"g000-kernel-read.capture.json"
        doc = json.loads(evidence.read_text())
        doc["outcome"]["retry"] = True
        evidence.write_text(json.dumps(doc))
        with self.assertRaises(raw.LocalAuditError):
            c.verify_session(path)

    def test_p1_projected_systemd_application_and_block_dispositions(self):
        _, _, data = self.fixtures(1)
        target = {"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[fixed_lxc_argv(target, Operation.DEB)] = b"bash\t5.2\tamd64\tii \t\n"
        service = b"credential-agent.service enabled\nfoo\\x2dbar.service enabled\nbad/PRIVATE_SENTINEL.service enabled\n"
        data[fixed_lxc_argv(target, Operation.SERVICE_FILES)] = service
        data[fixed_lxc_argv(target, Operation.SERVICE_UNITS)] = b"ssh.service loaded active running PRIVATE_SENTINEL\n"
        data[fixed_lxc_argv(target, Operation.TIMER_FILES)] = b"example.timer enabled\n"
        data[fixed_lxc_argv(target, Operation.TIMER_UNITS)] = b"example.timer loaded active waiting\n"
        for op, payload in (("host-service-files",service),("host-service-units",b"ssh.service loaded active running\n"),
                            ("host-timer-files",b"example.timer enabled\n"),("host-timer-units",b"example.timer loaded active waiting\n")):
            data[raw._fixed_host_vectors(op,v2=False,window=self.window)[0]] = payload
        data[raw._fixed_host_vectors("host-block-transport",v2=False,window=self.window)[0]] = blob({"blockdevices":[
            {"name":f"zd{i}","type":"disk","size":1000,"serial":"PRIVATE_SENTINEL"} for i in range(4)]})
        path = self.run_case(data, projected=True)
        proof = c.verify_session(path)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        guest = json.loads((path/"guest-000.json").read_text())
        self.assertEqual(guest["observations"]["systemd"]["installed"],
            [{"unit":"credential-agent.service","state":"enabled"},{"unit":r"foo\x2dbar.service","state":"enabled"}])
        self.assertEqual(guest["operations"]["service-files"], "PARTIAL")
        self.assertEqual(guest["source_states"]["service-files"], "PARTIAL")
        self.assertEqual(guest["systemd_coverage"]["timers"], "OBSERVED")
        for op in raw.GUEST_APPLIANCE_REGISTRY:
            self.assertEqual(guest["operations"][op], "NOT_APPLICABLE")
            self.assertEqual(guest["source_states"][op], "NOT_APPLICABLE")
            start=json.loads((path/("g000-"+op+"-read.start.json")).read_text())
            self.assertIsNone(start["argv"])
        self.assertEqual(proof["block_rows"], 4)
        topology=json.loads((path/"host-control-control-block_inventory-0000.json").read_text())["rows"]
        self.assertEqual([row["family"] for row in topology],["ZFS_ZVOL"]*4)
        self.assertTrue(all(not row["smart_candidate"] and not row["execution_authorized"] for row in topology))
        host=json.loads((path/"host-report.json").read_text())
        self.assertEqual(host["host_inventory_detail"]["systemd_coverage"]["services"], "PARTIAL")
        self.assertEqual(host["host_inventory_detail"]["systemd_coverage"]["timers"], "OBSERVED")
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))

    def test_p1_projected_application_unknown_and_installed_denial(self):
        _, _, data=self.fixtures(2)
        for vmid,payload in (("100",b"bad package row\n"),("101",b"docker.io\t1.0\tamd64\tii \t\n")):
            target={"vmid":vmid,"type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
            data[fixed_lxc_argv(target,Operation.DEB)]=payload
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        first=json.loads((path/"guest-000.json").read_text())
        second=json.loads((path/"guest-001.json").read_text())
        self.assertEqual(first["application_applicability"]["app-docker-unit"],"UNKNOWN")
        self.assertEqual(first["operations"]["app-docker-unit"],"UNKNOWN")
        self.assertEqual(first["source_states"]["app-docker-unit"],"PARTIAL")
        self.assertEqual(second["application_applicability"]["app-docker-unit"],"ELIGIBLE")
        self.assertEqual(second["operations"]["app-docker-unit"],"ACCESS_UNAVAILABLE")
        self.assertEqual(second["source_states"]["app-docker-unit"],"PARTIAL")
        # Detail route still requires BAK-12 review. No app command is released.
        for slot in ("g000","g001"):
            capture=json.loads((path/(slot+"-app-docker-unit-read.capture.json")).read_text())
            self.assertFalse(capture["evidence"]["released"])

    def test_p1_projected_qga_partition_and_followup(self):
        from pve_deepaudit.admin_readonly_runtime import fixed_qga_argv
        _, _, data = self.fixtures(1, kind="qemu")
        target={"vmid":"100","type":"qemu","route":"qga-probe","state":"running","reason":"candidate-only"}
        caps=frozenset(("guest-exec","guest-exec-status","guest-get-osinfo"))
        data[("/usr/sbin/qm","guest","cmd","100","info")]=blob({"supported_commands":[{"name":n,"enabled":True} for n in sorted(caps)]})
        data[("/usr/sbin/qm","guest","cmd","100","get-osinfo")]=blob({"id":"debian"})
        def envelope(value):
            return blob({"exited":1,"exitcode":0,"out-data":value})
        for op,value in ((Operation.KERNEL,"Linux 6.1 x86_64\n"),(Operation.OS,"ID=debian\nVERSION_ID=12\n"),
                         (Operation.SERVICE_FILES,"credential-agent.service enabled\n")):
            data[fixed_qga_argv(target,op,caps)]=envelope(value)
        for page in raw.DEB_PAGES:
            vector=raw._partition_argv(fixed_qga_argv(target,Operation.DEB,caps),page)
            data[vector]=(envelope("bash\t5.2\tamd64\tii \t\n") if page==raw.DEB_PAGES[1] else blob({
                "exited":1,"exitcode":1,"out-data":"","err-data":"dpkg-query: no packages found matching "+raw._deb_pattern(page)+"\n"}))
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["operations"]["kernel"],"OBSERVED")
        self.assertEqual(row["operations"]["os"],"OBSERVED")
        self.assertEqual(row["operations"]["packages"],"OBSERVED")
        self.assertEqual(row["operations"]["service-files"],"OBSERVED")
        self.assertTrue(row["package_partitions"]["all_selectors_observed"])
        self.assertEqual([p["name"] for p in row["observations"]["packages"]["packages"]],["bash"])
        for page in raw.DEB_PAGES:
            capture=json.loads((path/("g000-"+page+"-read.capture.json")).read_text())
            self.assertTrue(capture["evidence"]["remote_completion_verified"])
            self.assertEqual(capture["projection"]["kind"],"qga-"+page)

    def test_idless_direct_osinfo_is_partial_without_target_block(self):
        from pve_deepaudit.admin_readonly_runtime import fixed_qga_argv
        _, _, data = self.fixtures(2, kind="qemu")
        caps = frozenset(("guest-exec", "guest-exec-status", "guest-get-osinfo"))
        for vmid, osinfo in (("100", {"name":"PRIVATE_SENTINEL", "machine":"amd64"}),
                             ("101", {"id":None})):
            target = {"vmid":vmid,"type":"qemu","route":"qga-probe","state":"running","reason":"candidate-only"}
            data[("/usr/sbin/qm","guest","cmd",vmid,"info")] = blob({"supported_commands":[{"name":n,"enabled":True} for n in sorted(caps)]})
            data[("/usr/sbin/qm","guest","cmd",vmid,"get-osinfo")] = blob(osinfo)
            data[fixed_qga_argv(target,Operation.KERNEL,caps)] = blob({"exited":1,"exitcode":0,"out-data":"Linux 6.1 x86_64\n"})
            data[fixed_qga_argv(target,Operation.OS,caps)] = blob({"exited":1,"exitcode":0,"out-data":"ID=debian\nVERSION_ID=12\n"})
        path = self.run_case(data, projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        row = json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["operations"]["qga-get-osinfo"], "PARTIAL")
        self.assertEqual(row["observations"]["qga_metadata"]["qga-get-osinfo"], {"status":"partial", "reported_os_id":None})
        self.assertEqual(row["operations"]["kernel"], "OBSERVED")
        self.assertEqual(row["operations"]["os"], "OBSERVED")
        self.assertEqual(row["observations"]["platform"]["distribution_id"], "debian")
        dispositions = [json.loads(p.read_text()) for p in path.glob("disposition-*.json")]
        good = [d for d in dispositions if d["target"] == "qemu:100" and d["source"] == "qga-get-osinfo"]
        self.assertEqual([(d["state"],d["reason"]) for d in good], [("PARTIAL","QGA_OS_ID_UNQUALIFIED")])
        self.assertFalse(any(d["target"] == "qemu:100" and d["reason"] == "TARGET_BLOCKED" for d in dispositions))
        bad = [d for d in dispositions if d["target"] == "qemu:101" and d["source"] == "qga-get-osinfo"]
        self.assertEqual([d["state"] for d in bad], ["UNCERTAIN_EXECUTION"])
        self.assertTrue(any(d["target"] == "qemu:101" and d["reason"] == "TARGET_BLOCKED" for d in dispositions))
        self.assertFalse((path/"g001-kernel-read.start.json").exists())
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))

    def test_p3_host_management_network_and_guest_declaration_replay(self):
        _,_,data=self.fixtures(0,1)
        target={"type":"lxc","vmid":"100"}
        data[_target_path("fixture",target,"config")]=blob({"digest":"a"*40,"vmid":100,"net0":"name=eth0,bridge=vmbr0,tag=20,hwaddr=PRIVATE_SENTINEL,firewall=1"})
        data[raw._fixed_host_vectors("ip-links",v2=False,window=self.window)[0]]=blob([{"ifname":"vmbr0","ifindex":3,"linkinfo":{"info_kind":"bridge"},"address":"PRIVATE_SENTINEL"}])
        data[raw._fixed_host_vectors("bridge-vlan-runtime",v2=False,window=self.window)[0]]=blob([{"ifname":"vmbr0","vlans":[{"vlan":20}]}])
        for op,value in (("p3-network-config",[{"iface":"vmbr0","type":"bridge","bridge_ports":"eno1"}]),
                         ("p3-users",[{"userid":"PRIVATE_SENTINEL@pam","enable":1,"expire":0}]),("p3-firewall-options",{"enable":1}),
                         ("p3-sdn-vnets",[{"vnet":"vnet20","zone":"zone1","tag":20}])):
            vector=("/usr/bin/pvesh","get",ex.P3_PVE_PATHS[op].format(node="fixture"),"--output-format","json")
            data[vector]=blob(value)
        data[ex.P3_HOST_VECTORS["p3-time-sync"]]=b"NTP=yes\nNTPSynchronized=no\n"
        data[ex.P3_HOST_VECTORS["p3-kernel-log"]]=b'{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"4","MESSAGE":"PRIVATE_SENTINEL"}\n'
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["state"],"GUEST_STOPPED")
        self.assertEqual(row["p3_network_declaration"],[{"slot":"net0","bridge":"vmbr0","vlan_tag":20,"firewall_declared":"1","bridge_label_observed":True,"effective_attachment_verified":False,"connectivity_verified":False}])
        host=json.loads((path/"host-report.json").read_text())["host_control_detail"]
        self.assertFalse(host["observations"]["p3"]["connectivity_verified"])
        self.assertIsNone(host["observations"]["p3"]["p3-time"])
        self.assertEqual(host["observations"]["p3"]["p3-time-sync"],{"NTP":True,"NTPSynchronized":False})
        page=json.loads((path/"host-control-p3-p3-users-0000.json").read_text())
        self.assertEqual(page["rows"],[{"enable":True,"expire":0}])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_w2_native_stopped_scope_replay(self):
        _, _, data = self.fixtures(0, 1, "qemu")
        t = {"type": "qemu", "vmid": "100"}
        data[_target_path("fixture", t, "config")] = blob({"digest": "a"*40, "vmid": 100,
            "scsi0": "local-zfs:vm-100-disk-0,size=1G,ro=1", "net0": "virtio=PRIVATE_SENTINEL,bridge=vmbr0,tag=20,firewall=0",
            "cores": 4, "memory": 8192, "hostpci0": "PRIVATE_SENTINEL", "sshkeys": "PRIVATE_SENTINEL"})
        path = self.run_case(data, projected=True)
        row = json.loads((path / "guest-000.json").read_text())
        w2 = row["w2_native"]
        self.assertEqual(w2["declaration"]["state"], "DECLARATION_ONLY")
        self.assertEqual(w2["declaration"]["volume_slots"], {"scsi0": {"state": "DECLARED", "source_kind": "managed-selector", "effective_attachment_verified": False}})
        self.assertEqual(w2["declaration"]["network_slots"], [{"slot": "net0", "vlan_tag": 20, "firewall": False}])
        self.assertEqual(w2["backing_evidence"], "ACCESS_UNAVAILABLE")
        self.assertEqual(w2["bridge_evidence"], "ACCESS_UNAVAILABLE")
        self.assertEqual(w2["workload"]["state"], "NOT_APPLICABLE")
        self.assertFalse(w2["declaration"]["slot_inventory_verified"])
        self.assertFalse(w2["current_configuration_verified"])
        self.assertEqual(w2["declaration"]["typed_fields"]["scsi0"]["value"]["size_bytes"], 1024**3)
        self.assertEqual(w2["declaration"]["typed_fields"]["hostpci0"]["value"], {"category":"unknown"})
        self.assertEqual(w2["runtime_attachment_state"], "NOT_APPLICABLE")
        self.assertEqual(w2["declaration"]["typed_fields"]["cores"]["value"], 4)
        self.assertFalse(w2["additional_actual_fields_authorized"])
        self.assertFalse(list(path.glob("g[0-9]*.start.json")))
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))

    def test_w2_native_running_scope_and_blocked_fields(self):
        _, _, data = self.fixtures(1, 0, "lxc")
        t = {"type": "lxc", "vmid": "100"}
        data[_target_path("fixture", t, "config")] = blob({"digest": "a"*40, "vmid": 100,
            "rootfs": "local-zfs:subvol-100-disk-0,ro=0", "mp0": "/PRIVATE_SENTINEL,mp=/private", "unprivileged": 0})
        for endpoint in ("snapshot", "pending"):
            data[("/usr/bin/pvesh", "get", "/nodes/fixture/lxc/100/"+endpoint, "--output-format", "json")] = blob([])
        path = self.run_case(data, projected=True)
        row = json.loads((path / "guest-000.json").read_text())
        w2 = row["w2_native"]
        self.assertEqual(w2["declaration"]["state"], "GUARDED_DECLARATION_ONLY")
        self.assertEqual(set(w2["declaration"]["volume_slots"]), {"rootfs"})
        self.assertEqual(w2["declaration"]["typed_fields"]["mp0"]["value"], {"source_kind":"bind","destination_kind":"other"})
        self.assertEqual(w2["mount_runtime_relation"], "ACCESS_UNAVAILABLE")
        self.assertEqual(w2["backing_evidence_scope"], "EXISTING_MANAGED_SELECTORS_ONLY")
        self.assertEqual(w2["workload"]["state"], "BLOCKED_BY_POLICY")
        self.assertTrue(w2["workload"]["running_guard_qualified"])
        self.assertFalse(w2["workload"]["cgroup_attribution_verified"])
        self.assertEqual(w2["pending_evidence"], "OBSERVED")
        self.assertEqual(w2["snapshot_evidence"], "OBSERVED")
        self.assertEqual(row["p3_pve_metadata"]["pending_count"], 0)
        self.assertEqual(row["p3_pve_metadata"]["snapshot_count"], 0)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))

    def test_w2_approved_scalar_native_fixture_replay(self):
        _, _, data = self.fixtures(1, 0, "lxc")
        target = {"type": "lxc", "vmid": "100"}
        data[("/usr/bin/pveversion", "-v")] = b"pve-manager: 9.0.1\n"
        data[_target_path("fixture", target, "config")] = blob({"digest": "a"*40, "vmid": 100,
            "cores": 2, "memory": 512, "swap": 0, "unprivileged": 0, "onboot": False, "sshkeys": "PRIVATE_SENTINEL",
            "mp0": "/PRIVATE_SENTINEL,mp=/data,ro=0", "net0": "name=PRIVATE_SENTINEL,type=veth,trunks=20;30;31"})
        data[_target_path("fixture", target, "status/current")] = blob({"status": "running", "pid": 1, "uptime": 10,
            "vmid": 100, "cpu": 0, "mem": 0, "maxmem": 512*1024**2, "swap": 0})
        data[("/usr/bin/pvesh", "get", "/nodes/fixture/lxc/100/pending", "--output-format", "json")] = blob([{"key":"memory","value":"512","pending":"1024"},
            {"key":"mp0","value":"/PRIVATE_SENTINEL,mp=/data,ro=0","pending":"/PRIVATE_SENTINEL,mp=/data,ro=1"},
            {"key":"net0","pending":"name=PRIVATE_SENTINEL,type=veth,trunks=40"},
            {"key":"sshkeys","pending":"PRIVATE_SENTINEL"}])
        path = self.run_case(data, projected=True)
        w2 = json.loads((path / "guest-000.json").read_text())["w2_native"]
        self.assertTrue(w2["synthetic_schema_only"])
        self.assertEqual(w2["declaration"]["typed_fields"]["memory"]["value"], 512*1024**2)
        self.assertIs(w2["declaration"]["typed_fields"]["onboot"]["value"], False)
        self.assertEqual(w2["runtime_gauges"]["fields"]["mem"]["value"], 0)
        self.assertEqual(w2["pending_typed"]["rows"][0]["state"], "PENDING_CHANGE")
        rows = w2["pending_typed"]["rows"]
        self.assertIs(rows[1]["fields"]["pending"]["value"]["ro"], True)
        self.assertEqual(rows[2]["fields"]["pending"]["value"]["trunks"], [[40,40]])
        self.assertEqual(w2["runtime_attachment_state"], "ACCESS_UNAVAILABLE")
        self.assertFalse(w2["pending_typed"]["configuration_consistency_verified"])
        self.assertFalse(w2["current_configuration_verified"])
        self.assertFalse(w2["additional_actual_fields_authorized"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))

    def test_w2_exact_release_from_sealed_package_evidence_replay(self):
        _, _, data = self.fixtures(0, 1, "qemu")
        target = {"type":"qemu", "vmid":"100"}
        base = _target_path("fixture", target, "config")
        data[("/usr/bin/pveversion", "-v")] = b"pve-manager: 9.0.1\n"
        data[raw.HOST_INVENTORY_REGISTRY["host-packages"]] = b"pve-manager\t9.0.1\tall\tii \t\nqemu-server\t9.0.15\tamd64\tii \t\n"
        data[base] = blob({"digest":"a"*40,"vmid":100,"memory":"current=1024"})
        data[(*base,"--current","1")] = blob({"digest":"a"*40,"vmid":100,"memory":"current=512"})
        path = self.run_case(data, projected=True)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.assertEqual(c._w2_saved_release_profile(fd,"qemu",node="fixture"),("qemu","9.0.15"))
            result = raw._guest_json(fd,"x000-w2-current-config",ex.SEGMENT)
            self.assertEqual(result["_w2"]["release"],"9.0.15")
            self.assertTrue(result["_w2"]["fixture_only"])
            self.assertEqual(result["_w2"]["fields"]["memory"]["value"],512*1024**2)
            self.assertIsNone(c._w2_capture_guest(fd,(*base,"--current","1"),ex.W2_CURRENT,node="fixture",fixture=False))
        finally:
            os.close(fd)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_w2_current_config_stopped_and_running_replay(self):
        for running, stopped, kind in ((0, 1, "qemu"), (1, 0, "lxc")):
            with self.subTest(kind=kind):
                _, _, data = self.fixtures(running, stopped, kind)
                target = {"type": kind, "vmid": "100"}
                base = _target_path("fixture", target, "config")
                cc = (*base, "--current", "1")
                data[("/usr/bin/pveversion", "-v")] = b"pve-manager: 8.4.1\n"
                data[base] = blob({"digest":"a"*40, "vmid":100, "memory":1024})
                data[cc] = blob({"digest":"a"*40, "vmid":100, "memory":512, "sshkeys":"PRIVATE_SENTINEL"})
                path = self.run_case(data, projected=True)
                row = json.loads((path / "guest-000.json").read_text())
                self.assertEqual(row["w2_native"]["declaration"]["typed_fields"]["memory"]["value"], 1024*1024**2)
                current = row["w2_native"]["current_configuration"]
                self.assertEqual(current["state"], "CURRENT_CONFIG_REPORTED")
                self.assertEqual(current["fields"]["memory"]["value"], 512*1024**2)
                self.assertTrue(current["fixture_only"])
                self.assertFalse(current["effective_configuration_verified"])
                self.assertFalse(row["w2_native"]["current_configuration_verified"])
                self.assertFalse(row["w2_native"]["additional_actual_fields_authorized"])
                self.assertEqual(tuple(json.loads((path / "x000-w2-current-config.start.json").read_text())["argv"]), cc)
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    plan = json.loads((path / "inventory.json").read_text())
                    denied, projection = c.production_dispatch(fd, node="fixture", window=self.window,
                        operation="x000-w2-current-config", plan=plan)
                    self.assertIsNone(denied.argv)
                    self.assertIsNone(projection)
                    self.assertEqual(denied.unavailable_reason, "PROJECTION_UNREVIEWED")
                finally:
                    os.close(fd)
                self.assertEqual(bool(list(path.glob("x000-w2-current-config-*-status.start.json"))), bool(running))
                self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
                self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))

    def test_w2_current_config_version_and_digest_fail_closed(self):
        for version, digest, expected in ((b"pve-manager: 7.4.1\n", "a"*40, "ACCESS_UNAVAILABLE"),
                                         (b"pve-manager: 9.0.1\n", "b"*40, "UNCERTAIN_EXECUTION")):
            with self.subTest(version=version):
                _, _, data = self.fixtures(0, 1, "qemu")
                t = {"type":"qemu", "vmid":"100"}
                base = _target_path("fixture", t, "config")
                data[("/usr/bin/pveversion", "-v")] = version
                data[(*base, "--current", "1")] = blob({"digest":digest,"vmid":100,"memory":512})
                path = self.run_case(data, projected=True)
                row = json.loads((path / "guest-000.json").read_text())
                self.assertEqual(row["source_states"][ex.W2_CURRENT], expected)
                self.assertEqual(row["w2_native"]["current_configuration"]["state"], "ACCESS_UNAVAILABLE")
                self.assertFalse(row["w2_native"]["current_configuration_verified"])
                self.assertFalse(list(path.glob("x000-w2-current-config-*-status.start.json")))
                self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
                self.assertIsNone(c._w2_capture_guest(None, (*base, "--current", "1"), ex.W2_CURRENT, node="fixture", fixture=False))
                self.assertIsNone(c._w2_fixture_guest((*base, "--snapshot", "arbitrary"), ex.W2_CURRENT))

    def test_w2_workload_fixture_route_and_replay(self):
        _, _, data = self.fixtures(1, 1, 'qemu')
        data[('/usr/bin/pveversion','-v')] = b'pve-manager: 9.0.1\n'
        root = self.base / 'cg-fixture'
        member = root / 'PRIVATE_SCOPE' / 'PRIVATE_LEAF'
        member.mkdir(parents=True)
        (member / 'cgroup.procs').write_text('1\n')
        (member.parent / 'memory.current').write_text('4096\n')
        (root / 'memory.max').write_text('8192\n')
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        fields = ['0']*49
        fields[18] = '123'
        stamp = {'target':('qemu',100), 'authority':'qemu-scope', 'authority_pid':1,
                 'root':'/PRIVATE_SCOPE', 'proc_cgroup':'0::/PRIVATE_SCOPE/PRIVATE_LEAF\n',
                 'proc_stat':'1 (PRIVATE_PROC) S '+' '.join(fields)+'\n',
                 'boot':'11111111-2222-3333-4444-555555555555','pidns':12,'mntns':13,'cgroupns':14,
                 'mount_identity':ex._w2_g_identity(fd),'mount_root':'/','filesystem':'cgroup2'}
        calls = []
        def observe():
            calls.append(True)
            return dict(stamp)
        try:
            data[('@w2-workload-fixture','fixture','qemu','100')] = c.W2WorkloadFixture(fd, observe)
            path = self.run_case(data, projected=True)
            row = json.loads((path/'guest-000.json').read_text())
            work = row['w2_native']['workload']
            self.assertEqual(work['state'],'SYNTHETIC_BOUND')
            self.assertEqual(work['sample']['local_fields']['memory.current']['value'],4096)
            self.assertFalse(work['cgroup_attribution_verified'])
            self.assertEqual(len(calls),2)
            self.assertEqual(json.loads((path/'guest-001.json').read_text())['w2_native']['workload']['state'],'NOT_APPLICABLE')
            self.assertFalse(list(path.glob('x001-w2-workload*.start.json')))
            self.assertTrue(c.verify_receipt(path)['replay']['integrity_verified'])
            self.assertEqual(len(calls),2)  # replay never calls the observer
            self.assertNotIn(b'PRIVATE_',b''.join(p.read_bytes() for p in path.iterdir()))
            dfd = os.open(path,os.O_RDONLY|os.O_DIRECTORY)
            try:
                plan = json.loads((path/'inventory.json').read_text())
                denied, kind = c.production_dispatch(dfd,node='fixture',window=self.window,operation='x000-w2-workload',plan=plan)
                self.assertIsNone(denied.argv)
                self.assertIsNone(kind)
            finally:
                os.close(dfd)
        finally:
            os.close(fd)

    def test_w2_workload_inner_drift_stops_target_without_post_reads(self):
        _, _, data = self.fixtures(1, 0, 'lxc')
        data[('/usr/bin/pveversion','-v')] = b'pve-manager: 8.4.1\n'
        root = self.base / 'cg-drift'
        member = root / 'payload'
        member.mkdir(parents=True)
        (member / 'cgroup.procs').write_text('1\n')
        (member / 'memory.current').write_text('12\n')
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        fields = ['0']*49
        fields[18] = '123'
        stamp = {'target':('lxc',100), 'authority':'lxc-limiting-payload', 'authority_pid':1,
                 'root':'/payload', 'proc_cgroup':'0::/payload\n', 'proc_stat':'1 (proc) S '+' '.join(fields)+'\n',
                 'boot':'11111111-2222-3333-4444-555555555555','pidns':12,'mntns':13,'cgroupns':14,
                 'mount_identity':ex._w2_g_identity(fd),'mount_root':'/','filesystem':'cgroup2'}
        observations = iter((stamp, {**stamp,'mntns':15}))
        try:
            data[('@w2-workload-fixture','fixture','lxc','100')] = c.W2WorkloadFixture(fd, lambda: next(observations))
            path = self.run_case(data, projected=True)
            row = json.loads((path/'guest-000.json').read_text())
            self.assertEqual(row['source_states'][ex.W2_WORKLOAD],'UNCERTAIN_EXECUTION')
            self.assertNotIn('sample',row['w2_native']['workload'])
            self.assertFalse(list(path.glob('x000-w2-workload-post-*.start.json')))
            self.assertTrue(c.verify_receipt(path)['replay']['integrity_verified'])
        finally:
            os.close(fd)

    def test_w2_native_release_work_assignment_513(self):
        nodes, rows, _ = self.fixtures(512, 1, "lxc")
        for mixed in (False, True):
            if mixed:
                rows[-1]["type"] = "qemu"
            inventory = deep._c06_inventory(nodes, rows, "fixture")
            plan = dict(node="fixture", inventory=inventory, origin_run="run-"+"0"*32,
                        origin_inventory_sha256="a"*64, projection_profile=deep.PROFILE,
                        collector_profile=c.PROFILE, metadata_profile=raw.GUEST_METADATA_PROFILE,
                        qga_metadata_profile=raw.QGA_DIRECT_PROFILE, runtime_profile=raw.GUEST_RUNTIME_PROFILE,
                        partition_profile=raw.PARTITION_PROFILE, appliance_profile=raw.GUEST_APPLIANCE_PROFILE)
            generations = {r["type"]+":"+r["vmid"]:"generation" for r in inventory}
            work = c.build_plan(plan,generations,"host",w2_current=frozenset(("lxc",)))
            self.assertEqual(len({w.unit.key for w in work}),len(work))
            self.assertEqual(sum(w.source==ex.W2_CURRENT for w in work),512 if mixed else 513)
            self.assertEqual(sum(w.source==ex.W2_WORKLOAD for w in work),512)
            self.assertTrue(all(w.unit.target.startswith("lxc:") for w in work if w.source in (ex.W2_CURRENT,ex.W2_WORKLOAD)))
            self.assertEqual(sum(w.source=="host-packages" for w in work),1)

    def test_w2_report_cap_retains_existing_evidence_and_replay(self):
        _, _, data = self.fixtures(0, 1, "qemu")
        target = {"type": "qemu", "vmid": "100"}
        store = "s"*100
        data[_target_path("fixture", target, "config")] = blob({"digest": "a"*40, "vmid": 100,
            **{f"scsi{i}": f"{store}:vm-100-disk-{i+100000000}" for i in range(128)},
            **{f"net{i}": "virtio=PRIVATE_SENTINEL,bridge=vmbr0,tag=20,firewall=0" for i in range(32)}})
        vector = raw._fixed_host_vectors("pve-storage-config", v2=False, window=self.window)[0]
        data[vector] = blob([{"storage": store, "type": "zfspool", "pool": "tank/vmdata"}])
        data[ex.P2_HOST_VECTORS["p2-zfs-properties"]] = "".join(
            f"tank/vmdata/vm-100-disk-{i+100000000}\tvolume\t100\t200\t50\t500\t0\t0\n" for i in range(128)).encode()
        path = self.run_case(data, projected=True)
        report = path / "guest-000.json"
        row = json.loads(report.read_text())
        self.assertLessEqual(report.stat().st_size, raw.META_CAP)
        self.assertEqual(row["state"], "GUEST_STOPPED")
        self.assertEqual(len(row["p2_volume_membership"]), 128)
        self.assertEqual(len(row["p3_network_declaration"]), 32)
        self.assertEqual(row["w2_native"]["declaration"]["state"], "DEFERRED_SIZE_LIMIT")
        self.assertIsNone(row["w2_native"]["declaration"]["volume_slots"])
        self.assertIsNone(row["w2_native"]["declaration"]["network_slots"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(p.read_bytes() for p in path.iterdir()))

    def test_bridge_vlan_and_pci_compatibility_capture_replay(self):
        _, _, data = self.fixtures(0)
        vector = raw._fixed_host_vectors("bridge-vlan-runtime",v2=False,window=self.window)[0]
        data[vector] = blob([{"ifname":"br"+str(i),"vlans":[{"vlan":v} for v in range(1,4095)]}
                             for i in range(3)])
        data[ex.P2_HOST_VECTORS["p2-pci"]] = (b"0000:00:01.0 0106: 8086:1234\n"
            b"\tDeviceName: PRIVATE_SENTINEL\tSubsystem: 8086:5678\n\tKernel driver in use: ahci\n")
        path = self.run_case(data,projected=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        vlan = json.loads((path/"host-control-p3-bridge-vlan-runtime-0000.json").read_text())["rows"]
        self.assertEqual(vlan,[{"ifname":"br"+str(i),"vlan":1,"vlanEnd":4094,"flags":[]} for i in range(3)])
        pci = json.loads((path/"host-control-p2_passive-p2_pci-0000.json").read_text())["rows"]
        self.assertEqual(pci,[{"address":"0000:00:01.0","class":"0106","vendor":"8086","device":"1234","driver":"ahci"}])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_p3_residual_network_and_pve_target_metadata_replay(self):
        _,_,data=self.fixtures(0,1)
        target={"type":"lxc","vmid":"100"}
        data[_target_path("fixture",target,"config")]=blob({"digest":"a"*40,"vmid":100})
        data[raw._fixed_host_vectors("ip-links",v2=False,window=self.window)[0]]=blob([{"ifname":"eno1","ifindex":2},{"ifname":"vnet20","ifindex":3,"linkinfo":{"info_kind":"bridge"}}])
        data[("/usr/sbin/ethtool","-i","eno1")]=b"driver: igc\nfirmware-version: 1.2.3\nbus-info: 0000:01:00.0\n"
        data[("/usr/sbin/ethtool","eno1")]=b"Speed: 2500Mb/s\nDuplex: Full\nLink detected: yes\n"
        data[ex.P3_HOST_VECTORS["p3-ipv6-runtime"]]=blob([{"ifname":"eno1","ifindex":2,"addr_info":[{"family":"inet6","local":"2001:db8::1","prefixlen":64,"scope":"global"}]}])
        data[ex.P3_HOST_VECTORS["p3-uptime"]]=b"86400.25 100.0\n"
        data[ex.P3_HOST_VECTORS["p3-firewall-legacy"]]=b"Id=pve-firewall.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"
        data[ex.P3_HOST_VECTORS["p3-iptables-rules"]]=b"*filter\n:INPUT DROP [0:0]\n-A INPUT -m comment --comment PRIVATE_SENTINEL -j ACCEPT\nCOMMIT\n"
        for op,value in (("p3-time",{"time":1700000000}),("p3-sdn-vnets",[{"vnet":"vnet20","zone":"z1"}]),("p3-repositories",{"files":[{"repositories":[{"Enabled":True,"URIs":["PRIVATE_SENTINEL"]}]}],"errors":[]})):
            data[("/usr/bin/pvesh","get",ex.P3_PVE_PATHS[op].format(node="fixture"),"--output-format","json")]=blob(value)
        for endpoint,value in (("snapshot",[{"name":"snap1","snaptime":1700000000,"description":"PRIVATE_SENTINEL"},{"name":"current","running":0}]),("pending",[{"key":"memory","pending":2048,"value":1024},{"key":"description","pending":"PRIVATE_SENTINEL"}])):
            data[("/usr/bin/pvesh","get","/nodes/fixture/lxc/100/"+endpoint,"--output-format","json")]=blob(value)
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["state"],"GUEST_STOPPED")
        self.assertEqual(row["p3_pve_metadata"]["snapshot_count"],1)
        self.assertEqual(row["p3_pve_metadata"]["pending_count"],2)
        self.assertFalse(row["p3_pve_metadata"]["configuration_consistency_verified"])
        p3=json.loads((path/"host-report.json").read_text())["host_control_detail"]["observations"]["p3"]
        self.assertEqual(p3["boot_time_estimate"],1699913600)
        self.assertFalse(p3["firewall_rules_effective_verified"])
        self.assertEqual(p3["p3-iptables-rules"]["rules"],1)
        self.assertIsNone(p3["p3-nft-rules"])
        self.assertEqual(p3["nic_candidate_count"],1)
        page=json.loads((path/"host-control-p3-nic_metadata-0000.json").read_text())
        self.assertEqual(page["rows"][0]["driver"]["driver"],"igc")
        self.assertEqual(page["rows"][0]["link"]["speed_mbps"],2500)
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_p3_pbs_existing_debian_lxc_routes_and_replay(self):
        _,_,data=self.fixtures(1)
        target={"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[fixed_lxc_argv(target,Operation.DEB)]=b"proxmox-backup-server\t3.4.0\tamd64\tii \t\n"
        for op,value in (("pbs-datastores",[{"name":"store1","path":"/PRIVATE_SENTINEL"}]),
                         ("pbs-verify",[{"id":"v1","store":"store1","schedule":"daily","comment":"PRIVATE_SENTINEL"}]),
                         ("pbs-prune",[{"id":"p1","store":"store1","schedule":"daily","keep-last":2}]),
                         ("pbs-gc",[{"store":"store1"}]),("pbs-sync",[{"store":"store1"}]),
                         ("pbs-tasks",[{"status":"ERROR: PRIVATE_SENTINEL"}])):
            data[("/usr/sbin/pct","exec","100","--",*raw.GUEST_APPLIANCE_REGISTRY[op])]=blob(value)
        data[("/usr/sbin/pct","exec","100","--",*deep.C06_PBS_VECTORS["pbs-acl"])]=blob([{"path":"/datastore/PRIVATE_SENTINEL","ugid":"PRIVATE_SENTINEL@pbs","roleid":"DatastoreReader","propagate":1}])
        data[("/usr/sbin/pct","exec","100","--",*deep.C06_PBS_VECTORS["pbs-versions"])]=b"proxmox-backup-server 3.4.0 (running version: 3.4.0)\n"
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["p3_pbs_acl"]["metadata"],[{"scope":"datastore","principal_type":"user","role":"DatastoreReader","propagate":True}])
        self.assertFalse(row["p3_pbs_acl"]["all_acl_paths_visible_proven"])
        pbs=row["personal_appliance"]["pbs"]
        self.assertEqual(pbs["datastores"]["visible_count"],1)
        self.assertFalse(pbs["datastores"]["all_datastores_visible_proven"])
        self.assertEqual(pbs["jobs"]["verify"]["visible_count"],1)
        self.assertEqual(pbs["history"]["failure"],1)
        self.assertEqual(pbs["snapshot_scope"],"not-collected")
        self.assertTrue(all(row["source_states"][op]=="PARTIAL" for op in ex.P3_PBS))
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_i44_docker_native_pbs_replay(self):
        _,_,data=self.fixtures(1)
        target={"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[fixed_lxc_argv(target,Operation.DEB)]=b"docker.io\t26.1.0\tamd64\tii \t\n"
        data[("/usr/sbin/pct","exec","100","--",*raw.GUEST_APPLIANCE_REGISTRY["app-docker-unit"])]=b"Id=docker.service\nLoadState=loaded\nActiveState=active\nMainPID=42\n"
        ident="a"*64
        container={"Id":ident,"ImageID":"sha256:"+"b"*64,"State":"running","Ports":[],"Mounts":[],"NetworkSettings":{"Networks":{}},"Labels":{"secret":"PRIVATE_SENTINEL"}}
        data[("/usr/sbin/pct","exec","100","--",*ex.P3_DOCKER_VECTOR)]=blob({"guard":"DIRECT_LISTENER_PINNED","responses":{"/containers/json?all=1":[container]}})
        receipt=ex._p3_pbs_native_detail(lambda route:{"version":{"version":"3.4.0"},"admin/datastore/store1/snapshots":[]}[route],("store1",),namespace_children=False,check=lambda:None)
        data[ex.P3_PBS_VECTOR]=blob(receipt)
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["p3_docker_scope"]["inventory_state"],"PARTIAL")
        self.assertEqual(row["p3_docker_scope"]["visible_counts"]["containers"],1)
        self.assertFalse(row["p3_docker_scope"]["actual_transport_verified"])
        host=json.loads((path/"host-report.json").read_text())
        self.assertEqual(host["host_control_detail"]["observations"]["p3"]["pbs_native_summary"]["configured_scope_count"],1)
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_w3_private_docker_inspect_and_pbs_job_replay(self):
        _,_,data=self.fixtures(1)
        target={"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[_target_path("fixture",target,"config")] = blob({"digest":"a"*40,"vmid":100,"rootfs":"pool:subvol-100-disk-0,size=8G","net0":"name=eth0,bridge=vmbr0,tag=20,firewall=0,type=veth"})
        data[raw._fixed_host_vectors("pve-storage-config",v2=False,window=self.window)[0]] = blob([{"storage":"pool","type":"zfspool","pool":"tank"}])
        data[fixed_lxc_argv(target,Operation.DEB)]=b"docker.io\t26.1.0\tamd64\tii \t\n"
        data[("/usr/sbin/pct","exec","100","--",*raw.GUEST_APPLIANCE_REGISTRY["app-docker-unit"])]=b"Id=docker.service\nLoadState=loaded\nActiveState=active\nMainPID=42\n"
        ident="a"*64; route=f"/containers/{ident}/json"
        container={"Id":ident,"ImageID":"sha256:"+"b"*64,"State":"running","Ports":[],"Mounts":[],"NetworkSettings":{"Networks":{}},"Labels":{}}
        responses={"/containers/json?all=1":[container],"/images/json?all=1":[],"/volumes":{"Volumes":[]},
                   route:{"Id":ident,"HostConfig":{"RestartPolicy":{"Name":"no","MaximumRetryCount":0},"Memory":123456789,
                   "CapAdd":["SYS_ADMIN"],"Privileged":False},"State":{"Health":{"Status":"healthy","Log":["PRIVATE_SENTINEL"]}},
                   "Mounts":[{"Type":"bind","RW":False,"Source":"/PRIVATE_SENTINEL"}]}}
        dispositions={**dict.fromkeys(responses,"PARTIAL"),"/networks":"TRANSPORT_FAILED"}
        data[("/usr/sbin/pct","exec","100","--",*ex.P3_DOCKER_VECTOR)]=blob({"guard":"DIRECT_LISTENER_PINNED","responses":responses,"dispositions":dispositions})
        def get(path):
            if path=="version":return {"version":"4.0.20"}
            if path=="admin/datastore/store0/snapshots":
                return [{"backup-type":"ct","backup-id":"100","backup-time":1700000000,"protected":True,"verification":{"state":"ok"}}]
            if path=="admin/datastore/store1/snapshots":
                return [{"backup-type":"ct","backup-id":"100","backup-time":1700000000}]
            return []
        data[ex.P3_PBS_VECTOR]=blob(ex._p3_pbs_native_detail(get,("store0","store1"),namespace_children=False,check=lambda:None,job_metadata=True))
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        detail=row["observations"]["w3_docker"]
        self.assertEqual(detail["inspect_details"][0]["HostConfig"]["Memory"],123456789)
        self.assertFalse(detail["effective_resources_verified"])
        self.assertFalse(detail["physical_mount_binding_verified"])
        self.assertEqual(row["p3_docker_scope"]["visible_counts"]["images"],0)
        self.assertIsNone(row["p3_docker_scope"]["visible_counts"]["networks"])
        self.assertEqual(detail["inspect_details"][0]["Mounts"],[{"Type":"bind","RW":False}])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))
        # Existing C06 Safe and AI export rejection remains enforced.
        from pve_deepaudit.ai_audit_tools import export_safe_bundle
        safe=self.base/"safe-denied";safe.mkdir(mode=0o700)
        with self.assertRaises((ValueError,raw.LocalAuditError,OSError)):raw.write_local_safe_bundle(path,safe)
        with self.assertRaises(ValueError):export_safe_bundle(path,safe)
        self.assertEqual(list(safe.iterdir()),[])
        # Reuse this verified ledger, not an independently edited report.
        import hashlib
        from pve_deepaudit.cli import main
        from contextlib import redirect_stdout
        from io import StringIO
        expected_dir = self.base/"expected"; expected_dir.mkdir(mode=0o700)
        output = self.base/"comparison"; output.mkdir(mode=0o700)
        def check(kind, selector, field, phase, unit, value):
            return dict(kind=kind,selector=selector,generation=None if kind=="pbs" else row["generation"],field=field,phase=phase,unit=unit,value=value)
        sel = "lxc:100/"+ident
        checks = [check("docker",sel,"Memory","declared","bytes",123456789),
                  check("docker",sel,"Privileged","declared",None,False),
                  check("docker",sel,"CapAdd","declared",None,["SYS_ADMIN"]),
                  check("docker",sel,"MemorySwap","declared","bytes_memory_plus_swap",0),
                  check("docker",sel,"Memory","effective","bytes",123456789),
                  check("docker",sel,"health","runtime",None,"healthy"),
                  check("docker","lxc:100/"+"b"*64,"Memory","declared","bytes",123456789),
                  check("network","lxc:100","net0.bridge","declared",None,"vmbr0"),
                  check("network","lxc:100","net0.vlan_tag","declared","vlan_id",20),
                  check("network","lxc:100","net0.firewall","declared",None,False),
                  check("volume","lxc:100","rootfs.storage","declared",None,"pool"),
                  check("volume","lxc:100","rootfs.storage","effective",None,"pool"),
                  check("volume","lxc:100","rootfs.volume","declared",None,"subvol-100-disk-0"),
                  check("pbs","target-0","visible_snapshots","runtime","count",1),
                  check("pbs","target-0","protected_visible_count","runtime","count",1),
                  check("pbs","target-0","verified_ok_visible_count","runtime","count",1),
                  check("pbs","target-1","protected_visible_count","runtime","count",0)]
        expected = {"schema":"pve-deepaudit-local-expected-v1", "session":path.name,
                    "manifest_sha256":hashlib.sha256((path/"manifest.json").read_bytes()).hexdigest(),
                    "admission_sha256":None,"fixture_only":True,"node":"fixture","checks":checks}
        (expected_dir/"expected.json").write_bytes(raw._metadata_bytes(expected)); (expected_dir/"expected.json").chmod(0o600)
        with redirect_stdout(StringIO()):
            self.assertEqual(main(["local-compare","--expected",str(expected_dir),str(path),"--output",str(output)]),0)
        comparison = next(output.iterdir())
        result = json.loads((comparison/"comparison.json").read_text())
        self.assertEqual([r["state"] for r in result["checks"]],
            ["MATCH","MATCH","MATCH","UNKNOWN","UNKNOWN","MATCH","UNKNOWN","MATCH","MATCH","MATCH","MATCH","UNKNOWN","MATCH","MATCH","MATCH","MATCH","UNKNOWN"])
        with redirect_stdout(StringIO()):
            self.assertEqual(main(["local-compare-verify","--expected",str(comparison),str(expected_dir),str(path)]),0)
        self.assertFalse(result["identity_verified"])
        self.assertNotIn(b"PRIVATE_SENTINEL",(comparison/"comparison.json").read_bytes())
        # Existing private report pager handles the maximum 8 x 64 mounts
        # without raising META_CAP or displacing other report evidence.
        mounts=[{"Type":"volume","Name":"v"*195+str(i),"RW":False} for i in range(64)]
        records=[{"id":f"{i:064x}","Mounts":mounts} for i in range(8)]
        pages=raw._guest_report_pages({"state":"PARTIAL","observations":{"w3_docker":{"inspect_details":records}}},0)
        self.assertGreater(len(pages),1)
        self.assertTrue(all(len(raw._metadata_bytes(d))<=raw.META_CAP for _,d in pages))
        self.assertEqual([r for _,d in pages[:-1] for r in d["rows"]],records)

    def test_w3_docker_list_projection_failure_sealed_replay(self):
        import contextlib
        import io
        import stat
        program={"__name__":"fixture"}
        exec(compile(ex.P3_DOCKER_PROGRAM,"<fixed-docker-worker>","exec"),program)
        ident="a"*64; route=f"/containers/{ident}/json"
        container={"Id":ident,"ImageID":"sha256:"+"b"*64,"State":"running","Ports":[],"Mounts":[],"NetworkSettings":{"Networks":{}},"Labels":{}}
        image_route="/images/json?all=1"
        responses={"/containers/json?all=1":[container],image_route:[{"Id":"sha256:"+"c"*64,"RepoTags":["invalid tag PRIVATE_SENTINEL"]}],
                   "/networks":[],"/volumes":{"Volumes":[]},route:{"Id":ident,"HostConfig":{"RestartPolicy":{"Name":"no","MaximumRetryCount":0},"Memory":1024}}}
        fake_os=SimpleNamespace(geteuid=lambda:0,lstat=lambda _:SimpleNamespace(st_uid=0,st_mode=stat.S_IFDIR|0o700),
                 open=lambda *args:3,fstat=lambda _:SimpleNamespace(st_uid=0,st_mode=stat.S_IFSOCK|0o660),close=lambda _:None,
                 O_PATH=1,O_NOFOLLOW=2,O_CLOEXEC=4)
        calls=[]
        def get(fd,path,pid):
            calls.append(path)
            return responses[path]
        program.update(os=fake_os,bounded=lambda *args:"systemd",guard=lambda _:((42,),"inode"),get=get)
        stdout=io.StringIO()
        with contextlib.redirect_stdout(stdout):program["main"]()
        self.assertEqual(calls,[*program["LISTS"],route])
        _,_,data=self.fixtures(1)
        target={"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[fixed_lxc_argv(target,Operation.DEB)]=b"docker.io\t26.1.0\tamd64\tii \t\n"
        data[("/usr/sbin/pct","exec","100","--",*raw.GUEST_APPLIANCE_REGISTRY["app-docker-unit"])]=b"Id=docker.service\nLoadState=loaded\nActiveState=active\nMainPID=42\n"
        data[("/usr/sbin/pct","exec","100","--",*ex.P3_DOCKER_VECTOR)]=stdout.getvalue().encode()
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["p3_docker_scope"]["visible_counts"],{"containers":1,"images":None,"networks":0,"volumes":0})
        detail=row["observations"]["w3_docker"]
        self.assertEqual(detail["inspect_details"][0]["HostConfig"]["Memory"],1024)
        self.assertEqual(dict((r["route"],r["state"]) for r in detail["request_states"])[image_route],"PARSE_FAILED")
        self.assertNotIn(b"PRIVATE_SENTINEL",stdout.getvalue().encode())
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_w3_inactive_docker_and_pbs_failure_replay(self):
        from pve_deepaudit.pbs_readonly import _PBSGetFailure
        _, _, data = self.fixtures(1)
        target = {"vmid":"100", "type":"lxc", "route":"pct", "state":"running", "reason":"candidate-only"}
        data[fixed_lxc_argv(target, Operation.DEB)] = b"docker.io\t26.1.0\tamd64\tii \t\n"
        data[("/usr/sbin/pct","exec","100","--",*raw.GUEST_APPLIANCE_REGISTRY["app-docker-unit"])] = b"Id=docker.service\nLoadState=loaded\nActiveState=inactive\nMainPID=0\n"
        def get(route):
            if route == "version":
                return {"version":"3.4.0"}
            if route == "admin/datastore/store1/snapshots":
                return []
            raise _PBSGetFailure("TRANSPORT_FAILED")
        data[ex.P3_PBS_VECTOR] = blob(ex._p3_pbs_native_detail(get, ("store1", "store2"), namespace_children=False, check=lambda:None))
        path = self.run_case(data, projected=True)
        self.assertTrue(c.verify_session(path)["integrity_verified"])
        row = json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["p3_docker_scope"]["inventory_state"], "INACTIVE")
        self.assertFalse(row["p3_docker_scope"]["actual_transport_verified"])
        self.assertIsNone(json.loads((path/"g000-p3-docker-inventory-read.start.json").read_text())["argv"])
        host = json.loads((path/"host-report.json").read_text())
        ref = host["host_control_detail"]["observation_indexes"]["p3"]["pbs_native_results"]
        index = json.loads((path/ref["file"]).read_text())
        rows = [row for page in index["pages"] for row in json.loads((path/page["file"]).read_text())["rows"]]
        self.assertEqual(rows[1]["metadata"]["visible_snapshots"], 0)
        self.assertEqual(rows[2]["state"], "TRANSPORT_FAILED")
        self.assertIsNone(rows[2]["metadata"])

    def test_p2_freebsd_kernel_and_package_route(self):
        from pve_deepaudit.admin_readonly_runtime import fixed_qga_argv, fixed_appliance_candidate, ApplianceOperation
        _, _, data = self.fixtures(1, kind="qemu")
        target={"vmid":"100","type":"qemu","route":"qga-probe","state":"running","reason":"candidate-only"}
        caps=frozenset(("guest-exec","guest-exec-status","guest-get-osinfo"))
        data[("/usr/sbin/qm","guest","cmd","100","info")]=blob({"supported_commands":[{"name":n,"enabled":True} for n in sorted(caps)]})
        data[("/usr/sbin/qm","guest","cmd","100","get-osinfo")]=blob({"id":"freebsd","name":"PRIVATE_SENTINEL"})
        data[fixed_qga_argv(target,Operation.KERNEL,caps)]=blob({"exited":1,"exitcode":0,"out-data":"FreeBSD 14.2-RELEASE-p3 amd64\n"})
        vector=fixed_appliance_candidate(target,ApplianceOperation.FREEBSD_PACKAGES,reviewed_platform="freebsd",capabilities=caps)
        data[vector]=blob({"exited":1,"exitcode":0,"out-data":"pkg\t2.0.0_1,1\n","err-data":"PRIVATE_SENTINEL"})
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        row=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(row["observations"]["platform"],{"status":"partial","distribution_id":"freebsd","distribution_version":None,"kernel_release":"14.2-RELEASE-p3","architecture":"amd64"})
        self.assertEqual(row["operations"]["packages"],"OBSERVED")
        self.assertEqual(row["observations"]["packages"]["packages"],[{"name":"pkg","version":"2.0.0_1,1"}])
        for probe in ("os","service-files","timer-files",*raw.DEB_PAGES):
            self.assertIsNone(json.loads((path/("g000-"+probe+"-read.start.json")).read_text())["argv"])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_p2_apk_does_not_assert_systemd_absence(self):
        _, _, data=self.fixtures(1)
        target={"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[fixed_lxc_argv(target,Operation.OS)]=b"ID=alpine\nVERSION_ID=3.20\n"
        data[fixed_lxc_argv(target,Operation.APK)]=b"busybox-1.36.1-r1\n"
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        guest=json.loads((path/"guest-000.json").read_text())
        self.assertEqual(guest["operations"]["packages"],"OBSERVED")
        self.assertEqual(guest["operations"]["service-files"],"UNSUPPORTED")
        self.assertIsNone(json.loads((path/"g000-service-files-read.start.json").read_text())["argv"])
        self.assertEqual(guest["source_states"]["service-files"],"UNSUPPORTED")

    def test_w4_host_projection_precision_and_declaration_replay(self):
        verdict={"outcomes":[("host-process-executables","SUCCESS")],"sealed_evidence":{"host-process-executables":{"stdout":{"bytes":1}}},"projected_fixture":True}
        with patch.object(deep,"_verified_stdout",side_effect=raw.LocalAuditError("integrity")):
            with self.assertRaisesRegex(raw.LocalAuditError,"integrity"):
                deep._host_inventory_detail(None,verdict)
        _,_,data=self.fixtures(0)
        vectors=lambda name:raw._fixed_host_vectors(name,v2=False,window=self.window)[0]
        data[vectors("host-process-executables")]=b"1 /usr/bin/systemd\n2 /opt/PRIVATE_SENTINEL (deleted)\n3\n"
        data[vectors("host-block-transport")]=blob({"blockdevices":[
            {"name":"sda","type":"disk","model":"Fixture SSD 1","tran":"sata","size":1000,"serial":"PRIVATE_SENTINEL","wwn":"PRIVATE_SENTINEL","children":[{"name":"sda1","type":"part","model":"PRIVATE_SENTINEL"}]},
            {"name":"nvme0n1","type":"disk","model":"/PRIVATE_SENTINEL","size":2000},
            {"name":"zd0","type":"disk","model":"PRIVATE_SENTINEL","size":10}]})
        data[vectors("personal-zpool-list")]=b"tank\t1.82T\t512G\t-\tONLINE\n"
        data[vectors("pve-storage-config")]=blob([{"storage":"omitted","type":"dir"},{"storage":"enabled","type":"dir","disable":0},{"storage":"disabled","type":"dir","disable":1}])
        firewall=("/usr/bin/pvesh","get",ex.P3_PVE_PATHS["p3-firewall-options"].format(node="fixture"),"--output-format","json")
        data[firewall]=blob({"enable":0,"policy_in":"DROP"})
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        host=json.loads((path/"host-report.json").read_text())
        executable=host["host_inventory_detail"]["namespace_metadata"]["host-process-executables"]
        obs=executable["observation"]
        self.assertEqual(executable["state"],"PARTIAL")
        self.assertEqual((obs["rows_observed"],obs["absolute_paths_observed"],obs["absolute_paths_not_observed"]),(3,2,1))
        self.assertIsNone(obs["qualified_paths"])
        self.assertIsNone(obs["unqualified_paths"])
        self.assertFalse(obs["process_identity_verified"])
        self.assertEqual(executable["service_label_observation"]["state"],"SOURCE_UNAVAILABLE")
        rows=lambda field:json.loads((path/f"host-control-{field}-0000.json").read_text())["rows"]
        disks=rows("control-reported_disks")
        self.assertEqual([(r["device"],r["model"],r["identity_confidence"]) for r in disks],[("/dev/sda","Fixture SSD 1","path-only"),("/dev/nvme0n1","","path-only")])
        pool=rows("p2_passive-zfs_pool_capacity")[0]
        self.assertEqual((pool["size"],pool["allocated"],pool["free"]),("1.82T","512G","-"))
        self.assertEqual(pool["capacity_precision"],{"size":"APPROXIMATE_DISPLAY","allocated":"APPROXIMATE_DISPLAY","free":"UNAVAILABLE"})
        self.assertEqual({r["storage"]:r["disabled"] for r in rows("control-storage")},{"omitted":None,"enabled":False,"disabled":True})
        self.assertFalse(host["host_control_detail"]["observations"]["p3"]["firewall_rules_effective_verified"])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(f.read_bytes() for f in path.iterdir()))
        from pve_deepaudit.ai_audit_tools import export_safe_bundle
        safe=self.base/"safe-denied";safe.mkdir(mode=0o700)
        with self.assertRaises((ValueError,raw.LocalAuditError,OSError)):raw.write_local_safe_bundle(path,safe)
        with self.assertRaises(ValueError):export_safe_bundle(path,safe)
        self.assertEqual(list(safe.iterdir()),[])

    def test_w5_typed_expected_comparison(self):
        _, _, data = self.fixtures(0, 1)
        target = {"type":"lxc", "vmid":"100"}
        data[_target_path("fixture", target, "config")] = blob({"digest":"a"*40,"memory":1024,"onboot":0,"cores":2})
        vectors = lambda op: raw._fixed_host_vectors(op, v2=False, window=self.window)[0]
        data[vectors("pve-storage-config")] = blob([{"storage":"pool","type":"dir","disable":0},{"storage":"missing","type":"dir"}])
        data[vectors("host-block-transport")] = blob({"blockdevices":[{"name":"sda","type":"disk","model":"Fixture SSD","tran":"sata","size":1024}]})
        data[vectors("personal-zpool-list")] = b"tank\t1.82T\t512G\t-\tONLINE\n"
        data[ex.P2_HOST_VECTORS["p2-zfs-properties"]] = b"tank/data\tfilesystem\t10\t20\t10\t-\t0\t0\n"
        path = self.run_case(data, projected=True)
        import hashlib
        guest = json.loads((path/"guest-000.json").read_text())
        expectation = self.base/"expected"; expectation.mkdir(mode=0o700)
        out = self.base/"comparison-output"; out.mkdir(mode=0o700)
        def check(kind, selector, field, phase, unit, value, generation=None):
            return dict(kind=kind,selector=selector,field=field,phase=phase,unit=unit,value=value,generation=generation)
        checks = [check("storage","pool","disabled","declared",None,False),
                  check("storage","pool","disabled","effective",None,False),
                  check("storage","missing","disabled","declared",None,False),
                  check("storage","absent","disabled","declared",None,False),
                  check("disk","/dev/sda","model","reported",None,"Fixture SSD"),
                  check("zpool","tank","size","runtime","bytes",2000),
                  check("zpool","tank","size","display","display","1.82T"),
                  check("zpool","tank","allocated","display","display","500G"),
                  check("zpool","tank","free","display","display","1G"),
                  check("zfs-dataset","tank/data","quota","declared","bytes",0),
                  check("guest","lxc:100","onboot","declared",None,False,guest["generation"]),
                  check("guest","lxc:100","cores","declared","count",3,guest["generation"]),
                  check("guest","lxc:100","memory","declared","bytes",1024**3,"0"*64)]
        doc = {"schema":"pve-deepaudit-local-expected-v1", "session":path.name,
               "manifest_sha256":hashlib.sha256((path/"manifest.json").read_bytes()).hexdigest(),
               "admission_sha256":None,"fixture_only":True,"node":"fixture","checks":checks}
        manifest = expectation/"expected.json"
        def write(doc):
            manifest.write_bytes(raw._metadata_bytes(doc)); manifest.chmod(0o600)
        write(doc)
        comparison = raw.write_local_comparison(expectation,path,out,expected=True)
        result = json.loads((comparison/"comparison.json").read_text())
        self.assertEqual([r["state"] for r in result["checks"]],
            ["MATCH","UNKNOWN","UNKNOWN","UNKNOWN","UNKNOWN","UNKNOWN","MATCH","DIFFERENT","UNKNOWN","MATCH","MATCH","DIFFERENT","UNKNOWN"])
        self.assertFalse(result["identity_verified"])
        self.assertTrue(result["fixture_only"])
        self.assertTrue(raw.verify_local_comparison(comparison,expectation,path,expected=True)["projection_verified"])
        self.assertEqual(comparison.stat().st_mode & 0o777,0o700)
        self.assertEqual((comparison/"comparison.json").stat().st_mode & 0o777,0o600)
        from pve_deepaudit.history import typed_expected_state
        self.assertEqual(typed_expected_state(False,0),"UNKNOWN")
        self.assertEqual(typed_expected_state(0,0.0),"MATCH")
        self.assertEqual(typed_expected_state({"ro":False},{"ro":False,"backup":True}),"MATCH")
        self.assertEqual(typed_expected_state({"ro":False,"backup":True},{"ro":True}),"UNKNOWN")
        # Input replacement between analysis and publication is rejected.
        observation = raw._w5_observation
        def changed(*args, **kwargs):
            result = observation(*args, **kwargs)
            write({**doc,"checks":[{**checks[0],"value":True},*checks[1:]]})
            return result
        with patch.object(raw,"_w5_observation",side_effect=changed),self.assertRaises(raw.LocalAuditError):
            raw.write_local_comparison(expectation,path,out,expected=True)
        self.assertEqual(list(out.iterdir()),[comparison])
        write(doc)
        # An edited expectation is not the approved comparison input.
        write({**doc,"checks":[{**checks[0],"value":True},*checks[1:]]})
        with self.assertRaises(raw.LocalAuditError):raw.verify_local_comparison(comparison,expectation,path,expected=True)
        for bad in ({**doc,"manifest_sha256":"0"*64},{**doc,"fixture_only":False},
                    {**doc,"checks":[{**checks[0],"value":0}]},{**doc,"checks":[checks[0],checks[0]]},
                    {**doc,"checks":[{**checks[0],"field":"unapproved"}]}):
            write(bad)
            with self.assertRaises(raw.LocalAuditError):raw.compare_local_runs(expectation,path,expected=True)
        write(doc)
        manifest.chmod(0o644)
        with self.assertRaises(raw.LocalAuditError):raw.compare_local_runs(expectation,path,expected=True)
        manifest.chmod(0o600)
        # Edited comparison bytes cannot be verified from sealed sources.
        (comparison/"comparison.json").write_bytes(raw._metadata_bytes({**result,"identity_verified":True}))
        with self.assertRaises(raw.LocalAuditError):raw.verify_local_comparison(comparison,expectation,path,expected=True)

    def test_p2_passive_host_cpu_usb_zpool(self):
        _, _, data=self.fixtures(0)
        vectors=lambda name:raw._fixed_host_vectors(name,v2=False,window=self.window)[0]
        data[vectors("cpu")]=blob({"lscpu":[{"field":"Architecture:","data":"x86_64"},{"field":"CPU(s):","data":"4"},{"field":"Socket(s):","data":"1"},{"field":"Model name:","data":"PRIVATE_SENTINEL"}]})
        data[vectors("usb-tree")]=b"/:  Bus 01.Port 1: Dev 1, Class=root_hub, Driver=xhci_hcd/2p, 480M\n    |__ Port 2: Dev 2, If 0, Class=Mass Storage, Driver=uas, 5000M\n"
        data[vectors("personal-zpool-list")]=b"tank\t100G\t20G\t80G\tONLINE\n"
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        detail=json.loads((path/"host-report.json").read_text())["host_control_detail"]
        obs=detail["observations"]["p2_passive"]
        self.assertEqual(obs["cpu"]["lscpu"][1],{"field":"CPU(s):","data":"4"})
        self.assertEqual(obs["usb_tree"]["uas_interface_rows"],1)
        self.assertFalse(obs["usb_tree"]["disk_attachment_verified"])
        rows=json.loads((path/"host-control-p2_passive-zfs_pool_capacity-0000.json").read_text())["rows"]
        self.assertEqual(rows,[{"pool":"tank","size":"100G","allocated":"20G","free":"80G","health":"ONLINE","capacity_precision":dict.fromkeys(("size","allocated","free"),"APPROXIMATE_DISPLAY")}])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_p2_storage_dataset_dm_routes_and_replay(self):
        _, _, data = self.fixtures(0)
        vectors = lambda name: raw._fixed_host_vectors(name, v2=False, window=self.window)[0]
        data[vectors("personal-zfs-list")] = b"tank/data\t10G\t80G\t/tank/data\n"
        data[vectors("personal-dm-info")] = b"vg-lv|253|0|LVM-PRIVATE_SENTINEL|L--w\n"
        data[vectors("personal-dm-deps")] = b"vg-lv: 1 dependencies : (8, 1)\n"
        path = self.run_case(data, projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        rows = lambda field: json.loads((path/f"host-control-p2_passive-{field}-0000.json").read_text())["rows"]
        self.assertEqual(rows("zfs_datasets"), [{"dataset":"tank/data","used":"10G","available":"80G","mountpoint":"/tank/data"}])
        self.assertEqual(rows("device_mapper"), [{"name":"vg-lv","major":253,"minor":0,"attributes":"L--w"}])
        self.assertEqual(rows("device_mapper_dependencies"), [{"name":"vg-lv","reported_dependencies":[[8,1]]}])
        dispositions = {r["source"]:r for r in (json.loads(f.read_text()) for f in path.glob("disposition-*.json"))}
        for source in ("personal-zfs-list", "personal-dm-info", "personal-dm-deps"):
            self.assertEqual(dispositions[source]["state"], "OBSERVED")
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(f.read_bytes() for f in path.iterdir()))

    def test_p2_usb_health_fixed_route_and_replay(self):
        import base64
        _, _, data = self.fixtures(0)
        vectors = lambda name: raw._fixed_host_vectors(name, v2=False, window=self.window)[0]
        data[vectors("host-block-transport")] = blob({"blockdevices":[{"name":"sdb","kname":"sdb","type":"disk","tran":"usb","serial":"PRIVATE_SENTINEL"},
            {"name":"sdc","kname":"sdc","type":"disk","tran":"usb","serial":"DUPLICATE"},
            {"name":"sdd","kname":"sdd","type":"disk","tran":"usb","serial":"DUPLICATE"},
            {"name":"sdb1","type":"part","tran":"usb"}, {"name":"zd0","type":"disk","tran":"usb"}]})
        data[vectors("device-instance-before")] = blob({"blockdevices":[{"name":n,"kname":n,"type":"disk","tran":"usb","maj:min":f"8:{i*16}","disk-seq":i}
            for i,n in enumerate(("sdb","sdc","sdd"),1)]})
        boot = b"12345678-1234-1234-1234-123456789abc"
        data[vectors("device-boot-before")] = boot+b"\n"
        selector = ["sdb","8:16",1,ex.hashlib.sha256(boot).hexdigest()]
        vector = ("/usr/bin/python3","-I","-B","-c",ex.USB_HEALTH_PROGRAM,json.dumps(selector,separators=(",",":")))
        payload = bytearray(512)
        payload[0] = 1
        payload[2:7] = bytes([5,1,0,99,90])
        payload[511] = -sum(payload)%256
        data[vector] = blob({"state":"CAPTURED","bridge":{"vid":"152d","pid":"0578","revision":"0204","driver":"uas"},
            "power":"ACTIVE_OR_IDLE","same_fd_verified":True,"payload_b64":base64.b64encode(payload).decode()})
        path = self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        rows=json.loads((path/"host-control-p2_passive-usb_health-0000.json").read_text())["rows"]
        self.assertEqual([r["selection_state"] for r in rows],["SELECTED","IDENTITY_UNQUALIFIED","IDENTITY_UNQUALIFIED"])
        self.assertEqual(rows[0]["observation"]["state"],"OBSERVED")
        self.assertTrue(rows[0]["observation"]["same_fd_verified"])
        self.assertFalse(rows[0]["observation"]["health"]["overall_health_verified"])
        dispositions={r["source"]:r for r in (json.loads(f.read_text()) for f in path.glob("disposition-*.json"))}
        self.assertEqual(dispositions[raw.PERSONAL_USB_IDS[0]]["state"],"OBSERVED")
        self.assertEqual(dispositions[raw.PERSONAL_USB_IDS[1]]["state"],"NOT_APPLICABLE")
        contents=b"".join(f.read_bytes() for f in path.iterdir())
        for private in (b"PRIVATE_SENTINEL",b"DUPLICATE",boot,base64.b64encode(payload)):
            self.assertNotIn(private,contents)

    def test_p2_usb_identity_and_dm_status_replay(self):
        _, _, data = self.fixtures(0)
        vectors = lambda name: raw._fixed_host_vectors(name, v2=False, window=self.window)[0]
        data[vectors("host-block-transport")] = blob({"blockdevices":[{"name":"sdb","type":"disk","tran":"usb","serial":"PRIVATE_SENTINEL"},
            {"name":"sdb1","type":"part","tran":"usb"},{"name":"zd0","type":"disk","tran":"usb"}]})
        snap = blob({"blockdevices":[{"name":"sdb","kname":"sdb","type":"disk","tran":"usb","maj:min":"8:16","disk-seq":3}]})
        data[vectors("device-instance-before")] = snap
        boot = b"12345678-1234-1234-1234-123456789abc\n"
        data[vectors("device-boot-before")] = boot
        data[vectors("personal-dm-status")] = b"vg-thin: 0 1024 thin-pool 1 9/10 20/100 - rw PRIVATE_SENTINEL\n"
        path = self.run_case(data, projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        rows = lambda field: json.loads((path/f"host-control-p2_passive-{field}-0000.json").read_text())["rows"]
        self.assertEqual(rows("usb_instance_binding"), [{"reported_name":"sdb","instance_state":"ENDPOINTS_MATCH",
            "bridge_verified":False,"power_verified":False,"smart_execution_authorized":False,
            "physical_identity_verified":False,"no_wake_verified":False}])
        self.assertEqual(rows("device_mapper_targets")[0]["metadata_blocks"], [9,10])
        self.assertEqual(rows("device_mapper_targets")[0]["data_blocks"], [20,100])
        all_bytes = b"".join(f.read_bytes() for f in path.iterdir())
        self.assertNotIn(b"PRIVATE_SENTINEL", all_bytes)
        self.assertNotIn(boot.strip(), all_bytes)

    def test_p2_freebsd_process_listener_and_haos_runtime(self):
        from pve_deepaudit.admin_readonly_runtime import fixed_qga_argv, ApplianceOperation, _APPLIANCE_FIXED
        _, _, data = self.fixtures(2, kind="qemu")
        caps = frozenset(("guest-exec","guest-exec-status"))
        reply = lambda text: blob({"exited":1,"exitcode":0,"out-data":text})
        for vmid, os_name in (("100","FreeBSD"),("101","Linux")):
            target = {"vmid":vmid,"type":"qemu","route":"qga-probe","state":"running","reason":"candidate-only"}
            data[("/usr/sbin/qm","guest","cmd",vmid,"info")] = blob({"supported_commands":[{"name":n,"enabled":True} for n in sorted(caps)]})
            data[fixed_qga_argv(target,Operation.KERNEL,caps)] = reply(os_name+" 14.2 amd64\n")
            if vmid == "100":
                prefix = fixed_qga_argv(target,Operation.KERNEL,caps)[:-2]
                for op, text in ((ApplianceOperation.FREEBSD_PACKAGES,"pkg\t2.0\n"),
                                 (ApplianceOperation.FREEBSD_PROCESSES,"PRIVATE_SENTINEL\nsshd\n"),
                                 (ApplianceOperation.FREEBSD_LISTENERS,"USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\nroot sshd 12 3 tcp4 *:22 *:*\n")):
                    data[(*prefix,*_APPLIANCE_FIXED[op][1])] = reply(text)
            else:
                data[fixed_qga_argv(target,Operation.OS,caps)] = reply("ID=haos\nVERSION_ID=14.2\n")
                data[fixed_qga_argv(target,Operation.SERVICE_UNITS,caps)] = reply("docker.service loaded active running PRIVATE_SENTINEL\n")
        path = self.run_case(data, projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        b = json.loads((path/"guest-000.json").read_text())
        self.assertEqual(b["observations"]["freebsd_metadata"]["process-names"]["items_observed"], 2)
        self.assertEqual(b["observations"]["freebsd_metadata"]["listeners"]["tcp_rows"], 1)
        self.assertEqual(b["observations"]["freebsd_metadata"]["process-names"]["process_types"], {"other":1,"sshd":1})
        self.assertEqual(b["observations"]["freebsd_metadata"]["listeners"]["protocol_families"], {"tcp4":1})
        self.assertEqual(b["operations"]["listeners"], "OBSERVED")
        self.assertEqual(b["source_states"]["listeners"], "OBSERVED")
        h = json.loads((path/"guest-001.json").read_text())
        self.assertEqual(h["observations"]["haos_runtime"]["units"]["docker.service"]["active"], "active")
        self.assertEqual(h["operations"]["service-units"], "PARTIAL")
        self.assertEqual(h["source_states"]["service-units"], "PARTIAL")
        self.assertNotIn(b"PRIVATE_SENTINEL", b"".join(f.read_bytes() for f in path.iterdir()))

    def test_p2_hardware_zfs_mount_capacity_and_replay(self):
        _, _, data = self.fixtures(0)
        hw = {"p2-dmi": b"Handle 0x0000, DMI type 0, 24 bytes\nBIOS Information\n\tVersion: 1.2\n\tRelease Date: 01/02/2024\nHandle 0x0001, DMI type 17, 40 bytes\nMemory Device\n\tSize: 16 GB\n\tSpeed: 3200 MT/s\n\tSerial Number: PRIVATE_SENTINEL\nHandle 0x0002, DMI type 17, 40 bytes\nMemory Device\n\tSize: No Module Installed\n",
              "p2-pci": b"0000:00:01.0 0106: 8086:1234 (rev 02)\n\tKernel driver in use: ahci\n",
              "p2-usb-ids": blob([{"bus":"001","device":"002","vid":"152d","pid":"0578"}]),
              "p2-sensors": blob({"PRIVATE_SENTINEL":{"Adapter":"ISA adapter","fan label":{"fan1_input":1200},"temp label":{"temp1_input":42.5}}}),
              "p2-zfs-properties": b"tank/data\tfilesystem\t100\t200\t50\t-\t0\t0\n",
              "p2-zfs-snapshots": b"tank/data@s1\t10\t40\t1700000000\n"}
        for op, payload in hw.items():
            data[ex.P2_HOST_VECTORS[op]] = payload
        data[raw._fixed_host_vectors("personal-zpool-status",v2=False,window=self.window)[0]] = (
            b"  pool: tank\n state: ONLINE\n  scan: scrub repaired 0B in 00:01:00 with 0 errors\nconfig:\n        tank ONLINE 0 0 0\n          /dev/disk/by-id/PRIVATE_SENTINEL ONLINE 0 0 0\n")
        mounts=("1 1 0:1 / / rw - overlay overlay rw\n2 1 8:1 / /mnt/local rw - ext4 /dev/sda1 rw\n"
                "3 1 0:3 / /mnt/remote rw - nfs PRIVATE_SENTINEL rw\n4 3 8:2 / /mnt/remote/local rw - ext4 /dev/sdb1 rw\n"
                "5 1 0:4 / /mnt/auto rw - autofs systemd rw\n6 5 8:3 / /mnt/auto/local rw - ext4 /dev/sdc1 rw\n")
        data[raw._fixed_host_vectors("host-mountinfo",v2=False,window=self.window)[0]]=mounts.encode()
        _, sealed = ex._project_stdout("mountinfo-guard", mounts.encode(),node="fixture")
        selected = [r for r in ex._p2_mount_targets(sealed) if r["selection_state"]=="SELECTED"]
        self.assertEqual([r["mountpoint"] for r in selected],["/mnt/local"])
        counters={"f_frsize":4096,"f_blocks":100,"f_bfree":50,"f_bavail":40,"f_files":10,"f_ffree":8,"f_favail":8}
        data[("/usr/bin/python3","-I","-B","-c",ex.P2_MOUNT_PROGRAM,selected[0]["payload"])]=blob({"state":"OBSERVED","counters":counters})
        data[raw._fixed_host_vectors("pve-storage-config",v2=False,window=self.window)[0]]=blob([{"storage":"vg-test","type":"lvmthin","vgname":"vg","thinpool":"thin","password":"PRIVATE_SENTINEL"}])
        data[raw._fixed_host_vectors("host-block-transport",v2=False,window=self.window)[0]]=blob({"blockdevices":[{"name":"sda","type":"disk","children":[{"name":"vg-thin","type":"lvm"}]}]})
        path = self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        rows=lambda field:json.loads((path/f"host-control-p2_passive-{field}-0000.json").read_text())["rows"]
        self.assertEqual(rows("p2_dmi")[1]["size_bytes"],16*1024**3)
        self.assertEqual(rows("p2_pci")[0]["driver"],"ahci")
        self.assertEqual(rows("p2_usb_ids")[0]["vid"],"152d")
        self.assertEqual(rows("p2_sensors")[1]["milli_value"],42500)
        self.assertEqual(rows("p2_zfs_properties")[0]["referenced"],50)
        self.assertEqual(rows("p2_zfs_snapshots")[0]["creation"],1700000000)
        self.assertEqual(rows("p2_zpool_status")[0]["scan"],"SCRUB_COMPLETED")
        self.assertEqual([r["selection_state"] for r in rows("mount_capacity")],["MOUNT_UNQUALIFIED","SELECTED","MOUNT_UNQUALIFIED"])
        self.assertEqual(rows("mount_capacity")[1]["observation"]["counters"],counters)
        relation=json.loads((path/"host-control-control-storage_backing_labels-0000.json").read_text())["rows"][0]
        self.assertTrue(relation["thinpool_label_observed"])
        self.assertFalse(relation["backend_membership_verified"])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(f.read_bytes() for f in path.iterdir()))

    def test_p2_stopped_guest_volume_declaration(self):
        _, _, data = self.fixtures(0, 4, "qemu")
        vectors=lambda op:raw._fixed_host_vectors(op,v2=False,window=self.window)[0]
        data[vectors("pve-storage-config")]=blob([{"storage":"local-zfs","type":"zfspool","pool":"tank/vmdata"}])
        data[ex.P2_HOST_VECTORS["p2-zfs-properties"]]=b"tank/vmdata/vm-100-disk-0\tvolume\t100\t200\t50\t500\t0\t0\n"
        def config(vmid):return _target_path("fixture",{"type":"qemu","vmid":str(vmid)},"config")
        data[config(100)]=blob({"digest":"a"*40,"vmid":100,"scsi0":"local-zfs:vm-100-disk-0,PRIVATE_SENTINEL=1","sshkeys":"PRIVATE_SENTINEL"})
        data[config(101)]=blob({"digest":"a"*40,"vmid":101,"lock":"backup","scsi0":"local-zfs:vm-100-disk-0"})
        data[config(102)]=blob({"digest":"a"*40,"vmid":999,"scsi0":"local-zfs:vm-100-disk-0"})
        del data[config(103)]
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        for i in range(4):
            row=json.loads((path/f"guest-{i:03d}.json").read_text())
            self.assertEqual(row["state"],"GUEST_STOPPED")
            self.assertFalse(row["p2_volume_membership_scope"]["effective_attachment_verified"])
            self.assertFalse(row["p2_volume_membership_scope"]["snapshot_consistency_verified"])
            if i==0:
                self.assertEqual(row["p2_volume_membership_scope"]["state"],"DECLARATION_ONLY")
                self.assertEqual(row["pve_configuration"]["state"],"UNKNOWN")
                self.assertIsNone(row["pve_configuration"]["detail"])
                self.assertTrue(row["p2_volume_membership"][0]["backend_membership_verified"])
                self.assertEqual(row["p2_volume_membership"][0]["evidence_ids"][0],"e000-config")
            else:
                self.assertEqual(row["p2_volume_membership_scope"]["state"],"CONFIG_UNQUALIFIED")
                self.assertNotIn("p2_volume_membership",row)
            w2 = row["w2_native"]
            if i == 0:
                self.assertEqual(w2["backing_evidence"], "METADATA_MATCH_ONLY")
            else:
                self.assertIsNone(w2["declaration"]["volume_slots"])
            self.assertEqual(w2["workload"]["state"], "NOT_APPLICABLE")
        self.assertFalse(list(path.glob("g[0-9]*.start.json")))
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(p.read_bytes() for p in path.iterdir()))

    def test_p2_lvm_membership_and_sealed_replay(self):
        from copy import deepcopy
        _,_,data=self.fixtures(1,1)
        vectors=lambda name:raw._fixed_host_vectors(name,v2=False,window=self.window)[0]
        boot=b"12345678-1234-1234-1234-123456789abc"
        for op in ("device-boot-before","device-boot-after"):data[vectors(op)]=boot+b"\n"
        snap={"blockdevices":[{"name":"nvme0n1","kname":"nvme0n1","type":"disk","tran":"nvme","maj:min":"259:0","disk-seq":4}]}
        for op in ("device-instance-before","device-instance-after"):data[vectors(op)]=blob(snap)
        block={"blockdevices":[{"name":"nvme0n1","type":"disk","tran":"nvme","rm":False,"children":[{"name":"nvme0n1p3","type":"part","fstype":"LVM2_member","children":[{"name":"pve-data_tdata","type":"lvm"}]}]}]}
        data[vectors("host-block-transport")]=blob(block)
        digest=ex.hashlib.sha256(boot).hexdigest()
        selector=[["nvme0n1p3","nvme0n1","259:0",4,digest]]
        self.assertEqual(ex._p2_lvm_selectors(block,snap,snap,digest,digest),selector)
        inactive=deepcopy(block);inactive["blockdevices"][0]["children"][0].pop("children")
        self.assertEqual(ex._p2_lvm_selectors(inactive,snap,snap,digest,digest),[])
        ambiguous=deepcopy(block);ambiguous["blockdevices"].append(deepcopy(block["blockdevices"][0]))
        self.assertEqual(ex._p2_lvm_selectors(ambiguous,snap,snap,digest,digest),[])
        self.assertIsNone(ex._p2_lvm_selectors(block,snap,snap,digest,"b"*64))
        uid=lambda n:(str(n)*6)+("-"+str(n)*4)*5+"-"+str(n)*6
        payload={"report":[{"pv":[{"pv_name":"/dev/nvme0n1p3","pv_uuid":uid(1),"vg_name":"pve","vg_uuid":uid(2),"pv_size":"1000","pv_free":"100","pv_attr":"a--"}],
                 "vg":[{"vg_name":"pve","vg_uuid":uid(2),"vg_attr":"wz--n-","vg_size":"1000","vg_free":"100","pv_count":"1","lv_count":"3"}],
                 "lv":[{"vg_name":"pve","vg_uuid":uid(2),"lv_name":"data","lv_uuid":uid(3),"lv_attr":"twi---tz--","lv_size":"800","pool_lv":""},
                       {"vg_name":"pve","vg_uuid":uid(2),"lv_name":"vm-100-disk-0","lv_uuid":uid(4),"lv_attr":"Vwi---tz--","lv_size":"500","pool_lv":"data"},
                       {"vg_name":"pve","vg_uuid":uid(2),"lv_name":"vm-101-disk-0","lv_uuid":uid(5),"lv_attr":"Vwi---tz--","lv_size":"300","pool_lv":"data"}],"pvseg":[],"seg":[]}]}
        vector=("/usr/bin/python3","-I","-B","-c",ex.P2_LVM_PROGRAM,json.dumps(selector,separators=(",",":")))
        data[vector]=blob({"state":"CAPTURED","devices":["nvme0n1p3"],"report":payload})
        stores=[{"storage":"local-lvm","type":"lvmthin","vgname":"pve","thinpool":"data"},
                {"storage":"local-zfs","type":"zfspool","pool":"tank/vmdata"}]
        data[vectors("pve-storage-config")]=blob(stores)
        data[ex.P2_HOST_VECTORS["p2-zfs-properties"]]=b"tank/vmdata/subvol-100-disk-1\tfilesystem\t100\t200\t50\t-\t0\t0\n"
        t={"type":"lxc","vmid":"100"}
        data[_target_path("fixture",t,"config")]=blob({"digest":"a"*40,"rootfs":"local-lvm:vm-100-disk-0,size=500,PRIVATE_SENTINEL=hidden","mp0":"local-zfs:subvol-100-disk-1,mp=/private","sshkeys":"PRIVATE_SENTINEL"})
        data[_target_path("fixture",{"type":"lxc","vmid":"101"},"config")]=blob({"digest":"b"*40,"vmid":101,"rootfs":"local-lvm:vm-101-disk-0"})
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        stopped=json.loads((path/"guest-001.json").read_text())
        self.assertEqual(stopped["state"],"GUEST_STOPPED")
        self.assertTrue(stopped["p2_volume_membership"][0]["backend_membership_verified"])
        self.assertFalse(stopped["p2_volume_membership"][0]["effective_attachment_verified"])
        rows=lambda field:json.loads((path/f"host-control-p2_passive-{field}-0000.json").read_text())["rows"]
        self.assertTrue(rows("lvm_vgs")[0]["complete"])
        report=json.loads((path/"guest-000.json").read_text())
        members=report["p2_volume_membership"]
        self.assertEqual(len(members),2)
        self.assertTrue(all(r["backend_membership_verified"] and not r["physical_backing_verified"] and not r["effective_attachment_verified"] for r in members))
        content=b"".join(p.read_bytes() for p in path.iterdir())
        for secret in (b"PRIVATE_SENTINEL",boot,uid(2).encode()):self.assertNotIn(secret,content)
        normalized=ex._p2_lvm_result(json.loads(data[vector]))
        cfg={"rootfs":"local-lvm:vm-100-disk-0"}
        self.assertFalse(c._p2_backend_membership(cfg,[{**stores[0],"shared":1}],normalized,None,node="fixture")[0]["backend_membership_verified"])
        self.assertFalse(c._p2_backend_membership(cfg,[stores[0],{**stores[0],"storage":"alias"}],normalized,None,node="fixture")[0]["backend_membership_verified"])
        self.assertFalse(c._p2_backend_membership(cfg,[{**stores[0],"thinpool":"wrong"}],normalized,None,node="fixture")[0]["backend_membership_verified"])

    def test_p2_freebsd_remaining_sources_and_linux_init(self):
        from pve_deepaudit.admin_readonly_runtime import fixed_qga_argv, ApplianceOperation, _APPLIANCE_FIXED
        _, _, data = self.fixtures(3, kind="qemu")
        caps = frozenset(("guest-exec","guest-exec-status"))
        reply=lambda text:blob({"exited":1,"exitcode":0,"out-data":text})
        for vmid in ("100","101","102"):
            target={"vmid":vmid,"type":"qemu","route":"qga-probe","state":"running","reason":"candidate-only"}
            data[("/usr/sbin/qm","guest","cmd",vmid,"info")]=blob({"supported_commands":[{"name":n,"enabled":True} for n in sorted(caps)]})
            kernel=fixed_qga_argv(target,Operation.KERNEL,caps);prefix=kernel[:-2]
            data[kernel]=reply("FreeBSD 14.2 amd64\n" if vmid=="100" else "Linux 6.1 x86_64\n")
            if vmid=="100":
                for op, text in ((ApplianceOperation.FREEBSD_PACKAGES,"pkg\t2.0\n"),(ApplianceOperation.FREEBSD_PROCESSES,"sshd\n"),(ApplianceOperation.FREEBSD_LISTENERS,"USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\nroot sshd 12 3 tcp4 *:22 *:*\n")):
                    data[(*prefix,*_APPLIANCE_FIXED[op][1])]=reply(text)
                for probe, text in {"interfaces":"em0 lo0\n","mountinfo":"/dev/ada0p2 / ufs rw 1 1\nPRIVATE_SENTINEL /tmp tmpfs rw 0 0\n",
                    "freebsd-route":"Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGS em0\n",
                    "freebsd-df":"Filesystem 1024-blocks Used Avail Capacity iused ifree %iused Mounted on\n/dev/ada0p2 100 20 80 20% 10 90 10% /\n",
                    "freebsd-pf":"Status: Enabled for 0 days\n  current entries 2\n", "freebsd-userland":"14.2-RELEASE-p1\n"}.items():
                    data[(*prefix,*deep.C06_FREEBSD_VECTORS[probe])]=reply(text)
            else:
                data[fixed_qga_argv(target,Operation.OS,caps)]=reply("ID=fedora\nVERSION_ID=40\n" if vmid=="101" else "ID=unreviewed\nVERSION_ID=1\n")
                data[(*prefix,*deep.C06_INIT_VECTOR)]=reply("openrc-init\n" if vmid=="101" else "PRIVATE_SENTINEL\n")
                if vmid=="101":
                    data[fixed_qga_argv(target,Operation.RPM,caps)]=reply("bash\t5.2\tx86_64\nprocps-ng\t4.0\tx86_64\n")
                    data[fixed_qga_argv(target,Operation.PROCESS_NAMES,caps)]=reply("sshd\n")
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        guest=json.loads((path/"guest-000.json").read_text());obs=guest["observations"]["freebsd_metadata"]
        self.assertEqual(obs["interfaces"]["items_observed"],2)
        self.assertEqual(obs["mountinfo"]["items_observed"],2)
        self.assertEqual(obs["freebsd-route"]["default_rows"],1)
        self.assertEqual(obs["interfaces"]["interface_types"],{"em":1,"lo":1})
        self.assertEqual(obs["mountinfo"]["filesystem_types"],{"ufs":1,"tmpfs":1})
        self.assertEqual(obs["mountinfo"]["root_access_mode"],"rw")
        self.assertEqual(obs["freebsd-route"]["families_observed"],["ipv4"])
        self.assertEqual(obs["freebsd-route"]["route_types"],{"gateway":1})
        self.assertEqual(obs["freebsd-route"]["interface_types"],{"em":1})
        self.assertEqual(obs["freebsd-df"]["rows"][0]["mount_scope"],"root")
        self.assertEqual(obs["freebsd-df"]["rows"][0]["inodes_free"],90)
        self.assertEqual(obs["freebsd-pf"]["state_entries"],2)
        self.assertEqual(obs["freebsd-userland"]["version"],"14.2-RELEASE-p1")
        r=json.loads((path/"guest-001.json").read_text())
        self.assertEqual(r["observations"]["packages"]["manager"],"rpm")
        self.assertEqual(r["observations"]["init_metadata"]["reported_init"],"openrc-init")
        self.assertEqual(r["observations"]["linux_metadata"]["linux-process-names"]["items_observed"],1)
        self.assertEqual(r["source_states"]["service-units"],"UNSUPPORTED")
        u=json.loads((path/"guest-002.json").read_text())
        self.assertEqual(u["observations"]["init_metadata"]["reported_init"],"unknown")
        self.assertEqual(u["source_states"]["init-kind"],"PARTIAL")
        self.assertIsNone(json.loads((path/"g002-packages-read.start.json").read_text())["argv"])
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(f.read_bytes() for f in path.iterdir()))

    def test_p2_backup_metadata_guarded_routes_and_replay(self):
        _, _, data = self.fixtures(0)
        stores=[{"storage":"local-test","type":"dir","path":"/mnt/test","content":"backup","is_mountpoint":1,"password":"PRIVATE_SENTINEL"},
                {"storage":"remote-test","type":"dir","path":"/mnt/remote","content":"backup"},
                {"storage":"stale-test","type":"dir","path":"/mnt/stale","content":"backup"},
                {"storage":"shared-test","type":"dir","path":"/mnt/test","content":"backup","shared":1},
                {"storage":"change-test","type":"dir","path":"/mnt/changed","content":"backup","is_mountpoint":1}]
        mounts=("1 1 0:1 / / rw - overlay overlay rw\n"
                "2 1 8:1 / /mnt/test rw - ext4 /dev/sda1 rw\n"
                "3 1 0:3 / /mnt/remote rw - nfs PRIVATE_SENTINEL rw\n"
                "4 1 0:4 / /mnt/changed rw - tmpfs tmpfs rw\n")
        data[raw._fixed_host_vectors("pve-storage-config",v2=False,window=self.window)[0]]=blob(stores)
        data[raw._fixed_host_vectors("host-mountinfo",v2=False,window=self.window)[0]]=mounts.encode()
        targets=raw._storage_artifact_targets(stores,mounts,self.window,mounted_local=True)
        selected={row["storage"]:row for row in targets if row.get("operation")}
        self.assertEqual(set(selected),{"local-test","change-test"})
        name="vzdump-qemu-100-2026_01_02-03_04_05.vma.zst"
        for storage,row in selected.items():
            payload=json.dumps([row["path"],row["mounts"],raw.BACKUP_ARTIFACT_NAME,raw.BACKUP_ARTIFACT_LIMIT],sort_keys=True,separators=(",",":"))
            vector=("/usr/bin/python3","-I","-B","-c",raw.BACKUP_ARTIFACT_PROGRAM,payload)
            data[vector]=blob({"state":"OBSERVED","examined":1,"unqualified":0,"artifacts":[[name,1024,1234]]} if storage=="local-test" else
                              {"state":"MOUNT_OR_PATH_CHANGED","examined":0,"unqualified":0,"artifacts":[]})
        path=self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        doc=json.loads((path/"host-report.json").read_text())["host_control_detail"]
        self.assertFalse(doc["observations"]["p2_backup"]["content_read"])
        rows=json.loads((path/"host-control-p2_backup-targets-0000.json").read_text())["rows"]
        by={r["storage"]:r for r in rows}
        self.assertEqual(by["local-test"]["observation"]["state"],"OBSERVED")
        self.assertEqual(by["change-test"]["observation"]["state"],"MOUNT_OR_PATH_CHANGED")
        self.assertEqual(by["remote-test"]["selection_state"],"BACKING_OR_POWER_POLICY_UNVERIFIED")
        self.assertEqual(by["stale-test"]["selection_state"],"REQUIRED_MOUNT_NOT_QUALIFIED")
        self.assertEqual(by["shared-test"]["selection_state"],"DISABLED_OR_SHARED")
        files=json.loads((path/"host-control-p2_backup-files-0000.json").read_text())["rows"]
        self.assertEqual(files,[{"storage":"local-test","filename":name,"size_bytes":1024,"mtime_ns":1234}])
        dispositions={r["source"]:r for r in (json.loads(f.read_text()) for f in path.glob("disposition-*.json"))}
        self.assertEqual(dispositions[selected["local-test"]["operation"]]["state"],"OBSERVED")
        self.assertEqual(dispositions[selected["change-test"]["operation"]]["state"],"PARTIAL")
        self.assertIsNone(json.loads((path/"personal-backup-2.start.json").read_text())["argv"])
        self.assertEqual(dispositions["personal-backup-2"]["state"],"NOT_APPLICABLE")
        self.assertNotIn(b"PRIVATE_SENTINEL",b"".join(f.read_bytes() for f in path.iterdir()))

    def test_p2_backup_target_and_entry_limits_not_complete(self):
        _, _, data = self.fixtures(0)
        stores = [{"storage":f"local-{i}","type":"dir","path":f"/mnt/t{i}","content":"backup","is_mountpoint":1}
                  for i in range(len(raw.PERSONAL_BACKUP_IDS)+1)]
        mounts = "1 1 0:1 / / rw - overlay overlay rw\n" + "".join(
            f"{i+2} 1 0:{i+2} / /mnt/t{i} rw - tmpfs tmpfs rw\n" for i in range(len(stores)))
        data[raw._fixed_host_vectors("pve-storage-config",v2=False,window=self.window)[0]] = blob(stores)
        data[raw._fixed_host_vectors("host-mountinfo",v2=False,window=self.window)[0]] = mounts.encode()
        targets = raw._storage_artifact_targets(stores,mounts,self.window,mounted_local=True)
        for i, row in enumerate(r for r in targets if r.get("operation")):
            payload = json.dumps([row["path"],row["mounts"],raw.BACKUP_ARTIFACT_NAME,raw.BACKUP_ARTIFACT_LIMIT],sort_keys=True,separators=(",",":"))
            vector = ("/usr/bin/python3","-I","-B","-c",raw.BACKUP_ARTIFACT_PROGRAM,payload)
            data[vector] = blob({"state":"LIMIT_REACHED" if i==0 else "OBSERVED",
                "examined":raw.BACKUP_ARTIFACT_LIMIT if i==0 else 0,"unqualified":0,"artifacts":[]})
        path = self.run_case(data,projected=True)
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])
        detail = json.loads((path/"host-report.json").read_text())["host_control_detail"]["observations"]["p2_backup"]
        self.assertFalse(detail["full_inventory_verified"])
        self.assertFalse(detail["content_read"])
        rows = json.loads((path/"host-control-p2_backup-targets-0000.json").read_text())["rows"]
        limited = [row for row in rows if row["selection_state"] == "TARGET_LIMIT"]
        self.assertEqual(len(limited),1)
        self.assertNotIn("evidence_id",limited[0])
        capped = [row for row in rows if row.get("observation",{}).get("state") == "LIMIT_REACHED"]
        self.assertEqual(len(capped),1)
        self.assertFalse(capped[0]["observation"]["snapshot_complete"])
        dispositions = {r["source"]:r for r in (json.loads(f.read_text()) for f in path.glob("disposition-*.json"))}
        self.assertEqual(dispositions[capped[0]["evidence_id"]]["state"],"PARTIAL")

    def test_projected_guard_wrong_vmid_never_qualifies_guest(self):
        _, _, data = self.fixtures(1)
        target = {"vmid":"100","type":"lxc","route":"pct","state":"running","reason":"candidate-only"}
        data[_target_path("fixture",target,"config")] = blob({"digest":"a"*40,"vmid":101})
        path = self.run_case(data, projected=True)
        result = json.loads((path/"g000-generation-pre-config.result.json").read_text())
        self.assertEqual(result["state"],"COMMAND_FAILED")
        self.assertFalse((path/"g000-kernel-read.start.json").exists())
        w2 = json.loads((path / "guest-000.json").read_text())["w2_native"]
        self.assertFalse(w2["workload"]["running_guard_qualified"])
        self.assertIsNone(w2["declaration"]["volume_slots"])
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_projected_discovery_failure_seals_partial_without_guest_reads(self):
        _, _, data = self.fixtures(1)
        data[_NODES] = c.ProjectedFixtureFailure("TOOL_MISSING")
        path = self.run_case(data, projected=True)
        report = c.verify_session(path)
        self.assertEqual(report["stop_reason"],"CAPTURE_SESSION_STOP")
        self.assertTrue(report["integrity_verified"])
        self.assertFalse((path/"guest-resources.start.json").exists())
        self.assertTrue(c.verify_receipt(path)["replay"]["integrity_verified"])

    def test_production_guest_route_reuses_sealed_generation_guards(self):
        _, _, data = self.fixtures(1, 0)
        path = self.run_case(data)
        plan = json.loads((path / "inventory.json").read_text())
        fd = raw._private_dir(path)
        try:
            for op, kind in (("g000-generation-pre-config", "guard-config"),
                             ("g000-kernel-read", "kernel"),
                             ("g000-os-read", "os-release")):
                dispatch, projection = c.production_dispatch(fd, node="fixture", window=self.window,
                                                              operation=op, plan=plan)
                self.assertEqual(projection, kind)
                self.assertIsNotNone(dispatch.argv)
                self.assertTrue(raw._registered_local_guest_argv(dispatch.argv))
            with patch.object(raw, "_trusted_vector", side_effect=lambda argv: argv):
                dispatch, kind, command = ex._prepare_registered_worker(fd, node="fixture", window=self.window,
                                                        operation="g000-kernel-read", plan=plan)
            self.assertEqual(command[5:], dispatch.argv)
            self.assertEqual(kind, "kernel")
            self.assertEqual(dispatch.argv[:4], ("/usr/sbin/pct", "exec", "100", "--"))
        finally:
            os.close(fd)

    def test_production_dispatch_allowlist_and_denied_sensitive_routes(self):
        for op, kind in (("guest-nodes", "nodes"), ("guest-resources", "resources"),
                         ("host-platform", "kernel"), ("host-os-release", "os-release")):
            dispatch, projection = c.production_dispatch(None, node="fixture", window=self.window, operation=op)
            self.assertEqual(projection, kind)
            self.assertEqual(dispatch, c.fixed_dispatch(None, node="fixture", window=self.window, operation=op))
        for op, kind in (("kernel-warnings","p3-kernel-log"),("host-process-executables","process-executable-summary"),
                         ("systemd-units","host-unit-runtime"),("mdstat","mdstat-summary"),("host-netdev","netdev-counters"),
                         *((op,op) for op in ex.HOST_UNIT_KINDS)):
            dispatch, projection = c.production_dispatch(None,node="fixture",window=self.window,operation=op)
            self.assertIsNotNone(dispatch.argv)
            self.assertEqual(projection,kind)
        for op in ex.HOST_FIREWALL_ALIASES:
            dispatch, projection = c.production_dispatch(None,node="fixture",window=self.window,operation=op)
            self.assertIsNone(dispatch.argv)  # no sealed backend, no query
            self.assertIsNone(projection)
        with self.assertRaises(raw.LocalAuditError):
            c.production_dispatch(None, node="fixture", window=self.window, operation="g000-kernel-read")

    def test_fixed_dispatch_denies_unknown_operation_and_unbound_guest(self):
        route = c.fixed_dispatch(None, node="fixture", window=self.window, operation="host-platform")
        self.assertEqual(route.argv, raw._fixed_host_vectors("host-platform", v2=False, window=self.window)[0])
        self.assertEqual(route.family, "host")
        self.assertIsNone(route.denied().argv)
        self.assertEqual(c.fixed_dispatch(None, node="fixture", window=self.window, operation="guest-nodes").argv, _NODES)
        for operation in ("shell", "g000-kernel-read"):
            with self.assertRaises(raw.LocalAuditError):
                c.fixed_dispatch(None, node="fixture", window=self.window, operation=operation)
        with self.assertRaises(raw.LocalAuditError):
            c.fixed_dispatch(None, node="other", window=self.window, operation="host-platform")

    def test_i03_old_raw_entry_does_not_accept_new_plan(self):
        with self.assertRaisesRegex(raw.LocalAuditError, "separate session ledger"):
            deep._run(self.base, (), None, timeout=1, whole_timeout=1, per_command_bytes=4096,
                      total_bytes=4096, reserve=0, guest_plan={"collector_profile": c.PROFILE})


class PressureBatchBoundaryTests(unittest.TestCase):
    """Deterministic pressure/batch regression; no worker or cgroup launches."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fd = raw._private_dir(Path(self.tmp.name))
        self.addCleanup(os.close, self.fd)
        self.argv = ("fixture-probe",)
        self.op = "fixture-probe"

    def ledger(self, *, zeros=17, empty=False, replay=False, now=None):
        # Actual last committed checkpoint and final capture timestamps.
        # CPU after that checkpoint is a synthetic, monotonic in-budget value.
        batch_start = 7805275461074
        batch_cpu = 779829858
        cpu = 810000000
        tick = [batch_start]
        deadline = SessionDeadline(clock_ns=lambda: tick[0])
        budget = ex.BatchBudget(deadline, ex.Policy(), batch_cpu)
        # Use actual session-relative timestamps with a zero clock origin.
        deadline._start = 0
        boundary = SimpleNamespace(enforced=True, usage=lambda: cpu,
                                   set_rate=lambda rate: None)
        ledger = c.Ledger(self.fd, None if replay else {self.argv: b"fixture"},
                          budget=None if replay else budget, boundary=boundary,
                          deadline=deadline, pressure_enabled=True,
                          delegated=True, kernel_pressure=True)
        ledger.sequence = 674
        ledger.batch_first = 674 if empty else 649
        ledger.batch_count = 14
        ledger.batch_start = batch_start
        ledger.cpu_end = batch_cpu
        ledger.chain = "a" * 64
        ledger.batch_chain = "b" * 64
        ledger.available = lambda: 1 << 20
        tick[0] = now if now is not None else (
            batch_start if empty else 8247357339318)
        good = dict(memory_kib=1024 * 1024, cpu_psi=2000, memory_psi=0,
                    io_psi=0, cpu_busy=0, load_per_cpu=0)
        bad = {**good, "memory_kib": 1}
        samples = iter([bad] * zeros + [good] * 100)
        ledger.pressure_sampler = SimpleNamespace(
            sample=lambda elapsed: (elapsed, next(samples)))
        def sleep(seconds):
            tick[0] += int(seconds * ex.NS)
        return ledger, tick, sleep

    def admit(self, ledger, sleep):
        # Only the budget and committed metadata paths execute; storage
        # geometry is synthetic, as in the existing CollectorTests fixture.
        with patch.object(ex.time, "sleep", side_effect=sleep), \
             patch.object(raw.os, "fstatvfs", return_value=SimpleNamespace(
                 f_blocks=5242880, f_bavail=2621440, f_frsize=4096)):
            return ledger.admission(self.op, self.argv)

    def test_observed_pressure_wait_rolls_batch_before_sleep_and_replays(self):
        ledger, tick, sleep = self.ledger()
        self.assertEqual(self.admit(ledger, sleep), 30 * ex.NS)
        batch = raw._meta(self.fd, "batch-000674.json")
        pressure = raw._meta(self.fd, "pressure-000674.json")
        self.assertEqual(batch["first"], 649)
        self.assertEqual(batch["end"], 674)
        self.assertEqual(batch["elapsed_start_ns"], 7805275461074)
        self.assertEqual(batch["elapsed_end_ns"], 8247357339318)
        self.assertEqual(batch["cpu_start_usec"], 779829858)
        self.assertEqual(batch["cpu_end_usec"], 810000000)
        self.assertEqual(ledger.budget.base, batch["cpu_end_usec"])
        self.assertEqual(len(pressure["samples"]), 18)
        self.assertEqual(pressure["requested_rate"], 10)
        self.assertEqual(tick[0] - ledger.batch_start, 255 * ex.NS)
        replay, _, replay_sleep = self.ledger(replay=True)
        self.assertIsNone(self.admit(replay, replay_sleep))
        self.assertEqual(replay.chain, ledger.chain)
        self.assertEqual(replay.files, ledger.files)

    def test_no_pressure_preserves_existing_batch(self):
        ledger, _, sleep = self.ledger(zeros=0)
        self.assertEqual(self.admit(ledger, sleep), 30 * ex.NS)
        self.assertEqual(ledger.batch_first, 649)
        self.assertEqual(ledger.files, {"pressure-000674.json"})

    def test_persistent_pressure_stops_within_batch_and_replays(self):
        ledger, tick, sleep = self.ledger(zeros=100)
        with self.assertRaisesRegex(c.CollectionStop, "RESOURCE_PRESSURE"):
            self.admit(ledger, sleep)
        self.assertEqual(ledger.files, {"batch-000674.json",
                                       "pressure-000674.json", "stop.json"})
        self.assertLessEqual(tick[0] - ledger.batch_start, 555 * ex.NS)
        replay, _, replay_sleep = self.ledger(replay=True)
        with self.assertRaisesRegex(c.CollectionStop, "RESOURCE_PRESSURE"):
            self.admit(replay, replay_sleep)
        self.assertEqual(replay.files, ledger.files)
        self.assertEqual(replay.chain, ledger.chain)

    def test_empty_batch_has_no_fabricated_checkpoint(self):
        ledger, tick, sleep = self.ledger(zeros=100, empty=True)
        with self.assertRaisesRegex(c.CollectionStop, "RESOURCE_PRESSURE"):
            self.admit(ledger, sleep)
        self.assertEqual(ledger.files, {"pressure-000674.json", "stop.json"})
        self.assertLessEqual(tick[0] - ledger.batch_start, 555 * ex.NS)
        replay, _, replay_sleep = self.ledger(empty=True, replay=True)
        with self.assertRaisesRegex(c.CollectionStop, "RESOURCE_PRESSURE"):
            self.admit(replay, replay_sleep)
        self.assertEqual(replay.chain, ledger.chain)

    def test_checkpoint_binding_remains_fail_closed(self):
        ledger, _, sleep = self.ledger()
        self.admit(ledger, sleep)
        # Replay from a wrong chain must not accept the early checkpoint.
        replay, _, replay_sleep = self.ledger(replay=True)
        replay.chain = "0" * 64
        with self.assertRaisesRegex(raw.LocalAuditError, "checkpoint binding mismatch"):
            self.admit(replay, replay_sleep)
