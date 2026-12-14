"""C06 source identity, round-first planning and sealed offline replay."""
import json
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

    def test_i03_old_raw_entry_does_not_accept_new_plan(self):
        with self.assertRaisesRegex(raw.LocalAuditError, "separate session ledger"):
            deep._run(self.base, (), None, timeout=1, whole_timeout=1, per_command_bytes=4096,
                      total_bytes=4096, reserve=0, guest_plan={"collector_profile": c.PROFILE})
