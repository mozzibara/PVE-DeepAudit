"""Synthetic Raw -> route -> private Report -> independent Replay (no PVE)."""
import ast
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_local_audit as fixtures
from pve_deepaudit import local_audit as legacy
from pve_deepaudit import mvp02_local_audit as deep


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.engine = deep

    def run_fixture(self, operations=("kernel",), programs=None, **limits):
        """Use the reviewed private segmented sink with synthetic stdout only."""
        a = self.engine
        programs = programs or {"kernel": 'print("fixture")'}
        def resolve(op, fd=None):
            if op in (*a.PERSONAL_HEALTH_IDS, *a.PERSONAL_USB_IDS):
                a._personal_health_vectors(fd, op, 4096)
            if op in a.TASK_DETAIL_IDS:
                a._task_detail_argv(fd, op, limits["page_window"], 4096)
            if isinstance(programs[op], Exception):
                raise programs[op]
            return (sys.executable, "-I", "-B", "-c", "pass")
        def capture(fd, op, argv, *, timeout, cap, reserve, segment_bytes):
            node = ast.parse(programs[op]).body[0].value
            self.assertIsInstance(node, ast.Call)
            self.assertEqual(node.func.id, "print")
            raw = (str(ast.literal_eval(node.args[0])) + "\n").encode()
            streams = {}
            for name, data in (("stdout", raw[:cap]), ("stderr", b"")):
                sink = a._SegmentSink(fd, op + "." + name, segment_bytes)
                try:
                    sink.append(data)
                    sink.finish()
                    streams[name] = {"bytes": len(data), "discarded_bytes": len(raw)-len(data) if name == "stdout" else 0,
                                     "sha256": hashlib.sha256(data).hexdigest(), "parts": sink.parts}
                finally:
                    sink.close()
            return {"state": "SUCCESS" if len(raw) <= cap else "OUTPUT_TRUNCATED", "returncode": 0,
                    "execution_uncertain": False, "streams": streams}
        with patch.object(a, "_capture", side_effect=capture), patch.object(a.subprocess, "Popen", side_effect=AssertionError("PVE execution forbidden")):
            return a._run(self.base, operations, resolve, **{
                "timeout": 10, "per_command_bytes": 65536, "total_bytes": 16*1024*1024, "reserve": 0,
                **limits, "segment_bytes": 4096, "whole_timeout": 600})

    def guest_fixture(self, *args, **kwargs):
        with patch.object(fixtures, "a", self.engine):
            return fixtures.LocalAuditTests.guest_fixture(self, *args, **kwargs)

    def replay(self, host, guest):
        a = self.engine
        out = self.base / "reports"
        out.mkdir(mode=0o700, exist_ok=True)
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("Replay executed command")):
            self.assertTrue(a.verify_guest_origin(guest, host))
            report = a.write_local_combined_report(host, guest, out)
            self.assertTrue(a.verify_local_combined_report(report, host, guest)["integrity_verified"])
        return report

    def test_t01_qga_optional_flags_routes_replay_and_guard(self):
        resources = [{"vmid": 101, "type": "qemu", "node": "fixture", "status": "running"}]
        def alter(op, payload):
            if op.endswith("kernel-read"):
                return {k:v for k,v in payload.items() if not k.endswith("-truncated")}
            return payload
        host, guest, calls = self.guest_fixture(resources, alter)
        self.assertIn("g000-os-read", calls)
        row = self.engine.analyze_guest_local(guest)["guests"][0]
        self.assertEqual(row["operations"]["kernel"], "OBSERVED")
        self.assertEqual(row["operations"]["packages"], "OBSERVED")
        self.replay(host, guest)
        def bad(op, payload):
            return {**payload, "out-truncated": True} if op.endswith("kernel-read") else payload
        _, g, _ = self.guest_fixture(resources, bad)
        self.assertEqual(self.engine.analyze_guest_local(g)["guests"][0]["operations"]["kernel"], "GUEST_OUTPUT_TRUNCATED")
        _, g, calls = self.guest_fixture(resources, lambda op,p: {} if op.endswith("kernel-pre-config") else p)
        self.assertNotIn("g000-kernel-read", calls)

    def test_t02_t04_guest_and_host_typed_sources(self):
        def alter(op,payload):
            if op.endswith("service-files-read"):
                return "credential-agent.service enabled\nfoo\\x2dbar.service enabled\nbad/unit.service enabled\n"
            return payload
        progs = {"host-service-files": 'print("credential-agent.service enabled\\nbad/unit.service enabled")',
                 "host-service-units": 'print("ssh.service loaded active running")',
                 "host-timer-files": 'print("example.timer enabled")',
                 "host-timer-units": 'print("example.timer loaded active waiting")'}
        host, guest, _ = self.guest_fixture(alter=alter, control_host=True, host_programs=progs)
        row = self.engine.analyze_guest_local(guest)["guests"][0]
        self.assertEqual([r["unit"] for r in row["observations"]["systemd"]["installed"]], ["credential-agent.service", r"foo\x2dbar.service"])
        self.assertEqual(row["operations"]["service-files"], "PARTIAL")
        self.assertEqual(row["systemd_coverage"]["timers"], "OBSERVED")
        h = self.engine.analyze_local(host)["host_inventory_detail"]
        self.assertEqual(h["source_states"]["host-service-files"], "PARTIAL")
        self.assertEqual(h["source_states"]["host-timer-files"], "OBSERVED")
        self.assertEqual(h["observations"]["systemd"]["installed"], [{"unit": "credential-agent.service", "state": "enabled"}])
        self.replay(host, guest)

    def test_t03_absent_unknown_and_denied_app_route(self):
        kwargs = dict(metadata=True, qga_metadata=True, guest_runtime_paths=True, maximum_host=True, personal_extended=True)
        host, guest, calls = self.guest_fixture(**kwargs)
        row = self.engine.analyze_guest_local(guest)["guests"][0]
        self.assertEqual(row["operations"]["app-docker-unit"], "NOT_APPLICABLE")
        self.assertEqual(row["operations"]["pbs-datastores"], "NOT_APPLICABLE")
        self.assertEqual(row["capture_states"]["app-docker-unit"], "ACCESS_UNAVAILABLE")
        self.assertNotIn("g000-app-docker-unit-read", calls)
        self.assertNotIn("g000-pbs-datastores-read", calls)
        self.replay(host, guest)
        def incomplete(op,payload):
            return "bad row\n" if op.endswith("packages-read") else payload
        _, guest, calls = self.guest_fixture(alter=incomplete, **kwargs)
        row = self.engine.analyze_guest_local(guest)["guests"][0]
        self.assertEqual(row["operations"]["app-docker-unit"], "UNKNOWN")
        self.assertNotIn("g000-app-docker-unit-read", calls)
        def denied(op,payload):
            if op.endswith("packages-read"):
                return "docker.io\t1.0\tamd64\tii \t\n"
            if op.endswith("app-docker-unit-read"):
                return PermissionError("synthetic access denied")
            return payload
        _, guest, calls = self.guest_fixture(alter=denied, **kwargs)
        row = self.engine.analyze_guest_local(guest)["guests"][0]
        self.assertEqual(row["application_applicability"]["app-docker-unit"], "ELIGIBLE")
        self.assertEqual(row["operations"]["app-docker-unit"], "ACCESS_UNAVAILABLE")
        self.assertIn("g000-app-docker-unit-read", calls)

    def test_t05_block_inventory_sealed_report_and_tamper(self):
        block = {"blockdevices": [{"name": f"zd{i}", "type": "disk", "size": 1000} for i in range(4)]}
        host, guest, _ = self.guest_fixture(control_host=True, host_programs={"host-block-transport": "print("+repr(json.dumps(block))+")"})
        control = self.engine.analyze_local(host)["host_control_detail"]
        rows = control["observations"]["control"]["block_inventory"]
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r["family"] == "ZFS_ZVOL" and r["size_bytes"] == 1000 and not r["smart_candidate"] for r in rows))
        self.assertEqual(control["block_inventory_evidence_id"], "host-block-transport")
        report = self.replay(host, guest)
        # Use the published page index rather than assuming inline representation.
        files = [f for f in report.iterdir() if f.name.endswith(".json") and "block_inventory" in f.name]
        self.assertTrue(files)
        f = files[0]
        f.write_bytes(f.read_bytes() + b" ")
        with self.assertRaises(self.engine.LocalAuditError):
            self.engine.verify_local_combined_report(report, host, guest)

    def test_profile_raw_boundary_and_live_denial(self):
        host, guest, _ = self.guest_fixture()
        for raw in (host, guest):
            self.assertEqual(deep.verify_local(raw)["projection_profile"], deep.PROFILE)
            with self.assertRaises(legacy.LocalAuditError):
                legacy.verify_local(raw)
        self.assertEqual(deep.verify_local(guest)["guest_plan"]["projection_profile"], deep.PROFILE)
        self.engine = legacy
        old_host, old_guest, _ = self.guest_fixture()
        for raw in (old_host, old_guest):
            with self.assertRaises(legacy.LocalAuditError):
                deep.verify_local(raw)
        with patch.object(deep.subprocess, "Popen", side_effect=AssertionError("live launch")):
            with self.assertRaises(legacy.LocalAuditError):
                deep._run(self.base, ("kernel",), lambda op: ("never",), timeout=1, whole_timeout=1,
                          per_command_bytes=4096, total_bytes=4096, reserve=0, execution_mode="LOCAL_HOST")
            with self.assertRaises(legacy.LocalAuditError):
                deep._guest_source_plan(host, "fixture")
            with self.assertRaisesRegex(legacy.LocalAuditError, "injected synthetic fixture"):
                deep._capture(None, "kernel", ("never",), timeout=1, cap=4096, reserve=0, segment_bytes=4096)
