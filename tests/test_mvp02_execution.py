"""C06 disposable Linux fixtures; never invoke PVE or require live delegation."""
from dataclasses import replace
import hashlib
import json
import fcntl
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from pve_deepaudit import local_audit as raw
from pve_deepaudit import mvp02_execution as e
from pve_deepaudit.mvp02_scheduler import NS, SessionDeadline, Unit


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.policy = replace(e.Policy(), batch_ns=12*NS, command_ns=4*NS,
                              term_ns=100_000_000, kill_ns=300_000_000, output_cap=8192, replay_ns=10*NS)

    def tasks(self, *modes):
        return [(Unit(f"work-{i}", f"target-{i}", "generation", 1), mode) for i, mode in enumerate(modes)]

    def run_plan(self, tasks, policy=None):
        with patch.object(e, "_memory_ready", return_value=True):
            path = e.run_fixture_session(self.base, tasks, policy=policy or self.policy, allow_uncontained_fixture=True)
        return path, e.verify_fixture_session(path)

    def test_t17_t19_batch_accounting(self):
        clock = [0]
        d = SessionDeadline(clock_ns=lambda: clock[0])
        b = e.BatchBudget(d, e.Policy(), 10)
        self.assertEqual(b.admit(10), 30*NS)
        self.assertEqual(b.admit(60_000_010), 0)
        b.rollover(60_000_010)
        self.assertEqual(b.admit(60_000_010), 30*NS)
        self.assertEqual(b.total_usec, 60_000_000)
        clock[0] = 600*NS
        self.assertEqual(b.admit(61_000_010), 0)
        with self.assertRaises(raw.LocalAuditError):
            b.sample(1)
        b.rollover(61_000_010)
        clock[0] = 82_800*NS
        self.assertEqual(b.admit(61_000_010), 0)

    def test_t18_actual_serial_batch_and_replay(self):
        tasks = self.tasks(*(["ok"]*6))
        short = replace(self.policy, batch_units=2)
        path, result = self.run_plan(tasks, short)
        self.assertTrue(result["integrity_verified"])
        self.assertEqual(result["state"], "SEALED_FIXTURE")
        self.assertEqual(result["raw_bytes"], 48)
        self.assertFalse(result["cgroup_enforced_recorded"])
        self.assertFalse(result["cpu_accounting_verified"])
        self.assertTrue(all(state == "OBSERVED" for state, _ in result["dispositions"].values()))
        self.assertEqual(len(list(path.glob("unit-*.start.json"))), 6)
        self.assertEqual(e.verify_fixture_session(path), result)
        self.assertEqual(result["batch_count"], 3)
        receipt = json.loads((path.parent / (path.name + "-verification.json")).read_text())
        self.assertEqual(receipt["replay"]["state"], "REPLAY_VERIFIED")
        self.assertEqual(receipt["replay"]["result_sha256"], e._digest(result))

    def test_t20_hang_ignored_term_and_flood(self):
        for mode in ("hang", "ignore-term", "flood"):
            with self.subTest(mode=mode):
                start = time.monotonic()
                path, result = self.run_plan(self.tasks(mode, "ok"))
                self.assertLess(time.monotonic()-start, 18)
                self.assertEqual(result["state"], "SEALED_PARTIAL")
                self.assertEqual(result["dispositions"]["work-0"][0], "UNCERTAIN_EXECUTION")
                self.assertEqual(result["dispositions"]["work-1"], ("NOT_ATTEMPTED", "SHARED_CONTAINMENT_UNCERTAIN"))
                self.assertLessEqual(result["raw_bytes"], self.policy.output_cap)
                self.assertEqual(len(list(path.glob("unit-*.start.json"))), 1)
                fd = raw._private_dir(path)
                try:
                    cap = raw._meta(fd, "unit-000000.result.json")["capture"]
                finally:
                    os.close(fd)
                self.assertEqual(cap["reason"], "OUTPUT_LIMIT" if mode == "flood" else "TIMEOUT")
                self.assertTrue(cap["unread_output_possible"])
                self.assertIsNotNone(cap["returncode"])
                if mode == "ignore-term":
                    self.assertEqual(cap["returncode"], -9)

    def test_t20_heartbeat_does_not_reset_progress_watchdog(self):
        path, result = self.run_plan(self.tasks("heartbeat"), replace(self.policy, stale_ns=2*NS))
        cap = json.loads((path / "unit-000000.result.json").read_text())["capture"]
        self.assertEqual(cap["reason"], "NO_PROGRESS")
        self.assertGreater(cap["streams"]["stdout"]["bytes"], 0)
        self.assertEqual(result["state"], "SEALED_PARTIAL")

    def test_t20_detached_uncertain(self):
        _, result = self.run_plan(self.tasks("detached", "ok"))
        self.assertEqual(result["dispositions"]["work-0"][0], "UNCERTAIN_EXECUTION")
        self.assertEqual(result["dispositions"]["work-1"][0], "NOT_ATTEMPTED")

    def test_t21_no_resume_and_tamper(self):
        path, _ = self.run_plan(self.tasks("ok", "fail", "ok"))
        old = path / "closure.json"
        original = old.read_bytes()
        old.unlink()
        self.assertEqual(e.verify_fixture_session(path)["state"], "UNSEALED_NO_REPLAY")
        other, result = self.run_plan(self.tasks("ok"))
        self.assertNotEqual(path, other)
        self.assertTrue(result["integrity_verified"])
        old.write_bytes(original)
        old.chmod(0o600)
        segment = next(path.glob("unit-*.stdout.part-*"))
        segment.write_bytes(b"tamper!!")
        with self.assertRaises(raw.LocalAuditError):
            e.verify_fixture_session(path)

    def test_t21_rechained_unreleased_observation_rejected(self):
        path, _ = self.run_plan(self.tasks("ok"))
        result_path = path / "unit-000000.result.json"
        batch_path = path / "batch-000000.json"
        closure_path = path / "closure.json"
        terminal = json.loads(result_path.read_text())
        batch = json.loads(batch_path.read_text())
        closure = json.loads(closure_path.read_text())
        # A valid stream digest and an internally consistent hash chain do
        # not establish that the worker release actually happened.
        terminal["capture"]["released"] = False
        batch["record_chain"] = e._chain("0" * 64, terminal)
        closure["record_chain"] = batch["record_chain"]
        closure["checkpoint_chain"] = e._chain("0" * 64, batch)
        for file, document in ((result_path, terminal), (batch_path, batch), (closure_path, closure)):
            file.write_bytes(raw._metadata_bytes(document))
        with self.assertRaises(raw.LocalAuditError):
            e.verify_fixture_session(path)

    def test_t21_checkpoint_publication_guard(self):
        path, _ = self.run_plan(self.tasks("ok"))
        guard = path / ("closure.json" + raw._CHECKPOINT_SUFFIX)
        guard.touch(mode=0o600)
        self.assertFalse(e.verify_fixture_session(path)["integrity_verified"])

    def test_t22_raw_ceiling_and_pressure(self):
        path, result = self.run_plan(self.tasks("ok", "ok"), replace(self.policy, raw_cap=8))
        self.assertEqual(result["raw_bytes"], 8)
        self.assertEqual(result["dispositions"]["work-1"], ("NOT_ATTEMPTED", "STORAGE_LIMIT"))
        with patch.object(e, "_memory_ready", return_value=False):
            path = e.run_fixture_session(self.base, self.tasks("ok"), policy=replace(self.policy, pressure_ns=40_000_000, cooldown_ns=10_000_000), allow_uncontained_fixture=True)
        self.assertEqual(e.verify_fixture_session(path)["dispositions"]["work-0"], ("NOT_ATTEMPTED", "RESOURCE_PRESSURE"))

    def test_t20_replay_watchdog_retains_raw(self):
        with patch.object(e, "REPLAY_PROGRAM", e.GATE + "time.sleep(60)"), patch.object(e, "_memory_ready", return_value=True):
            path = e.run_fixture_session(self.base, self.tasks("ok"), policy=replace(self.policy, replay_ns=600_000_000), allow_uncontained_fixture=True)
        receipt = json.loads((path.parent / (path.name + "-verification.json")).read_text())
        self.assertFalse(receipt["replay"]["integrity_verified"])
        self.assertIn(receipt["replay"]["state"], ("REPLAY_TIMEOUT", "REPLAY_FAILED", "FINALIZATION_DEADLINE"))
        self.assertTrue(e.verify_fixture_session(path)["integrity_verified"])

    def test_t21_boot_identity_and_lock(self):
        with patch.object(e, "_boot_id", side_effect=["boot-one", "boot-two"]):
            with self.assertRaises(raw.LocalAuditError):
                e.run_fixture_session(self.base, self.tasks("ok"), policy=self.policy, allow_uncontained_fixture=True)
        paths = list(self.base.glob("session-*"))
        self.assertEqual(len(paths), 1)
        self.assertFalse(e.verify_fixture_session(paths[0])["integrity_verified"])
        fd = raw._private_dir(self.base)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                e.run_fixture_session(self.base, self.tasks("ok"), policy=self.policy, allow_uncontained_fixture=True)
        finally:
            os.close(fd)
        self.assertEqual(len(list(self.base.glob("session-*"))), 1)

    def test_t22_segment_streaming(self):
        fd = raw._private_dir(self.base)
        sink = raw._SegmentSink(fd, "fixture.stdout", e.SEGMENT)
        try:
            data = b"x" * 65536
            digest = hashlib.sha256()
            for _ in range(65):
                sink.append(data)
                digest.update(data)
            sink.finish()
            self.assertEqual(len(sink.parts), 2)
            expected = set()
            info = {"bytes": 65*len(data), "sha256": digest.hexdigest(), "parts": sink.parts}
            self.assertEqual(sum(len(x) for x in raw._segment_chunks(fd, "fixture.stdout", info, e.SEGMENT, e.OUTPUT_CAP, expected)), info["bytes"])
        finally:
            sink.close()
            os.close(fd)

    def test_cgroup_requires_explicit_delegation_and_exact_controls(self):
        self.assertEqual(dict(e.LIMITS), {"cpu.max":"25000 100000", "memory.high":"268435456", "memory.max":"536870912", "memory.swap.max":"0", "memory.oom.group":"1", "pids.max":"32"})
        with self.assertRaises(raw.LocalAuditError):
            e._write_control(-1, "cgroup.subtree_control", "+cpu")
        with self.assertRaises(raw.LocalAuditError):
            e._write_control(-1, "cpu.max", "max 100000")
        with patch.object(e, "PARENT", Path("/sys/fs/cgroup/nonexistent-mvp02-test")):
            with self.assertRaises(OSError):
                e.run_fixture_session(self.base, self.tasks("ok"), policy=self.policy)
        self.assertEqual(list(self.base.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
