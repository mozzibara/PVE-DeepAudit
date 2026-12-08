"""Offline fixture tests only; never execute PVE commands."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit import local_audit as a


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux fd/pipe contract")
class LocalAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def run_fixture(self, operations=("kernel",), programs=None, **limits):
        programs = programs or {"kernel": "import os; os.write(1,b'fixture')"}
        def resolver(op):
            program = programs[op]
            if isinstance(program, Exception):
                raise program
            return (sys.executable, "-I", "-B", "-c", program)
        return a._run(self.base, operations, resolver, **{
            **dict(timeout=4, whole_timeout=20, per_command_bytes=8*1024*1024,
                   total_bytes=16*1024*1024, reserve=0), **limits})

    def test_large_binary_stdout_and_stderr(self):
        path = self.run_fixture(programs={"kernel": "import os; os.write(1,b'\\xff'*300000); os.write(2,b'x'*200000)"})
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"\xff"*300000)
        self.assertEqual((path/"kernel.stderr.bin").read_bytes(), b"x"*200000)
        self.assertEqual(a.verify_local(path)["raw_bytes_sealed"], 500000)
        self.assertTrue(a.verify_local(path)["complete"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        for file in path.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)

    def test_nonzero_and_missing_do_not_block_independent_success(self):
        path = self.run_fixture(("kernel", "cpu", "interfaces"), {
            "kernel": "import sys; print('partial'); sys.exit(7)",
            "cpu": FileNotFoundError(), "interfaces": "print('later')"})
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "COMMAND_FAILED"], ["cpu", "TOOL_MISSING"], ["interfaces", "SUCCESS"]])
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"partial\n")

    def test_output_cap_retains_prefix_and_continues_completed_route(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os; os.write(1,b'z'*300000)", "cpu": "print('no')"}, per_command_bytes=10000)
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "OUTPUT_TRUNCATED"], ["cpu", "SUCCESS"]])
        self.assertEqual(v["discarded_bytes_observed"], 290000)
        self.assertEqual(v["stop_reason"], "PLAN_EXHAUSTED")
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"z"*10000)
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])

    def test_exact_limit_not_truncated(self):
        path = self.run_fixture(programs={"kernel": "import os; os.write(1,b'a'*4096)"}, per_command_bytes=4096)
        self.assertTrue(a.verify_local(path)["complete"])

    def test_timeout_preserves_output(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os,time; os.write(1,b'first'); time.sleep(10)", "cpu": "print('no')"}, timeout=1)
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"first")
        self.assertEqual(a.verify_local(path)["outcomes"], [["kernel", "TIMEOUT"], ["cpu", "NOT_ATTEMPTED"]])

    def test_total_cap_and_unattempted(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os; os.write(1,b'x'*64)", "cpu": "print('no')"}, total_bytes=64)
        self.assertEqual(a.verify_local(path)["outcomes"], [["kernel", "SUCCESS"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(a.verify_local(path)["stop_reason"], "TOTAL_RAW_LIMIT")

    def test_interrupted_result_persistence_preserves_raw(self):
        original = a._publish
        def interrupted(fd, name, obj):
            if name == "kernel.result.json":
                raise OSError("synthetic disk error")
            return original(fd, name, obj)
        with patch.object(a, "_publish", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = self.base.iterdir()
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fixture")
        v = a.verify_local(path)
        self.assertFalse(v["integrity_verified"])
        self.assertFalse(v["complete"])
        self.assertEqual(v["outcomes"], [["kernel", "INTERRUPTED_UNSEALED"]])
        self.assertEqual(v["raw_bytes_unsealed"], len(b"fixture"))

    def test_tampering_detected(self):
        path = self.run_fixture()
        (path/"kernel.stdout.bin").write_bytes(b"changed")
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_metadata_summary_contradiction(self):
        path = self.run_fixture()
        (path/"summary.json").write_text(json.dumps({"outcomes": [], "raw_bytes": 0, "complete": True}))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_linked_raw_rejected(self):
        path = self.run_fixture()
        target = path/"kernel.stdout.bin"
        target.unlink()
        target.symlink_to(path/"kernel.stderr.bin")
        with self.assertRaises((a.LocalAuditError, OSError)):
            a.verify_local(path)

    def test_linked_output_directory_rejected(self):
        real = self.base/"real"
        real.mkdir(mode=0o700)
        alias = self.base/"alias"
        alias.symlink_to(real, target_is_directory=True)
        self.base = alias
        with self.assertRaises((a.LocalAuditError, OSError)):
            self.run_fixture()
        self.assertEqual(list(real.iterdir()), [])

    def test_public_directory_rejected(self):
        self.base.chmod(0o755)
        with self.assertRaises(a.LocalAuditError):
            self.run_fixture()
        self.assertEqual(list(self.base.iterdir()), [])

    def test_unknown_and_duplicate_operations_rejected_before_writes(self):
        for ops in (("unknown",), ("kernel", "kernel"), ("/bin/sh",), ()):
            with self.subTest(ops=ops), self.assertRaises(a.LocalAuditError):
                self.run_fixture(ops)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_reserve_failure_prevents_launch(self):
        with patch.object(a, "_free", return_value=0):
            with self.assertRaises(a.LocalAuditError):
                self.run_fixture()
        self.assertEqual(list(self.base.iterdir()), [])

    def test_midstream_storage_limit(self):
        with patch.object(a, "_free", side_effect=[10**9, 10**9, a.META_CAP * 4 + 2]):
            path = self.run_fixture()
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fi")
        self.assertEqual(a.verify_local(path)["outcomes"], [["kernel", "STORAGE_LIMIT"]])
        self.assertEqual(a.verify_local(path)["discarded_bytes_observed"], 5)

    def test_cap_then_timeout_stops_uncertain_and_keeps_observed_drop_count(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os,time; os.write(1,b'x'*8192); time.sleep(10)", "cpu": "print('no')"}, timeout=1, per_command_bytes=1024)
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "TIMEOUT"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["discarded_bytes_observed"], 7168)
        self.assertEqual(v["stop_reason"], "UNCERTAIN_EXECUTION")

    def test_signal_exit_remains_uncertain(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os,signal; os.kill(os.getpid(),signal.SIGTERM)", "cpu": "print('no')"})
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "SIGNALLED"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["stop_reason"], "UNCERTAIN_EXECUTION")

    def test_source_and_registry_provenance_observed_not_authentication(self):
        path = self.run_fixture()
        v = a.verify_local(path)
        self.assertEqual(v["execution_mode"], "SYNTHETIC_FIXTURE")
        self.assertTrue(v["source_matches_current"])
        self.assertEqual(v["source_observed_sha256"], a._source_digest())
        manifest = json.loads((path/"manifest.json").read_text())
        manifest["registry_sha256"] = "0"*64
        (path/"manifest.json").write_text(json.dumps(manifest))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_discarded_count_cannot_contradict_success(self):
        path = self.run_fixture()
        result = path/"kernel.result.json"
        doc = json.loads(result.read_text())
        doc["streams"]["stdout"]["discarded_bytes"] = 1
        result.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_sticky_ancestor_same_owner_allowed_but_writable_nonsticky_denied(self):
        from types import SimpleNamespace
        info = SimpleNamespace(st_uid=65534, st_mode=stat.S_IFDIR | 0o1777)
        with patch.object(a.os, "geteuid", return_value=65534), patch.object(a.os, "fstat", return_value=info):
            a._check_dir(1, private=False)
            with self.assertRaises(a.LocalAuditError):
                a._check_dir(1, private=True)
            info.st_mode = stat.S_IFDIR | 0o777
            with self.assertRaises(a.LocalAuditError):
                a._check_dir(1, private=False)
            info.st_mode = stat.S_IFDIR | 0o1777
            info.st_uid = 1234
            with self.assertRaises(a.LocalAuditError):
                a._check_dir(1, private=False)

    def test_deadline_expired_during_resolution_does_not_launch(self):
        import time
        def resolver(op):
            time.sleep(1.05)
            return (sys.executable, "-I", "-B", "-c", "print('must not execute')")
        with patch.object(a, "_capture") as capture:
            path = a._run(self.base, ("kernel", "cpu"), resolver, timeout=4,
                          whole_timeout=1, per_command_bytes=1024, total_bytes=2048, reserve=0)
            capture.assert_not_called()
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "DEADLINE_NOT_STARTED"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["stop_reason"], "RUN_TIMEOUT")

    def test_enospc_after_partial_raw_write_preserves_unsealed_prefix(self):
        import errno
        original = os.write
        def failing_write(fd, data):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("kernel.stdout.bin"):
                original(fd, data[:3])
                raise OSError(errno.ENOSPC, "fixture disk full")
            return original(fd, data)
        with patch.object(a.os, "write", side_effect=failing_write):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = self.base.iterdir()
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fix")
        v = a.verify_local(path)
        self.assertFalse(v["integrity_verified"])
        self.assertEqual(v["raw_bytes_unsealed"], 3)

    def test_root_boundary_denies_nonroot(self):
        with patch.object(a.os, "geteuid", return_value=1000), patch.object(a, "_run") as runner:
            with self.assertRaises(a.LocalAuditError):
                a.run_local(self.base)
            runner.assert_not_called()

    def test_duplicate_metadata_key_rejected(self):
        path = self.run_fixture()
        (path/"summary.json").write_text('{"complete":false,"complete":true}')
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_hardlink_rejected(self):
        path = self.run_fixture()
        os.link(path/"kernel.stdout.bin", self.base/"external-link")
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_raw_is_not_returned_by_verifier(self):
        path = self.run_fixture(programs={"kernel": "print('fixture-private-value')"})
        self.assertNotIn("fixture-private-value", json.dumps(a.verify_local(path)))


if __name__ == "__main__":
    unittest.main()
