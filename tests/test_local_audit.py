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

    def test_output_cap_retains_prefix_and_blocks_uncertain_route(self):
        path = self.run_fixture(("kernel", "cpu"), {"kernel": "import os; os.write(1,b'z'*300000)", "cpu": "print('no')"}, per_command_bytes=10000)
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "OUTPUT_TRUNCATED"], ["cpu", "NOT_ATTEMPTED"]])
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
        with patch.object(a, "_free", side_effect=[10**9, 10**9, 2]):
            path = self.run_fixture()
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fi")
        self.assertEqual(a.verify_local(path)["outcomes"], [["kernel", "STORAGE_LIMIT"]])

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
