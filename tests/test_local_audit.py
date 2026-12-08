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


    def test_group_remaining_after_leader_exit_stops_route(self):
        with patch.object(a, "_group_empty", create=True, return_value=False):
            path = self.run_fixture(("kernel", "cpu"), {"kernel": "print('done')", "cpu": "print('no')"})
        v = a.verify_local(path)
        self.assertEqual(v["outcomes"], [["kernel", "PROCESS_GROUP_UNCERTAIN"], ["cpu", "NOT_ATTEMPTED"]])
        self.assertEqual(v["stop_reason"], "UNCERTAIN_EXECUTION")
        self.assertTrue(v["integrity_verified"])
        self.assertFalse(v["complete"])

    def test_group_probe_never_sends_terminating_signal(self):
        with patch.object(a.os, "killpg", side_effect=ProcessLookupError) as probe:
            self.assertTrue(a._group_empty(123))
            probe.assert_called_once_with(123, 0)
        with patch.object(a.os, "killpg", side_effect=PermissionError):
            self.assertFalse(a._group_empty(123))
        with patch.object(a.os, "killpg", return_value=None):
            self.assertFalse(a._group_empty(123))

    def test_concurrent_same_output_base_denied_before_creation(self):
        import fcntl
        fd = a._private_dir(self.base)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(a.LocalAuditError):
                self.run_fixture()
            self.assertEqual(list(self.base.iterdir()), [])
        finally:
            os.close(fd)
        self.assertTrue(a.verify_local(self.run_fixture())["complete"])

    def test_interrupted_manifest_creation_is_unsealed_not_complete(self):
        original = a._publish
        def interrupted(fd, name, obj):
            if name == "manifest.json":
                pending = a._new_file(fd, "manifest.json.pending")
                try:
                    os.write(pending, b"{partial")
                finally:
                    os.close(pending)
                raise OSError("fixture manifest interruption")
            return original(fd, name, obj)
        with patch.object(a, "_publish", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = self.base.iterdir()
        v = a.verify_local(path)
        self.assertEqual(v["stop_reason"], "MANIFEST_UNCOMMITTED")
        self.assertFalse(v["integrity_verified"])
        self.assertFalse(v["complete"])
        self.assertEqual(v["outcomes"], [])
        self.assertEqual((path/"manifest.json.pending").read_bytes(), b"{partial")
        (path/"unexpected.bin").touch(mode=0o600)
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(path)

    def test_interrupted_summary_retains_sealed_evidence_for_analysis(self):
        original = a._publish
        def interrupted(fd, name, obj):
            if name == "summary.json":
                raise OSError("fixture summary interruption")
            return original(fd, name, obj)
        with patch.object(a, "_publish", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.run_fixture(("cpu",), {"cpu": "print('{\"lscpu\":[{\"field\":\"Architecture:\",\"data\":\"fixture\"}]}')"})
        path, = self.base.iterdir()
        report = a.analyze_local(path)
        self.assertFalse(report["integrity_verified"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["operations"][0]["normalization_state"], "OBSERVED")
        self.assertEqual(report["operations"][0]["top_level_records_observed"], 1)
        self.assertEqual(report["operations"][0]["evidence"]["stdout"]["sha256"], a.verify_local(path)["sealed_evidence"]["cpu"]["stdout"]["sha256"])

    def test_offline_report_preserves_unknown_and_parsing_failure(self):
        path = self.run_fixture(("cpu", "interfaces", "pve-guests", "kernel"), {
            "cpu": "print('{\"lscpu\":[]}')",
            "interfaces": "print('[{\"ifname\":\"fixture-private\"}]')",
            "pve-guests": "print('[{\"vmid\":1,\"vmid\":2}]')",
            "kernel": FileNotFoundError()})
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("offline must not launch")):
            report = a.analyze_local(path)
            self.assertEqual(report, a.analyze_local(path))
        rows = {row["operation"]: row for row in report["operations"]}
        self.assertEqual(rows["cpu"]["top_level_records_observed"], 0)
        self.assertEqual(rows["interfaces"]["top_level_records_observed"], 1)
        self.assertEqual(rows["pve-guests"]["normalization_state"], "PARSE_FAILED")
        self.assertIsNone(rows["pve-guests"]["top_level_records_observed"])
        self.assertEqual(rows["kernel"]["normalization_state"], "UNKNOWN")
        self.assertIsNone(rows["kernel"]["top_level_records_observed"])
        self.assertNotIn("fixture-private", json.dumps(report))

    def test_offline_report_path_separation_and_raw_immutability(self):
        path = self.run_fixture(("cpu",), {"cpu": "print('{\"lscpu\":[]}')"})
        before = {p.name: p.read_bytes() for p in path.iterdir()}
        with self.assertRaises(a.LocalAuditError):
            a.write_local_report(path, path)
        output = self.base/"reports"
        output.mkdir(mode=0o700)
        result = a.write_local_report(path, output)
        self.assertEqual(result.parent, output)
        self.assertEqual(json.loads((result/"report.json").read_text()), a.analyze_local(path))
        self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((result/"report.json").stat().st_mode), 0o600)
        self.assertEqual({p.name: p.read_bytes() for p in path.iterdir()}, before)

    def test_short_write_loop_and_fsync_failure_do_not_false_seal(self):
        original_write = os.write
        def short_write(fd, data):
            return original_write(fd, data[:2])
        with patch.object(a.os, "write", side_effect=short_write):
            self.assertTrue(a.verify_local(self.run_fixture())["complete"])
        path_before = set(self.base.iterdir())
        original_sync = os.fsync
        def fail_raw_sync(fd):
            if os.readlink(f"/proc/self/fd/{fd}").endswith("kernel.stdout.bin"):
                raise OSError("fixture fsync failure")
            return original_sync(fd)
        with patch.object(a.os, "fsync", side_effect=fail_raw_sync):
            with self.assertRaises(OSError):
                self.run_fixture()
        path, = set(self.base.iterdir()) - path_before
        self.assertEqual((path/"kernel.stdout.bin").read_bytes(), b"fixture")
        self.assertFalse(a.verify_local(path)["integrity_verified"])

    def test_duplicate_run_id_does_not_overwrite(self):
        import uuid
        fixed = uuid.UUID(int=123)
        with patch.object(a.uuid, "uuid4", return_value=fixed):
            path = self.run_fixture()
            before = {p.name: p.read_bytes() for p in path.iterdir()}
            with self.assertRaises(FileExistsError):
                self.run_fixture()
        self.assertEqual({p.name: p.read_bytes() for p in path.iterdir()}, before)

    def test_offline_cli_never_launches_collection(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main
        path = self.run_fixture()
        output = self.base/"reports"
        output.mkdir(mode=0o700)
        with patch.object(a.subprocess, "Popen", side_effect=AssertionError("offline must not launch")), redirect_stdout(StringIO()) as stream:
            self.assertEqual(main(["local-verify", str(path)]), 0)
            self.assertTrue(json.loads(stream.getvalue())["integrity_verified"])
            self.assertEqual(main(["local-report", str(path), "--output", str(output)]), 0)
        self.assertEqual(len(list(output.iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
