"""Independent synthetic failures; no PVE or real cgroup mutation."""
import errno
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import Mock, patch

from pve_deepaudit import local_audit as a


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd/pipe contract')
class LocalCompoundFaultTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def run_fixture(self, operations=('kernel',)):
        return a._run(self.base, operations, lambda op: (sys.executable, '-I', '-B', '-c', 'print("fixture")'),
                      timeout=4, whole_timeout=20, per_command_bytes=8192,
                      total_bytes=16384, reserve=0, segment_bytes=4096)

    @contextmanager
    def failed_publication(self, target):
        """Forward rename succeeds; subsequent directory sync and rollback fail."""
        real_rename, real_sync = os.rename, os.fsync
        renamed = False
        def rename(src, dst, *args, **kwargs):
            nonlocal renamed
            if renamed and src == target:
                raise OSError(errno.EIO, 'rollback unavailable')
            result = real_rename(src, dst, *args, **kwargs)
            if dst == target:
                renamed = True
            return result
        def sync(fd):
            if renamed and stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, 'post-rename checkpoint unavailable')
            return real_sync(fd)
        with patch.object(a.os, 'rename', side_effect=rename), patch.object(a.os, 'fsync', side_effect=sync):
            yield
        self.assertTrue(renamed, 'fault must reach the publication boundary')

    def test_raw_summary_and_result_double_fault_not_committed(self):
        for target in ('manifest.json', 'kernel.start.json', 'kernel.result.json', 'summary.json'):
            with self.subTest(target=target):
                before = set(self.base.iterdir())
                with self.failed_publication(target), self.assertRaises(OSError):
                    self.run_fixture()
                run, = set(self.base.iterdir()) - before
                verdict = a.verify_local(run)
                self.assertFalse(verdict['integrity_verified'])
                self.assertFalse(verdict['complete'])
                if target == 'kernel.result.json':
                    self.assertEqual(verdict['outcomes'], [['kernel', 'INTERRUPTED_UNSEALED']])
                    self.assertEqual(verdict['raw_bytes_unsealed'], len(b'fixture\n'))

    def test_safe_final_document_double_fault_never_verifies(self):
        raw = self.run_fixture()
        original = {p.name: p.read_bytes() for p in raw.iterdir()}
        output = self.base.parent / (self.base.name + '-safe')
        output.mkdir(mode=0o700)
        self.addCleanup(lambda: __import__('shutil').rmtree(output))
        with self.failed_publication('safe-coverage.json'), self.assertRaises(OSError):
            a.write_local_safe_bundle(raw, output)
        candidate, = output.iterdir()
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_safe_bundle(candidate)
        self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, original)

    def test_read_set_mutation_after_earlier_hash_rejected(self):
        run = self.run_fixture()
        original = a._meta
        def mutate(fd, name):
            doc = original(fd, name)
            if name == 'summary.json':
                (run / 'kernel.stdout.part-0000.bin').write_bytes(b'altered\n')
            return doc
        with patch.object(a, '_meta', side_effect=mutate), self.assertRaises(a.LocalAuditError):
            a.verify_local(run)

    def test_lock_replacement_fails_even_on_normal_body_exit(self):
        lock = self.base / 'lock'
        with patch.object(a, 'GLOBAL_LOCK', lock), self.assertRaises(a.LocalAuditError):
            with a._global_lock():
                lock.rename(self.base / 'old')
                lock.mkdir(mode=0o700)

    def test_failed_containment_stop_never_returns_clean_wait(self):
        boundary, proc = Mock(), Mock()
        boundary.kill.return_value = False
        proc.wait.return_value = 0
        with self.assertRaises(a.LocalAuditError):
            a._stop_contained(proc, boundary)
        proc.wait.assert_not_called()

    @contextmanager
    def session_fixture(self, *, fail_cleanup=False):
        @contextmanager
        def lock():
            yield lambda: None
        @contextmanager
        def cgroup():
            boundary = Mock()
            boundary.exhausted.return_value = False
            boundary.usage.return_value = 0
            boundary.populated.return_value = False
            boundary.spawn_kwargs.return_value = None
            yield boundary
            if fail_cleanup:
                raise OSError(errno.EIO, 'owned leaf removal failed')
        with patch.object(a, '_global_lock', lock), patch.object(a, '_cgroup_session', cgroup):
            with a._local_execution_session():
                yield

    def local_fixture(self):
        return a._run(self.base, ('kernel',), lambda op: (sys.executable, '-I', '-B', '-c', 'print("fixture")'),
                      timeout=4, whole_timeout=20, per_command_bytes=8192,
                      total_bytes=16384, reserve=0, segment_bytes=4096, execution_mode='LOCAL_HOST')

    def test_session_teardown_and_closure_publication(self):
        with self.session_fixture():
            raw = self.local_fixture()
            active = a.verify_local(raw)
            self.assertEqual(active['session_cleanup'], 'PENDING_ACTIVE_CONTEXT')
            self.assertTrue(active['integrity_verified'])
            output = self.base.parent / (self.base.name + '-active')
            output.mkdir(mode=0o700)
            self.addCleanup(output.rmdir)
            with self.assertRaises(a.LocalAuditError):
                a.write_local_safe_bundle(raw, output)
        self.assertEqual(a.verify_local(raw)['session_cleanup'], 'CLOSED')
        self.assertTrue(a.verify_local(raw)['complete'])
        (raw / 'session-closure.json').unlink()
        self.assertEqual(a.verify_local(raw)['session_cleanup'], 'UNCONFIRMED')
        self.assertFalse(a.verify_local(raw)['complete'])

    def test_session_cleanup_failure_preserves_raw_but_blocks_safe(self):
        with self.assertRaises(OSError), self.session_fixture(fail_cleanup=True):
            raw = self.local_fixture()
            self.assertTrue(a.verify_local(raw)['complete'])
        verdict = a.verify_local(raw)
        self.assertEqual(verdict['session_cleanup'], 'UNCONFIRMED')
        self.assertFalse(verdict['integrity_verified'])
        self.assertFalse(verdict['complete'])
        self.assertEqual(verdict['outcomes'], [['kernel', 'SUCCESS']])
        self.assertEqual(verdict['raw_bytes_sealed'], len(b'fixture\n'))
        self.assertFalse((raw / 'session-closure.json').exists())

    def test_session_closure_double_fault_is_unconfirmed(self):
        with self.failed_publication('session-closure.json'), self.assertRaises(OSError), self.session_fixture():
            raw = self.local_fixture()
        verdict = a.verify_local(raw)
        self.assertEqual(verdict['session_cleanup'], 'UNCONFIRMED')
        self.assertFalse(verdict['complete'])
        self.assertEqual(verdict['raw_bytes_sealed'], len(b'fixture\n'))

    def test_directory_commit_failure_keeps_guard_after_all_documents(self):
        real_rename, real_sync = os.rename, os.fsync
        renamed = False
        def rename(src, dst, *args, **kwargs):
            nonlocal renamed
            result = real_rename(src, dst, *args, **kwargs)
            if src.startswith('pending-safe-') and dst.startswith('safe-'):
                renamed = True
            return result
        def sync(fd):
            if renamed and stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, 'parent checkpoint unavailable')
            return real_sync(fd)
        with patch.object(a.os, 'rename', side_effect=rename), patch.object(a.os, 'fsync', side_effect=sync):
            with self.assertRaises(OSError):
                a._write_local_documents(self.base, 'safe', (('host-safe.json', {'fixture': 1}),
                                       ('guest-safe.json', {'fixture': 2}), ('safe-index.json', {'fixture': 3})))
        self.assertTrue(renamed)
        candidate, = self.base.iterdir()
        self.assertEqual({p.name for p in candidate.iterdir()},
                         {'host-safe.json', 'guest-safe.json', 'safe-index.json', 'publication.pending'})
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_combined_safe(candidate)

    def test_guest_saved_does_not_consume_uncommitted_result(self):
        with self.failed_publication('kernel.result.json'), self.assertRaises(OSError):
            self.run_fixture()
        raw, = self.base.iterdir()
        fd = a._private_dir(raw)
        try:
            self.assertEqual(a._guest_saved(fd, 'kernel', 4096), ('INTERRUPTED_UNSEALED', None))
        finally:
            os.close(fd)

    def test_host_report_recomputation_and_partial_raw_distinction(self):
        raw = self.run_fixture()
        output = self.base.parent / (self.base.name + '-reports')
        output.mkdir(mode=0o700)
        self.addCleanup(lambda: __import__('shutil').rmtree(output))
        report = a.write_local_report(raw, output)
        self.assertEqual(a.verify_local_report(report, raw), {'projection_verified': True,
                         'raw_integrity_verified': True, 'full_inventory_verified': False})
        (report / 'report.json').write_bytes(b'{}\n')
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_report(report, raw)
        (raw / 'summary.json').unlink()
        partial = a.write_local_report(raw, output)
        self.assertEqual(a.verify_local_report(partial, raw), {'projection_verified': True,
                         'raw_integrity_verified': False, 'full_inventory_verified': False})

    def test_invalid_budget_does_not_enter_global_lock(self):
        with patch.object(a.os, 'geteuid', return_value=0), patch.object(a.Path, 'is_dir', return_value=True), \
                patch.object(a, '_global_lock') as lock:
            for function in (a.run_local, a.run_segmented_local, a.run_local_with_guests):
                with self.subTest(function=function.__name__), self.assertRaises(a.LocalAuditError):
                    function(self.base, total_bytes=0)
            lock.assert_not_called()

    def test_raw_partial_write_and_containment_failure_block_followup(self):
        boundary = Mock()
        boundary.exhausted.return_value = False
        boundary.usage.return_value = 0
        boundary.spawn_kwargs.return_value = None
        boundary.populated.return_value = True
        boundary.kill.return_value = False
        real_append, real_popen = a._SegmentSink.append, a.subprocess.Popen
        children = []
        def partial(sink, data):
            real_append(sink, data[:3])
            raise OSError(errno.ENOSPC, 'injected after retained prefix')
        def spawn(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            children.append(child)
            return child
        token = a._BOUNDARY.set(boundary)
        try:
            with patch.object(a._SegmentSink, 'append', partial), patch.object(a.subprocess, 'Popen', side_effect=spawn):
                with self.assertRaises(a.LocalAuditError):
                    a._run(self.base, ('kernel', 'cpu'), lambda op: (sys.executable, '-I', '-B', '-c', 'print("fixture")'),
                           timeout=4, whole_timeout=20, per_command_bytes=8192,
                           total_bytes=16384, reserve=0, segment_bytes=4096, execution_mode='LOCAL_HOST')
        finally:
            a._BOUNDARY.reset(token)
            for child in children:
                # Only our disposable fixture child; never signal an external PID.
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=2)
        self.assertEqual(len(children), 1)
        raw, = self.base.iterdir()
        verdict = a.verify_local(raw)
        self.assertEqual(verdict['outcomes'], [['kernel', 'INTERRUPTED_UNSEALED'], ['cpu', 'NOT_ATTEMPTED']])
        self.assertEqual(verdict['raw_bytes_unsealed'], 3)
        self.assertEqual((raw / 'kernel.stdout.part-0000.bin').read_bytes(), b'fix')
        self.assertFalse(verdict['integrity_verified'])
        self.assertFalse((raw / 'summary.json').exists())
        self.assertTrue(children[0].stdout.closed and children[0].stderr.closed)

    def test_output_path_replacement_blocks_next_command(self):
        base = self.base / 'raw'
        base.mkdir(mode=0o700)
        calls = []
        def resolve(op):
            calls.append(op)
            if op == 'cpu':
                base.rename(self.base / 'renamed')
                base.mkdir(mode=0o700)
            return (sys.executable, '-I', '-B', '-c', 'print("fixture")')
        with self.assertRaises(a.LocalAuditError):
            a._run(base, ('kernel', 'cpu'), resolve, timeout=4, whole_timeout=20,
                   per_command_bytes=8192, total_bytes=16384, reserve=0, segment_bytes=4096)
        self.assertEqual(calls, ['kernel', 'cpu'])
        raw, = (self.base / 'renamed').iterdir()
        self.assertEqual(a.verify_local(raw)['outcomes'], [['kernel', 'SUCCESS'], ['cpu', 'INTERRUPTED_UNSEALED']])
        self.assertFalse(list(raw.glob('cpu.*.bin')))
        self.assertEqual(list(base.iterdir()), [])

    def test_budget_allocation_independent_oracle(self):
        # The selector plan is literal; calculate weights independently.
        operations = ('g000-kernel-pre-config', 'g000-kernel-read', 'g001-kernel-pre-config', 'g001-kernel-read')
        self.assertEqual([a._operation_allocation(operations, i, 1000, 100, 100, True) for i in range(4)], [10, 44, 20, 100])
        self.assertEqual(a._operation_allocation(operations, 1, 12, 100, 70, True), 12)
        self.assertEqual(a._operation_allocation(operations, 0, 1000, 100, 0, True), 0)
