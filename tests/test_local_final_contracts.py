"""Independent STEP02 fault/allowlist cases; no live PVE or cgroup mutation."""
import copy
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from pve_deepaudit import local_audit as a
import test_local_audit as fixtures


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd contract')
class LocalFinalContracts(unittest.TestCase):
    run_fixture = fixtures.LocalAuditTests.run_fixture
    guest_fixture = fixtures.LocalAuditTests.guest_fixture

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.output = self.base / 'out'
        self.output.mkdir(mode=0o700)

    def test_metadata_destination_race_never_overwrites(self):
        fd = a._private_dir(self.base)
        original = a._publication_guard
        def collide(folder, name):
            stamp = original(folder, name)
            handle = a._new_file(folder, 'result.json')
            try:
                os.write(handle, b'independent owner')
            finally:
                os.close(handle)
            return stamp
        try:
            with patch.object(a, '_publication_guard', side_effect=collide), self.assertRaises(FileExistsError):
                a._publish(fd, 'result.json', {'fixture': 1})
        finally:
            os.close(fd)
        self.assertEqual((self.base / 'result.json').read_bytes(), b'independent owner')
        self.assertTrue((self.base / 'result.json.pending').exists())
        self.assertTrue((self.base / 'result.json.checkpoint.pending').exists())

    def test_directory_destination_race_never_replaces_empty_inode(self):
        name = 'report-' + 'a'*32
        original = os.stat
        identities = []
        def collide(path, *args, **kw):
            try:
                return original(path, *args, **kw)
            except FileNotFoundError:
                if path == name and not identities:
                    os.mkdir(path, 0o700, dir_fd=kw['dir_fd'])
                    identities.append(original(path, *args, **kw).st_ino)
                raise
        with patch.object(a.uuid, 'uuid4', return_value=Mock(hex='a'*32)), patch.object(a.os, 'stat', side_effect=collide):
            with self.assertRaises(FileExistsError):
                a._write_local_documents(self.output, 'report', (('report.json', {'fixture': 1}),))
        self.assertEqual(len(identities), 1)
        self.assertEqual((self.output / name).stat().st_ino, identities[0])
        self.assertEqual(list((self.output / name).iterdir()), [])
        self.assertTrue((self.output / ('pending-' + name) / 'publication.pending').exists())

    def test_rollback_destination_race_never_overwrites(self):
        fd = a._private_dir(self.base)
        sync = os.fsync
        injected = False
        def fail(handle):
            nonlocal injected
            if handle == fd and (self.base / 'result.json').exists() and not injected:
                injected = True
                collision = a._new_file(fd, 'result.json.pending')
                try:
                    os.write(collision, b'independent pending')
                finally:
                    os.close(collision)
                raise OSError(errno.EIO, 'fixture checkpoint failure')
            return sync(handle)
        try:
            with patch.object(a.os, 'fsync', side_effect=fail), self.assertRaises(OSError):
                a._publish(fd, 'result.json', {'fixture': 1})
        finally:
            os.close(fd)
        self.assertTrue(injected)
        self.assertEqual((self.base / 'result.json.pending').read_bytes(), b'independent pending')
        self.assertEqual(json.loads((self.base / 'result.json').read_bytes()), {'fixture': 1})
        self.assertTrue((self.base / 'result.json.checkpoint.pending').exists())

    def test_report_publication_rejects_changed_manifest_even_same_verdict(self):
        raw = self.run_fixture()
        before = a.verify_local(raw)
        original = a._publish
        def change(fd, name, doc):
            original(fd, name, doc)
            if name == 'report.json':
                path = raw / 'manifest.json'
                manifest = json.loads(path.read_bytes())
                manifest['started_unix_ns'] += 1
                path.write_text(json.dumps(manifest))
        with patch.object(a, '_publish', side_effect=change), self.assertRaises(a.LocalAuditError):
            a.write_local_report(raw, self.output)
        self.assertEqual(a.verify_local(raw), before)
        staged, = self.output.iterdir()
        self.assertTrue((staged / 'publication.pending').exists())
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_report(staged, raw)

    def test_safe_publication_refuses_raw_change_after_directory_rename(self):
        raw = self.run_fixture()
        sync = os.fsync
        injected = False
        def change(fd):
            nonlocal injected
            result = sync(fd)
            if not injected and any(p.name.startswith('safe-') for p in self.output.iterdir()):
                injected = True
                (raw / 'kernel.stdout.bin').write_bytes(b'changed')
            return result
        with patch.object(a.os, 'fsync', side_effect=change), self.assertRaises(a.LocalAuditError):
            a.write_local_safe_bundle(raw, self.output)
        self.assertTrue(injected)
        candidate, = self.output.iterdir()
        self.assertTrue((candidate / 'publication.pending').exists())
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_safe_bundle(candidate)

    def test_private_report_refuses_active_session(self):
        runs = []
        token = a._SESSION_RUNS.set(runs)
        try:
            raw = self.run_fixture(execution_mode='LOCAL_HOST')
            self.assertEqual(a.verify_local(raw)['session_cleanup'], 'PENDING_ACTIVE_CONTEXT')
            with self.assertRaises(a.LocalAuditError):
                a.write_local_report(raw, self.output)
            self.assertEqual(list(self.output.iterdir()), [])
        finally:
            a._SESSION_RUNS.reset(token)

    def test_report_verification_rechecks_derived_after_final_raw_check(self):
        raw = self.run_fixture()
        report = a.write_local_report(raw, self.output)
        original = a.verify_local
        calls = 0
        def change(path):
            nonlocal calls
            result = original(path)
            calls += 1
            if calls == 4:
                (report / 'report.json').write_bytes(b'{}\n')
            return result
        with patch.object(a, 'verify_local', side_effect=change), self.assertRaises(a.LocalAuditError):
            a.verify_local_report(report, raw)
        self.assertEqual(calls, 4)

    def test_combined_report_and_comparison_reject_other_input_change(self):
        host, guest, _ = self.guest_fixture()
        original = a._publish
        def change(fd, name, doc):
            original(fd, name, doc)
            if name in ('combined-report.json', 'comparison.json'):
                path = host / 'manifest.json'
                manifest = json.loads(path.read_bytes())
                manifest['started_unix_ns'] += 1
                path.write_text(json.dumps(manifest))
        with patch.object(a, '_publish', side_effect=change):
            for write in (lambda: a.write_local_combined_report(host, guest, self.output),
                          lambda: a.write_local_comparison(host, host, self.output)):
                with self.subTest(writer=write), self.assertRaises(a.LocalAuditError):
                    write()
        self.assertEqual(len(list(self.output.iterdir())), 2)
        self.assertTrue(all((p / 'publication.pending').exists() for p in self.output.iterdir()))

    def test_utf8_row_limit_is_bytes_not_codepoints(self):
        oversized = ('[{"name":"' + '한'*50 + '"}]').encode()
        small = ('[{"name":"' + '한'*10 + '"}]').encode()
        with patch.object(a, 'ROW_PARSE_CAP', 128):
            self.assertEqual(a._array_count([small[:17], small[17:]]), 1)
            for chunk in (len(oversized), 7):
                with self.subTest(chunk=chunk), self.assertRaises(a._RowParseLimit):
                    a._array_count([oversized[i:i+chunk] for i in range(0, len(oversized), chunk)])

    def test_safe_all_export_shapes_deny_unknown_fields(self):
        host, guest, _ = self.guest_fixture()
        hs = a.write_local_safe_bundle(host, self.output)
        gs = a.write_local_safe_bundle(guest, self.output)
        cs = a.write_local_combined_safe(host, guest, self.output)
        cases = [(hs / 'safe-coverage.json', a.verify_local_safe_bundle, hs),
                 (gs / 'safe-coverage.json', a.verify_local_safe_bundle, gs),
                 *[(cs / name, a.verify_local_combined_safe, cs) for name in
                   ('host-safe.json', 'guest-safe.json', 'safe-index.json')]]
        checked = 0
        def objects(value, path=()):
            if type(value) is dict:
                yield path
                for k, v in value.items():
                    yield from objects(v, (*path, k))
            elif type(value) is list:
                for i, v in enumerate(value):
                    yield from objects(v, (*path, i))
        for file, verify, bundle in cases:
            original = file.read_bytes()
            doc = json.loads(original)
            verify(bundle)
            try:
                for path in objects(doc):
                    target = doc
                    for part in path:
                        target = target[part]
                    # Exact key omissions and one independent extra key at each object.
                    for key in (*target.keys(), 'fixture_private_secret'):
                        altered = copy.deepcopy(doc)
                        obj = altered
                        for part in path:
                            obj = obj[part]
                        if key in obj:
                            del obj[key]
                        else:
                            obj[key] = 'fixture-secret-value'
                        file.write_text(json.dumps(altered))
                        with self.subTest(file=file.name, path=path, key=key), self.assertRaises(a.LocalAuditError):
                            verify(bundle)
                        checked += 1
            finally:
                file.write_bytes(original)
            verify(bundle)
        self.assertGreaterEqual(checked, 100)

    def test_safe_private_value_noninterference_with_fixed_export_secret(self):
        projected = []
        for marker in ('alpha-private-marker', 'beta-private-marker'):
            resources = [{'vmid': 123456789, 'type': 'lxc', 'node': 'fixture', 'status': 'running',
                          'name': marker, 'notes': marker}, {'vmid': 987654321, 'type': 'qemu', 'node': 'fixture', 'status': 'stopped'}]
            host, guest, _ = self.guest_fixture(resources=resources,
                alter=lambda op, value: (marker+'\t1\tamd64\tii \t\n' if op.endswith('-packages-read') else value))
            hv, gv = a.verify_local(host), a.verify_local(guest)
            secret = b'fixed independent fixture secret'
            h = a._host_safe_document(host, hv, secret)
            g = a._guest_safe_document(guest, gv, secret)
            for doc in (h, g):
                self.assertNotIn(marker, json.dumps(doc))
                self.assertNotIn('123456789', json.dumps(doc))
                self.assertNotIn('987654321', json.dumps(doc))
                doc.pop('run_ref')
            projected.append((h, g))
        self.assertEqual(projected[0], projected[1])
        self.assertEqual(projected[0][1]['guests'][0]['packages_observed'], 1)

    def test_derived_document_set_change_blocks_publication(self):
        def documents():
            yield 'first.json', {'fixture': 1}
            staging, = self.output.iterdir()
            (staging / 'first.json').write_bytes(b'{"fixture":2}\n')
            yield 'second.json', {'fixture': 3}
        with self.assertRaises(a.LocalAuditError):
            a._write_local_documents(self.output, 'report', documents())
        staged, = self.output.iterdir()
        self.assertTrue(staged.name.startswith('pending-'))
        self.assertTrue((staged / 'publication.pending').exists())

    def test_no_unsafe_rename_fallback_if_kernel_primitive_unavailable(self):
        import ctypes
        fd = a._private_dir(self.base)
        try:
            (self.base / 'source').write_bytes(b'fixture')
            with patch.object(ctypes, 'CDLL', return_value=object()), self.assertRaises(OSError) as caught:
                a._rename_noreplace(fd, 'source', 'destination')
            self.assertEqual(caught.exception.errno, errno.ENOSYS)
            self.assertEqual((self.base / 'source').read_bytes(), b'fixture')
            self.assertFalse((self.base / 'destination').exists())
        finally:
            os.close(fd)

    def test_global_lock_close_failure_still_closes_parent(self):
        lock = self.base / 'lock'
        close = os.close
        closed = []
        def fail(fd):
            path = os.readlink('/proc/self/fd/' + str(fd))
            close(fd)
            closed.append(path)
            if path == str(lock):
                raise OSError(errno.EIO, 'fixture lock close failure')
        with patch.object(a, 'GLOBAL_LOCK', lock), patch.object(a.os, 'close', side_effect=fail):
            with self.assertRaises(OSError):
                with a._global_lock():
                    pass
        self.assertEqual(closed[-2:], [str(lock), str(self.base)])
        with patch.object(a, 'GLOBAL_LOCK', lock), a._global_lock():
            pass

    def test_cgroup_missing_delegation_and_stale_leaf_deny_before_control_write(self):
        parent = self.base / 'fake-cgroup'
        parent.mkdir(mode=0o700)
        for name, value in (('cgroup.procs', ''), ('cgroup.type', 'domain'), ('cgroup.subtree_control', 'cpu memory')):
            (parent / name).write_text(value)
        real_read_text = Path.read_text
        def mountinfo(path, *args, **kwargs):
            if path == Path('/proc/self/mountinfo'):
                return '1 0 0:1 / /sys/fs/cgroup rw - cgroup2 none rw\n'
            return real_read_text(path, *args, **kwargs)
        with patch.object(Path, 'read_text', new=mountinfo), \
                patch.object(a, 'CGROUP_PARENT', parent), patch.object(a, '_control_write') as write:
            with self.assertRaisesRegex(a.LocalAuditError, 'controllers not delegated'):
                with a._cgroup_session():
                    self.fail('undelegated fixture entered')
            write.assert_not_called()
            (parent / 'cgroup.subtree_control').write_text('cpu memory pids')
            stale = parent / 'unknown-child'
            stale.mkdir(mode=0o700)
            with self.assertRaisesRegex(a.LocalAuditError, 'Existing cgroup child requires operator reconciliation'):
                with a._cgroup_session():
                    self.fail('stale fixture entered')
            write.assert_not_called()
            self.assertTrue(stale.is_dir())

    def test_real_sigkill_after_derived_rename_retains_guard(self):
        import select
        import signal
        import subprocess
        raw = self.run_fixture()
        code = '''import os,sys,time
from pathlib import Path
from pve_deepaudit import local_audit as a
raw,output=map(Path,sys.argv[1:])
real=a.os.fsync
def checkpoint(fd):
    real(fd)
    if any(p.name.startswith('safe-') for p in output.iterdir()):
        print('RENAMED',flush=True)
        time.sleep(20)
a.os.fsync=checkpoint
a.write_local_safe_bundle(raw,output)
'''
        env = {**os.environ, 'PYTHONPATH': str(Path(a.__file__).resolve().parents[1]), 'PYTHONDONTWRITEBYTECODE': '1'}
        child = subprocess.Popen([sys.executable, '-B', '-c', code, str(raw), str(self.output)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            self.assertTrue(select.select([child.stdout], [], [], 10)[0], 'fixture checkpoint missing')
            self.assertEqual(child.stdout.readline(), b'RENAMED\n')
            child.kill()
            self.assertEqual(child.wait(timeout=3), -signal.SIGKILL)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)
            child.stdout.close()
            child.stderr.close()
        staged, = self.output.iterdir()
        self.assertTrue(staged.name.startswith('safe-'))
        self.assertTrue((staged / 'publication.pending').exists())
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_safe_bundle(staged)
        self.assertTrue(a.verify_local(raw)['integrity_verified'])

    def test_initial_staging_extra_file_never_escapes_safe_export(self):
        raw = self.run_fixture()
        original = a._publication_guard
        def inject(fd, name):
            stamp = original(fd, name)
            if name == 'publication.pending':
                extra = a._new_file(fd, 'unreviewed-private.json')
                try:
                    os.write(extra, b'fixture-private-marker')
                finally:
                    os.close(extra)
            return stamp
        with patch.object(a, '_publication_guard', side_effect=inject), self.assertRaises(a.LocalAuditError):
            a.write_local_safe_bundle(raw, self.output)
        staged, = self.output.iterdir()
        self.assertTrue(staged.name.startswith('pending-'))
        self.assertTrue((staged / 'publication.pending').exists())
        self.assertTrue(a.verify_local(raw)['integrity_verified'])
