"""Bounded R10 namespace and exact failure-site fixtures; no PVE calls."""
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock
from functools import lru_cache

from pve_deepaudit import local_audit as a
from test_local_persistence_matrix import fixture_run, fd_path


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd contract')
class PersistenceBranchTests(unittest.TestCase):
    def test_inplace_metadata_drift_during_checkpoint_blocks_collection(self):
        # The directory checkpoint can succeed while an observed same-inode
        # metadata change makes the bytes different from the writer's record.
        # Detect this before removing the guard or starting another operation.
        for segmented in (False, True):
            for target in ('manifest.json', 'kernel.result.json'):
                with self.subTest(segmented=segmented, target=target), tempfile.TemporaryDirectory() as temp:
                    base = Path(temp)
                    sync = os.fsync
                    hits = []
                    def drift(fd):
                        path = fd_path(fd)
                        if (not hits and path is not None and path.parent == base and
                                (path/target).is_file() and (path/(target+a._CHECKPOINT_SUFFIX)).is_file()):
                            record = path/target
                            before = record.stat().st_ino
                            doc = json.loads(record.read_bytes())
                            field = 'started_unix_ns' if target == 'manifest.json' else 'elapsed_ns'
                            doc[field] += 1
                            # Real same-inode write, not a fake verifier return.
                            record.write_bytes(a._metadata_bytes(doc))
                            self.assertEqual(record.stat().st_ino, before)
                            hits.append(record)
                        return sync(fd)
                    with patch.object(a.os, 'fsync', new=drift), self.assertRaises(a.LocalAuditError):
                        fixture_run(base, segmented=segmented)
                    self.assertEqual(len(hits), 1)
                    raw = hits[0].parent
                    self.assertTrue((raw/(target+a._CHECKPOINT_SUFFIX)).is_file())
                    self.assertFalse((raw/'cpu.start.json').exists())
                    verdict = a.verify_local(raw)
                    self.assertFalse(verdict['integrity_verified'])
                    self.assertFalse(verdict['complete'])
                    if target == 'manifest.json':
                        self.assertFalse((raw/'kernel.start.json').exists())
                        self.assertEqual(verdict['stop_reason'], 'MANIFEST_UNCOMMITTED')
                    else:
                        self.assertEqual(verdict['raw_bytes_unsealed'], 5017)
                        self.assertEqual(verdict['outcomes'], [['kernel', 'INTERRUPTED_UNSEALED'], ['cpu', 'NOT_ATTEMPTED']])
                        if segmented:
                            self.assertEqual((raw/'kernel.stdout.part-0000.bin').read_bytes(), b'A'*4096)
                        else:
                            self.assertEqual((raw/'kernel.stdout.bin').read_bytes(), b'A'*5000)

    def test_checkpoint_guard_replacement_never_unlinks_foreign_inode(self):
        for segmented in (False, True):
            for target in ('manifest.json', 'kernel.result.json'):
                with self.subTest(segmented=segmented, target=target), tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    base = root/'raw'; base.mkdir(mode=0o700)
                    original = root/'original-guard'
                    sync = os.fsync
                    hits = []
                    def replace(fd):
                        path = fd_path(fd)
                        name = target+a._CHECKPOINT_SUFFIX
                        if (not hits and path is not None and path.parent == base and
                                (path/target).is_file() and (path/name).is_file()):
                            guard = path/name
                            guard.rename(original)
                            guard.touch(mode=0o600)
                            hits.append((guard, guard.stat().st_ino))
                        return sync(fd)
                    with patch.object(a.os, 'fsync', new=replace), self.assertRaises(a.LocalAuditError):
                        fixture_run(base, segmented=segmented)
                    self.assertEqual(len(hits), 1)
                    guard, inode = hits[0]
                    self.assertEqual(guard.stat().st_ino, inode)
                    self.assertNotEqual(inode, original.stat().st_ino)
                    self.assertEqual(guard.read_bytes(), b'')
                    self.assertFalse((guard.parent/'cpu.start.json').exists())
                    verdict = a.verify_local(guard.parent)
                    self.assertFalse(verdict['integrity_verified'])
                    self.assertFalse(verdict['complete'])

    def test_derived_initial_guard_replacement_never_commits(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw_base = root/'raw'; raw_base.mkdir(mode=0o700)
            output = root/'out'; output.mkdir(mode=0o700)
            raw = fixture_run(raw_base)
            before = snapshot(raw)
            original = root/'original-guard'
            sync = os.fsync
            hits = []
            def replace(fd):
                path = fd_path(fd)
                if (not hits and path is not None and path.parent == output and
                        (path/'publication.pending').is_file()):
                    guard = path/'publication.pending'
                    guard.rename(original)
                    guard.touch(mode=0o600)
                    hits.append((guard, guard.stat().st_ino))
                return sync(fd)
            with patch.object(a.os, 'fsync', new=replace), self.assertRaises(a.LocalAuditError):
                a.write_local_safe_bundle(raw, output)
            self.assertEqual(len(hits), 1)
            guard, inode = hits[0]
            self.assertEqual(guard.stat().st_ino, inode)
            self.assertNotEqual(inode, original.stat().st_ino)
            self.assertTrue(guard.parent.name.startswith('pending-'))
            self.assertEqual(snapshot(raw), before)
            self.assertTrue(a.verify_local(raw)['integrity_verified'])
            self.assertTrue(a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, output)))

    def test_rollback_never_moves_observed_replacement(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            fd = a._private_dir(base)
            sync = os.fsync
            hits = []
            def fail(handle):
                if handle == fd and (base/'record.json').exists() and not hits:
                    (base/'record.json').rename(base/'original')
                    (base/'record.json').write_bytes(b'independent replacement')
                    (base/'record.json').chmod(0o600)
                    hits.append((base/'record.json').stat().st_ino)
                    raise OSError(errno.EIO, 'checkpoint failed after replacement')
                return sync(handle)
            try:
                with patch.object(a.os, 'fsync', new=fail), self.assertRaises(OSError):
                    a._publish(fd, 'record.json', {'fixture': 1})
            finally:
                os.close(fd)
            self.assertEqual(len(hits), 1)
            self.assertEqual((base/'record.json').stat().st_ino, hits[0])
            self.assertEqual((base/'record.json').read_bytes(), b'independent replacement')
            self.assertEqual(json.loads((base/'original').read_bytes()), {'fixture': 1})
            self.assertFalse((base/'record.json.pending').exists())
            self.assertTrue((base/'record.json.checkpoint.pending').exists())

    def test_pending_replacement_not_published(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            fd = a._private_dir(base)
            guard = a._publication_guard
            hits = []
            def replace(folder, name):
                stamp = guard(folder, name)
                (base/'record.json.pending').rename(base/'original')
                (base/'record.json.pending').write_bytes(b'{"fixture":2}\n')
                (base/'record.json.pending').chmod(0o600)
                hits.append((base/'record.json.pending').stat().st_ino)
                return stamp
            try:
                with patch.object(a, '_publication_guard', new=replace), self.assertRaises(a.LocalAuditError):
                    a._publish(fd, 'record.json', {'fixture': 1})
            finally:
                os.close(fd)
            self.assertEqual(len(hits), 1)
            self.assertFalse((base/'record.json').exists())
            self.assertEqual((base/'record.json.pending').stat().st_ino, hits[0])
            self.assertEqual((base/'record.json.pending').read_bytes(), b'{"fixture":2}\n')
            self.assertEqual(json.loads((base/'original').read_bytes()), {'fixture': 1})
            self.assertTrue((base/'record.json.checkpoint.pending').exists())

    def test_summary_publication_never_returns_replaced_run(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            publish = a._publish
            hits = []
            def replace(fd, name, doc):
                publish(fd, name, doc)
                if name == 'summary.json':
                    path = fd_path(fd)
                    path.rename(base/'owned-original')
                    path.mkdir(mode=0o700)
                    (path/'sentinel').write_bytes(b'independent replacement')
                    hits.append(path)
            with patch.object(a, '_publish', new=replace), self.assertRaises(a.LocalAuditError):
                fixture_run(base)
            self.assertEqual(len(hits), 1)
            self.assertEqual(list(hits[0].iterdir()), [hits[0]/'sentinel'])
            self.assertEqual((hits[0]/'sentinel').read_bytes(), b'independent replacement')
            # Move the original back only in this synthetic fixture; verify all
            # original checkpoint files independently of the returned path.
            saved = base/'owned-original'
            self.assertTrue((saved/'summary.json').exists())
            self.assertEqual((saved/'kernel.stdout.part-0000.bin').read_bytes(), b'A'*4096)
            self.assertEqual((saved/'kernel.stdout.part-0001.bin').read_bytes(), b'A'*904)

    def test_derived_final_guard_replacement_never_unlinks_foreign_inode(self):
        # A namespace change can interleave with the final path-binding check,
        # after the complete derived file-set snapshot was validated.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw_base = root/'raw'; raw_base.mkdir(mode=0o700)
            output = root/'out'; output.mkdir(mode=0o700)
            raw = fixture_run(raw_base)
            before = snapshot(raw)
            original = root/'owned-guard'
            check_binding = a._check_path_binding
            hits = []
            def replace(path, fd):
                check_binding(path, fd)
                path = Path(path)
                if (not hits and path.parent == output and path.name.startswith('safe-')
                        and (path/'publication.pending').is_file()):
                    guard = path/'publication.pending'
                    guard.rename(original)
                    guard.touch(mode=0o600)
                    hits.append((guard, guard.stat().st_ino))
            # Trigger only the last binding check inside _finish_snapshot,
            # not the earlier check immediately after directory rename.
            finish = a._finish_snapshot
            def at_finish(path, fd, expected):
                if Path(path).parent == output:
                    with patch.object(a, '_check_path_binding', new=replace):
                        return finish(path, fd, expected)
                return finish(path, fd, expected)
            with patch.object(a, '_finish_snapshot', new=at_finish), self.assertRaises(a.LocalAuditError):
                a.write_local_safe_bundle(raw, output)
            self.assertEqual(len(hits), 1)
            guard, inode = hits[0]
            self.assertEqual(guard.stat().st_ino, inode)
            self.assertNotEqual(inode, original.stat().st_ino)
            self.assertEqual(guard.read_bytes(), b'')
            with self.assertRaises(a.LocalAuditError):
                a.verify_local_safe_bundle(guard.parent)
            self.assertEqual(snapshot(raw), before)
            self.assertTrue(a.verify_local(raw)['integrity_verified'])
            self.assertTrue(a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, output)))

    def test_derived_guard_removal_never_returns_replaced_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            raw = base/'raw'; raw.mkdir(mode=0o700)
            out = base/'out'; out.mkdir(mode=0o700)
            run = fixture_run(raw)
            originals = {p.name: p.read_bytes() for p in run.iterdir()}
            unlink = os.unlink
            hits = []
            def replace(name, *args, **kwargs):
                unlink(name, *args, **kwargs)
                if name == 'publication.pending':
                    path = fd_path(kwargs['dir_fd'])
                    path.rename(out/'owned-original')
                    path.mkdir(mode=0o700)
                    (path/'sentinel').write_bytes(b'independent replacement')
                    hits.append(path)
            with patch.object(a.os, 'unlink', new=replace), self.assertRaises(a.LocalAuditError):
                a.write_local_safe_bundle(run, out)
            self.assertEqual(len(hits), 1)
            self.assertEqual((hits[0]/'sentinel').read_bytes(), b'independent replacement')
            self.assertEqual({p.name: p.read_bytes() for p in run.iterdir()}, originals)
            self.assertTrue((out/'owned-original'/'safe-coverage.json').is_file())


# Original I15 AST lead ID order, retained across I16/I17 source shifts.
# (function, callee, occurrence among matching calls, original line)
SITE_SPEC = (
    ('_private_dir', 'os.open', 0, 95),  # 01
    ('_private_dir', 'os.open', 1, 99),  # 02
    ('_private_dir', 'os.close', 0, 100),  # 03
    ('_private_dir', 'os.close', 1, 105),  # 04
    ('_new_dir', 'os.mkdir', 0, 110),  # 05
    ('_new_dir', 'os.open', 0, 111),  # 06
    ('_new_dir', 'os.fsync', 0, 115),  # 07
    ('_new_dir', 'os.close', 0, 118),  # 08
    ('_new_file', 'os.open', 0, 123),  # 09
    ('_write_all', 'os.write', 0, 130),  # 10
    ('_publication_guard', '_new_file', 0, 145),  # 11
    ('_publication_guard', 'os.fsync', 0, 147),  # 12
    ('_publication_guard', 'os.close', 0, 149),  # 13
    ('_publication_guard', 'os.fsync', 1, 150),  # 14
    ('_publish', '_new_file', 0, 182),  # 15
    ('_publish', '_write_all', 0, 184),  # 16
    ('_publish', 'os.fsync', 0, 185),  # 17
    ('_publish', 'os.close', 0, 187),  # 18
    ('_publish', '_publication_guard', 0, 191),  # 19
    ('_publish', '_rename_noreplace', 0, 192),  # 20
    ('_publish', 'os.fsync', 1, 194),  # 21
    ('_publish', '_rename_noreplace', 1, 198),  # 22
    ('_publish', 'os.unlink', 0, 202),  # 23
    ('_control_read', 'os.open', 0, 303),  # 24
    ('_control_read', 'os.close', 0, 310),  # 25
    ('_control_write', 'os.open', 0, 317),  # 26
    ('_control_write', 'os.write', 0, 320),  # 27
    ('_control_write', 'os.close', 0, 323),  # 28
    ('spawn_kwargs', 'os.open', 0, 368),  # 29
    ('_join_before_exec', 'os.write', 0, 383),  # 30
    ('_join_before_exec', 'os.close', 0, 386),  # 31
    ('_global_lock', 'os.open', 0, 393),  # 32
    ('_global_lock', '_new_dir', 0, 400),  # 33
    ('_global_lock', 'os.open', 1, 402),  # 34
    ('_cgroup_session', 'os.open', 0, 437),  # 35
    ('_cgroup_session', 'os.open', 1, 443),  # 36
    ('_cgroup_session', 'os.mkdir', 0, 453),  # 37
    ('_cgroup_session', 'os.open', 2, 455),  # 38
    ('_cgroup_session', 'os.open', 3, 462),  # 39
    ('_cgroup_session', 'os.close', 0, 463),  # 40
    ('_local_execution_session', '_seal_session_run', 0, 511),  # 41
    ('append', '_new_file', 0, 571),  # 42
    ('append', 'os.fsync', 0, 572),  # 43
    ('append', '_write_all', 0, 574),  # 44
    ('append', 'os.fsync', 1, 575),  # 45
    ('close', 'os.close', 0, 593),  # 46
    ('_capture', '_new_file', 0, 609),  # 47
    ('_capture', 'os.fsync', 0, 612),  # 48
    ('_capture', 'os.close', 0, 633),  # 49
    ('_capture', '_write_all', 0, 662),  # 50
    ('_capture', 'os.fsync', 1, 663),  # 51
    ('_capture', 'os.fsync', 2, 707),  # 52
    ('_run', '_new_dir', 0, 906),  # 53
    ('_run', '_publish', 0, 914),  # 54
    ('_run', '_publish', 1, 962),  # 55
    ('_run', '_publish', 2, 985),  # 56
    ('_run', '_publish', 3, 993),  # 57
    ('_run', 'os.close', 0, 1000),  # 58
    ('_run', 'os.close', 1, 1001),  # 59
    ('_check_path_binding', 'os.close', 0, 1061),  # 60
    ('_seal_session_run', '_publish', 0, 1112),  # 61
    ('_seal_session_run', 'os.close', 0, 1115),  # 62
    ('_read_blob', 'os.open', 0, 1119),  # 63
    ('_read_blob', 'os.close', 0, 1144),  # 64
    ('verify_local', 'os.close', 0, 1492),  # 65
    ('_analyze_local', 'os.close', 0, 1660),  # 66
    ('write_local_report', '_write_local_documents', 0, 1683),  # 67
    ('verify_local_report', 'os.close', 0, 1708),  # 68
    ('write_local_safe_bundle', '_write_local_documents', 0, 1723),  # 69
    ('_safe_guest_inventory', 'os.close', 0, 1753),  # 70
    ('verify_local_safe_bundle', 'os.close', 0, 1827),  # 71
    ('_guest_source_plan', 'os.close', 0, 1960),  # 72
    ('_analyze_guest_local', 'os.close', 0, 2392),  # 73
    ('_write_guest_report', '_write_local_documents', 0, 2472),  # 74
    ('verify_local_guest_report', 'os.close', 0, 2500),  # 75
    ('_write_guest_safe', '_write_local_documents', 0, 2510),  # 76
    ('_write_local_documents', '_new_dir', 0, 2653),  # 77
    ('_write_local_documents', '_publication_guard', 0, 2654),  # 78
    ('_write_local_documents', '_publish', 0, 2661),  # 79
    ('_write_local_documents', '_rename_noreplace', 0, 2680),  # 80
    ('_write_local_documents', 'os.fsync', 0, 2681),  # 81
    ('_write_local_documents', 'os.unlink', 0, 2687),  # 82
    ('_host_technical', 'os.close', 0, 2777),  # 83
    ('write_local_combined_report', '_write_local_documents', 0, 2851),  # 84
    ('verify_local_combined_report', 'os.close', 0, 2875),  # 85
    ('write_local_combined_safe', '_write_local_documents', 0, 2915),  # 86
    ('verify_local_combined_safe', 'os.close', 0, 2929),  # 87
    ('write_local_comparison', '_write_local_documents', 0, 2975),  # 88
    ('verify_local_comparison', 'os.close', 0, 2995),  # 89
)


@lru_cache(maxsize=1)
def site_lines():
    """Resolve exact AST call positions rather than matching an entire helper."""
    import ast
    from collections import defaultdict
    tree = ast.parse(Path(a.__file__).read_bytes())
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    calls = defaultdict(list)
    for call in sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call)),
                       key=lambda n: (n.lineno, n.col_offset)):
        node = call
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                calls[node.name, ast.unparse(call.func)].append(call.lineno)
                break
    result = {i: (fn, op, calls[fn, op][ordinal])
              for i, (fn, op, ordinal, _) in enumerate(SITE_SPEC, 1)}
    if len(result) != 89 or len(set(result.values())) != 89:
        raise AssertionError('historical site identity not unique')
    return result


from contextlib import contextmanager, ExitStack


@contextmanager
def fail_sites(*ids):
    """Inject at the exact product call expression; close errors occur AFTER release.

    A helper-call injection is a caller error-propagation test, not a claim
    that the inner syscall ran. Repeated writes/other call contexts are separate.
    """
    lines = site_lines()
    hits = []
    by_op = {}
    for ident in ids:
        fn, op, line = lines[ident]
        by_op.setdefault(op, {})[(fn, line)] = ident
    with ExitStack() as stack:
        for op, points in by_op.items():
            obj, attr = (a.os, op[3:]) if op.startswith('os.') else (a, op)
            original = getattr(obj, attr)
            def make(original, points, attr):
                def invoke(*args, **kwargs):
                    caller = sys._getframe(1)
                    ident = points.get((caller.f_code.co_name, caller.f_lineno))
                    if caller.f_code.co_filename == a.__file__ and ident is not None and ident not in hits:
                        hits.append(ident)
                        if attr == 'close':
                            original(*args, **kwargs)
                        raise OSError(errno.EIO, 'exact fixture site '+str(ident))
                    return original(*args, **kwargs)
                return invoke
            stack.enter_context(patch.object(obj, attr, new=make(original, points, attr)))
        yield hits


def snapshot(path):
    return {p.relative_to(path).as_posix(): (p.stat().st_ino, p.read_bytes())
            for p in path.rglob('*') if p.is_file()}


def owned_fds(path):
    return [fd for fd in os.listdir('/proc/self/fd')
            if (p := fd_path(int(fd))) is not None and (p == path or path in p.parents)]


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd contract')
class ExactPersistenceSiteTests(unittest.TestCase):
    def assert_sites(self, expected, hits):
        self.assertEqual(hits, list(expected))
        print('R10_EXACT_SITES', ','.join(map(str, hits)), flush=True)

    def test_raw_writer_sites(self):
        import fcntl
        ids = (*range(1, 24), *range(42, 49), *range(50, 61))
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            prior = fixture_run(base)
            preserved = snapshot(prior)
            for ident in ids:
                with self.subTest(site=ident):
                    output = base / ('case-'+str(ident)); output.mkdir(mode=0o700)
                    expected = {4:(2,4), 8:(7,8), 22:(21,22)}.get(ident,(ident,))
                    with fail_sites(*expected) as hits, self.assertRaises(OSError):
                        fixture_run(output, segmented=ident not in (47,48,50,51,52))
                    self.assert_sites(expected,hits)
                    self.assertEqual(owned_fds(output),[])
                    fd=os.open(output,os.O_RDONLY|os.O_DIRECTORY)
                    try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    finally: os.close(fd)
                    for raw in output.iterdir():
                        verdict=a.verify_local(raw)
                        self.assertEqual(verdict['complete'],ident in (58,59))
                        self.assertEqual(verdict['integrity_verified'],ident in (58,59))
                    self.assertEqual(snapshot(prior),preserved)

    def test_execution_boundary_sites_regular_files_only(self):
        for ident in (*range(24,41),49):
            with self.subTest(site=ident), tempfile.TemporaryDirectory() as temp:
                base=Path(temp); controls=base/'controls'; controls.mkdir(mode=0o700)
                for name,value in {'cgroup.procs':'','cgroup.type':'domain','cgroup.subtree_control':'cpu memory pids',
                                   'cgroup.events':'populated 0\n','cpu.stat':'usage_usec 100\n',
                                   'cgroup.kill':'', **dict(a.CGROUP_LIMITS)}.items():
                    (controls/name).write_text(value)
                fd=a._private_dir(controls)
                try:
                    if ident in (24,25,26,27,28,29,30,31):
                        limit=next(iter(a.CGROUP_LIMITS))
                        original=(controls/limit).read_bytes()
                        if ident in (26,27,28): (controls/limit).write_bytes(b'')
                        b=a._CgroupBoundary(fd)
                        if ident in (30,31):
                            handle=os.open(controls/'cgroup.procs',os.O_WRONLY)
                        with fail_sites(ident) as hits, self.assertRaises(OSError):
                            if ident in (24,25): a._control_read(fd,'cpu.stat')
                            elif ident in (26,27,28): a._control_write(fd,limit,a.CGROUP_LIMITS[limit])
                            elif ident==29: b.spawn_kwargs()
                            else: a._join_before_exec(handle)
                        if ident in (26,27,28):
                            self.assertEqual((controls/limit).read_bytes(),original if ident==28 else b'')
                        if ident in (30,31):
                            self.assertIsNone(fd_path(handle))
                            self.assertEqual((controls/'cgroup.procs').read_bytes(),b'0' if ident==31 else b'')
                        elif ident==29: self.assertEqual((controls/'cgroup.procs').read_bytes(),b'')
                    elif ident in (32,33,34):
                        lock=base/'lock'
                        if ident==34: lock.mkdir(mode=0o700); inode=lock.stat().st_ino
                        with patch.object(a,'GLOBAL_LOCK',lock), fail_sites(ident) as hits, self.assertRaises(OSError):
                            with a._global_lock(): self.fail('lock entered after failure')
                        if ident==34: self.assertEqual(lock.stat().st_ino,inode)
                        with patch.object(a,'GLOBAL_LOCK',lock), a._global_lock(): pass
                    elif ident in range(35,41):
                        # Real ordinary directories and FDs, never a real cgroup.
                        # Kernel readback mocked only for the leaf creation path.
                        real_open=os.open
                        def opening(name,flags,*args,**kwargs):
                            if name=='cgroup.kill': return real_open('/dev/null',os.O_WRONLY)
                            return real_open(name,flags,*args,**kwargs)
                        def read(_fd,name):
                            return a.CGROUP_LIMITS.get(name,{'cgroup.procs':'','cgroup.type':'domain',
                                'cgroup.subtree_control':'cpu memory pids','cgroup.events':'populated 0',
                                'cpu.stat':'usage_usec 100'}.get(name,''))
                        # Supply the exact prerequisite only to this regular-file fixture.
                        # The Worker rootfs intentionally has no cgroup2 mount.
                        real_read_text = Path.read_text
                        def mountinfo(path, *args, **kwargs):
                            if path == Path('/proc/self/mountinfo'):
                                return '1 0 0:1 / /sys/fs/cgroup rw - cgroup2 none rw\n'
                            return real_read_text(path, *args, **kwargs)
                        with patch.object(Path,'read_text',new=mountinfo), \
                             patch.object(a,'CGROUP_PARENT',controls), patch.object(a,'_control_read',new=read), \
                             patch.object(a,'_control_write'), patch.object(a.os,'open',new=opening), \
                             fail_sites(ident) as hits, self.assertRaises(OSError):
                            with a._cgroup_session(): self.fail('failed leaf entered')
                        leaves=[p for p in controls.iterdir() if p.is_dir()]
                        self.assertEqual(len(leaves),int(ident==38))
                    else:
                        output=base/'raw'; output.mkdir(mode=0o700)
                        boundary,proc=Mock(),Mock()
                        boundary.exhausted.return_value=False; boundary.usage.return_value=0
                        boundary.populated.return_value=False
                        handle=os.open(controls/'cgroup.procs',os.O_WRONLY)
                        boundary.spawn_kwargs.return_value=handle
                        token=a._BOUNDARY.set(boundary)
                        try:
                            with patch.object(a.subprocess,'Popen',return_value=proc) as spawn, \
                                 patch.object(a,'_stop_contained') as stop, fail_sites(ident) as hits, self.assertRaises(OSError):
                                a._run(output,('kernel','cpu'),lambda op:(sys.executable,'-I','-B','-c',"print('fixture')"),
                                       timeout=4,whole_timeout=20,per_command_bytes=8192,total_bytes=16384,reserve=0,
                                       segment_bytes=4096,execution_mode='LOCAL_HOST')
                            spawn.assert_called_once(); stop.assert_called_once_with(proc,boundary)
                            proc.stdout.close.assert_called_once(); proc.stderr.close.assert_called_once()
                        finally: a._BOUNDARY.reset(token)
                        raw,=output.iterdir(); verdict=a.verify_local(raw)
                        self.assertEqual(verdict['outcomes'],[['kernel','INTERRUPTED_UNSEALED'],['cpu','NOT_ATTEMPTED']])
                    self.assert_sites((ident,),hits)
                finally: os.close(fd)
                self.assertEqual(owned_fds(base),[])

    def test_closure_sites(self):
        from test_local_compound_faults import LocalCompoundFaultTests
        for ident in (41,61,62):
            with self.subTest(site=ident), tempfile.TemporaryDirectory() as temp:
                fixture=LocalCompoundFaultTests(); fixture.base=Path(temp)
                with fail_sites(ident) as hits, self.assertRaises(OSError):
                    with fixture.session_fixture(): raw=fixture.local_fixture()
                self.assert_sites((ident,),hits)
                verdict=a.verify_local(raw)
                self.assertEqual(verdict['session_cleanup'],'CLOSED' if ident==62 else 'UNCONFIRMED')
                self.assertEqual(verdict['integrity_verified'],ident==62)
                self.assertEqual((raw/'kernel.stdout.part-0000.bin').read_bytes(),b'fixture\n')
                self.assertEqual(owned_fds(fixture.base),[])

    def test_readers_and_derived_entry_sites(self):
        from test_local_audit import LocalAuditTests
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); raw=base/'raw'; raw.mkdir(mode=0o700)
            fixture=LocalAuditTests(); fixture.base=raw
            host,guest,_=fixture.guest_fixture()
            old=base/'old'; old.mkdir(mode=0o700)
            hr=a.write_local_report(host,old); gr=a.write_local_report(guest,old)
            hs=a.write_local_safe_bundle(host,old)
            cr=a.write_local_combined_report(host,guest,old)
            cs=a.write_local_combined_safe(host,guest,old)
            co=a.write_local_comparison(host,host,old)
            a.verify_local_report(hr,host); a.verify_local_guest_report(gr,guest)
            a.verify_local_safe_bundle(hs); a.verify_local_combined_report(cr,host,guest)
            a.verify_local_combined_safe(cs); a.verify_local_comparison(co,host,host)
            saved=(snapshot(raw),snapshot(old))
            for ident in range(63,90):
                with self.subTest(site=ident):
                    out=base/('case-'+str(ident)); out.mkdir(mode=0o700)
                    actions={63:lambda:a.verify_local(host),64:lambda:a.verify_local(host),65:lambda:a.verify_local(host),
                        66:lambda:a.analyze_local(host),67:lambda:a.write_local_report(host,out),68:lambda:a.verify_local_report(hr,host),
                        69:lambda:a.write_local_safe_bundle(host,out),70:lambda:a.write_local_safe_bundle(host,out),71:lambda:a.verify_local_safe_bundle(hs),
                        72:lambda:a._guest_source_plan(host,'fixture',fixture=True),73:lambda:a.analyze_guest_local(guest),
                        74:lambda:a.write_local_report(guest,out),75:lambda:a.verify_local_guest_report(gr,guest),76:lambda:a.write_local_safe_bundle(guest,out),
                        83:lambda:a.analyze_local_combined(host,guest),84:lambda:a.write_local_combined_report(host,guest,out),
                        85:lambda:a.verify_local_combined_report(cr,host,guest),86:lambda:a.write_local_combined_safe(host,guest,out),
                        87:lambda:a.verify_local_combined_safe(cs),88:lambda:a.write_local_comparison(host,host,out),89:lambda:a.verify_local_comparison(co,host,host)}
                    with fail_sites(ident) as hits, self.assertRaises(OSError):
                        (actions.get(ident) or (lambda:a.write_local_combined_safe(host,guest,out)))()
                    self.assert_sites((ident,),hits)
                    if ident not in range(77,83):
                        self.assertEqual(list(out.iterdir()),[])
                    for candidate in out.iterdir():
                        with self.assertRaises(a.LocalAuditError): a.verify_local_combined_safe(candidate)
                    self.assertEqual((snapshot(raw),snapshot(old)),saved)
                    self.assertEqual(owned_fds(base),[])

    def test_all_derived_document_compound_faults(self):
        """Real bounded documents at every observed position, not a fake export.

        Public entrypoints create and verify the positive oracle. Reuse exactly
        those documents in the real common writer so inner fault combinations
        do not repeatedly run analysis. Raw read-set checks remain enabled.
        """
        from test_local_audit import LocalAuditTests
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); raw=base/'raw'; raw.mkdir(mode=0o700)
            fixture=LocalAuditTests(); fixture.base=raw
            host,guest,_=fixture.guest_fixture()
            old=base/'old'; old.mkdir(mode=0o700)
            routes=(('host-report','report',a.write_local_report(host,old),lambda p:a.verify_local_report(p,host)),
                    ('guest-report','report',a.write_local_report(guest,old),lambda p:a.verify_local_guest_report(p,guest)),
                    ('combined-report','report',a.write_local_combined_report(host,guest,old),lambda p:a.verify_local_combined_report(p,host,guest)),
                    ('host-safe','safe',a.write_local_safe_bundle(host,old),a.verify_local_safe_bundle),
                    ('guest-safe','safe',a.write_local_safe_bundle(guest,old),a.verify_local_safe_bundle),
                    ('combined-safe','safe',a.write_local_combined_safe(host,guest,old),a.verify_local_combined_safe),
                    ('comparison','comparison',a.write_local_comparison(host,host,old),lambda p:a.verify_local_comparison(p,host,host)))
            preserved=(snapshot(raw),snapshot(old)); count=0
            for route,kind,good,verify in routes:
                verify(good)
                # Directory iteration order is not a contract. Use the actual
                # writer's order, including index/summary documents, explicitly.
                if route=='combined-report': docs=list(a._combined_documents(a.analyze_local_combined(host,guest)))
                elif route=='guest-report': docs=list(a._guest_report_documents(a.analyze_guest_local(guest)))
                elif route=='combined-safe': docs=[(n,json.loads((good/n).read_bytes())) for n in ('host-safe.json','guest-safe.json','safe-index.json')]
                else: docs=[(p.name,json.loads(p.read_bytes())) for p in good.iterdir()]
                self.assertEqual({n:a._metadata_bytes(d) for n,d in docs},{p.name:p.read_bytes() for p in good.iterdir()})
                for index,(target,doc) in enumerate(docs):
                    for phase,ids in (('data-sync-close',(17,18)),('guard-sync-close',(12,13)),('dir-sync-rollback',(21,22)),('write-close',(10,18))):
                        with self.subTest(route=route,target=target,phase=phase):
                            out=base/'attempt'; out.mkdir(mode=0o700)
                            publish=a._publish; observed=[]
                            def scoped(fd,name,value):
                                if name==target:
                                    with fail_sites(*ids) as hits:
                                        try: return publish(fd,name,value)
                                        finally: observed.extend(hits)
                                return publish(fd,name,value)
                            with patch.object(a,'_publish',new=scoped), a._raw_inputs(host,guest) as check:
                                with self.assertRaises(OSError):
                                    a._write_local_documents(out,kind,docs,check_inputs=check)
                            self.assertEqual(observed,list(ids))
                            staging,=out.iterdir()
                            self.assertTrue(staging.name.startswith('pending-'))
                            self.assertTrue((staging/'publication.pending').is_file())
                            for name,value in docs[:index]: self.assertEqual((staging/name).read_bytes(),a._metadata_bytes(value))
                            if phase=='dir-sync-rollback':
                                self.assertTrue((staging/(target+a._CHECKPOINT_SUFFIX)).is_file())
                                self.assertEqual((staging/target).read_bytes(),a._metadata_bytes(doc))
                            for name,_ in docs[index+1:]: self.assertFalse((staging/name).exists())
                            with self.assertRaises(a.LocalAuditError): verify(staging)
                            self.assertEqual((snapshot(raw),snapshot(old)),preserved)
                            self.assertEqual(owned_fds(out),[])
                            import shutil
                            shutil.rmtree(out)
                            count+=1
            self.assertEqual(count,84)
            print('R10_DERIVED_COMPOUND_CASES',count,flush=True)

    def test_both_stream_closes_after_partial_write(self):
        for segmented in (False,True):
            with self.subTest(segmented=segmented), tempfile.TemporaryDirectory() as temp:
                base=Path(temp); write,close=os.write,os.close; hits=[]; children=[]
                stdout='kernel.stdout'+('.part-0000.bin' if segmented else '.bin')
                stderr='kernel.stderr'+('.part-0000.bin' if segmented else '.bin')
                wrote=False
                def writing(fd,data):
                    nonlocal wrote
                    path=fd_path(fd)
                    if path and path.name==stderr:
                        if not wrote: wrote=True; return write(fd,data[:2])
                        hits.append('partial-write'); raise OSError(errno.ENOSPC,'fixture partial stderr')
                    return write(fd,data)
                def closing(fd):
                    path=fd_path(fd); close(fd)
                    if path and path.name in (stdout,stderr):
                        hits.append(path.name); raise OSError(errno.EIO,'fixture close after release')
                popen=a.subprocess.Popen
                def spawning(*args,**kwargs):
                    proc=popen(*args,**kwargs); children.append(proc); return proc
                try:
                    with patch.object(a.os,'write',new=writing), patch.object(a.os,'close',new=closing), \
                         patch.object(a.subprocess,'Popen',new=spawning),self.assertRaises(OSError):
                        a._run(base,('kernel','cpu'),lambda op:(sys.executable,'-I','-B','-c',
                            "import os,time; os.write(1,b'AAA'); time.sleep(.08); os.write(2,b'BBBB'); time.sleep(.5)"),
                            timeout=4,whole_timeout=20,per_command_bytes=8192,total_bytes=16384,reserve=0,
                            **({'segment_bytes':4096} if segmented else {}))
                    self.assertEqual(hits[0],'partial-write')
                    self.assertCountEqual(hits[1:],[stdout,stderr]); self.assertEqual(len(children),1)
                    self.assertTrue(children[0].stdout.closed and children[0].stderr.closed)
                    self.assertIsNotNone(children[0].poll()); self.assertEqual(owned_fds(base),[])
                    raw,=base.iterdir()
                    self.assertEqual((raw/stdout).read_bytes(),b'AAA'); self.assertEqual((raw/stderr).read_bytes(),b'BB')
                    verdict=a.verify_local(raw)
                    self.assertFalse(verdict['integrity_verified']); self.assertFalse(verdict['complete'])
                    self.assertEqual(verdict['outcomes'],[['kernel','INTERRUPTED_UNSEALED'],['cpu','NOT_ATTEMPTED']])
                finally:
                    for child in children:
                        if child.poll() is None: child.kill()
                        child.wait(timeout=2)

    def test_second_session_closure_double_failure_keeps_first(self):
        from test_local_compound_faults import LocalCompoundFaultTests
        with tempfile.TemporaryDirectory() as temp:
            fixture=LocalCompoundFaultTests(); fixture.base=Path(temp)
            runs=[]; publish=a._publish; hits=[]
            def scoped(fd,name,doc):
                if name==a._SESSION_CLOSURE and fd_path(fd)==runs[1]:
                    with fail_sites(21,22) as observed:
                        try: return publish(fd,name,doc)
                        finally: hits.extend(observed)
                return publish(fd,name,doc)
            with patch.object(a,'_publish',new=scoped),self.assertRaises(OSError):
                with fixture.session_fixture():
                    for _ in range(3): runs.append(fixture.local_fixture())
            self.assertEqual(hits,[21,22]); self.assertTrue(a.verify_local(runs[0])['complete'])
            self.assertEqual(a.verify_local(runs[1])['session_cleanup'],'UNCONFIRMED')
            self.assertTrue((runs[1]/(a._SESSION_CLOSURE+a._CHECKPOINT_SUFFIX)).is_file())
            self.assertFalse((runs[2]/a._SESSION_CLOSURE).exists())
            for raw in runs[1:]:
                verdict=a.verify_local(raw); self.assertFalse(verdict['integrity_verified']); self.assertFalse(verdict['complete'])
                self.assertEqual((raw/'kernel.stdout.part-0000.bin').read_bytes(),b'fixture\n')
