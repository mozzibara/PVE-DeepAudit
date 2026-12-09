"""Independent residual boundary oracles; exclusively synthetic private fixtures."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit import local_audit as a
import test_local_audit as fixture_a
import test_local_safe_consistency as fixture_s


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux private FD contract')
class RemainingBoundaryTests(unittest.TestCase):
    run_fixture = fixture_a.LocalAuditTests.run_fixture
    guest_fixture = fixture_a.LocalAuditTests.guest_fixture

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def test_manifest_preparation_consumes_run_budget(self):
        for segment in (None, 4096):
            with self.subTest(segment=segment):
                now = [100.0]
                publish = a._publish
                def delayed(fd, name, doc):
                    publish(fd, name, doc)
                    if name == 'manifest.json':
                        now[0] = 102.0
                with patch.object(a.time, 'monotonic', side_effect=lambda: now[0]), patch.object(a, '_publish', side_effect=delayed), patch.object(a.subprocess, 'Popen', side_effect=PermissionError('fixture only')) as spawn:
                    raw = self.run_fixture(whole_timeout=1, segment_bytes=segment, per_command_bytes=8192, total_bytes=16384)
                spawn.assert_not_called()
                verdict = a.verify_local(raw)
                self.assertTrue(verdict['integrity_verified'])
                self.assertEqual(verdict['outcomes'], [['kernel', 'NOT_ATTEMPTED']])
                self.assertEqual(verdict['stop_reason'], 'RUN_TIMEOUT')

    def test_final_binding_check_consumes_operation_budget(self):
        for segment in (None, 4096):
            with self.subTest(segment=segment):
                now = [100.0]
                resolved = [False]
                check = a._check_path_binding
                def delayed(path, fd):
                    check(path, fd)
                    if resolved[0]:
                        now[0] = 102.0
                def resolver(op):
                    resolved[0] = True
                    return (sys.executable, '-I', '-B', '-c', 'pass')
                with patch.object(a.time, 'monotonic', side_effect=lambda: now[0]), patch.object(a, '_check_path_binding', side_effect=delayed), patch.object(a.subprocess, 'Popen', side_effect=PermissionError('fixture only')) as spawn:
                    raw = a._run(self.base, ('kernel',), resolver, timeout=1, whole_timeout=1, per_command_bytes=8192, total_bytes=16384, reserve=0, segment_bytes=segment)
                spawn.assert_not_called()
                verdict = a.verify_local(raw)
                self.assertTrue(verdict['integrity_verified'])
                self.assertEqual(verdict['outcomes'], [['kernel', 'DEADLINE_NOT_STARTED']])
                self.assertEqual(verdict['raw_bytes_sealed'], 0)

    def test_direct_guest_plan_rejects_same_verdict_manifest_drift(self):
        resources = [{'vmid': 101, 'type': 'lxc', 'node': 'fixture', 'status': 'running'}]
        raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps(resources)) + ')'})
        before = a.verify_local(raw)
        original = a._guest_inventory
        def mutate(*args, **kwargs):
            rows = original(*args, **kwargs)
            manifest = raw / 'manifest.json'
            doc = json.loads(manifest.read_bytes())
            doc['started_unix_ns'] += 1
            manifest.write_text(json.dumps(doc))
            return rows
        with patch.object(a, '_guest_inventory', side_effect=mutate), self.assertRaises(a.LocalAuditError):
            a._guest_source_plan(raw, 'fixture', fixture=True)
        self.assertEqual(a.verify_local(raw), before)
        self.assertEqual(a._guest_source_plan(raw, 'fixture', fixture=True)['origin_run'], raw.name)

    def test_safe_target_change_cannot_coexist_with_bounded_observation(self):
        fixture = fixture_s.LocalSafeConsistencyTests()
        fixture.setUp()
        a._combined_safe_validate(fixture.index, fixture.host, fixture.guest)
        for state in ('PARTIAL', 'UNKNOWN', 'TARGET_CHANGED'):
            doc = fixture.unobserved(state)
            row = doc['guests'][0]
            row['probe_states'] = dict.fromkeys(a.GUEST_PROBES, 'UNKNOWN')
            if state != 'TARGET_CHANGED':
                row['probe_states']['kernel'] = 'TARGET_CHANGED'
            if state == 'PARTIAL':
                row['probe_states']['os'] = 'OBSERVED'
            with self.subTest(state=state), self.assertRaises(a.LocalAuditError):
                a._combined_safe_validate(fixture.index, fixture.host, doc)
        doc = fixture.unobserved('TARGET_CHANGED')
        doc['guests'][0]['probe_states'] = dict.fromkeys(a.GUEST_PROBES, 'UNKNOWN')
        doc['guests'][0]['probe_states']['kernel'] = 'TARGET_CHANGED'
        a._combined_safe_validate(fixture.index, fixture.host, doc)

    def test_nested_guard_cannot_extend_outer_budget_and_resets(self):
        from contextlib import contextmanager
        now = [100.0]
        sentinel = object()
        @contextmanager
        def session():
            token = a._BOUNDARY.set(sentinel)
            try:
                now[0] = 102.0
                yield
            finally:
                a._BOUNDARY.reset(token)
        seen = []
        @a._guarded_local
        def inner(whole_timeout=99):
            seen.append(a._DEADLINE.get())
        @a._guarded_local
        def outer(whole_timeout=5):
            seen.append(a._DEADLINE.get())
            inner()
            inner(whole_timeout=1)
            seen.append(a._DEADLINE.get())
        with patch.object(a.os, 'geteuid', return_value=0), patch.object(Path, 'is_dir', return_value=True), patch.object(a.threading, 'active_count', return_value=1), patch.object(a, '_local_execution_session', new=session), patch.object(a.time, 'monotonic', side_effect=lambda: now[0]):
            outer()
        self.assertEqual(seen, [105.0, 105.0, 103.0, 105.0])
        self.assertEqual(a._DEADLINE.get(), float('inf'))

    def test_capture_inherited_deadline_cannot_restart_relative_budget(self):
        fd = a._private_dir(self.base)
        token = a._DEADLINE.set(101.0)
        try:
            with patch.object(a.time, 'monotonic', return_value=102.0), patch.object(a.subprocess, 'Popen', side_effect=PermissionError('fixture only')) as spawn:
                result = a._capture(fd, 'kernel', (sys.executable, '-I', '-B', '-c', 'pass'), timeout=30, cap=4096, reserve=0, segment_bytes=4096)
            spawn.assert_not_called()
            self.assertEqual(result['state'], 'DEADLINE_NOT_STARTED')
            self.assertEqual(sum(x['bytes'] for x in result['streams'].values()), 0)
        finally:
            a._DEADLINE.reset(token)
            os.close(fd)

    def test_partition_identity_change_survives_safe_projection(self):
        resources = [{'vmid': 101, 'type': 'qemu', 'node': 'fixture', 'status': 'running'}]
        def alter(op, payload):
            if op == 'g000-package-page-0-post-status':
                return {**payload, 'uptime': 1}
            return payload
        host, guest, calls = self.guest_fixture(resources, alter, partition=True)
        self.assertNotIn('g000-package-page-1-read', calls)
        row = a.analyze_guest_local(guest)['guests'][0]
        self.assertEqual(row['state'], 'TARGET_CHANGED')
        self.assertEqual(row['operations']['packages'], 'TARGET_CHANGED')
        self.assertEqual(row['observations'], {})
        out = self.base / 'out'; out.mkdir(mode=0o700)
        safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(guest, out))['guests'][0]
        self.assertEqual(safe['state'], 'TARGET_CHANGED')
        self.assertEqual(safe['probe_states']['packages'], 'TARGET_CHANGED')
        self.assertIsNone(safe['packages_observed'])
        self.assertFalse(safe['bounded_stage_complete'])
        self.assertTrue(a.verify_guest_origin(guest, host))

    def test_paginated_report_compound_faults_preserve_prior_pages(self):
        from test_local_persistence_branches import fail_sites, snapshot, owned_fds
        import shutil
        def large_packages(op, payload):
            if op.endswith('packages-read'):
                return ''.join(f'pkg{i}\t1.0\tamd64\tii \tlibc6\n' for i in range(1000))
            return payload
        raw = self.base / 'raw'; raw.mkdir(mode=0o700)
        self.base = raw
        host, guest, _ = self.guest_fixture(alter=large_packages)
        out = raw.parent / 'out'; out.mkdir(mode=0o700)
        good = raw.parent / 'good'; good.mkdir(mode=0o700)
        routes = (
            (a.write_local_report(guest, good), list(a._guest_report_documents(a.analyze_guest_local(guest))), lambda p: a.verify_local_guest_report(p, guest)),
            (a.write_local_combined_report(host, guest, good), list(a._combined_documents(a.analyze_local_combined(host, guest))), lambda p: a.verify_local_combined_report(p, host, guest)),
        )
        preserved = snapshot(raw), snapshot(good)
        count = 0
        for positive, docs, verify in routes:
            verify(positive)
            self.assertEqual({n: a._metadata_bytes(d) for n, d in docs}, {p.name: p.read_bytes() for p in positive.iterdir()})
            pages = [(i, n, d) for i, (n, d) in enumerate(docs) if 'packages-packages-' in n]
            self.assertGreaterEqual(len(pages), 2)
            for index, target, doc in pages:
                for ids in ((17, 18), (12, 13), (21, 22), (10, 18)):
                    with self.subTest(route=positive.name, target=target, ids=ids):
                        publish = a._publish; observed = []
                        def scoped(fd, name, value):
                            if name == target:
                                with fail_sites(*ids) as hits:
                                    try: return publish(fd, name, value)
                                    finally: observed.extend(hits)
                            return publish(fd, name, value)
                        with patch.object(a, '_publish', new=scoped), a._raw_inputs(host, guest) as check:
                            with self.assertRaises(OSError):
                                a._write_local_documents(out, 'report', docs, check_inputs=check)
                        self.assertEqual(observed, list(ids))
                        staging, = out.iterdir()
                        self.assertTrue((staging / 'publication.pending').is_file())
                        for name, value in docs[:index]:
                            self.assertEqual((staging / name).read_bytes(), a._metadata_bytes(value))
                        if ids == (21, 22):
                            self.assertEqual((staging / target).read_bytes(), a._metadata_bytes(doc))
                            self.assertTrue((staging / (target + a._CHECKPOINT_SUFFIX)).is_file())
                        for name, _ in docs[index + 1:]: self.assertFalse((staging / name).exists())
                        with self.assertRaises(a.LocalAuditError): verify(staging)
                        self.assertEqual((snapshot(raw), snapshot(good)), preserved)
                        self.assertEqual(owned_fds(out), [])
                        shutil.rmtree(staging)
                        count += 1
        self.assertGreaterEqual(count, 16)
        print('R10_PAGINATED_COMPOUND_CASES', count, flush=True)
