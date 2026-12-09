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

    def test_local_cli_error_boundary_does_not_publish_private_paths(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main

        def invoke(argv):
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                status = main(argv)
            self.assertEqual(status, 2)
            self.assertEqual(stdout.getvalue(), "")
            return stderr.getvalue()

        out = self.base / 'out'
        out.mkdir(mode=0o700)
        markers = ('private-path-alpha-719', 'private-path-beta-928')
        commands = {
            'local-safe-verify': lambda path: [path],
            'local-combined-safe-verify': lambda path: [path],
            'local-verify': lambda path: [path],
            'local-report': lambda path: [path, '--output', str(out)],
            'local-report-verify': lambda path: [path, path],
            'local-guest-report-verify': lambda path: [path, path],
            'local-safe-bundle': lambda path: [path, '--output', str(out)],
            'local-combined-report-verify': lambda path: [path, path, path],
            'local-compare-verify': lambda path: [path, path, path],
        }
        for command, arguments in commands.items():
            with self.subTest(command=command):
                errors = [invoke([command, *arguments(str(self.base / m))]) for m in markers]
                self.assertEqual(errors, ['ERROR: Local audit I/O failed (ENOENT)\n'] * 2)
        self.assertEqual(list(out.iterdir()), [])
        # Domain errors are intentionally fixed messages; external parser or
        # runtime exception arguments are not part of the Local log allowlist.
        self.assertEqual(invoke(['local-safe-verify', 'relative']),
                         'ERROR: Explicit absolute output directory required\n')
        for error in (ValueError(markers[0]), RuntimeError(markers[1])):
            with self.subTest(error=type(error).__name__), patch.object(a, 'verify_local_safe_bundle', side_effect=error):
                self.assertEqual(invoke(['local-safe-verify', str(out)]),
                                 'ERROR: Local audit input or execution failed\n')
        # Legacy behavior is unchanged, not silently reclassified as Local.
        with patch('pve_deepaudit.cli.verify_run', side_effect=ValueError('legacy-fixture-error')):
            self.assertEqual(invoke(['verify', str(out)]), 'ERROR: legacy-fixture-error\n')

    def test_local_cli_argument_errors_do_not_publish_private_values(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main

        markers = ('private-argument-alpha-719', 'private-argument-beta-928')
        for marker in markers:
            cases = (
                ['local-audit', '--output', str(self.base), '--total-mib', marker],
                ['local-guest-audit', marker, '--output', str(self.base), '--reserve-mib=' + marker],
                ['local-safe-verify', str(self.base), '--' + marker],
                ['local-verify', str(self.base), marker],
                ['local-' + marker],
                ['local-report', '--' + marker],
            )
            for argv in cases:
                with self.subTest(argv=argv), patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')):
                    stdout, stderr = StringIO(), StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
                        main(argv)
                    self.assertEqual(error.exception.code, 2)
                    self.assertEqual(stdout.getvalue(), '')
                    self.assertEqual(stderr.getvalue(), 'ERROR: Invalid local audit arguments\n')
        stderr = StringIO()
        with redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
            main(['verify', str(self.base), '--legacy-fixture-argument'])
        self.assertEqual(error.exception.code, 2)
        self.assertIn('--legacy-fixture-argument', stderr.getvalue())
        self.assertEqual(list(self.base.iterdir()), [])

    def test_local_cli_prefixed_argument_errors_are_private(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main

        markers = ('private-prefix-한국어-719', 'private-prefix-beta-928')
        for marker in markers:
            cases = (
                ['--', 'local-safe-verify', str(self.base), marker],
                ['--' + marker, 'local-safe-verify', str(self.base)],
                ['--unregistered', marker, 'local-safe-verify', str(self.base)],
                ['--', 'local-audit', '--output', str(self.base), '--total-mib', marker],
            )
            for argv in cases:
                with self.subTest(argv=argv), patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')):
                    stdout, stderr = StringIO(), StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as error:
                        main(argv)
                    self.assertEqual(error.exception.code, 2)
                    self.assertEqual(stdout.getvalue(), '')
                    self.assertEqual(stderr.getvalue(), 'ERROR: Invalid local audit arguments\n')
        # A Local-looking positional value cannot reclassify an actual Legacy command.
        for prefix in ([], ['--']):
            diagnostics = []
            for path in ('ordinary-legacy-path', 'local-safe-verify'):
                argv = [*prefix, 'verify', path, '--legacy-fixture-argument']
                with self.subTest(argv=argv), redirect_stderr(StringIO()) as stderr, self.assertRaises(SystemExit) as error:
                    main(argv)
                self.assertEqual(error.exception.code, 2)
                diagnostics.append(stderr.getvalue())
            # argparse 3.11 can reject the leading separator itself; 3.13
            # can reach the invalid trailing option. Neither is a Local call.
            self.assertEqual(diagnostics[0], diagnostics[1])
            self.assertIn('pve-deepaudit: error:', diagnostics[1])
            if not prefix:
                self.assertIn('--legacy-fixture-argument', diagnostics[1])
        self.assertEqual(list(self.base.iterdir()), [])

    def test_local_cli_malformed_manifest_enum_has_fixed_diagnostic(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main

        raw = self.run_fixture()
        manifest = raw / 'manifest.json'
        original = manifest.read_bytes()
        for field in ('schema', 'execution_mode'):
            for value in (['private-list-한국어'], {'private-key': 'private-value'}):
                with self.subTest(field=field, value=value):
                    doc = json.loads(original)
                    doc[field] = value
                    manifest.write_text(json.dumps(doc))
                    try:
                        with self.assertRaisesRegex(a.LocalAuditError, '^Unknown manifest$'):
                            a.verify_local(raw)
                        stdout, stderr = StringIO(), StringIO()
                        with redirect_stdout(stdout), redirect_stderr(stderr), patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')):
                            self.assertEqual(main(['local-verify', str(raw)]), 2)
                        self.assertEqual(stdout.getvalue(), '')
                        self.assertEqual(stderr.getvalue(), 'ERROR: Unknown manifest\n')
                    finally:
                        manifest.write_bytes(original)
        self.assertTrue(a.verify_local(raw)['integrity_verified'])

    def test_public_safe_cli_creation_omits_private_output_parent(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        import re
        from pve_deepaudit.cli import main

        host, guest, _ = self.guest_fixture()
        for marker in ('private-path-한국어-719', 'private-path-beta-928'):
            out = self.base / marker
            out.mkdir(mode=0o700)
            cases = (('local-safe-bundle', [str(host)]),
                     ('local-safe-bundle', [str(guest)]),
                     ('local-combined-safe', [str(host), str(guest)]))
            for command, args in cases:
                with self.subTest(command=command, marker=marker):
                    before = set(out.iterdir())
                    stdout, stderr = StringIO(), StringIO()
                    with redirect_stdout(stdout), redirect_stderr(stderr), patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')):
                        self.assertEqual(main([command, *args, '--output', str(out)]), 0)
                    created, = set(out.iterdir()) - before
                    self.assertIsNotNone(re.fullmatch(r'safe-[0-9a-f]{32}', created.name))
                    self.assertEqual(stdout.getvalue(), created.name + '\n')
                    self.assertEqual(stderr.getvalue(), '')
                    if command == 'local-combined-safe':
                        self.assertTrue(a.verify_local_combined_safe(created)['structure_verified'])
                    else:
                        self.assertIs(a.verify_local_safe_bundle(created)['raw_included'], False)

    def test_guest_safe_private_content_noninterference_with_independent_hmac(self):
        import hashlib
        import hmac
        import socket

        secret = b'fixture-independent-key-32-bytes!'
        def expected(domain, value):
            return hmac.new(secret, (domain + '\0' + value).encode('utf-8'), hashlib.sha256).hexdigest()[:32]

        out = self.base / 'out'
        out.mkdir(mode=0o700)
        def export(marker, count):
            resources = [
                {'vmid': 101, 'type': 'lxc', 'node': 'fixture', 'status': 'running',
                 'name': marker, 'tags': marker, 'notes': marker, marker: {'secret': marker}},
                {'vmid': 102, 'type': 'qemu', 'node': 'fixture', 'status': 'stopped'},
            ]
            def alter(op, payload):
                if op.endswith('-kernel-read'):
                    return f'Linux {marker} amd64\n'
                if op.endswith('-os-read'):
                    return f'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="{marker}"\n'
                if op.endswith('-packages-read'):
                    return ''.join(f'{marker}{i}\t1-{marker}\tamd64\tii \tdep-{marker}\n' for i in range(count))
                if op.endswith('-service-files-read'):
                    return f'{marker}.service enabled\n'
                if op.endswith('-service-units-read'):
                    return f'{marker}.service loaded active running\n'
                if op.endswith('-timer-files-read'):
                    return f'{marker}.timer enabled\n'
                if op.endswith('-timer-units-read'):
                    return f'{marker}.timer loaded active waiting\n'
                return payload
            host, guest, _ = self.guest_fixture(resources=resources, alter=alter)
            urandom = a.os.urandom
            with patch.object(a.os, 'urandom', side_effect=lambda size: secret if size == 32 else urandom(size)), \
                 patch.object(a.subprocess, 'Popen', side_effect=AssertionError('offline export only')), \
                 patch.object(socket, 'socket', side_effect=AssertionError('offline export only')):
                h = a.verify_local_safe_bundle(a.write_local_safe_bundle(host, out))
                g = a.verify_local_safe_bundle(a.write_local_safe_bundle(guest, out))
                combined = a.write_local_combined_safe(host, guest, out)
                self.assertTrue(a.verify_local_combined_safe(combined)['structure_verified'])
                ch = json.loads((combined / 'host-safe.json').read_bytes())
                cg = json.loads((combined / 'guest-safe.json').read_bytes())
                idx = json.loads((combined / 'safe-index.json').read_bytes())
            self.assertEqual(h, ch)
            self.assertEqual(g, cg)
            self.assertEqual(h.pop('run_ref'), expected('local-run', host.name))
            self.assertEqual(g.pop('run_ref'), expected('local-guest-run', guest.name))
            refs = {expected('local-guest-id', '101'), expected('local-guest-id', '102')}
            self.assertEqual({r['guest_ref'] for r in h['guest_inventory']['rows']}, refs)
            self.assertEqual({r['guest_ref'] for r in g['guests']}, refs)
            self.assertNotIn(marker, json.dumps([h, g, idx], ensure_ascii=False))
            row = next(r for r in g['guests'] if r['guest_ref'] == expected('local-guest-id', '101'))
            self.assertEqual(row['packages_observed'], count)
            self.assertEqual(row['services_observed'], 1)
            self.assertTrue(row['platform_observed'])
            return h, g, idx

        first = export('synthetic-alpha', 1)
        second = export('synthetic-beta', 1)
        self.assertEqual(first, second)
        third = export('synthetic-gamma', 2)
        expected_changed = copy.deepcopy(first)
        row = next(r for r in expected_changed[1]['guests'] if r['guest_ref'] == expected('local-guest-id', '101'))
        row['packages_observed'] = 2
        self.assertEqual(third, expected_changed)

    def test_host_safe_does_not_transform_private_guest_names(self):
        import hashlib
        import hmac
        import socket
        secret = b'x' * 32
        out = self.base / 'safe-out'
        out.mkdir(mode=0o700)
        expected = hmac.new(secret, b'local-guest-id\0' + b'101', hashlib.sha256).hexdigest()[:32]
        urandom = a.os.urandom
        for name in ('normal-private', '\ud800', '\udfff', {'private': ['nested']}):
            with self.subTest(name=repr(name)):
                raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps([
                    {'type': 'lxc', 'vmid': 101, 'status': 'running', 'name': name}])) + ')'})
                with patch.object(a.os, 'urandom', side_effect=lambda size: secret if size == 32 else urandom(size)), \
                     patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')), \
                     patch.object(socket, 'socket', side_effect=AssertionError('no network')):
                    doc = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))
                self.assertEqual(doc['guest_inventory'], {'state': 'OBSERVED', 'rows': [
                    {'guest_ref': expected, 'type': 'lxc', 'state': 'running'}]})
                self.assertTrue(a.verify_local(raw)['integrity_verified'])
        raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps([
            {'type': 'lxc', 'vmid': True, 'status': 'running', 'name': 'private'}])) + ')'})
        before = set(out.iterdir())
        with self.assertRaises(a.LocalAuditError):
            a.write_local_safe_bundle(raw, out)
        self.assertEqual(set(out.iterdir()), before)
        self.assertTrue(a.verify_local(raw)['integrity_verified'])

    def test_reported_disk_candidates_never_certify_incarnation(self):
        def disk(name, serial, model='MODEL'):
            return {'name': name, 'type': 'disk', 'serial': serial, 'model': model, 'size': 1024}
        def capture(rows):
            return self.run_fixture(('block-devices',), {'block-devices': 'print(' + repr(json.dumps({'blockdevices': rows})) + ')'})
        left = capture([disk('sda', 'SERIAL-A'), disk('sdb', 'SERIAL-B'), disk('sdc', 'SERIAL-C'), disk('sdd', 'unknown')])
        right = capture([disk('sde', 'SERIAL-A'), disk('sdf', 'SERIAL-B', 'OTHER'), disk('sdg', 'SERIAL-C'), disk('sdh', 'SERIAL-C')])
        out = self.base / 'comparison-out'
        out.mkdir(mode=0o700)
        with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')):
            report = a.compare_local_runs(left, right)
            self.assertFalse(report['identity_verified'])
            self.assertEqual(report['identity_qualification'], {
                'state': 'REPORTED_MODEL_SERIAL_ONLY', 'matching_candidates': 1,
                'conflicting_model_candidates': 1, 'ambiguous_serials': 1,
                'physical_identity_verified': False, 'guest_incarnation_verified': False,
                'identity_qualified_deltas': None})
            path = a.write_local_comparison(left, right, out)
            self.assertTrue(a.verify_local_comparison(path, left, right)['projection_verified'])
            self.assertNotIn('SERIAL-A', (path/'comparison.json').read_text())
            data = json.loads((path/'comparison.json').read_bytes())
            data['identity_qualification']['matching_candidates'] = 2
            (path/'comparison.json').write_text(json.dumps(data))
            with self.assertRaises(a.LocalAuditError):
                a.verify_local_comparison(path, left, right)
        missing = self.run_fixture()
        self.assertEqual(a.compare_local_runs(left, missing)['identity_qualification']['state'], 'UNAVAILABLE')
        self.assertIsNone(a.compare_local_runs(left, missing)['identity_qualification']['identity_qualified_deltas'])

    def test_host_safe_size_and_count_boundaries_preserved(self):
        out = self.base / 'safe-size'
        out.mkdir(mode=0o700)
        cases = []
        for size in (119999, 120000, 120001):
            doc = {'type': 'qemu', 'vmid': 100, 'status': 'running', 'name': ''}
            prefix = json.dumps([doc], separators=(',', ':'))
            doc['name'] = 'p' * (size - len(prefix))
            payload = json.dumps([doc], separators=(',', ':'))
            self.assertEqual(len(payload.encode('utf-8')), size)
            cases.append((payload, 'OBSERVED' if size <= 120000 else 'DEFERRED_SIZE_LIMIT', 1 if size <= 120000 else 0))
        for count in (256, 257):
            cases.append((json.dumps([{'type': 'lxc', 'vmid': 100+i, 'status': 'stopped'} for i in range(count)]),
                          'OBSERVED' if count == 256 else 'DEFERRED_SIZE_LIMIT', 256 if count == 256 else 0))
        for payload, expected, count in cases:
            with self.subTest(size=len(payload), state=expected):
                # Construct the large payload inside the synthetic child to avoid argv size limits.
                import base64
                import zlib
                encoded = base64.b64encode(zlib.compress(payload.encode('utf-8'))).decode('ascii')
                program = 'import base64,zlib,sys;sys.stdout.buffer.write(zlib.decompress(base64.b64decode(' + repr(encoded) + ')))'
                raw = self.run_fixture(('pve-guests',), {'pve-guests': program})
                with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')):
                    doc = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))
                self.assertEqual(doc['guest_inventory']['state'], expected)
                self.assertEqual(len(doc['guest_inventory']['rows']), count)
                self.assertTrue(a.verify_local(raw)['integrity_verified'])

    def test_reported_disk_qualification_rejects_untyped_duplicate_and_missing_ids(self):
        def row(name, serial, model='MODEL'):
            return {'name': name, 'type': 'disk', 'serial': serial, 'model': model}
        def block(rows):
            return {'blockdevices': rows}
        left = block([row('sda', 'A')])
        for rows in ([row('sda', ['A'])], [row('sda', True)], [row('sda', 'A', {})],
                     [row('sda', 'unknown')], [row('sda', 'A\0')], [row('sda', 'A'), row('sdb', 'A')]):
            with self.subTest(rows=rows):
                result = a._disk_identity_qualification(a._reported_disk_keys(left), a._reported_disk_keys(block(rows)))
                self.assertEqual(result['matching_candidates'], 0)
                self.assertFalse(result['physical_identity_verified'])
                self.assertIsNone(result['identity_qualified_deltas'])
        self.assertIsNone(a._reported_disk_keys(block([row('sda', 'A'), row('sda', 'B')])))
        self.assertIsNone(a._reported_disk_keys(block([{'name': 'sda', 'type': 'disk', 'children': 'invalid'}])))
        positive = a._disk_identity_qualification(a._reported_disk_keys(left), a._reported_disk_keys(block([row('sdb', 'A')])))
        self.assertEqual(positive['matching_candidates'], 1)
        self.assertFalse(positive['physical_identity_verified'])

    def test_private_comparison_v1_recomputation_retains_narrow_contract(self):
        left, right = self.run_fixture(), self.run_fixture()
        out = self.base / 'old-comparison'
        out.mkdir(mode=0o700)
        path = a.write_local_comparison(left, right, out)
        # Literal old v1 contract, not generated by the candidate implementation.
        old = {'schema': 'pve-deepaudit-local-comparison-v1', 'private_only': True,
               'identity_verified': False, 'full_inventory_verified': False,
               'coverage_regressions': [], 'counts': [{'operation': 'kernel', 'previous_observed': None,
                   'current_observed': None, 'observed_count_delta': None}],
               'previous_run': left.name, 'current_run': right.name,
               'warning': 'Coverage changes are not proof of identity, remediation, or actual inventory change.'}
        (path/'comparison.json').write_text(json.dumps(old, sort_keys=True, separators=(',', ':')) + '\n')
        self.assertEqual(a.verify_local_comparison(path, left, right), {'projection_verified': True,
            'identity_verified': False, 'full_inventory_verified': False})
        old['identity_verified'] = True
        (path/'comparison.json').write_text(json.dumps(old, sort_keys=True, separators=(',', ':')) + '\n')
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_comparison(path, left, right)
