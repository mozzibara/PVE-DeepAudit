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

    def test_safe_inventory_deferred_count_does_not_bypass_identity_validation(self):
        out = self.base / 'safe-count'
        out.mkdir(mode=0o700)
        rows = [{'type': 'lxc', 'vmid': i+100, 'status': 'running'} for i in range(257)]
        for invalid in (100, '100', 99, 1000000000):
            with self.subTest(invalid=invalid):
                values = copy.deepcopy(rows)
                values[-1]['vmid'] = invalid
                raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps(values)) + ')'})
                with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')):
                    with self.assertRaises(a.LocalAuditError):
                        a.write_local_safe_bundle(raw, out)
                self.assertEqual(list(out.iterdir()), [])
                self.assertTrue(a.verify_local(raw)['integrity_verified'])
        raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps(rows)) + ')'})
        self.assertEqual(a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))['guest_inventory'],
                         {'state': 'DEFERRED_SIZE_LIMIT', 'rows': []})

    def test_guest_change_dominates_private_detail_rejection(self):
        import socket
        results = []
        out = self.base / 'identity-safe'
        out.mkdir(mode=0o700)
        for unit in ('ordinary-agent', 'secret-agent'):
            def alter(op, payload):
                if op == 'g000-service-files-read':
                    return unit + '.service enabled\n'
                if op == 'g000-service-units-read':
                    return unit + '.service loaded active running\n'
                if op == 'g000-timer-units-post-status':
                    return {**payload, 'uptime': 1}
                return payload
            host, guest, _ = self.guest_fixture(alter=alter)
            with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')), \
                 patch.object(socket, 'socket', side_effect=AssertionError('no network')):
                row = a.analyze_guest_local(guest)['guests'][0]
                self.assertEqual(row['state'], 'TARGET_CHANGED')
                self.assertEqual(row['operations']['timer-units'], 'TARGET_CHANGED')
                self.assertEqual(row['observations'], {})
                self.assertFalse(row['independent_incarnation_verified'])
                safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(guest, out))
                combined = a.write_local_combined_safe(host, guest, out)
                self.assertTrue(a.verify_local_combined_safe(combined)['structure_verified'])
                self.assertEqual(json.loads((combined/'guest-safe.json').read_bytes())['guests'][0]['state'], 'TARGET_CHANGED')
                projected = safe['guests'][0]
                self.assertEqual(projected['state'], 'TARGET_CHANGED')
                self.assertIsNone(projected['services_observed'])
                self.assertIsNone(projected['packages_observed'])
                self.assertFalse(projected['bounded_stage_complete'])
                projected.pop('guest_ref')
                results.append(projected)
        self.assertEqual(results[0], results[1])

    def test_guest_private_section_rejection_preserves_independent_evidence(self):
        import socket
        def alter(op, payload):
            if op.endswith('-service-files-read'):
                return 'secret-agent.service enabled\n'
            if op.endswith('-service-units-read'):
                return 'secret-agent.service loaded active running\n'
            return payload
        host, guest, calls = self.guest_fixture(alter=alter)
        out = self.base / 'out'; out.mkdir(mode=0o700)
        with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')), \
             patch.object(socket, 'socket', side_effect=AssertionError('no network')):
            verdict = a.verify_local(guest)
            row = a.analyze_guest_local(guest)['guests'][0]
            self.assertEqual(row['state'], 'PARTIAL')
            self.assertFalse(row['bounded_stage_complete'])
            self.assertEqual(row['observations']['platform']['distribution_id'], 'debian')
            self.assertEqual([p['name'] for p in row['observations']['packages']['packages']], ['bash'])
            services = row['observations']['systemd']
            self.assertEqual(services['status'], 'partial')
            self.assertEqual(services['malformed'], 2)
            self.assertEqual(services['unit_files_status'], 'partial')
            self.assertEqual(services['runtime_status'], 'partial')
            self.assertEqual(services['installed'], [])
            self.assertEqual(services['runtime'], [])
            self.assertEqual(services['failed'], [])
            self.assertEqual(services['timers'], [{'unit': 'apt-daily.timer', 'state': 'enabled'}])
            self.assertEqual(services['timer_files_status'], 'observed')
            self.assertNotIn('systemd', row.get('normalization_failures', {}))
            self.assertNotIn('secret-agent', json.dumps(row['observations']))
            self.assertIn('g000-service-files-read', row['evidence_operations'])
            self.assertIn('g000-packages-read', row['evidence_operations'])
            report = a.write_local_report(guest, out)
            self.assertTrue(a.verify_local_guest_report(report, guest)['integrity_verified'])
            safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(guest, out))['guests'][0]
            self.assertTrue(safe['platform_observed'])
            self.assertEqual(safe['packages_observed'], 1)
            self.assertIsNone(safe['services_observed'])
            self.assertFalse(safe['bounded_stage_complete'])
            self.assertNotIn('secret-agent', json.dumps(safe))
            combined = a.write_local_combined_safe(host, guest, out)
            self.assertTrue(a.verify_local_combined_safe(combined)['structure_verified'])
            self.assertEqual(a.verify_local(guest), verdict)
            for document in report.glob('*.json'):
                self.assertNotIn('secret-agent', document.read_text())
            # A genuine whole-section validation failure still fails closed.
            # The row-isolation repair must not suppress structural rejection.
            from pve_deepaudit import technical_reports
            validator = technical_reports._admin_linux_detail
            def reject_systemd(observations):
                if 'systemd' in observations:
                    raise ValueError('synthetic whole-section rejection')
                return validator(observations)
            with patch.object(technical_reports, '_admin_linux_detail', side_effect=reject_systemd):
                rejected = a.analyze_guest_local(guest)['guests'][0]
                self.assertNotIn('systemd', rejected['observations'])
                self.assertEqual(rejected['normalization_failures'], {'systemd': 'PROJECTION_REJECTED'})
                self.assertEqual(rejected['observations']['platform']['distribution_id'], 'debian')
                self.assertEqual([p['name'] for p in rejected['observations']['packages']['packages']], ['bash'])
                self.assertFalse(rejected['bounded_stage_complete'])

    def test_public_safe_verifiers_reject_changed_identity_disguised_as_parse_failure(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main
        fixture = fixture_s.LocalSafeConsistencyTests()
        fixture.setUp()
        doc = fixture.unobserved('PARSE_FAILED')
        doc['guests'][0]['probe_states'] = dict.fromkeys(('kernel', 'os', 'packages', 'service-files',
            'service-units', 'timer-files', 'timer-units'), 'UNKNOWN')
        doc['guests'][0]['probe_states']['kernel'] = 'TARGET_CHANGED'
        for combined in (False, True):
            with self.subTest(combined=combined):
                target = self.base / ('combined' if combined else 'guest')
                target.mkdir(mode=0o700)
                files = {'host-safe.json': fixture.host, 'guest-safe.json': doc, 'safe-index.json': fixture.index} if combined else {'safe-coverage.json': doc}
                for name, value in files.items():
                    (target/name).write_text(json.dumps(value))
                    (target/name).chmod(0o600)
                with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                    self.assertEqual(main(['local-combined-safe-verify' if combined else 'local-safe-verify', str(target)]), 2)
                self.assertEqual(stdout.getvalue(), '')
                self.assertEqual(stderr.getvalue(), 'ERROR: Guest observation contradicts probe states\n')

    def test_matching_guest_guards_do_not_qualify_cross_run_identity(self):
        host, first, _ = self.guest_fixture()
        other_host, second, _ = self.guest_fixture()
        # Identical config digest, PID, uptime, selector and observed package/service values.
        for raw, origin in ((first, host), (second, other_host)):
            self.assertTrue(a.verify_guest_origin(raw, origin))
            report = a.analyze_guest_local(raw)
            self.assertTrue(report['bounded_stage_complete'])
            self.assertFalse(report['guests'][0]['independent_incarnation_verified'])
        for left, right in ((first, first), (first, second)):
            with self.subTest(same_run=left == right):
                report = a.compare_local_runs(left, right)
                self.assertFalse(report['identity_verified'])
                self.assertFalse(report['full_inventory_verified'])
                self.assertEqual(report['counts'], [])
                self.assertFalse(report['identity_qualification']['guest_incarnation_verified'])
                self.assertIsNone(report['identity_qualification']['identity_qualified_deltas'])

    def test_public_safe_verifier_leaf_and_key_matrix(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main
        import socket
        fixture = fixture_s.LocalSafeConsistencyTests()
        fixture.setUp()
        index = {**fixture.index, 'schema': 'pve-deepaudit-local-combined-safe-v1'}
        marker = 'private-public-sink-한국어-719'

        def mutations(doc, path=()):
            if type(doc) is dict:
                yield path, 'key'
                for key, value in doc.items():
                    yield from mutations(value, path + (key,))
            elif type(doc) is list:
                for i, value in enumerate(doc):
                    yield from mutations(value, path + (i,))
            else:
                yield path, 'leaf'

        def changed(doc, path, kind):
            result = copy.deepcopy(doc)
            target = result
            for key in path[:-1] if kind == 'leaf' else path:
                target = target[key]
            if kind == 'leaf':
                target[path[-1]] = {'private': marker}
            else:
                target[marker] = marker
            return result

        layouts = (
            ('host', {'safe-coverage.json': fixture.host}, 'local-safe-verify', fixture.host),
            ('guest', {'safe-coverage.json': fixture.guest}, 'local-safe-verify', fixture.guest),
            ('combined', {'host-safe.json': fixture.host, 'guest-safe.json': fixture.guest,
                          'safe-index.json': index}, 'local-combined-safe-verify',
             {'schema': 'pve-deepaudit-local-combined-safe-v1', 'structure_verified': True,
              'source_authenticated': False, 'raw_included': False}),
        )
        cases = 0
        with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')), \
             patch.object(socket, 'socket', side_effect=AssertionError('no network')):
            for name, documents, command, expected in layouts:
                folder = self.base / name
                folder.mkdir(mode=0o700)
                def invoke(success):
                    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                        status = main([command, str(folder)])
                    self.assertNotIn(marker, stdout.getvalue() + stderr.getvalue())
                    if success:
                        self.assertEqual(status, 0)
                        self.assertEqual(stderr.getvalue(), '')
                        self.assertEqual(json.loads(stdout.getvalue()), expected)
                    else:
                        self.assertEqual(status, 2)
                        self.assertEqual(stdout.getvalue(), '')
                        self.assertTrue(stderr.getvalue().startswith('ERROR: '))
                for filename, doc in documents.items():
                    (folder/filename).write_text(json.dumps(doc))
                    (folder/filename).chmod(0o600)
                invoke(True)
                for filename, doc in documents.items():
                    for path, kind in mutations(doc):
                        with self.subTest(layout=name, file=filename, field=path, kind=kind):
                            (folder/filename).write_text(json.dumps(changed(doc, path, kind)))
                            invoke(False)
                            cases += 1
                    for invalid in (b'{"private":1,"private":2}', b'\xff', b'['*1100+b']'*1100):
                        (folder/filename).write_bytes(invalid)
                        invoke(False)
                        cases += 1
                    (folder/filename).write_text(json.dumps(doc))
                invoke(True)
        self.assertEqual(cases, 100)

    def test_reported_zero_serial_placeholder_cannot_match(self):
        # The prior legacy disk projector explicitly rejects this placeholder.
        # Matching two such reported strings is not evidence of a candidate.
        left = {'blockdevices': [{'name': 'sda', 'type': 'disk', 'serial': '0000000000000000', 'model': 'MODEL'}]}
        right = {'blockdevices': [{'name': 'sdb', 'type': 'disk', 'serial': '0000000000000000', 'model': 'MODEL'}]}
        result = a._disk_identity_qualification(a._reported_disk_keys(left), a._reported_disk_keys(right))
        self.assertEqual(result['matching_candidates'], 0)
        self.assertFalse(result['physical_identity_verified'])
        self.assertIsNone(result['identity_qualified_deltas'])

    def test_all_local_cli_error_boundaries_with_literal_command_inventory(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main
        import socket
        out = self.base / 'output'
        out.mkdir(mode=0o700)
        for marker in ('private-cli-alpha-719', 'private-cli-한국어-928'):
            path = str(self.base / marker)
            destination = ['--output', str(out)]
            offline = {
                'local-verify': [path], 'local-report': [path, *destination],
                'local-report-verify': [path, path], 'local-guest-report-verify': [path, path],
                'local-combined-report': [path, path, *destination],
                'local-combined-safe': [path, path, *destination],
                'local-compare': [path, path, *destination],
                'local-compare-verify': [path, path, path],
                'local-combined-report-verify': [path, path, path],
                'local-combined-safe-verify': [path],
                'local-safe-bundle': [path, *destination], 'local-safe-verify': [path],
            }
            # Collection commands are parser-only tests. Never enter their
            # execution handlers, even with a synthetic missing target.
            commands = {**offline, 'local-audit': destination,
                        'local-guest-audit': [path, *destination]}
            self.assertEqual(len(commands), 14)
            with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')), \
                 patch.object(socket, 'socket', side_effect=AssertionError('no network')):
                for command, args in commands.items():
                    with self.subTest(command=command, marker=marker), redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                        with self.assertRaises(SystemExit) as error:
                            main([command, *args, '--' + marker])
                        self.assertEqual(error.exception.code, 2)
                        self.assertEqual(stdout.getvalue(), '')
                        self.assertEqual(stderr.getvalue(), 'ERROR: Invalid local audit arguments\n')
                for command, args in offline.items():
                    with self.subTest(command=command, marker=marker), redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                        self.assertEqual(main([command, *args]), 2)
                        self.assertEqual(stdout.getvalue(), '')
                        self.assertEqual(stderr.getvalue(), 'ERROR: Local audit I/O failed (ENOENT)\n')
        self.assertEqual(list(out.iterdir()), [])

    def test_local_cli_unexpected_exception_arguments_are_private(self):
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pve_deepaudit.cli import main
        import socket
        path = str(self.base / 'private-fixture')
        out = ['--output', str(self.base)]
        commands = {
            'local-verify': ('verify_local', [path]),
            'local-report': ('write_local_report', [path, *out]),
            'local-report-verify': ('verify_local_report', [path, path]),
            'local-guest-report-verify': ('verify_local_guest_report', [path, path]),
            'local-audit': ('run_segmented_local', out),
            'local-guest-audit': ('run_guest_local', [path, *out]),
            'local-combined-report': ('write_local_combined_report', [path, path, *out]),
            'local-combined-safe': ('write_local_combined_safe', [path, path, *out]),
            'local-compare': ('write_local_comparison', [path, path, *out]),
            'local-compare-verify': ('verify_local_comparison', [path, path, path]),
            'local-combined-report-verify': ('verify_local_combined_report', [path, path, path]),
            'local-combined-safe-verify': ('verify_local_combined_safe', [path]),
            'local-safe-bundle': ('write_local_safe_bundle', [path, *out]),
            'local-safe-verify': ('verify_local_safe_bundle', [path]),
        }
        for command, (entry, args) in commands.items():
            for exc in (TypeError('private-한국어-alpha'), KeyError('private-beta'),
                        KeyboardInterrupt('private-gamma')):
                with self.subTest(command=command, error=type(exc).__name__), \
                     patch.object(a, entry, side_effect=exc) as fault, \
                     patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')) as spawn, \
                     patch.object(socket, 'socket', side_effect=AssertionError('no network')) as net, \
                     redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                    try:
                        code = main([command, *args])
                    except (Exception, KeyboardInterrupt):
                        self.fail('exception escaped Local CLI')
                    fault.assert_called_once()
                    spawn.assert_not_called()
                    net.assert_not_called()
                    self.assertEqual(code, 130 if isinstance(exc, KeyboardInterrupt) else 2)
                    self.assertEqual(stdout.getvalue(), '')
                    self.assertEqual(stderr.getvalue(), 'ERROR: Local audit interrupted\n' if isinstance(exc, KeyboardInterrupt)
                                     else 'ERROR: Local audit input or execution failed\n')
        with patch('pve_deepaudit.cli.verify_run', side_effect=TypeError('legacy-fixture')):
            with self.assertRaisesRegex(TypeError, 'legacy-fixture'):
                main(['verify', path])
        self.assertEqual(list(self.base.iterdir()), [])

    def test_partial_guest_guard_retains_independent_contradiction(self):
        import socket
        out = self.base / 'partial-guard-safe'
        out.mkdir(mode=0o700)
        for config, status, expected in (({}, {'status':'running','pid':901,'uptime':300}, 'TARGET_CHANGED'),
                ({'digest':'b'*40}, {}, 'TARGET_CHANGED'),
                ({}, {'status':'running','pid':900,'uptime':1}, 'TARGET_CHANGED'),
                ({}, {'status':'running','pid':900,'uptime':300}, 'UNKNOWN')):
            with self.subTest(config=config, status=status, expected=expected):
                def alter(op, payload):
                    if op == 'g000-kernel-post-config':
                        return config
                    if op == 'g000-kernel-post-status':
                        return status
                    return payload
                host, raw, launched = self.guest_fixture(alter=alter)
                self.assertIn('g000-kernel-read', launched)
                self.assertNotIn('g000-os-read', launched)
                before = {p.name:p.read_bytes() for p in raw.iterdir()}
                with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no collection')), \
                     patch.object(socket, 'socket', side_effect=AssertionError('no network')):
                    row = a.analyze_guest_local(raw)['guests'][0]
                    self.assertEqual(row['state'], expected)
                    self.assertEqual(row['operations']['kernel'], expected)
                    self.assertFalse(row['independent_incarnation_verified'])
                    self.assertFalse(row['bounded_stage_complete'])
                    safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))
                    projected = safe['guests'][0]
                    self.assertEqual(projected['state'], expected)
                    self.assertIsNone(projected['packages_observed'])
                    self.assertIsNone(projected['services_observed'])
                    self.assertFalse(projected['platform_observed'])
                    combined = a.write_local_combined_safe(host, raw, out)
                    self.assertTrue(a.verify_local_combined_safe(combined)['structure_verified'])
                self.assertEqual({p.name:p.read_bytes() for p in raw.iterdir()}, before)

    def test_reported_kernel_name_alias_cannot_count_as_independent_disk(self):
        def disk(name, kname, serial):
            return {'name':name, 'kname':kname, 'type':'disk', 'model':'MODEL', 'serial':serial, 'size':1024}
        def capture(rows):
            return self.run_fixture(('block-devices',), {'block-devices':'print('+repr(json.dumps({'blockdevices':rows}))+')'})
        old = capture([disk('sda','sda','SERIAL-A'), disk('sdb','sdb','SERIAL-B')])
        positive = capture([disk('sdc','sdc','SERIAL-A'), disk('sdd','sdd','SERIAL-B')])
        self.assertEqual(a.compare_local_runs(old, positive)['identity_qualification']['matching_candidates'], 2)
        for rows in ([disk('sdc','sdc','SERIAL-A'), disk('alias','sdc','SERIAL-B')],
                     [disk('sdc',{'invalid':'private'},'SERIAL-A'), disk('sdd','sdd','SERIAL-B')]):
            with self.subTest(rows=rows):
                raw = capture(rows)
                verdict = a.compare_local_runs(old, raw)['identity_qualification']
                self.assertEqual(verdict['state'], 'UNAVAILABLE')
                self.assertIsNone(verdict['matching_candidates'])
                self.assertFalse(verdict['physical_identity_verified'])
                self.assertIsNone(verdict['identity_qualified_deltas'])

    def test_duplicate_systemd_rows_do_not_qualify_observed_service_count(self):
        out = self.base / 'duplicate-unit-safe'
        out.mkdir(mode=0o700)
        for probe, value in (('service-files','ssh.service enabled\nssh.service disabled\n'),
                ('service-units','ssh.service loaded active running\nssh.service loaded failed failed\n'),
                ('timer-files','apt-daily.timer enabled\napt-daily.timer enabled\n'),
                ('timer-units','apt-daily.timer loaded active waiting\napt-daily.timer loaded inactive dead\n'),
                ('service-files','ssh.service enabled\nother.service disabled\n')):
            duplicate = len({line.split()[0] for line in value.splitlines()}) != len(value.splitlines())
            with self.subTest(probe=probe, duplicate=duplicate):
                host, raw, _ = self.guest_fixture(alter=lambda op,payload: value if op == 'g000-'+probe+'-read' else payload)
                before = {p.name:p.read_bytes() for p in raw.iterdir()}
                row = a.analyze_guest_local(raw)['guests'][0]
                self.assertEqual(row['state'], 'PARTIAL')
                self.assertEqual(row['bounded_stage_complete'], not duplicate)
                self.assertEqual(row['observations']['systemd']['status'], 'partial' if duplicate else 'observed')
                safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))
                self.assertEqual(safe['guests'][0]['services_observed'], None if duplicate else 2)
                self.assertEqual(safe['guests'][0]['packages_observed'], 1)
                self.assertFalse(row['independent_incarnation_verified'])
                self.assertEqual({p.name:p.read_bytes() for p in raw.iterdir()}, before)

    def test_local_package_duplicate_reported_keys_do_not_qualify_counts(self):
        cases = (
            ('debian', 'bash\t5.2\tamd64\tii \t\nbash\t5.3\tamd64\tii \t\n', True, []),
            ('debian', 'bash\t5.2\tamd64\tii \t\nbash\t5.2\tarm64\tii \t\n', False, ['5.2', '5.2']),
            ('fedora', 'kernel\t0:6.8-1\tx86_64\nkernel\t0:6.9-1\tx86_64\n', False, ['0:6.8-1', '0:6.9-1']),
            ('fedora', 'kernel\t0:6.8-1\tx86_64\nkernel\t0:6.8-1\tx86_64\nother\t0:1-1\tx86_64\n', True, ['0:1-1']),
            ('alpine', 'busybox-1.36-r0\nbusybox-1.37-r0\n', True, []),
        )
        out = self.base / 'package-qualification-safe'
        out.mkdir(mode=0o700)
        for distribution, payload, ambiguous, versions in cases:
            with self.subTest(distribution=distribution, payload=payload):
                def alter(op, value):
                    if op == 'g000-os-read':
                        return f'ID={distribution}\nVERSION_ID=12\n'
                    if op == 'g000-packages-read':
                        return payload
                    return value
                _, raw, _ = self.guest_fixture(alter=alter)
                sealed = {p.name:p.read_bytes() for p in raw.iterdir()}
                report = a.analyze_guest_local(raw)['guests'][0]
                packages = report['observations']['packages']
                self.assertEqual(packages['status'], 'partial' if ambiguous else 'observed')
                self.assertEqual([p['version'] for p in packages['packages']], versions)
                self.assertEqual(report['bounded_stage_complete'], not ambiguous)
                safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))['guests'][0]
                self.assertEqual(safe['packages_observed'], None if ambiguous else len(versions))
                self.assertFalse(report['independent_incarnation_verified'])
                self.assertEqual({p.name:p.read_bytes() for p in raw.iterdir()}, sealed)

    def test_partition_package_identity_qualification(self):
        # Independent literals: each selector is disjoint; duplicate identity
        # groups (including a wrong-selector copy) cannot be qualified.
        values = dict.fromkeys(a.DEB_PAGES, ('', 'observed'))
        values['package-page-1'] = ('alpha\t1\tamd64\tii \t\n'
            'alpha\t2\tamd64\tii \t\nalpha\t1\tarm64\tii \t\n'
            'beta\t1\tamd64\tii \t\ncharlie\t1\tamd64\tii \t\n', 'observed')
        values['package-page-2'] = ('beta\t1\tamd64\tii \t\ngamma\t1\tamd64\tii \t\n'
            'wrong\t1\tamd64\tii \t\n', 'observed')
        merged, coverage = a._merge_deb_partitions(values)
        self.assertEqual([(r['name'], r['architecture']) for r in merged['packages']],
                         [('alpha', 'arm64'), ('charlie', 'amd64'), ('gamma', 'amd64')])
        self.assertEqual(merged['malformed'], 5)
        self.assertEqual(merged['status'], 'partial')
        self.assertTrue(merged['dependency_constraints_partial'])
        self.assertEqual(coverage['page_states']['package-page-1'], 'partial')
        self.assertEqual(coverage['page_states']['package-page-2'], 'partial')
        self.assertFalse(coverage['all_selectors_observed'])
        self.assertFalse(coverage['snapshot_complete'])
        values['package-page-1'] = ('alpha\t1\tamd64\tii \t\nalpha\t1\tarm64\tii \t\n', 'observed')
        values['package-page-2'] = ('gamma\t1\tamd64\tii \t\n', 'observed')
        merged, coverage = a._merge_deb_partitions(values)
        self.assertEqual([(r['name'], r['architecture']) for r in merged['packages']],
                         [('alpha', 'amd64'), ('alpha', 'arm64'), ('gamma', 'amd64')])
        self.assertEqual(merged['status'], 'observed')
        self.assertTrue(coverage['all_selectors_observed'])
        self.assertFalse(coverage['snapshot_complete'])

    def test_partition_duplicate_raw_private_safe_flow(self):
        resources = [{'vmid': 101, 'type': 'qemu', 'node': 'fixture', 'status': 'running'}]
        def alter(op, payload):
            if op == 'g000-package-page-1-read':
                return {**payload, 'out-data': ('alpha\t1\tamd64\tii \t\n'
                    'alpha\t2\tamd64\tii \t\nalpha\t1\tarm64\tii \t\n')}
            return payload
        host, raw, _ = self.guest_fixture(resources, alter, partition=True)
        sealed = {p.name: p.read_bytes() for p in raw.iterdir()}
        row = a.analyze_guest_local(raw)['guests'][0]
        packages = row['observations']['packages']
        self.assertEqual([(r['version'], r['architecture']) for r in packages['packages']
                          if r['name'] == 'alpha'], [('1', 'arm64')])
        self.assertEqual(packages['malformed'], 2)
        self.assertEqual(row['operations']['packages'], 'PARTIAL')
        self.assertFalse(row['bounded_stage_complete'])
        self.assertFalse(row['independent_incarnation_verified'])
        out = self.base / 'partition-safe'; out.mkdir(mode=0o700)
        safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))['guests'][0]
        self.assertIsNone(safe['packages_observed'])
        self.assertFalse(safe['bounded_stage_complete'])
        self.assertTrue(a.verify_guest_origin(raw, host))
        self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, sealed)

    def test_guest_status_reported_vmid_binds_selected_target(self):
        # PVE QEMU/LXC vmstatus reports an integer vmid. Missing historical
        # fields remain compatible, but contradictory status cannot authorize
        # a read or qualify its output. All transport is synthetic.
        resources = [{'vmid': 101, 'type': 'qemu', 'node': 'fixture', 'status': 'running'},
                     {'vmid': 102, 'type': 'lxc', 'node': 'fixture', 'status': 'running'}]
        out = self.base / 'status-vmid-safe'
        out.mkdir(mode=0o700)
        for slot, invalid, phase in ((0, 999, 'pre'), (1, 999, 'post'),
                                      (0, '101', 'post'), (1, 102.0, 'pre'),
                                      (0, True, 'pre'), (1, None, 'post')):
            with self.subTest(slot=slot, invalid=invalid, phase=phase):
                prefix = f'g{slot:03d}-'
                other = f'g{1-slot:03d}-'
                def alter(op, payload):
                    if op.endswith('-status'):
                        payload = {**payload, 'vmid': 101 if op.startswith('g000-') else 102}
                    if op == prefix + 'kernel-' + phase + '-status':
                        payload['vmid'] = invalid
                        payload['pid'] = 901  # do not compare wrong-target PID
                    return payload
                host, raw, launched = self.guest_fixture(resources, alter)
                sealed = {p.name: p.read_bytes() for p in raw.iterdir()}
                self.assertEqual(prefix + 'kernel-read' in launched, phase == 'post')
                self.assertNotIn(prefix + 'os-read', launched)
                self.assertIn(other + 'packages-read', launched)
                row, independent = (a.analyze_guest_local(raw)['guests'][i] for i in (slot, 1-slot))
                self.assertFalse(row['bounded_stage_complete'])
                self.assertNotIn(row['operations']['kernel'], ('OBSERVED', 'TARGET_CHANGED'))
                self.assertTrue(independent['bounded_stage_complete'])
                self.assertFalse(row['independent_incarnation_verified'])
                safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))
                self.assertIsNone(safe['guests'][slot]['packages_observed'])
                self.assertFalse(safe['guests'][slot]['platform_observed'])
                self.assertTrue(a.verify_guest_origin(raw, host))
                self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, sealed)
        for explicit in (False, True):
            def positive(op, payload):
                if explicit and op.endswith('-status'):
                    return {**payload, 'vmid': 101 if op.startswith('g000-') else 102}
                return payload
            host, raw, launched = self.guest_fixture(resources, positive)
            report = a.analyze_guest_local(raw)
            self.assertTrue(all(row['bounded_stage_complete'] for row in report['guests']))
            self.assertTrue(all(not row['independent_incarnation_verified'] for row in report['guests']))

    def test_local_qga_envelope_optional_fields_typed_on_all_completion_paths(self):
        base = {'exited': 1, 'exitcode': 0, 'out-truncated': 0, 'err-truncated': 0,
                'out-data': 'fixture', 'err-data': '', 'pid': 123}
        cases = (
            ({'pid': True}, 'pve-text'),
            ({'pid': 0}, 'pve-text'),
            ({'pid': {'private': 'fixture'}}, 'pve-text'),
            ({'out-data': '\ud800'}, 'pve-text'),
            ({'err-data': '\udfff'}, 'pve-text'),
            ({'exitcode': 1, 'out-data': []}, 'pve-text'),
            ({'exitcode': 1, 'err-data': None}, 'pve-text'),
            ({'out-truncated': 1, 'out-data': {}}, 'pve-text'),
            ({'err-truncated': 1, 'err-data': 5}, 'pve-text'),
            ({'exitcode': 1, 'out-data': '!!', 'err-data': ''}, 'qga-base64'),
            ({'out-truncated': 1, 'out-data': '!!', 'err-data': ''}, 'qga-base64'),
        )
        for changes, encoding in cases:
            with self.subTest(changes=changes, encoding=encoding):
                self.assertEqual(a.qga_transport_state(json.dumps({**base, **changes}).encode(), encoding=encoding), 'UNKNOWN')
        for changes, encoding, expected in (
                ({}, 'pve-text', 'SUCCESS'),
                ({'exitcode': 3, 'out-data': '', 'err-data': 'failure'}, 'pve-text', 'COMMAND_FAILED'),
                ({'out-truncated': 1, 'out-data': 'part'}, 'pve-text', 'GUEST_OUTPUT_TRUNCATED'),
                ({'out-data': 'Zml4dHVyZQ==', 'err-data': ''}, 'qga-base64', 'SUCCESS'),
                ({'out-truncated': 1, 'out-data': '/w==', 'err-data': ''}, 'qga-base64', 'GUEST_OUTPUT_TRUNCATED')):
            with self.subTest(positive=changes, encoding=encoding):
                self.assertEqual(a.qga_transport_state(json.dumps({**base, **changes}).encode(), encoding=encoding), expected)

    def test_qga_malformed_completion_blocks_only_affected_route(self):
        resources = [{'vmid': 101, 'type': 'qemu', 'node': 'fixture', 'status': 'running'},
                     {'vmid': 102, 'type': 'lxc', 'node': 'fixture', 'status': 'running'}]
        out = self.base / 'typed-qga-safe'; out.mkdir(mode=0o700)
        for malformed in (True, False):
            with self.subTest(malformed=malformed):
                def alter(op, payload):
                    if op == 'g000-packages-read':
                        return {**payload, 'exitcode': 3, 'out-data': [] if malformed else '', 'err-data': 'fixture-failure'}
                    return payload
                host, raw, launched = self.guest_fixture(resources, alter)
                sealed = {p.name: p.read_bytes() for p in raw.iterdir()}
                report = a.analyze_guest_local(raw)
                first, second = report['guests']
                self.assertEqual(first['operations']['packages'], 'UNKNOWN' if malformed else 'COMMAND_FAILED')
                self.assertEqual('g000-service-files-read' in launched, not malformed)
                self.assertIn('g001-packages-read', launched)
                self.assertTrue(second['bounded_stage_complete'])
                self.assertFalse(first['bounded_stage_complete'])
                self.assertIsNone(a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))['guests'][0]['packages_observed'])
                self.assertTrue(a.verify_guest_origin(raw, host))
                self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, sealed)

    def test_debian_installed_state_not_selection_state(self):
        # dpkg-query(1) db:Status-Abbrev: want, actual state, error flag.
        # Hold/removal selection is not evidence of actual removal.
        good = ('alpha\t1\tamd64\tii \t\n'
                'beta\t2\tamd64\thi \t\n'
                'charlie\t3\tarm64\tri \t\n'
                'delta\t4\tamd64\tpi \t\n'
                'echo\t5\tamd64\trc \t\n')
        bad = ('fault\t1\tamd64\tiiR\t\n'
               'gamma\t1\tamd64\tiH \t\n'
               'hotel\t1\tamd64\tiU \t\n'
               'india\t1\tamd64\t?? \t\n'
               'juliet\t1\tamd64\tii-invalid\t\n'
               'kilo\t1\tamd64\txi \t\n'
               'lima\t1\tamd64\tii extra\t\n')
        out = self.base / 'debian-status-safe'; out.mkdir(mode=0o700)
        for partition in (False, True):
            for defective in (False, True):
                with self.subTest(partition=partition, defective=defective):
                    resources = [{'vmid': 101, 'type': 'qemu' if partition else 'lxc', 'node': 'fixture', 'status': 'running'}]
                    def alter(op, payload):
                        if partition and any(op.endswith(p + '-read') for p in a.DEB_PAGES):
                            page = next(p for p in a.DEB_PAGES if op.endswith(p + '-read'))
                            group = a.DEB_GROUPS[a.DEB_PAGES.index(page)]
                            rows = ''.join(line + '\n' for line in (good + (bad if defective else '')).splitlines() if line[0] in group)
                            return {**payload, 'out-data': rows}
                        if not partition and op == 'g000-packages-read':
                            return good + (bad if defective else '')
                        return payload
                    host, raw, _ = self.guest_fixture(resources, alter, partition=partition)
                    sealed = {p.name: p.read_bytes() for p in raw.iterdir()}
                    row = a.analyze_guest_local(raw)['guests'][0]
                    packages = row['observations']['packages']
                    self.assertEqual([p['name'] for p in packages['packages']], ['alpha', 'beta', 'charlie', 'delta'])
                    self.assertEqual(packages['status'], 'partial' if defective else 'observed')
                    self.assertEqual(packages['malformed'], 7 if defective else 0)
                    self.assertEqual(row['bounded_stage_complete'], not defective)
                    safe = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))['guests'][0]
                    self.assertEqual(safe['packages_observed'], None if defective else 4)
                    self.assertTrue(a.verify_guest_origin(raw, host))
                    self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, sealed)

    def test_host_safe_rejects_conflicting_reported_resource_identity(self):
        # PVE cluster/resources supplies id=type/vmid. A contradictory id
        # cannot qualify a public pseudonym, even if vmid alone looks valid.
        row = {'type': 'qemu', 'vmid': 101, 'node': 'fixture', 'status': 'running'}
        out = self.base / 'id-safe'; out.mkdir(mode=0o700)
        for extra in ({'id': 'qemu/102'}, {'id': 'lxc/101'}, {'id': 'qemu/0101'}, {'id': 101}, {'id': {'unexpected': 'fixture'}}):
            with self.subTest(extra=extra):
                raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps([{**row, **extra}])) + ')' })
                sealed = {p.name: p.read_bytes() for p in raw.iterdir()}
                before = set(out.iterdir())
                with self.assertRaises(a.LocalAuditError):
                    a.write_local_safe_bundle(raw, out)
                self.assertEqual(set(out.iterdir()), before)
                self.assertTrue(a.verify_local(raw)['integrity_verified'])
                self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, sealed)
        for extra in ({}, {'id': None}, {'id': 'qemu/101'}):
            with self.subTest(positive=extra):
                raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps([{**row, **extra}])) + ')' })
                doc = a.verify_local_safe_bundle(a.write_local_safe_bundle(raw, out))
                self.assertEqual(doc['guest_inventory']['state'], 'OBSERVED')
                result, = doc['guest_inventory']['rows']
                self.assertEqual((result['type'], result['state']), ('qemu', 'running'))
                self.assertEqual(set(result), {'guest_ref', 'type', 'state'})

    def test_raw_result_states_cannot_contradict_capture_bytes(self):
        # Use actual synthetic captures, then change only the result/summary
        # state together (hashes and original stream bytes remain valid).
        # No-launch outcomes cannot have captured data, and a cap outcome
        # requires the exact allocated prefix (storage limit is below it).
        cases = (
            ('TOOL_MISSING', 3, 0), ('ACCESS_UNAVAILABLE', 3, 0),
            ('LAUNCH_UNCERTAIN', 3, 0), ('DEADLINE_NOT_STARTED', 3, 0),
            ('OUTPUT_TRUNCATED', 3, 1), ('STORAGE_LIMIT', 4096, 1),
        )
        for segment in (None, 4096):
            for state, retained, discarded in cases:
                with self.subTest(segment=segment, state=state):
                    raw = self.run_fixture(programs={'kernel': 'import os; os.write(1, b"x"*'+str(retained)+')'},
                                           per_command_bytes=4096, total_bytes=4096, segment_bytes=segment)
                    self.assertTrue(a.verify_local(raw)['complete'])
                    doc = json.loads((raw/'kernel.result.json').read_bytes())
                    summary = json.loads((raw/'summary.json').read_bytes())
                    doc['state'] = state
                    doc['returncode'] = 0 if discarded else None
                    doc['execution_uncertain'] = state == 'LAUNCH_UNCERTAIN'
                    doc['streams']['stdout']['discarded_bytes'] = discarded
                    summary['outcomes'] = [['kernel', state]]
                    summary['complete'] = False
                    summary['discarded_bytes_observed'] = discarded
                    if state == 'LAUNCH_UNCERTAIN':
                        summary['stop_reason'] = 'UNCERTAIN_EXECUTION'
                    (raw/'kernel.result.json').write_text(json.dumps(doc))
                    (raw/'summary.json').write_text(json.dumps(summary))
                    sealed = {p.name: p.read_bytes() for p in raw.iterdir()}
                    with self.assertRaises(a.LocalAuditError):
                        a.verify_local(raw)
                    self.assertEqual({p.name: p.read_bytes() for p in raw.iterdir()}, sealed)
            # Genuine cap and known pre-spawn denial are positive controls.
            raw = self.run_fixture(programs={'kernel': 'import os; os.write(1,b"x"*4097)'},
                                   per_command_bytes=4096, total_bytes=4096, segment_bytes=segment)
            verdict = a.verify_local(raw)
            self.assertEqual(verdict['outcomes'], [['kernel','OUTPUT_TRUNCATED']])
            self.assertEqual(verdict['discarded_bytes_observed'], 1)
            with patch.object(a.subprocess, 'Popen', side_effect=PermissionError('fixture')):
                raw = self.run_fixture(segment_bytes=segment, per_command_bytes=4096, total_bytes=4096)
            self.assertEqual(a.verify_local(raw)['outcomes'], [['kernel','ACCESS_UNAVAILABLE']])
            self.assertEqual(a.verify_local(raw)['raw_bytes_sealed'], 0)

    def test_v1_no_started_operation_after_total_cap_exhaustion(self):
        raw = self.run_fixture(('kernel', 'cpu'),
                               {'kernel': 'import os; os.write(1,b"x"*4096)', 'cpu': 'pass'},
                               per_command_bytes=4096, total_bytes=4097)
        self.assertTrue(a.verify_local(raw)['complete'])
        path = raw/'manifest.json'
        doc = json.loads(path.read_bytes())
        doc['total_bytes'] = 4096
        path.write_text(json.dumps(doc))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)
        positive = self.run_fixture(('kernel', 'cpu'),
                                    {'kernel': 'import os; os.write(1,b"x"*4096)', 'cpu': 'pass'},
                                    per_command_bytes=4096, total_bytes=4096)
        verdict = a.verify_local(positive)
        self.assertEqual(verdict['outcomes'], [['kernel','SUCCESS'],['cpu','NOT_ATTEMPTED']])
        self.assertEqual(verdict['stop_reason'], 'TOTAL_RAW_LIMIT')

    def test_raw_stop_reason_preserves_exhausted_budget_precedence(self):
        # In v1, the next loop first checks aggregate CPU and then raw bytes,
        # before time or storage. A complete byte prefix cannot be relabeled.
        raw = self.run_fixture(('kernel', 'cpu'),
                               {'kernel': 'import os; os.write(1,b"x"*64)', 'cpu': 'pass'},
                               per_command_bytes=64, total_bytes=64)
        self.assertEqual(a.verify_local(raw)['stop_reason'], 'TOTAL_RAW_LIMIT')
        path = raw/'summary.json'
        original = json.loads(path.read_bytes())
        for reason in ('RUN_TIMEOUT', 'STORAGE_RESERVE'):
            with self.subTest(reason=reason):
                path.write_text(json.dumps({**original, 'stop_reason': reason}))
                before = {p.name:p.read_bytes() for p in raw.iterdir()}
                with self.assertRaises(a.LocalAuditError):
                    a.verify_local(raw)
                self.assertEqual({p.name:p.read_bytes() for p in raw.iterdir()}, before)
        # Last-operation exhaustion is legitimate: no next iteration exists.
        positive = self.run_fixture(programs={'kernel':'import os; os.write(1,b"x"*64)'},
                                    per_command_bytes=64, total_bytes=64)
        self.assertTrue(a.verify_local(positive)['complete'])
        self.assertEqual(a.verify_local(positive)['stop_reason'], 'PLAN_EXHAUSTED')
        # CPU can win the next-iteration check, even with zero remaining bytes.
        manifest_path = raw/'manifest.json'
        manifest = json.loads(manifest_path.read_bytes())
        manifest_path.write_text(json.dumps({**manifest, 'execution_mode':'LOCAL_HOST',
                                            'containment':a.CONTAINMENT, 'cpu_start_usec':0}))
        path.write_text(json.dumps({**original, 'stop_reason':'CPU_BUDGET',
                                   'cpu_end_usec':a.CPU_BUDGET_USEC}))
        self.assertEqual(a.verify_local(raw)['stop_reason'], 'CPU_BUDGET')

    def test_raw_preexhausted_cpu_cannot_start_or_report_other_stop(self):
        from types import SimpleNamespace
        for segment in (None, 4096):
            with self.subTest(segment=segment, case='no-launch'):
                token = a._BOUNDARY.set(SimpleNamespace(exhausted=lambda:True,
                                                        usage=lambda:a.CPU_BUDGET_USEC))
                try:
                    with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no launch')) as spawn:
                        raw = self.run_fixture(execution_mode='LOCAL_HOST', segment_bytes=segment,
                                               per_command_bytes=8192, total_bytes=8192)
                    spawn.assert_not_called()
                finally:
                    a._BOUNDARY.reset(token)
                self.assertEqual(a.verify_local(raw)['stop_reason'], 'CPU_BUDGET')
                path = raw/'summary.json'
                original = json.loads(path.read_bytes())
                for reason in ('RUN_TIMEOUT', 'STORAGE_RESERVE'):
                    with self.subTest(reason=reason):
                        path.write_text(json.dumps({**original, 'stop_reason':reason}))
                        with self.assertRaises(a.LocalAuditError):
                            a.verify_local(raw)
            with self.subTest(segment=segment, case='started'):
                raw = self.run_fixture(segment_bytes=segment, per_command_bytes=8192, total_bytes=8192)
                self.assertTrue(a.verify_local(raw)['complete'])
                manifest_path, summary_path = raw/'manifest.json', raw/'summary.json'
                manifest = json.loads(manifest_path.read_bytes())
                summary = json.loads(summary_path.read_bytes())
                manifest_path.write_text(json.dumps({**manifest, 'execution_mode':'LOCAL_HOST',
                                                    'containment':a.CONTAINMENT, 'cpu_start_usec':a.CPU_BUDGET_USEC}))
                summary_path.write_text(json.dumps({**summary, 'cpu_end_usec':a.CPU_BUDGET_USEC}))
                with self.subTest(closure='sealed'):
                    with self.assertRaises(a.LocalAuditError):
                        a.verify_local(raw)
                # Unsealed prefix is not an exemption from the start contract.
                summary_path.unlink()
                with self.subTest(closure='unsealed'):
                    with self.assertRaises(a.LocalAuditError):
                        a.verify_local(raw)

    def test_deadline_and_discard_observation_order_without_wall_clock_race(self):
        # The observation clock, not child scheduling or fsync duration,
        # decides which bytes have actually been read before the deadline.
        # Read actual synthetic bytes through a file descriptor; simulate
        # only readiness, process lifecycle, and monotonic time.
        from types import SimpleNamespace
        from unittest.mock import Mock
        for observed in (False, True):
            for segment in (None, 4096):
                with self.subTest(observed=observed, segment=segment):
                    now = [100.0]
                    stdout, stderr = tempfile.TemporaryFile(), tempfile.TemporaryFile()
                    self.addCleanup(stdout.close)
                    self.addCleanup(stderr.close)
                    stdout.write(b'x'*8192); stdout.seek(0)
                    process = Mock(stdout=stdout, stderr=stderr, pid=123)
                    selector = Mock()
                    selector.__enter__ = Mock(return_value=selector)
                    selector.__exit__ = Mock(return_value=False)
                    selector.get_map.return_value = {1: True}
                    event = [(SimpleNamespace(fileobj=stdout, data='stdout'), 1)]
                    reads = []
                    def select(timeout):
                        if observed and not reads:
                            reads.append(True)
                        else:
                            now[0] = 102.0
                        return event
                    selector.select.side_effect = select
                    with patch.object(a.time, 'monotonic', side_effect=lambda: now[0]), \
                         patch.object(a.subprocess, 'Popen', return_value=process) as spawn, \
                         patch.object(a.selectors, 'DefaultSelector', return_value=selector), \
                         patch.object(a, '_stop_contained', return_value=-9) as stop:
                        raw = self.run_fixture(('kernel','cpu'), {'kernel':'pass','cpu':'pass'}, timeout=1,
                                               per_command_bytes=1024, total_bytes=16384, segment_bytes=segment)
                    spawn.assert_called_once()
                    stop.assert_called_once_with(process, None)
                    verdict = a.verify_local(raw)
                    self.assertEqual(verdict['outcomes'], [['kernel','TIMEOUT'],['cpu','NOT_ATTEMPTED']])
                    self.assertEqual(verdict['raw_bytes_sealed'], 1024 if observed else 0)
                    self.assertEqual(verdict['discarded_bytes_observed'], 7168 if observed else 0)
                    self.assertEqual(verdict['stop_reason'], 'UNCERTAIN_EXECUTION')

    def test_shared_projection_selector_and_token_independent_oracle(self):
        # Historical pure-helper reuse: independently compute expected HMACs
        # and require Local discovery to reject ambiguous selectors before
        # selecting a fixed command. Never invoke actual PVE/guest transport.
        import hashlib
        import hmac
        from pve_deepaudit.admin_readonly_projection import (
            plan_admin_routes, project_process_labels, project_ha_addons,
            project_pbs_relation, project_pbs_local,
        )
        from pve_deepaudit.admin_readonly_runtime import Operation
        from test_admin_readonly_runtime import AdminPBSRelationAcceptanceTests
        secret = b'x'*32
        def expected(domain, text):
            return hmac.new(secret, (domain+'\0'+text).encode(), hashlib.sha256).hexdigest()[:32]
        process = project_process_labels('daemon\n[kernel-worker]\n/private/path\n', secret=secret)
        self.assertEqual(process['status'], 'partial')
        self.assertEqual(process['labels'], [expected('admin-process-label', 'daemon'), expected('admin-process-label', '[kernel-worker]')])
        self.assertEqual(process['rejected'], 1)
        addons = project_ha_addons([{'slug':'example','version':'1.0','version_latest':'1.0','state':'started','update_available':False}], secret=secret)
        self.assertEqual(addons['addons'][0]['ref'], expected('admin-ha-addon', 'example'))
        kw = AdminPBSRelationAcceptanceTests().inputs()
        relation = project_pbs_relation(**kw)
        self.assertEqual(relation, {'status':'LOCAL_RELATION_CORROBORATED', 'links':[{'storage_ref':expected('pve-storage-id','fixture-storage'), 'datastore_ref':expected('admin-pbs-datastore','fixture-store')}]})
        pbs = project_pbs_local('4.0.20-1', None, None, kw['datastores'], None, None, None, None, None, secret=secret)
        self.assertEqual(pbs['datastores']['refs'], [expected('admin-pbs-datastore','fixture-store')])
        self.assertFalse(pbs['restore_verified'])
        self.assertFalse(pbs['remote_tls_acl_verified'])
        nodes = [{'node':'fixture','status':'online'}]
        resource = {'type':'lxc','vmid':101,'node':'fixture','status':'running','id':'lxc/101'}
        with patch.object(a.subprocess, 'Popen', side_effect=AssertionError('no transport')) as spawn:
            good = a.guest_route_candidate(nodes, [resource], 'fixture', '101', Operation.KERNEL)
            self.assertEqual(good, {'state':'CANDIDATE_ONLY','argv':('/usr/sbin/pct','exec','101','--','/usr/bin/uname','-srm')})
            for invalid in ('101;ls', '0101', 101, True):
                with self.subTest(selector=invalid), self.assertRaises(ValueError):
                    plan_admin_routes([{'type':'lxc','vmid':invalid,'status':'running'}])
            for bad in ([resource,resource], [{**resource,'id':'qemu/101'}]):
                with self.assertRaises(ValueError):
                    a.guest_route_candidate(nodes, bad, 'fixture', '101', Operation.KERNEL)
            spawn.assert_not_called()
