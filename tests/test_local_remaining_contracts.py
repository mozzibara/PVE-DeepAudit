"""Independent offline boundary cases, no PVE calls or real cgroup changes."""
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from pve_deepaudit import local_audit as a


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd contract')
class LocalRemainingContracts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.raw_base = self.base / 'raw'
        self.output = self.base / 'output'
        self.raw_base.mkdir(mode=0o700)
        self.output.mkdir(mode=0o700)

    def run_fixture(self, ops=('kernel',), **kw):
        return a._run(self.raw_base, ops, lambda op: (sys.executable, '-I', '-B', '-c', 'print("fixture")'),
                      timeout=4, whole_timeout=20, per_command_bytes=8192,
                      total_bytes=16384, reserve=0, segment_bytes=4096, **kw)

    def rewrite(self, path, **changes):
        doc = json.loads(path.read_text())
        doc.update(changes)
        path.write_text(json.dumps(doc))

    def test_containment_attach_permission_failure_is_global(self):
        boundary = Mock()
        boundary.exhausted.return_value = False
        boundary.usage.return_value = 0
        boundary.populated.return_value = False
        boundary.spawn_kwargs.side_effect = PermissionError(errno.EACCES, 'fixture attach denied')
        token = a._BOUNDARY.set(boundary)
        try:
            with patch.object(a.subprocess, 'Popen') as spawn, self.assertRaises(PermissionError):
                self.run_fixture(('kernel', 'cpu'), execution_mode='LOCAL_HOST')
            spawn.assert_not_called()
            self.assertEqual(boundary.spawn_kwargs.call_count, 1)
        finally:
            a._BOUNDARY.reset(token)
        raw, = self.raw_base.iterdir()
        self.assertFalse(a.verify_local(raw)['complete'])
        self.assertEqual(a.verify_local(raw)['outcomes'], [['kernel', 'INTERRUPTED_UNSEALED'], ['cpu', 'NOT_ATTEMPTED']])

    def test_guest_saved_start_required_and_partial_distinguished(self):
        raw = self.run_fixture()
        fd = a._private_dir(raw)
        try:
            self.assertEqual(a._guest_saved(fd, 'kernel', 4096), ('SUCCESS', b'fixture\n'))
            (raw / 'kernel.start.json').unlink()
            self.assertEqual(a._guest_saved(fd, 'kernel', 4096), ('INTERRUPTED_UNSEALED', None))
        finally:
            os.close(fd)
        raw = self.run_fixture()
        fd = a._private_dir(raw)
        try:
            (raw / 'kernel.result.json').unlink()
            self.assertEqual(a._guest_saved(fd, 'kernel', 4096), ('INTERRUPTED_UNSEALED', None))
            self.assertEqual(a._guest_saved(fd, 'cpu', 4096), ('NOT_ATTEMPTED', None))
        finally:
            os.close(fd)

    def test_guest_saved_false_success_rejected(self):
        raw = self.run_fixture()
        self.rewrite(raw / 'kernel.result.json', returncode=7)
        fd = a._private_dir(raw)
        try:
            with self.assertRaises(a.LocalAuditError):
                a._guest_saved(fd, 'kernel', 4096)
        finally:
            os.close(fd)

    def test_dynamic_remaining_time_cannot_increase(self):
        raw = self.run_fixture(('kernel', 'cpu'))
        self.rewrite(raw / 'kernel.start.json', remaining_ns_observed=10_000_000_000)
        self.rewrite(raw / 'cpu.start.json', remaining_ns_observed=19_000_000_000)
        # Both allocations independently satisfy min(4s, remaining/share).
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)

    def test_safe_sequence_no_success_after_global_stop(self):
        doc = {'schema': 'pve-deepaudit-local-safe-coverage-v1', 'run_ref': 'a'*32,
               'scope': 'coverage-and-minimized-guest-inventory', 'raw_included': False,
               'planned_commands_succeeded': False, 'full_inventory_verified': False,
               'operations': [{'operation': 'kernel', 'state': 'TIMEOUT'}, {'operation': 'cpu', 'state': 'SUCCESS'}],
               'guest_inventory': {'state': 'NOT_ATTEMPTED', 'rows': []}}
        for state in ('TIMEOUT', 'NOT_ATTEMPTED', 'RESOURCE_LIMIT'):
            doc['operations'][0]['state'] = state
            with self.subTest(state=state), self.assertRaises(a.LocalAuditError):
                a._validate_safe_coverage(doc)
        doc['operations'][0]['state'] = 'COMMAND_FAILED'
        a._validate_safe_coverage(doc)

    def test_safe_unknown_cannot_claim_observed_probe(self):
        row = {'guest_ref': 'a'*32, 'type': 'lxc', 'state': 'UNKNOWN', 'platform_observed': False,
               'packages_observed': None, 'services_observed': None, 'bounded_stage_complete': False,
               'probe_states': dict.fromkeys(a.GUEST_PROBES, 'UNKNOWN')}
        doc = {'schema': a.GUEST_SAFE_SCHEMA, 'run_ref': 'b'*32, 'raw_included': False,
               'full_inventory_verified': False, 'fresh_inventory_matched': True,
               'bounded_stage_complete': False, 'guests': [row]}
        a._validate_guest_safe(doc)
        row['probe_states']['kernel'] = 'OBSERVED'
        with self.assertRaises(a.LocalAuditError):
            a._validate_guest_safe(doc)

    def test_private_comparison_exact_recomputation(self):
        first, second = self.run_fixture(), self.run_fixture()
        report = a.write_local_comparison(first, second, self.output)
        self.assertEqual(a.verify_local_comparison(report, first, second),
                         {'projection_verified': True, 'identity_verified': False, 'full_inventory_verified': False})
        self.rewrite(report / 'comparison.json', identity_verified=True)
        with self.assertRaises(a.LocalAuditError):
            a.verify_local_comparison(report, first, second)

    def test_fixed_host_command_digest_opt_in(self):
        # Only the argv proof is modeled. Never execute the fixed host command.
        raw = self.run_fixture(execution_mode='LOCAL_HOST')
        self.rewrite(raw / 'manifest.json', host_argv_contract='fixed-canonical-v1')
        self.rewrite(raw / 'kernel.result.json', argv_sha256=a._argv_digest((*a.RESOURCE_WRAPPER, *a.REGISTRY['kernel'])))
        self.assertTrue(a.verify_local(raw)['host_argv_contract_verified'])
        self.rewrite(raw / 'kernel.result.json', argv_sha256='0'*64)
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)

    def test_fixed_host_resolver_rejects_unregistered_vector_before_spawn(self):
        with patch.object(a.subprocess, 'Popen') as spawn, self.assertRaises(a.LocalAuditError):
            self.run_fixture(execution_mode='LOCAL_HOST', host_argv_contract=True)
        spawn.assert_not_called()

    def test_host_vectors_preserve_reviewed_ip_alias_not_other_commands(self):
        raw = self.run_fixture(('interfaces',), execution_mode='LOCAL_HOST')
        self.rewrite(raw / 'manifest.json', host_argv_contract='fixed-canonical-v1')
        # Independent literal fixed vector, not a self-referential helper.
        prefix = ('/usr/bin/prlimit', '--as=1073741824:1073741824', '--nofile=256:256',
                  '--core=0:0', '--cpu=300:300', '--')
        for exe in ('/usr/sbin/ip', '/usr/bin/ip'):
            self.rewrite(raw / 'interfaces.result.json', argv_sha256=a._argv_digest((*prefix, exe, '-j', 'address', 'show')))
            self.assertTrue(a.verify_local(raw)['host_argv_contract_verified'])
        self.rewrite(raw / 'interfaces.result.json', argv_sha256=a._argv_digest((*prefix, '/tmp/ip', '-j', 'address', 'show')))
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)

    def test_closure_refuses_changed_read_set_before_publish(self):
        runs = []
        token = a._SESSION_RUNS.set(runs)
        try:
            raw = self.run_fixture(execution_mode='LOCAL_HOST')
            identity = runs[0][1]
            original = a._session_closure_document
            def change(fd):
                result = original(fd)
                (raw / 'kernel.stdout.part-0000.bin').write_bytes(b'altered\n')
                return result
            with patch.object(a, '_session_closure_document', side_effect=change), self.assertRaises(a.LocalAuditError):
                a._seal_session_run(raw, identity)
            self.assertFalse((raw / 'session-closure.json').exists())
        finally:
            a._SESSION_RUNS.reset(token)

    def test_pending_second_session_run_blocks_comparison(self):
        runs = []
        token = a._SESSION_RUNS.set(runs)
        try:
            first = self.run_fixture(execution_mode='LOCAL_HOST')
            second = self.run_fixture(execution_mode='LOCAL_HOST')
            a._seal_session_run(*runs[0])
            with self.assertRaises(a.LocalAuditError):
                a.compare_local_runs(first, second)
        finally:
            a._SESSION_RUNS.reset(token)
        self.assertTrue(a.verify_local(first)['integrity_verified'])
        self.assertFalse(a.verify_local(second)['integrity_verified'])
        self.assertEqual(a.verify_local(second)['session_cleanup'], 'UNCONFIRMED')

    def test_legacy_stream_verification_at_point_of_consumption(self):
        raw = a._run(self.raw_base, ('cpu',), lambda op: (sys.executable, '-I', '-B', '-c', 'print("fixture")'),
                     timeout=4, whole_timeout=20, per_command_bytes=8192, total_bytes=16384, reserve=0)
        verdict = a.verify_local(raw)
        fd = a._private_dir(raw)
        try:
            info = verdict['sealed_evidence']['cpu']['stdout']
            self.assertEqual(a._verified_stdout(fd, 'cpu', info, verdict), b'fixture\n')
            (raw / 'cpu.stdout.bin').write_bytes(b'altered\n')
            with self.assertRaises(a.LocalAuditError):
                a._verified_stdout(fd, 'cpu', info, verdict)
        finally:
            os.close(fd)

    def test_attach_descriptor_close_failure_is_not_launch_denial(self):
        boundary, proc = Mock(), Mock()
        boundary.exhausted.return_value = False
        boundary.usage.return_value = 0
        boundary.populated.return_value = False
        handle = os.open('/dev/null', os.O_RDONLY)
        boundary.spawn_kwargs.return_value = handle
        close = os.close
        def close_with_fault(fd):
            close(fd)
            if fd == handle:
                raise OSError(errno.EIO, 'fixture attach descriptor close failure')
        token = a._BOUNDARY.set(boundary)
        try:
            with patch.object(a.subprocess, 'Popen', return_value=proc) as spawn, \
                    patch.object(a.os, 'close', side_effect=close_with_fault), \
                    patch.object(a, '_stop_contained') as stop, self.assertRaises(OSError):
                self.run_fixture(('kernel', 'cpu'), execution_mode='LOCAL_HOST')
            self.assertEqual(spawn.call_count, 1)
            stop.assert_called_once_with(proc, boundary)
            proc.stdout.close.assert_called_once()
            proc.stderr.close.assert_called_once()
        finally:
            a._BOUNDARY.reset(token)
        raw, = self.raw_base.iterdir()
        self.assertEqual(a.verify_local(raw)['outcomes'], [['kernel', 'INTERRUPTED_UNSEALED'], ['cpu', 'NOT_ATTEMPTED']])

    def test_known_command_launch_denial_allows_independent_probe(self):
        real_spawn = a.subprocess.Popen
        calls = []
        def spawn(*args, **kwargs):
            calls.append(args[0])
            if len(calls) == 1:
                raise PermissionError(errno.EACCES, 'fixture executable denied')
            return real_spawn(*args, **kwargs)
        with patch.object(a.subprocess, 'Popen', side_effect=spawn):
            raw = self.run_fixture(('kernel', 'cpu'))
        self.assertEqual(a.verify_local(raw)['outcomes'], [['kernel', 'ACCESS_UNAVAILABLE'], ['cpu', 'SUCCESS']])
        self.assertEqual(len(calls), 2)
