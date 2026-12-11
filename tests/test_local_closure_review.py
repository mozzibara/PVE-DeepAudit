"""Independent STEP02 closure checks; only private synthetic fixture data."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from pve_deepaudit import local_audit as a
import test_local_audit as fixtures


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd contract')
class LocalClosureReview(unittest.TestCase):
    run_fixture = fixtures.LocalAuditTests.run_fixture
    guest_fixture = fixtures.LocalAuditTests.guest_fixture

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.output = self.base / 'out'
        self.output.mkdir(mode=0o700)

    def change(self, path, **fields):
        doc = json.loads(path.read_bytes())
        doc.update(fields)
        path.write_text(json.dumps(doc))

    def test_cpu_counter_regression_above_initial_rejected(self):
        # Initial 100, then 150, then 149: subtraction from initial alone is insufficient.
        with patch.object(a._CgroupBoundary, 'cpu_used', side_effect=[100, 150, 149]):
            boundary = a._CgroupBoundary(-1)
            self.assertEqual(boundary.usage(), 50)
            with self.assertRaises(a.LocalAuditError):
                boundary.usage()

    def test_containment_json_types_are_exact(self):
        token = a._BOUNDARY.set(SimpleNamespace(exhausted=lambda: True, usage=lambda: a.CPU_BUDGET_USEC))
        try:
            raw = self.run_fixture(execution_mode='LOCAL_HOST', segment_bytes=4096,
                                   per_command_bytes=8192, total_bytes=8192)
        finally:
            a._BOUNDARY.reset(token)
        self.assertTrue(a.verify_local(raw)['integrity_verified'])
        manifest = raw / 'manifest.json'
        for fields in ({'guest_execution_contained': 0}, {'cpu_budget_usec': float(a.CPU_BUDGET_USEC)}):
            with self.subTest(fields=fields):
                self.change(manifest, containment={**a.CONTAINMENT, **fields})
                with self.assertRaises(a.LocalAuditError):
                    a.verify_local(raw)

    def test_nonpositive_start_time_rejected(self):
        raw = self.run_fixture()
        self.change(raw / 'kernel.start.json', started_unix_ns=0)
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)

    def test_next_budget_accounts_for_prior_elapsed(self):
        raw = self.run_fixture(('kernel', 'cpu'), {'kernel': 'print("first")', 'cpu': 'print("second")'},
                               segment_bytes=4096, per_command_bytes=8192, total_bytes=16384)
        self.assertTrue(a.verify_local(raw)['complete'])
        self.change(raw / 'kernel.start.json', remaining_ns_observed=10_000_000_000)
        self.change(raw / 'kernel.result.json', elapsed_ns=2_000_000_000)
        self.change(raw / 'cpu.start.json', remaining_ns_observed=9_000_000_000)
        # Both offered 4s values are individually valid, but only <=8s remains.
        with self.assertRaises(a.LocalAuditError):
            a.verify_local(raw)
        self.change(raw / 'cpu.start.json', remaining_ns_observed=7_000_000_000)
        self.assertTrue(a.verify_local(raw)['complete'])

    def test_combined_index_rejects_numeric_false(self):
        host, guest, _ = self.guest_fixture()
        bundle = a.write_local_combined_safe(host, guest, self.output)
        index = bundle / 'safe-index.json'
        original = index.read_bytes()
        for key in ('raw_included', 'full_inventory_verified'):
            with self.subTest(key=key):
                index.write_bytes(original)
                self.change(index, **{key: 0})
                with self.assertRaises(a.LocalAuditError):
                    a.verify_local_combined_safe(bundle)
        index.write_bytes(original)
        a.verify_local_combined_safe(bundle)

    def test_safe_host_inventory_enforces_same_guest_selector_domain(self):
        for vmid in (99, 1000000000, 100, 999999999):
            with self.subTest(vmid=vmid):
                payload = [{'vmid': vmid, 'type': 'qemu', 'status': 'running', 'node': 'fixture'}]
                raw = self.run_fixture(('pve-guests',), {'pve-guests': 'print(' + repr(json.dumps(payload)) + ')' })
                if 100 <= vmid <= 999999999:
                    bundle = a.write_local_safe_bundle(raw, self.output)
                    self.assertEqual(len(a.verify_local_safe_bundle(bundle)['guest_inventory']['rows']), 1)
                else:
                    with self.assertRaises(a.LocalAuditError):
                        a.write_local_safe_bundle(raw, self.output)
                self.assertTrue(a.verify_local(raw)['integrity_verified'])

    def test_origin_verification_rejects_same_verdict_manifest_change(self):
        host, guest, _ = self.guest_fixture()
        original = a._guest_source_plan
        before = a.verify_local(host)
        def changed(*args, **kwargs):
            plan = original(*args, **kwargs)
            manifest = host / 'manifest.json'
            self.change(manifest, started_unix_ns=json.loads(manifest.read_bytes())['started_unix_ns'] + 1)
            self.assertEqual(a.verify_local(host), before)
            return plan
        with patch.object(a, '_guest_source_plan', side_effect=changed), self.assertRaises(a.LocalAuditError):
            a.verify_guest_origin(guest, host)

    def test_partition_oversized_page_retains_independent_rows(self):
        from pve_deepaudit.guest_readonly_collector import MAX_OUTPUT
        values = {page: ('', 'observed') for page in a.DEB_PAGES}
        values[a.DEB_PAGES[0]] = ('x' * (MAX_OUTPUT + 1), 'observed')
        name = a.DEB_GROUPS[1][0] + 'fixture'
        values[a.DEB_PAGES[1]] = (name + '\t1\tamd64\tii \t\n', 'observed')
        report, coverage = a._merge_deb_partitions(values)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual([row['name'] for row in report['packages']], [name])
        self.assertFalse(coverage['all_selectors_observed'])
        self.assertFalse(coverage['snapshot_complete'])
