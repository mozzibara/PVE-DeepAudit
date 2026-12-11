"""Independent offline read-set and publication-boundary regression fixtures."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit import local_audit as a
import test_local_audit as fixtures


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux fd contract')
class DirectReadsetTests(unittest.TestCase):
    run_fixture = fixtures.LocalAuditTests.run_fixture
    guest_fixture = fixtures.LocalAuditTests.guest_fixture

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.output = self.base / 'out'
        self.output.mkdir(mode=0o700)

    def drift(self, raw, original_verdict):
        manifest = raw / 'manifest.json'
        doc = json.loads(manifest.read_bytes())
        doc['started_unix_ns'] += 1
        manifest.write_text(json.dumps(doc))
        self.assertEqual(a.verify_local(raw), original_verdict)

    def test_direct_host_analysis_rejects_same_verdict_drift(self):
        raw = self.run_fixture(('cpu',), {'cpu': 'print(\'{"lscpu": []}\')'})
        before = a.verify_local(raw)
        original = a._verified_stdout
        def read(*args, **kwargs):
            data = original(*args, **kwargs)
            self.drift(raw, before)
            return data
        with patch.object(a, '_verified_stdout', side_effect=read), self.assertRaises(a.LocalAuditError):
            a.analyze_local(raw)

    def test_direct_guest_analysis_rejects_same_verdict_drift(self):
        _, raw, _ = self.guest_fixture()
        before = a.verify_local(raw)
        original = a._guest_fresh
        injected = False
        def fresh(*args, **kwargs):
            nonlocal injected
            value = original(*args, **kwargs)
            if not injected:
                injected = True
                self.drift(raw, before)
            return value
        with patch.object(a, '_guest_fresh', side_effect=fresh), self.assertRaises(a.LocalAuditError):
            a.analyze_guest_local(raw, verdict=before)

    def test_direct_combined_analysis_rejects_drift_after_individual_analysis(self):
        host, guest, _ = self.guest_fixture()
        before = a.verify_local(guest)
        original = a._host_technical
        def detail(*args, **kwargs):
            value = original(*args, **kwargs)
            self.drift(guest, before)
            return value
        with patch.object(a, '_host_technical', side_effect=detail), self.assertRaises(a.LocalAuditError):
            a.analyze_local_combined(host, guest)

    def test_direct_comparison_rejects_drift_between_inputs(self):
        previous, current = self.run_fixture(), self.run_fixture()
        before = a.verify_local(previous)
        original = a.analyze_local
        def analyze(path):
            report = original(path)
            if Path(path) == current:
                self.drift(previous, before)
            return report
        with patch.object(a, 'analyze_local', side_effect=analyze), self.assertRaises(a.LocalAuditError):
            a.compare_local_runs(previous, current)

    def test_stable_direct_analyses_and_comparison(self):
        host, guest, _ = self.guest_fixture()
        self.assertTrue(a.analyze_local(host)['integrity_verified'])
        self.assertTrue(a.analyze_guest_local(guest)['integrity_verified'])
        self.assertTrue(a.analyze_local_combined(host, guest)['origin_cross_run_verified'])
        result = a.compare_local_runs(host, host)
        self.assertFalse(result['identity_verified'])
        self.assertFalse(result['full_inventory_verified'])
