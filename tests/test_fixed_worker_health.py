"""Health must exercise the actual projected advisory contract."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ops.worker.fixed_suite import health_fixed


class FixedHealthTests(unittest.TestCase):
    def check_package(self, advise):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "pve_deepaudit"
            package.mkdir()
            (package / "__init__.py").write_text("", encoding="utf-8")
            (package / "__main__.py").write_text("print('0.5.43')\n", encoding="utf-8")
            (package / "analysis_projected.py").write_text(advise, encoding="utf-8")
            with patch.dict(os.environ, {"PYTHONPATH": tmp}):
                return health_fixed.main()

    def test_version_only_cannot_mask_broken_advisory(self):
        self.assertNotEqual(self.check_package("def advise(data): return None\n"), 0)

    def test_unknown_cannot_be_reported_as_no_findings(self):
        self.assertNotEqual(self.check_package(
            "def advise(data): return {'schema': 'pve-deepaudit-worker-advice-v1', "
            "'status': 'NO_ADDITIONAL_FINDINGS', 'advisory': True}\n"), 0)

    def test_valid_advisory(self):
        self.assertEqual(self.check_package(
            "def advise(data):\n"
            "    status = 'REVIEW_REQUIRED' if data['critical_observed'] or data['warning_observed'] else "
            "'UNKNOWN' if data['unknown_observed'] or data['truncated'] or not data['coverage_area_count'] else "
            "'NO_ADDITIONAL_FINDINGS'\n"
            "    return {'schema': 'pve-deepaudit-worker-advice-v1', 'status': status, 'advisory': True}\n"), 0)
