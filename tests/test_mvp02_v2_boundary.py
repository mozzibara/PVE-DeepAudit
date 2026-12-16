"""Historical API boundary checks; full repository imports required."""
import json
import unittest

from pve_deepaudit.admin_readonly_projection import decode_qga_completion
from pve_deepaudit.local_audit import qga_transport_state
from pve_deepaudit.technical_reports import _unit_name
from pve_deepaudit.mvp02_projection import qga_completion, unit_name


class HistoricalBoundaryTests(unittest.TestCase):
    def test_t01_missing_flags_remain_unknown_in_v2(self):
        raw = json.dumps({"exited": 1, "exitcode": 0, "out-data": "Linux synthetic"})
        self.assertEqual(qga_transport_state(raw.encode()), "UNKNOWN")
        self.assertEqual(decode_qga_completion(raw)["status"], "unknown")
        self.assertEqual(qga_completion(raw.encode(), encoding="pve-text"), ("SUCCESS", "Linux synthetic"))

    def test_t02_v2_sensitive_generic_label_remains_rejected(self):
        with self.assertRaises(ValueError):
            _unit_name("credential-agent.service")
        self.assertEqual(unit_name("credential-agent.service", kind="service"), "credential-agent.service")
