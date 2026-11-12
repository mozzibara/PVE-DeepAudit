"""Independent SMART exit-code disagreement and adapter-name safety tests."""
import json
import tempfile
import unittest
from pathlib import Path

from pve_deepaudit.smart_state import smart_exit_bits
from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.health import smart_checks
from pve_deepaudit.adapters import import_findings
from pve_deepaudit.evidence import EvidenceStore


def record(key, data, *, rc):
    return {"id": key, "_stdout": json.dumps(data), "status": "error" if rc else "ok",
            "returncode": rc, "truncated": False}


class ConflictingSMARTStatusTests(unittest.TestCase):
    def test_fatal_process_exit_not_overridden_by_json_zero(self):
        raw = {"smartctl": {"exit_status": 0}, "smart_status": {"passed": True}}
        self.assertEqual(smart_exit_bits(raw, 2), 2)
        records = {
            "lsblk": record("l", {"blockdevices": [{"name": "sda", "type": "disk"}]}, rc=0),
            "smart-sda": record("s", raw, rc=2),
        }
        self.assertEqual(disk_metrics(records)[0]["smart_status"], "unavailable")
        self.assertIn("SMART_UNAVAILABLE",
                      {f["rule_id"] for f in smart_checks(records)})

    def test_nonfatal_process_bits_are_union_preserved(self):
        self.assertEqual(smart_exit_bits({"smartctl": {"exit_status": 0}}, 0x40), 0x40)
        self.assertEqual(smart_exit_bits({"smartctl": {"exit_status": 0x08}}, 0), 0x08)
        self.assertIsNone(smart_exit_bits({"smartctl": {"exit_status": True}}, 0))

class AdapterNameSafetyTests(unittest.TestCase):
    def test_bounded_ascii_adapter_label_only(self):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d) / "out")
            source = Path(d) / "findings.json"
            source.write_text('{"findings":[]}')
            for label in ("a" * 200, "가나다", "bad name"):
                with self.assertRaises(ValueError):
                    import_findings(label + "=" + str(source), store)
            self.assertEqual(store.manifest(), [])

if __name__ == "__main__":
    unittest.main()
