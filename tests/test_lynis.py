import tempfile
import unittest
from pathlib import Path

from pve_deepaudit.adapters import import_lynis_report
from pve_deepaudit.evidence import EvidenceStore


class LynisTests(unittest.TestCase):
    def test_import_lynis_without_execution(self):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d))
            source = Path(d) / "lynis-report.dat"
            source.write_text(
                "lynis_version=3.1.7\n"
                "hardening_index=76\n"
                "warning[]=SSH-7408|Weak SSH settings|Check sshd config|-|\n"
                "suggestion[]=AUTH-9230|Review account policy|-|-|\n"
            )
            findings, meta = import_lynis_report(f"host={source.resolve()}", store)
            self.assertEqual(len(findings), 2)
            self.assertEqual(meta["hardening_index"], 76)
            self.assertEqual(findings[0]["rule_id"], "LYNIS_WARNING_SSH-7408")
            self.assertEqual(findings[0]["severity"], "warning")
            self.assertEqual(findings[1]["severity"], "info")
            self.assertTrue(all(x["evidence_ids"] for x in findings))

    def test_invalid_format_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d))
            source = Path(d) / "malformed.dat"
            source.write_text("not a Lynis report")
            with self.assertRaises(ValueError):
                import_lynis_report(f"host={source.resolve()}", store)


if __name__ == "__main__":
    unittest.main()
