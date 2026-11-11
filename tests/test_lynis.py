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
                "finish=true\n"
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


class LynisSourceModelTests(unittest.TestCase):
    def import_lines(self, data):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d))
            source = Path(d) / "lynis-report.dat"
            source.write_text(data, encoding="utf-8")
            findings, meta = import_lynis_report(
                f"pve={source.resolve()}", store)
            return findings, meta, store.manifest()

    def test_named_lynis_and_none_checks_are_imported(self):
        findings, meta, manifest = self.import_lines(
            "lynis_version=3.1.7\n"
            "warning[]=LYNIS|Version of Lynis is old||-|\n"
            "warning[]=NONE|Invalid test file permissions|-|-|\n"
            "suggestion[]=SSH-7408|Tighten SSH policy|option|max|\n"
            "hardening_index=73\nfinish=true\n"
        )
        self.assertEqual(len(findings), 3)
        self.assertEqual(meta["complete"], True)
        self.assertEqual(meta["unrecognized_advisories"], 0)
        self.assertEqual(meta["hardening_index"], 73)
        self.assertEqual({f["rule_id"] for f in findings}, {
            "LYNIS_WARNING_LYNIS",
            "LYNIS_WARNING_NONE",
            "LYNIS_SUGGESTION_SSH-7408",
        })
        self.assertTrue(all(f["evidence_ids"] for f in findings))
        self.assertTrue(manifest)

    def test_missing_finish_is_unverified_not_passed(self):
        findings, meta, _ = self.import_lines(
            "lynis_version=3.1.7\n"
            "hardening_index=75\n"
            "warning[]=AUTH-9230|No password policy|-|-|\n"
        )
        self.assertFalse(meta["complete"])
        self.assertIn("LYNIS_REPORT_INCOMPLETE",
                      {f["rule_id"] for f in findings})
        self.assertTrue(all(f["evidence_ids"] for f in findings))

    def test_bad_rows_are_explicit_partial(self):
        findings, meta, _ = self.import_lines(
            "lynis_version=3.1.7\n"
            "warning[]=UNSUPPORTED|Unknown test|-|-|\n"
            "suggestion[]=SSH-7408|\n"
            "warning[]=AUTH-9230|Known issue|-|-|\nfinish=true\n"
        )
        self.assertEqual(meta["unrecognized_advisories"], 2)
        self.assertTrue(meta["complete"])
        self.assertEqual({f["rule_id"] for f in findings}, {
            "LYNIS_WARNING_AUTH-9230", "LYNIS_PARTIAL_PARSE",
        })
        self.assertEqual(
            next(f for f in findings
                 if f["rule_id"] == "LYNIS_PARTIAL_PARSE")["severity"],
            "unknown",
        )

    def test_repeated_valid_ids_remain_distinct_findings(self):
        findings, meta, _ = self.import_lines(
            "lynis_version=3.1.7\n"
            "suggestion[]=SSH-7408|Review root login|PermitRootLogin|-|\n"
            "suggestion[]=SSH-7408|Review ssh access|PasswordAuthentication|-|\n"
            "finish=true\n"
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual([f["rule_id"] for f in findings],
                         ["LYNIS_SUGGESTION_SSH-7408"] * 2)

    def test_incomplete_valid_metadata_only_has_unknown_finding(self):
        findings, meta, _ = self.import_lines(
            "lynis_version=3.1.7\nhardening_index=70\n"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "unknown")
        self.assertFalse(meta["complete"])



if __name__ == "__main__":
    unittest.main()
