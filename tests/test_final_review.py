"""Final negative tests for external reports and portable markup."""
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.history import compare_files
from pve_deepaudit.reports import render_markdown
from pve_deepaudit.verify import verify_run


class InputValidationTests(unittest.TestCase):
    def test_compare_rejects_invalid_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "report.json"
            p.write_text(json.dumps({
                "schema_version": "1", "findings": [], "coverage": None,
            }))
            with self.assertRaises(ValueError):
                compare_files(p, p)

    def test_verify_rejects_bad_report_schema(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / "evidence").mkdir()
            (folder / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "coverage": None, "findings": [],
            }))
            with self.assertRaises(ValueError):
                verify_run(folder)

    def test_verify_rejects_non_list_refs(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / "evidence").mkdir()
            (folder / "report.json").write_text(json.dumps({
                "evidence_manifest": [],
                "findings": [],
                "coverage": {"security": {"evidence_ids": "1234"}},
                "topology": {"evidence_ids": "9999"},
            }))
            result = verify_run(folder)
            self.assertFalse(result["ok"])
            self.assertGreaterEqual(len(result["problems"]), 2)


class MarkupTests(unittest.TestCase):
    def test_markdown_escapes_external_html_and_links(self):
        value = {
            "created_at": "2026-11-11", "summary": {"node": "pve", "guests": []},
            "findings": [{
                "severity": "warning",
                "title": "<img src=x onerror=alert(1)> [external](javascript:alert(1))",
                "detail": "**embedded** link", "evidence_ids": []
            }],
            "coverage": {},
        }
        output = render_markdown(value)
        self.assertNotIn("<img", output)
        self.assertIn("&lt;img", output)
        self.assertNotIn("[external](", output)
        self.assertNotIn("**embedded**", output)


if __name__ == "__main__":
    unittest.main()
