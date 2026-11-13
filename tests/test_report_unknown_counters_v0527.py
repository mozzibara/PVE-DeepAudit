"""Report presentation must distinguish unknown counts from observed zero."""
from __future__ import annotations
import unittest
from pve_deepaudit.reports import render_html, render_markdown


class CoverageCounterPresentationTests(unittest.TestCase):
    def report(self):
        return {
            "created_at": "2026-11-13T00:00:00+00:00",
            "summary": {"node": "pve", "guests": []},
            "findings": [],
            "coverage": {
                "missing-counter": {"status": "unknown"},
                "explicit-zero": {"status": "not-collected",
                                  "successful": 0, "attempted": 0},
                "invalid-bool": {"status": "unknown",
                                 "successful": True, "attempted": 1},
                "partial-observation": {"status": "partial",
                                        "successful": 1, "attempted": 2},
            },
            "metrics": {},
        }

    def test_markdown_missing_or_boolean_counts_do_not_render_zero(self):
        text = render_markdown(self.report())
        self.assertIn("| missing\\-counter | unknown | ? / ? |", text)
        self.assertIn("| explicit\\-zero | not\\-collected | 0 / 0 |", text)
        self.assertIn("| invalid\\-bool | unknown | ? / 1 |", text)
        self.assertIn("| partial\\-observation | partial | 1 / 2 |", text)

    def test_html_missing_or_boolean_counts_do_not_render_zero(self):
        text = render_html(self.report())
        self.assertIn("<td>missing-counter</td><td>unknown</td><td>?/?</td>", text)
        self.assertIn("<td>explicit-zero</td><td>not-collected</td><td>0/0</td>", text)
        self.assertIn("<td>invalid-bool</td><td>unknown</td><td>?/1</td>", text)
        self.assertIn("<td>partial-observation</td><td>partial</td><td>1/2</td>", text)


if __name__ == "__main__":
    unittest.main()
