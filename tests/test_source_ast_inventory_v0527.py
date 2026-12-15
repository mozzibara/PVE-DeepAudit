"""Regression checks for nonexecuting full source AST inventory."""
from __future__ import annotations
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest


TOOL = Path(__file__).resolve().parents[1] / "tools" / "audit_source_inventory.py"
spec = importlib.util.spec_from_file_location("pve_source_inventory_tool", TOOL)
audit = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(audit)


class StaticInventoryTests(unittest.TestCase):
    def test_all_current_source_modules_have_function_and_branch_inventory(self):
        result = audit.inventory()
        self.assertEqual(result["totals"]["modules"], 101)
        self.assertEqual(len(result["modules"]), 101)
        self.assertTrue({"mvp02_admission.py", "mvp02_collector.py", "mvp02_execution.py", "mvp02_local_audit.py",
                         "mvp02_projection.py", "mvp02_scheduler.py"}
                        <= {x["module"] for x in result["modules"]})
        self.assertIn("local_audit.py", {x["module"] for x in result["modules"]})
        self.assertIn("admin_readonly_runtime.py", {x["module"] for x in result["modules"]})
        self.assertIn("admin_readonly_projection.py", {x["module"] for x in result["modules"]})
        self.assertIn("diagnostic_labels.py", {x["module"] for x in result["modules"]})
        self.assertIn("analysis_projected.py", {x["module"] for x in result["modules"]})
        self.assertIn("technical_reports.py", {x["module"] for x in result["modules"]})
        self.assertIn("policy_generation.py", {x["module"] for x in result["modules"]})
        self.assertGreater(result["totals"]["functions"], 71)
        self.assertGreater(result["totals"]["ast_decision_sites"], 100)
        self.assertEqual(
            sum(len(m["functions"]) for m in result["modules"]),
            result["totals"]["functions"])
        self.assertTrue(all("branch_sites_by_type" in item
                            and "review_locations" in item
                            for item in result["modules"]))

    def test_review_signals_do_not_label_explicit_zero_as_unknown(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "example.py"
            path.write_text(
                "def f(d):\n"
                "    valid_zero = 0\n"
                "    x = d.get('count', 0)\n"
                "    y = d.get('required') or 0\n"
                "    if bool(y):\n"
                "        return all([y])\n"
                "    return valid_zero\n", encoding="utf-8")
            result = audit.inventory(Path(directory))
            self.assertEqual(result["totals"]["modules"], 1)
            self.assertEqual(result["totals"]["functions"], 1)
            self.assertGreaterEqual(result["totals"]["ast_decision_sites"], 2)
            leads = result["modules"][0]["review_locations"]
            self.assertTrue(any(v["pattern"] == "dict.get-lossy-default"
                                for v in leads))
            self.assertTrue(any(v["pattern"] == "or-lossy-default"
                                for v in leads))
            self.assertFalse(any(v["line"] == 2 for v in leads))


if __name__ == "__main__":
    unittest.main()
