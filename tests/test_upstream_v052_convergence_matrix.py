"""v0.5.2 upstream source-by-source convergence matrix invariants."""
import json
from pathlib import Path
import unittest


class ConvergenceMatrixTests(unittest.TestCase):
    def test_53_unique_rows_and_partial_compliance_profile(self):
        root = Path(__file__).resolve().parents[1] / "docs"
        doc = json.loads((root / "UPSTREAM-53-IMPLEMENTATION-LOOP-V052.json").read_text())
        old = json.loads((root / "UPSTREAM-53-ONE-TO-ONE-V051.json").read_text())
        self.assertEqual(doc["schema"], "pve-upstream-convergence-v052")
        self.assertEqual(len(doc["items"]), 53)
        self.assertEqual(doc["counts"], {"P": 34, "D": 11, "E": 8, "U": 0})
        self.assertEqual(sum(doc["counts"].values()), 53)
        self.assertEqual([x["repository"] for x in doc["items"]],
                         [x["repository"] for x in old["items"]])
        self.assertEqual(doc["items"][38]["current_classification"], "P")
        self.assertIn("compliance_profiles.py", " ".join(doc["items"][38]["implementation_files"]))
        self.assertEqual(doc["items"][52]["current_classification"], "P")
        self.assertEqual(doc["physical_pve8_pve9_acceptance"], "PENDING")
        for row in doc["items"]:
            self.assertEqual(len(row["root_tree_sha"]), 40)
            self.assertTrue(row["source_url"].startswith("https://github.com/"))
            self.assertTrue(row["remaining_gap"])
            self.assertIn(row["current_classification"], {"P", "D", "U", "E"})
            if row["reflected_v052"]:
                self.assertTrue(row["regression_tests"])
                for path in row["regression_tests"]:
                    self.assertTrue((root.parent / path).is_file(), path)


if __name__ == "__main__":
    unittest.main()
