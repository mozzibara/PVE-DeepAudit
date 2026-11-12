"""Integrity contract for 53-repository one-to-one source audit matrix."""
import json
from pathlib import Path
import unittest


class Upstream53MatrixTests(unittest.TestCase):
    def test_complete_unique_and_provenance_bounded(self):
        path = Path(__file__).resolve().parents[1] / "docs" / "UPSTREAM-53-ONE-TO-ONE-V051.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "pve-upstream-53-one-to-one-v051")
        rows = data["items"]
        self.assertEqual(len(rows), 53)
        self.assertEqual([x["index"] for x in rows], list(range(1,54)))
        self.assertEqual(len({x["repository"].lower() for x in rows}), 53)
        self.assertEqual(sum(data["counts"].values()), 53)
        self.assertEqual(set(data["counts"]), {"P", "D", "U", "E"})
        self.assertEqual(len(data["changed_upstream_root_trees"]), 4)
        self.assertEqual(data["recursive_inventory"]["checked_repositories"], 53)
        self.assertEqual(data["recursive_inventory"]["truncated_trees"], 0)
        self.assertEqual(data["recursive_inventory"]["total_files"],
                         sum(x["recursive_tree_file_count"] for x in rows))
        for row in rows:
            self.assertEqual(len(row["root_tree_sha_observed"]), 40)
            self.assertFalse(row["recursive_tree_truncated"])
            self.assertGreater(row["recursive_tree_file_count"], 0)
            self.assertGreaterEqual(row["recursive_tree_directory_count"], 0)
            self.assertTrue(row["reference_path"])
            self.assertTrue(row["reference_feature"])
            self.assertTrue(row["deepaudit_files"])
            self.assertTrue(row["gap"])
            self.assertIn(row["verdict_code"], data["counts"])
            self.assertEqual(row["root_tree_changed"],
                             row["root_tree_sha_observed"] != row["root_tree_sha_previous"])

if __name__ == "__main__":
    unittest.main()
