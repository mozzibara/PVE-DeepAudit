"""53 upstream audit inventory integrity and bounded implementation claims."""
import json
from collections import Counter
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "docs/UPSTREAM-53-REVALIDATION-V054.json"


class UpstreamV054AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(FILE.read_text(encoding="utf-8"))
        cls.entries = cls.report["items"]

    def test_53_distinct_references_and_root_tree_drift(self):
        self.assertEqual(self.report["counts"],
                         {"checked": 53, "unchanged": 50,
                          "changed": 3, "failures": 0})
        self.assertEqual(len(self.entries), 53)
        self.assertEqual([e["index"] for e in self.entries], list(range(1, 54)))
        self.assertEqual(len({e["repository"] for e in self.entries}), 53)
        changed = [e["index"] for e in self.entries if e["changed"]]
        self.assertEqual(changed, [41, 46, 52])
        for entry in self.entries:
            self.assertTrue(re.fullmatch(r"[a-f0-9]{40}", entry["previous_tree_sha"]))
            self.assertTrue(re.fullmatch(r"[a-f0-9]{40}", entry["observed_tree_sha"]))
            self.assertEqual(entry["changed"],
                             entry["previous_tree_sha"] != entry["observed_tree_sha"])

    def test_source_gap_classifications_are_not_labeled_fully_implemented(self):
        self.assertEqual(Counter(e["classification_at_v052"] for e in self.entries),
                         Counter({"P": 34, "D": 11, "E": 8}))
        for entry in self.entries:
            self.assertTrue(entry["remaining_gap_at_v052"])
            self.assertTrue(entry["priority"])
        self.assertEqual(self.report["runtime_acceptance"].split(":")[0], "PENDING")
        self.assertNotIn("full parity", self.report["findings"]["feature_state"].split(";")[0].lower())


if __name__ == "__main__":
    unittest.main()
