"""Static contract for the pinned top-10 source-code audit.

This verifies document integrity, not upstream behavior or proposed test passes.
No network, GitHub, host probing, Codex, or subprocess use occurs here.
"""
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "docs/UPSTREAM-TOP10-CODE-MODEL-TEST-AUDIT-V0510.json"
REPORT = ROOT / "docs/UPSTREAM-TOP10-CODE-MODEL-TEST-AUDIT-V0510.md"
TARGET_SHA = "950be2becc819dbd20fe5a6d3bf5fd4d75a741e7"
SHA = re.compile(r"[a-f0-9]{40}\Z")


class Top10DeepCodeAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audit = json.loads(AUDIT.read_text(encoding="utf-8"))
        cls.report = REPORT.read_text(encoding="utf-8")
        cls.entries = cls.audit["entries"]

    def test_pinned_ten_sources_and_current_target_commit(self):
        self.assertEqual(self.audit["total_selected"], 10)
        self.assertEqual(len(self.entries), 10)
        self.assertEqual(self.audit["target_baseline"], TARGET_SHA)
        self.assertEqual([x["rank"] for x in self.entries], list(range(1, 11)))
        self.assertEqual(len({x["repo"] for x in self.entries}), 10)
        self.assertEqual(len({x["n"] for x in self.entries}), 10)
        for row in self.entries:
            with self.subTest(source=row["repo"]):
                self.assertRegex(row["repo"], r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$")
                self.assertIsNotNone(SHA.fullmatch(row["ref"]))
                self.assertIn(f"https://github.com/{row['repo']}/tree/{row['ref']}",
                              self.report)

    def test_scores_reproducible_and_descending(self):
        totals = []
        for row in self.entries:
            s = row["score"]
            for k in ("behavior", "model", "tests", "impact", "transfer_risk"):
                self.assertIs(type(s[k]), int)
                self.assertTrue(1 <= s[k] <= 5)
            derived = (6 * s["behavior"] + 5 * s["model"] +
                       4 * s["tests"] + 4 * s["impact"] -
                       2 * s["transfer_risk"])
            self.assertEqual(derived, s["total"])
            totals.append(s["total"])
        self.assertEqual(totals, sorted(totals, reverse=True))

    def test_deep_coverage_per_source_model_tests_and_proposed_negatives(self):
        proposed = set()
        for row in self.entries:
            with self.subTest(source=row["repo"]):
                self.assertGreaterEqual(len(row["upstream"]), 3)
                self.assertGreaterEqual(len(row["local"]), 2)
                self.assertGreaterEqual(len(row["source_tests"]), 1)
                self.assertGreaterEqual(len(row["target_tests"]), 1)
                self.assertEqual(len(row["proposals"]), 4)
                for field in ("upstream", "local", "delta"):
                    self.assertGreater(len(row["model"][field]), 30)
                for key in ("scope", "adoption", "impact", "preference"):
                    self.assertTrue(row[key])
                for prop in row["proposals"]:
                    self.assertEqual(prop["status"], "proposed_not_executed")
                    self.assertTrue(prop["fixture"])
                    self.assertTrue(prop["assertion"])
                    self.assertNotIn(prop["id"], proposed)
                    proposed.add(prop["id"])
                    self.assertIn(chr(96) + prop["id"] + chr(96), self.report)
        self.assertEqual(len(proposed), 40)
        self.assertEqual(self.audit["proposed_regressions"], 40)

    def test_local_mappings_point_to_existing_checked_in_python_files(self):
        for row in self.entries:
            for field in ("local", "target_tests"):
                for item in row[field]:
                    with self.subTest(ref=item["path"]):
                        self.assertRegex(item["path"],
                                         r"^(?:src/pve_deepaudit|tests)/[a-zA-Z0-9_./-]+\.py$")
                        self.assertTrue((ROOT / item["path"]).is_file(),
                                        f"missing referenced target file: {item['path']}")
                        self.assertGreater(item["line"], 0)
            for field in ("upstream", "source_tests"):
                for item in row[field]:
                    with self.subTest(upstream=item["path"]):
                        self.assertNotIn("..", item["path"])
                        self.assertNotIn("\\", item["path"])
                        self.assertGreater(item["line"], 0)
                        self.assertIn(item["path"], self.report)

    def test_provenance_drift_is_explicit_and_not_falsely_resolved(self):
        pins = json.loads((ROOT / "docs/UPSTREAM-53-REVALIDATION-V054.json").read_text(
            encoding="utf-8"))
        original = {x["repository"]: x["observed_tree_sha"] for x in pins["items"]}
        for row in self.entries:
            if row["repo"] == "rcourtman/Pulse":
                self.assertNotEqual(row["ref"], original[row["repo"]])
                self.assertIn("Pulse", self.audit["source_baseline_caveat"])
            else:
                self.assertEqual(row["ref"], original[row["repo"]])

    def test_no_fake_runtime_or_upstream_test_claim_and_report_has_10_sections(self):
        self.assertEqual(self.audit["status"],
                         "analytical_audit_only_no_live_hardware_or_upstream_test_execution")
        self.assertIn("회귀 테스트 후보", self.report)
        self.assertIn("실행·통과 아님", self.report)
        self.assertEqual(
            sum(f"## {i}." in self.report for i in range(1, 11)), 10)
        self.assertGreaterEqual(
            sum(any("INTENTIONAL" in v for v in row["gaps"])
                for row in self.entries), 9)
        # A read-only implementation gap need not have a separate excluded
        # mutation feature; avoid inventing exclusions merely to pass CI.


if __name__ == "__main__":
    unittest.main()
