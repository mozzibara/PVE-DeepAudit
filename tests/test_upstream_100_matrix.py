"""Machine-checked consistency of the 100-reference comparison backlog.

This tests only catalog integrity and local source-path provenance. It does
not claim that upstream features or production PVE behavior were implemented.
"""
from __future__ import annotations

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def load(name: str) -> dict:
    return json.loads((DOCS / name).read_text(encoding="utf-8"))


class TestUpstream100Matrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pop = load("UPSTREAM-100-POPULARITY-2026-11-12.json")
        cls.matrix = load("UPSTREAM-100-FEATURE-COMPARISON-2026-11-12.json")
        cls.candidates = load("UPSTREAM-100-CANDIDATES-2026-11-12.json")
        cls.rows = cls.matrix["entries"]

    def test_exact_100_unique_and_all_catalogued(self) -> None:
        self.assertEqual(len(self.rows), 100)
        self.assertEqual(self.pop["counts"], {"previous": 53, "new": 47, "total": 100})
        self.assertEqual(
            {row["repository"].lower() for row in self.rows},
            {row["repository"].lower() for row in self.pop["repositories"]},
        )
        self.assertEqual(len({row["repository"].lower() for row in self.rows}), 100)
        self.assertEqual(
            sum(row["source_cohort"] == "new_47" for row in self.rows), 47
        )
        self.assertEqual(
            sum(row["source_cohort"] == "legacy_53" for row in self.rows), 53
        )

    def test_popularity_ranks_are_stable_and_descending(self) -> None:
        self.assertEqual([row["popularity_rank"] for row in self.rows],
                         list(range(1, 101)))
        self.assertEqual([row["repository"] for row in self.rows],
                         [row["repository"] for row in self.pop["repositories"]])
        self.assertEqual([row["stars_snapshot"] for row in self.rows],
                         [row["stars"] for row in self.pop["repositories"]])
        self.assertEqual(sorted((row["stars_snapshot"] for row in self.rows),
                                reverse=True),
                         [row["stars_snapshot"] for row in self.rows])

    def test_every_mapped_target_file_exists(self) -> None:
        for row in self.rows:
            with self.subTest(repo=row["repository"]):
                self.assertTrue(row["local_code_paths"])
                for name in row["local_code_paths"] + row["local_regression_paths"]:
                    path = (ROOT / name).resolve()
                    self.assertTrue(path.is_relative_to(ROOT))
                    self.assertTrue(path.is_file(), name)
                    self.assertTrue(name.startswith(("src/pve_deepaudit/", "tests/")))

    def test_evidence_and_uncertainty_limits(self) -> None:
        statuses = {"bounded_partial", "design_reference",
                    "excluded_by_policy", "deferred_not_applicable"}
        for row in self.rows:
            with self.subTest(repo=row["repository"]):
                self.assertIn(row["verdict"], statuses)
                self.assertFalse(row["live_proven"])
                self.assertFalse(row["full_upstream_parity_proven"])
                self.assertTrue(row["upstream_evidence"])
                self.assertTrue(row["remaining_gap"])
                self.assertTrue(row["candidate_ids"])
                self.assertTrue(row["repository_url"].startswith("https://github.com/"))
                self.assertEqual(row["priority_lane"],
                                 [next(x["lane"] for x in self.candidates["candidates"]
                                       if x["id"] == cid)
                                  for cid in row["candidate_ids"]])

    def test_27_candidate_scores_and_exclusion_policy(self) -> None:
        items = self.candidates["candidates"]
        self.assertEqual(len(items), 27)
        ids = {item["id"] for item in items}
        self.assertEqual(len(ids), 27)
        self.assertEqual(
            {cid for row in self.rows for cid in row["candidate_ids"]}, ids)
        for item in items:
            with self.subTest(candidate=item["id"]):
                self.assertEqual(item["score"],
                                 8 * item["importance"] + 8 * item["practicality"]
                                 + 4 * (6 - item["difficulty"]))
                self.assertTrue(1 <= item["importance"] <= 5)
                self.assertTrue(1 <= item["practicality"] <= 5)
                self.assertTrue(1 <= item["difficulty"] <= 5)
                self.assertEqual(item["priority"],
                                 "P0" if item["score"] >= 88 else
                                 "P1" if item["score"] >= 76 else
                                 "P2" if item["score"] >= 64 else "P3")
                self.assertIn(item["lane"], {"code", "live", "defer", "exclude"})
                if item["lane"] == "exclude":
                    self.assertNotIn(item["priority"], {"P0", "P1"})
        self.assertEqual(sum(x["lane"] == "code" for x in items), 16)
        self.assertEqual(sum(x["lane"] == "live" for x in items), 7)

    def test_official_pve_additions_and_traceability(self) -> None:
        official = [row for row in self.rows if
                    row["source_cohort"] == "new_47"
                    and row["domain"] == "official_pve"]
        self.assertEqual(len(official), 10)
        for row in official:
            with self.subTest(repo=row["repository"]):
                self.assertTrue(row["repository"].startswith("proxmox/"))
                self.assertIn(row["upstream_evidence"]["verification_level"],
                              {"new-official-recursive-tree-and-selected-source-file"})
                self.assertTrue(row["upstream_evidence"]["reference_path"])
        docs = (DOCS / "UPSTREAM-100-FEATURE-PRIORITY-2026-11-12.md").read_text(
            encoding="utf-8")
        self.assertIn("100개 저장소 전수 비교", docs)
        self.assertIn("함수·데이터모델·단위테스트 전수 대조는 별도 감사 대상", docs)
        for item in self.candidates["candidates"]:
            self.assertIn(item["id"], docs)


if __name__ == "__main__":
    unittest.main()
