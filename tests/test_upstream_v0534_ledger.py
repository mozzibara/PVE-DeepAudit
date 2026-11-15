"""Preserve P0/P1 upstream candidates across v0.5.34 scope assessment."""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "docs" / "audits"
LEGACY = ROOT / "docs" / "UPSTREAM-100-CANDIDATES-2026-11-12.json"


class UpstreamV0534LedgerTests(unittest.TestCase):
    def test_all_100_unique_and_source_paths_exist(self):
        current = json.loads((AUDIT / "UPSTREAM_100_V0534_REASSESSMENT_2026-11-14.json").read_text())
        rows = current["entries"]
        self.assertEqual(len(rows), 100)
        self.assertEqual(len(set(x["repository"] for x in rows)), 100)
        self.assertEqual(sorted(x["rank"] for x in rows), list(range(1, 101)))
        self.assertEqual(sum(current["counts"].values()), 100)
        self.assertTrue(all(not x["live_proven"] and not x["whole_upstream_parity_proven"] for x in rows))
        for item in rows:
            self.assertIn(item["implementation_status_v0534"], current["status_definitions"])
            self.assertTrue(item["current_code_path_exists"], item["repository"])
            for p in item["current_code_paths"] + item["current_test_paths"]:
                self.assertTrue((ROOT / p).is_file(), p)

    def test_retains_original_P0_and_P1_without_mutation(self):
        original = json.loads(LEGACY.read_text())["candidates"]
        current = json.loads((AUDIT / "AI_AUDIT_P0_P1_BACKLOG_V0534.json").read_text())
        self.assertEqual(len(current["retained_original_candidates"]), len(original))
        old = {r["id"]: r for r in original}
        for task in current["retained_original_candidates"]:
            self.assertIn(task["id"], old)
            for field, value in old[task["id"]].items():
                self.assertEqual(task[field], value, (task["id"], field))
        self.assertEqual(
            set(current["retained_original_p0_p1_ids"]),
            {r["id"] for r in original if r["priority"] in {"P0", "P1"}}
        )
        self.assertEqual(len(current["retained_original_p0_p1_ids"]), 19)

    def test_AI_and_service_candidates_are_nonmutating(self):
        current = json.loads((AUDIT / "AI_AUDIT_P0_P1_BACKLOG_V0534.json").read_text())
        new = current["new_candidates"]
        self.assertEqual(len(set(t["id"] for t in new)), len(new))
        self.assertTrue(all(t["priority"] in {"P0", "P1"} for t in new))
        accepted = {
            "proposal-not-yet-implemented", "partial-implemented-readonly-tools",
            "partial-implemented-advisory", "partial-implemented-minimal-export",
            "partial-implemented-adaptive-loop", "partial-implemented-tool-call-ledger",
            "partial-implemented-stdio-bridge",
        }
        self.assertTrue(all(t["implementation_status"] in accepted for t in new))
        state = {t["id"]: t["implementation_status"] for t in new}
        self.assertEqual(state["AI-P0-01"], "partial-implemented-adaptive-loop")
        self.assertEqual(state["AI-P0-02"], "partial-implemented-advisory")
        self.assertEqual(state["AI-P0-03"], "partial-implemented-minimal-export")
        self.assertEqual(state["AI-P0-04"], "partial-implemented-tool-call-ledger")
        self.assertEqual(state["AI-P1-02"], "partial-implemented-stdio-bridge")
        self.assertTrue(all(t["id"] not in current["retained_original_p0_p1_ids"] for t in new))


if __name__ == "__main__":
    unittest.main()
