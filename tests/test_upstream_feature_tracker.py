"""Proof that all 34 previously partial references have actionable, finite feature rows."""
from collections import Counter
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from pve_deepaudit.cli import main
from pve_deepaudit.feature_gaps import (
    OPEN, load_feature_registry, select_features, summarize_features,
    validate_feature_registry, format_feature_gaps,
)

ROOT = Path(__file__).resolve().parents[1]


class UpstreamFeatureTrackerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = load_feature_registry()
        cls.previous = json.loads(
            (ROOT / "docs/UPSTREAM-53-IMPLEMENTATION-LOOP-V052.json").read_text(
                encoding="utf-8"))
        cls.revalidated = json.loads(
            (ROOT / "docs/UPSTREAM-53-REVALIDATION-V054.json").read_text(
                encoding="utf-8"))

    def test_exactly_34_prior_partials_with_stable_source_pins(self):
        self.assertEqual(validate_feature_registry(self.registry), [])
        expected = {x["index"]: x for x in self.previous["items"]
                    if x["current_classification"] == "P"}
        actual = {x["source_index"]: x for x in self.registry["references"]}
        self.assertEqual(len(actual), 34)
        self.assertEqual(set(actual), set(expected))
        pins = {x["index"]: x for x in self.revalidated["items"]}
        for idx, row in actual.items():
            with self.subTest(reference=idx):
                self.assertEqual(row["repository"], expected[idx]["repository"])
                self.assertEqual(row["upstream_reference"], expected[idx]["source_url"])
                self.assertEqual(row["prior_audit_gap_unmodified"],
                                 expected[idx]["remaining_gap"])
                self.assertEqual(row["pinned_upstream_tree_sha"],
                                 pins[idx]["observed_tree_sha"])
                self.assertEqual(row["upstream_tree_changed_since_prior_audit"],
                                 pins[idx]["changed"])

    def test_141_unique_features_with_open_and_exclusion_separate(self):
        all_rows = select_features(self.registry)
        self.assertEqual(len(all_rows), 141)
        self.assertEqual(len({f["id"] for f in all_rows}), 141)
        summary = summarize_features(all_rows)
        self.assertEqual(summary["reference_count"], 34)
        self.assertEqual(summary["open_count"], 70)
        self.assertEqual(summary["by_status"], {
            "implemented_bounded": 37, "partial": 21, "missing": 36,
            "blocked_external": 13, "excluded_policy": 34,
        })
        self.assertTrue(all(row["status"] in OPEN
                            for row in select_features(self.registry, open_only=True)))
        self.assertEqual(len(select_features(self.registry, open_only=True)), 70)
        self.assertEqual(len(select_features(self.registry,
                            status="excluded_policy")), 34)

    def test_code_and_regression_evidence_paths_exist(self):
        for reference in self.registry["references"]:
            for feature in reference["features"]:
                with self.subTest(feature=feature["id"]):
                    for path in feature["code_paths"] + feature["test_paths"]:
                        self.assertTrue((ROOT / path).is_file(), path)
                    if feature["status"] in ("missing", "blocked_external",
                                             "excluded_policy"):
                        self.assertFalse(feature["code_paths"])
                        self.assertFalse(feature["test_paths"])

    def test_drift_and_real_host_blockers_stay_open(self):
        changed = {x["source_index"] for x in self.registry["references"]
                   if x["upstream_tree_changed_since_prior_audit"]}
        self.assertEqual(changed, {46, 52})
        blockers = select_features(self.registry, status="blocked_external")
        self.assertEqual(len(blockers), 13)
        self.assertTrue(all(b["requires_real_host"] for b in blockers))
        self.assertTrue(any("USB" in b["title"] for b in blockers))
        self.assertTrue(any("PVE 8/9" in b["title"] for b in blockers))
        self.assertTrue(any("restore" in b["id"] or "restor" in b["title"].lower()
                            for b in blockers))

    def test_validation_rejects_dishonest_completion_or_stale_counts(self):
        sample = deepcopy(self.registry)
        f = sample["references"][0]["features"][0]
        f["status"] = "complete"
        self.assertTrue(validate_feature_registry(sample))
        sample = deepcopy(self.registry)
        f = sample["references"][0]["features"][0]
        f["code_paths"] = []
        self.assertTrue(any("requires code" in x
                            for x in validate_feature_registry(sample)))
        sample = deepcopy(self.registry)
        sample["references"][0]["features"][0]["id"] = (
            sample["references"][1]["features"][0]["id"])
        self.assertTrue(any("duplicate or invalid" in x
                            for x in validate_feature_registry(sample)))
        sample = deepcopy(self.registry)
        sample["status_counts"]["missing"] = 0
        self.assertIn("status count mismatch", validate_feature_registry(sample))

    def test_cli_filtered_json_markdown_and_no_host_actions(self):
        with patch("pve_deepaudit.cli.Collector.scan",
                   side_effect=AssertionError("must never scan host")), redirect_stdout(
                       StringIO()) as output:
            code = main(["feature-gaps", "--repo", "rcourtman/Pulse",
                         "--open-only", "--format", "json"])
        self.assertEqual(code, 0)
        document = json.loads(output.getvalue())
        self.assertEqual(document["summary"]["reference_count"], 1)
        self.assertEqual(document["summary"]["feature_count"], 2)
        self.assertTrue(all(item["repository"] == "rcourtman/Pulse"
                            for item in document["features"]))
        self.assertTrue(all(item["status"] in OPEN
                            for item in document["features"]))
        with redirect_stdout(StringIO()) as md:
            self.assertEqual(main(["feature-gaps", "--priority", "P0",
                                   "--open-only", "--format", "markdown"]), 0)
        self.assertIn("| ID | Upstream | Status |", md.getvalue())
        self.assertIn("P0", md.getvalue())
        self.assertIn("PVE DeepAudit upstream feature gaps", md.getvalue())

    def test_source_matrix_does_not_assert_full_parity(self):
        self.assertIn("not all upstream source files",
                      self.registry["evidence_limit"])
        self.assertIn("read-only", self.registry["intended_project_scope"])
        rows = select_features(self.registry, repository="No-Such-Project")
        self.assertEqual(rows, [])
        self.assertEqual(summarize_features(rows)["open_count"], 0)
        text = format_feature_gaps(self.registry, rows, output_format="text")
        self.assertIn("0 features", text)


if __name__ == "__main__":
    unittest.main()
