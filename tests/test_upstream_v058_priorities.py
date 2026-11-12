"""Seventy-feature score integrity and read-only CLI ranking regression."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import unittest
from unittest.mock import patch

from pve_deepaudit.cli import main
from pve_deepaudit.feature_gaps import load_feature_registry
from pve_deepaudit.feature_priority import (
    load_priorities, select_priorities, validate_priorities, render_priorities
)


class FeaturePriorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pri = load_priorities()
        cls.reg = load_feature_registry()

    def test_seventy_explicit_scores_and_thirteen_external(self):
        self.assertEqual(validate_priorities(self.pri, self.reg), [])
        self.assertEqual(self.pri["snapshot_count"], 70)
        self.assertEqual(self.pri["status_count"],
                         {"partial": 20, "missing": 37, "blocked_external": 13})
        self.assertEqual(len({x["id"] for x in self.pri["items"]}), 70)
        self.assertEqual(len(select_priorities(self.pri, lane="buildable", top=70)), 57)
        self.assertEqual(len(select_priorities(self.pri, lane="external", top=70)), 13)
        self.assertTrue(all(x["execution_lane"] == "external"
                            for x in select_priorities(self.pri, lane="external", top=70)))

    def test_top_implementation_reuses_static_evidence(self):
        rows = select_priorities(self.pri, lane="buildable", top=2)
        self.assertEqual([x["id"] for x in rows],
                         ["UP04-token-policy", "UP51-privileged-mount"])
        self.assertEqual([x["score"] for x in rows], [96, 96])
        self.assertTrue(all(x["execution_lane"] == "A:code-wave1" for x in rows))
        self.assertTrue(all(x["difficulty"] == 2 for x in rows))

    def test_untrusted_score_status_or_external_promotion_is_rejected(self):
        cases = []
        case = deepcopy(self.pri)
        case["items"][0]["score"] = 101
        cases.append(case)
        case = deepcopy(self.pri)
        case["items"][0]["importance"] = True
        cases.append(case)
        case = deepcopy(self.pri)
        blocked = next(x for x in case["items"] if x["requires_operator_evidence"])
        blocked["execution_lane"] = "A:code-wave1"
        cases.append(case)
        case = deepcopy(self.pri)
        case["items"].append(case["items"][0])
        cases.append(case)
        case = deepcopy(self.pri)
        case["items"][0]["status"] = "implemented_bounded"
        cases.append(case)
        for bad in cases:
            with self.subTest(case=len(bad["items"])):
                self.assertTrue(validate_priorities(bad, self.reg))

    def test_cli_does_not_collect_host_or_contact_pbs(self):
        with patch("pve_deepaudit.cli.Collector.scan",
                   side_effect=AssertionError("host scan invoked")), patch(
                       "pve_deepaudit.cli.collect_pbs_readonly",
                       side_effect=AssertionError("network invocation")), redirect_stdout(
                           StringIO()) as capture:
            result = main(["feature-priorities", "--lane", "buildable",
                           "--top", "3", "--format", "json"])
        self.assertEqual(result, 0)
        displayed = json.loads(capture.getvalue())
        self.assertEqual(displayed["summary"]["shown"], 3)
        self.assertTrue(displayed["summary"]["read_only"])
        self.assertEqual(displayed["items"][0]["id"], "UP04-token-policy")
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(main(["feature-priorities", "--lane", "external",
                                   "--top", "5"]), 0)
        self.assertIn("external", out.getvalue())
        self.assertIn("PVE DeepAudit feature development priority", out.getvalue())

    def test_fully_scored_70_rendered_without_sources_or_privileged_data(self):
        rows = select_priorities(self.pri, lane="all", top=70)
        self.assertEqual(len(rows), 70)
        self.assertIn("UP20-usb-sat-uasp",
                      render_priorities(self.pri, rows, fmt="text"))
        self.assertNotIn("PBSAPIToken", json.dumps(rows))
        self.assertEqual(
            len(select_priorities(self.pri, lane="buildable", top=70)) +
            len(select_priorities(self.pri, lane="external", top=70)), 70)


if __name__ == "__main__":
    unittest.main()
