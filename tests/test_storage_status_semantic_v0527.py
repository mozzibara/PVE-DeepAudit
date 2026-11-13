"""PVE per-storage status must not count malformed activation as observed."""
from __future__ import annotations
import json
import unittest

from pve_deepaudit.runtime_api_assurance import (
    project_storage_status, evaluate_storage_status,
)


class StorageStatusSemanticTests(unittest.TestCase):
    def test_malformed_active_bits_are_not_projected_as_valid_status(self):
        for invalid in (None, 7, -1, 0.5, [], {}, "invalid"):
            with self.subTest(active=invalid):
                raw = {"active": invalid, "path": "/private/internal"}
                projected = project_storage_status(json.dumps(raw))
                self.assertIsNone(projected)
        for known in (0, 1):
            projected = project_storage_status(json.dumps({"active": known}))
            self.assertEqual(json.loads(projected)["active"], known)

    def test_missing_activation_is_not_successful_per_storage_check(self):
        cases = (
            {"status": "ok", "list_active": 1},
            {"status": "ok", "list_active": 1, "detail_active": None},
            {"status": "ok", "list_active": 1, "detail_active": 7},
            {"status": "ok", "list_active": 1, "detail_active": 0.5},
            {"status": "unknown", "list_active": 1, "detail_active": 1},
        )
        for row in cases:
            with self.subTest(row=row):
                result, findings = evaluate_storage_status([
                    {"evidence": "S", **row}
                ])
                self.assertEqual(result["successful"], 0)
                self.assertEqual(result["status"], "unavailable")
                self.assertEqual(findings, [])

    def test_intentional_skips_are_not_failed_or_attempted_gets(self):
        skipped, findings = evaluate_storage_status([
            {"status": "not-collected", "evidence": "N",
             "list_active": None, "detail_active": None}
        ])
        self.assertEqual(skipped["attempted"], 0)
        self.assertEqual(skipped["skipped"], 1)
        self.assertEqual(skipped["successful"], 0)
        self.assertEqual(skipped["status"], "not-collected")
        self.assertEqual(findings, [])

    def test_explicit_activation_and_mismatch_stay_verifiable(self):
        okay, findings = evaluate_storage_status([
            {"evidence": "S", "status": "ok",
             "list_active": 1, "detail_active": 1}
        ])
        self.assertEqual(okay["successful"], 1)
        self.assertEqual(okay["status"], "partial")
        self.assertEqual(findings, [])
        mismatch, findings = evaluate_storage_status([
            {"evidence": "S", "status": "ok",
             "list_active": 1, "detail_active": 0}
        ])
        self.assertEqual(mismatch["successful"], 1)
        self.assertEqual([f["rule_id"] for f in findings],
                         ["PVE_STORAGE_STATUS_MISMATCH"])


if __name__ == "__main__":
    unittest.main()
