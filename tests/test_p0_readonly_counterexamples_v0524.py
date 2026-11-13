"""P0 red/green counterexamples for PVE/PBS read-only completeness (v0.5.24).

The fixtures intentionally carry no real host data.  Incomplete/unsupported
responses must NEVER become affirmative zero-change or zero-backup evidence.
"""
from __future__ import annotations

import json
import unittest

from pve_deepaudit.collect import Collector
from pve_deepaudit.pbs_inventory_assurance import project_groups
from pve_deepaudit.runtime_api_assurance import (
    evaluate_guest_runtime, project_guest_current, project_guest_pending,
)


class PendingFailClosedCounterexamples(unittest.TestCase):
    def test_mixed_mapping_entries_must_not_disappear_into_zero_pending(self):
        for payload in (
            {"net0": "UNKNOWN-PRIVATE-VALUE"},
            {"net0": {"value": "old", "pending": "new"}, "mp0": 1},
            {"net0": {"key": "mp0", "value": "old", "pending": "new"}},
        ):
            with self.subTest(payload=payload):
                self.assertIsNone(project_guest_pending(json.dumps(payload)))

    def test_invalid_delete_marker_must_not_appear_as_no_change(self):
        self.assertIsNone(project_guest_pending(json.dumps([
            {"key": "scsi0", "value": "redacted", "delete": "unsupported"}
        ])))

    def test_well_formed_zero_pending_remains_real_zero(self):
        model = json.loads(project_guest_pending(json.dumps([
            {"key": "scsi0", "value": "old"}
        ])))
        self.assertEqual(model["pending_changes"], 0)
        self.assertEqual(model["observed_entries"], 1)

    def test_empty_or_unrecognized_current_is_unknown_not_success(self):
        for payload in ({}, {"hostname": "PRIVATE-HOST"}, {"pid": 123}):
            with self.subTest(payload=payload):
                self.assertIsNone(project_guest_current(json.dumps(payload)))
        self.assertEqual(json.loads(project_guest_current(
            json.dumps({"status": "stopped", "name": "PRIVATE-HOST"})
        )), {"status": "stopped"})


class PBSGroupCompletenessCounterexamples(unittest.TestCase):
    def test_missing_backup_count_is_not_proof_of_zero_snapshots(self):
        row = {"backup-type": "vm", "backup-id": "PRIVATE-GUEST"}
        result = project_groups([row])
        self.assertIsNotNone(result)
        self.assertEqual(result["visible_groups"], 1)
        self.assertIsNone(result["reported_snapshots"])
        self.assertEqual(result["groups_with_unknown_backup_count"], 1)
        self.assertFalse(result["snapshot_count_complete"])
        self.assertNotIn("PRIVATE-GUEST", json.dumps(result))

    def test_partial_counts_remain_partial_without_discarding_valid_evidence(self):
        result = project_groups([
            {"backup-type": "vm", "backup-id": "SECRET1", "backup-count": 2},
            {"backup-type": "ct", "backup-id": "SECRET2", "backup-count": None},
        ])
        self.assertIsNone(result["reported_snapshots"])
        self.assertEqual(result["known_reported_snapshots"], 2)
        self.assertEqual(result["groups_with_unknown_backup_count"], 1)
        self.assertFalse(result["snapshot_count_complete"])

    def test_valid_counts_still_exact_including_actual_zero(self):
        result = project_groups([
            {"backup-type": "vm", "backup-count": 0},
            {"backup-type": "ct", "backup-count": 3},
        ])
        self.assertEqual(result["reported_snapshots"], 3)
        self.assertTrue(result["snapshot_count_complete"])
        self.assertEqual(result["groups_with_unknown_backup_count"], 0)
        self.assertEqual(project_groups([])["reported_snapshots"], 0)


class _LargeInventoryRunner:
    guest_enabled = False

    def __init__(self, guests: int):
        self.guests = guests
        self.calls = []

    def run(self, category, name, argv):
        self.calls.append((name, argv))
        response = {"id": f"e{len(self.calls)}", "category": category,
                    "name": name, "status": "unavailable", "_stdout": "",
                    "_stderr": "", "truncated": False}
        values = {
            "resources": [{"type": "qemu", "vmid": 100 + i,
                           "name": "PRIVATE-VM", "status": "stopped"}
                          for i in range(self.guests)],
            "node-storage": [],
            "backup-tasks": [],
        }
        if name in values:
            response.update(status="ok", _stdout=json.dumps(values[name]))
        elif name.endswith("-pending"):
            response.update(status="ok", _stdout="[]")
        elif name.endswith("-current"):
            response.update(status="ok", _stdout='{"status":"stopped"}')
        elif name.endswith("-config"):
            response.update(status="ok", _stdout="{}")
        elif name.endswith("-snapshots"):
            response.update(status="ok", _stdout="[]")
        return response


class GuestLimitCounterexamples(unittest.TestCase):
    def test_257th_guest_is_accounted_for_not_silently_omitted(self):
        runner = _LargeInventoryRunner(257)
        collector = Collector(runner)
        collector._node("pve")
        self.assertEqual(len(collector.guests), 257)
        last = collector.guests[-1]
        self.assertEqual(last["runtime_status"], "not-collected:limit")
        self.assertEqual(last["pending_status"], "not-collected:limit")
        self.assertNotIn(("qemu-356-current",
                          ("pvesh", "get", "/nodes/pve/qemu/356/status/current",
                           "--output-format", "json")), runner.calls)
        metric, findings = evaluate_guest_runtime(collector.guests)
        self.assertEqual(metric["eligible_guests"], 257)
        self.assertEqual(metric["probed_guests"], 256)
        self.assertEqual(metric["skipped_due_to_limit"], 1)
        self.assertEqual(metric["attempted"], 512)
        self.assertEqual(metric["successful"], 512)
        self.assertEqual(metric["status"], "partial")
        self.assertIn("GUEST_RUNTIME_COVERAGE_LIMIT",
                      {f["rule_id"] for f in findings})
        self.assertNotIn("PRIVATE-VM", json.dumps(metric) + json.dumps(findings))

    def test_normal_inventory_has_no_false_limit_warning(self):
        runner = _LargeInventoryRunner(2)
        collector = Collector(runner)
        collector._node("pve")
        metric, findings = evaluate_guest_runtime(collector.guests)
        self.assertEqual(metric["eligible_guests"], 2)
        self.assertEqual(metric["probed_guests"], 2)
        self.assertEqual(metric["skipped_due_to_limit"], 0)
        self.assertNotIn("GUEST_RUNTIME_COVERAGE_LIMIT",
                         {f["rule_id"] for f in findings})


if __name__ == "__main__":
    unittest.main()
