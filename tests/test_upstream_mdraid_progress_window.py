"""Lazarev-Cloud/Prometheus RAID time comparisons: no false stall or recovery proof."""
import copy
import unittest

from pve_deepaudit.history import diff_reports
from pve_deepaudit.mdraid_history import compare_mdraid_progress


def report(time, pct=20.0):
    return {
        "created_at": time,
        "summary": {"node": "pve"},
        "metrics": {"mdraid": {"status": "observed", "arrays": [
            {"device": "/dev/md0", "state": "active", "level": "raid1",
             "required": 2, "action": "recovery",
             "action_state": "active", "progress_percent": pct,
             "evidence_id": "0010"},
        ]}},
    }


class RAIDProgressTests(unittest.TestCase):
    def setUp(self):
        self.old = report("2026-11-12T10:00:00Z", 20.0)
        self.new = report("2026-11-12T10:20:00Z", 34.5)

    def test_safe_positive_delta_no_eta_or_recovery_claim(self):
        r = compare_mdraid_progress(self.old, self.new)
        self.assertEqual(r["status"], "two-point-observation")
        self.assertEqual(r["observations"][0]["change_percentage_points"], 14.5)
        self.assertEqual(r["observations"][0]["seconds_between"], 1200)
        self.assertEqual(r["observations"][0]["interpretation"], "progress-observed")
        self.assertFalse(r["observations"][0]["identity_verified"])
        self.assertNotIn("eta_seconds", r["observations"][0])
        self.assertNotIn("estimated_completion_seconds", r["observations"][0])
        self.assertEqual(diff_reports(self.old, self.new)["mdraid_progress"], r)

    def test_static_progress_cannot_prove_stall(self):
        self.new["metrics"]["mdraid"]["arrays"][0]["progress_percent"] = 20.0
        r = compare_mdraid_progress(self.old, self.new)
        self.assertEqual(r["observations"][0]["interpretation"],
                         "no-change-observed-not-stall")
        self.assertNotIn("critical", str(r).lower())

    def test_reset_progress_not_negative_health_certification(self):
        self.new["metrics"]["mdraid"]["arrays"][0]["progress_percent"] = 10.0
        r = compare_mdraid_progress(self.old, self.new)
        self.assertEqual(r["observations"][0]["interpretation"],
                         "counter-decreased-restart-or-identity-unknown")

    def test_reject_mismatched_nodes_missing_identity_timestamps_and_operations(self):
        scenarios = [
            ("node", lambda r: r["summary"].update(node="another")),
            ("timestamp", lambda r: r.update(created_at="not-a-time")),
            ("interval", lambda r: r.update(created_at="2026-11-13T12:00:00Z")),
            ("device", lambda r: r["metrics"]["mdraid"]["arrays"][0].update(device="/dev/md1")),
            ("operation", lambda r: r["metrics"]["mdraid"]["arrays"][0].update(action="resync")),
            ("inactive", lambda r: r["metrics"]["mdraid"]["arrays"][0].update(state="inactive")),
            ("required", lambda r: r["metrics"]["mdraid"]["arrays"][0].update(required=1)),
            ("unknown_pct", lambda r: r["metrics"]["mdraid"]["arrays"][0].update(progress_percent=None)),
            ("no_source", lambda r: r["metrics"]["mdraid"].update(status="unknown")),
        ]
        for name, edit in scenarios:
            with self.subTest(case=name):
                current = copy.deepcopy(self.new)
                edit(current)
                out = compare_mdraid_progress(self.old, current)
                self.assertEqual(out["status"], "unavailable")
                self.assertEqual(out["observations"], [])

    def test_duplicate_array_names_are_not_joined(self):
        duplicate = copy.deepcopy(self.old["metrics"]["mdraid"]["arrays"][0])
        self.old["metrics"]["mdraid"]["arrays"].append(duplicate)
        result = compare_mdraid_progress(self.old, self.new)
        self.assertEqual(result["status"], "unavailable")

    def test_no_physical_host_verification_claim_without_array_identity(self):
        original = copy.deepcopy(self.new)
        original["metrics"]["mdraid"]["arrays"][0]["progress_percent"] = 101
        self.assertEqual(compare_mdraid_progress(self.old, original)["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
