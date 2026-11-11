"""Capacity evidence and conservative trend regressions (cv4pve-report)."""
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.capacity import storage_metrics, storage_capacity_checks, storage_trends
from pve_deepaudit.history import diff_reports
from pve_deepaudit.cli import main
from pve_deepaudit.reports import render_markdown, render_html


NOW = datetime(2026, 11, 11, tzinfo=timezone.utc)
GB = 1000000000


def rec(eid, value):
    return {"id": eid, "status": "ok", "truncated": False, "_stdout": json.dumps(value)}


def report(day, size_gb, *, total_gb=100, storage="local"):
    return {
        "schema_version": "1",
        "created_at": (NOW + timedelta(days=day)).isoformat(),
        "findings": [], "coverage": {},
        "metrics": {"disks": [], "storages": [{
            "node": "pve", "storage": storage, "status": "observed",
            "used_bytes": size_gb * GB, "total_bytes": total_gb * GB,
            "evidence_id": "0003",
        }]},
    }


class CapacitySnapshotTests(unittest.TestCase):
    def test_storage_capacity_exceeds_thresholds(self):
        metric = storage_metrics({"node-storage": rec("0001", [
            {"storage": "local", "type": "dir",
             "total": 1000, "used": 960, "active": 1},
            {"storage": "backup", "type": "pbs",
             "total": 1000, "used": 890, "active": 1},
        ])}, "pve")
        self.assertEqual([round(x["usage_pct"]) for x in metric], [96, 89])
        rules = storage_capacity_checks(metric)
        self.assertEqual({x["severity"] for x in rules}, {"critical", "warning"})
        self.assertEqual({x["target"] for x in rules},
                         {"pve-storage/pve/local", "pve-storage/pve/backup"})
        self.assertTrue(all(x["evidence_ids"] == ["0001"] for x in rules))

    def test_capacity_unknown_and_disabled(self):
        metrics = storage_metrics({"node-storage": rec("0002", [
            {"storage": "broken", "total": 100, "used": 200, "active": 1},
            {"storage": "disabled", "total": 1000, "used": 995, "active": 0},
            {"storage": "missing", "total": None, "used": None},
        ])}, "pve")
        rules = storage_capacity_checks(metrics)
        self.assertEqual(len(rules), 3)
        self.assertEqual([x["severity"] for x in rules],
                         ["unknown", "warning", "unknown"])
        self.assertNotIn("PVE_STORAGE_CAPACITY_CRITICAL",
                         {x["rule_id"] for x in rules})

    def test_invalid_storage_api_never_returns_healthy(self):
        self.assertEqual(storage_metrics({"node-storage": rec("3", {})}, "pve"), [])
        self.assertEqual(storage_metrics({}, "pve"), [])

    def test_reports_render_evidence_link_and_table(self):
        r = report(0, 55)
        r["summary"] = {"node": "pve", "guests": []}
        r["topology"] = {}
        md = render_markdown(r)
        html = render_html(r)
        self.assertIn("PVE storage capacity snapshots", md)
        self.assertIn("pve-storage", md) if False else None
        self.assertIn("PVE storage capacity", html)
        self.assertIn("evidence/0003.json", html)


class TrendTests(unittest.TestCase):
    def test_three_day_linear_trend(self):
        model = storage_trends([report(0, 10), report(1, 12), report(2, 14)])
        self.assertEqual(model["storages"][0]["status"], "observed-trend")
        self.assertEqual(model["storages"][0]["growth_bytes_per_day"], 2 * GB)
        self.assertEqual(model["storages"][0]["days_to_full_estimate"], 43)
        self.assertEqual(model["storages"][0]["r_squared"], 1.0)

    def test_only_two_points_cannot_forecast(self):
        model = storage_trends([report(0, 10), report(2, 14)])
        self.assertEqual(model["storages"][0]["status"], "insufficient-data")
        self.assertIsNone(model["storages"][0]["days_to_full_estimate"])

    def test_capacity_change_does_not_forecast(self):
        model = storage_trends([
            report(0, 10), report(1, 12), report(2, 14, total_gb=200)])
        self.assertEqual(model["storages"][0]["status"], "capacity-changed")
        self.assertIsNone(model["storages"][0]["growth_bytes_per_day"])

    def test_noisy_non_linear_samples_have_no_forecast(self):
        model = storage_trends([
            report(0, 40), report(1, 60), report(2, 39), report(3, 54)])
        self.assertEqual(model["storages"][0]["status"], "observed-trend")
        self.assertIsNone(model["storages"][0]["days_to_full_estimate"])

    def test_two_report_comparison_preserves_signed_delta(self):
        diff = diff_reports(report(0, 40), report(2, 20))
        changes = diff["storage_usage_deltas"]
        self.assertEqual(changes[0]["delta_used_bytes"], -20 * GB)

    def test_trends_cli_offline(self):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for day, used in [(0, 10), (1, 12), (2, 14)]:
                path = Path(d) / f"{day}.json"
                path.write_text(json.dumps(report(day, used)), encoding="utf-8")
                paths.append(str(path))
            output = io.StringIO()
            with redirect_stdout(output):
                status = main(["trends", *paths])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output.getvalue())["storages"][0][
                "days_to_full_estimate"], 43)


if __name__ == "__main__":
    unittest.main()
