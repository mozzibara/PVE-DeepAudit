"""P0 UNKNOWN propagation red/green integration counterexamples (v0.5.25).

Source -> semantic evaluation -> coverage -> portable JSON/Markdown/HTML.
No live requests, secret material, host writes or mutating API calls.
"""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pve_deepaudit.checks import findings_for
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.pbs_readonly import collect_pbs_readonly
from pve_deepaudit.privacy_projection import project_portable_report
from pve_deepaudit.reports import write_reports
from pve_deepaudit.runtime_api_assurance import (
    evaluate_guest_runtime, project_guest_current,
)


def rec(name, value, status="ok"):
    return {"name": name, "id": "1234", "status": status, "truncated": False,
            "_stdout": json.dumps(value) if not isinstance(value, str) else value}


class UnknownCrossDomainTests(unittest.TestCase):
    def test_guest_inventory_mismatch_must_not_be_complete_in_other_domain(self):
        records = {
            "resources": rec("resources", [{"type": "qemu", "vmid": 101}]),
            "qm-list": rec("qm-list", "VMID NAME STATUS\n102 VM stopped"),
            "pct-list": rec("pct-list", "VMID Status Lock Name\n"),
        }
        collector = SimpleNamespace(collected=records, guests=[], node_name="pve")
        with patch("pve_deepaudit.checks.assess", return_value=[]):
            result = findings_for(collector)
        self.assertFalse(result["coverage"]["guest-inventory"]["reconciled"])
        self.assertNotEqual(result["coverage"]["guests"]["status"], "complete")
        self.assertIn("Guest inventory source mismatch",
                      {x["title"] for x in result["findings"]})

    def test_semantically_unknown_backup_not_promoted_to_complete_probe_domain(self):
        records = {"backup-jobs": rec("backup-jobs", [])}
        collector = SimpleNamespace(collected=records, guests=[], node_name="pve")
        unknown = {"rule_id": "BACKUP_JOBS_UNKNOWN", "severity": "unknown",
                   "title": "Backup jobs unknown", "evidence_ids": ["1234"]}
        with patch("pve_deepaudit.checks.assess", return_value=[unknown]):
            result = findings_for(collector)
        self.assertEqual(result["coverage"]["backup"]["status"], "partial")
        self.assertIn("BACKUP_JOBS_UNKNOWN",
                      result["coverage"]["backup"]["note"])

    def test_unknown_current_state_alone_is_not_runtime_success(self):
        self.assertIsNone(project_guest_current(json.dumps({"status": "unknown"})))
        self.assertIsNone(project_guest_current(json.dumps({"qmpstatus": "unknown"})))
        self.assertIsNotNone(project_guest_current(json.dumps(
            {"status": "unknown", "mem": 64})))

    def test_runtime_failure_emits_unknown_finding_not_just_a_partial_fraction(self):
        guests = [{
            "type": "qemu", "vmid": "101", "status": "running",
            "pending_status": "unknown", "pending_info": None,
            "pending_evidence": "p",
            "runtime_status": "ok", "runtime_info": {"status": "running"},
            "runtime_evidence": "r",
        }]
        metric, findings = evaluate_guest_runtime(guests)
        self.assertEqual((metric["attempted"], metric["successful"], metric["failed"]),
                         (2, 1, 1))
        self.assertIn("GUEST_RUNTIME_PROBE_UNKNOWN", {f["rule_id"] for f in findings})
        self.assertNotEqual(metric["status"], "complete")

    def test_malformed_ok_pending_summary_is_not_counted_as_success_or_zero(self):
        guests = [{
            "type": "qemu", "vmid": "101", "status": "stopped",
            "pending_status": "ok", "pending_info": {"observed_entries": 3},
            "pending_evidence": "p",
            "runtime_status": "ok", "runtime_info": {"status": "stopped"},
            "runtime_evidence": "r",
        }]
        metric, findings = evaluate_guest_runtime(guests)
        self.assertEqual(metric["successful"], 1)
        self.assertEqual(metric["failed"], 1)
        self.assertEqual(metric["pending"], 0)
        self.assertIn("GUEST_RUNTIME_PROBE_UNKNOWN", {f["rule_id"] for f in findings})


class PBSUnknownPropagationTests(unittest.TestCase):
    def test_malformed_and_unknown_p0_sources_never_count_as_success(self):
        from pve_deepaudit.coverage_assurance import source_coverage
        for state in (None, "", "unknown", "unavailable", "error", "failed",
                      "safe", "healthy", "complete", {"status": "observed"}):
            with self.subTest(state=state):
                entry = source_coverage(state, ["1234"], scope="bounded-only")
                self.assertEqual(entry["successful"], 0)
                self.assertEqual(entry["status"], "unavailable")
        self.assertEqual(source_coverage(
            "observed-local-only", ["1234"], scope="bounded-only"
        )["successful"], 1)
        self.assertEqual(source_coverage(
            "not-collected", [], scope="bounded-only"
        )["attempted"], 0)

    @patch("pve_deepaudit.pbs_readonly._get_json")
    def test_all_pbs_get_failures_cannot_become_partial_source_status(self, get):
        get.side_effect = OSError("simulated unavailable HTTPS")
        with TemporaryDirectory() as temp:
            tok = Path(temp) / "token"
            tok.write_text("PBSAPIToken=readonly@pbs!scan:safe-token-value")
            tok.chmod(0o600)
            pbs, findings = collect_pbs_readonly(
                "https://pbs.invalid", tok,
                EvidenceStore(Path(temp) / "evidence"))
        self.assertEqual(pbs["status"], "unavailable")
        self.assertFalse(any("visible_jobs" in v for v in pbs["jobs"].values()))
        self.assertIn("PBS_LIVE_GET_UNKNOWN", {x["rule_id"] for x in findings})

    def test_config_failure_is_unavailable_not_partial(self):
        from pve_deepaudit.coverage_assurance import build_pbs_coverage
        all_domains = build_pbs_coverage(
            {"status": "unavailable", "evidence_ids": ["1234"]},
            requested=True, inventory=False, job_config=False,
            namespace_children=False, snapshot_targets=())
        row = all_domains["pbs-readonly"]
        self.assertEqual(row["status"], "unavailable")
        self.assertEqual(row["successful"], 0)

    def test_all_failed_pbs_items_cannot_claim_partial_success(self):
        from pve_deepaudit.coverage_assurance import build_pbs_coverage
        unknown = {"status": "unknown", "evidence_id": "1234"}
        pbs = {
            "status": "partial", "evidence_ids": ["1234"],
            "jobs": {"verify": unknown, "gc": unknown, "prune": unknown},
            "datastores": {"x": unknown},
            "groups": {"x": unknown}, "files": {"x": unknown},
            "namespaces": {"x": unknown},
            "namespace_children": {"x": unknown},
        }
        coverage = build_pbs_coverage(
            pbs, requested=True, inventory=True, job_config=False,
            namespace_children=True, snapshot_targets=("store/ns",))
        for name in ("pbs-readonly", "pbs-datastore-status", "pbs-group-metadata",
                     "pbs-snapshot-files", "pbs-namespaces",
                     "pbs-namespace-children", "pbs-snapshot-metadata"):
            with self.subTest(name=name):
                self.assertEqual(coverage[name]["successful"], 0)
                self.assertEqual(coverage[name]["status"], "unavailable")

    def test_known_groups_but_missing_backup_count_are_not_successful_counts(self):
        from pve_deepaudit.coverage_assurance import build_pbs_coverage
        pbs = {"status": "partial", "evidence_ids": ["1234"],
               "groups": {"x": {
                   "visible_groups": 1, "reported_snapshots": None,
                   "known_reported_snapshots": 0,
                   "groups_with_unknown_backup_count": 1,
                   "snapshot_count_complete": False,
                   "evidence_id": "1234",
               }}}
        row = build_pbs_coverage(
            pbs, requested=True, inventory=True, job_config=False,
            namespace_children=False, snapshot_targets=("store",)
        )["pbs-group-metadata"]
        self.assertEqual(row["status"], "partial")
        self.assertEqual(row["successful"], 0)
        self.assertEqual(row["observed"], 1)
        self.assertEqual(row["incomplete"], 1)

    @patch("pve_deepaudit.pbs_readonly._get_json")
    def test_real_pbs_group_collector_adds_unknown_finding(self, get):
        def fixture(origin, path, authorization, context, timeout):
            if path == "version":
                return ({"version": "4.2.10-1"}, "a" * 64)
            if path in ("admin/verify", "admin/gc", "admin/prune"):
                return ([], "b" * 64)
            if path == "admin/datastore":
                return ([{"store": "store"}], "c" * 64)
            if path.endswith("/status"):
                return ({"total": 100, "used": 20}, "d" * 64)
            if "/namespace?" in path:
                return ([], "e" * 64)
            if "/groups" in path:
                return ([{"backup-type": "vm", "backup-id": "PRIVATE-ID"}], "f" * 64)
            if "/snapshots" in path:
                return ([], "1" * 64)
            raise AssertionError("unexpected GET: " + path)

        get.side_effect = fixture
        with TemporaryDirectory() as temp:
            tok = Path(temp) / "token"
            tok.write_text("PBSAPIToken=readonly@pbs!scan:safe-token-value")
            tok.chmod(0o600)
            store = EvidenceStore(Path(temp) / "evidence")
            pbs, findings = collect_pbs_readonly(
                "https://pbs.invalid", tok, store,
                datastore_inventory=True, snapshot_targets=("store",))
            self.assertEqual(next(iter(pbs["groups"].values()))["reported_snapshots"], None)
            self.assertIn("PBS_GROUP_SNAPSHOT_COUNT_UNKNOWN",
                          {x["rule_id"] for x in findings})
            saved = "\n".join((store.path / x["path"]).read_text()
                              for x in store.manifest())
            self.assertNotIn("PRIVATE-ID", saved)
            self.assertNotIn("safe-token-value", saved)


class ReportSemanticsTests(unittest.TestCase):
    def test_null_unknown_and_incomplete_survive_report_projection_and_all_formats(self):
        report = {
            "summary": {"node": "pve", "guests": []},
            "findings": [{
                "rule_id": "PBS_GROUP_SNAPSHOT_COUNT_UNKNOWN",
                "severity": "unknown",
                "title": "Snapshot count is unknown",
                "detail": "Visible group has missing count",
                "evidence_ids": [],
            }],
            "coverage": {"pbs-group-metadata": {
                "status": "partial", "attempted": 1, "successful": 0,
                "observed": 1, "incomplete": 1, "evidence_ids": [],
            }},
            "metrics": {"pbs_readonly": {
                "status": "partial",
                "groups": {"a" * 24: {"reported_snapshots": None,
                    "snapshot_count_complete": False,
                    "groups_with_unknown_backup_count": 1}},
            }},
        }
        projected = project_portable_report(report, b"a" * 32, {})
        with TemporaryDirectory() as temp:
            write_reports(Path(temp), projected)
            js = json.loads((Path(temp) / "report.json").read_text())
            md = (Path(temp) / "report.md").read_text()
            html = (Path(temp) / "report.html").read_text()
        self.assertIsNone(js["metrics"]["pbs_readonly"]["groups"]["a" * 24]["reported_snapshots"])
        self.assertFalse(js["metrics"]["pbs_readonly"]["groups"]["a" * 24]["snapshot_count_complete"])
        self.assertEqual(js["coverage"]["pbs-group-metadata"]["successful"], 0)
        self.assertIn("PBS_GROUP_SNAPSHOT_COUNT_UNKNOWN", md.replace(chr(92), ""))
        self.assertIn("PBS_GROUP_SNAPSHOT_COUNT_UNKNOWN", html)
        self.assertIn("Unknown: 1", md)
        self.assertIn("Unknown: 1", html)


if __name__ == "__main__":
    unittest.main()
