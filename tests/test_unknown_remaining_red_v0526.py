"""v0.5.26 test-first UNKNOWN promotion counterexamples across remaining analyzers.

These are synthetic, read-only fixtures.  Explicitly valid zero remains
zero; absent, malformed, truncated and unsupported values must not become
positive health, operational enablement or completed diagnostic status.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
import json
import unittest

from pve_deepaudit.backup import _enabled, _selection, backup_checks
from pve_deepaudit.capacity import storage_metrics, storage_trends
from pve_deepaudit.docker_inventory import docker_inventory
from pve_deepaudit.system_counters import counter_snapshot
from pve_deepaudit.backup_expectations import evaluate_backup_freshness
from pve_deepaudit.network_topology import build_network_topology
from pve_deepaudit.schedule_execution_assurance import schedule_execution_assurance
from pve_deepaudit.backup_proof_chain import build_backup_proof_chain


def record(value, name="evidence", status="ok", truncated=False):
    return {"id": name, "name": name, "status": status,
            "truncated": truncated,
            "_stdout": value if isinstance(value, str) else json.dumps(value)}


class StorageUnknownPromotionTests(unittest.TestCase):
    def test_unknown_storage_active_is_not_proven_active(self):
        for active in (None, "unexpected", "", 7, [], {}):
            with self.subTest(active=active):
                row = {"storage": "safe", "used": 10, "total": 100}
                if active is not None:
                    row["active"] = active
                metric = storage_metrics({"node-storage": record([row])})[0]
                self.assertEqual(metric["status"], "unknown")
                self.assertEqual(metric["usage_pct"], 10.0)
        self.assertEqual(storage_metrics({"node-storage": record([{
            "storage": "safe", "used": 10, "total": 100, "active": 1,
        }])})[0]["status"], "observed")
        self.assertEqual(storage_metrics({"node-storage": record([{
            "storage": "safe", "used": 10, "total": 100, "active": 0,
        }])})[0]["status"], "inactive")

    def test_unknown_storage_counters_never_gain_observed_status(self):
        for payload in ([], [{"storage": "safe", "active": 1}],
                        [{"storage": "safe", "active": 1, "used": 0,
                          "total": "unknown"}]):
            with self.subTest(payload=payload):
                metrics = storage_metrics({"node-storage": record(payload)})
                self.assertTrue(all(x["status"] != "observed" for x in metrics))

    def test_trend_not_established_from_single_observation(self):
        when = datetime(2026, 11, 13, tzinfo=timezone.utc)
        one = {"created_at": when.isoformat(), "metrics": {"storages": [
            {"node": "pve", "storage": "local", "status": "observed",
             "total_bytes": 1000, "used_bytes": 100}]}}
        result = storage_trends([one])
        self.assertEqual(result["status"], "insufficient-data")
        self.assertEqual(result["storages"][0]["status"], "insufficient-data")
        self.assertIsNone(result["storages"][0]["growth_bytes_per_day"])
        self.assertIsNone(result["storages"][0]["days_to_full_estimate"])
        self.assertEqual(storage_trends([])["status"], "no-valid-storage-history")


class SourceFailureRollups(unittest.TestCase):
    def test_docker_failed_or_truncated_source_is_unavailable_not_partial(self):
        for status, truncated in (("error", False), ("unavailable", False),
                                  ("ok", True)):
            with self.subTest(status=status, truncated=truncated):
                result = docker_inventory({"host-docker": record(
                    "", status=status, truncated=truncated)})
                self.assertEqual(result["status"], "unavailable")
                self.assertEqual(result["containers"], [])
        partial = docker_inventory({
            "host-docker": record(""),
            "lxc-102-docker": record("", status="error"),
        })
        self.assertEqual(partial["status"], "partial")

    def test_cumulative_counter_no_observation_is_unavailable(self):
        for sources in ({},
                        {"host-netdev": record("", status="error")},
                        {"host-netdev": record("Inter-|\n face|\n", status="ok"),
                         "host-diskstats": record("", status="ok")}):
            with self.subTest(sources=sources):
                result = counter_snapshot(sources, [])
                self.assertEqual(result["status"], "unavailable")
                self.assertEqual(result["interfaces"], {})
                self.assertEqual(result["disks"], {})

    def test_network_over_budget_with_no_observation_is_unavailable(self):
        rows = [{"iface": "vmbr0"}]
        guests = [{"type": "qemu", "vmid": str(x + 100)}
                  for x in range(1001)]
        result = build_network_topology(
            {"node-network": record(rows)}, guests)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["interfaces"], [])
        self.assertIn("input exceeds bounded inventory", result["missing"])


class CounterReportCoverageTests(unittest.TestCase):
    def test_both_commands_ok_but_empty_data_cannot_be_complete(self):
        from pve_deepaudit.system_counters import counter_coverage
        records = {
            "host-netdev": record("", name="host-netdev"),
            "host-diskstats": record("", name="host-diskstats"),
        }
        snapshot = counter_snapshot(records, [])
        self.assertEqual(snapshot["status"], "unavailable")
        coverage = counter_coverage(snapshot, records)
        self.assertEqual(coverage["status"], "unavailable")
        self.assertEqual(coverage["successful"], 0)
        self.assertEqual(coverage["attempted"], 2)

    def test_only_one_parsed_counter_channel_is_partial(self):
        from pve_deepaudit.system_counters import counter_coverage
        snapshot = {"status": "partial", "interfaces": {
            "enp1s0": {"rx_bytes": 1, "rx_errors": 0, "tx_bytes": 2, "tx_errors": 0}},
            "disks": {}, "evidence_ids": ["1234"]}
        coverage = counter_coverage(snapshot, {})
        self.assertEqual(coverage["status"], "partial")
        self.assertEqual(coverage["successful"], 1)

    def test_both_valid_counter_channels_are_observed_scoped_only(self):
        from pve_deepaudit.system_counters import counter_coverage
        snapshot = {"status": "observed", "interfaces": {
            "enp1s0": {"rx_bytes": 1, "rx_errors": 0, "tx_bytes": 2, "tx_errors": 0}},
            "disks": {"disk-hmac": {"read_ios": 1, "read_sectors_512": 4, "write_ios": 2, "write_sectors_512": 8}},
            "evidence_ids": ["1234"]}
        coverage = counter_coverage(snapshot, {})
        self.assertEqual(coverage["status"], "complete")
        self.assertEqual(coverage["successful"], 2)
        self.assertIn("observed-keys-only", coverage["scope"])


class BackupJobEnablementCounterexamples(unittest.TestCase):
    def test_malformed_explicit_enabled_flags_are_unknown(self):
        for extra in ({"enabled": "wat"}, {"disable": "unexpected"},
                      {"enabled": 2}, {"disable": -1},
                      {"enabled": None}, {"enabled": []}):
            with self.subTest(extra=extra):
                job = {"schedule": "daily", "vmid": "101", **extra}
                self.assertIsNone(_enabled(job))
                self.assertEqual(_selection(job, "101"), "unknown")
        self.assertIs(_enabled({"enabled": "0"}), False)
        self.assertIs(_enabled({"disable": "1"}), False)
        self.assertIs(_enabled({"enabled": "1", "disable": "0"}), True)
        # Unspecified flag defaults are still accepted PVE API defaults.
        self.assertIs(_enabled({"schedule": "daily"}), True)

    def test_malformed_explicit_schedule_does_not_count_as_declared(self):
        for invalid_schedule in (7, True, ["daily"], {"calendar": "daily"}):
            with self.subTest(schedule=invalid_schedule):
                job = {"id": "job1", "schedule": invalid_schedule,
                       "vmid": "101", "enabled": 1}
                self.assertEqual(_selection(job, "101"), "unknown")
                records = {"backup-jobs": record([job], name="backup-jobs")}
                plan, findings = schedule_execution_assurance(
                    records, [{"type": "qemu", "vmid": "101"}],
                    {"policies": []})
                self.assertEqual(plan["scheduled_jobs_visible"], 0)
                self.assertEqual(plan["schedule_metadata_unknown_jobs"], 1)
                self.assertEqual(plan["guests"][0]["job_selection"], "uncertain")
                self.assertIn("BACKUP_JOB_SCHEDULE_UNKNOWN",
                              {x["rule_id"] for x in findings})
                chain, _ = build_backup_proof_chain(records, [], {}, [], {})
                self.assertIsNone(chain["enabled_scheduled_jobs_visible"])

    def test_contradictory_explicit_enabled_flags_are_unknown(self):
        for job in (
            {"enabled": 1, "disable": 1},
            {"enabled": 0, "disable": 0},
        ):
            with self.subTest(job=job):
                self.assertIsNone(_enabled(job))

    def test_ambiguous_flags_do_not_claim_job_disabled_or_scheduled(self):
        job = {"id": "job1", "schedule": "daily", "vmid": "101",
               "enabled": "nonsense"}
        records = {"backup-jobs": record([job], name="backup-jobs")}
        findings = backup_checks(records, [])
        codes = {x["rule_id"] for x in findings}
        self.assertIn("BACKUP_JOB_ENABLEMENT_UNKNOWN", codes)
        self.assertNotIn("BACKUP_JOB_DISABLED", codes)
        plan, schedule_findings = schedule_execution_assurance(
            records, [{"type": "qemu", "vmid": "101"}],
            {"policies": []})
        self.assertEqual(plan["scheduled_jobs_visible"], 0)
        self.assertEqual(plan["enablement_unknown_jobs"], 1)
        self.assertEqual(plan["guests"][0]["job_selection"], "uncertain")
        self.assertIn("BACKUP_JOB_ENABLEMENT_UNKNOWN",
                      {f["rule_id"] for f in schedule_findings})
        chain, _ = build_backup_proof_chain(
            records, [], {}, [], {})
        self.assertIsNone(chain["enabled_scheduled_jobs_visible"])

    def test_empty_operator_backup_policy_is_not_scoped_success(self):
        summary, findings = evaluate_backup_freshness({}, [], [])
        self.assertEqual(summary["status"], "not-collected")
        self.assertEqual(summary["policies"], [])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
