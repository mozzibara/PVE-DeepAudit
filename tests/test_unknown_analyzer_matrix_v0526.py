"""Cross-analyzer UNKNOWN => no healthy/safe/success property matrix.

One synthetic empty/malformed input call per independent analyzer family.
For each empty-source result, positivity must be sourced rather than assumed.
The main negative-fixture suite tests actual false-positive regressions.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import unittest
from unittest.mock import patch

from pve_deepaudit import (
    auth_assurance, backup, backup_expectations, backup_history_quality,
    backup_log_assurance, backup_proof_chain, bridge_vlan_runtime, capacity,
    docker_inventory, health, history, lxc_mount_assurance, management_security,
    mdraid_history, mdraid_state, metrics, network_runtime_assurance,
    network_topology, official_backup_inclusion, p1_api_assurance,
    pbs_inventory_assurance, pbs_job_assurance, pbs_readonly,
    pool_membership_assurance, pressure, pve_resilience, pve_status,
    qga_assurance, root_token_assurance, runtime_api_assurance,
    schedule_execution_assurance, sdn_assurance, security_extensions,
    smart_attribute_assurance, smart_model_assurance, smart_state,
    storage_detail_preview, storage_plugin_assurance, storage_risk_assurance,
    system_counters, task_response, topology, usb_assurance,
    volume_assurance, zfs_disk_aliases,
)


# Registry must stay explicit: new analyzers require an actual negative
# fixture, not just an import or a suite that says "all green" by default.
ANALYZER_CASES = (
    ("auth", lambda: auth_assurance.tfa_principal_coverage(None, None)),
    ("backup-checks", lambda: backup.backup_checks({}, [])),
    ("backup-expectations", lambda: backup_expectations.evaluate_backup_freshness({}, [], [])),
    ("backup-history", lambda: backup_history_quality.backup_history_quality({}, "", None)),
    ("backup-logs", lambda: backup_log_assurance.guest_vzdump_log_assurance({})),
    ("backup-proof-chain", lambda: backup_proof_chain.build_backup_proof_chain({}, [], {}, [], {})),
    ("bridge-vlan", lambda: bridge_vlan_runtime.runtime_bridge_vlans({})),
    ("capacity", lambda: capacity.storage_metrics({})),
    ("docker", lambda: docker_inventory.docker_inventory({})),
    ("smart-health", lambda: health.smart_checks({})),
    ("lxc-mounts", lambda: lxc_mount_assurance.lxc_mount_inventory([])),
    ("management-security", lambda: management_security.management_security_checks({})),
    ("mdraid-history", lambda: mdraid_history.compare_mdraid_progress({}, {})),
    ("mdraid", lambda: mdraid_state.mdraid_metrics({})),
    ("disk-metrics", lambda: metrics.disk_metrics({})),
    ("network-runtime", lambda: network_runtime_assurance.network_runtime_assurance(
        {"status": "unavailable", "interfaces": [], "guest_links": []}, {}, [])),
    ("network-topology", lambda: network_topology.build_network_topology({}, [])),
    ("official-backup-inclusion", lambda: official_backup_inclusion.inclusion_findings({})),
    ("pve-p1-backup-job", lambda: p1_api_assurance.evaluate_backup_job_detail([])),
    ("pbs-status", lambda: pbs_inventory_assurance.project_status({})),
    ("pbs-job-parse", lambda: pbs_job_assurance.project_job_config({}, "verify")),
    ("pbs-snapshot", lambda: pbs_readonly.project_snapshot_metadata(
        "not-a-list", b"a" * 32)),
    ("pool-membership", lambda: pool_membership_assurance.pool_guest_membership(
        {}, "safe-pool", "qemu", "101", b"a" * 32)),
    ("pressure", lambda: pressure.pressure_metrics({})),
    ("resilience", lambda: pve_resilience.resilience_metrics({})),
    ("cluster", lambda: pve_status.cluster_status({})),
    ("qga", lambda: qga_assurance.project_qga_get("os", "invalid-json")),
    ("root-token", lambda: root_token_assurance.root_token_metrics({})),
    ("pending", lambda: runtime_api_assurance.project_guest_pending("malformed")),
    ("current", lambda: runtime_api_assurance.project_guest_current("{}")),
    ("backup-schedule", lambda: schedule_execution_assurance.schedule_execution_assurance(
        {}, [], {})),
    ("sdn", lambda: sdn_assurance.sdn_relationships({}, [])),
    ("security-extensions", lambda: security_extensions.extended_security_checks({})),
    ("selftests", lambda: smart_attribute_assurance.project_selftest_history({})),
    ("smart-model", lambda: smart_model_assurance.smart_model_assurance([])),
    ("smart-exit", lambda: smart_state.smart_exit_bits(None, None)),
    ("storage-detail", lambda: storage_detail_preview.evaluate_storage_detail([], [])),
    ("storage-plugin", lambda: storage_plugin_assurance.plugin_scope_assurance({}, [])),
    ("storage-risk", lambda: storage_risk_assurance.evaluate_storage_correlations({}, [], {})),
    ("system-counters", lambda: system_counters.counter_snapshot({}, [])),
    ("task-decoder", lambda: task_response.decode_task_page("invalid-json")),
    ("device-topology", lambda: topology.build_topology({}, [])),
    ("usb", lambda: usb_assurance.usb_checks({})),
    ("volume", lambda: volume_assurance.assess_volume_references(
        {}, [], secret=b"a" * 32)),
    ("zfs-alias", lambda: zfs_disk_aliases.alias_to_disk_candidates({}, {})),
)
UNSAFE_STATUS = frozenset((
    "safe", "healthy", "passed", "complete", "verified",
    "observed-scoped", "observed-local-only", "observed-trend",
    "scoped-observation", "observed", "bounded-observed",
))
SAFETY_PROOF_FIELDS = frozenset((
    "restore_proven", "restorability_proven", "independently_verified_restore",
    "deletion_safe", "orphan_deletion_safe", "all_namespaces_visible_proven",
    "all_datastores_visible_proven", "full_cluster_visibility_proven",
    "snapshot_integrity_proven", "reachability_proven", "global_coverage_proven",
))


def _root_value(value):
    return value[0] if isinstance(value, tuple) else value


def _assert_no_safety_promotion(test, value, path="result", depth=0):
    test.assertLess(depth, 20, path)
    if isinstance(value, dict):
        for key, entry in value.items():
            if key in SAFETY_PROOF_FIELDS:
                test.assertIsNot(entry, True, f"{path}.{key}")
            if key == "status" and isinstance(entry, str):
                test.assertNotIn(entry, UNSAFE_STATUS, path)
            _assert_no_safety_promotion(test, entry, f"{path}.{key}", depth + 1)
    elif isinstance(value, list):
        for i, entry in enumerate(value):
            _assert_no_safety_promotion(test, entry, f"{path}[{i}]", depth + 1)


class RemainingAnalyzerMatrix(unittest.TestCase):
    def test_empty_source_cannot_prove_health_in_remaining_45_analyzers(self):
        self.assertGreaterEqual(len(ANALYZER_CASES), 45)
        for name, probe in ANALYZER_CASES:
            with self.subTest(analyzer=name):
                result = _root_value(probe())
                _assert_no_safety_promotion(self, result, name)
                if isinstance(result, dict) and "successful" in result:
                    self.assertEqual(result["successful"], 0, name)

    def test_official_backup_inclusion_uncollected_vs_failed_distinction(self):
        empty, _ = official_backup_inclusion.inclusion_findings({})
        self.assertEqual(empty["status"], "not-collected")
        error, _ = official_backup_inclusion.inclusion_findings({
            "backup-included-a": {"status": "error", "id": "1234",
                                  "_stdout": "", "truncated": False}})
        self.assertEqual(error["status"], "unavailable")
        self.assertEqual(error["jobs_observed"], 0)
        self.assertEqual(error["jobs_unknown"], 1)

    def test_backup_proof_chain_no_sources_is_unavailable_not_partial(self):
        chain, findings = backup_proof_chain.build_backup_proof_chain(
            {}, [], {}, [], {})
        self.assertEqual(chain["status"], "unavailable")
        self.assertIsNone(chain["enabled_scheduled_jobs_visible"])
        self.assertFalse(chain["independently_verified_restore"])

    def test_unrecognized_mdstat_text_cannot_prove_array_visibility(self):
        invalid = {"mdstat": {"id": "1234", "status": "ok",
                   "truncated": False, "_stdout": "PRIVATE-GARBAGE\n"}}
        metric = mdraid_state.mdraid_metrics(invalid)
        self.assertEqual(metric["status"], "unknown")
        self.assertEqual(metric["arrays"], [])

    def test_disappeared_unknown_finding_is_not_marked_remediated(self):
        a = {"created_at": "2026-11-12T00:00:00+00:00",
             "findings": [{"rule_id": "DISK_UNKNOWN", "severity": "unknown",
                           "target": "disk", "title": "Disk not verified"}],
             "coverage": {"smart": {"status": "partial"}},
             "metrics": {}}
        b = {"created_at": "2026-11-13T00:00:00+00:00",
             "findings": [], "coverage": {"smart": {"status": "unavailable"}},
             "metrics": {}}
        delta = history.diff_reports(a, b)
        self.assertEqual(delta["coverage_regressions"][0]["area"], "smart")
        self.assertTrue(delta["no_longer_observed"])
        self.assertIn("not evidence", delta["warning"])


if __name__ == "__main__":
    unittest.main()
