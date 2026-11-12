"""P1 iteration 2 regressions: UPID-bound guest verdicts, SDN/firewall proof layers.

All fixtures are redacted. No upstream daemon, packet probe or PVE operation.
"""
from __future__ import annotations

import json
import unittest
from pve_deepaudit.backup_log_assurance import guest_vzdump_log_assurance
from pve_deepaudit.network_runtime_assurance import network_runtime_assurance

D1 = "a" * 64
D2 = "b" * 64


def source(ident, value, *, sha=None, status="ok"):
    row = {"id": ident, "status": status, "truncated": False,
           "_stdout": json.dumps(value)}
    if sha:
        row["_task_upid_sha256"] = sha
    return row


class GuestTaskVerdictTests(unittest.TestCase):
    def test_success_requires_digest_matched_task_terminal_ok(self):
        data = {
            "backup-tasks": source("PAGE", [
                {"upid_sha256": D1, "type": "vzdump", "starttime": 1790000000, "status": "OK"}]),
            "backup-task-log-0": source("LOG", [
                {"t": "Finished Backup of VM 101"}], sha=D1),
            "backup-task-status-0": source("STATUS", {
                "exitstatus": "OK"}, sha=D1),
        }
        result, findings = guest_vzdump_log_assurance(data)
        self.assertEqual(result["matched_log_samples"], 1)
        self.assertEqual(result["matched_status_samples"], 1)
        self.assertEqual(result["per_guest_verdicts"][0]["verdict"],
                         "finished-line-with-task-ok")
        self.assertFalse(result["all_guests_and_runs_covered"])
        self.assertFalse(result["artifacts_proven"])
        self.assertFalse(result["restore_proven"])
        self.assertEqual(findings, [])

    def test_explicit_failure_is_reported_without_raw_log(self):
        data = {
            "backup-tasks": source("P", [{"upid_sha256": D1, "type": "vzdump",
                                           "starttime": 1790000000, "status": "ERROR"}]),
            "backup-task-log-0": source("L", [{"t": "Backup of CT 202 failed"}], sha=D1),
        }
        result, findings = guest_vzdump_log_assurance(data)
        self.assertEqual(result["per_guest_verdicts"][0]["guest"], "lxc/202")
        self.assertEqual(result["per_guest_verdicts"][0]["verdict"],
                         "failure-line-observed")
        self.assertEqual(result["sampled_failed_guests"], 1)
        self.assertEqual(findings[0]["rule_id"], "BACKUP_SAMPLED_GUEST_LOG_FAILURE")
        self.assertFalse(result["artifacts_proven"])

    def test_wrong_upid_never_associates_log_to_other_guest(self):
        data = {
            "backup-tasks": source("P", [{"upid_sha256": D1, "type": "vzdump",
                                           "starttime": 1790000000, "status": "OK"}]),
            "backup-task-log-0": source("L", [
                {"t": "Finished Backup of VM 101"}], sha=D2),
            "backup-task-status-0": source("S", {"exitstatus": "OK"}, sha=D2),
        }
        state, findings = guest_vzdump_log_assurance(data)
        self.assertEqual(state["status"], "unknown")
        self.assertEqual(state["unlinked_samples"], 1)
        self.assertEqual(state["per_guest_verdicts"], [])
        self.assertEqual(findings, [])

    def test_no_terminal_status_never_implies_success(self):
        data = {
            "backup-tasks": source("P", [{"upid_sha256": D1, "type": "vzdump",
                                           "starttime": 1790000000}]),
            "backup-task-log-0": source("L", [
                {"t": "Finished Backup of VM 101"}], sha=D1),
        }
        state, _ = guest_vzdump_log_assurance(data)
        self.assertEqual(state["per_guest_verdicts"][0]["verdict"],
                         "finished-line-with-unknown-task-outcome")

    def test_conflicting_lines_are_not_success(self):
        data = {
            "backup-tasks": source("P", [{"upid_sha256": D1, "type": "vzdump",
                                           "starttime": 1790000000, "status": "OK"}]),
            "backup-task-log-0": source("L", [
                {"t": "Finished Backup of VM 101"},
                {"t": "Backup of VM 101 failed"}], sha=D1),
        }
        state, _ = guest_vzdump_log_assurance(data)
        self.assertEqual(state["per_guest_verdicts"][0]["verdict"],
                         "conflicting-log-lines")
        self.assertEqual(state["sampled_finished_with_task_ok"], 0)
        # An explicit failure does not disappear when the same log also
        # contains a "Finished Backup" line.
        self.assertEqual(state["sampled_failed_guests"], 1)
        self.assertIn("BACKUP_SAMPLED_GUEST_LOG_FAILURE",
                      {f["rule_id"] for f in guest_vzdump_log_assurance(data)[1]})

    def test_finished_line_and_task_failure_stay_contradictory(self):
        data = {
            "backup-tasks": source("P", [{"upid_sha256": D1, "type": "vzdump",
                                           "starttime": 1790000000, "status": "ERROR"}]),
            "backup-task-log-0": source("L", [
                {"t": "Finished Backup of VM 101"}], sha=D1),
        }
        state, _ = guest_vzdump_log_assurance(data)
        self.assertEqual(state["per_guest_verdicts"][0]["verdict"],
                         "finished-line-but-task-failed")


class SDNFirewallEvidenceLayerTests(unittest.TestCase):
    def test_unobserved_vnet_zone_is_unknown_acl_scope_not_definitive_orphan(self):
        network = {
            "guest_links": [], "runtime_vlan": {"status": "unknown"},
            "evidence_ids": ["N"], "sdn": {
                "status": "observed-partial",
                "orphaned_vnet_hashes": ["a" * 16],
            }}
        state, findings = network_runtime_assurance(network, {}, [])
        self.assertEqual(state["sdn_vnets_with_unobserved_zone_count"], 1)
        self.assertEqual(state["policy_evidence_layers"]["effective_firewall_evaluation"],
                         "unknown")
        self.assertEqual(state["policy_evidence_layers"]["actual_packet_path"], "unknown")
        self.assertEqual(findings[0]["severity"], "unknown")
        self.assertEqual(findings[0]["rule_id"],
                         "PVE_SDN_VNET_ZONE_NOT_IN_VISIBLE_CONFIG")

    def test_nft_tables_and_active_service_do_not_prove_effective_firewall(self):
        network = {"guest_links": [], "runtime_vlan": {"status": "unknown"},
                   "evidence_ids": [], "sdn": {"status": "unknown"}}
        records = {
            "nft-ruleset": source("NFT", {"proxmox_tables": 3}),
            "nft-firewall-active": {
                "id": "ACT", "status": "ok", "truncated": False,
                "_stdout": "active\n"},
        }
        state, findings = network_runtime_assurance(network, records, [])
        self.assertTrue(state["nft_firewall_service_active_observed"])
        self.assertEqual(state["firewall_backend_classification"], "nft-structure-observed")
        self.assertFalse(state["firewall_effective_enforcement_proven"])
        self.assertFalse(state["network_reachability_proven"])
        self.assertEqual(findings, [])

    def test_missing_nft_is_unknown_not_disabled(self):
        state, findings = network_runtime_assurance(
            {"guest_links": [], "runtime_vlan": {"status": "unknown"},
             "sdn": {"status": "unknown"}}, {}, [])
        self.assertEqual(state["firewall_backend_classification"], "unknown")
        self.assertIsNone(state["nft_firewall_service_active_observed"])
        self.assertEqual(state["status"], "unknown")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
