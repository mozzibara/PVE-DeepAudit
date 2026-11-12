"""Remaining 13 source-inspired negative contracts of the 40-case Top10 set.

Codex CX02/CX03 are *unproven-live-acceptance* assertions, not sandbox
penetration tests. megaraid transport is intentionally denied in this version.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pve_deepaudit.ai import analyze, codex_cli_contract, CODEX_READONLY_EXEC_ARGS
from pve_deepaudit.command import allowed, SafeRunner
from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.health import guest_checks, smart_checks
from pve_deepaudit.network_topology import build_network_topology
from pve_deepaudit.sdn_assurance import project_sdn_response, sdn_relationships
from pve_deepaudit.qga_assurance import project_qga_get
from pve_deepaudit.evidence import EvidenceStore


def rec(identifier, body, status="ok", rc=0):
    return {"id": identifier, "status": status, "returncode": rc,
            "truncated": False, "_stdout": json.dumps(body)}


class ExporterRemaining(unittest.TestCase):
    def test_exp01_megaraid_channels_not_assumed_distinct_without_supported_probe(self):
        # Device selectors that the project does not understand remain denied.
        for selector in ("megaraid,0", "megaraid,1"):
            self.assertFalse(allowed(("smartctl", "-j", "-a", "-d", selector, "/dev/sda")))

    def test_exp02_explicit_sat_fallback_preserves_spindown_safety(self):
        records = {
            "lsblk": rec("1", {"blockdevices": [
                {"name": "sda", "type": "disk", "tran": "usb"}]}),
            "smart-sda": rec("2", {"smart_status": {"passed": False}}, status="error", rc=2),
            "smart-sat-sda": rec("3", {"device": {"protocol": "ATA"},
                "smart_status": {"passed": True},
                "ata_smart_attributes": {"table": [{"id": 197, "raw": {"value": 0}}]}})
        }
        disks = disk_metrics(records)
        self.assertEqual(disks[0]["smart_status"], "passed")
        self.assertEqual(disks[0]["evidence_id"], "3")
        self.assertTrue(allowed(("smartctl", "-j", "-a", "-n", "standby",
                                 "-d", "sat", "/dev/sda")))

    def test_exp03_independent_scsi_grown_and_uncorrected_counter(self):
        records = {
            "lsblk": rec("1", {"blockdevices": [{"name": "sda", "type": "disk"}]}),
            "smart-sda": rec("2", {
                "device": {"protocol": "SCSI"},
                "smart_status": {"passed": True}, "scsi_grown_defect_list": 5,
                "scsi_error_counter_log": {
                    "read": {"total_uncorrected_errors": 0},
                    "write": {"total_uncorrected_errors": 3}}})
        }
        disk = disk_metrics(records)[0]
        self.assertEqual(disk["scsi"], {
            "grown_defect_list": 5, "read_uncorrected": 0, "write_uncorrected": 3})
        self.assertIn("SMART_SCSI_UNCORRECTED",
                      {f["rule_id"] for f in smart_checks(records)})


class NetworkRemaining(unittest.TestCase):
    def projected(self, name, rows, identifier):
        projected = project_sdn_response(name, json.dumps(rows))
        self.assertIsNotNone(projected)
        return rec(identifier, json.loads(projected))

    def test_net01_orphan_vnet_zone_no_mutation(self):
        records = {"sdn-zones": self.projected("sdn-zones", [{"zone": "zone-a"}], "1"),
                   "sdn-vnets": self.projected("sdn-vnets",
                                                [{"vnet": "vnet-b", "zone": "zone-removed"}], "2")}
        output = sdn_relationships(records, ["vnet-b"])
        self.assertEqual(output["status"], "observed-partial")
        self.assertEqual(len(output["orphaned_vnet_hashes"]), 1)
        self.assertFalse(output["reachability_proven"])
        self.assertNotIn("zone-removed", json.dumps(output))

    def test_net02_trunk_outside_declared_range_is_candidate_only(self):
        graph = build_network_topology({"node-network": rec("1", [
            {"iface": "vmbr0", "type": "bridge", "bridge_vlan_aware": 1,
             "bridge_vids": "100-150"}])}, [
            {"type": "qemu", "vmid": "101", "config_evidence": "2",
             "config": {"net0": "virtio=private,bridge=vmbr0,trunks=100;200"}}])
        self.assertEqual(graph["guest_links"][0]["trunks_missing_in_declared_bridge"], [200])
        self.assertEqual(graph["status"], "partial")
        self.assertNotIn("unreachable", json.dumps(graph))

    def test_net03_self_vs_tap_kernel_membership_remain_separate(self):
        kernel = {"status": "kernel-observed", "interfaces": [
            {"name": "vmbr0", "vlan_ranges": [[100, 100]]},
            {"name": "tap101i0", "vlan_ranges": [[200, 200]]}]}
        graph = build_network_topology({
            "node-network": rec("1", [{"iface": "vmbr0", "type": "bridge",
                                       "bridge_vlan_aware": 1, "bridge_vids": "100-200"}]),
            "bridge-vlan-runtime": rec("2", kernel)}, [
            {"type": "qemu", "vmid": "101", "config_evidence": "3",
             "config": {"net0": "virtio=private,bridge=vmbr0,tag=200"}}])
        g = graph["guest_links"][0]
        self.assertFalse(g["vlan_in_kernel_bridge_self_membership"])
        self.assertTrue(g["vlan_in_kernel_guest_port_membership"])
        self.assertTrue(g["guest_port_kernel_observed"])

    def test_net04_missing_sdn_permission_unknown_not_static_loss(self):
        graph = build_network_topology({
            "node-network": rec("1", [{"iface": "vmbr0", "type": "bridge"}]),
            "sdn-vnets": rec("2", {"error": "PRIVATE"}, status="error")}, [])
        self.assertEqual(graph["status"], "observed")
        self.assertEqual(graph["sdn"]["status"], "unknown")
        self.assertNotIn("PRIVATE", json.dumps(graph))


class QgaRemaining(unittest.TestCase):
    def test_qga01_agent_disabled_or_unobserved_is_unknown(self):
        guest = {"type": "qemu", "vmid": "101", "status": "running",
                 "config": {"agent": "0"}, "config_evidence": "1"}
        codes = {x["rule_id"] for x in guest_checks([guest])}
        self.assertIn("QGA_COVERAGE_UNKNOWN", codes)

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_qga04_raw_network_ip_mac_user_serial_removed_before_storage(self, capture, which):
        secret = "SENSITIVE_IP_MAC_USER_DISK"
        capture.return_value = (json.dumps({"result": [
            {"name": secret, "hardware-address": "aa:bb:cc:dd:ee:ff",
             "ip-addresses": [{"ip-address": "192.0.2.123"}],
             "username": secret, "serial": secret}]}), "", 0, False, False)
        with tempfile.TemporaryDirectory() as root:
            store = EvidenceStore(Path(root))
            runner = SafeRunner(store)
            record = runner.run("guest", "qemu-101-agent-interfaces",
                                ("pvesh", "get",
                                 "/nodes/pve/qemu/101/agent/network-get-interfaces",
                                 "--output-format", "json"))
            self.assertEqual(record["status"], "ok")
            self.assertEqual(json.loads(record["_stdout"])["items_observed"], 1)
            archive = " ".join((store.path / x["path"]).read_text()
                               for x in store.manifest())
            self.assertNotIn(secret, archive)
            self.assertNotIn("192.0.2.123", archive)
            self.assertNotIn("aa:bb:cc:dd:ee:ff", archive)
            self.assertIsNone(project_qga_get("interfaces", json.dumps({"result": "bad"})))


class CodexRemaining(unittest.TestCase):
    def example_report(self, temp):
        output = Path(temp) / "report.json"
        output.write_text(json.dumps({"coverage": {}, "findings": [],
                                      "summary": {"guests": []}}))
        return output

    @patch("pve_deepaudit.ai.os.geteuid", return_value=1000)
    @patch("pve_deepaudit.ai.shutil.which", return_value="/usr/bin/codex")
    @patch("pve_deepaudit.ai._bounded_codex", return_value=("", "unsupported option", 2))
    def test_cx01_unsupported_cli_flags_do_not_fallback_to_unsafe_flags(self, child, which, geteuid):
        with tempfile.TemporaryDirectory() as root:
            report = self.example_report(root)
            with self.assertRaises(RuntimeError):
                analyze(report)
            self.assertFalse((report.parent / "ai-analysis.md").exists())
            self.assertEqual(child.call_count, 1)
            self.assertEqual(tuple(child.call_args.args[0][1:]), CODEX_READONLY_EXEC_ARGS)

    def test_cx02_policy_test_cannot_prove_os_decoy_file_blocking(self):
        contract = codex_cli_contract()
        self.assertTrue(contract["allowed"])
        self.assertFalse(contract["os_sandbox_proven"])
        self.assertFalse(contract["credential_isolation_proven"])

    def test_cx03_unavailable_os_sandbox_stays_unverified(self):
        contract = codex_cli_contract()
        self.assertFalse(contract["network_block_proven"])
        self.assertNotEqual(contract["status"], "proven")
        self.assertFalse(codex_cli_contract(("exec", "--dangerously-bypass-approvals-and-sandbox"))["allowed"])

    @patch("pve_deepaudit.ai.os.geteuid", return_value=1000)
    @patch("pve_deepaudit.ai.shutil.which", return_value="/usr/bin/codex")
    @patch("pve_deepaudit.ai._bounded_codex", return_value=("", "unsupported", 1))
    def test_cx04_external_env_tokens_not_forwarded_user_config_ignored(self, child, which, geteuid):
        with tempfile.TemporaryDirectory() as root:
            report = self.example_report(root)
            with patch.dict(os.environ, {"OPENAI_API_KEY": "HIDDEN_KEY",
                                         "CUSTOM_MCP_SECRET": "HIDDEN_MCP"}, clear=False):
                with self.assertRaises(RuntimeError):
                    analyze(report)
            env = child.call_args.kwargs["env"]
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertNotIn("CUSTOM_MCP_SECRET", env)
            self.assertIn("--ignore-user-config", child.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
