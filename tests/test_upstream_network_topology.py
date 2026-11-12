"""Corsinvest cv4pve-report 1:1 network relationship regression fixtures."""
import json
import unittest
from pve_deepaudit.network_topology import build_network_topology, network_topology_checks


def rec(eid, value, state="ok"):
    return {"id": eid, "status": state, "truncated": False,
            "_stdout": json.dumps(value)}


class NetworkTopologyTests(unittest.TestCase):
    def test_bond_bridge_vm_lxc_vlan_and_no_address_disclosure(self):
        records = {"node-network": rec("1", [
            {"iface": "eno1", "type": "eth", "address": "192.0.2.10"},
            {"iface": "eno2", "type": "eth"},
            {"iface": "bond0", "type": "bond", "bond_slaves": "eno1 eno2"},
            {"iface": "vmbr0", "type": "bridge", "bridge_ports": "bond0",
             "bridge_vlan_aware": 1, "bridge_vids": "100-200"}])}
        guests = [{"type": "qemu", "vmid": "101", "config_evidence": "2",
                   "config": {"net0": "bridge=vmbr0,tag=123,firewall=1"}},
                  {"type": "lxc", "vmid": "102", "config_evidence": "3",
                   "config": {"net0": "name=eth0,bridge=vmbr0,tag=124"}}]
        out = build_network_topology(records, guests)
        self.assertEqual(out["status"], "observed")
        self.assertEqual([x["vlan_tag"] for x in out["guest_links"]], [123, 124])
        self.assertTrue(any(x["from"] == "bond0" and x["to"] == "vmbr0"
                            for x in out["edges"]))
        self.assertTrue(any(x["from"] == "eno2" and x["to"] == "bond0"
                            for x in out["edges"]))
        self.assertTrue(any(x["from"] == "vmbr0" and x["to"] == "qemu/101/net0"
                            for x in out["edges"]))
        self.assertNotIn("192.0.2.10", json.dumps(out))
        self.assertEqual(out["evidence_ids"], ["1", "2", "3"])
        self.assertEqual(out["guest_links"][0]["physical_uplink_candidates"],
                         ["eno1", "eno2"])
        self.assertEqual(out["guest_links"][0]["vlan_declared_on_bridge"], True)
        self.assertEqual(out["guest_links"][0]["uplink_scope"],
                         "configured-links-only-not-connectivity")
        self.assertEqual(network_topology_checks(out), [])

    def test_missing_config_is_partial_not_healthy(self):
        graph = build_network_topology({"node-network": rec("1", [
            {"iface": "vmbr0", "type": "bridge"}])}, [
            {"type": "qemu", "vmid": "101", "config": None}])
        self.assertEqual(graph["status"], "partial")
        self.assertEqual(network_topology_checks(graph)[0]["severity"], "unknown")

    def test_bad_tag_and_unknown_bridge_do_not_claim_connectivity(self):
        graph = build_network_topology({"node-network": rec("1", [
            {"iface": "vmbr0", "type": "bridge"}])}, [
            {"type": "lxc", "vmid": "222", "config_evidence": "2",
             "config": {"net0": "bridge=vmbr-missing,tag=9999"}}])
        self.assertEqual(graph["status"], "partial")
        self.assertIsNone(graph["guest_links"][0]["vlan_tag"])
        self.assertFalse(graph["guest_links"][0]["bridge_observed"])

    def test_api_error_fail_closed(self):
        graph = build_network_topology({
            "node-network": rec("1", [{"iface": "vmbr0"}], "error")}, [])
        self.assertEqual(graph["status"], "unavailable")
        self.assertEqual(graph["interfaces"], [])



    def test_missing_vlan_in_declaration_is_unknown_not_proven_failure(self):
        graph = build_network_topology({"node-network": rec("1", [
            {"iface": "vmbr0", "type": "bridge", "bridge_vlan_aware": 1,
             "bridge_vids": "2-20 100-200", "active": "1"}])}, [
            {"type": "qemu", "vmid": "101", "config_evidence": "2",
             "config": {"net0": "bridge=vmbr0,tag=300"}}])
        self.assertEqual(graph["status"], "partial")
        self.assertIs(graph["guest_links"][0]["vlan_declared_on_bridge"], False)
        self.assertIn("forwarding unverified", str(graph["missing"]))
        self.assertNotIn("unreachable", str(graph))

    def test_vlan_declaration_malformed_unknown_and_flags_strict(self):
        graph = build_network_topology({"node-network": rec("1", [
            {"iface": "vmbr0", "type": "bridge", "bridge_vids": "100-200;invalid",
             "bridge_vlan_aware": "unexpected", "active": 1.0}])}, [
            {"type": "lxc", "vmid": "101", "config_evidence": "2",
             "config": {"net0": "name=eth0,bridge=vmbr0,tag=123"}}])
        self.assertEqual(graph["status"], "partial")
        self.assertIsNone(graph["interfaces"][0]["declared_vlan_ranges"])
        self.assertIsNone(graph["interfaces"][0]["vlan_aware"])
        self.assertIsNone(graph["interfaces"][0]["active"])
        self.assertIsNone(graph["guest_links"][0]["vlan_declared_on_bridge"])

    def test_network_dependency_cycle_does_not_claim_uplink(self):
        graph = build_network_topology({"node-network": rec("1", [
            {"iface": "vmbr0", "type": "bridge", "bridge_ports": "vmbr1"},
            {"iface": "vmbr1", "type": "bridge", "bridge_ports": "vmbr0"}])}, [
            {"type": "qemu", "vmid": "202", "config_evidence": "2",
             "config": {"net0": "bridge=vmbr0"}}])
        self.assertEqual(graph["status"], "partial")
        self.assertEqual(graph["guest_links"][0]["physical_uplink_candidates"], [])
        self.assertIn("cycle", str(graph["missing"]))

    def test_isolated_bridge_is_not_incorrectly_reported_down(self):
        graph = build_network_topology({"node-network": rec("1", [
            {"iface": "vmbr1", "type": "bridge"}])}, [
            {"type": "lxc", "vmid": "301", "config_evidence": "2",
             "config": {"net0": "name=eth0,bridge=vmbr1"}}])
        self.assertEqual(graph["status"], "observed")
        self.assertEqual(graph["guest_links"][0]["physical_uplink_candidates"], [])
        self.assertEqual(graph["guest_links"][0]["uplink_scope"],
                         "configured-links-only-not-connectivity")


if __name__ == "__main__":
    unittest.main()
