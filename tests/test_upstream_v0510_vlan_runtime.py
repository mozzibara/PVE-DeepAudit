"""Bounded Linux bridge VLAN observation vs declared PVE VLANs."""
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.bridge_vlan_runtime import (
    project_bridge_vlans, runtime_bridge_vlans
)
from pve_deepaudit.command import allowed, SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.network_topology import build_network_topology


def rec(eid, payload, status="ok"):
    return {"id": eid, "status": status, "truncated": False,
            "_stdout": json.dumps(payload)}


def network_records(tag=100):
    return {
        "node-network": rec("1", [
            {"iface": "eno1", "type": "eth"},
            {"iface": "vmbr0", "type": "bridge", "bridge_ports": "eno1",
             "bridge_vlan_aware": 1, "bridge_vids": "100-200"}]),
        "bridge-vlan-runtime": rec("2", {
            "status": "kernel-observed",
            "interfaces": [{"name": "vmbr0", "vlan_ranges": [[100, 125]]}],
            "interface_count": 1,
        }),
    }


class BridgeVlanRuntimeTests(unittest.TestCase):
    def test_project_disallows_mac_ip_comments_and_unexpected_fields(self):
        raw = json.dumps([{
            "ifname": "vmbr0", "vlans": [
                {"vlan": 100, "vlanEnd": 125, "flags": ["PVID", "Egress Untagged"]}],
            "address": "192.0.2.1", "label": "SECRET-VLAN-ANNOTATION",
            "permaddr": "aa:bb:cc:dd:ee:ff"
        }])
        out = project_bridge_vlans(raw)
        self.assertIsNotNone(out)
        self.assertNotIn("SECRET-VLAN-ANNOTATION", out)
        self.assertNotIn("192.0.2.1", out)
        self.assertNotIn("aa:bb", out)
        self.assertEqual(json.loads(out)["interfaces"][0]["vlan_ranges"], [[100, 125]])

    def test_unknown_shapes_fail_closed_without_raw_evidence(self):
        invalid = [
            {"not-a-list": 1},
            [{"ifname": "vmbr0", "vlans": [{"vlan": True}]}],
            [{"ifname": "vmbr0", "vlans": [{"vlan": 4095}]}],
            [{"ifname": "vmbr0", "vlans": [{"vlan": 200, "vlanEnd": 100}]}],
            [{"ifname": "vmbr0", "vlans": "not-an-array"}],
            [{"ifname": "rm -rf /", "vlans": []}],
            [False],
        ]
        for obj in invalid:
            with self.subTest(value=obj):
                self.assertIsNone(project_bridge_vlans(json.dumps(obj)))

    def test_guest_tag_against_declared_and_kernel_self_membership_only(self):
        records = network_records()
        guests = [{"type": "qemu", "vmid": "101", "config_evidence": "3",
                   "config": {"net0": "bridge=vmbr0,tag=110"}}]
        graph = build_network_topology(records, guests)
        self.assertEqual(graph["guest_links"][0]["vlan_declared_on_bridge"], True)
        self.assertEqual(graph["guest_links"][0]["vlan_in_kernel_bridge_self_membership"], True)
        self.assertEqual(graph["runtime_vlan"]["status"], "kernel-observed")
        self.assertEqual(graph["evidence_ids"], ["1", "2", "3"])
        self.assertNotIn("packet-reachable", json.dumps(graph))
        self.assertIn("not-guest-packet-path", graph["runtime_vlan"]["scope"])

    def test_missing_kernel_membership_is_not_guest_disconnect_verdict(self):
        records = network_records()
        graph = build_network_topology(records, [
            {"type": "lxc", "vmid": "102", "config_evidence": "3",
             "config": {"net0": "bridge=vmbr0,tag=150"}}])
        self.assertEqual(graph["guest_links"][0]["vlan_in_kernel_bridge_self_membership"], False)
        self.assertNotIn("unreachable", json.dumps(graph))
        records["bridge-vlan-runtime"]["status"] = "error"
        graph = build_network_topology(records, [
            {"type": "lxc", "vmid": "102", "config_evidence": "3",
             "config": {"net0": "bridge=vmbr0,tag=150"}}])
        self.assertIsNone(graph["guest_links"][0]["vlan_in_kernel_bridge_self_membership"])
        self.assertEqual(graph["runtime_vlan"]["status"], "unavailable")

    def test_strict_read_only_allowlist_no_vlan_changes(self):
        self.assertTrue(allowed(("bridge", "-j", "vlan", "show")))
        for argv in (("bridge", "vlan", "add", "dev", "eno1", "vid", "50"),
                     ("bridge", "-j", "vlan", "add"),
                     ("bridge", "-j", "vlan", "del"),
                     ("bridge", "-j", "vlan", "show", "dev", "eno1")):
            self.assertFalse(allowed(argv))

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/sbin/bridge")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_runner_drops_raw_fields_before_persistence(self, capture, which):
        capture.return_value = (json.dumps([{
            "ifname": "vmbr0", "vlans": [{"vlan": 100}],
            "credentials": "TOP-SECRET-IN-RAW-RESPONSE"}]), "", 0, False, False)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            recd = SafeRunner(store).run(
                "host", "bridge-vlan-runtime", ("bridge", "-j", "vlan", "show"))
            self.assertEqual(recd["status"], "ok")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("TOP-SECRET-IN-RAW-RESPONSE", body)
            self.assertIn("kernel-observed", body)
            self.assertEqual(runtime_bridge_vlans(
                {"bridge-vlan-runtime": recd})["status"], "kernel-observed")

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/sbin/bridge")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_runner_rejects_unparseable_bridge_output_without_leak(self, capture, which):
        capture.return_value = (json.dumps([{"ifname": "vmbr0", "vlans": [
            {"vlan": "SECRET-NOT-VALID"}], "notes": "PRIVATE-STRING"}]),
            "PRIVATE-STDERR", 0, False, False)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            recd = SafeRunner(store).run(
                "host", "bridge-vlan-runtime", ("bridge", "-j", "vlan", "show"))
            self.assertEqual(recd["status"], "error")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("PRIVATE-STRING", body)
            self.assertNotIn("PRIVATE-STDERR", body)


if __name__ == "__main__":
    unittest.main()
