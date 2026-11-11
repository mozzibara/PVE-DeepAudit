"""Regression tests for PVE snapshot provenance and USB / RAID identity.

Fixtures model Proxmox snapshot-list pseudo-entry, malformed metadata,
smartctl NAA/OUI/ID, synthetic WWN fragments, and inactive mdstat syntax.
"""
from datetime import datetime, timezone
import json
import unittest

from pve_deepaudit.collect import parse_snapshot_metadata
from pve_deepaudit.health import guest_checks
from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.topology import build_topology, topology_checks


def rec(key: str, value: object) -> dict:
    return {"id": key, "status": "ok", "truncated": False,
            "_stdout": json.dumps(value) if not isinstance(value, str) else value}


class SnapshotMetadataTests(unittest.TestCase):
    def test_current_pseudo_entry_is_not_missing_timestamp(self):
        entries, status = parse_snapshot_metadata([
            {"name": "current"},
            {"name": "safe-test", "snaptime": 1750000000, "vmstate": "0"},
            {"name": "memory-copy", "snaptime": "1750000100", "vmstate": "1"},
        ])
        self.assertEqual(status, "ok")
        self.assertEqual(len(entries), 2)
        self.assertFalse(entries[0]["includes_ram"])
        self.assertTrue(entries[1]["includes_ram"])
        self.assertNotIn("safe-test", json.dumps(entries))

    def test_bad_one_of_many_entries_downgrades_coverage(self):
        entries, status = parse_snapshot_metadata([
            {"name": "good", "snaptime": 1760000000},
            {"name": "missing-timestamp"},
            {"name": "timestamp-zero", "snaptime": 0},
            {"name": "current"},
            {"name": "invalid-bool", "snaptime": True},
        ])
        self.assertEqual(len(entries), 1)
        self.assertEqual(status, "partial:invalid-entries=3")

    def test_invalid_api_shape_or_excessive_count(self):
        self.assertEqual(parse_snapshot_metadata({"name": "foo"})[1], "invalid-response")
        self.assertEqual(parse_snapshot_metadata([{"name": "x"}] * 201)[1],
                         "truncated:snapshot-count")

    def test_stale_snapshot_checked_even_when_config_missing(self):
        now = datetime(2026, 11, 11, tzinfo=timezone.utc)
        age = int(now.timestamp()) - 60 * 86400
        guest = {"type": "qemu", "vmid": "101", "config": None,
                 "config_evidence": "3",
                 "snapshot_evidence": "4", "snapshot_status": "ok",
                 "snapshots": [{"name_hash": "abc123", "created_unix": age}]}
        findings = guest_checks([guest], now=now)
        ids = {f["rule_id"] for f in findings}
        self.assertIn("GUEST_CONFIG_UNKNOWN", ids)
        self.assertIn("GUEST_SNAPSHOT_STALE", ids)

    def test_future_date_is_not_silently_healthy(self):
        now = datetime(2026, 11, 11, tzinfo=timezone.utc)
        guest = {"type": "lxc", "vmid": "201",
                 "config": {"unprivileged": "1"},
                 "snapshot_status": "partial:invalid-entries=1",
                 "snapshot_evidence": "5",
                 "snapshots": [{"name_hash": "future", "created_unix":
                                int(now.timestamp()) + 86400}]}
        findings = guest_checks([guest], now=now)
        self.assertIn("GUEST_SNAPSHOT_UNKNOWN", [x["rule_id"] for x in findings])
        self.assertIn("GUEST_SNAPSHOT_TIMESTAMP_UNKNOWN",
                      [x["rule_id"] for x in findings])


class DiskIdentifierTests(unittest.TestCase):
    def test_complete_wwn_reconstructed_from_naa_oui_id(self):
        records = {
            "lsblk": rec("1", {"blockdevices": [
                {"type": "disk", "name": "sda"},
                {"type": "disk", "name": "sdb", "wwn": "0x5000c50000000001"}]}),
            "smart-sda": rec("2", {
                "serial_number": "PRIVATE-A",
                "wwn": {"naa": 5, "oui": 0x0c50, "id": 1},
                "smart_status": {"passed": True}}),
            "smart-sdb": rec("3", {
                "serial_number": "PRIVATE-B",
                "wwn": {"id": 1},
                "smart_status": {"passed": True}}),
        }
        disks = disk_metrics(records)
        # Matching complete WWNs must trigger collision safeguards; the final
        # fallback identities are intentionally different device-local paths.
        self.assertNotEqual(disks[0]["identity"], disks[1]["identity"])
        self.assertEqual([d["identity_confidence"] for d in disks],
                         ["collision", "collision"])
        self.assertTrue(all(d["identity"].startswith("device:") for d in disks))

    def test_incomplete_smart_wwn_id_falls_back_to_serial(self):
        records = {
            "lsblk": rec("1", {"blockdevices": [{"type": "disk", "name": "sda"}]}),
            "smart-sda": rec("2", {"serial_number": "serial-a",
                                   "wwn": {"id": 42}}),
        }
        disk = disk_metrics(records)[0]
        self.assertEqual(disk["identity_confidence"], "serial")
        self.assertTrue(disk["identity"].startswith("serial-sha256:"))

    def test_different_oui_does_not_merge_wwn(self):
        records = {
            "lsblk": rec("1", {"blockdevices": [
                {"type": "disk", "name": "sda"}, {"type": "disk", "name": "sdb"}]}),
            "smart-sda": rec("2", {"wwn": {"naa": 5, "oui": 1, "id": 2}}),
            "smart-sdb": rec("3", {"wwn": {"naa": 5, "oui": 2, "id": 2}}),
        }
        disks = disk_metrics(records)
        self.assertEqual([d["identity_confidence"] for d in disks],
                         ["wwn", "wwn"])
        self.assertNotEqual(disks[0]["identity"], disks[1]["identity"])


class MdAndUsbTests(unittest.TestCase):
    def test_inactive_array_without_level_is_detected(self):
        records = {
            "lsblk": rec("1", {"blockdevices": []}),
            "mdstat": rec("2", "md0 : inactive sda1[0](S) sdb1[1](S)\n"
                                "      998400 blocks super 1.2\n"),
        }
        graph = build_topology(records, [])
        self.assertEqual(graph["arrays"][0]["state"], "inactive")
        self.assertEqual(graph["arrays"][0]["level"], "unknown")
        self.assertEqual(graph["arrays"][0]["members"], ["sda1", "sdb1"])
        self.assertIn("MD_RAID_INACTIVE",
                      [x["rule_id"] for x in topology_checks(graph)])

    def test_degraded_membership_indicator_connected_to_array(self):
        records = {
            "lsblk": rec("1", {"blockdevices": []}),
            "mdstat": rec("2", "md1 : active raid1 sda1[0] sdb1[1]\n"
                                "    100 blocks [2/1] [U_]\n"),
        }
        graph = build_topology(records, [])
        self.assertEqual(graph["arrays"][0]["member_health"], "degraded")

    def test_usb_interface_descriptors_do_not_prove_uasp_driver(self):
        records = {
            "lsblk": rec("1", {"blockdevices": [
                {"type": "disk", "name": "sda", "tran": "usb"}]}),
            "mdstat": rec("2", ""),
            "udev-sda": rec("3", "ID_BUS=usb\nID_PATH=pci-00-usb-0:1\n"
                                 "ID_USB_INTERFACES=:080650:\n"),
        }
        graph = build_topology(records, [])
        node = graph["nodes"][0]
        self.assertEqual(node["udev_driver"], "unknown")
        self.assertEqual(node["uasp_status"], "unverified")
        self.assertEqual(node["usb_interfaces"], ":080650:")


if __name__ == "__main__":
    unittest.main()
