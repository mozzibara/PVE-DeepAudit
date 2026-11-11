"""Block topology and USB identity collision regressions."""
import json
import unittest

from pve_deepaudit.command import allowed
from pve_deepaudit.metrics import disk_metrics
from pve_deepaudit.topology import build_topology, topology_checks


def record(eid, stdout, status="ok"):
    return {"id": eid, "_stdout": stdout, "status": status, "truncated": False}


class StorageTopologyTests(unittest.TestCase):
    def test_two_usb_disks_and_md_raid_graph(self):
        records = {
            "lsblk": record("1", json.dumps({"blockdevices": [
                {"name": "sda", "type": "disk", "tran": "usb", "size": 4_000_000_000_000,
                 "children": [{"name": "sda1", "type": "part", "children": [
                     {"name": "md0", "type": "raid1", "mountpoint": "/mnt/nas"}]}]},
                {"name": "sdb", "type": "disk", "tran": "usb", "size": 4_000_000_000_000,
                 "children": [{"name": "sdb1", "type": "part", "children": [
                     {"name": "md0", "type": "raid1", "mountpoint": "/mnt/nas"}]}]},
            ]})),
            "mdstat": record("2", "md0 : active raid1 sda1[0] sdb1[1]\n[2/2] [UU]"),
            "udev-sda": record("3", "ID_BUS=usb\nID_PATH=pci-0000:00-usb-0:1\nID_USB_DRIVER=uas"),
            "udev-sdb": record("4", "ID_BUS=usb\nID_PATH=pci-0000:00-usb-0:2\nID_USB_DRIVER=uas"),
        }
        graph = build_topology(records, [])
        self.assertEqual(graph["status"], "observed")
        self.assertEqual(len(graph["arrays"]), 1)
        self.assertEqual(set(graph["arrays"][0]["members"]), {"sda1", "sdb1"})
        self.assertTrue(any(edge["from"] == "/dev/sda1" and edge["to"] == "/dev/md0"
                            for edge in graph["edges"]))
        disks = [d for d in graph["nodes"] if d["type"] == "disk"]
        self.assertEqual({d["udev_driver"] for d in disks}, {"uas"})
        self.assertFalse(any("ID_PATH=" in str(d) for d in disks))

    def test_duplicate_bridge_serial_disables_history_matching(self):
        records = {
            "lsblk": record("1", json.dumps({"blockdevices": [
                {"name": "sda", "type": "disk", "tran": "usb"},
                {"name": "sdb", "type": "disk", "tran": "usb"}]})),
            "smart-sda": record("2", json.dumps({
                "serial_number": "SYNTHETIC", "smart_status": {"passed": True}})),
            "smart-sdb": record("3", json.dumps({
                "serial_number": "SYNTHETIC", "smart_status": {"passed": True}})),
            "mdstat": record("4", ""),
        }
        metrics = disk_metrics(records)
        self.assertEqual([m["identity_confidence"] for m in metrics],
                         ["collision", "collision"])
        graph = build_topology(records, metrics)
        self.assertTrue(any(f["rule_id"] == "DISK_IDENTITY_COLLISION"
                            for f in topology_checks(graph)))

    def test_udevadm_is_get_only(self):
        self.assertTrue(allowed(("udevadm", "info", "--query=property",
                                 "--name=/dev/sda")))
        self.assertFalse(allowed(("udevadm", "trigger",
                                  "--name=/dev/sda")))
        self.assertFalse(allowed(("udevadm", "info", "--query=property",
                                  "--name=/dev/../sda")))

    def test_missing_lsblk_never_success(self):
        graph = build_topology({}, [])
        self.assertEqual(graph["status"], "unavailable")
        self.assertEqual(graph["nodes"], [])


if __name__ == "__main__":
    unittest.main()
