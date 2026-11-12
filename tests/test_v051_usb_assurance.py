"""USB md-member ancestry and bridge health confidence regression tests."""
import json
import unittest
from pve_deepaudit.usb_assurance import usb_checks
from pve_deepaudit.metrics import disk_metrics

def r(key, obj):
    return {"id": key, "status": "ok", "truncated": False,
            "_stdout": obj if isinstance(obj, str) else json.dumps(obj)}

class USBAssuranceTests(unittest.TestCase):
    def test_usb_partition_as_md_member_warns_without_waking(self):
        records = {
            "lsblk": r("1", {"blockdevices": [
                {"name": "sda", "type": "disk", "tran": "usb",
                 "children": [{"name": "sda1", "type": "part"}]},
                {"name": "sdb", "type": "disk", "tran": "usb",
                 "children": [{"name": "sdb1", "type": "part"}]}]}),
            "mdstat": r("2", "md0 : active raid1 sda1[0] sdb1[1]\n   100 blocks [2/2] [UU]\n"),
            "udev-sda": r("3", "ID_BUS=usb\n"),
            "udev-sdb": r("4", "ID_BUS=usb\n"),
        }
        codes = {f["rule_id"] for f in usb_checks(records)}
        self.assertIn("USB_MD_RAID_TRANSPORT_RISK", codes)
        self.assertIn("USB_STABLE_IDENTITY_UNVERIFIED", codes)
        self.assertIn("USB_UASP_DRIVER_UNVERIFIED", codes)
        self.assertIn("USB_DISK_HEALTH_UNVERIFIED", codes)

    def test_no_md_member_means_no_claim_of_shared_power(self):
        records = {"lsblk": r("1", {"blockdevices": [
            {"name": "sda", "type": "disk", "tran": "usb"}]}),
            "mdstat": r("2", "")}
        codes = {f["rule_id"] for f in usb_checks(records)}
        self.assertNotIn("USB_MD_RAID_TRANSPORT_RISK", codes)

    def test_valid_sat_result_supersedes_fatal_primary(self):
        records = {
            "lsblk": r("1", {"blockdevices": [
                {"name": "sda", "type": "disk", "tran": "usb"}]}),
            "smart-sda": {**r("2", {"smartctl": {"exit_status": 2},
                                "smart_status": {"passed": True}}),
                           "returncode": 2},
            "smart-sat-sda": {**r("3", {"smartctl": {"exit_status": 0},
                                     "smart_status": {"passed": True},
                                     "serial_number": "test-sata-drive"}),
                              "returncode": 0},
        }
        disk = disk_metrics(records)[0]
        self.assertEqual(disk["smart_status"], "passed")
        self.assertEqual(disk["evidence_id"], "3")

if __name__ == "__main__":
    unittest.main()
