"""Independent R32 HMAC domain regression witnesses (synthetic, Legacy scope)."""
import hashlib
import hmac
import json
import unittest

from pve_deepaudit.portable_persistence import project_report
from pve_deepaudit.privacy_projection import (
    project_node_disks, project_portable_report, project_udev,
)


def expected_tag(key, domain, value):
    return hmac.new(key, domain.encode() + b"\0" + value.encode(),
                    hashlib.sha256).hexdigest()[:32]


class IndependentHmacOracleTests(unittest.TestCase):
    """Literal domains and stdlib oracle, not a second call to the producer."""

    def test_udev_path_domain(self):
        private = "pci-0000:00:14.0-usb-0:3:1.0-scsi-0:0:0:0"
        raw = "ID_BUS=usb\nID_USB_DRIVER=uas\nID_PATH=" + private
        for key in (b"A" * 32, b"B" * 32):
            with self.subTest(key=key[:1]):
                projected = dict(line.split("=", 1) for line in
                                 project_udev(raw, key).splitlines())
                self.assertEqual(projected, {
                    "ID_BUS": "usb", "ID_USB_DRIVER": "uas",
                    "ID_PATH_HMAC": expected_tag(key, "udev-path", private),
                })

    def test_node_disk_serial_and_wwn_domains(self):
        raw = json.dumps([{"devpath": "/dev/sda", "type": "hdd",
                           "serial": "synthetic-disk", "wwn": "5000c5001234abcd",
                           "size": 4096, "notes": "synthetic-private"}])
        for key in (b"A" * 32, b"B" * 32):
            with self.subTest(key=key[:1]):
                self.assertEqual(json.loads(project_node_disks(raw, key)), [{
                    "devpath": "/dev/sda", "type": "hdd", "size": 4096,
                    "serial_hmac": expected_tag(key, "serial", "synthetic-disk"),
                    "wwn_hmac": expected_tag(key, "wwn", "5000c5001234abcd"),
                }])

    def test_portable_disk_identity_domain_and_three_way_join(self):
        raw = "serial-sha256:" + "a" * 24
        report = {"summary": {"guests": []}, "metrics": {"disks": [{
            "identity": raw, "device": "/dev/sda"}]},
            "topology": {"nodes": [{"identity": raw, "device": "/dev/sda"}]},
            "findings": [{"target": raw}]}
        for key in (b"A" * 32, b"B" * 32):
            with self.subTest(key=key[:1]):
                projected = project_portable_report(report, key)
                expected = "serial-hmac:" + expected_tag(key, "identity", raw)
                self.assertEqual([projected["metrics"]["disks"][0]["identity"],
                                  projected["topology"]["nodes"][0]["identity"],
                                  projected["findings"][0]["target"]], [expected] * 3)
                self.assertIs(projected["metrics"]["disks"][0]
                              ["cross_run_identity_comparable"], False)
                self.assertNotIn(raw, json.dumps(projected))
        self.assertEqual(report["metrics"]["disks"][0]["identity"], raw)

    def test_portable_numeric_vmid_domain(self):
        for key in (b"A" * 32, b"B" * 32):
            with self.subTest(key=key[:1]):
                payload = {"summary": {"guests": [{"vmid": 101}]}}
                self.assertEqual(project_report(payload, key), {"summary": {
                    "guests": [{"vmid": "id-hmac:" + expected_tag(key, "vmid", "101")}]}})


if __name__ == "__main__":
    unittest.main()
