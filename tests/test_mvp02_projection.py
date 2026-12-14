"""Synthetic, non-identifying MVP02 unit tests; not actual TEST-01 replay."""
import base64
import json
import unittest

from pve_deepaudit.mvp02_projection import (
    application_applicability, block_inventory, qga_completion,
    systemd_coverage, unit_name,
)


def qga(**kwargs):
    return json.dumps(dict(exited=1, exitcode=0, **kwargs)).encode()


class ProjectionTests(unittest.TestCase):
    def test_t01_optional_flags_text_and_base64(self):
        self.assertEqual(qga_completion(qga(**{"out-data": "Linux synthetic"}), encoding="pve-text"), ("SUCCESS", "Linux synthetic"))
        self.assertEqual(qga_completion(qga(**{"out-data": base64.b64encode(b"synthetic").decode(), "err-truncated": False}), encoding="qga-base64"), ("SUCCESS", "synthetic"))

    def test_t01_strict_negatives(self):
        for raw in (b'{"exited":1,"exitcode":0,"out-data":"a","out-data":"b"}', qga(**{"out-data": "a", "out-truncated": None}), qga(**{"out-data": "a", "signal": 9}), qga(**{"out-data": "a", "pid": True}), qga(), qga(**{"out-data": "\x00"}), b'{"exited":1,"exitcode":0,"out-data":"a","extra":0}', b'{}', b'x'*120001):
            with self.subTest(raw=raw[:100]):
                self.assertEqual(qga_completion(raw, encoding="pve-text"), ("UNKNOWN", None))
        self.assertEqual(qga_completion(qga(**{"out-data": "!"}), encoding="qga-base64"), ("UNKNOWN", None))
        self.assertEqual(qga_completion(qga(**{"out-data": "a"}), encoding="auto"), ("UNKNOWN", None))
        self.assertEqual(qga_completion(qga(**{"out-data": "a", "err-truncated": 1}), encoding="pve-text"), ("GUEST_OUTPUT_TRUNCATED", None))
        self.assertEqual(qga_completion(b'{"exited":true,"exitcode":1,"out-data":""}', encoding="pve-text"), ("COMMAND_FAILED", None))
        self.assertEqual(qga_completion(b'{"exited":true,"exitcode":1,"err-data":{}}', encoding="pve-text"), ("UNKNOWN", None))

    def test_t02_typed_unit_field(self):
        for name in ("credential-agent.service", "token-helper.service", "secret-store.service", "password-agent.service", "getty@tty1.service", "getty@.service", r"foo\x2dbar.service", "dbus-org.example.service", "api-key-agent.service", "auth:helper.service", "private-key-helper.service"):
            self.assertEqual(unit_name(name, kind="service"), name)
        for name in ("bad/unit.service", "a=secret.service", "foo@bar@baz.service", r"foo\x00.service", r"foo\xyz.service", "@.service", "foo\n.service", "foo.timer", "a"*256+".service"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                unit_name(name, kind="service")

    def test_t03_applicability(self):
        def packages(names, status="observed"):
            return dict(manager="deb", status=status, malformed=0, packages=[dict(name=n, architecture="amd64", version="1.0") for n in names])
        def classify(p, complete=True, state="OBSERVED"):
            return application_applicability(p, ("docker.io", "docker-ce"), complete=complete, capture_state=state)
        self.assertEqual(classify(packages(["docker.io:amd64"])), "ELIGIBLE")
        self.assertEqual(classify(packages(["other"])), "NOT_APPLICABLE")
        self.assertEqual(classify(packages(["other"]), False), "UNKNOWN")
        self.assertEqual(classify(packages(["other"], "partial")), "UNKNOWN")
        self.assertEqual(classify(packages(["other"]), state="ACCESS_UNAVAILABLE"), "UNKNOWN")
        self.assertEqual(classify(packages(["other", "other"])), "UNKNOWN")
        self.assertEqual(classify(dict(packages(["other"]), malformed=2)), "UNKNOWN")

    def test_t04_independent_timer(self):
        result = systemd_coverage(service_files="PARTIAL", service_units="OBSERVED", timer_files="OBSERVED", timer_units="OBSERVED")
        self.assertEqual((result["services"], result["timers"]), ("PARTIAL", "OBSERVED"))
        self.assertEqual(result["sources"]["service_files"], "PARTIAL")
        with self.assertRaises(ValueError):
            systemd_coverage(service_files="SUCCESS", service_units="OBSERVED", timer_files="OBSERVED", timer_units="OBSERVED")

    def test_t05_virtual_and_aliases(self):
        data = {"blockdevices": [dict(name="sda", kname="sda", type="disk", tran="usb", children=[dict(name="sda1", kname="sda1", type="part")]), *[dict(name=f"zd{i}", kname=f"zd{i}", type="disk") for i in range(4)], dict(name="dm-0", kname="dm-0", type="lvm"), dict(name="vda", kname="vda", type="disk", tran="virtio"), dict(name="mystery", type="disk")]}
        result = block_inventory(data)
        rows = result["rows"]
        self.assertEqual(sum(r["family"] == "ZFS_ZVOL" for r in rows), 4)
        self.assertEqual(sum(r["smart_candidate"] for r in rows), 1)
        self.assertEqual(rows[1]["parent_index"], 0)
        self.assertFalse(result["full_inventory_verified"])
        data["blockdevices"].append(dict(name="alias", kname="sda", type="disk", tran="usb"))
        self.assertFalse(any(r["smart_candidate"] for r in block_inventory(data)["rows"]))
        with self.assertRaises(ValueError):
            block_inventory({"blockdevices": [dict(name="bad/path", type="disk")]})


if __name__ == "__main__":
    unittest.main()
