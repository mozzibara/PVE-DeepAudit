import json
import unittest
from pve_deepaudit.collect import Collector
from pve_deepaudit.checks import findings_for
from pve_deepaudit.command import allowed


class DummyRunner:
    guest_enabled = False
    def __init__(self):
        self.calls = []
    def run(self, category, key, argv):
        self.calls.append(argv)
        result = {
            "id": f"{len(self.calls):04d}", "category": category,
            "name": key, "status": "unavailable", "_stdout": "",
            "_stderr": "", "truncated": False,
        }
        content = {
            "hostname": "pve.example.invalid\n",
            "nodes-list": json.dumps([{"node": "pve"}]),
            "resources": json.dumps([
                {"type": "qemu", "vmid": 101, "name": "VM", "status": "running"},
                {"type": "lxc", "vmid": 102, "name": "CT", "status": "stopped"},
            ]),
            "qm-list": "VMID NAME STATUS\n101 VM running",
            "pct-list": "VMID Status Lock Name\n102 stopped - CT",
            "lsblk": '{"blockdevices":[{"name":"sda","type":"disk"}]}',
            "mdstat": "Personalities : [raid1]\nmd0 : active raid1 sda[0] sdb[1]\n[2/2] [UU]",
        }
        if key in content:
            result["status"] = "ok"
            result["_stdout"] = content[key]
        elif key.endswith("config") or key.startswith("qemu-101-agent"):
            result["status"] = "ok"
            result["_stdout"] = "{}"
        return result


class CollectionTests(unittest.TestCase):
    def test_inventory_and_safe_guest_lifecycle(self):
        runner = DummyRunner()
        audit = Collector(runner)
        meta = audit.scan()
        self.assertEqual(meta["node"], "pve")
        self.assertEqual(len(meta["guests"]), 2)
        self.assertIn(("mdadm", "--detail", "/dev/md0"), runner.calls)
        self.assertIn(("smartctl", "-j", "-a", "-n", "standby", "/dev/sda"), runner.calls)
        self.assertFalse(any(cmd[:2] == ("pct", "exec") for cmd in runner.calls))
        self.assertFalse(any(cmd[:2] == ("qm", "start") for cmd in runner.calls))
        coverage = findings_for(audit)["coverage"]["guest-internal"]
        self.assertEqual(coverage["status"], "partial")

    def test_allow_qga_get_only(self):
        self.assertTrue(allowed((
            "pvesh", "get", "/nodes/pve/qemu/101/agent/get-fsinfo",
            "--output-format", "json")))
        self.assertFalse(allowed(("pvesh", "create",
                                  "/nodes/pve/qemu/101/agent/exec",
                                  "--output-format", "json")))


if __name__ == "__main__":
    unittest.main()
