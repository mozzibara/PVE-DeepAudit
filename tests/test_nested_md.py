"""Regression cases for nested md RAID assembly and explicit fault flags."""
import json
import unittest

from pve_deepaudit.topology import build_topology, topology_checks


def rec(identifier: str, stdout: str):
    return {"id": identifier, "status": "ok",
            "truncated": False, "_stdout": stdout}


class NestedMdRaidTests(unittest.TestCase):
    def test_inactive_array_with_nested_md_members(self):
        mdstat = (
            "Personalities : [raid1] [raid0]\n"
            "md0 : inactive md6[5] md5[4] md1[0]\n"
            "      585149952 blocks super 1.2\n\n"
            "md6 : active raid1 sda1[0] sdb1[1]\n"
            "      195181376 blocks super 1.2 [2/2] [UU]\n\n"
            "md5 : active raid1 sdc1[0] sdd1[1]\n"
            "      195181376 blocks super 1.2 [2/2] [UU]\n\n"
            "md1 : active raid1 sde1[0] sdf1[1]\n"
            "      195181376 blocks super 1.2 [2/2] [UU]\n"
        )
        graph = build_topology({
            "lsblk": rec("1", json.dumps({"blockdevices": []})),
            "mdstat": rec("2", mdstat),
        }, [])
        self.assertEqual(graph["arrays"][0]["level"], "unknown")
        self.assertEqual(graph["arrays"][0]["members"], ["md1", "md5", "md6"])
        relationships = {(e["from"], e["to"]) for e in graph["edges"]}
        self.assertIn(("/dev/md6", "/dev/md0"), relationships)
        self.assertIn(("/dev/md5", "/dev/md0"), relationships)
        self.assertIn(("/dev/md1", "/dev/md0"), relationships)
        nodes = {n["device"]: n for n in graph["nodes"]}
        self.assertEqual(nodes["/dev/md6"]["type"], "raid1")
        self.assertIn("MD_RAID_INACTIVE",
                      {f["rule_id"] for f in topology_checks(graph)})

    def test_faulty_member_is_critical_and_spare_is_not(self):
        graph = build_topology({
            "lsblk": rec("1", '{"blockdevices":[]}'),
            "mdstat": rec("2", "md1 : active raid1 sda1[0](F) sdb1[1] sdc1[2](S)\n"
                               "  100 blocks [2/1] [_U]\n"),
        }, [])
        array = graph["arrays"][0]
        self.assertEqual(array["member_flags"]["sda1"], "faulty")
        self.assertEqual(array["member_flags"]["sdc1"], "spare")
        faults = [f for f in topology_checks(graph)
                  if f["rule_id"] == "MD_RAID_FAULTY_MEMBER"]
        self.assertEqual(len(faults), 1)
        self.assertEqual(faults[0]["target"], "/dev/md1/member/sda1")

    def test_self_reference_downgrades_topology_and_blocks_edge(self):
        graph = build_topology({
            "lsblk": rec("1", '{"blockdevices":[]}'),
            "mdstat": rec("2", "md0 : inactive md0[0]\n"
                               "  100 blocks super 1.2\n"),
        }, [])
        self.assertEqual(graph["status"], "partial")
        self.assertFalse(any(e["from"] == e["to"] for e in graph["edges"]))


if __name__ == "__main__":
    unittest.main()
