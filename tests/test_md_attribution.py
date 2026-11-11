"""Per-array attribution in mixed healthy/degraded mdstat output."""
import unittest

from pve_deepaudit.health import storage_checks


def record(text):
    return {"id": "0022", "status": "ok", "truncated": False,
            "_stdout": text}


class MdAttributionTests(unittest.TestCase):
    def test_degraded_md_arrays_get_distinct_targets(self):
        md = (
            "Personalities : [raid1]\n"
            "md0 : active raid1 sda1[0] sdb1[1]\n"
            "  100 blocks [2/2] [UU]\n\n"
            "md1 : active raid1 sdc1[0] sdd1[1]\n"
            "  100 blocks [2/1] [U_]\n\n"
            "md2 : active raid1 sde1[0] sdf1[1]\n"
            "  100 blocks [2/1] [_U]\n"
        )
        findings = storage_checks({"mdstat": record(md)})
        degraded = [f for f in findings if f["rule_id"] == "MD_RAID_DEGRADED"]
        self.assertEqual([x["target"] for x in degraded],
                         ["/dev/md1", "/dev/md2"])
        self.assertTrue(all(x["evidence_ids"] == ["0022"] for x in degraded))

    def test_orphan_status_line_does_not_claim_degraded_md(self):
        findings = storage_checks({"mdstat": record(
            "Personalities : [raid1]\n [2/1] [U_]\n")})
        self.assertFalse(any(x["rule_id"] == "MD_RAID_DEGRADED" for x in findings))


if __name__ == "__main__":
    unittest.main()
