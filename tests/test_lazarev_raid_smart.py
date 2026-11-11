"""MD RAID progress and smartctl standby/open-failure evidence fixtures.

Modeled after the Linux /proc/mdstat and smartctl JSON shapes in
Lazarev-Cloud/proxmox-prometheus-exporter, without copying upstream code.
"""
import json
import unittest

from pve_deepaudit.mdraid_state import mdraid_metrics, mdraid_checks
from pve_deepaudit.smart_state import is_explicit_standby, smart_exit_bits
from pve_deepaudit.health import smart_checks
from pve_deepaudit.metrics import disk_metrics


def evidence(raw, status="ok", rc=0, eid="0042"):
    return {"id": eid, "_stdout": raw, "status": status,
            "truncated": False, "returncode": rc}


def md(text):
    return mdraid_metrics({"mdstat": evidence(text)})


def smart_json(payload, rc=2, name="sdd"):
    return {f"smart-{name}": evidence(json.dumps(payload),
        status="error" if rc else "ok", rc=rc)}


def disk_records(payload, rc=2, name="sdd"):
    data = smart_json(payload, rc=rc, name=name)
    data["lsblk"] = evidence(json.dumps({
        "blockdevices": [{"name": name, "type": "disk",
                          "tran": "usb", "size": 4000000000000}]}), eid="0001")
    return data


class MdadmParsingTests(unittest.TestCase):
    def test_healthy_multiple_arrays(self):
        info = md("Personalities : [raid1]\n"
                  "md0 : active raid1 sdb1[1] sda1[0]\n"
                  "      1046528 blocks super 1.2 [2/2] [UU]\n"
                  "md1 : active raid0 sdc[1] sdd[0]\n"
                  "      122880 blocks super 1.2 512K chunks\n"
                  "unused devices: <none>\n")
        self.assertEqual(info["status"], "observed")
        self.assertEqual(len(info["arrays"]), 2)
        a = info["arrays"][0]
        self.assertEqual(a["level"], "raid1")
        self.assertEqual(a["in_sync"], 2)
        self.assertEqual(a["degraded"], 0)
        self.assertEqual(a["member_bitmap"], "UU")
        self.assertEqual(mdraid_checks(info), [])

    def test_raid5_recovery_with_failed_member_and_spare(self):
        info = md("md2 : active raid5 sdf1[5](S) sde1[4] sdd1[3] sdc1[2](F) sdb1[1] sda1[0]\n"
                  "  5860147200 blocks super 1.2 [4/3] [UU_U]\n"
                  "  [===>.................] recovery = 17.4% (340047488/1953382400) finish=148.6min speed=180883K/sec\n")
        array = info["arrays"][0]
        self.assertEqual(array["members_failed"], 1)
        self.assertEqual(array["members_spare"], 1)
        self.assertEqual(array["required"], 4)
        self.assertEqual(array["degraded"], 1)
        self.assertEqual(array["action"], "recovery")
        self.assertEqual(array["progress_percent"], 17.4)
        self.assertEqual(array["speed_kib_per_s"], 180883)
        findings = mdraid_checks(info)
        self.assertEqual([f["rule_id"] for f in findings], ["MD_ARRAY_MAINTENANCE"])
        self.assertEqual(findings[0]["severity"], "info")
        self.assertEqual(findings[0]["evidence_ids"], ["0042"])

    def test_delayed_and_pending_are_explicit_not_started(self):
        info = md("md1 : active raid1 sdh2[1] sdg2[0]\n"
                  "  976629760 blocks super 1.2 [2/2] [UU]\n"
                  "  resync=DELAYED\n"
                  "md127 : active raid1 sdj[1] sdi[0]\n"
                  "  1953382464 blocks super 1.2 [2/2] [UU]\n"
                  "  resync=PENDING\n")
        self.assertEqual([x["action_state"] for x in info["arrays"]],
                         ["delayed", "pending"])
        self.assertTrue(all(x["progress_percent"] is None for x in info["arrays"]))
        self.assertEqual(len(mdraid_checks(info)), 2)

    def test_check_and_reshape_not_assumed_failure(self):
        info = md("md0 : active raid1 sdb[1] sda[0]\n"
                  "  1046528 blocks [2/2] [UU]\n"
                  "  check = 8.5% (100/1000) speed=512K/sec\n"
                  "md1 : active raid5 sdc[2] sdb[1] sda[0]\n"
                  "  98304 blocks [3/3] [UUU]\n"
                  "  reshape = 1.2% (12/1000) speed=200K/sec\n")
        self.assertEqual([x["action"] for x in info["arrays"]], ["check", "reshape"])
        self.assertEqual([x["degraded"] for x in info["arrays"]], [0, 0])
        self.assertEqual({f["severity"] for f in mdraid_checks(info)}, {"info"})

    def test_inactive_array_warns_without_claiming_failed_member(self):
        info = md("md126 : inactive sdc1[0](S)\n"
                  "  976630488 blocks super 1.2\n")
        self.assertEqual(info["arrays"][0]["members_spare"], 1)
        self.assertEqual(mdraid_checks(info)[0]["rule_id"], "MD_ARRAY_INACTIVE")
        self.assertEqual(mdraid_checks(info)[0]["severity"], "warning")

    def test_write_mostly_flag_is_not_failed_member(self):
        info = md("md1 : active raid1 sdd1[2](W)(S) sdc1[1](W) nvme1n1p4[0]\n"
                  "  976630336 blocks super 1.2 [2/2] [UU]\n")
        self.assertEqual(info["arrays"][0]["members_failed"], 0)
        self.assertEqual(info["arrays"][0]["members_spare"], 1)
        self.assertEqual(info["arrays"][0]["members_write_mostly"], 2)

    def test_absent_mdstat_unknown_and_no_false_failure(self):
        self.assertEqual(mdraid_metrics({})["status"], "unknown")
        metric = mdraid_metrics({"mdstat": evidence("", status="error")})
        self.assertEqual(metric["status"], "unknown")
        self.assertEqual(mdraid_checks(metric), [])

    def test_invalid_sync_percent_not_presumed_valid_progress(self):
        info = md("md0 : active raid1 sdb[1] sda[0]\n"
                  "  1046528 blocks [2/2] [UU]\n"
                  "  recovery = 105.0% (200/1000) speed=100K/sec\n")
        self.assertIsNone(info["arrays"][0]["progress_percent"])
        self.assertIsNone(info["arrays"][0]["action"])


class SmartStandbyTests(unittest.TestCase):
    def test_explicit_standby_not_failed_media(self):
        raw = {
            "smartctl": {"messages": [
                {"string": "Device is in STANDBY mode, exit(2)", "severity": "information"}],
                "exit_status": 2},
            "device": {"name": "/dev/sdd", "type": "sat", "protocol": "ATA"},
        }
        records = disk_records(raw)
        self.assertTrue(is_explicit_standby(raw))
        self.assertEqual(disk_metrics(records)[0]["smart_status"], "standby")
        findings = {f["rule_id"] for f in smart_checks(records)}
        self.assertIn("SMART_STANDBY", findings)
        self.assertIn("SMART_UNAVAILABLE", findings)
        self.assertNotIn("SMART_FAILED", findings)
        self.assertNotIn("SMART_HEALTH_UNKNOWN", findings)

    def test_open_failed_same_code_does_not_mean_standby(self):
        raw = {
            "smartctl": {"exit_status": 2, "messages": [
                {"string": "Smartctl open device failed: No such device",
                 "severity": "error"}]},
        }
        records = disk_records(raw)
        self.assertFalse(is_explicit_standby(raw))
        self.assertEqual(disk_metrics(records)[0]["smart_status"], "unavailable")
        findings = {f["rule_id"] for f in smart_checks(records)}
        self.assertNotIn("SMART_STANDBY", findings)
        self.assertIn("SMART_UNAVAILABLE", findings)

    def test_untrusted_fatal_status_not_passed_even_if_json_has_passed(self):
        raw = {"smartctl": {"exit_status": 2}, "smart_status": {"passed": True}}
        self.assertEqual(disk_metrics(disk_records(raw))[0]["smart_status"], "unavailable")

    def test_negative_standby_phrase_is_not_misread(self):
        raw = {"smartctl": {"exit_status": 2, "messages": [
            {"string": "Device is not in STANDBY mode"}]}}
        self.assertFalse(is_explicit_standby(raw))

    def test_json_power_mode_true_is_explicit_standby(self):
        self.assertTrue(is_explicit_standby({"power_mode": {"is_standby": True}}))
        self.assertFalse(is_explicit_standby({"power_mode": {"is_standby": "true"}}))

    def test_exit_bitmask_rejects_boolean_and_out_of_range(self):
        self.assertIsNone(smart_exit_bits({"smartctl": {"exit_status": True}}, 0))
        self.assertIsNone(smart_exit_bits({"smartctl": {"exit_status": 999}}, 0))
        self.assertEqual(smart_exit_bits({"smartctl": {"exit_status": 2}}, 0), 2)


if __name__ == "__main__":
    unittest.main()
