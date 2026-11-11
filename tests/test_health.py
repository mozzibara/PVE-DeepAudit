"""Regression cases adapted from Proxmox config semantics and smartctl JSON formats."""
import unittest
from pve_deepaudit.health import smart_checks, storage_checks, backup_checks, guest_checks, security_checks
from pve_deepaudit.history import diff_reports


def rec(eid, text, status="ok", rc=0):
    return {"id": eid, "status": status, "_stdout": text,
            "returncode": rc, "truncated": False}


class SmartAndStorageTests(unittest.TestCase):
    def test_smart_ata_pending_and_uncorrectable(self):
        data = ('{"smart_status":{"passed":true},"ata_smart_attributes":{"table":['
                '{"id":197,"raw":{"value":2}},{"id":198,"raw":{"value":0}},'
                '{"id":5,"raw":{"value":4}}]}}')
        findings = smart_checks({"smart-sda": rec("0001", data)})
        self.assertEqual({x["rule_id"] for x in findings},
                         {"SMART_ATA_197", "SMART_ATA_5"})
        self.assertTrue(all(x["evidence_ids"] == ["0001"] for x in findings))

    def test_nvme_failed_and_media_errors(self):
        data = ('{"smart_status":{"passed":false},'
                '"nvme_smart_health_information_log":{'
                '"critical_warning":1,"media_errors":3,"percentage_used":105,'
                '"available_spare":5,"available_spare_threshold":10}}')
        rules = {f["rule_id"] for f in smart_checks({"smart-nvme0n1": rec("2", data, "error", 8)})}
        self.assertTrue({"SMART_FAILED", "SMART_NVME_CRITICAL_WARNING",
                         "SMART_NVME_MEDIA_ERRORS", "SMART_NVME_LOW_SPARE"} <= rules)

    def test_smart_missing_is_unknown_not_healthy(self):
        findings = smart_checks({"smart-sda": rec("3", '{"smartctl":{"exit_status":2}}',
                                                    "error", 2)})
        self.assertIn("SMART_HEALTH_UNKNOWN", [f["rule_id"] for f in findings])

    def test_smart_bit_3_with_nonzero_return(self):
        findings = smart_checks({"smart-sda": rec("1", "", "error", 8)})
        self.assertIn("SMART_FAILED", [f["rule_id"] for f in findings])

    def test_degraded_md_raid(self):
        findings = storage_checks({"mdstat": rec("4",
            "Personalities : [raid1]\nmd0 : active raid1 sda[0] sdb[1]\n[2/1] [U_]\n")})
        self.assertIn("MD_RAID_DEGRADED", [f["rule_id"] for f in findings])

    def test_healthy_md_raid_no_alarm(self):
        findings = storage_checks({"mdstat": rec("4",
            "md0 : active raid1 sda[0] sdb[1]\n[2/2] [UU]\n")})
        self.assertFalse(any(f["rule_id"] == "MD_RAID_DEGRADED" for f in findings))

    def test_usb_bridge_missing_smart_is_unknown(self):
        records = {"lsblk": rec("5",
            '{"blockdevices":[{"name":"sdb","type":"disk","tran":"usb"}]}'),
                   "smart-sdb": rec("6", "", "error", 2)}
        rules = {f["rule_id"] for f in storage_checks(records)}
        self.assertIn("USB_SMART_NOT_VERIFIED", rules)


class ProxmoxPolicyTests(unittest.TestCase):
    def test_lxc_privilege_nesting_and_backup_exclusion(self):
        items = [{"type": "lxc", "vmid": "101", "config_evidence": "7",
                  "config": {"unprivileged": "0", "features": "nesting=1,keyctl=1",
                             "mp0": "local:1,mp=/mnt/data,backup=0"}}]
        rules = {x["rule_id"] for x in guest_checks(items)}
        self.assertEqual(rules, {"LXC_PRIVILEGED", "LXC_NESTING",
                                 "GUEST_VOLUME_BACKUP_EXCLUDED"})

    def test_missing_config_not_safe(self):
        findings = guest_checks([{"type": "qemu", "vmid": "100",
                                  "config_evidence": "15", "config": None}])
        self.assertEqual(findings[0]["severity"], "unknown")

    def test_backup_selection_and_missing_success(self):
        jobs = ('[{"enabled":1,"vmid":"101 102","all":0},'
                '{"enabled":0,"all":1}]')
        records = {"backup-jobs": rec("8", jobs),
                   "backup-tasks": rec("9", '[{"status":"stopped"}]')}
        guests = [{"type": "qemu", "vmid": "101"},
                  {"type": "lxc", "vmid": "103"}]
        findings = backup_checks(records, guests)
        self.assertTrue(any(f["rule_id"] == "BACKUP_POLICY_GAP" and
                            f["target"] == "lxc/103" for f in findings))
        self.assertTrue(any(f["rule_id"] == "BACKUP_RECENT_SUCCESS_UNVERIFIED"
                            for f in findings))

    def test_root_ssh_warning(self):
        f = security_checks({"sshd-effective": rec(
            "13", "permitrootlogin yes\npasswordauthentication yes\n")})
        self.assertEqual({x["rule_id"] for x in f},
                         {"SSH_ROOT_LOGIN", "SSH_PASSWORD_AUTH"})


class HistoryTests(unittest.TestCase):
    def test_finding_disappearance_is_not_remediation(self):
        before = {"findings": [{"rule_id": "DISK", "target": "sda",
                                "severity": "critical", "title": "Error"}],
                  "coverage": {"smart": {"status": "complete"}}}
        after = {"findings": [], "coverage": {"smart": {"status": "partial"}}}
        result = diff_reports(before, after)
        self.assertEqual(len(result["no_longer_observed"]), 1)
        self.assertEqual(len(result["coverage_regressions"]), 1)
        self.assertIn("not evidence", result["warning"])

    def test_escalation_is_detected(self):
        before = {"findings": [{"rule_id": "SMART", "target": "sda",
                                "severity": "warning"}], "coverage": {}}
        after = {"findings": [{"rule_id": "SMART", "target": "sda",
                               "severity": "critical"}], "coverage": {}}
        self.assertEqual(len(diff_reports(before, after)["escalated"]), 1)


if __name__ == "__main__":
    unittest.main()
