"""Cross-check coverage and bounded subprocess behavior against failure cases."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

from pve_deepaudit.checks import findings_for
from pve_deepaudit.command import bounded_capture
from pve_deepaudit.history import compare_files, diff_reports
from pve_deepaudit.health import guest_checks


def item(eid, text, status="ok"):
    return {"id": eid, "_stdout": text, "status": status, "truncated": False}


class ReportHistoryTests(unittest.TestCase):
    def test_duplicate_identical_rule_instances_do_not_disappear(self):
        old = {"findings": [
            {"rule_id": "MOUNT", "target": "vm/100", "source": "native",
             "title": "Excluded", "detail": "disk a", "severity": "warning"},
            {"rule_id": "MOUNT", "target": "vm/100", "source": "native",
             "title": "Excluded", "detail": "disk b", "severity": "warning"},
        ], "coverage": {}}
        now = {"findings": [old["findings"][0]], "coverage": {}}
        result = diff_reports(old, now)
        self.assertEqual(len(result["no_longer_observed"]), 1)
        self.assertEqual(result["no_longer_observed"][0]["detail"], "disk b")

    def test_explicit_identity_correlates_severity(self):
        before = {"findings": [{"rule_id": "R", "target": "vm/100",
                  "instance_key": "disk-a", "severity": "warning"}], "coverage": {}}
        after = {"findings": [{"rule_id": "R", "target": "vm/100",
                 "instance_key": "disk-a", "severity": "critical"}], "coverage": {}}
        self.assertEqual(len(diff_reports(before, after)["escalated"]), 1)

    def test_refuses_input_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            actual = p / "real.json"
            actual.write_text(json.dumps({"schema_version": "1", "findings": [], "coverage": {}}))
            alias = p / "alias.json"
            alias.symlink_to(actual)
            with self.assertRaises(ValueError):
                compare_files(alias, actual)


class CoverageConsistencyTests(unittest.TestCase):
    def test_probes_success_but_guest_inventory_disagrees(self):
        class Collector:
            guests = []
            collected = {
                "resources": item("1", '[{"type":"qemu","vmid":101}]'),
                "qm-list": item("2", "VMID NAME STATUS\n102 VM stopped"),
                "pct-list": item("3", "VMID Status Lock Name\n")
            }
        result = findings_for(Collector())
        self.assertEqual(result["coverage"]["guest-inventory"]["status"], "partial")
        self.assertFalse(result["coverage"]["guest-inventory"]["reconciled"])
        self.assertIn("Guest inventory source mismatch",
                      [x["title"] for x in result["findings"]])

    def test_guest_probe_failure_does_not_mark_inventory_complete(self):
        class Collector:
            guests = []
            collected = {
                "resources": item("1", 'broken JSON'),
                "qm-list": item("2", "VMID NAME STATUS\n"),
                "pct-list": item("3", "VMID Status Lock Name\n")
            }
        self.assertEqual(findings_for(Collector())["coverage"]["guest-inventory"]["status"],
                         "partial")

    def test_snapshot_probe_failure_downgrades_domain(self):
        class Collector:
            guests = [{"type": "qemu", "vmid": "101",
                       "snapshot_status": "invalid-response", "snapshots": []}]
            collected = {"qemu-101-snapshots": item("7", "{}", "ok")}
        self.assertEqual(findings_for(Collector())["coverage"]["guest-snapshots"]["status"],
                         "partial")

    def test_fixed_lxc_internals_are_not_full_audit(self):
        class Collector:
            guests = [{"type": "lxc", "vmid": "100", "status": "running",
                       "internal_evidence": ["7", "8"]}]
            collected = {"lxc-100-os": item("7", "Linux"),
                         "lxc-100-services": item("8", "no failures")}
        result = findings_for(Collector())
        self.assertEqual(result["coverage"]["guest-internal"]["status"], "partial")

    def test_excluded_volumes_have_independent_targets(self):
        findings = guest_checks([{"type": "qemu", "vmid": "100", "config_evidence": "1",
            "config": {"scsi0": "local:disk,backup=0", "scsi1": "local:other,backup=0"}}])
        targets = {x["target"] for x in findings
                   if x["rule_id"] == "GUEST_VOLUME_BACKUP_EXCLUDED"}
        self.assertEqual(targets, {"qemu/100/scsi0", "qemu/100/scsi1"})


class CaptureTests(unittest.TestCase):
    def test_high_volume_stdout_is_bounded_and_process_terminated(self):
        data, err, rc, limited, expired = bounded_capture(
            [sys.executable, "-c",
             "import sys;sys.stdout.write('a'*1000000);sys.stdout.flush()"],
            timeout=5, cap=4096)
        self.assertTrue(limited)
        self.assertFalse(expired)
        self.assertLessEqual(len(data), 4097)
        self.assertIsNotNone(rc)

    def test_small_output_success(self):
        data, err, rc, limited, expired = bounded_capture(
            [sys.executable, "-c", "print('pass')"], timeout=5, cap=4096)
        self.assertEqual(data.strip(), "pass")
        self.assertEqual(rc, 0)
        self.assertFalse(limited)
        self.assertFalse(expired)


if __name__ == "__main__":
    unittest.main()
