"""Operator-defined backup freshness never promotes hidden data to healthy/missing."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.backup_expectations import (
    SCHEMA, parse_backup_expectations, load_backup_expectations,
    evaluate_backup_freshness,
)


NOW = datetime(2026, 11, 12, 12, 0, tzinfo=timezone.utc)
EPOCH = int(NOW.timestamp())
POLICY = [{"type": "qemu", "vmid": "101", "max_age_hours": 24}]


def rec(eid, obj, *, status="ok"):
    return {"id": eid, "status": status, "truncated": False,
            "_stdout": json.dumps(obj)}


def situation(age_hours=2, *, artifact=True, perms=True, complete=True):
    rows = [{"vmid": 101, "subtype": "qemu", "ctime": EPOCH - age_hours * 3600,
             "volid": "local:backup/secret-filename.vma.zst",
             "notes": "TOP-SECRET"}] if artifact else []
    records = {
        "node-storage": rec("1", [{"storage": "local", "type": "dir",
                                    "content": "backup", "active": 1}]),
        "backup-content-local": rec("2", rows, status="ok" if complete else "error"),
    }
    if perms:
        records["pve-effective-permissions"] = rec("3", {
            "/vms": {"VM.Audit": 1, "VM.Backup": 1},
            "/storage": {"Datastore.Audit": 1, "Datastore.AllocateSpace": 1},
        })
    guests = [{"type": "qemu", "vmid": "101", "status": "running"}]
    return records, guests


class ExpectedBackupsTests(unittest.TestCase):
    def test_private_policy_schema_and_duplicate_rejection(self):
        p = {"schema": SCHEMA, "guests": [
            {"type": "qemu", "vmid": 101, "max_age_hours": 24},
            {"type": "lxc", "vmid": "202", "max_age_hours": 12}
        ]}
        self.assertEqual(len(parse_backup_expectations(p)), 2)
        for bad in [
            {"schema": SCHEMA, "guests": []},
            {"schema": SCHEMA, "guests": [{"type": "qemu", "vmid": 101,
                                            "max_age_hours": 0}]},
            {"schema": SCHEMA, "guests": [{"type": "qemu", "vmid": True,
                                            "max_age_hours": 24}]},
            {"schema": SCHEMA, "guests": [{"type": "qemu", "vmid": 101,
                                            "max_age_hours": 24, "notes": "secret"}]},
            {"schema": SCHEMA, "guests": [p["guests"][0], p["guests"][0]]},
            {"schema": "bogus", "guests": [p["guests"][0]]},
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_backup_expectations(bad)

    def test_regular_0600_policy_no_path_or_content_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "private-expectations.json"
            file.write_text(json.dumps({"schema": SCHEMA, "guests": POLICY}),
                            encoding="utf-8")
            file.chmod(0o600)
            rows, digest = load_backup_expectations(file)
            self.assertEqual(rows, POLICY)
            self.assertEqual(len(digest), 64)
            file.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "Invalid/unavailable"):
                load_backup_expectations(file)
            file.chmod(0o600)
            symlink = Path(tmp) / "private-link.json"
            symlink.symlink_to(file)
            with self.assertRaises(ValueError):
                load_backup_expectations(symlink)

    def test_recent_artifact_is_witness_not_restore_proof(self):
        records, guests = situation()
        result, findings = evaluate_backup_freshness(
            records, guests, POLICY, at=NOW, policy_evidence_id="10")
        self.assertEqual(result["status"], "scoped-observation")
        item = result["policies"][0]
        self.assertEqual(item["status"], "observed-within-window")
        self.assertTrue(item["permission_scope_confirmed"])
        self.assertFalse(item["restorability_proven"])
        self.assertEqual(item["age_hours"], 2)
        self.assertEqual(findings, [])
        rendered = json.dumps(result)
        self.assertNotIn("TOP-SECRET", rendered)
        self.assertNotIn("secret-filename", rendered)
        self.assertEqual(item["evidence_ids"], ["10", "1", "2"])

    def test_stale_artifact_only_warning_if_visibility_confirmed(self):
        records, guests = situation(age_hours=70)
        result, findings = evaluate_backup_freshness(records, guests, POLICY, at=NOW)
        self.assertEqual(result["policies"][0]["status"], "visible-recovery-point-overdue")
        self.assertEqual([f["rule_id"] for f in findings], ["BACKUP_EXPECTED_OVERDUE"])
        records.pop("pve-effective-permissions")
        result, findings = evaluate_backup_freshness(records, guests, POLICY, at=NOW)
        self.assertEqual(result["policies"][0]["status"], "unknown")
        self.assertEqual([f["rule_id"] for f in findings], ["BACKUP_EXPECTED_UNKNOWN"])
        self.assertFalse(result["policies"][0]["permission_scope_confirmed"])

    def test_empty_artifact_list_does_not_erase_acl_uncertainty(self):
        records, guests = situation(artifact=False)
        result, findings = evaluate_backup_freshness(records, guests, POLICY, at=NOW)
        self.assertEqual(result["policies"][0]["status"], "no-visible-recovery-point")
        self.assertEqual([f["rule_id"] for f in findings], ["BACKUP_EXPECTED_MISSING"])
        records.pop("pve-effective-permissions")
        result, findings = evaluate_backup_freshness(records, guests, POLICY, at=NOW)
        self.assertEqual(result["policies"][0]["status"], "unknown")
        self.assertEqual(findings[0]["severity"], "unknown")

    def test_future_timestamp_or_missing_storage_not_healthy(self):
        records, guests = situation(age_hours=-1)
        result, findings = evaluate_backup_freshness(records, guests, POLICY, at=NOW)
        self.assertEqual(result["policies"][0]["reason"], "future-backup-timestamp-untrusted")
        self.assertEqual(findings[0]["severity"], "unknown")
        records, guests = situation(complete=False)
        result, findings = evaluate_backup_freshness(records, guests, POLICY, at=NOW)
        self.assertEqual(result["policies"][0]["status"], "unknown")
        self.assertFalse(result["policies"][0]["permission_scope_confirmed"])

    def test_unseen_vm_never_asserted_unbacked_up(self):
        records, _ = situation(artifact=False)
        result, findings = evaluate_backup_freshness(records, [], POLICY, at=NOW)
        self.assertEqual(result["policies"][0]["status"], "unknown")
        self.assertEqual(findings[0]["severity"], "unknown")

    def test_maximum_policy_cardinality_and_signed_time_required(self):
        rows = [{"type": "qemu", "vmid": n, "max_age_hours": 24}
                for n in range(100, 164)]
        self.assertEqual(len(parse_backup_expectations({"schema": SCHEMA, "guests": rows})), 64)
        rows.append({"type": "qemu", "vmid": 164, "max_age_hours": 24})
        with self.assertRaises(ValueError):
            parse_backup_expectations({"schema": SCHEMA, "guests": rows})
        records, guests = situation()
        with self.assertRaises(ValueError):
            evaluate_backup_freshness(records, guests, POLICY, at=datetime(2026, 11, 12))


if __name__ == "__main__":
    unittest.main()
