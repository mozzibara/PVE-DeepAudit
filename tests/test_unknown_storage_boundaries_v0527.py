"""v0.5.27 RED counterexamples: activation evidence and report truthfulness.

Synthetic PVE response-shaped inputs only; no Proxmox calls or disk access.
"""
from __future__ import annotations

import json
import unittest

from pve_deepaudit.backup import _latest_artifacts
from pve_deepaudit.health import storage_dependency_checks


def rec(evidence_id, data):
    return {"id": evidence_id, "status": "ok", "truncated": False,
            "_stdout": json.dumps(data)}


class StorageDependencyEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.config = rec("storage-evidence", [
            {"storage": "disabled", "type": "dir", "disable": 1}
        ])

    def analyze(self, job):
        return storage_dependency_checks({
            "cluster-storage-config": self.config,
            "backup-jobs": rec("job-evidence", [job]),
        }, [])

    def test_malformed_or_conflicting_flags_never_prove_enabled_backup(self):
        cases = (
            {"enabled": "unexpected"},
            {"disable": "unexpected"},
            {"enabled": 2},
            {"disable": -1},
            {"enabled": 1, "disable": 1},
            {"enabled": 0, "disable": 0},
        )
        for flags in cases:
            with self.subTest(flags=flags):
                findings = self.analyze({
                    "id": "job1", "storage": "disabled",
                    "schedule": "daily", **flags,
                })
                rules = {item["rule_id"] for item in findings}
                self.assertNotIn("BACKUP_STORAGE_DISABLED", rules)
                unknown = [item for item in findings
                           if item["rule_id"] == "BACKUP_STORAGE_DEPENDENCY_ENABLEMENT_UNKNOWN"]
                self.assertEqual(len(unknown), 1)
                self.assertEqual(unknown[0]["severity"], "unknown")
                self.assertEqual(set(unknown[0]["evidence_ids"]),
                                 {"storage-evidence", "job-evidence"})

    def test_valid_active_and_inactive_flags_preserve_existing_behavior(self):
        active = self.analyze({"id": "job1", "storage": "disabled",
                               "schedule": "daily", "enabled": 1})
        self.assertEqual([f["rule_id"] for f in active],
                         ["BACKUP_STORAGE_DISABLED"])
        inactive = self.analyze({"id": "job1", "storage": "disabled",
                                 "schedule": "daily", "enabled": 0})
        self.assertEqual(inactive, [])
        implicit_default = self.analyze({"id": "job1", "storage": "disabled",
                                         "schedule": "daily"})
        self.assertEqual([f["rule_id"] for f in implicit_default],
                         ["BACKUP_STORAGE_DISABLED"])


class BackupStorageActivationScopeTests(unittest.TestCase):
    def inventory(self, row, backup_content=None):
        records = {"node-storage": rec("node-storage", [row])}
        if backup_content is not None:
            records["backup-content-backup1"] = rec("content-evidence", backup_content)
        return _latest_artifacts(records)

    def test_unknown_activation_does_not_prove_complete_inventory(self):
        for fields in ({}, {"active": None}, {"active": "broken"},
                       {"active": 7}, {"active": []}, {"active": {}}):
            with self.subTest(fields=fields):
                row = {"storage": "backup1", "content": "backup", **fields}
                artifacts, complete, refs, sources = self.inventory(row, [])
                self.assertFalse(complete)
                self.assertEqual(artifacts, {})
                self.assertIn("node-storage", refs)

    def test_explicit_zero_and_one_keep_source_semantics(self):
        active = self.inventory(
            {"storage": "backup1", "content": "backup", "active": 1}, [])
        self.assertTrue(active[1], "Explicitly active and valid empty list is observed")
        self.assertEqual(active[0], {})
        inactive = self.inventory(
            {"storage": "backup1", "content": "backup", "active": 0})
        self.assertFalse(inactive[1])
        self.assertEqual(inactive[0], {})



class StorageCollectorProbeSafetyTests(unittest.TestCase):
    def test_missing_active_does_not_trigger_storage_content_enumeration(self):
        from pve_deepaudit.collect import Collector

        class SyntheticRunner:
            guest_enabled = False
            _volume_join_key = b"X" * 32

            def __init__(self, active):
                self.active = active
                self.commands = []

            def run(self, category, name, argv):
                self.commands.append(tuple(argv))
                result = {"id": str(len(self.commands)), "name": name,
                          "status": "unavailable", "truncated": False,
                          "_stdout": "", "_stderr": ""}
                if name == "node-storage":
                    result["status"] = "ok"
                    row = {"storage": "backup1", "content": "backup,images"}
                    if self.active is not None:
                        row["active"] = self.active
                    result["_stdout"] = json.dumps([row])
                elif name == "resources":
                    result["status"] = "ok"
                    result["_stdout"] = "[]"
                return result

        for active in (None, "broken", 7, 0, 1):
            with self.subTest(active=active):
                runner = SyntheticRunner(active)
                collector = Collector(runner)
                collector._node("pve")
                paths = [command[2] for command in runner.commands
                         if command[:2] == ("pvesh", "get") and
                         len(command) > 2]
                content = [p for p in paths
                           if p.endswith("/storage/backup1/content")]
                self.assertEqual(bool(content), active == 1)
                status = [p for p in paths
                          if p == "/nodes/pve/storage/backup1/status"]
                self.assertEqual(bool(status), active == 1,
                                 "Unsafe to GET status of unknown/inactive backend")


if __name__ == "__main__":
    unittest.main()
