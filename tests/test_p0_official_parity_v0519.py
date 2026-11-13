"""P0 official PVE 9/PBS 4 read-only parity, synthetic source-shaped fixtures.

These tests do not run an upstream Perl/Rust suite or connect to PVE/PBS.
Sources: pve-manager API2/Backup.pm included_volumes;
pve-storage API2/Storage/Status.pm; PBS /admin/datastore/{store}/snapshots;
PBS 4.2 API docs. All private data must be projected before persistence.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, allowed
from pve_deepaudit.collect import Collector
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.official_backup_inclusion import (
    job_token, project_included_volumes, inclusion_findings,
)
from pve_deepaudit.storage_plugin_assurance import plugin_scope_assurance
from pve_deepaudit.pbs_readonly import (
    _get_json, collect_pbs_readonly, project_snapshot_metadata,
)

K = b"x" * 32


def rec(name, value, status="ok"):
    return {"id": name, "status": status, "truncated": False,
            "_stdout": json.dumps(value)}


def volume_tree():
    return {"children": [
        {"id": 101, "name": "SECRET_VM_NAME", "type": "qemu", "children": [
            {"id": "101:scsi0", "name": "private:vm-101-disk", "included": True, "reason": "ok"},
            {"id": "101:scsi1", "name": "private:vm-101-secret", "included": False,
             "reason": "SECRET-PATH: excluded by backup=0"}]},
        {"id": 102, "type": "lxc", "children": [
            {"id": "102:mp0", "included": False,
             "reason": "bind mount user@example.org /mnt/secret"}]}]}


class OfficialBackupInclusionTests(unittest.TestCase):
    def test_source_tree_preserves_disk_inclusion_not_private_details(self):
        body = project_included_volumes(json.dumps(volume_tree()), K)
        self.assertIsNotNone(body)
        model = json.loads(body)
        self.assertEqual((model["volumes_included"], model["volumes_excluded"]), (1, 2))
        self.assertEqual(model["guests"][0]["volumes"][1]["slot"], "scsi1")
        self.assertIs(model["guests"][0]["volumes"][1]["included"], False)
        self.assertFalse(model["all_configured_guests_visible_proven"])
        for secret in ("SECRET_VM_NAME", "private:vm-101-secret", "SECRET-PATH", "user@example.org"):
            self.assertNotIn(secret, body)

    def test_bad_tree_and_duplicate_guest_or_slot_fail_closed(self):
        for payload in ({"children": [{"id": 100, "type": "qemu",
                "children": [{"id": "100:scsi0", "included": "false"}]}]},
                {"children": [{"id": 100, "type": "qemu", "children": []},
                              {"id": 100, "type": "qemu", "children": []}]},
                {"children": [{"id": 100, "type": "qemu",
                               "children": [{"id": "100:scsi0", "included": True},
                                            {"id": "100:scsi0", "included": True}]}]},
                {"children": [{"id": 100, "type": "qemu",
                               "children": [{"id": "101:scsi0", "included": False}]}]}):
            self.assertIsNone(project_included_volumes(json.dumps(payload), K))

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_reject_unbound_name_and_never_persist_job_id(self, capture, which):
        capture.return_value = (json.dumps(volume_tree()), "", 0, False, False)
        raw_id = "SECRET-JOB-123"
        argv = ("pvesh", "get", f"/cluster/backup/{raw_id}/included_volumes",
                "--output-format", "json")
        self.assertTrue(allowed(argv))
        self.assertFalse(allowed(("pvesh", "create", argv[2], "--output-format", "json")))
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            runner = SafeRunner(store)
            name = "backup-included-" + job_token(runner._volume_join_key, raw_id)
            with self.assertRaises(ValueError):
                runner.run("host", "wrong-name", argv)
            self.assertEqual(store.manifest(), [])
            item = runner.run("host", name, argv)
            self.assertEqual(item["status"], "ok")
            result, findings = inclusion_findings({name: item})
            self.assertEqual(result["disks_excluded"], 2)
            self.assertEqual(len(findings), 1)
            entire = " ".join((store.path / entry["path"]).read_text()
                               for entry in store.manifest())
            for secret in (raw_id, "SECRET_VM_NAME", "SECRET-PATH",
                           "private:vm-101-disk", "private:vm-101-secret"):
                self.assertNotIn(secret, entire)
            self.assertIn("redacted-job", entire)

    def test_inaccessible_job_is_not_negative_proof(self):
        x, findings = inclusion_findings({
            "backup-included-abc": {"id": "P", "status": "error", "_stdout": ""}})
        self.assertEqual(x["jobs_unknown"], 1)
        self.assertEqual(x["jobs_observed"], 0)
        self.assertEqual(findings, [])


class StoragePluginScopeTests(unittest.TestCase):
    def test_inactive_referenced_store_is_warning_not_deletion(self):
        records = {"node-storage": rec("N", [
            {"storage": "local-lvm", "type": "lvmthin", "active": 0,
             "content": "images,rootdir"},
            {"storage": "backup", "type": "pbs", "active": 1, "content": "backup"}]),
            "cluster-storage-config": rec("C", [
                {"storage": "local-lvm", "type": "lvmthin"}])}
        guest = {"type": "qemu", "vmid": "101", "config_status": "ok",
                 "config": {"scsi0": "local-lvm:vm-101-disk-0,size=8G"}}
        result, findings = plugin_scope_assurance(records, [guest])
        self.assertEqual(result["inactive_referenced_stores"], 1)
        self.assertEqual(result["types"]["lvmthin"], 1)
        self.assertFalse(result["orphan_deletion_safe"])
        self.assertEqual(findings[0]["rule_id"], "PVE_REFERENCED_STORAGE_EXPLICITLY_INACTIVE")
        self.assertNotIn("local-lvm", json.dumps(result))
        self.assertNotIn("local-lvm", json.dumps(findings))

    def test_plugin_capabilities_pinned_to_official_plugindata(self):
        stores = [
            {"storage": "pbs-backup", "type": "pbs", "content": "backup", "active": 1},
            {"storage": "thin", "type": "lvmthin", "content": "images,rootdir", "active": 1},
            {"storage": "zpool", "type": "zfspool", "content": "images,rootdir", "active": 1},
            {"storage": "dir", "type": "dir", "content": "images,backup,iso", "active": 1},
            {"storage": "broken", "type": "pbs", "content": "backup,images", "active": 1}]
        guests = [{"config_status": "ok",
                   "config": {"scsi0": "pbs-backup:vm-101-disk-0,size=4G"}}]
        model, findings = plugin_scope_assurance({"node-storage": rec("N", stores)}, guests)
        codes = {x["rule_id"] for x in findings}
        self.assertEqual(model["incompatible_declared_content_stores"], 1)
        self.assertEqual(model["backup_only_disk_reference_stores"], 1)
        self.assertFalse(model["lvmthin_clone_lineage_proven"])
        self.assertIn("PVE_STORAGE_PLUGIN_CONTENT_UNEXPECTED", codes)
        self.assertIn("PVE_GUEST_DISK_BACKUP_ONLY_STORAGE_REFERENCE", codes)
        self.assertNotIn("pbs-backup", json.dumps(model))

    def test_hidden_and_incomplete_storage_never_become_empty_inventory(self):
        no_data, f = plugin_scope_assurance({}, [])
        self.assertEqual(no_data["status"], "unknown")
        self.assertEqual(f, [])
        record = {"node-storage": rec("N", [])}
        result, f = plugin_scope_assurance(record, [{
            "config_status": "ok", "config": {"scsi0": "hidden:vm-123-disk-0"}}])
        self.assertEqual(result["status"], "observed-node-only")
        self.assertEqual(result["unknown_activation"], 1)
        self.assertFalse(result["full_cluster_visibility_proven"])


class PBSSnapshotSourceTests(unittest.TestCase):
    def test_snapshots_last_reported_verify_metadata_is_minimized(self):
        raw = [{"backup-type": "vm", "backup-id": "SECRET-ID", "backup-time": 1790000000,
                "verification": {"state": "failed", "upid": "PRIVATE-UPID"},
                "owner": "sensitive-owner", "comment": "SECRET-COMMENT", "files": ["SECRET-FILE"]},
               {"backup-type": "ct", "backup-id": "777", "backup-time": 1790000001,
                "verification": {"state": "ok"}}]
        model = project_snapshot_metadata(raw, K)
        self.assertIsNotNone(model)
        self.assertEqual(model["verification"]["failed"], 1)
        self.assertEqual(model["verification"]["ok"], 1)
        self.assertFalse(model["restore_proven"])
        self.assertFalse(model["all_namespaces_visible_proven"])
        for val in ("SECRET-ID", "PRIVATE-UPID", "SECRET-COMMENT",
                    "SECRET-FILE", "sensitive-owner"):
            self.assertNotIn(val, json.dumps(model))

    def test_schema_rejects_duplicate_and_invalid_state_types(self):
        row = {"backup-type": "vm", "backup-id": "100", "backup-time": 1790000000}
        self.assertIsNone(project_snapshot_metadata([row, row], K))
        self.assertIsNone(project_snapshot_metadata([{**row, "verification": "OK"}], K))

    @patch("pve_deepaudit.pbs_readonly._get_json")
    def test_optional_version_and_snapshot_read_only_get(self, get):
        def fixture(origin, path, auth, ctx, timeout):
            if path == "version":
                return ({"version": "4.2.10-1"}, "a"*64)
            if path == "admin/datastore/backup/snapshots?ns=family/photos":
                return ([{"backup-type": "vm", "backup-id": "SECRET-BACKUP",
                          "backup-time": 1790000000, "verification": {"state": "failed"}}], "b"*64)
            return ([{"status": {"last-run-state": "OK"}, "id": "SECRET-JOB"}], "c"*64)
        get.side_effect = fixture
        with tempfile.TemporaryDirectory() as temp:
            token = Path(temp) / "auth"
            token.write_text("PBSAPIToken=auditor@pbs!safe:verysecret123456")
            token.chmod(0o600)
            store = EvidenceStore(Path(temp) / "out")
            summary, findings = collect_pbs_readonly(
                "https://pbs.invalid", token, store, snapshot_targets=("backup/family/photos",))
            self.assertEqual(get.call_count, 5)
            self.assertEqual(summary["server_version"], "4.2")
            row = next(iter(summary["snapshots"].values()))
            self.assertEqual(row["verification"]["failed"], 1)
            self.assertIn("PBS_VISIBLE_SNAPSHOT_LAST_VERIFY_FAILED",
                          {f["rule_id"] for f in findings})
            entire = " ".join((store.path / entry["path"]).read_text()
                               for entry in store.manifest())
            for secret in ("verysecret123456", "SECRET-BACKUP", "SECRET-JOB",
                           "family/photos", "backup/snapshots", "pbs.invalid"):
                self.assertNotIn(secret, entire)

    def test_invalid_private_target_fails_before_network(self):
        with tempfile.TemporaryDirectory() as temp:
            token = Path(temp) / "auth"
            token.write_text("PBSAPIToken=auditor@pbs!safe:verysecret123456")
            token.chmod(0o600)
            store = EvidenceStore(Path(temp) / "out")
            with self.assertRaises(ValueError):
                collect_pbs_readonly("https://pbs.invalid", token, store,
                                     snapshot_targets=("backup/../private",))
            self.assertEqual(store.manifest(), [])


if __name__ == "__main__":
    unittest.main()
