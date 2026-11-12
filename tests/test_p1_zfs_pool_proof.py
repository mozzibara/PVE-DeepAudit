"""P1 v0.5.16: pinned Proxmox Pool API and ZFS by-id alias safety fixtures.

No local Proxmox, disk or SMART operation: simulated bounded stdout only.
"""
from __future__ import annotations
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, allowed
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.zfs_disk_aliases import (
    project_disk_by_id_aliases, alias_to_disk_candidates)
from pve_deepaudit.pool_membership_assurance import (
    project_pool_members, pool_guest_membership, pool_hash)
from pve_deepaudit.storage_risk_assurance import (
    evaluate_storage_correlations, project_zpool_status)
from pve_deepaudit.schedule_execution_assurance import schedule_execution_assurance

KEY = b"K" * 32


def rec(ident, data, status="ok"):
    return {"id": ident, "status": status, "truncated": False,
            "_stdout": data if isinstance(data, str) else json.dumps(data)}


class ZFSAliasEvidence(unittest.TestCase):
    def _listing(self):
        return (
            "total 0\n"
            "lrwxrwxrwx 1 root root 9 Nov 12 10:00 ata-SUPERSECRET123 -> ../../sda\n"
            "lrwxrwxrwx 1 root root 10 Nov 12 10:00 wwn-SECRET456 -> ../../sdb\n"
            "lrwxrwxrwx 1 root root 10 Nov 12 10:00 ata-SUPERSECRET123-part1 -> ../../sda1\n"
        )

    def test_projection_removes_serials_and_excludes_partitions(self):
        minimal = project_disk_by_id_aliases(self._listing(), KEY)
        self.assertIsNotNone(minimal)
        self.assertNotIn("SUPERSECRET", minimal)
        self.assertNotIn("SECRET456", minimal)
        obj = json.loads(minimal)
        self.assertEqual(len(obj["aliases"]), 2)
        self.assertEqual(obj["aliases"][0]["disk"], "sda")
        self.assertFalse(obj["hardware_identity_proven"])

    def test_by_id_alias_correlates_to_stable_wwn_and_zfs_vdev(self):
        listing = project_disk_by_id_aliases(self._listing(), KEY)
        pools = project_zpool_status("""pool: tank
  /dev/disk/by-id/ata-SUPERSECRET123 ONLINE 0 1 0
errors: No known data errors
""", KEY)
        disks = [{"device": "/dev/sda", "identity": "wwn-sha256:one",
                  "identity_confidence": "wwn"},
                 {"device": "/dev/sdb", "identity": "serial-sha256:two",
                  "identity_confidence": "serial"}]
        state, findings = evaluate_storage_correlations(
            {"zpool-status-verbose": rec("Z", pools),
             "zfs-device-aliases": rec("A", json.loads(listing))},
            disks, {})
        self.assertEqual(state["zfs_byid_unique_alias_matches"], 1)
        self.assertEqual(state["zfs_byid_aliases_observed"], 2)
        self.assertEqual(state["zfs_unmapped_vdev_rows"], 0)
        self.assertFalse(state["device_path_attribution_proven"])
        self.assertIn("ZFS_VDEV_HISTORICAL_IO_ERRORS",
                      {f["rule_id"] for f in findings})

    def test_same_device_identity_on_two_targets_does_not_match(self):
        projected = project_disk_by_id_aliases(self._listing(), KEY)
        data = alias_to_disk_candidates(
            {"zfs-device-aliases": rec("A", json.loads(projected))},
            {"sda": {"identity": "wwn-sha256:collision"},
             "sdb": {"identity": "wwn-sha256:collision"}})
        self.assertEqual(data["unique_stable_aliases"], 0)
        self.assertFalse(data["by_id_stability_across_replug_proven"])

    def test_alias_hash_collision_conflict_is_excluded(self):
        a = json.loads(project_disk_by_id_aliases(self._listing(), KEY))
        a["aliases"][1]["alias_hashes"] = a["aliases"][0]["alias_hashes"]
        data = alias_to_disk_candidates(
            {"zfs-device-aliases": rec("A", a)},
            {"sda": {"identity": "wwn-sha256:A"},
             "sdb": {"identity": "wwn-sha256:B"}})
        self.assertGreater(data["ambiguous_alias_hashes"], 0)
        self.assertEqual(data["unique_stable_aliases"], 0)

    def test_no_directory_probe_keeps_unknown(self):
        out = alias_to_disk_candidates({}, {})
        self.assertEqual(out["status"], "unknown")
        self.assertEqual(out["matching_aliases"], {})

    def test_sensitive_byid_and_zpool_commands_cannot_bypass_projector(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            runner = SafeRunner(store)
            with self.assertRaises(ValueError):
                runner.run("host", "unprojected-aliases",
                           ("ls", "-l", "/dev/disk/by-id"))
            with self.assertRaises(ValueError):
                runner.run("host", "raw-zpool-status",
                           ("zpool", "status", "-v"))
            self.assertEqual(store.manifest(), [])

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/ls")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_no_raw_symlink_serial_is_written_to_evidence(self, capture, which):
        capture.return_value = (self._listing(), "", 0, False, False)
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            row = SafeRunner(store).run(
                "host", "zfs-device-aliases", ("ls", "-l", "/dev/disk/by-id"))
            self.assertEqual(row["status"], "ok")
            serialized = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("SUPERSECRET", serialized)
            self.assertIn("alias_hashes", serialized)


class PVEPoolSourceFixture(unittest.TestCase):
    def _raw(self):
        return json.dumps([{
            "poolid": "storage-vm-pool", "comment": "PRIVATE-POOL-COMMENT",
            "members": [
                {"type": "qemu", "vmid": 101, "name": "PRIVATE-GUEST-NAME",
                 "id": "qemu/101", "node": "pve"},
                {"type": "lxc", "vmid": 102, "node": "pve"},
                {"type": "storage", "storage": "PRIVATE-DATASTORE-ID"},
            ],
        }])

    def test_pool_projection_strips_nonmembership_private_fields(self):
        projected = project_pool_members(self._raw(), "storage-vm-pool", KEY)
        self.assertIsNotNone(projected)
        for private in ("storage-vm-pool", "PRIVATE", "qemu/999"):
            self.assertNotIn(private, projected)
        obj = json.loads(projected)
        self.assertEqual(obj["members"], ["lxc/102", "qemu/101"])
        self.assertEqual(obj["pool_hash"], pool_hash(KEY, "storage-vm-pool"))
        self.assertFalse(obj["full_cluster_pool_visibility_proven"])

    def test_pool_membership_yes_no_and_denied_unknown(self):
        projected = project_pool_members(self._raw(), "storage-vm-pool", KEY)
        key = "pool-members-" + pool_hash(KEY, "storage-vm-pool")
        records = {key: rec("P", json.loads(projected))}
        self.assertEqual(pool_guest_membership(
            records, "storage-vm-pool", "qemu", "101", KEY), "yes")
        self.assertEqual(pool_guest_membership(
            records, "storage-vm-pool", "lxc", "103", KEY), "no")
        records[key]["status"] = "error"
        self.assertEqual(pool_guest_membership(
            records, "storage-vm-pool", "qemu", "101", KEY), "unknown")
        self.assertEqual(pool_guest_membership(
            records, "storage-vm-pool", "qemu", "101", b"Z"*32), "unknown")

    def test_wrong_pool_and_bad_member_schema_fail_closed(self):
        self.assertIsNone(project_pool_members(self._raw(), "other-pool", KEY))
        bad = [{"poolid": "storage-vm-pool",
                "members": [{"type": "qemu", "vmid": "not-an-id"}]}]
        self.assertIsNone(project_pool_members(
            json.dumps(bad), "storage-vm-pool", KEY))
        self.assertIsNone(project_pool_members(json.dumps([
            {"poolid": "storage-vm-pool", "members": []},
            {"poolid": "storage-vm-pool", "members": []},
        ]), "storage-vm-pool", KEY))

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_pool_api_per_run_name_binding_and_no_argument_leak(self, capture, which):
        capture.return_value = (self._raw(), "", 0, False, False)
        args = ("pvesh", "get", "/pools", "--poolid", "storage-vm-pool",
                "--output-format", "json")
        self.assertTrue(allowed(args))
        self.assertFalse(allowed(("pvesh", "get", "/pools",
                                  "--output-format", "json")))
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            runner = SafeRunner(store)
            with self.assertRaises(ValueError):
                runner.run("host", "pool-members-wrong", args)
            self.assertEqual(store.manifest(), [])
            name = "pool-members-" + pool_hash(
                runner._volume_join_key, "storage-vm-pool")
            row = runner.run("host", name, args)
            self.assertEqual(row["status"], "ok")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("storage-vm-pool", body)
            self.assertNotIn("PRIVATE-", body)
            self.assertIn("<redacted-pool>", body)

    def test_schedule_pool_member_is_declared_only_if_pool_audit(self):
        projected = project_pool_members(self._raw(), "storage-vm-pool", KEY)
        pool_record = {"pool-members-" + pool_hash(KEY, "storage-vm-pool"):
                       rec("M", json.loads(projected))}
        records = {
            "backup-jobs": rec("J", [{"pool": "storage-vm-pool",
                                      "node": "pve", "schedule": "daily",
                                      "enabled": 1}]),
            "backup-tasks": rec("T", []),
            **pool_record,
        }
        guests = [
            {"type": "qemu", "vmid": "101", "node": "pve"},
            {"type": "lxc", "vmid": "102", "node": "pve"},
            {"type": "qemu", "vmid": "103", "node": "pve"},
        ]
        state, _ = schedule_execution_assurance(
            records, guests, {}, pool_secret=KEY)
        actual = {g["guest"]: g["job_selection"] for g in state["guests"]}
        self.assertEqual(actual, {
            "qemu/101": "declared",
            "lxc/102": "declared",
            "qemu/103": "not-declared-visible",
        })
        self.assertFalse(state["missing_schedule_execution_proven"])
        state, _ = schedule_execution_assurance(records, guests, {})
        self.assertTrue(all(x["job_selection"] == "uncertain" for x in state["guests"]))

    def test_node_constraint_and_pool_acl_absence_cannot_claim_coverage(self):
        records = {
            "backup-jobs": rec("J", [{"pool": "storage-vm-pool",
                                      "node": "pve2", "schedule": "daily"}]),
            "backup-tasks": rec("T", []),
        }
        state, _ = schedule_execution_assurance(records, [
            {"type": "qemu", "vmid": "101", "node": "pve1"},
            {"type": "qemu", "vmid": "102", "node": "pve2"}], {}, pool_secret=KEY)
        self.assertEqual(state["guests"][0]["job_selection"],
                         "not-declared-visible")
        self.assertEqual(state["guests"][1]["job_selection"], "uncertain")


if __name__ == "__main__":
    unittest.main()
