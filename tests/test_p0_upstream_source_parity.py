"""Pinned-source behavioral transpositions for P0 seven-feature re-audit.

Source commits:
PVE storage 50bbabb4 / PVE manager 59c704fe / PBS GitHub mirror 4940514b
PVE network 4529016c / PVE firewall 82888bc0 / OpenZFS 91bb4127
Pulse 07cd8538 / scrutiny 79bf60e4 / smartctl_exporter 9ddc80bf

These are local synthetic regression fixtures, not execution of upstream
Perl/Rust/Go/ZFS tests or real PVE/PBS acceptance.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.backup_history_quality import page_continuity
from pve_deepaudit.backup_proof_chain import build_backup_proof_chain
from pve_deepaudit.command import SafeRunner, allowed
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.network_runtime_assurance import network_runtime_assurance
from pve_deepaudit.schedule_execution_assurance import schedule_execution_assurance
from pve_deepaudit.smart_model_assurance import smart_model_assurance
from pve_deepaudit.storage_risk_assurance import evaluate_storage_correlations, project_zpool_status
from pve_deepaudit.volume_assurance import (
    project_backup_content, project_volume_inventory, assess_volume_references,
)

KEY = b"P" * 32


def r(identifier, payload, status="ok"):
    return {"id": identifier, "status": status, "truncated": False,
            "_stdout": json.dumps(payload) if not isinstance(payload, str) else payload}


class PVEStorageSourceTests(unittest.TestCase):
    # PVE::Storage::volume_list: $cts = [$content], no comma split.
    # API2/Storage/Content.pm response: volid/format/vmid without "content".
    def test_single_content_filter_and_both_volume_kinds(self):
        image = project_volume_inventory(json.dumps([
            {"volid": "local-lvm:vm-101-disk-0", "vmid": 101,
             "format": "raw", "notes": "PRIVATE-VOLUME-NOTE"}]),
            "local-lvm", KEY, "images")
        root = project_volume_inventory(json.dumps([
            {"volid": "local-lvm:subvol-102-disk-0", "vmid": 102,
             "format": "subvol"}]), "local-lvm", KEY, "rootdir")
        self.assertIsNotNone(image)
        self.assertIsNotNone(root)
        self.assertNotIn("PRIVATE-VOLUME-NOTE", image)
        self.assertEqual(json.loads(image)["items"][0]["content"], "images")
        self.assertEqual(json.loads(root)["items"][0]["content"], "rootdir")
        records = {
            "node-storage": r("S", [
                {"storage": "local-lvm", "active": 1, "content": "images,rootdir"}]),
            "volume-content-images-local-lvm": r("I", json.loads(image)),
            "volume-content-rootdir-local-lvm": r("R", json.loads(root)),
        }
        guests = [
            {"type": "qemu", "vmid": "101", "config_status": "ok",
             "config": {"scsi0": "local-lvm:vm-101-disk-0,size=16G"}},
            {"type": "lxc", "vmid": "102", "config_status": "ok",
             "config": {"rootfs": "local-lvm:subvol-102-disk-0,size=8G"}},
        ]
        model, findings = assess_volume_references(records, guests, secret=KEY)
        self.assertEqual(model["storage_inventories_expected"], 2)
        self.assertEqual(model["storage_inventories_observed"], 2)
        self.assertEqual(model["volumes_visible"], 2)
        self.assertEqual(model["status"], "observed-local-only")
        self.assertEqual(model["unreferenced_candidates"], [])
        self.assertFalse(model["deletion_safe"])
        self.assertEqual(findings, [])
        base = ("pvesh", "get", "/nodes/pve/storage/local-lvm/content")
        for kind in ("images", "rootdir", "backup"):
            self.assertTrue(allowed(base + ("--content", kind,
                                             "--output-format", "json")))
        self.assertFalse(allowed(base + ("--content", "images,rootdir",
                                         "--output-format", "json")))
        self.assertFalse(allowed(base + ("--output-format", "json")))

    def test_permission_denial_in_one_type_never_proves_complete(self):
        proj = project_volume_inventory(json.dumps([]), "local", KEY, "images")
        records = {
            "node-storage": r("S", [
                {"storage": "local", "content": "images,rootdir"}]),
            "volume-content-images-local": r("I", json.loads(proj)),
            "volume-content-rootdir-local": r("R", {}, status="error"),
        }
        model, _ = assess_volume_references(records, [], secret=KEY)
        self.assertEqual(model["storage_inventories_expected"], 2)
        self.assertEqual(model["storage_inventories_observed"], 1)
        self.assertEqual(model["status"], "partial")

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_rootdir_pre_persistence_projection_and_name_binding(self, capture, which):
        capture.return_value = (json.dumps([
            {"volid": "local:100/subvol-100-disk-0", "vmid": 100,
             "notes": "SENSITIVE-ROOTDIR-NOTES"}]), "", 0, False, False)
        args = ("pvesh", "get", "/nodes/pve/storage/local/content",
                "--content", "rootdir", "--output-format", "json")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            with self.assertRaises(ValueError):
                SafeRunner(store).run("host", "volume-content-images-local", args)
            self.assertEqual(store.manifest(), [])
            recorded = SafeRunner(store).run("host", "volume-content-rootdir-local", args)
            self.assertEqual(recorded["status"], "ok")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("SENSITIVE-ROOTDIR-NOTES", body)
            self.assertNotIn("subvol-100-disk-0", body)


class PBSBackupSourceTests(unittest.TestCase):
    # PBSPlugin.pm list_volumes maps vm/ct to qemu/lxc, preserves
    # optional verification.state, but its UPID is private.
    def test_snapshot_verification_metadata_not_restore_proof(self):
        payload = [{
            "volid": "pbs:backup/vm/101/2026-11-12T07:30:00Z",
            "content": "backup", "format": "pbs-vm",
            "subtype": "qemu", "vmid": 101, "ctime": 1790000000,
            "verification": {"state": "ok", "upid": "PRIVATE-UPID-STRING"},
            "encrypted": "PRIVATE-KEY-FINGERPRINT",
            "notes": "SECRET-BACKUP-NOTE"
        }]
        projected = project_backup_content(json.dumps(payload), "pbs")
        self.assertIsNotNone(projected)
        self.assertNotIn("PRIVATE-UPID-STRING", projected)
        self.assertNotIn("SECRET-BACKUP-NOTE", projected)
        self.assertNotIn("PRIVATE-KEY-FINGERPRINT", projected)
        self.assertEqual(json.loads(projected)[0]["verification_state"], "ok")
        records = {
            "node-storage": r("S", [{"storage": "pbs", "active": 1,
                                      "type": "pbs", "content": "backup"}]),
            "backup-content-pbs": r("B", json.loads(projected)),
            "backup-tasks": r("T", []),
            "backup-jobs": r("J", [{"enabled": 1, "schedule": "daily"}]),
        }
        ladder, _ = build_backup_proof_chain(
            records, [{"type": "qemu", "vmid": "101"}],
            {"jobs": {"verify": {"last_run_state_counts": {"ok": 1}}},
             "evidence_ids": ["V"]}, [], {})
        self.assertEqual(ladder["artifacts_listed"], 1)
        self.assertEqual(
            ladder["pve_pbs_visible_artifact_verification_state_counts"]["ok"], 1)
        self.assertEqual(ladder["guests"][0]["pve_pbs_last_verification_observation"],
                         "reported-ok-on-all-visible-artifacts")
        self.assertEqual(ladder["pbs_snapshot_manifest_verification"], "unknown")
        self.assertFalse(ladder["pbs_chunk_integrity_verified"])
        self.assertFalse(ladder["independently_verified_restore"])

    def test_failed_and_malformed_verification_fields_are_bounded(self):
        for state, expected in (("failed", "failed"), ("secret!!", "unknown")):
            projected = project_backup_content(json.dumps([{
                "volid": "pbs:backup/ct/102", "subtype": "lxc",
                "vmid": 102, "verification": {"state": state,
                                              "upid": "DO-NOT-PERSIST"}}]), "pbs")
            self.assertNotIn("DO-NOT-PERSIST", projected)
            self.assertEqual(json.loads(projected)[0]["verification_state"], expected)


class PVEFirewallSDNSourceTests(unittest.TestCase):
    def test_configuration_is_not_packet_enforcement(self):
        network = {"guest_links": [{
            "guest": "qemu/101", "nic": "net0", "vlan_tag": 100,
            "guest_port_kernel_observed": False, "firewall_enabled": True}],
            "runtime_vlan": {"status": "unavailable"}, "evidence_ids": ["N"],
            "sdn": {"status": "observed-partial"}}
        observed, findings = network_runtime_assurance(
            network, {"firewall": r("F", {"enable": 0})},
            [{"type": "qemu", "vmid": "101", "status": "running"}])
        self.assertEqual(observed["firewall_declared_disabled_with_guest_requests"], 1)
        self.assertFalse(observed["firewall_effective_enforcement_proven"])
        self.assertFalse(observed["network_reachability_proven"])
        self.assertEqual(len(findings), 1)


class OpenZFSSourceTests(unittest.TestCase):
    def test_permanent_data_error_with_zero_vdev_counters(self):
        raw = """  pool: tank
 state: ONLINE
config:
    NAME    STATE     READ WRITE CKSUM
    tank    ONLINE    0    0    0
     sda    ONLINE    0    0    0
errors: 2 data errors
    tank/secret-filename
"""
        model, findings = evaluate_storage_correlations(
            {"zpool-status-verbose": r("Z", raw)}, [], {})
        self.assertEqual(model["zfs_vdev_nonzero_error_rows"], 0)
        self.assertEqual(model["zfs_reported_data_errors"], 2)
        self.assertFalse(model["filesystem_integrity_proven"])
        matches = [f for f in findings if f["rule_id"] == "ZFS_REPORTED_DATA_ERRORS"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["severity"], "critical")
        self.assertNotIn("secret-filename", json.dumps(model) + json.dumps(findings))

    def test_zpool_status_projection_drops_file_paths_and_by_id_serial(self):
        raw = """  pool: personal-pool-name
 state: DEGRADED
config:
  NAME STATE READ WRITE CKSUM
  personal-pool-name ONLINE 0 0 0
  /dev/disk/by-id/ata-SUPER-PRIVATE-SERIAL ONLINE 2 0 0
errors: 1 data errors
 /tank/private/financial-records
"""
        minimized = project_zpool_status(raw, KEY)
        self.assertIsNotNone(minimized)
        self.assertNotIn("personal-pool-name", minimized)
        self.assertNotIn("SUPER-PRIVATE-SERIAL", minimized)
        self.assertNotIn("financial-records", minimized)
        state, findings = evaluate_storage_correlations(
            {"zpool-status-verbose": r("Z", minimized)}, [], {})
        self.assertEqual(state["zfs_reported_data_errors"], 1)
        self.assertEqual(state["zfs_vdev_nonzero_error_rows"], 1)
        self.assertEqual({f["rule_id"] for f in findings}, {
            "ZFS_VDEV_HISTORICAL_IO_ERRORS", "ZFS_REPORTED_DATA_ERRORS"})

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/sbin/zpool")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_runner_zpool_drops_raw_file_paths_before_evidence(self, capture, which):
        capture.return_value = (
            "  pool: secret-zpool\\n"
            "  /dev/disk/by-id/ata-PRIVATE-SERIAL ONLINE 0 1 0\\n"
            "errors: 3 data errors\\n"
            "  secret-zpool/private/private-file-name\\n",
            "", 0, False, False)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            result = SafeRunner(store).run(
                "host", "zpool-status-verbose", ("zpool", "status", "-v"))
            self.assertEqual(result["status"], "ok")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            for hidden in ("secret-zpool", "PRIVATE-SERIAL", "private-file-name"):
                self.assertNotIn(hidden, body)
            self.assertIn("errors: 3 data errors", body)

    def test_no_known_error_is_not_full_integrity_proof(self):
        raw = """  pool: tank
 state: ONLINE
config:
 tank ONLINE 0 0 0
errors: No known data errors
"""
        model, findings = evaluate_storage_correlations(
            {"zpool-status-verbose": r("Z", raw)}, [], {})
        self.assertEqual(model["zfs_reported_data_errors"], 0)
        self.assertFalse(model["filesystem_integrity_proven"])
        self.assertNotIn("ZFS_REPORTED_DATA_ERRORS",
                         {f["rule_id"] for f in findings})


class PVETasksPulseSourceTests(unittest.TestCase):
    def test_offset_page_inversion_without_claiming_lifetime_coverage(self):
        first = [{"type": "vzdump", "starttime": 1800000000-i}
                 for i in range(200)]
        second = [{"type": "vzdump", "starttime": 1800000001}]
        records = {
            "backup-tasks": r("P0", first),
            "backup-task-page-1": r("P1", second),
        }
        result = page_continuity(records, 1799999000, 1800000100)
        self.assertEqual(result["checked_pages"], 2)
        self.assertEqual(result["inverted_boundaries"], 1)


class PVESchedulerSourceTests(unittest.TestCase):
    # PVE test/vzdump_guest_included_test.pl: "Test all guests with node
    # limit" and "Test exclude with node limit".
    def test_node_limited_jobs_do_not_select_other_node(self):
        records = {"backup-jobs": r("J", [
            {"all": 1, "node": "node2", "enabled": 1,
             "schedule": "daily", "exclude": "102"}]),
            "backup-tasks": r("T", [])}
        guests = [
            {"type": "qemu", "vmid": "101", "node": "node1"},
            {"type": "qemu", "vmid": "103", "node": "node2"},
            {"type": "lxc", "vmid": "102", "node": "node2"},
            {"type": "qemu", "vmid": "104"},
        ]
        observed, _ = schedule_execution_assurance(records, guests, {})
        state = {r["guest"]: r["job_selection"] for r in observed["guests"]}
        self.assertEqual(state["qemu/101"], "not-declared-visible")
        self.assertEqual(state["qemu/103"], "declared")
        self.assertEqual(state["lxc/102"], "not-declared-visible")
        self.assertEqual(state["qemu/104"], "uncertain")


class SMARTSourceTests(unittest.TestCase):
    def test_device_threshold_and_identity_scope_no_predictive_claim(self):
        disks = [{"device": "/dev/sda", "identity": "serial-sha256:one",
                  "identity_confidence": "serial", "firmware": "FW",
                  "smart_status": "passed",
                  "ata_attribute_details": {"5": {
                      "device_threshold_crossed": True}}},
                 {"device": "/dev/sdb", "identity": "device:sdb",
                  "identity_confidence": "collision", "firmware": "",
                  "ata_attribute_details": {}}]
        model, findings = smart_model_assurance(disks)
        self.assertEqual(model["smart_passed_threshold_conflicts"], 1)
        self.assertEqual(model["collision_devices"], 1)
        self.assertFalse(model["vendor_raw_value_interpretation_proven"])
        self.assertFalse(model["predictive_failure_scoring_enabled"])
        self.assertEqual({f["rule_id"] for f in findings}, {
            "SMART_DEVICE_THRESHOLD_STATUS_CONFLICT", "SMART_MULTIBAY_IDENTIFIER_COLLISION"})


if __name__ == "__main__":
    unittest.main()
