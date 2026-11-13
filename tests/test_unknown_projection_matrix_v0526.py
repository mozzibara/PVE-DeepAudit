"""UNKNOWN negative-fixture matrix for bounded projection and external imports.

Projection failure must return None (or an explicit unknown marker), never
"observed" or "safe". No real external files, commands or APIs are touched.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from pve_deepaudit import (
    adapters, bridge_vlan_runtime, compliance_profiles, config_archive,
    external_security_adapters, management_security, osquery_adapter,
    official_backup_inclusion, p1_api_assurance, pbs_inventory_assurance,
    pbs_job_assurance, pbs_readonly, pool_membership_assurance,
    privacy_projection, pve_resilience, qga_assurance, realhost,
    recovery_assurance, runtime_api_assurance, sdn_assurance,
    smart_attribute_assurance, storage_detail_preview, task_response,
    volume_assurance, zfs_disk_aliases,
)

SECRET = b"a" * 32
BAD = "{invalid-json"

INVALID_PROJECTOR_CASES = (
    ("PVE-pending", lambda: runtime_api_assurance.project_guest_pending(BAD)),
    ("PVE-current", lambda: runtime_api_assurance.project_guest_current(BAD)),
    ("PVE-storage-status", lambda: runtime_api_assurance.project_storage_status(BAD)),
    ("PVE-guest-config", lambda: privacy_projection.project_guest_config(BAD, SECRET)),
    ("PVE-backup-included", lambda: official_backup_inclusion.project_included_volumes(BAD, SECRET)),
    ("PVE-RRD", lambda: p1_api_assurance.project_rrd(BAD)),
    ("PVE-LXC-interfaces", lambda: p1_api_assurance.project_lxc_interfaces(BAD)),
    ("PVE-QGA-disks", lambda: p1_api_assurance.project_qga_disk(BAD, "disks")),
    ("PVE-snapshot-config", lambda: p1_api_assurance.project_snapshot_summary(BAD, SECRET)),
    ("PVE-backup-job-detail", lambda: p1_api_assurance.project_backup_job_detail(BAD, SECRET)),
    ("PVE-bridge-vlan", lambda: bridge_vlan_runtime.project_bridge_vlans(BAD)),
    ("PVE-SDN", lambda: sdn_assurance.project_sdn_response("sdn-vnets", BAD)),
    ("PVE-pool-members", lambda: pool_membership_assurance.project_pool_members(BAD, "pool", SECRET)),
    ("PVE-resilience", lambda: pve_resilience.project_resilience_source("ceph-health", BAD)),
    ("QGA-os", lambda: qga_assurance.project_qga_get("os", BAD)),
    ("PVE-volume-inventory", lambda: volume_assurance.project_volume_inventory(
        BAD, "store", SECRET, "images")),
    ("PVE-backup-content", lambda: volume_assurance.project_backup_content(BAD, "store")),
    ("PVE-volume-detail", lambda: storage_detail_preview.project_volume_detail(
        BAD, SECRET, "store:vm-101-disk-0")),
    ("PVE-prune-preview", lambda: storage_detail_preview.project_prune_preview(
        BAD, SECRET, "store:qemu:101")),
    ("PVE-tasks", lambda: task_response.decode_task_page(BAD)),
    ("PBS-job-config", lambda: pbs_job_assurance.project_job_config({}, "verify")),
    ("PBS-groups", lambda: pbs_inventory_assurance.project_groups({})),
    ("PBS-files", lambda: pbs_inventory_assurance.project_files({})),
    ("PBS-snapshots", lambda: pbs_readonly.project_snapshot_metadata({}, SECRET)),
    ("management-security", lambda: management_security._json({
        "status": "error", "id": "1001", "_stdout": '{"enable":1}' })),
)


class ProjectionMatrix(unittest.TestCase):
    def test_malformed_source_is_not_projected_as_success(self):
        self.assertGreaterEqual(len(INVALID_PROJECTOR_CASES), 25)
        for label, case in INVALID_PROJECTOR_CASES:
            with self.subTest(source=label):
                self.assertIsNone(case(), label)

    def test_invalid_disk_alias_listing_cannot_claim_symlinks_observed(self):
        self.assertIsNone(zfs_disk_aliases.project_disk_by_id_aliases(
            "PRIVATE-UNRECOGNIZED-DIRECTORY-OUTPUT", SECRET))
        self.assertIsNotNone(zfs_disk_aliases.project_disk_by_id_aliases(
            "total 0\n", SECRET))

    def test_unknown_smart_attribute_table_must_not_gain_zero_failure_claim(self):
        value = smart_attribute_assurance.project_selftest_history({})
        self.assertEqual(value["status"], "unknown")
        self.assertIsNone(value["previous_failures"])
        self.assertEqual(
            smart_attribute_assurance.project_ata_attribute_details([{"id": "bad"}]), {})


class ImportBoundaryMatrix(unittest.TestCase):
    def test_invalid_external_spec_rejected_without_file_access_or_success(self):
        invalid = (
            ("general-JSON", lambda: adapters.import_findings("not-a-spec", None)),
            ("Lynis", lambda: adapters.import_lynis_report("not-a-spec", None)),
            ("compliance-XCCDF", lambda: compliance_profiles.import_compliance_benchmark(
                "not-a-spec", None)),
            ("security-scan", lambda: external_security_adapters.import_security_scan(
                "unsupported", "not-a-spec", None)),
            ("osquery", lambda: osquery_adapter.import_osquery_packages(
                "not-a-spec", None)),
            ("recovery", lambda: recovery_assurance.import_recovery_evidence(
                "not-a-spec", None)),
            ("host-archive", lambda: config_archive.inspect_host_archives([], [], None)),
            ("realhost-invalid-version", lambda: realhost.evaluate_run(
                Path("/nonexistent/deepaudit"), expected_major=7)),
        )
        self.assertGreaterEqual(len(invalid), 8)
        for kind, action in invalid:
            with self.subTest(import_boundary=kind):
                with self.assertRaises(ValueError):
                    action()


if __name__ == "__main__":
    unittest.main()
