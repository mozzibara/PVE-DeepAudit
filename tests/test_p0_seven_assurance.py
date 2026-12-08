"""P0 seven-feature regression suite: adverse evidence, privacy and UNKNOWN semantics.

No real host calls. These tests do NOT certify PVE 8/9 API variants, USB UASP
bridge power behavior, ZFS repair, PBS restore or guest network reachability.
"""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, allowed
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.volume_assurance import (
    project_volume_inventory, assess_volume_references)
from pve_deepaudit.storage_risk_assurance import evaluate_storage_correlations
from pve_deepaudit.backup_proof_chain import build_backup_proof_chain
from pve_deepaudit.network_runtime_assurance import network_runtime_assurance
from pve_deepaudit.schedule_execution_assurance import schedule_execution_assurance
from pve_deepaudit.backup_history_quality import page_continuity, backup_history_quality
from pve_deepaudit.smart_model_assurance import smart_model_assurance
from pve_deepaudit.history import diff_reports


KEY = b"R" * 32


def rec(ident, value, status="ok"):
    return {"id": ident, "status": status, "truncated": False,
            "_stdout": json.dumps(value) if not isinstance(value, str) else value}


def find_codes(findings):
    return {x["rule_id"] for x in findings}


class F04VolumeInventoryTests(unittest.TestCase):
    def test_one_real_reference_and_one_unreferenced_candidate(self):
        raw = [
            {"volid": "local-lvm:vm-101-disk-0", "content": "images",
             "vmid": 101, "notes": "SECRET-DO-NOT-STORE"},
            {"volid": "local-lvm:vm-102-disk-0", "content": "images",
             "vmid": 102},
        ]
        projected = project_volume_inventory(json.dumps(raw), "local-lvm", KEY, "images")
        self.assertIsNotNone(projected)
        self.assertNotIn("SECRET-DO-NOT-STORE", projected)
        self.assertNotIn("vm-101-disk-0", projected)
        records = {
            "node-storage": rec("1", [{"storage": "local-lvm",
                                       "content": "images", "active": 1}]),
            "volume-content-images-local-lvm": rec("2", json.loads(projected)),
        }
        guests = [{"type": "qemu", "vmid": "101", "config_status": "ok",
                   "config": {"scsi0": "local-lvm:vm-101-disk-0,size=32G"}}]
        data, findings = assess_volume_references(records, guests, secret=KEY)
        self.assertEqual(data["status"], "observed-local-only")
        self.assertEqual(data["guest_disk_references"], 1)
        self.assertEqual(data["volumes_visible"], 2)
        self.assertEqual(len(data["unreferenced_candidates"]), 1)
        self.assertFalse(data["deletion_safe"])
        self.assertIn("PVE_UNREFERENCED_VOLUME_CANDIDATE", find_codes(findings))
        self.assertNotIn("vm-102-disk-0", json.dumps(data))

    def test_missing_config_or_denied_storage_is_never_comprehensive(self):
        proj = project_volume_inventory(json.dumps([
            {"volid": "local:100/rootfs", "content": "rootdir"}]), "local", KEY, "rootdir")
        self.assertIsNotNone(proj)
        valid = {"node-storage": rec("1", [
            {"storage": "local", "content": "rootdir", "active": 1}]),
            "volume-content-rootdir-local": rec("2", json.loads(proj))}
        denied = {**valid, "volume-content-rootdir-local": rec("2", {}, status="error")}
        guest = {"type": "lxc", "vmid": "100", "config_status": "ok",
                 "config": {"rootfs": "local:100/rootfs"}}
        positive, _ = assess_volume_references(valid, [guest], secret=KEY)
        self.assertEqual(positive["status"], "observed-local-only")
        self.assertEqual(positive["guest_disk_references"], 1)
        missing = {**guest, "config": None}
        for label, records, target in (("missing-config", valid, missing),
                                       ("denied-storage", denied, guest),
                                       ("both", denied, missing)):
            with self.subTest(label=label):
                state, _ = assess_volume_references(records, [target], secret=KEY)
                self.assertEqual(state["status"], "partial")
                self.assertEqual(state["reference_coverage"], "partial")
                self.assertFalse(state["cross_node_visibility_proven"])

    def test_invalid_volid_type_and_wrong_storage_rejected(self):
        for payload in (
            [{"volid": "foreign:vm-101-disk-0", "content": "images"}],
            [{"volid": "local-lvm:../../password=secret", "content": "images"}],
            [{"volid": 10, "content": "images"}],
            [{"volid": "local-lvm:valid", "content": "iso"}],
            [{"volid": "local-lvm:a"}, {"volid": "local-lvm:a"}],
        ):
            with self.subTest(payload=payload):
                self.assertIsNone(project_volume_inventory(
                    json.dumps(payload), "local-lvm", KEY, "images"))

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_runner_drops_raw_volume_identifier_before_disk(self, capture, which):
        capture.return_value = (json.dumps([
            {"volid": "local-lvm:vm-101-disk-0", "content": "images",
             "secret_note": "PRIVATE-IN-RAW"}
        ]), "", 0, False, False)
        args = ("pvesh", "get", "/nodes/pve/storage/local-lvm/content",
                "--content", "images", "--output-format", "json")
        self.assertTrue(allowed(args))
        self.assertFalse(allowed(("pvesh", "set", *args[2:])))
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            row = SafeRunner(store).run("host", "volume-content-images-local-lvm", args)
            self.assertEqual(row["status"], "ok")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("vm-101-disk-0", body)
            self.assertNotIn("PRIVATE-IN-RAW", body)
            self.assertIn("volume_hash", body)


class F07StorageCorrelationTests(unittest.TestCase):
    def test_zfs_checksum_errors_alert_without_recoverability_claim(self):
        zpool = ("  pool: tank\n state: ONLINE\nconfig:\n"
                 "       NAME        STATE     READ WRITE CKSUM\n"
                 "       tank        ONLINE    0    0    0\n"
                 "         sda       ONLINE    0    0    2\n")
        records = {"zpool-status-verbose": rec("Z", zpool),
                   "lvs": rec("L", {"report": [{"lv": [
                       {"lv_attr": "twi-a-tz--", "segtype": "thin-pool"}]}]})}
        disks = [{"device": "/dev/sda", "identity": "serial-sha256:123",
                  "identity_confidence": "serial"}]
        state, findings = evaluate_storage_correlations(
            records, disks, {"status": "observed", "arrays": []})
        self.assertEqual(state["zfs_vdev_nonzero_error_rows"], 1)
        self.assertEqual(state["zfs_vdev_error_counters"]["checksum"], 2)
        self.assertEqual(state["zfs_direct_disk_matches"], 1)
        self.assertFalse(state["filesystem_integrity_proven"])
        self.assertIn("ZFS_VDEV_HISTORICAL_IO_ERRORS", find_codes(findings))

    def test_missing_zfs_probe_is_unknown_not_pool_ok(self):
        state, findings = evaluate_storage_correlations({}, [], {})
        self.assertEqual(state["status"], "unknown")
        self.assertIsNone(state["zfs_pool_count"])
        self.assertFalse(state["device_path_attribution_proven"])
        self.assertEqual(findings, [])


class F03ProofChainTests(unittest.TestCase):
    def test_pbs_verify_job_success_is_not_restore_or_snapshot_proof(self):
        records = {
            "node-storage": rec("S", [{"storage": "local", "content": "backup",
                                       "type": "dir", "active": 1}]),
            "backup-content-local": rec("A", [{"vmid": 101, "type": "qemu",
                                                "ctime": 1790000000}]),
            "backup-jobs": rec("J", [{"schedule": "daily", "enabled": 1,
                                       "storage": "local", "vmid": "101"}]),
            "backup-tasks": rec("T", []),
        }
        pbs = {"jobs": {"verify": {"visible_jobs": 1,
                    "last_run_state_counts": {"ok": 1, "failure": 0,
                                              "unknown": 0}}},
               "evidence_ids": ["V"]}
        proof, findings = build_backup_proof_chain(
            records, [{"type": "qemu", "vmid": "101"}], pbs, [], {})
        self.assertEqual(proof["artifacts_listed"], 1)
        self.assertEqual(proof["pbs_verify_jobs_last_run_ok"], 1)
        self.assertEqual(proof["pbs_snapshot_manifest_verification"], "unknown")
        self.assertFalse(proof["independently_verified_restore"])
        self.assertFalse(proof["guests"][0]["restore_proven"])
        self.assertIn("BACKUP_PROOF_CHAIN_RESTORE_UNVERIFIED", find_codes(findings))

    def test_missing_storage_scope_yields_unavailable_not_no_backup(self):
        result, _ = build_backup_proof_chain(
            {}, [{"type": "lxc", "vmid": "102"}], {}, [], {})
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["guests"][0]["artifact_observation"], "unknown")


class F05NetworkRuntimeTests(unittest.TestCase):
    def test_running_guest_missing_kernel_tag_is_configuration_candidate(self):
        graph = {"guest_links": [{
            "guest": "qemu/101", "nic": "net0", "vlan_tag": 110,
            "guest_port_kernel_observed": True,
            "vlan_in_kernel_guest_port_membership": False,
            "firewall_enabled": True}],
            "runtime_vlan": {"status": "kernel-observed"}, "evidence_ids": ["N"],
            "sdn": {"status": "observed-partial"}}
        records = {"firewall": rec("F", {"enable": 0}),
                   "node-firewall": rec("NF", {"enable": 1}),
                   "nft-ruleset": rec("NFT", {"proxmox_tables": 1})}
        state, findings = network_runtime_assurance(
            graph, records, [{"type": "qemu", "vmid": "101", "status": "running"}])
        self.assertEqual(state["live_guest_port_vlan_mismatch_candidates"], 1)
        self.assertEqual(state["firewall_declared_disabled_with_guest_requests"], 1)
        self.assertFalse(state["network_reachability_proven"])
        self.assertEqual(find_codes(findings), {
            "PVE_GUEST_PORT_VLAN_MEMBERSHIP_MISMATCH",
            "PVE_GUEST_FIREWALL_SCOPE_DISABLED",
        })

    def test_stopped_guest_or_no_kernel_cannot_assert_mismatch(self):
        graph = {"guest_links": [{
            "guest": "qemu/101", "nic": "net0", "vlan_tag": 110,
            "guest_port_kernel_observed": False,
            "vlan_in_kernel_guest_port_membership": False}],
            "runtime_vlan": {"status": "unavailable"}, "evidence_ids": []}
        state, findings = network_runtime_assurance(
            graph, {}, [{"type": "qemu", "vmid": "101", "status": "stopped"}])
        self.assertEqual(state["live_guest_port_vlan_mismatch_candidates"], 0)
        self.assertEqual(findings, [])


class F08TaskPageTests(unittest.TestCase):
    def test_detect_inverted_offset_boundaries_and_total_drift(self):
        pages = {
            "backup-tasks": rec("P0", [
                {"type": "vzdump", "starttime": 200},
                {"type": "vzdump", "starttime": 100}]),
        }
        observed = page_continuity(pages, 90, 300)
        self.assertEqual(observed["checked_pages"], 1)
        self.assertEqual(observed["inverted_boundaries"], 0)
        self.assertFalse(observed["inconsistent_total_hints"])
        pages["backup-tasks"] = rec("P0", [
            {"type": "vzdump", "starttime": 200},
            {"type": "vzdump", "starttime": 280},
            {"type": "vzdump", "starttime": 80}])
        bad = page_continuity(pages, 90, 300)
        self.assertEqual(bad["out_of_order_rows"], 1)
        self.assertEqual(bad["outside_window_rows"], 1)

    def test_total_hint_change_detected_across_full_first_page(self):
        items = [{"type": "vzdump", "starttime": 1800000000-i} for i in range(200)]
        records = {"backup-tasks": {**rec("A", items), "_task_page_total": 400},
                   "backup-task-page-1": {**rec("B", [{"type": "vzdump",
                       "starttime": 1799990000}]), "_task_page_total": 401}}
        state = page_continuity(records, 1799990000, 1800000000)
        self.assertTrue(state["inconsistent_total_hints"])
        self.assertIn("pagination-total-changed-during-scan",
            backup_history_quality(records, "pve", 1799990000, 1800000000)["reasons"])

    def test_empty_window_is_not_gap_free_proof(self):
        result = backup_history_quality(
            {"backup-tasks": rec("E", [])}, "pve", 1799990000, 1800000000)
        self.assertFalse(result["gap_free_proven"])
        self.assertFalse(result["restore_proven"])


class F09ScheduleAssuranceTests(unittest.TestCase):
    def test_schedule_declared_but_no_sample_is_unknown_not_missed(self):
        records = {
            "backup-jobs": rec("J", [{"vmid": "101", "schedule": "daily",
                                       "enabled": 1}]),
            "backup-tasks": rec("T", [], status="error"),
        }
        state, findings = schedule_execution_assurance(
            records, [{"type": "qemu", "vmid": "101"}],
            {"status": "not-collected", "policies": []})
        self.assertEqual(state["guests"][0]["job_selection"], "declared")
        self.assertFalse(state["missing_schedule_execution_proven"])
        self.assertIn("BACKUP_SCHEDULE_EXECUTION_UNCONFIRMED", find_codes(findings))

    def test_confirmed_fresh_artifact_does_not_prove_job_trigger(self):
        records = {"backup-jobs": rec("J", [{"vmid": "101", "schedule": "daily"}]),
                   "backup-tasks": rec("T", [])}
        state, findings = schedule_execution_assurance(
            records, [{"type": "qemu", "vmid": "101"}],
            {"policies": [{"guest": "qemu/101", "status": "observed-within-window"}]})
        self.assertEqual(state["guests"][0]["recovery_point_freshness"],
                         "observed-within-window")
        self.assertFalse(state["guests"][0]["execution_schedule_missed_proven"])
        self.assertEqual(findings, [])


class F14SmartAssuranceTests(unittest.TestCase):
    def test_threshold_vs_smart_pass_is_warning_not_predictive_failure(self):
        disks = [{
            "identity": "serial-sha256:a", "identity_confidence": "serial",
            "device": "/dev/sda", "evidence_id": "D", "firmware": "FW1",
            "smart_status": "passed",
            "ata_attribute_details": {"187": {"device_threshold_crossed": True}}
        }]
        state, findings = smart_model_assurance(disks)
        self.assertEqual(state["smart_passed_threshold_conflicts"], 1)
        self.assertFalse(state["predictive_failure_scoring_enabled"])
        self.assertIn("SMART_DEVICE_THRESHOLD_STATUS_CONFLICT", find_codes(findings))

    def test_multibay_collision_requires_unknown(self):
        disks = [{"identity_confidence": "collision", "device": "/dev/sda",
                  "ata_attribute_details": {}},
                 {"identity_confidence": "collision", "device": "/dev/sdb",
                  "ata_attribute_details": {}}]
        state, findings = smart_model_assurance(disks)
        self.assertEqual(state["collision_devices"], 2)
        self.assertIn("SMART_MULTIBAY_IDENTIFIER_COLLISION", find_codes(findings))

    def test_model_firmware_mismatch_disables_ata_raw_deltas(self):
        def disk(model, fw, raw):
            return {"identity": "wwn-sha256:a",
                    "identity_secondary": "model-serial-sha256:same",
                    "model": model, "firmware": fw,
                    "ata_attributes": {"197": raw}}
        before = {"findings": [], "coverage": {}, "metrics": {"disks": [
            disk("WD", "FW1", 1)]}}
        after = {"findings": [], "coverage": {}, "metrics": {"disks": [
            disk("WD", "FW2", 9)]}}
        report = diff_reports(before, after)
        self.assertEqual(report["disk_metric_increases"], [])
        self.assertEqual(len(report["disk_ata_trend_uncertainties"]), 1)
        after["metrics"]["disks"][0]["firmware"] = "FW1"
        report = diff_reports(before, after)
        self.assertEqual(report["disk_metric_increases"][0]["increase"], 8)
        self.assertEqual(report["disk_ata_trend_uncertainties"], [])
        after["metrics"]["disks"][0]["firmware"] = "FW2"
        report = diff_reports(before, after)
        self.assertEqual(report["disk_metric_increases"], [])
        self.assertEqual(len(report["disk_ata_trend_uncertainties"]), 1)


class P0AdditionalSafetyTests(unittest.TestCase):
    def test_volume_opt_in_flag_is_disabled_by_default(self):
        from pve_deepaudit import cli
        with patch("pve_deepaudit.cli.scan", return_value=0) as scan:
            self.assertEqual(cli.main(["scan", "--output", "./audits"]), 0)
            self.assertFalse(scan.call_args[0][0].volume_inventory)
            self.assertEqual(cli.main(["scan", "--volume-inventory",
                                       "--output", "./audits"]), 0)
            self.assertTrue(scan.call_args[0][0].volume_inventory)

    def test_unused_disk_is_not_an_orphan_candidate(self):
        contents = project_volume_inventory(json.dumps([
            {"volid": "local:100/vm-100-disk-0.qcow2", "content": "images"}]), "local", KEY, "images")
        self.assertIsNotNone(contents)
        source = {
            "node-storage": rec("A", [{"storage": "local", "content": "images"}]),
            "volume-content-images-local": rec("B", json.loads(contents)),
        }
        guests = [{"type": "qemu", "vmid": "100", "config_status": "ok",
                   "config": {"unused0": "local:100/vm-100-disk-0.qcow2"}}]
        status, findings = assess_volume_references(source, guests, secret=KEY)
        self.assertEqual(status["detached_config_references"], 1)
        self.assertEqual(status["unreferenced_candidates"], [])
        self.assertEqual(findings, [])

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_backup_inventory_is_projected_before_persist(self, capture, which):
        capture.return_value = (
            json.dumps([{"volid": "pbs:backup/vm/101/2026-11-12",
                         "vmid": 101, "subtype": "qemu", "ctime": 1790000000,
                         "secret_note": "BACKUP-SECRET-PATH"}]),
            "", 0, False, False)
        args = ("pvesh", "get", "/nodes/pve/storage/pbs/content",
                "--content", "backup", "--output-format", "json")
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            row = SafeRunner(store).run("host", "backup-content-pbs", args)
            self.assertEqual(row["status"], "ok")
            parsed = json.loads(row["_stdout"])
            self.assertEqual(parsed[0]["type"], "qemu")
            self.assertEqual(parsed[0]["vmid"], 101)
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("BACKUP-SECRET-PATH", body)
            self.assertNotIn("pbs:backup/vm/101", body)
            self.assertIn("ctime", body)

    def test_storage_api_requires_projected_name_and_fixed_filter(self):
        base = ("pvesh", "get", "/nodes/pve/storage/pbs/content")
        self.assertFalse(allowed(base + ("--output-format", "json")))
        self.assertFalse(allowed(("pvesh", "get", "/access/users",
                                  "--content", "backup", "--output-format", "json")))
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            with patch("pve_deepaudit.command.shutil.which",
                       side_effect=AssertionError("lookup must not run")) as lookup, \
                 patch("pve_deepaudit.command.bounded_capture",
                       side_effect=AssertionError("capture must not run")) as capture:
                with self.assertRaises(ValueError):
                    SafeRunner(store).run("host", "not-projected",
                        base + ("--content", "backup", "--output-format", "json"))
                lookup.assert_not_called()
                capture.assert_not_called()
            self.assertEqual(store.manifest(), [])

    def test_unprojected_volume_api_get_is_denied_before_execution(self):
        args = ("pvesh", "get", "/nodes/pve/storage/local/content",
                "--content", "images", "--output-format", "json")
        self.assertTrue(allowed(args))
        self.assertFalse(allowed(("pvesh", "get", "/access/users",
                                  "--content", "images",
                                  "--output-format", "json")))
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            with patch("pve_deepaudit.command.shutil.which",
                       side_effect=AssertionError("lookup must not run")) as lookup, \
                 patch("pve_deepaudit.command.bounded_capture",
                       side_effect=AssertionError("capture must not run")) as capture:
                with self.assertRaises(ValueError):
                    SafeRunner(store).run("host", "unprojected-content", args)
                lookup.assert_not_called()
                capture.assert_not_called()
            self.assertEqual(store.manifest(), [])

    def test_volume_hashes_use_private_per_run_key(self):
        source = json.dumps([{"volid": "local:100/vm-100-disk-0.raw", "content": "images"}])
        first = project_volume_inventory(source, "local", b"A" * 32, "images")
        second = project_volume_inventory(source, "local", b"B" * 32, "images")
        self.assertNotEqual(json.loads(first)["items"][0]["volume_hash"],
                            json.loads(second)["items"][0]["volume_hash"])

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_rejected_storage_response_does_not_persist_secret_stderr(self, capture, which):
        capture.return_value = (
            json.dumps([{"volid": "local:../secret-volume", "content": "images",
                         "note": "RAW-SECRET-NOTE"}]),
            "RAW-SECRET-STDERR", 0, False, False)
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            row = SafeRunner(store).run(
                "host", "volume-content-images-local",
                ("pvesh", "get", "/nodes/pve/storage/local/content",
                 "--content", "images", "--output-format", "json"))
            self.assertEqual(row["status"], "error")
            artifact = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("RAW-SECRET-NOTE", artifact)
            self.assertNotIn("RAW-SECRET-STDERR", artifact)

    def test_disabled_schedule_is_not_counted_as_expected_execution(self):
        inputs = {"backup-jobs": rec("J", [
            {"vmid": "101", "enabled": 0, "schedule": "daily"},
            {"vmid": "102", "enabled": 1, "schedule": "daily"}]),
            "backup-tasks": rec("T", [])}
        state, _ = schedule_execution_assurance(inputs, [
            {"type": "qemu", "vmid": "101"}, {"type": "qemu", "vmid": "102"}], {})
        self.assertEqual(state["scheduled_jobs_visible"], 1)
        self.assertEqual(state["guests"][0]["job_selection"], "not-declared-visible")
        self.assertEqual(state["guests"][1]["job_selection"], "declared")

    def test_firewall_unknown_does_not_create_disabled_warning(self):
        graph = {"guest_links": [{
            "guest": "qemu/101", "nic": "net0", "firewall_enabled": True}],
            "runtime_vlan": {"status": "unavailable"}, "evidence_ids": []}
        status, findings = network_runtime_assurance(
            graph, {}, [{"type": "qemu", "vmid": "101", "status": "running"}])
        self.assertIsNone(status["cluster_firewall_enabled"])
        self.assertIsNone(status["node_firewall_enabled"])
        self.assertEqual(status["firewall_declared_disabled_with_guest_requests"], 0)
        self.assertEqual(findings, [])

    def test_zfs_vdev_error_row_sums_do_not_prove_unique_events(self):
        src = {"zpool-status-verbose": rec("Z", """  pool: tank
 state: ONLINE
    tank ONLINE 0 0 1
      mirror-0 ONLINE 0 0 1
        sda ONLINE 0 0 1
""")}
        status, _ = evaluate_storage_correlations(src, [], {})
        self.assertEqual(status["zfs_vdev_error_counters"]["checksum"], 3)
        self.assertFalse(status["zfs_counter_sum_unique_physical_errors_proven"])
        self.assertIn("double-count", status["zfs_counter_semantics"])


if __name__ == "__main__":
    unittest.main()
