"""P1 wave 1: source-bounded failure, parent and pagination regressions.

Simulated PVE/PBS metadata only; no host mutation or restore execution.
"""
from __future__ import annotations

import json
import unittest

from pve_deepaudit.backup_history_quality import page_continuity, backup_history_quality
from pve_deepaudit.backup_proof_chain import build_backup_proof_chain
from pve_deepaudit.schedule_execution_assurance import schedule_execution_assurance
from pve_deepaudit.volume_assurance import (
    project_backup_content, project_volume_inventory, assess_volume_references,
)

SECRET = b"F" * 32


def record(ident: str, value, status: str = "ok", total=None):
    out = {"id": ident, "status": status, "truncated": False,
           "_stdout": value if isinstance(value, str) else json.dumps(value)}
    if total is not None:
        out["_task_page_total"] = total
    return out


def ids(findings):
    return {f.get("rule_id") for f in findings}


class PBSArtifactVerificationP1(unittest.TestCase):
    def _run(self, states):
        originals = [
            {"volid": f"pbs:backup/vm/101/2026-11-{i:02d}T00:00:00Z",
             "subtype": "qemu", "vmid": 101, "ctime": 1790000000 + i,
             **({"verification": {"state": state, "upid": "SENSITIVE-UPID"}}
                if state is not None else {})}
            for i, state in enumerate(states, 1)
        ]
        raw = project_backup_content(json.dumps(originals), "pbs")
        self.assertIsNotNone(raw)
        self.assertNotIn("SENSITIVE-UPID", raw)
        source = {
            "node-storage": record("S", [
                {"storage": "pbs", "content": "backup", "type": "pbs", "active": 1}]),
            "backup-content-pbs": record("B", json.loads(raw)),
            "backup-tasks": record("T", []),
            "backup-jobs": record("J", [{"schedule": "daily", "enabled": 1}]),
        }
        return build_backup_proof_chain(
            source, [{"type": "qemu", "vmid": "101"}], {}, [], {})

    def test_failed_visible_snapshot_warns_and_stays_nonrestored(self):
        state, findings = self._run(["ok", "failed", None])
        self.assertEqual(
            state["pve_pbs_visible_artifact_verification_state_counts"],
            {"ok": 1, "failed": 1, "unknown": 0, "absent": 1})
        self.assertEqual(state["guests"][0]["pve_pbs_last_verification_observation"],
                         "reported-failure-on-visible-artifact")
        self.assertIn("PBS_VISIBLE_ARTIFACT_LAST_VERIFY_FAILED", ids(findings))
        self.assertFalse(state["independently_verified_restore"])
        self.assertFalse(state["pbs_chunk_integrity_verified"])
        self.assertFalse(state["task_results"]["source_complete"])
        self.assertTrue(state["task_results"]["observed_page_sample_readable"])
        self.assertNotIn("SENSITIVE-UPID", json.dumps(state) + json.dumps(findings))

    def test_success_is_only_storage_report_not_restore(self):
        state, findings = self._run(["ok", "ok"])
        self.assertNotIn("PBS_VISIBLE_ARTIFACT_LAST_VERIFY_FAILED", ids(findings))
        self.assertEqual(state["guests"][0]["pve_pbs_last_verification_observation"],
                         "reported-ok-on-all-visible-artifacts")
        self.assertEqual(state["pbs_snapshot_manifest_verification"], "unknown")
        self.assertFalse(state["independently_verified_restore"])

    def test_unknown_and_absent_do_not_raise_false_failures(self):
        state, findings = self._run([None, "unrecognized-state"])
        self.assertNotIn("PBS_VISIBLE_ARTIFACT_LAST_VERIFY_FAILED", ids(findings))
        self.assertEqual(state["pve_pbs_visible_artifact_verification_state_counts"]["unknown"], 1)
        self.assertEqual(state["pve_pbs_visible_artifact_verification_state_counts"]["absent"], 1)


class CloneParentP1(unittest.TestCase):
    def _inventory(self, payload, kind="images"):
        obj = project_volume_inventory(json.dumps(payload), "local", SECRET, kind)
        self.assertIsNotNone(obj)
        return obj

    def test_clone_parent_protects_visible_base_from_candidate_list(self):
        projected = self._inventory([
            {"volid": "local:base-100-disk-0", "content": "images", "vmid": 100},
            {"volid": "local:vm-101-disk-0", "content": "images", "vmid": 101,
             "parent": "local:base-100-disk-0"},
        ])
        self.assertNotIn("local:base-100", projected)
        records = {
            "node-storage": record("S", [{"storage": "local", "active": 1,
                                          "content": "images"}]),
            "volume-content-images-local": record("I", json.loads(projected)),
        }
        guests = [{"type": "qemu", "vmid": "101", "config_status": "ok",
                   "config": {"scsi0": "local:vm-101-disk-0,size=8G"}}]
        state, findings = assess_volume_references(records, guests, secret=SECRET)
        self.assertEqual(state["linked_clone_parent_references"], 1)
        self.assertEqual(state["linked_parent_volumes_visible"], 1)
        self.assertEqual(state["unreferenced_candidate_total"], 0)
        self.assertNotIn("PVE_UNREFERENCED_VOLUME_CANDIDATE", ids(findings))
        self.assertFalse(state["snapshot_visibility_proven"])
        self.assertFalse(state["deletion_safe"])

    def test_parent_reference_does_not_imply_parent_is_listed(self):
        projected = self._inventory([
            {"volid": "local:vm-101-disk-0", "content": "images",
             "parent": "other:base-100-disk-0"},
        ])
        records = {
            "node-storage": record("S", [{"storage": "local", "content": "images"}]),
            "volume-content-images-local": record("I", json.loads(projected)),
        }
        state, _ = assess_volume_references(records, [
            {"type": "qemu", "vmid": "101", "config_status": "ok",
             "config": {"scsi0": "local:vm-101-disk-0"}}], secret=SECRET)
        self.assertEqual(state["linked_clone_parent_references"], 1)
        self.assertEqual(state["linked_parent_volumes_visible"], 0)
        self.assertFalse(state["cross_node_visibility_proven"])

    def test_invalid_parent_rejects_entire_untrusted_projection(self):
        for parent in ("/tmp/PRIVATE", "local:../../x", 123, "local:"):
            with self.subTest(parent=parent):
                data = project_volume_inventory(json.dumps([
                    {"volid": "local:vm-101-disk-0", "parent": parent}]),
                    "local", SECRET, "images")
                self.assertIsNone(data)

    def test_same_parent_per_run_secret_changes_hash(self):
        obj = [{"volid": "local:vm-101-disk-0", "parent": "local:base-100-disk-0"}]
        a = project_volume_inventory(json.dumps(obj), "local", b"A" * 32, "images")
        b = project_volume_inventory(json.dumps(obj), "local", b"B" * 32, "images")
        self.assertNotEqual(json.loads(a)["items"][0]["parent_hash"],
                            json.loads(b)["items"][0]["parent_hash"])


class TaskPaginationP1(unittest.TestCase):
    def test_terminal_short_page_total_mismatch_detects_missing_rows(self):
        pages = {
            "backup-tasks": record("T", [
                {"type": "vzdump", "starttime": 1790000000}], total=2),
        }
        result = page_continuity(pages, 1789990000, 1790001000)
        self.assertEqual(result["observed_rows"], 1)
        self.assertEqual(result["stable_total_hint"], 2)
        self.assertTrue(result["terminal_total_disagreement"])
        self.assertIn("pagination-terminal-total-mismatch",
                      backup_history_quality(pages, "pve", 1789990000, 1790001000)["reasons"])

    def test_observed_rows_above_total_is_not_silent_success(self):
        pages = {"backup-tasks": record("T", [
            {"type": "vzdump", "starttime": 1790000000},
            {"type": "vzdump", "starttime": 1789999999}], total=1)}
        model = page_continuity(pages, 1789990000, 1790001000)
        self.assertTrue(model["reported_total_below_observed_rows"])
        self.assertTrue(model["terminal_total_disagreement"])

    def test_additional_page_after_short_page_is_inconsistent(self):
        pages = {"backup-tasks": record("T0", [
            {"type": "vzdump", "starttime": 1790000000}]),
            "backup-task-page-1": record("T1", [
                {"type": "vzdump", "starttime": 1789999999}])}
        model = page_continuity(pages, 1789990000, 1790001000)
        self.assertTrue(model["unexpected_page_after_short_page"])
        self.assertEqual(model["checked_pages"], 1)

    def test_stable_count_does_not_prove_gap_free_history(self):
        pages = {"backup-tasks": record("T", [
            {"type": "vzdump", "starttime": 1790000000}], total=1)}
        model = page_continuity(pages, 1789990000, 1790001000)
        self.assertFalse(model["terminal_total_disagreement"])
        quality = backup_history_quality(pages, "pve", 1789990000, 1790001000)
        self.assertFalse(quality["gap_free_proven"])
        self.assertFalse(quality["concurrent_offset_drift_ruled_out"])


class ScheduleMetadataP1(unittest.TestCase):
    def test_job_next_run_and_repeat_missed_are_declarations_only(self):
        jobs = [{"enabled": 1, "schedule": "daily", "vmid": "101",
                 "node": "pve", "next-run": 1794510000, "repeat-missed": 1},
                {"enabled": 1, "schedule": "daily", "vmid": "102",
                 "node": "pve", "next-run": "NOT-AN-EPOCH",
                 "repeat-missed": 0}]
        records = {"backup-jobs": record("J", jobs),
                   "backup-tasks": record("T", [])}
        state, findings = schedule_execution_assurance(records, [
            {"type": "qemu", "vmid": "101", "node": "pve"},
            {"type": "lxc", "vmid": "102", "node": "pve"}], {})
        self.assertEqual(state["scheduled_jobs_visible"], 2)
        self.assertEqual(state["scheduled_jobs_next_run_visible"], 1)
        self.assertEqual(state["scheduled_jobs_next_run_missing_or_invalid"], 1)
        self.assertEqual(state["scheduled_jobs_repeat_missed_enabled"], 1)
        self.assertEqual(state["guests"][0]["earliest_declared_next_run_epoch"], 1794510000)
        self.assertTrue(state["guests"][0]["repeat_missed_declared_on_selected_job"])
        self.assertIsNone(state["guests"][1]["earliest_declared_next_run_epoch"])
        self.assertFalse(state["missing_schedule_execution_proven"])
        self.assertFalse(state["calendar_timezone_dst_validation_proven"])
        self.assertFalse(state["notification_delivered_proven"])
        self.assertFalse(state["guests"][0]["execution_schedule_missed_proven"])
        self.assertFalse(state["guests"][0]["task_history_complete"])
        self.assertFalse(state["guests"][0]["task_history_gap_free_proven"])
        self.assertTrue(state["guests"][0]["task_page_sample_consistent"])

    def test_disabled_jobs_never_qualify_for_next_run(self):
        records = {"backup-jobs": record("J", [
            {"enabled": 0, "vmid": "101", "schedule": "daily",
             "next-run": 1794510000, "repeat-missed": 1}])}
        state, _ = schedule_execution_assurance(records, [
            {"type": "qemu", "vmid": "101", "node": "pve"}], {})
        self.assertEqual(state["scheduled_jobs_visible"], 0)
        self.assertEqual(state["scheduled_jobs_next_run_visible"], 0)
        self.assertEqual(state["scheduled_jobs_repeat_missed_enabled"], 0)
        self.assertEqual(state["guests"][0]["job_selection"], "not-declared-visible")

if __name__ == "__main__":
    unittest.main()
