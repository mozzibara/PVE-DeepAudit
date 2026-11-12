"""Behavioral transpositions of pinned Top-10 upstream negative fixtures.

Every test executes the DeepAudit function; no claim of upstream CI or live
PVE/PBS/Codex sandbox acceptance is made.
"""
import hashlib
import json
import unittest
from datetime import datetime, timezone

from pve_deepaudit.pbs_readonly import _projection
from pve_deepaudit.smart_attribute_assurance import (
    project_ata_attribute_details, project_selftest_history)
from pve_deepaudit.command import _safe_auth_response, _safe_task_index, allowed
from pve_deepaudit.task_response import decode_task_page, safe_task_total
from pve_deepaudit.auth_assurance import tfa_principal_coverage
from pve_deepaudit.backup_history_quality import backup_history_quality
from pve_deepaudit.root_token_assurance import root_token_metrics
from pve_deepaudit.lxc_mount_assurance import inspect_lxc_config
from pve_deepaudit.health import guest_checks
from pve_deepaudit.metrics import disk_metrics

UPID = "UPID:pve:00000001:00000012:673387C4:vzdump:101:root@pam:"
NOW = datetime(2026, 11, 12, tzinfo=timezone.utc)


def rec(eid, body, **extras):
    return {"id": eid, "status": "ok", "truncated": False,
            "_stdout": json.dumps(body), **extras}


def page(**extras):
    return {"upid": UPID, "type": "vzdump", "starttime": 1790000000, **extras}


class PbsRegressions(unittest.TestCase):
    def test_pbs01_job_ok_is_not_snapshot_restore_proof(self):
        out = _projection([{"status": {"last-run-state": "OK"}}])
        self.assertFalse(out["restore_proven"])
        self.assertEqual(out["snapshot_verification"], "unknown")

    def test_pbs02_visible_one_store_cannot_prove_global_acl(self):
        out = _projection([{"store": "secret", "status": {"last-run-state": "OK"}}])
        self.assertFalse(out["all_datastores_visible_proven"])
        self.assertEqual(out["datastore_acl_completeness"], "unknown")
        self.assertNotIn("secret", json.dumps(out))

    def test_pbs03_empty_verify_metadata_never_proves_snapshots(self):
        out = _projection([])
        self.assertEqual(out["visible_jobs"], 0)
        self.assertEqual(out["namespace_coverage"], "unknown")

    def test_pbs04_malformed_status_rejected_no_raw_identifiers(self):
        with self.assertRaises(ValueError):
            _projection([{"id": "PRIVATE", "status": "TOKEN"}])


class SmartRegressions(unittest.TestCase):
    def test_smart01_large_raw_read_error_rate_not_vendor_failure(self):
        rows = project_ata_attribute_details([
            {"id": 1, "value": 100, "thresh": 50,
             "raw": {"value": 123456789}}])
        self.assertEqual(rows["1"]["raw_value"], 123456789)
        self.assertIsNone(rows["1"]["comparable_value"])
        self.assertEqual(rows["1"]["vendor_interpretation"], "unverified")

    def test_smart02_packed_temperature_requires_metadata(self):
        row = project_ata_attribute_details([
            {"id": 194, "value": 90, "raw": {"value": 231252110}, "when_failed": "-"}])["194"]
        self.assertIsNone(row["comparable_value"])
        self.assertEqual(row["comparable_source"], "vendor-metadata-unavailable")

    def test_smart03_explicit_failure_uses_normalized_not_raw(self):
        row = project_ata_attribute_details([
            {"id": 5, "value": 5, "thresh": 10, "when_failed": "FAILING_NOW",
             "raw": {"value": 200}}])["5"]
        self.assertEqual(row["comparable_value"], 5)
        self.assertEqual(row["raw_value"], 200)
        self.assertEqual(row["manufacturer_threshold"], 10)

    def test_smart04_usb_bridge_identical_serial_distinct_device(self):
        records = {"lsblk": rec("1", {"blockdevices": [
            {"name": "sda", "type": "disk", "serial": "FAKE"},
            {"name": "sdb", "type": "disk", "serial": "FAKE"}]})}
        disks = disk_metrics(records)
        self.assertEqual(len(disks), 2)
        self.assertEqual([d["identity_confidence"] for d in disks],
                         ["collision", "collision"])
        self.assertNotIn("FAKE", json.dumps(disks))


class TaskRegressions(unittest.TestCase):
    def test_task01_later_page_end_before_start_rejected(self):
        malformed = json.dumps([page(endtime=1789999999)])
        self.assertIsNone(_safe_task_index(malformed))

    def test_task02_duplicate_casefold_status_or_null_start(self):
        raw = '[{"upid":"' + UPID + '","type":"vzdump","starttime":1790000000,' \
              '"status":"OK","Status":"RUNNING"}]'
        self.assertIsNone(decode_task_page(raw))
        self.assertIsNone(decode_task_page(json.dumps([page(starttime=None)])))

    def test_task03_pinned_end_still_not_gapfree_offset_proof(self):
        quality = backup_history_quality({
            "backup-tasks": rec("a", []),
            "pve-effective-permissions": rec("b", {"/nodes/pve": {"Sys.Audit": 1}}),
        }, "pve", 1790000000, 1790000100)
        self.assertFalse(quality["gap_free_proven"])
        self.assertFalse(quality["concurrent_offset_drift_ruled_out"])

    def test_task04_sys_audit_denial_is_partial(self):
        quality = backup_history_quality({
            "backup-tasks": rec("a", []),
            "pve-effective-permissions": rec("b", {})},
            "pve", 1790000000, 1790000100)
        self.assertEqual(quality["status"], "partial")
        self.assertIn("sys-audit-unconfirmed", quality["reasons"])


class AuthRegressions(unittest.TestCase):
    def _project(self, users, entries):
        u = json.loads(_safe_auth_response("pve-users", json.dumps(users)))
        t = json.loads(_safe_auth_response("pve-tfa-metadata", json.dumps(entries)))
        return tfa_principal_coverage(u, t, now=NOW), json.dumps(u) + json.dumps(t)

    def test_tfa01_hash_join_three_accounts_one_no_confirmed_factor(self):
        us = [{"userid": x, "enable": 1} for x in ("a@pam", "b@pam", "c@pam")]
        tf = [{"userid": x, "entries": [{"type": "totp", "enable": 1}]} for x in ("a@pam", "b@pam")]
        result, serialized = self._project(us, tf)
        self.assertEqual(result["active_visible"], 3)
        self.assertEqual(result["no_enabled_factor_observed"], 1)
        self.assertNotIn("c@pam", serialized)
        self.assertFalse(result["missing_mfa_proven"])

    def test_tfa02_recovery_only_and_disabled_totp_not_enabled(self):
        us = [{"userid": "a@pam", "enable": 1}, {"userid": "b@pam", "enable": 1}]
        tf = [{"userid": "a@pam", "entries": [{"type": "recovery", "enable": 1}]},
              {"userid": "b@pam", "entries": [{"type": "totp", "enable": 0}]}]
        result, _ = self._project(us, tf)
        self.assertEqual(result["enabled_factor_confirmed"], 0)
        self.assertEqual(result["no_enabled_factor_observed"], 2)

    def test_tfa03_denied_user_inventory_cannot_join(self):
        tf = json.loads(_safe_auth_response("pve-tfa-metadata",
                                            json.dumps([{"userid": "a@pam", "entries": []}])))
        self.assertEqual(tfa_principal_coverage(None, tf)["status"], "unknown")

    def test_tfa04_zero_visible_root_tokens_never_global_absence(self):
        key = "token-metadata-" + hashlib.sha256(b"root@pam").hexdigest()[:16]
        result = root_token_metrics({key: rec("1", {
            "count": 0, "unrestricted": 0, "no_expiry": 0, "uncertain": 0})})
        self.assertFalse(result["absence_proven"])


class PveManagerRegressions(unittest.TestCase):
    def test_pve01_server_total_greater_than_bounded_page_capacity(self):
        raw = json.dumps({"data": [page()], "total": 1120})
        self.assertEqual(safe_task_total(raw), 1120)
        self.assertIsNotNone(decode_task_page(raw))
        q = backup_history_quality({
            "backup-tasks": rec("1", [page()], _task_page_total=1120),
            "pve-effective-permissions": rec("2", {"/nodes/pve": {"Sys.Audit": 1}}),
        }, "pve", 1790000000, 1790000100)
        self.assertIn("reported-total-exceeds-observed-capacity", q["reasons"])

    def test_pve02_scope_permission_does_not_follow_task_list_success(self):
        q = backup_history_quality({"backup-tasks": rec("a", []),
                                    "pve-effective-permissions": rec("b", {})},
                                   "pve", 1790000000, 1790000100)
        self.assertFalse(q["node_sys_audit_observed"])

    def test_pve03_running_archived_same_identity_cannot_be_clean_history(self):
        a = page(status="RUNNING")
        b = page(status="OK")
        from pve_deepaudit.backup import _task_results
        _, _, _, _, _, _, q = _task_results({
            "backup-tasks": rec("a", [a, b])}, with_quality=True)
        self.assertGreater(q["duplicates"], 0)

    def test_pve04_optional_status_and_endtime_variation_is_safe(self):
        self.assertIsNotNone(decode_task_page(json.dumps([page(endtime=None)])))
        self.assertIsNone(decode_task_page(json.dumps([page(endtime="garbage")])))


class LxcRegressions(unittest.TestCase):
    def _guest(self, extra):
        return {"type": "lxc", "vmid": "101", "config_evidence": "1",
                "config": {"unprivileged": 1, **extra}}

    def test_lxc01_overlapping_host_idmap_flagged(self):
        g = self._guest({"lxc.idmap": "u 0 100000 500\nu 500 100400 500"})
        v = inspect_lxc_config(g)
        self.assertTrue(v["idmap"]["overlap"])
        self.assertEqual(v["idmap"]["status"], "invalid")

    def test_lxc02_readonly_bind_is_not_effective_mount_proof(self):
        v = inspect_lxc_config(self._guest({"mp0": "/host/secret,mp=/data,ro=1"}))
        self.assertTrue(v["mounts"][0]["readonly_configured"])
        self.assertFalse(v["mounts"][0]["readonly_proven"])

    def test_lxc03_many_mounts_are_counted_not_omitted_silently(self):
        v = inspect_lxc_config(self._guest({
            f"mp{k}": f"disk:vm-101-disk-{k},mp=/data{k}"
            for k in range(101)}))
        self.assertEqual(v["mounts_omitted"], 1)
        self.assertEqual(v["status"], "partial")

    def test_lxc04_source_paths_are_never_opened_or_retained(self):
        v = inspect_lxc_config(self._guest({"mp0": "/SECRET/PRIVATE,mp=/data"}))
        self.assertNotIn("/SECRET", json.dumps(v))
        self.assertEqual(v["mounts"][0]["kind"], "bind")


class ExporterRegressions(unittest.TestCase):
    def test_exp04_readonly_selftest_history_without_running_test(self):
        out = project_selftest_history({"ata_smart_self_test_log": {
            "standard": {"table": [{"status": {"string": "Completed: read failure"}}]}}})
        self.assertEqual(out["previous_failures"], 1)
        self.assertEqual(project_selftest_history({})["status"], "unknown")


class QgaRegressions(unittest.TestCase):
    def test_qga02_independent_probe_failure_status_not_falsely_healthy(self):
        guest = {"type": "qemu", "vmid": "101", "status": "running",
                 "config": {"agent": 1}, "config_evidence": "g",
                 "agent_probes": {
                     "os": {"status": "ok", "evidence_id": "1"},
                     "filesystems": {"status": "error", "evidence_id": "2"},
                     "interfaces": {"status": "timeout", "evidence_id": "3"}}}
        checks = guest_checks([guest])
        unknown = [c for c in checks if c["rule_id"] == "QGA_PROBE_UNKNOWN"]
        self.assertEqual(len(unknown), 2)

    def test_qga03_stopped_guest_not_claimed_agent_succeeded(self):
        guest = {"type": "qemu", "vmid": "101", "status": "stopped",
                 "config": {}, "config_evidence": "g", "snapshots": []}
        self.assertNotIn("QGA_PROBE_UNKNOWN",
                         {x["rule_id"] for x in guest_checks([guest])})


if __name__ == "__main__":
    unittest.main()
