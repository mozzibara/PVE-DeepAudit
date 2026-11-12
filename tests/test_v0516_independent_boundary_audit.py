"""Independent v0.5.16 cross-module privacy and correctness regressions.

All executions are mocked; no PVE host or disk is contacted.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, allowed
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.health import security_checks
from pve_deepaudit.verify import verify_run
from pve_deepaudit.pool_membership_assurance import pool_hash, project_pool_members
from pve_deepaudit.schedule_execution_assurance import schedule_execution_assurance


class BoundEvidenceProbeSecurity(unittest.TestCase):
    def _run_forbidden(self, name, args):
        self.assertTrue(allowed(args), f"Fixture must start from an allowlisted command: {args!r}")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            with patch("pve_deepaudit.command.shutil.which") as which:
                with self.assertRaises(ValueError):
                    SafeRunner(store).run("host", name, args)
                which.assert_not_called()
            self.assertEqual(store.manifest(), [])

    def test_sensitive_pve_endpoints_reject_alias_names_before_execution(self):
        paths = [
            ("/access/users", "pve-users"),
            ("/access/tfa", "pve-tfa-metadata"),
            ("/access/permissions", "pve-effective-permissions"),
            ("/cluster/sdn/zones", "sdn-zones"),
            ("/nodes/pve/certificates/info", "pve-certificates-info"),
            ("/nodes/pve/qemu/101/config", "qemu-101-config"),
            ("/nodes/pve/lxc/102/snapshot", "lxc-102-snapshots"),
            ("/nodes/pve/qemu/101/agent/get-fsinfo", "qemu-101-agent-filesystems"),
            ("/nodes/pve/replication", "replication-status"),
            ("/cluster/ceph/status", "ceph-health"),
        ]
        for path, correct in paths:
            with self.subTest(path=path):
                self._run_forbidden("raw-pve-bypass", (
                    "pvesh", "get", path, "--output-format", "json"))
                self.assertNotEqual("raw-pve-bypass", correct)

    def test_task_list_name_must_match_page_offset(self):
        args = ("pvesh", "get", "/nodes/pve/tasks",
                "--typefilter", "vzdump", "--source", "all",
                "--limit", "200", "--start", "200", "--since",
                "1790000000", "--output-format", "json")
        self._run_forbidden("backup-tasks", args)
        self._run_forbidden("backup-task-page-2", args)

    def test_task_status_and_log_can_never_be_saved_under_raw_probe(self):
        upid = "UPID:pve:00000001:00000002:00000003:vzdump:101:root@pam:"
        self._run_forbidden("backup-unprojected-status", (
            "pvesh", "get", "/nodes/pve/tasks/" + upid + "/status",
            "--output-format", "json"))
        self._run_forbidden("backup-unprojected-log", (
            "pvesh", "get", "/nodes/pve/tasks/" + upid + "/log",
            "--start", "0", "--limit", "3000", "--output-format", "json"))

    def test_sensitive_static_commands_are_fixed_to_projectors(self):
        for args in (
            ("bridge", "-j", "vlan", "show"),
            ("nft", "-j", "list", "ruleset"),
            ("nft", "-j", "list", "tables"),
            ("cat", "/etc/default/pveproxy"),
            ("docker", "ps", "-a", "--format", "{{json .}}"),
        ):
            with self.subTest(args=args):
                self._run_forbidden("unprojected-raw-evidence", args)

    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/sbin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_token_api_get_persists_no_plain_userid_argument_or_token_id(
            self, capture, which):
        capture.return_value = (
            json.dumps([{"tokenid": "SECRET-TOKEN-ID", "privsep": 0,
                         "expire": 0, "comment": "PRIVATE-USER-NOTE"}]),
            "private username root@pam in unstructured stderr",
            0, False, False,
        )
        userid = "root@pam"
        name = "token-metadata-" + hashlib.sha256(userid.encode()).hexdigest()[:16]
        args = ("pvesh", "get", f"/access/users/{userid}/token",
                "--output-format", "json")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            row = SafeRunner(store).run("security", name, args)
            self.assertEqual(row["status"], "ok")
            self.assertEqual(json.loads(row["_stdout"])["unrestricted"], 1)
            evidence = (store.path / store.manifest()[0]["path"]).read_text()
            for value in ("root@pam", "SECRET-TOKEN-ID",
                          "PRIVATE-USER-NOTE", "private username"):
                self.assertNotIn(value, evidence)
            self.assertIn("<redacted-principal>", evidence)

    def test_wrong_user_token_name_is_rejected_even_if_prefix_matches(self):
        args = ("pvesh", "get", "/access/users/root@pam/token",
                "--output-format", "json")
        self._run_forbidden("token-metadata-wrong-digest", args)




class CrossModuleRegressions(unittest.TestCase):
    @patch("pve_deepaudit.command.shutil.which", return_value="/usr/sbin/pvesh")
    @patch("pve_deepaudit.command.bounded_capture")
    def test_acl_does_not_persist_nonroot_name_or_raw_resource_path(
            self, capture, which):
        capture.return_value = (
            json.dumps([
                {"ugid": "root@pam", "roleid": "Administrator", "path": "/"},
                {"ugid": "private.employee@pam", "roleid": "Administrator",
                 "path": "/pool/PRIVATE-TEAM"},
                {"ugid": "user_with_note@pam", "roleid": "PVEAuditor",
                 "path": "/vms/SECRET-VM"},
            ]), "sensitive stderr principal private.employee@pam", 0, False, False)
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            rec = SafeRunner(store).run(
                "security", "pve-acls",
                ("pvesh", "get", "/access/acl", "--output-format", "json"))
            self.assertEqual(rec["status"], "ok")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            for secret in ("private.employee@pam", "PRIVATE-TEAM",
                           "user_with_note@pam", "SECRET-VM", "sensitive stderr"):
                self.assertNotIn(secret, body)
            values = json.loads(rec["_stdout"])
            self.assertEqual(len(values), 2)
            findings = security_checks({"pve-acls": rec})
            matches = [x for x in findings if x["rule_id"] == "PVE_BROAD_ADMINISTRATOR"]
            self.assertEqual(len(matches), 1)
            for finding in matches:
                self.assertNotIn("private.employee@pam", finding["detail"])
                self.assertNotIn("PRIVATE-TEAM", finding["detail"])
            self.assertIn("principal-hmac", matches[0]["detail"])

    def test_pool_and_all_combination_denied_membership_is_unknown_not_yes(self):
        job = [{"pool": "privatePool", "all": 1, "enabled": 1,
                "schedule": "daily"}]
        records = {"backup-jobs": {
            "id": "J", "status": "ok", "truncated": False,
            "_stdout": json.dumps(job)},
            "backup-tasks": {
                "id": "T", "status": "ok", "truncated": False,
                "_stdout": "[]"},
        }
        guests = [{"type": "qemu", "vmid": "101", "node": "pve"}]
        unknown, _ = schedule_execution_assurance(records, guests, {}, pool_secret=b"K" * 32)
        self.assertEqual(unknown["guests"][0]["job_selection"], "uncertain")
        projected = project_pool_members(json.dumps([{
            "poolid": "privatePool", "members": [],
        }]), "privatePool", b"K" * 32)
        records["pool-members-" + pool_hash(b"K" * 32, "privatePool")] = {
            "id": "P", "status": "ok", "truncated": False,
            "_stdout": projected}
        contradictory, _ = schedule_execution_assurance(
            records, guests, {}, pool_secret=b"K" * 32)
        self.assertEqual(contradictory["guests"][0]["job_selection"], "uncertain")

    def test_malformed_vmid_pool_lookup_returns_unknown(self):
        from pve_deepaudit.pool_membership_assurance import pool_guest_membership
        secret = b"K" * 32
        response = project_pool_members(json.dumps([{
            "poolid": "privatePool", "members": [{"type": "qemu", "vmid": 101}],
        }]), "privatePool", secret)
        records = {
            "pool-members-" + pool_hash(secret, "privatePool"): {
                "id": "P", "status": "ok", "truncated": False, "_stdout": response,
            },
        }
        for bad in (101, None, 0.5, {}, [], True):
            with self.subTest(bad=bad):
                self.assertEqual(pool_guest_membership(
                    records, "privatePool", "qemu", bad, secret), "unknown")

    def test_pool_only_member_known_yet_no_task_execution_proven(self):
        jobs = [{"pool": "privatePool", "enabled": 1, "schedule": "daily"}]
        members = project_pool_members(json.dumps([{
            "poolid": "privatePool", "members": [{"type": "qemu", "vmid": 101}],
        }]), "privatePool", b"K" * 32)
        records = {
            "backup-jobs": {"id": "J", "status": "ok", "truncated": False,
                            "_stdout": json.dumps(jobs)},
            "backup-tasks": {"id": "T", "status": "ok", "truncated": False,
                             "_stdout": "[]"},
            "pool-members-" + pool_hash(b"K" * 32, "privatePool"): {
                "id": "P", "status": "ok", "truncated": False,
                "_stdout": members,
            },
        }
        report, _ = schedule_execution_assurance(
            records, [{"type": "qemu", "vmid": "101", "node": "pve"}], {},
            pool_secret=b"K" * 32)
        self.assertEqual(report["guests"][0]["job_selection"], "declared")
        self.assertFalse(report["guests"][0]["execution_schedule_missed_proven"])
        self.assertFalse(report["guests"][0]["restore_proven"])



class NewP0P1EvidenceIntegrityTests(unittest.TestCase):
    def test_new_metrics_missing_refs_fail_offline_verify(self):
        report = {
            "evidence_manifest": [],
            "findings": [],
            "metrics": {
                "storage_correlations": {"evidence_ids": ["9998"]},
                "volume_references": {"evidence_ids": ["9997"]},
                "network_policy_assurance": {"evidence_ids": ["9996"]},
                "backup_proof_chain": {"guests": [{
                    "guest": "qemu/101", "evidence_ids": ["9995"]}]},
                "guest_backup_log_samples": {"evidence_ids": ["9994"]},
                "backup_schedule_assurance": {"evidence_ids": ["9993"]},
                "smart_model_assurance": {"evidence_ids": ["9992"]},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            (root / "report.json").write_text(json.dumps(report))
            result = verify_run(root)
            self.assertFalse(result["ok"])
            for missing in ("9998", "9997", "9996", "9995", "9994", "9993", "9992"):
                self.assertTrue(any(missing in x for x in result["problems"]), missing)

    def test_bad_nested_evidence_id_container_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            (root / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "findings": [],
                "metrics": {"guest_backup_log_samples": {"evidence_ids": "9999"},
                            "backup_proof_chain": {"guests": [{
                                "evidence_id": "9998"}]}}
            }))
            outcome = verify_run(root)
            self.assertFalse(outcome["ok"])
            self.assertTrue(any("must be a list" in x for x in outcome["problems"]))
            self.assertTrue(any("9998" in x for x in outcome["problems"]))

    def test_absent_optional_metric_refs_remain_backwards_compatible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evidence").mkdir()
            (root / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "findings": [],
                "metrics": {"backup_proof_chain": {"status": "unknown"},
                            "guest_backup_log_samples": {"per_guest_verdicts": []}},
            }))
            self.assertTrue(verify_run(root)["ok"])


if __name__ == "__main__":
    unittest.main()
