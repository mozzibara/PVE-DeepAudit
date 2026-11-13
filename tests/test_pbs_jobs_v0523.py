"""PBS 4.2 official flattened job state, ACL-scoped configuration, safety and privacy."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.pbs_job_assurance import is_safe_job_config_path, project_job_config
from pve_deepaudit.pbs_readonly import (_get_json, _projection,
                                       collect_pbs_readonly, project_snapshot_metadata)


class PBSJobMetadataV0523Tests(unittest.TestCase):
    def test_official_flattened_last_run_state_and_legacy_nested(self):
        data = [
            {"id": "private-1", "store": "private-store", "last-run-state": "OK"},
            {"id": "private-2", "last-run-state": "ERROR: private path"},
            {"id": "private-3", "last-run-state": "FAILED"},
            {"id": "private-4"},
        ]
        self.assertEqual(_projection(data)["last_run_state_counts"],
                         {"ok": 1, "failure": 2, "unknown": 1})
        self.assertEqual(_projection([{"status": {"last-run-state": "OK"}}])
                         ["last_run_state_counts"]["ok"], 1)
        for invalid in (
            [{"status": "ok"}],
            [{"last-run-state": 42}],
            [{"last-run-state": "OK", "status": {"last-run-state": "ERROR"}}],
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    _projection(invalid)
        self.assertNotIn("private", json.dumps(_projection(data)))

    def test_snapshot_hmac_is_unique_across_datastore_and_namespace(self):
        secret = b"x" * 32
        rows = [{"backup-type": "vm", "backup-id": "same-id",
                 "backup-time": 1790000000,
                 "verification": {"state": "ok"}}]
        a = project_snapshot_metadata(rows, secret, scope="store-a/ns-a")
        b = project_snapshot_metadata(rows, secret, scope="store-b/ns-a")
        c = project_snapshot_metadata(rows, secret, scope="store-a/ns-b")
        self.assertEqual(a["verification"]["ok"], 1)
        self.assertTrue(a["snapshot_ids_scope_bound"])
        self.assertNotEqual(a["snapshots"][0]["snapshot_hmac"],
                            b["snapshots"][0]["snapshot_hmac"])
        self.assertNotEqual(a["snapshots"][0]["snapshot_hmac"],
                            c["snapshots"][0]["snapshot_hmac"])
        self.assertIsNone(project_snapshot_metadata(rows, secret, scope="../bad"))
        self.assertFalse(project_snapshot_metadata(rows, secret)
                         ["snapshot_ids_scope_bound"])

    def test_config_exact_allowlist_and_no_run_or_mutations(self):
        for permitted in ("config/verify", "config/prune"):
            self.assertTrue(is_safe_job_config_path(permitted))
        for forbidden in ("config/verify/job", "config/verify?foo=bar",
                          "admin/verify/job/run", "config/prune/id",
                          "admin/prune/foo/run", "config/verify/../prune"):
            self.assertFalse(is_safe_job_config_path(forbidden))
            with self.assertRaises(ValueError):
                _get_json("https://pbs.invalid:8007", forbidden,
                          "PBSAPIToken=x", None, 1)

    def test_projection_official_schema_aggregate_only(self):
        verify = project_job_config([
            {"id": "SECRET-JOB-A", "store": "SECRET-STORE", "ns": "PRIVATE/NS",
             "schedule": "daily", "ignore-verified": True,
             "outdated-after": 30, "max-depth": 0,
             "comment": "PRIVATE-COMMENT"},
            {"id": "SECRET-JOB-B", "store": "SECRET-STORE",
             "ignore-verified": False},
        ], "verify")
        self.assertEqual(verify["visible_jobs"], 2)
        self.assertEqual(verify["namespace_scoped_jobs"], 1)
        self.assertEqual(verify["zero_depth_jobs"], 1)
        self.assertEqual(verify["scheduled_jobs"], 1)
        self.assertEqual(verify["ignore_verified_effective_jobs"], 1)
        self.assertEqual(verify["outdated_after_configured_jobs"], 1)
        self.assertFalse(verify["all_jobs_visible_proven"])
        self.assertNotIn("SECRET", json.dumps(verify))
        self.assertNotIn("PRIVATE", json.dumps(verify))
        prune = project_job_config([
            {"id": "SECRET-PRUNE", "store": "SECRET-STORE",
             "schedule": "weekly", "disable": True,
             "keep-daily": 7, "keep-last": 2, "ns": "PRIVATE/NS"},
            {"id": "SECRET-PRUNE2", "store": "SECRET-STORE",
             "schedule": "daily"},
        ], "prune")
        self.assertEqual(prune["disabled_jobs"], 1)
        self.assertEqual(prune["retention_setting_counts"]["keep-daily"], 1)
        self.assertEqual(prune["no_retention_limit_configured_jobs"], 1)
        self.assertEqual(prune["visible_jobs"], 2)
        self.assertNotIn("SECRET", json.dumps(prune))

    def test_schema_rejection_unknown_not_false_clean(self):
        for kind, bad in (
            ("verify", [{"id": "a", "store": "s", "ignore-verified": "yes"}]),
            ("verify", [{"id": "a", "store": "s", "max-depth": 8}]),
            ("verify", [{"id": "../a", "store": "s"}]),
            ("verify", [{"id": "a", "store": "s", "outdated-after": -1}]),
            ("verify", [{"id": "a", "store": "s"}, {"id": "a", "store": "s"}]),
            ("prune", [{"id": "a", "store": "s"}]),
            ("prune", [{"id": "a", "store": "s", "schedule": "daily", "disable": 1}]),
            ("prune", [{"id": "a", "store": "s", "schedule": "daily", "keep-daily": "7"}]),
        ):
            with self.subTest(kind=kind, bad=bad):
                self.assertIsNone(project_job_config(bad, kind))
        self.assertIsNone(project_job_config([{}] * 257, "verify"))
        self.assertIsNone(project_job_config(None, "verify"))

    def _run(self, get, *, job_config=True):
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            token.write_text("PBSAPIToken=auditor@pbs!read:super-secret-123456")
            token.chmod(0o600)
            store = EvidenceStore(Path(tmp) / "evidence")
            with patch("pve_deepaudit.pbs_readonly._get_json", side_effect=get) as mocked:
                metrics, findings = collect_pbs_readonly(
                    "https://hidden-pbs.invalid", token, store,
                    job_config=job_config)
            evidence = "\n".join(
                (store.path / rec["path"]).read_text()
                for rec in store.manifest())
            return metrics, findings, evidence, [x.args[1] for x in mocked.call_args_list]

    def test_endpoint_hash_is_private_execution_scoped(self):
        def get(*_):
            return [], "a" * 64
        first, _, _, _ = self._run(get, job_config=False)
        second, _, _, _ = self._run(get, job_config=False)
        self.assertNotEqual(first["endpoint_hash"], second["endpoint_hash"])
        self.assertEqual(len(first["endpoint_hash"]), 16)
        self.assertNotIn("hidden-pbs.invalid", json.dumps(first))

    def test_opt_in_off_preserves_three_baseline_gets(self):
        m, _, _, paths = self._run(
            lambda *a: ([{"last-run-state": "OK"}], "a" * 64),
            job_config=False)
        self.assertEqual(paths, ["admin/verify", "admin/gc", "admin/prune"])
        self.assertEqual(m["job_configs"], {})
        self.assertEqual(m["jobs"]["verify"]["last_run_state_counts"]["ok"], 1)

    def test_version_gate_and_no_configuration_dispatch(self):
        def get(_, path, *__):
            return ({"version": "3.4.0"} if path == "version" else [], "a" * 64)
        m, findings, _, paths = self._run(get)
        self.assertEqual(paths, ["admin/verify", "admin/gc", "admin/prune", "version"])
        self.assertEqual(m["job_configs"]["status"], "unknown")
        self.assertIn("PBS_JOB_CONFIG_VERSION_UNKNOWN",
                      {x["rule_id"] for x in findings})

    def test_config_gets_private_projection_and_warning_on_unknown_retention(self):
        def get(_, path, *__):
            rows = {
                "admin/verify": [{"last-run-state": "ERROR: secret-file", "id": "HIDDEN-1"}],
                "admin/gc": [],
                "admin/prune": [{"last-run-state": "OK"}],
                "version": {"version": "4.2.9-1"},
                "config/verify": [{"id": "HIDDEN-1", "store": "SECRET-DS",
                                   "ns": "PRIVATE/NS", "schedule": "daily",
                                   "comment": "PRIVATE"}],
                "config/prune": [{"id": "HIDDEN-2", "store": "SECRET-DS",
                                  "schedule": "daily"}],
            }
            return rows[path], "b" * 64
        m, findings, evidence, paths = self._run(get)
        self.assertEqual(paths[-3:], ["version", "config/verify", "config/prune"])
        self.assertEqual(m["job_configs"]["verify"]["visible_jobs"], 1)
        self.assertEqual(m["job_configs"]["prune"]["no_retention_limit_configured_jobs"], 1)
        self.assertEqual(m["jobs"]["verify"]["last_run_state_counts"]["failure"], 1)
        self.assertIn("PBS_LIVE_JOB_LAST_RUN_FAILURE",
                      {f["rule_id"] for f in findings})
        self.assertIn("PBS_VISIBLE_PRUNE_RETENTION_UNSET",
                      {f["rule_id"] for f in findings})
        for forbidden in ("SECRET-DS", "PRIVATE", "HIDDEN-1",
                          "super-secret", "hidden-pbs.invalid", "secret-file"):
            self.assertNotIn(forbidden, json.dumps(m))
            self.assertNotIn(forbidden, evidence)

    def test_failed_or_malformed_config_never_claimed_healthy(self):
        def get(_, path, *__):
            if path == "version":
                return {"version": "4.2.10"}, "a" * 64
            if path == "config/verify":
                raise OSError("Secret token=NEVER-PERSIST")
            if path == "config/prune":
                return [{"id": "../BAD", "store": "x", "schedule": "daily"}], "a" * 64
            return [], "a" * 64
        m, findings, evidence, _ = self._run(get)
        self.assertEqual(m["job_configs"]["verify"]["status"], "unknown")
        self.assertEqual(m["job_configs"]["prune"]["status"], "unknown")
        self.assertEqual(sum(f["rule_id"] == "PBS_JOB_CONFIG_UNKNOWN"
                             for f in findings), 2)
        self.assertNotIn("NEVER-PERSIST", evidence)


if __name__ == "__main__":
    unittest.main()
