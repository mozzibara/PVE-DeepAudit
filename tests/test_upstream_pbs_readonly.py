"""Read-only PBS API verification from Proxmox official verify/gc/prune GETs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.pbs_readonly import _origin, _token, _projection, collect_pbs_readonly, _get_json


class PBSReadOnlyTests(unittest.TestCase):
    def test_only_https_origin_and_explicit_authorized_token(self):
        for value in ("http://pbs.invalid:8007", "https://a:secret@pbs.invalid",
                      "https://pbs.invalid/api2/json", "https://pbs.invalid?token=x",
                      "https://pbs.invalid:bad"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _origin(value)
        self.assertEqual(_origin("https://pbs.invalid"), "https://pbs.invalid:8007")
        with tempfile.TemporaryDirectory() as temp:
            secret = Path(temp) / "token"
            secret.write_text("PBSAPIToken=reader@pbs!audit:1234567890abcdef")
            secret.chmod(0o600)
            self.assertIn("PBSAPIToken=", _token(secret))
            secret.chmod(0o644)
            with self.assertRaises(ValueError):
                _token(secret)

    def test_job_projection_is_permission_scoped_not_restore_proof(self):
        projected = _projection([
            {"id": "private", "status": {"last-run-state": "OK"}},
            {"id": "hidden", "status": {"last-run-state": "ERROR: unavailable"}},
            {"id": "other", "status": {}}])
        self.assertEqual(projected["last_run_state_counts"],
                         {"ok": 1, "failure": 1, "unknown": 1})
        self.assertNotIn("private", json.dumps(projected))
        with self.assertRaises(ValueError):
            _projection([{"status": "error"}])

    @patch("pve_deepaudit.pbs_readonly._get_json")
    def test_three_gets_redacted_job_ids_and_failed_probe_unknown(self, get):
        def fixture(origin, path, auth, ctx, timeout):
            if path == "admin/gc":
                raise ValueError("simulated failure with token=SHOULD_NOT_LEAK")
            return ([{"id": "privateJob", "store": "tenantSecret",
                      "status": {"last-run-state": "OK"}}], "f" * 64)
        get.side_effect = fixture
        with tempfile.TemporaryDirectory() as temp:
            token = Path(temp) / "auth"
            token.write_text("PBSAPIToken=auditor@pbs!safe:verysecret123456")
            token.chmod(0o600)
            store = EvidenceStore(Path(temp) / "out")
            metrics, findings = collect_pbs_readonly(
                "https://pbs.invalid:8007", token, store)
            self.assertEqual(get.call_count, 3)
            self.assertEqual(metrics["status"], "partial")
            self.assertEqual(len(metrics["evidence_ids"]), 3)
            self.assertIn("PBS_LIVE_GET_UNKNOWN", {x["rule_id"] for x in findings})
            entire = " ".join((store.path / x["path"]).read_text()
                              for x in store.manifest())
            for secret in ("verysecret123456", "SHOULD_NOT_LEAK", "privateJob",
                           "tenantSecret", "pbs.invalid"):
                self.assertNotIn(secret, entire)

    def test_unknown_endpoint_is_never_dispatched(self):
        with self.assertRaises(ValueError):
            _get_json("https://pbs.invalid:8007", "admin/restore",
                      "token", None, 8)


if __name__ == "__main__":
    unittest.main()
