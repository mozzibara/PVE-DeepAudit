"""Strict acceptance status/integrity consistency tests for security gates."""
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.realhost import evaluate_run

class AcceptanceSourceStatusTests(unittest.TestCase):
    def make_run(self, root, cert_status, permissions_status):
        store = EvidenceStore(Path(root))
        refs = [
            ("pveversion", ["pveversion", "-v"], "pve-manager/9.4.1", "ok"),
            ("pve-live-tls", ["tls-local", "127.0.0.1:8006"],
             json.dumps({"sha256": "a" * 64}), cert_status),
            ("pve-certificates-info", ["pvesh", "get", "/nodes/pve/certificates/info",
                                      "--output-format", "json"],
             json.dumps([{"file": "pve-ssl.pem", "sha256": "a" * 64}]), cert_status),
            ("pve-effective-permissions", ["pvesh", "get", "/access/permissions",
                                            "--output-format", "json"],
             json.dumps({"data": {"/nodes/pve": {"Sys.Audit": 1}}}), permissions_status)
        ]
        for name, argv, body, status in refs:
            store.record("security", name, argv, status, body, "", 0, 0, 120000)
        report = {"summary": {"node": "pve", "guests": []},
                  "metrics": {"disks": []},
                  "findings": [],
                  "evidence_manifest": store.manifest()}
        store.json("report.json", report)
        return store.path

    def test_error_status_never_proves_sys_audit_or_live_tls(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.make_run(root, "error", "error")
            result = evaluate_run(run, expected_major=9,
                require_live_tls=True, require_sys_audit=True)
            self.assertEqual(result["state"], "rejected")
            self.assertTrue(any("Sys.Audit" in v for v in result["blockers"]))
            self.assertTrue(any("TLS" in v for v in result["blockers"]))

    def test_wrapped_permission_data_is_accepted_only_as_self_report(self):
        with tempfile.TemporaryDirectory() as root:
            run = self.make_run(root, "ok", "ok")
            result = evaluate_run(run, expected_major=9,
                require_live_tls=True, require_sys_audit=True)
            # The portable node identity is HMAC-projected. A raw permission
            # path cannot be joined offline to that node; do not promote this
            # self-reported permission to verified Sys.Audit.
            self.assertIn("Sys.Audit", " ".join(result["blockers"]))
            self.assertTrue(result["checks"]["loopback_tls_candidate_matched"])
            self.assertEqual(result["state"], "rejected") # other mandatory probes absent

if __name__ == "__main__":
    unittest.main()
