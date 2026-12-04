"""Synthetic regressions for live diagnostic semantic preservation; no host access."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.ai_audit_tools import export_safe_bundle
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.health import security_checks
from pve_deepaudit.security_extensions import ssh_extended_checks
from pve_deepaudit.portable_persistence import project_report, _source_rule_ids
from pve_deepaudit.reports import write_reports
from pve_deepaudit.verify import verify_run
from pve_deepaudit.native_protocol import validate_safe_result, ProtocolDenied
from pve_deepaudit.diagnostic_labels import COVERAGE_AREAS, fallback_failure, safe_probe_type
from pve_deepaudit.checks import DOMAINS


class LiveSemanticsV0544(unittest.TestCase):
    def test_real_rule_producers_and_static_coverage(self):
        rec = {"id": "0001", "status": "ok", "truncated": False,
               "_stdout": "permitrootlogin yes\npasswordauthentication yes\n"}
        findings = security_checks({"sshd-effective": rec})
        findings += ssh_extended_checks({"sshd-effective": rec})
        codes = {x["rule_id"] for x in findings}
        self.assertIn("SSH_ROOT_PASSWORD_PERMITTED", codes)
        projected = project_report({
            "findings": findings + [{"rule_id": "PRIVATE_SYNTHETIC_IDENTIFIER",
                                      "severity": "warning", "evidence_ids": []}],
            "coverage": {"compute": {"status": "complete"},
                         "pve-guest-pending-runtime": {"status": "partial"},
                         "pbs-readonly": {"status": "not-collected"},
                         "PRIVATE_SYNTHETIC_AREA": {"status": "unknown"}},
        }, b"X" * 32)
        self.assertTrue(codes <= {x["rule_id"] for x in projected["findings"]})
        for name in ("compute", "pve-guest-pending-runtime", "pbs-readonly"):
            self.assertIn(name, projected["coverage"])
        self.assertNotIn("PRIVATE_SYNTHETIC", json.dumps(projected))
        self.assertIn("SMART_ATA_197", _source_rule_ids())
        self.assertNotIn("SMART_ATA_999", _source_rule_ids())

    def test_verified_bundle_retains_only_static_probe_and_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = EvidenceStore(root / "runs")
            runner = SafeRunner(store)
            with (patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/sensors"),
                  patch("pve_deepaudit.command.bounded_capture",
                        return_value=("PRIVATE_SYNTHETIC_RAW", "PRIVATE_SYNTHETIC_ERROR",
                                      -9, False, True))):
                entry = runner.run("host", "sensors", ("sensors", "-j"))
            report = {"schema_version": "1", "read_only_policy": True,
                      "summary": {"node": "PRIVATE_SYNTHETIC_HOST", "guests": []},
                      "findings": [], "coverage": {"hardware": {"status": "partial",
                         "attempted": 1, "successful": 0, "evidence_ids": [entry["id"]]}},
                      "metrics": {}, "topology": {}, "network_topology": {}, "adapters": [],
                      "evidence_manifest": store.manifest()}
            write_reports(store.path, report, secret=b"K" * 32,
                          trusted_manifest=store.manifest())
            self.assertTrue(verify_run(store.path)["ok"])
            target = root / "out"
            target.mkdir()
            safe = json.loads(export_safe_bundle(store.path, target).read_text())
            row = safe["evidence"][0]
            self.assertEqual(row["probe_type"], "sensors")
            self.assertEqual(row["failure_kind"], "timeout")
            self.assertEqual(safe["coverage"][0]["area"], "hardware")
            self.assertNotIn("PRIVATE_SYNTHETIC", json.dumps(safe))
            digest = safe["source_integrity"]["report_sha256"]
            validate_safe_result(safe, digest)
            row["probe_type"] = "PRIVATE_SYNTHETIC_ROUTE"
            with self.assertRaises(ProtocolDenied):
                validate_safe_result(safe, digest)

    def test_catalog_includes_all_base_domains_and_fixed_opt_ins(self):
        self.assertTrue(set(DOMAINS) <= COVERAGE_AREAS)
        self.assertEqual(len(COVERAGE_AREAS), 66)
        self.assertIn("admin-observation", COVERAGE_AREAS)
        self.assertIn("admin-rehearsal", COVERAGE_AREAS)
        coverage = {key: {"status": "not-collected", "attempted": 0,
                           "successful": 0, "evidence_ids": []}
                    for key in COVERAGE_AREAS}
        projected = project_report({"coverage": coverage}, b"K" * 32)
        self.assertEqual(set(projected["coverage"]), COVERAGE_AREAS)
        self.assertEqual(projected["coverage"], coverage)

    def test_failure_fallback_is_conservative_and_no_selector(self):
        for status, code, expected in (
            ("error", -9, "signal-exit"),
            ("error", 0, "zero-exit-rejected"),
            ("error", 30, "nonzero-exit"),
            ("unavailable", None, "unavailable"),
            ("unknown", None, "unknown"),
            ("timeout", -9, "timeout"),
            ("ok", 0, "none"),
        ):
            self.assertEqual(fallback_failure(status, code), expected)
        self.assertEqual(safe_probe_type("qemu-123-private", "guest-config"),
                         "route-guest-config")
        self.assertEqual(safe_probe_type("PRIVATE_SYNTHETIC_ROUTE"), "unknown")

    def test_evidence_store_rejects_unregistered_metadata_before_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp) / "runs")
            with self.assertRaises(ValueError):
                store.record("host", "sensors", ["sensors"], "error", "", "",
                             1, 0.1, 1000, probe_type="PRIVATE_SYNTHETIC_ROUTE",
                             failure_kind="nonzero-exit")
            self.assertEqual(store.manifest(), [])
            self.assertEqual(list((store.path / "evidence").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
