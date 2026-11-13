"""v0.5.32 privacy/semantic differential and indirect persistence RED/GREEN tests.

All identifiers are synthetic.  The original analysis view must remain intact;
only the portable representation may contain run-scoped pseudonyms.
"""
from __future__ import annotations

import ast
import json
import unittest

from pve_deepaudit.portable_persistence import project_report
from tools.audit_persistence_sinks import Detector

KEY_A = b"A" * 32
KEY_B = b"B" * 32
OPAQUE = "unstructured-rain-forest-identifier-7492"


def synthetic_report():
    return {
        "summary": {"node": OPAQUE, "guests": [
            {"type": "qemu", "vmid": 101, "status": "running"},
            {"type": "lxc", "vmid": 102, "status": "stopped"},
        ]},
        "findings": [{"rule_id": "SMART_DEVICE_THRESHOLD_STATUS_CONFLICT",
                      "severity": "critical", "title": OPAQUE,
                      "detail": OPAQUE, "evidence_ids": ["0001"],
                      "source": "native"}],
        "metrics": {
            "smart_model_assurance": {
                "device_reported_threshold_crossings": 2,
                "smart_passed_threshold_conflicts": 1,
                "ata_attribute_details": [
                    {"raw_value": 7, "normalized_value": 34,
                     "manufacturer_threshold": 36,
                     "device_threshold_crossed": True,
                     "evidence_ids": ["0001"]}],
            },
            "pbs_readonly": {
                "snapshot_count_verified": 0,
                "snapshot_count_complete": False,
                "snapshot_verification": {
                    "status": "unknown", "manifest_listed": False,
                    "visible_files": 0},
                "namespace_coverage": {
                    "reported_snapshots": 0, "all_namespaces_visible_proven": False},
            },
            "backup_proof_chain": {
                "verification_state": "unknown",
                "artifact_observation": {"listed": 0, "status": "unknown"},
                "snapshot_verification": {"reported_snapshots": 0},
                "evidence_ids": ["0001"],
            },
            "runtime_api_assurance": {
                "probed_guests": 2, "pending_changes": 1,
                "runtime_state_unknown": 0, "mismatched": 1,
                "pending_status": "observed", "runtime_status": "running",
            },
            "network_topology": {
                "interface_count": 2, "physical_uplink_candidates": 1,
                "vlan_aware": True, "vlan_tag": 101,
            },
            "storage_risk_assurance": {
                "zfs_vdev_nonzero_error_rows": 1,
                "zfs_reported_data_errors": 3,
                "zfs_error_summary_complete": True,
            },
            "metadata": {
                OPAQUE: {"status": "unknown", "count": 0},
                "message": OPAQUE,
            },
        },
        "coverage": {"backup": {"status": "partial",
                                "attempted": 2, "successful": 1,
                                "evidence_ids": ["0001"]}},
        "evidence_manifest": [
            {"id": "0001", "status": "ok", "path": "evidence/0001.json",
             "sha256": "a" * 64}
        ],
    }


class PrivacySemanticDifferentialTests(unittest.TestCase):
    def test_metric_semantics_and_unknown_zero_remain_distinguishable(self):
        raw = synthetic_report()
        projected = project_report(raw, KEY_A)
        for domain, fields in {
            "smart_model_assurance": ("device_reported_threshold_crossings",
                "smart_passed_threshold_conflicts", "ata_attribute_details"),
            "pbs_readonly": ("snapshot_count_verified", "snapshot_count_complete",
                "snapshot_verification", "namespace_coverage"),
            "backup_proof_chain": ("verification_state", "artifact_observation",
                "snapshot_verification"),
            "runtime_api_assurance": ("probed_guests", "pending_changes",
                "runtime_state_unknown", "mismatched", "pending_status",
                "runtime_status"),
            "network_topology": ("interface_count", "physical_uplink_candidates",
                "vlan_aware", "vlan_tag"),
            "storage_risk_assurance": ("zfs_vdev_nonzero_error_rows",
                "zfs_reported_data_errors", "zfs_error_summary_complete"),
        }.items():
            with self.subTest(domain=domain):
                origin = raw["metrics"][domain]
                durable = projected["metrics"][domain]
                for field in fields:
                    self.assertIn(field, durable, (domain, field))
                    if not isinstance(origin[field], (dict, list)):
                        self.assertEqual(durable[field], origin[field])
        self.assertEqual(projected["metrics"]["pbs_readonly"]
                         ["snapshot_verification"]["status"], "unknown")
        self.assertEqual(projected["metrics"]["pbs_readonly"]
                         ["snapshot_verification"]["visible_files"], 0)
        self.assertEqual(projected["metrics"]["smart_model_assurance"]
                         ["ata_attribute_details"][0]["device_threshold_crossed"], True)
        self.assertEqual(projected["metrics"]["smart_model_assurance"]
                         ["ata_attribute_details"][0]["raw_value"], 7)
        self.assertEqual(projected["findings"][0]["evidence_ids"], ["0001"])
        self.assertEqual(projected["evidence_manifest"][0]["path"], "evidence/0001.json")
        self.assertEqual(raw["summary"]["node"], OPAQUE)  # in-memory view unchanged

    def test_run_scoped_identity_links_and_unregistered_dynamic_keys(self):
        raw = synthetic_report()
        raw["metrics"]["runtime_api_assurance"]["vmid"] = 101
        one = project_report(raw, KEY_A)
        again = project_report(raw, KEY_A)
        different_run = project_report(raw, KEY_B)
        guest_id = one["summary"]["guests"][0]["vmid"]
        self.assertEqual(guest_id, one["metrics"]["runtime_api_assurance"]["vmid"])
        self.assertEqual(one, again)
        self.assertNotEqual(guest_id, different_run["summary"]["guests"][0]["vmid"])
        dumped = json.dumps(one, ensure_ascii=False)
        self.assertNotIn(OPAQUE, dumped)
        self.assertTrue(any(key.startswith("field-hmac:")
            for key in one["metrics"]["metadata"]))
        self.assertEqual(one["findings"][0]["severity"], "critical")

    def test_source_verified_finding_explanation_retains_useful_information(self):
        # All four labels are literal findings declared by backup_proof_chain.py.
        # An invented user value with a similar shape must still be anonymized.
        report = {"findings": [{
            "rule_id": "BACKUP_PROOF_CHAIN_RESTORE_UNVERIFIED",
            "severity": "unknown",
            "title": "Backup evidence cannot establish independent recoverability",
            "detail": "Tasks, storage artifacts and PBS verification jobs are distinct evidence levels; snapshot manifest/chunk verification and a witnessed restore remain unproven",
            "target": "backup/recoverability",
            "source": "native:p0-proof-chain",
            "evidence_ids": ["0001"],
        }]}
        projected = project_report(report, KEY_A)["findings"][0]
        for field in ("title", "detail", "target", "source"):
            self.assertEqual(projected[field], report["findings"][0][field], field)
        report["findings"][0]["title"] = OPAQUE
        self.assertTrue(project_report(report, KEY_A)["findings"][0]
                        ["title"].startswith("value-hmac:"))

    def test_source_scoped_key_does_not_escape_metrics_namespace(self):
        raw = synthetic_report()
        raw["smart_model_assurance"] = {"raw_value": 9}
        projected = project_report(raw, KEY_A)
        # The source domain name is an existing registered report field,
        # but its reviewed *nested* fields must not gain root-level privilege.
        self.assertIn("smart_model_assurance", projected)
        self.assertNotIn("raw_value", projected["smart_model_assurance"])
        self.assertTrue(any(k.startswith("field-hmac:")
                            for k in projected["smart_model_assurance"]))

    def test_invalid_severity_fails_to_unknown(self):
        raw = synthetic_report()
        raw["findings"][0]["severity"] = OPAQUE
        out = project_report(raw, KEY_A)
        self.assertEqual(out["findings"][0]["severity"], "unknown")


class DirectEvidenceIdentityDifferentialTests(unittest.TestCase):
    def test_direct_guest_ids_are_hmac_and_join_portable_report_in_run(self):
        from pathlib import Path
        import tempfile
        from pve_deepaudit.command import SafeRunner
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.direct_evidence import record_direct

        def one_run():
            with tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                runner = SafeRunner(store)
                record_direct(store, "adapter", "import-failed",
                              ["import-json"], "ok",
                              json.dumps({"vmid": 101, "ctid": 202,
                                          "userid": OPAQUE, "status": "unknown",
                                          "count": 0}), "", 0, 0.01, 10000)
                body = json.loads((store.path / "evidence/0001.json").read_text())
                durable = json.loads(body["stdout"])
                self.assertNotIn(OPAQUE, json.dumps(body))
                for field in ("vmid", "ctid", "userid"):
                    self.assertIn(field, durable)
                    self.assertIsInstance(durable[field], str)
                    self.assertTrue(durable[field].startswith("id-hmac:"))
                self.assertEqual(durable["count"], 0)
                self.assertEqual(durable["status"], "unknown")
                report = project_report({
                    "summary": {"guests": [{"vmid": 101, "status": "running"}]}},
                    runner._volume_join_key)
                guest = report["summary"]["guests"][0]["vmid"]
                self.assertEqual(durable["vmid"], guest)
                return guest
        self.assertNotEqual(one_run(), one_run())


class VerificationDiagnosticConfidentialityTests(unittest.TestCase):
    def test_tampered_report_and_unlisted_filename_never_echo_private_bytes(self):
        from pathlib import Path
        import tempfile
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.verify import verify_run
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            store.record("host", "synthetic", ["pveversion", "-v"], "ok",
                         "{}", "", 0, 0.1, 2048)
            poisoned = {
                "evidence_manifest": store.manifest(),
                "summary": {"guests": []},
                "findings": [{"evidence_ids": [OPAQUE]}],
                "coverage": {OPAQUE: {"status": "unknown",
                                      "evidence_ids": [OPAQUE]}},
                "metrics": {"disks": [], "nested": {
                    OPAQUE: {"evidence_ids": [OPAQUE]}}},
            }
            (store.path / "report.json").write_text(json.dumps(poisoned))
            (store.path / "evidence" / (OPAQUE + ".json")).write_text("{}")
            result = verify_run(store.path)
            self.assertFalse(result["ok"])
            self.assertNotIn(OPAQUE, json.dumps(result, ensure_ascii=False))


class IndirectPersistenceRedTests(unittest.TestCase):
    def _hits(self, source):
        checker = Detector("synthetic")
        checker.visit(ast.parse(source))
        return [h for h in checker.hits if h["classification"] == "UNCLASSIFIED"]

    def test_import_alias_of_file_writer_is_flagged(self):
        hits = self._hits("""
from builtins import open as custom_writer
from shutil import copyfile as file_copier
def run():
    custom_writer('/tmp/opaque', 'w')
    file_copier('/tmp/source', '/tmp/target')
""")
        self.assertGreaterEqual(len(hits), 2, hits)

    def test_getattr_and_bound_method_alias_are_flagged(self):
        hits = self._hits("""
from pathlib import Path
def run():
    target = Path('/tmp/opaque')
    dynamic_writer = getattr(target, 'write_text')
    dynamic_writer('untrusted')
    bound_writer = target.write_bytes
    bound_writer(b'untrusted')
    getattr(target, 'suffix')
""")
        self.assertGreaterEqual(len(hits), 2, hits)

    def test_external_process_and_handlers_are_inventory_candidates(self):
        hits = self._hits("""
import logging
import subprocess
import tempfile
import io
def run():
    logging.FileHandler('/tmp/log')
    tempfile.mkstemp()
    io.open('/tmp/output', 'w')
    subprocess.Popen(['worker'], stdout=open('/tmp/redirect', 'w'))
""")
        names = {row["callee"] for row in hits}
        self.assertTrue(any("FileHandler" in name for name in names), names)
        self.assertTrue(any("mkstemp" in name for name in names), names)
        self.assertTrue(any("Popen" in name for name in names), names)

    def test_nonliteral_getattr_is_visible_as_unresolved_indirection(self):
        hits = self._hits("""
def run(obj, attribute):
    writer = getattr(obj, attribute)
    writer('untrusted')
""")
        self.assertTrue(any("getattr:dynamic" in x["callee"] for x in hits), hits)

    def test_partial_bound_file_writer_cannot_bypass_inventory(self):
        hits = self._hits("""
from functools import partial as p
from builtins import open as output_file
def run():
    write_later = p(output_file, '/tmp/generated', 'w')
    write_later()
""")
        self.assertTrue(any("partial:" in x["callee"] or
                            "bound-partial:" in x["callee"] for x in hits), hits)

    def test_registered_callsite_count_change_is_reviewed(self):
        from unittest.mock import patch
        from tools import audit_persistence_sinks as checker
        known = checker.inventory()
        self.assertTrue(known["site_count_matches_baseline"])
        with patch.object(checker, "EXPECTED_CALLSITES",
                          known["callsite_count"] - 1):
            drift = checker.inventory()
            self.assertFalse(drift["ok"])
            self.assertFalse(drift["site_count_matches_baseline"])

    def test_getattr_reader_does_not_create_false_write(self):
        hits = self._hits("""
def run(obj):
    return getattr(obj, 'status', 'unknown')
""")
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
