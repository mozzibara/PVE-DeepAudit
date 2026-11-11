import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.attest import seal_run, verify_seal
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.verify import verify_run


class AttestationTests(unittest.TestCase):
    def test_report_evidence_tamper_detection_with_separate_key(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            key = folder / "private.key"
            key.write_bytes(os.urandom(48))
            key.chmod(0o600)
            store = EvidenceStore(folder / "runs")
            rec = store.record("host", "test", ["uname", "-a"],
                "ok", "Linux", "", 0, 0.0, 1000)
            report = {
                "evidence_manifest": store.manifest(),
                "coverage": {"host": {"evidence_ids": [rec["id"]]}},
                "summary": {"guests": []}, "findings": [],
            }
            report_path = store.path / "report.json"
            report_path.write_text(json.dumps(report))
            self.assertEqual(seal_run(store.path, key)["status"], "sealed")
            self.assertTrue(verify_seal(store.path, key)["ok"])
            report["findings"].append({
                "rule_id": "FAKE", "severity": "info", "title": "Injected",
                "evidence_ids": [rec["id"]],
            })
            report_path.write_text(json.dumps(report))
            self.assertTrue(verify_run(store.path)["ok"])
            self.assertFalse(verify_seal(store.path, key)["ok"])

    def test_attestation_key_permissions_are_enforced(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            key = folder / "weak.key"
            key.write_bytes(os.urandom(32))
            key.chmod(0o644)
            store = EvidenceStore(folder / "runs")
            (store.path / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "findings": [],
            }))
            with self.assertRaises(ValueError):
                seal_run(store.path, key)

    def test_key_inside_run_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d))
            key = store.path / "key.bin"
            key.write_bytes(os.urandom(32))
            key.chmod(0o600)
            (store.path / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "findings": [],
            }))
            with self.assertRaises(ValueError):
                seal_run(store.path, key)

    def test_orphan_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            store = EvidenceStore(folder / "runs")
            (store.path / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "findings": [],
            }))
            (store.path / "evidence" / "9999.json").write_text("{}")
            self.assertFalse(verify_run(store.path)["ok"])

    def test_missing_adapter_evidence_reference_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d))
            (store.path / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "findings": [],
                "adapters": [{"name": "lynis", "evidence_id": "9999"}],
            }))
            self.assertFalse(verify_run(store.path)["ok"])

    def test_orphan_disk_evidence_reference_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            store = EvidenceStore(folder / "runs")
            (store.path / "report.json").write_text(json.dumps({
                "evidence_manifest": [], "findings": [],
                "metrics": {"disks": [{"evidence_id": "9999"}]},
            }))
            self.assertFalse(verify_run(store.path)["ok"])


if __name__ == "__main__":
    unittest.main()
