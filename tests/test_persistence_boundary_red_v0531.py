"""v0.5.31 synthetic RED/GREEN regression for every durable output class."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

from pve_deepaudit.ai import _prompt
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.portable_persistence import (
    ProjectionFailure, project_ai_result, project_report,
)
from pve_deepaudit.reports import write_reports

KEY = b"v0531-nonsecret-fixture-key-only--" + b"0" * 8
PRIVATE = "opaque-lichen-valley-unique-8572"


def fixture() -> dict:
    return {
        "created_at": "2026-11-14T00:00:00+00:00",
        "summary": {"node": PRIVATE, "guests": [
            {"type": "qemu", "vmid": 101, "status": "running",
             "internal_probe": "observed"}]},
        "findings": [{
            "rule_id": "SMART_DEVICE_THRESHOLD_STATUS_CONFLICT", "severity": "critical",
            "title": PRIVATE, "detail": "A user wrote: " + PRIVATE,
            "target": PRIVATE, "source": "external:osv:" + PRIVATE,
            "evidence_ids": ["0001"],
        }],
        "metrics": {"disks": [{
            "ata_attributes": {"5": 7, "197": 2, "198": 0},
            "smart_status": "failed", "power_on_hours": 2001,
        }], "backup_proof_chain": {
            "status": "unknown", "failure": True,
        }},
        "coverage": {"backup": {
            "status": "partial", "successful": 1, "attempted": 3,
            "unverified": ["0001"],
        }},
        "metadata": {
            PRIVATE: {"message": PRIVATE, "quantity": 29},
            "json": '{"description":"' + PRIVATE + '"}',
        },
        "evidence_manifest": [{
            "id": "0001", "status": "ok", "path": "evidence/0001.json",
            "sha256": "a" * 64,
        }],
    }


class PersistenceBoundaryTests(unittest.TestCase):
    def test_three_report_artifacts_withhold_opaque_secret_and_dynamic_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(Path(tmp), fixture(), secret=KEY)
            for name in ("report.json", "report.md", "report.html"):
                artifact = Path(tmp) / name
                self.assertTrue(artifact.is_file())
                self.assertNotIn(PRIVATE, artifact.read_text(encoding="utf-8"))
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(artifact.stat().st_mode), 0o600)
            data = json.loads((Path(tmp) / "report.json").read_text())
            self.assertEqual(data["findings"][0]["severity"], "critical")
            self.assertEqual(data["findings"][0]["rule_id"], "SMART_DEVICE_THRESHOLD_STATUS_CONFLICT")
            self.assertEqual(data["findings"][0]["evidence_ids"], ["0001"])
            self.assertEqual(data["evidence_manifest"][0]["path"],
                             "evidence/0001.json")
            self.assertEqual(data["evidence_manifest"][0]["sha256"], "a" * 64)
            self.assertEqual(data["metrics"]["disks"][0]["ata_attributes"]["5"], 7)
            self.assertEqual(data["metrics"]["disks"][0]["ata_attributes"]["197"], 2)
            self.assertEqual(data["metrics"]["backup_proof_chain"]["status"], "unknown")
            self.assertTrue(data["metrics"]["backup_proof_chain"]["failure"])
            self.assertTrue(data["summary"]["guests"][0]["vmid"].startswith("id-hmac:"))

    def test_opaque_encoded_values_and_malformed_json_are_not_saved(self):
        import base64
        values = [PRIVATE, "사용자-" + PRIVATE,
                  base64.b64encode(PRIVATE.encode()).decode(),
                  "https://example.invalid/?q=" + PRIVATE,
                  '{"arbitrary":"' + PRIVATE + '"}',
                  '{"broken":"' + PRIVATE]
        for i, value in enumerate(values):
            with self.subTest(index=i), tempfile.TemporaryDirectory() as tmp:
                report = fixture()
                report["findings"][0]["detail"] = value
                write_reports(Path(tmp), report, secret=KEY)
                output = "".join((Path(tmp) / p).read_text()
                                 for p in ("report.json", "report.md", "report.html"))
                self.assertNotIn(value, output)
                self.assertNotIn(PRIVATE, output)

    def test_report_is_independent_and_per_run_hmac(self):
        original = fixture()
        one = project_report(original, KEY)
        two = project_report(original, b"x" * 32)
        self.assertEqual(original["summary"]["node"], PRIVATE)
        self.assertNotEqual(one["summary"]["node"], two["summary"]["node"])
        self.assertEqual(one["findings"][0]["evidence_ids"], ["0001"])

    def test_fail_closed_before_any_artifact_created(self):
        bad = fixture()
        bad["unexpected"] = [0] * 5000
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ProjectionFailure):
                write_reports(Path(tmp), bad, secret=KEY)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_nonfinite_float_and_unsupported_values_fail_closed(self):
        for bad in (float("nan"), object()):
            with self.subTest(type=type(bad).__name__):
                report = fixture()
                report["metrics"]["disks"][0]["power_on_hours"] = bad
                with self.assertRaises(ProjectionFailure):
                    project_report(report, KEY)

    def test_existing_file_not_overwritten_and_symlink_parent_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            write_reports(folder, fixture(), secret=KEY)
            with self.assertRaises(FileExistsError):
                write_reports(folder, fixture(), secret=KEY)
            symlink = folder / "link"
            symlink.symlink_to(folder, target_is_directory=True)
            with self.assertRaises(ValueError):
                write_reports(symlink, fixture(), secret=KEY)

    def test_store_write_json_is_projected_and_evidence_namespace_unwritable(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            store.json("metadata/diagnostic.json", {
                "status": "ok", "count": 3,
                PRIVATE: {"message": PRIVATE, "source_sha256": "b" * 64},
            })
            output = (store.path / "metadata/diagnostic.json").read_text()
            self.assertNotIn(PRIVATE, output)
            saved = json.loads(output)
            self.assertEqual(saved["count"], 3)
            self.assertIn("status", saved)
            with self.assertRaises(ProjectionFailure):
                store.write("evidence/9999.json", json.dumps({"message": PRIVATE}))
            with self.assertRaises(ProjectionFailure):
                store.write("../escape.txt", json.dumps({"message": PRIVATE}))

    def test_duplicate_json_key_rejected_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            with self.assertRaises(ProjectionFailure):
                store.write("metadata/duplicate.json",
                            '{"status":"ok","status":"error"}')
            self.assertFalse((store.path / "metadata/duplicate.json").exists())

    def test_ai_input_never_contains_unstructured_secret(self):
        prompt = _prompt(fixture())
        self.assertNotIn(PRIVATE, prompt)
        self.assertIn("UNTRUSTED AUDIT JSON", prompt)
        self.assertIn("SMART_DEVICE_THRESHOLD_STATUS_CONFLICT", prompt)

    def test_legacy_regex_scrubber_misses_opaque_source_data(self):
        """Reproduce the old pattern-only boundary without writing real data."""
        from pve_deepaudit.evidence import redact
        old = redact(json.dumps({"title": PRIVATE, "detail": PRIVATE}))
        self.assertIn(PRIVATE, old)
        with tempfile.TemporaryDirectory() as tmp:
            write_reports(Path(tmp), fixture(), secret=KEY)
            self.assertNotIn(
                PRIVATE, (Path(tmp) / "report.json").read_text(encoding="utf-8")
            )

    def test_unregistered_uppercase_rule_code_is_pseudonymized(self):
        payload = fixture()
        payload["findings"][0]["rule_id"] = "OPAQUE_INTERNAL_IDENTIFIER_SECRET"
        cleaned = project_report(payload, KEY)
        self.assertNotIn("OPAQUE_INTERNAL_IDENTIFIER_SECRET",
                         json.dumps(cleaned))
        self.assertTrue(cleaned["findings"][0]["rule_id"].startswith("rule-hmac:"))

    def test_ai_result_accepts_only_enumerated_observations(self):
        data = json.dumps({"observations": [{
            "evidence_id": "0001", "severity": "warning",
            "action": "check-backup",
        }]})
        projected = project_ai_result(data, {"0001"})
        self.assertIn("Evidence 0001: warning; check-backup", projected)
        for raw in (PRIVATE, '{"observations":[],"notes":"' + PRIVATE + '"}',
                    '{"observations":[],"observations":[]}', '{"observations":[{"evidence_id":"0001","severity":"warning","action":"' + PRIVATE + '"}]}'):
            result = project_ai_result(raw, {"0001"})
            self.assertNotIn(PRIVATE, result)
            self.assertIn("UNKNOWN", result)

    def test_ast_persistence_sinks_have_no_implicit_write_registration(self):
        from tools.audit_persistence_sinks import inventory
        result = inventory()
        self.assertGreaterEqual(result["source_modules"], 73)
        self.assertTrue(result["ok"], result["entries"])
        self.assertEqual(result["unclassified_count"], 0)


if __name__ == "__main__":
    unittest.main()
