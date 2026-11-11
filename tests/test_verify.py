import json
import tempfile
import unittest
from pathlib import Path
from pve_deepaudit.evidence import EvidenceStore, redact
from pve_deepaudit.verify import verify_run


class EvidenceIntegrityTests(unittest.TestCase):
    def test_json_redaction_preserves_validity(self):
        payload = {"name": "pve", "sshkeys": "ssh-rsa SECRET",
                   "cipassword": "private", "cpu": 8, "nested": {"token": "abc"}}
        cleaned = json.loads(redact(json.dumps(payload)))
        self.assertEqual(cleaned["cpu"], 8)
        self.assertEqual(cleaned["sshkeys"], "[REDACTED]")
        self.assertEqual(cleaned["nested"]["token"], "[REDACTED]")
        self.assertNotIn("SECRET", json.dumps(cleaned))

    def test_detect_tampered_evidence_and_missing_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            rec = store.record("host", "uname", ["uname", "-a"],
                               "ok", "Linux", "", 0, 0, 300)
            report = {"evidence_manifest": store.manifest(),
                      "findings": [{"severity": "warning", "title": "example",
                                    "detail": "sample", "evidence_ids": [rec["id"]]}]}
            (store.path / "report.json").write_text(json.dumps(report))
            valid = verify_run(store.path)
            self.assertTrue(valid["ok"])
            evidence_path = store.path / rec["path"]
            evidence_path.write_text('{"tampered": true}')
            result = verify_run(store.path)
            self.assertFalse(result["ok"])
            self.assertTrue(any("SHA-256 mismatch" in p for p in result["problems"]))

    def test_detect_orphan_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "evidence").mkdir()
            (run / "report.json").write_text(json.dumps({
                "evidence_manifest": [],
                "findings": [{"evidence_ids": ["9999"]}],
            }))
            result = verify_run(run)
            self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
