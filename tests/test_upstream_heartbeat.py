"""healthchecks-style offline run-missing detection, no scheduler inference."""
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.heartbeat import schedule_status


class ScheduleTests(unittest.TestCase):
    def test_on_time_missing_and_future_unknown(self):
        now = datetime(2026, 11, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as d:
            s = EvidenceStore(Path(d))
            p = s.path / "report.json"
            p.write_text(json.dumps({"created_at": (now - timedelta(hours=3)).isoformat(),
                                     "evidence_manifest": [], "coverage": {},
                                     "summary": {"guests": []}, "metrics": {},
                                     "findings": [], "topology": {}, "adapters": []}))
            self.assertEqual(schedule_status(s.path, 24, now=now)["state"], "on-time")
            self.assertEqual(schedule_status(s.path, 1, grace_hours=0, now=now)["state"],
                             "run-missing")
            self.assertEqual(schedule_status(s.path, 1, now=now)["state"], "on-time")
            doc = json.loads(p.read_text())
            doc["created_at"] = (now + timedelta(hours=20)).isoformat()
            p.write_text(json.dumps(doc))
            self.assertEqual(schedule_status(s.path, 1, now=now)["state"], "unknown")

    def test_invalid_evidence_cannot_satisfy_scheduler(self):
        with tempfile.TemporaryDirectory() as d:
            s = EvidenceStore(Path(d))
            forged = {"created_at": datetime.now(timezone.utc).isoformat(),
                      "evidence_manifest": [{"id": "0001", "path": "evidence/0001.json",
                                             "sha256": "0" * 64}]}
            # The production writer now rejects a mismatching manifest before
            # persistence. Also simulate external on-disk tampering separately:
            # the scheduler must still reject the corrupted existing report.
            with self.assertRaises(ValueError):
                s.json("report.json", forged)
            self.assertFalse((s.path / "report.json").exists())
            (s.path / "report.json").write_text(json.dumps(forged))
            verdict = schedule_status(s.path, 24)
            self.assertEqual(verdict["state"], "unknown")
            self.assertEqual(verdict["reason"], "saved-evidence-integrity-failed")
            with self.assertRaises(ValueError):
                schedule_status(s.path, 0)

if __name__ == "__main__":
    unittest.main()
