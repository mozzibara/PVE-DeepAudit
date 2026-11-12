"""Data minimization, adverse schemas and provenance for recovery evidence."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.recovery_assurance import import_recovery_evidence


NOW = datetime(2026, 11, 12, tzinfo=timezone.utc)


class RecoveryEvidenceTests(unittest.TestCase):
    def build(self, root, payload):
        p = Path(root) / "recovery.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        return p

    def base(self):
        return {
            "schema": "pve-recovery-assurance-v1",
            "source": "operator-attested",
            "observed_at": "2026-11-12T00:00:00+00:00",
            "host_config": {
                "latest_archive_at": "2026-09-01T00:00:00Z",
                "second_copy_at": None, "encrypted": False,
                "restore_plan_at": None},
            "pbs": [{"datastore": "pbs", "verify_result": "failed",
                     "last_verify_at": None, "last_gc_at": None,
                     "last_prune_at": None, "second_copy_at": None}],
            "restore_tests": [{"target": "qemu/101", "result": "not-run",
                               "last_success_at": None}],
        }

    def test_import_is_evidence_only_and_never_performs_restore(self):
        with tempfile.TemporaryDirectory() as root:
            p = self.build(root, self.base())
            store = EvidenceStore(Path(root) / "out")
            findings, metadata, projected = import_recovery_evidence(
                "nas=" + str(p), store, now=NOW)
            codes = {f["rule_id"] for f in findings}
            self.assertTrue({"HOST_CONFIG_BACKUP_STALE_REPORTED",
                             "HOST_CONFIG_UNENCRYPTED_REPORTED",
                             "PBS_VERIFY_FAILURE_REPORTED",
                             "RECOVERY_DRILL_UNVERIFIED",
                             "RESTORE_DRILL_UNVERIFIED"} <= codes)
            self.assertEqual(metadata["status"], "imported-unverified")
            self.assertEqual(projected["trust"], "external-unverified")
            evidence = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn(str(p), evidence)
            self.assertNotIn("proxmox-backup-client", evidence)

    def test_unknown_free_text_or_secret_field_is_rejected_before_persistence(self):
        with tempfile.TemporaryDirectory() as root:
            payload = self.base()
            payload["host_config"]["password"] = "a-private-secret-should-not-leak"
            p = self.build(root, payload)
            store = EvidenceStore(Path(root) / "out")
            with self.assertRaisesRegex(ValueError, "Unsupported"):
                import_recovery_evidence("nas=" + str(p), store, now=NOW)
            self.assertEqual(store.manifest(), [])

    def test_unverified_when_absent_and_strict_tz(self):
        with tempfile.TemporaryDirectory() as root:
            payload = self.base()
            payload.pop("host_config")
            payload.pop("pbs")
            payload.pop("restore_tests")
            p = self.build(root, payload)
            store = EvidenceStore(Path(root) / "out")
            findings, _, _ = import_recovery_evidence("nas=" + str(p), store, now=NOW)
            rules = {f["rule_id"] for f in findings}
            self.assertIn("HOST_CONFIG_BACKUP_UNVERIFIED", rules)
            self.assertIn("PBS_VERIFICATION_UNVERIFIED", rules)
            self.assertIn("RECOVERY_DRILL_UNVERIFIED", rules)
            payload["observed_at"] = "2026-11-12T00:00:00"
            self.build(root, payload)
            with self.assertRaisesRegex(ValueError, "timezone"):
                import_recovery_evidence("nas=" + str(p), store, now=NOW)


if __name__ == "__main__":
    unittest.main()
