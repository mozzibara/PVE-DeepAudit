"""Descriptor-level input and external recovery chronology adversarial tests."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.safeio import read_regular_bounded
from pve_deepaudit.recovery_assurance import import_recovery_evidence
from pve_deepaudit.evidence import EvidenceStore

NOW = datetime(2026, 11, 12, tzinfo=timezone.utc)

class StrictInputTests(unittest.TestCase):
    def test_symlink_and_fifo_rejected_without_read(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            data = root / "data.json"
            data.write_text('{"ok":true}')
            sym = root / "link.json"
            sym.symlink_to(data)
            with self.assertRaisesRegex(ValueError, "non-symlink"):
                read_regular_bounded(sym, 100)
            fifo = root / "fifo"
            if hasattr(os, "mkfifo"):
                os.mkfifo(fifo)
                with self.assertRaisesRegex(ValueError, "regular"):
                    read_regular_bounded(fifo, 100)
    def test_bounded_reader_denies_oversize_and_private_key_mode(self):
        with tempfile.TemporaryDirectory() as base:
            p = Path(base) / "data"
            p.write_bytes(b"X" * 129)
            with self.assertRaisesRegex(ValueError, "size"):
                read_regular_bounded(p, 128)
            p.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "0600"):
                read_regular_bounded(p, 512, require_private=True)
            p.chmod(0o600)
            self.assertEqual(read_regular_bounded(p, 512, require_private=True), b"X" * 129)
    def test_future_event_relative_to_old_observation_denied(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            p = root / "status.json"
            payload = {
                "schema": "pve-recovery-assurance-v1",
                "source": "operator-attested",
                "observed_at": "2026-11-01T00:00:00Z",
                "host_config": {"latest_archive_at": "2026-11-10T00:00:00Z"},
            }
            p.write_text(json.dumps(payload))
            store = EvidenceStore(root / "runs")
            with self.assertRaisesRegex(ValueError, "timestamp"):
                import_recovery_evidence("nas=" + str(p), store, now=NOW)
            self.assertEqual(store.manifest(), [])
    def test_json_input_rejected_when_not_regular(self):
        with tempfile.TemporaryDirectory() as base:
            p = Path(base) / "data"
            p.mkdir()
            with self.assertRaisesRegex(ValueError, "regular"):
                read_regular_bounded(p, 1024)


if __name__ == "__main__":
    unittest.main()
