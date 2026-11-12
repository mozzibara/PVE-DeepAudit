"""blackbox-exporter inspired, strictly CA/hostname verified opt-in TLS probe."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.management_remote_tls import _target, probe_management_tls


class ExternalTLSProbeTests(unittest.TestCase):
    def test_invalid_targets_rejected(self):
        for target in ("https://example.com", "user:secret@example", "127.0.0.1:bad",
                       "2001:db8::1", "example.com/path"):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    _target(target)
        self.assertEqual(_target("pve.example.invalid"), ("pve.example.invalid", 8006))
        self.assertEqual(_target("[2001:db8::1]:8006"), ("2001:db8::1", 8006))

    @patch("pve_deepaudit.management_remote_tls.socket.create_connection",
           side_effect=OSError("hidden PASSWORD=must_not_log"))
    def test_handshake_failure_unknown_and_no_secret(self, connect):
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp))
            state, findings = probe_management_tls("example.invalid", store)
            self.assertEqual(state["status"], "unknown")
            self.assertEqual(findings[0]["rule_id"], "MANAGEMENT_REMOTE_TLS_UNVERIFIED")
            body = (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("must_not_log", body)
            self.assertNotIn("example.invalid", body)

if __name__ == "__main__":
    unittest.main()
