import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pve_deepaudit.ai import _prompt, analyze


class AITests(unittest.TestCase):
    def test_prompt_only_embeds_compact_data(self):
        prompt = _prompt({
            "coverage": {"disk": {"status": "partial"}},
            "findings": [],
            "summary": {"node": "secret-host", "guests": [
                {"type": "qemu", "vmid": "101", "status": "running",
                 "internal_probe": "skipped"}
            ]},
            "evidence_manifest": [{"stdout": "password=unwanted"}],
        })
        self.assertNotIn("unwanted", prompt)
        self.assertNotIn("secret-host", prompt)
        self.assertIn("UNTRUSTED AUDIT JSON", prompt)

    @patch("pve_deepaudit.ai.os.geteuid", return_value=0)
    def test_root_ai_call_denied(self, mock_uid):
        with self.assertRaises(PermissionError):
            analyze(Path("/tmp/example/report.json"))


if __name__ == "__main__":
    unittest.main()
