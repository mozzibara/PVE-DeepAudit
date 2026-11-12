"""Independent audit: bounded Codex pipes, non-root output and exclusive file writes."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.ai import _bounded_codex, analyze


class BoundedCodexTests(unittest.TestCase):
    def run_child(self, source: str, *, input="hello", stdout_cap=500):
        with tempfile.TemporaryDirectory() as directory:
            return _bounded_codex([sys.executable, "-c", source], input,
                                  cwd=directory, env={"PATH": "/usr/bin:/bin"},
                                  timeout=4, stdout_cap=stdout_cap)

    def test_read_only_stdin_stream_succeeds(self):
        stdout, stderr, code = self.run_child(
            "import sys; print(len(sys.stdin.read()))", input="test-secret")
        self.assertEqual((stdout.strip(), stderr, code), ("11", "", 0))

    def test_unbounded_stdout_is_rejected_before_memory_spool(self):
        with self.assertRaisesRegex(ValueError, "bounded capture"):
            self.run_child("import sys; sys.stdout.write('X' * 80000)",
                           stdout_cap=1000)

    def test_excess_stderr_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "bounded capture"):
                _bounded_codex(
                    [sys.executable, "-c", "import sys; sys.stderr.write('X'*100000)"],
                    "", cwd=directory, env={"PATH": "/usr/bin:/bin"}, timeout=4,
                    stderr_cap=1000)

    def test_timeout_terminates_child_group(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(TimeoutError):
                _bounded_codex(
                    [sys.executable, "-c", "import time; time.sleep(5)"],
                    "", cwd=directory, env={"PATH": "/usr/bin:/bin"}, timeout=1)

    @patch("pve_deepaudit.ai.os.geteuid", return_value=1001)
    @patch("pve_deepaudit.ai.shutil.which", return_value="/mock/codex")
    @patch("pve_deepaudit.ai._bounded_codex", return_value=("No trusted findings", "", 0))
    def test_existing_output_is_never_overwritten(self, _worker, _which, _uid):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            p = root / "report.json"
            p.write_text('{"coverage":{},"findings":[],"summary":{"guests":[]}}')
            output = root / "ai-analysis.md"
            output.write_text("keep-original")
            with self.assertRaises(FileExistsError):
                analyze(p)
            self.assertEqual(output.read_text(), "keep-original")

if __name__ == "__main__":
    unittest.main()
