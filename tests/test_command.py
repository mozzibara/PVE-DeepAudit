import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pve_deepaudit.command import allowed, SafeRunner
from pve_deepaudit.evidence import EvidenceStore, redact


class PolicyTests(unittest.TestCase):
    def test_deny_mutating_commands(self):
        for argv in [
            ("qm", "start", "100"), ("qm", "stop", "100"),
            ("pct", "destroy", "100"), ("pvesh", "set", "/cluster/options"),
            ("pvesh", "delete", "/nodes/pve/lxc/100"),
            ("docker", "rm", "important"), ("bash", "-c", "echo fail"),
            ("pct", "exec", "100", "--", "rm", "-rf", "/"),
        ]:
            with self.subTest(argv=argv):
                self.assertFalse(allowed(argv))

    def test_allow_fixed_read_commands(self):
        self.assertTrue(allowed(("pvesh", "get", "/cluster/resources",
                                 "--type", "vm", "--output-format", "json")))
        self.assertTrue(allowed(("smartctl", "-j", "-a", "-n", "standby", "/dev/sda")))
        self.assertTrue(allowed(("pct", "exec", "100", "--", "cat", "/etc/os-release"),
                                guest_enabled=True))
        self.assertFalse(allowed(("pct", "exec", "100", "--", "cat", "/etc/os-release")))
        self.assertFalse(allowed(("pvesh", "get", "/nodes/../qemu/100/config",
                                  "--output-format", "json")))

    def test_smartctl_only_safe_json_read_modes(self):
        self.assertFalse(allowed(("smartctl", "-t", "long", "/dev/sda")))
        self.assertFalse(allowed(("smartctl", "-s", "on", "/dev/sda")))
        self.assertTrue(allowed(("smartctl", "-j", "-a", "-d", "sat", "/dev/sda")))
        self.assertFalse(allowed(("smartctl", "-j", "-a", "-d", "megaraid,0", "/dev/sda")))

    def test_denied_before_process_spawn(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = SafeRunner(EvidenceStore(Path(tmp)))
            with patch("subprocess.Popen") as process:
                with self.assertRaises(ValueError):
                    runner.run("host", "unsafe", ("qm", "reset", "101"))
                process.assert_not_called()

    def test_private_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            rec = store.record("host", "test", ["uname", "-a"],
                               "ok", "good\npassword=topsecret\n", "",
                               0, 0, 1000)
            self.assertEqual(rec["status"], "ok")
            self.assertNotIn("topsecret", (store.path / rec["path"]).read_text())
            self.assertEqual((store.path / rec["path"]).stat().st_mode & 0o777, 0o600)
            self.assertNotIn("password=abc", redact("password=abc"))


if __name__ == "__main__":
    unittest.main()
