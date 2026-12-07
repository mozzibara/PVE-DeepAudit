"""R4 regression: only a protected existing LXC runtime lock directory is writable."""
import importlib
from pathlib import Path, PurePosixPath
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops/native"))
sys.path.insert(0, str(ROOT / "src"))
operator = importlib.import_module("native_operator")
LOCK = Path("/run/lxc/lock/var/lib/lxc")
APPROVAL = "a" * 64


class StopBeforeLaunch(Exception):
    pass


class NativeLxcRuntimeLockTests(unittest.TestCase):
    def args(self, approval, *, bad_path=None, bad_mode=None, missing=False,
             bad_owner=False, guest_tls=False):
        seen = []
        original = Path.lstat

        def lstat(path):
            if path in (LOCK, *LOCK.parents):
                if path == bad_path:
                    if missing:
                        raise FileNotFoundError()
                    return SimpleNamespace(st_mode=bad_mode or stat.S_IFDIR | 0o700,
                                           st_uid=1000 if bad_owner else 0, st_gid=0)
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
            return original(path)

        def launch(argv, **kwargs):
            seen.extend(argv)
            raise StopBeforeLaunch()

        rm = SimpleNamespace(NATIVE_AUDIT_ROOT=PurePosixPath("/var/lib/pve-deepaudit/audits"),
                             BASE=PurePosixPath("/opt/pve-deepaudit"),
                             CONTROL=PurePosixPath("/opt/pve-deepaudit-control"),
                             NATIVE_SESSION_LEDGER=PurePosixPath("/var/lib/pve-deepaudit/native-sessions"))
        with patch.object(Path, "lstat", lstat), patch.object(operator.subprocess, "run", launch):
            with self.assertRaises(StopBeforeLaunch):
                operator.accept(rm, "b" * 40, guest_tls, admin_approval_sha256=approval, execution_mode="SANDBOXED")
        self.assertIn("--property=ProtectSystem=strict", seen)
        self.assertIn("--property=ReadOnlyPaths=/run", seen)
        self.assertIn("--property=SystemCallFilter=~@mount", seen)
        self.assertIn("--property=NoNewPrivileges=yes", seen)
        self.assertIn("--property=ProtectHome=yes", seen)
        writes = [a.split("=", 2)[2].split() for a in seen if a.startswith("--property=ReadWritePaths=")]
        self.assertEqual(len(writes), 1)
        return set(writes[0])

    def test_admin_existing_lock_only(self):
        self.assertEqual(self.args(APPROVAL), {"/var/lib/pve-deepaudit/audits",
            "/opt/pve-deepaudit/.release-switch.lock", "/var/lib/pve-deepaudit/native-sessions", str(LOCK)})

    def test_nonadmin_no_exception(self):
        self.assertNotIn(str(LOCK), self.args(None, guest_tls=True))

    def test_missing_directory_no_exception(self):
        self.assertNotIn(str(LOCK), self.args(APPROVAL, bad_path=LOCK, missing=True))

    def test_symlink_ancestor_no_exception(self):
        self.assertNotIn(str(LOCK), self.args(APPROVAL, bad_path=LOCK.parent, bad_mode=stat.S_IFLNK | 0o777))

    def test_writable_ancestor_no_exception(self):
        self.assertNotIn(str(LOCK), self.args(APPROVAL, bad_path=LOCK.parent, bad_mode=stat.S_IFDIR | 0o775))

    def test_untrusted_owner_no_exception(self):
        self.assertNotIn(str(LOCK), self.args(APPROVAL, bad_path=LOCK, bad_owner=True))

    def test_non_directory_no_exception(self):
        self.assertNotIn(str(LOCK), self.args(APPROVAL, bad_path=LOCK, bad_mode=stat.S_IFREG | 0o600))

    def test_admin_and_tls_preserve_challenge_path(self):
        self.assertIn("/var/lib/pve-deepaudit/challenges", self.args(APPROVAL, guest_tls=True))
        self.assertIn(str(LOCK), self.args(APPROVAL, guest_tls=True))


if __name__ == "__main__":
    unittest.main()
