"""Guest-local collector: bounded metadata, no broad Docker/guest root access."""
from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

from pve_deepaudit import guest_readonly_collector as c


class GuestLocalCollectorTests(unittest.TestCase):

    @unittest.skipUnless(os.name == "posix", "bounded pipe capture requires POSIX")
    def test_fixed_guest_capture_stdout_and_stderr_contract(self):
        import subprocess
        import sys

        argv = ("/usr/bin/dpkg-query", "-W",
                "-f=${binary:Package}\\t${Version}\\t${Architecture}\\t${db:Status-Abbrev}\\t${Depends}\\n")
        # Match the actual fixed argv's literal tab/newline characters.
        argv = (argv[0], argv[1], argv[2].replace("\\t", "\t").replace("\\n", "\n"))
        real_popen = subprocess.Popen
        for pipe, size, expected in (
            ("stdout", 150000, "observed"),
            ("stdout", c.MAX_OUTPUT, "observed"),
            ("stdout", c.MAX_OUTPUT + 1, "truncated"),
            ("stderr", 150000, "truncated"),
        ):
            with self.subTest(pipe=pipe, size=size):
                def child(unused, **kwargs):
                    return real_popen(
                        [sys.executable, "-c", f"import sys; sys.{pipe}.write('x'*{size})"],
                        **kwargs)
                with patch.object(c.os, "geteuid", return_value=1000), \
                     patch("pve_deepaudit.command.subprocess.Popen", side_effect=child):
                    output, status = c._fixed_run(argv)
                self.assertEqual(status, expected)
                if expected == "observed":
                    self.assertEqual(len(output), size)
                else:
                    self.assertIsNone(output)
    @unittest.skipUnless(os.name == "posix", "bounded pipe capture requires POSIX")
    def test_guest_capture_does_not_expand_host_or_root_authority(self):
        import subprocess
        import sys
        from pve_deepaudit import command as cmd

        argv = next(a for a in cmd.GUEST_LOCAL_COMMANDS if a[0] == "/usr/bin/dpkg-query")
        real_popen = subprocess.Popen
        with patch("pve_deepaudit.command.subprocess.Popen",
                   side_effect=lambda unused, **kw: real_popen(
                       [sys.executable, "-c", "print('x'*150000)"], **kw)):
            self.assertTrue(cmd.bounded_capture(list(argv), 5, c.MAX_OUTPUT)[3])
        with patch("pve_deepaudit.command.subprocess.Popen") as popen:
            with patch.object(cmd.os, "geteuid", return_value=1000):
                with self.assertRaises(ValueError):
                    cmd.bounded_capture(["/bin/sh", "-c", "id"], 5, c.MAX_OUTPUT, guest_local=True)
                with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "test"}):
                    with self.assertRaises(ValueError):
                        cmd.bounded_capture(list(argv), 5, c.MAX_OUTPUT, guest_local=True)
            with patch.object(cmd.os, "geteuid", return_value=0):
                with self.assertRaises(ValueError):
                    cmd.bounded_capture(list(argv), 5, c.MAX_OUTPUT, guest_local=True)
            popen.assert_not_called()

    def test_01_cmd_allowlist_rejects_shell_or_arbitrary_binary(self):
        with self.assertRaises(ValueError):
            c._fixed_run(("/bin/sh", "-c", "id"))
        with self.assertRaises(ValueError):
            c._fixed_run(("/usr/bin/systemctl", "restart", "sshd"))
        with self.assertRaises(ValueError):
            c._fixed_run(("/usr/bin/apt-get", "update"))
        with self.assertRaises(ValueError):
            c._fixed_run(("/usr/bin/docker", "image", "ls"))

    def test_02_debian_packages_and_ambiguous_dependencies(self):
        sample = (
            "web-app\t1.0-1+deb13u1\tamd64\tii \tlibalpha (>= 2), altA | altB\n"
            "libalpha\t2:4.0~rc1-1\tamd64\tii \t\n"
            "removed\t1.0\tamd64\trc \t\n"
            "../../secret\t2\tamd64\tii \t\n"
        )
        with patch.object(c.Path, "is_file", lambda p: str(p) == "/usr/bin/dpkg-query"), \
             patch.object(c, "_fixed_run", return_value=(sample, "observed")):
            result = c.os_packages()
        self.assertEqual(result["manager"], "deb")
        self.assertEqual(result["status"], "partial")
        self.assertEqual([x["name"] for x in result["packages"]], ["web-app", "libalpha"])
        self.assertEqual(result["packages"][0]["dependencies"], ["libalpha"])
        self.assertTrue(result["dependency_constraints_partial"])

    def test_03_package_command_failure_not_success(self):
        with patch.object(c.Path, "is_file", lambda p: str(p) == "/usr/bin/dpkg-query"), \
             patch.object(c, "_fixed_run", return_value=(None, "timeout")):
            result = c.os_packages()
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["packages"], [])

    def test_04_systemd_unit_and_runtime_inventory(self):
        samples = [
            ("db.service enabled\nbackup.service disabled\n", "observed"),
            ("db.service loaded active running Database daemon\n"
             "backup.service loaded inactive dead Backup timer service\n", "observed"),
            ("weekly.timer enabled\n", "observed"),
            ("weekly.timer loaded active waiting\n", "observed"),
        ]
        with patch.object(c.Path, "is_file", lambda p: str(p) == "/usr/bin/systemctl"), \
             patch.object(c, "_fixed_run", side_effect=samples):
            report = c.systemd_services()
        self.assertEqual(report["status"], "observed")
        self.assertEqual(report["installed"][1]["state"], "disabled")
        self.assertEqual(report["runtime"][0]["active"], "active")
        self.assertEqual(report["runtime"][1]["active"], "inactive")
        self.assertNotIn("Database daemon", str(report))

    def test_05_docker_is_disabled_without_readonly_proxy(self):
        self.assertEqual(c.docker_images(enabled=False)["status"], "not-enabled")
        with patch.object(c.Path, "lstat", side_effect=FileNotFoundError):
            self.assertEqual(c.docker_images(enabled=True)["status"], "unavailable")
        self.assertNotEqual(str(c.IMAGE_SOCKET), "/var/run/docker.sock")

    def test_06_python_venv_metadata_only(self):
        with TemporaryDirectory() as td:
            root = Path(td) / "allowed"
            venv = root / "app-venv"
            md = venv / "lib" / "python3.11" / "site-packages" / "example-1.2.dist-info"
            md.mkdir(parents=True)
            (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
            (md / "METADATA").write_text("Metadata-Version: 2.1\nName: example\nVersion: 1.2\n")
            with patch.object(c, "_approved_root", return_value=True), \
                 patch.object(c, "_package_dists", wraps=c._package_dists) as observed:
                report = c.python_environments([root])
            self.assertEqual(report["venvs_observed"], 1)
            self.assertEqual(len(report["environments"]), 2)
            self.assertEqual(report["environments"][1]["environment"], "venv-01")
            self.assertTrue(any(p["name"] == "example"
                                for p in report["environments"][1]["packages"]))
            self.assertTrue(observed.called)

    def test_07_symlinked_venv_is_not_followed(self):
        with TemporaryDirectory() as td:
            root = Path(td) / "root"
            root.mkdir()
            (root / "a").symlink_to(Path(td))
            with patch.object(c, "_approved_root", return_value=True):
                report = c.python_environments([root])
            self.assertEqual(report["venvs_observed"], 0)

    def test_08_arbitrary_root_is_denied(self):
        for path in (Path("/etc"), Path("/"), Path("../../tmp"), Path("/opt/../etc")):
            self.assertFalse(c._approved_root(path))
        with self.assertRaises(ValueError):
            c.python_environments([Path("/etc")])

    def test_09_private_output_mode_and_nonoverwrite(self):
        with TemporaryDirectory() as td:
            parent = Path(td) / "results"
            parent.mkdir(mode=0o700)
            path = parent / "guest.json"
            with patch.object(c.os, "geteuid", return_value=1001):
                # Temp dir is owned by the current process, not the faked uid.
                with patch.object(c, "_save_private", wraps=c._save_private):
                    pass
            payload = {"schema": c.SCHEMA, "os": {"packages": [
                {"name": "private-service", "version": "1.0"}]}}
            c._save_private(path, payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertIn("private-service", path.read_text())
            with self.assertRaises(FileExistsError):
                c._save_private(path, payload)

    def test_10_output_symlink_denied(self):
        with TemporaryDirectory() as td:
            parent = Path(td) / "results"
            parent.mkdir(mode=0o700)
            outside = Path(td) / "safe"
            outside.write_text("dont-overwrite")
            path = parent / "guest.json"
            path.symlink_to(outside)
            with self.assertRaises(ValueError):
                c._save_private(path, {"x": 1})
            self.assertEqual(outside.read_text(), "dont-overwrite")

    def test_11_guest_runtime_requires_nonroot(self):
        with patch.object(c.os, "geteuid", return_value=0):
            with self.assertRaises(PermissionError):
                c.collect_guest([])
        with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "random-command"}), \
             patch.object(c.os, "geteuid", return_value=1000):
            with self.assertRaises(PermissionError):
                c.collect_guest([])

    def test_12_private_data_never_printed_to_stdout(self):
        with TemporaryDirectory() as td:
            parent = Path(td) / "results"
            parent.mkdir(mode=0o700)
            p = parent / "guest.json"
            data = {
                "os": {"packages": [{"name": "private-web-service"}]},
                "python": {"environments": []},
                "systemd": {"installed": []},
                "docker": {"images": []},
            }
            with patch.object(c, "collect_guest", return_value=data):
                from io import StringIO
                with patch("sys.stdout", new_callable=StringIO) as stream:
                    rc = c.main(["--private-output", str(p)])
            self.assertEqual(rc, 0)
            output = stream.getvalue()
            self.assertNotIn("private-web-service", output)
            self.assertTrue(json.loads(output)["private_data_exposed"] is False)
            self.assertTrue(p.is_file())

    def test_13_missing_private_directory_is_fail_closed(self):
        with TemporaryDirectory() as td:
            with self.assertRaises(FileNotFoundError):
                c._save_private(Path(td) / "missing" / "guest.json", {"x": 1})


    def test_15_docker_fixed_GET_metadata_via_root_owned_proxy(self):
        import stat
        from types import SimpleNamespace

        payload = json.dumps([{
            "Id": "sha256:" + "a" * 64,
            "RepoTags": ["registry.example/app:v1"],
            "Labels": {"secret": "never-record-this"},
        }]).encode()
        response = (b"HTTP/1.1 200 OK\r\nContent-Length: " +
                    str(len(payload)).encode() + b"\r\n\r\n" + payload)
        sent = []

        class FakeSocket:
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return None
            def settimeout(self, value):
                self.timeout = value
            def connect(self, name):
                self.target = name
            def sendall(self, content):
                sent.append(content)
            def recv(self, _size):
                nonlocal response
                output, response = response, b""
                return output

        def lstat(obj):
            if obj == c.IMAGE_SOCKET:
                return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0)
            if obj == c.IMAGE_SOCKET.parent:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            raise FileNotFoundError

        with patch.object(c.Path, "lstat", lstat), \
             patch.object(c.socket, "socket", return_value=FakeSocket()):
            result = c.docker_images(enabled=True)
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["images"][0]["tags"], ["registry.example/app:v1"])
        self.assertNotIn("never-record-this", str(result))
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0].startswith(b"GET /images/json?all=1 HTTP/1.1"))
        self.assertNotIn(b"POST", sent[0])

    def test_16_failed_private_write_discarded(self):
        with TemporaryDirectory() as td:
            parent = Path(td) / "results"
            parent.mkdir(mode=0o700)
            path = parent / "guest.json"
            with patch.object(c.os, "fsync", side_effect=OSError("disk-full")):
                with self.assertRaises(OSError):
                    c._save_private(path, {"schema": c.SCHEMA})
            self.assertFalse(path.exists())

    def test_14_os_package_metadata_not_executed(self):
        # No arbitrary dependency script or package manager mutation path.
        source = Path(c.__file__).read_text(encoding="utf-8")
        executable = source.split("def _fixed_run(", 1)[1].split("def _depends(", 1)[0]
        for forbidden in ("shell=True", "apt-get update", "pip install",
                          "sudo ", "pct exec", "qm guest exec"):
            self.assertNotIn(forbidden, executable)
        self.assertNotIn('Path("/var/run/docker.sock")', source)


if __name__ == "__main__":
    unittest.main()
