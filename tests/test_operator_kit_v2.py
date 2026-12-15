"""Portable kit reads only Git objects and emits disabled review artifacts."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from ops.worker import prepare_kit, operator_bootstrap


@unittest.skipUnless(shutil.which("git"), "Git required")
class OperatorKitTests(unittest.TestCase):
    def test_full_fixed_suite_interpreter_selection_is_closed(self):
        from ops.worker import ci_full_fixed_suite as full
        argv = ["script", "python3.11", "python3.13", "/fixture/kit"]
        self.assertEqual(full.selected_interpreters(argv), ("python311", "python313"))
        for name in ("python311", "python313"):
            self.assertEqual(full.selected_interpreters(argv + [name]), (name,))
        for invalid in (argv[:3], argv + [""], argv + ["all"],
                        argv + ["python311", "python313"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                full.selected_interpreters(invalid)

    def test_exact_object_kit_does_not_use_dirty_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            repo = root / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.run(["git", "-C", str(repo), *args], check=True,
                                      capture_output=True, text=True).stdout.strip()
            git("init", "-b", "main")
            git("config", "user.name", "Synthetic")
            git("config", "user.email", "synthetic@example.invalid")
            contents = {"docs/PROJECT_CHARTER.md": b"read-only\n",
                        "src/pve_deepaudit/__init__.py": b'__version__ = "0.5.43"\n'}
            contents["ops/worker/operator_bootstrap.py"] = Path(operator_bootstrap.__file__).read_bytes()
            for name in prepare_kit.ENTRYPOINTS:
                contents["ops/worker/" + name] = b"trusted-role\n"
            for name in prepare_kit.FIXED_SCRIPTS:
                contents["ops/worker/fixed_suite/" + name] = b"fixed-test\n"
            for name, data in contents.items():
                p = repo / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            git("add", ".")
            git("commit", "-m", "synthetic")
            head = git("rev-parse", "HEAD")
            (repo / "docs/PROJECT_CHARTER.md").write_bytes(b"dirty\n")
            out = root / "review"
            pins = prepare_kit.prepare(repo, head, out)
            self.assertEqual(pins["charter_sha256"], hashlib.sha256(b"read-only\n").hexdigest())
            self.assertFalse(pins["installation_authorized"])
            self.assertFalse(pins["github_ci_verified"])
            self.assertEqual((out / "fixed-suite/docs/PROJECT_CHARTER.md").read_bytes(), b"read-only\n")
            self.assertEqual((out / "trusted/role_entry.py").read_bytes(), b"trusted-role\n")
            self.assertFalse(json.loads((out / "pipeline-policy.disabled.json").read_text())["enabled"])
            digest = pins["manifest_sha256"]
            manifest = json.loads((out / "kit-manifest.json").read_text())
            files = {item["path"]: item for item in manifest["files"]}
            for name in ("operator-plan.ps1", "operator-setup.sh"):
                self.assertIn(name, files)
                self.assertEqual(files[name]["sha256"], hashlib.sha256((out / name).read_bytes()).hexdigest())
            self.assertEqual(files["operator-setup.sh"]["mode"], "100755")
            if shutil.which("sh") and shutil.which("python3"):
                planned = subprocess.run(["sh", str(out / "operator-setup.sh"), "plan", head, digest],
                                         check=False, capture_output=True, text=True)
                self.assertEqual(planned.returncode, 0, planned.stderr[:500])
                self.assertEqual(json.loads(planned.stdout)["status"], "VERIFIED_REVIEW_ONLY")
                blocked = subprocess.run(["sh", str(out / "operator-setup.sh"), "install", head, digest],
                                         capture_output=True, text=True)
                self.assertNotEqual(blocked.returncode, 0)
            self.assertEqual(operator_bootstrap.plan(out, head, digest)["status"], "VERIFIED_REVIEW_ONLY")
            stage = root / "stage"
            self.assertEqual(operator_bootstrap.prepare(out, head, digest, stage)["status"], "REVIEW_STAGE_VERIFIED")
            self.assertFalse(operator_bootstrap.plan(stage, head, digest)["installation_authorized"])
            with self.assertRaises(ValueError):
                operator_bootstrap.prepare(out, head, digest, stage)
            self.assertEqual(operator_bootstrap.main(["apply","--kit",str(out),"--commit",head,"--manifest-sha256",digest]), 2)
            (out / "trusted/role_entry.py").write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                operator_bootstrap.plan(out, head, digest)
            with self.assertRaises(ValueError):
                prepare_kit.prepare(repo, head, out)

    def test_windows_directory_alias_and_reserved_names_rejected(self):
        for paths in (["A/x", "a/y"], ["docs/CON.txt"], ["docs/name."]):
            with self.subTest(paths=paths), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                subprocess.run(["git", "-C", tmp, "init", "-b", "main"], check=True, capture_output=True)
                for key, val in (("user.name", "Synthetic"), ("user.email", "synthetic@example.invalid")):
                    subprocess.run(["git", "-C", tmp, "config", key, val], check=True)
                for path in paths:
                    f = repo / path
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_bytes(b"x")
                subprocess.run(["git", "-C", tmp, "add", "."], check=True)
                subprocess.run(["git", "-C", tmp, "commit", "-m", "synthetic"], check=True, capture_output=True)
                head = subprocess.check_output(["git", "-C", tmp, "rev-parse", "HEAD"], text=True).strip()
                with self.assertRaises(ValueError):
                    prepare_kit._entries(repo, head)

    def test_apply_requires_explicit_authorization(self):
        from unittest.mock import patch
        with patch.object(operator_bootstrap.os, "geteuid", return_value=0, create=True):
            with self.assertRaises(ValueError):
                operator_bootstrap.apply_disabled(Path("/not-read"), "a"*40, "b"*64,
                    Path("/not-read.pub"), confirmation="wrong")
