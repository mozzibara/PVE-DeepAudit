"""RED/GREEN: signed immutable releases, no auto-deploy, explicit manual rollback."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.release_management import (
    ReleaseDenied, build_bundle, verify_bundle, stage_release, plan_switch,
    switch_release, RELEASE_SCHEMA,
)

SHA = "c" * 40


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH signing tool required")
class ImmutableReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        package = self.source / "src" / "pve_deepaudit"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text('__version__ = "0.5.40"\n')
        (package / "cli.py").write_text('def main(): return 0\n')
        (package / "privileged_broker.py").write_text(
            'SCHEMA = "pve-deepaudit-privileged-broker-policy-v1"\n')
        (package / "ssh_gateway.py").write_text(
            'SCHEMA = "pve-deepaudit-ssh-gateway-config-v1"\n')
        (package / "data").mkdir()
        (package / "data" / "feature.json").write_text('{"ok":true}\n')
        self.key = self.root / "release-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f",
                        str(self.key)], check=True, capture_output=True)
        public = self.key.with_suffix(".pub").read_text().strip()
        self.signers = self.root / "trusted-signers"
        self.signers.write_text("pve-deepaudit-release " + public + "\n")
        self.bundle = self.root / "bundle"
        self.release_id = build_bundle(self.source, self.bundle, SHA, "0.5.40", self.key, verify_git=False)

    def check(self, **kwargs):
        return verify_bundle(self.bundle, self.signers, **kwargs)

    def test_01_real_openssh_signature_and_all_files_verified(self):
        result = self.check()
        self.assertEqual(result["release_id"], "v0.5.40-" + SHA[:12])
        self.assertEqual(result["commit"], SHA)
        self.assertEqual(result["files_checked"], 6)
        import hashlib
        self.assertEqual(result["manifest_sha256"], hashlib.sha256((self.bundle/"manifest.json").read_bytes()).hexdigest())
        self.assertTrue(result["signature_valid"])

    def test_i44_deep_review_exact_signed_source(self):
        from pve_deepaudit import __version__
        from pve_deepaudit.release_management import review_deep_profile
        import hashlib
        with self.assertRaises(ReleaseDenied):
            review_deep_profile(self.bundle,self.signers,expected_commit=SHA,expected_manifest_sha256=self.check()["manifest_sha256"])
        candidate=self.root/"candidate"
        build_bundle(Path(__file__).resolve().parents[1],candidate,SHA,__version__,self.key,verify_git=False)
        digest=hashlib.sha256((candidate/"manifest.json").read_bytes()).hexdigest()
        result=review_deep_profile(candidate,self.signers,expected_commit=SHA,expected_manifest_sha256=digest)
        self.assertEqual(result["profile"],"personal-local-v3")
        self.assertEqual(result["budget"]["session_seconds"],86400)
        self.assertEqual(result["budget"]["collection_seconds"],82800)
        self.assertFalse(result["execution_authorized"])
        self.assertFalse(result["actual_options_verified"])
        with self.assertRaises(ReleaseDenied):
            review_deep_profile(candidate,self.signers,expected_commit="d"*40,expected_manifest_sha256=digest)

    def test_02_tampered_code_and_manifest_rejected(self):
        target = self.bundle / "src" / "pve_deepaudit" / "cli.py"
        target.write_text("def main(): return 1\n")
        with self.assertRaises(ReleaseDenied):
            self.check()
        target.write_text('def main(): return 0\n')
        raw = json.loads((self.bundle / "manifest.json").read_text())
        raw["commit"] = "f" * 40
        (self.bundle / "manifest.json").write_text(json.dumps(raw))
        with self.assertRaises(ReleaseDenied):
            self.check()

    def test_03_wrong_trust_anchor_rejected(self):
        other = self.root / "other"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f",
                        str(other)], check=True, capture_output=True)
        self.signers.write_text("pve-deepaudit-release " + other.with_suffix(".pub").read_text())
        with self.assertRaises(ReleaseDenied):
            self.check()

    def test_04_extraneous_file_and_symlink_rejected(self):
        extra = self.bundle / "malicious.py"
        extra.write_text("print('bad')\n")
        with self.assertRaises(ReleaseDenied):
            self.check()
        extra.unlink()
        (self.bundle / "external").symlink_to(self.root)
        with self.assertRaises(ReleaseDenied):
            self.check()

    def test_05_secret_config_or_source_symlink_never_packaged(self):
        (self.source / "src" / "pve_deepaudit" / "api-token").write_text("secret")
        with self.assertRaises(ReleaseDenied):
            build_bundle(self.source, self.root / "extra", SHA, "0.5.40", self.key, verify_git=False)
        (self.source / "src" / "pve_deepaudit" / "api-token").unlink()
        (self.source / "src" / "pve_deepaudit" / "link.py").symlink_to(self.key)
        with self.assertRaises(ReleaseDenied):
            build_bundle(self.source, self.root / "symlink", SHA, "0.5.40", self.key, verify_git=False)

    def test_06_version_commit_and_bundle_destination_policy(self):
        for commit,version in [("short", "0.5.40"), (SHA, "v0.5.40"),
                               (SHA, "../0.5.40")]:
            with self.subTest(commit=commit, version=version), self.assertRaises(ReleaseDenied):
                build_bundle(self.source, self.root / ("bad" + str(len(list(self.root.iterdir())))),
                             commit, version, self.key, verify_git=False)
        with self.assertRaises(ReleaseDenied):
            build_bundle(self.source, self.bundle, SHA, "0.5.40", self.key, verify_git=False)

    def test_07_nonroot_cannot_stage_or_switch(self):
        with patch("pve_deepaudit.release_management._require_root",
                   side_effect=ReleaseDenied("operator only")):
            with self.assertRaises(ReleaseDenied):
                stage_release(self.bundle, self.signers)
            with self.assertRaises(ReleaseDenied):
                switch_release(self.release_id, expected_current="none",
                               confirmation="SWITCH:" + self.release_id,
                               action="activate", trusted_signers=self.signers)

    def _base(self):
        base = self.root / "install"
        (base / "releases").mkdir(parents=True, exist_ok=True)
        return base

    def _stage(self, bundle=None, base=None):
        base = base or self._base()
        with (patch("pve_deepaudit.release_management._require_root"),
              patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True)):
            result = stage_release(bundle or self.bundle, self.signers, base=base)
        return base, result

    def test_08_stage_is_versioned_and_never_activates(self):
        base, result = self._stage()
        self.assertEqual(result["release_id"], self.release_id)
        self.assertTrue((base / "releases" / self.release_id / "manifest.json").is_file())
        self.assertFalse((base / "active").exists())
        with self.assertRaises(ReleaseDenied):
            self._stage(base=base)

    def test_09_stage_rejects_tamper_and_does_not_leave_release(self):
        (self.bundle / "src" / "pve_deepaudit" / "cli.py").write_text("def main(): return 1\n")
        base = self._base()
        with (patch("pve_deepaudit.release_management._require_root"),
              patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True)):
            with self.assertRaises(ReleaseDenied):
                stage_release(self.bundle, self.signers, base=base)
        self.assertEqual(list((base / "releases").iterdir()), [])

    def test_10_rollback_requires_old_trusted_release(self):
        base, _ = self._stage()
        new = "v0.5.41-" + "d" * 12
        (base / "releases" / new).mkdir()
        (base / "active").symlink_to("releases/" + new)
        with (patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True)):
            with self.assertRaises(ReleaseDenied):
                plan_switch(self.release_id, "rollback", self.signers, base=base)

    def test_11_switch_requires_expected_current_confirmation_and_stopped_service(self):
        base, _ = self._stage()
        with (patch("pve_deepaudit.release_management._require_root"),
              patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True)):
            for confirmation,expected in (("wrong", "none"), ("SWITCH:"+self.release_id, "other")):
                with self.assertRaises(ReleaseDenied):
                    switch_release(self.release_id, expected_current=expected,
                                   confirmation=confirmation, action="activate",
                                   trusted_signers=self.signers, base=base,
                                   service_stopped=lambda: True)
            with self.assertRaises(ReleaseDenied):
                switch_release(self.release_id, expected_current="none",
                               confirmation="SWITCH:"+self.release_id,
                               action="activate", trusted_signers=self.signers,
                               base=base, service_stopped=lambda: False)
            self.assertFalse((base / "active").is_symlink())

    def _no_systemctl_run(self, args, **kwargs):
        if args[0] == "/usr/bin/systemctl":
            raise AssertionError("automatic restart forbidden")
        return self.real_subprocess_run(args, **kwargs)

    def test_12_manual_activate_atomic_and_no_service_restart(self):
        self.real_subprocess_run = subprocess.run
        base, _ = self._stage()
        with (patch("pve_deepaudit.release_management._require_root"),
              patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True),
              patch("pve_deepaudit.release_management.subprocess.run",
                    side_effect=self._no_systemctl_run)):

            result = switch_release(self.release_id, expected_current="none",
                                    confirmation="SWITCH:" + self.release_id,
                                    action="activate", trusted_signers=self.signers,
                                    base=base, service_stopped=lambda: True)
        self.assertEqual(os.readlink(base / "active"), "releases/" + self.release_id)
        self.assertTrue(result["service_restart_required"])

    def test_13_verification_rejects_world_writable_installed_release(self):
        (self.bundle / "src" / "pve_deepaudit" / "cli.py").chmod(0o666)
        with self.assertRaises(ReleaseDenied):
            self.check(require_root_owned=True)

    def test_14_rollback_plan_only_earlier_version_and_no_implicit_changes(self):
        base, _ = self._stage()
        newer = self.root / "newer"
        newer_source = self.root / "newer-src"
        shutil.copytree(self.source, newer_source)
        (newer_source / "src" / "pve_deepaudit" / "__init__.py").write_text(
            '__version__ = "0.5.41"\n')
        new_id = build_bundle(newer_source, newer, "d"*40, "0.5.41", self.key, verify_git=False)
        self._stage(newer, base)
        (base / "active").symlink_to("releases/" + new_id)
        with (patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True)):
            plan = plan_switch(self.release_id, "rollback", self.signers, base=base)
            self.assertTrue(plan["ready"])
            self.assertEqual(plan["from"], new_id)
            self.assertEqual(os.readlink(base / "active"), "releases/" + new_id)
            with self.assertRaises(ReleaseDenied):
                plan_switch(new_id, "rollback", self.signers, base=base)

    def test_15_rollback_requires_operator_action_and_prior_expected_version(self):
        base, _ = self._stage()
        newer_source = self.root / "newer-src"
        shutil.copytree(self.source, newer_source)
        (newer_source / "src" / "pve_deepaudit" / "__init__.py").write_text(
            '__version__ = "0.5.41"\n')
        new_bundle = self.root / "newer"
        new_id = build_bundle(newer_source, new_bundle, "d"*40, "0.5.41", self.key, verify_git=False)
        self._stage(new_bundle, base)
        (base / "active").symlink_to("releases/" + new_id)
        with (patch("pve_deepaudit.release_management._require_root"),
              patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True)):
            result = switch_release(self.release_id, expected_current=new_id,
                                    confirmation="SWITCH:" + self.release_id,
                                    action="rollback", trusted_signers=self.signers,
                                    base=base, service_stopped=lambda: True)
        self.assertEqual(result["previous"], new_id)
        self.assertEqual(os.readlink(base / "active"), "releases/" + self.release_id)


    def test_16_python_bytecode_cache_is_never_signed_or_packaged(self):
        cached = self.source / "src" / "pve_deepaudit" / "__pycache__"
        cached.mkdir()
        (cached / "cli.cpython-311.pyc").write_bytes(b"not a source file")
        bundle = self.root / "cache-build"
        build_bundle(self.source, bundle, "d"*40, "0.5.40", self.key,
                     verify_git=False)
        self.assertFalse((bundle / "src" / "pve_deepaudit" / "__pycache__").exists())
        self.assertTrue(verify_bundle(bundle, self.signers)["signature_valid"])

    def test_17_systemd_must_be_loaded_and_inactive(self):
        from pve_deepaudit.release_management import _service_inactive
        for output,ret,expected in (
            ("LoadState=loaded\nActiveState=inactive\n", 0, True),
            ("LoadState=loaded\nActiveState=active\n", 0, False),
            ("LoadState=loaded\nActiveState=failed\n", 0, False),
            ("LoadState=not-found\nActiveState=inactive\n", 0, False),
            ("LoadState=loaded\nActiveState=inactive\n", 1, False),
            ("", 0, False),
        ):
            with self.subTest(output=output, ret=ret):
                done = subprocess.CompletedProcess(args=[], returncode=ret,
                                                   stdout=output, stderr="")
                with patch("pve_deepaudit.release_management.subprocess.run",
                           return_value=done):
                    self.assertIs(_service_inactive(), expected)

    def test_18_duplicate_signed_manifest_keys_rejected(self):
        original = (self.bundle / "manifest.json").read_bytes()
        (self.bundle / "manifest.json").write_bytes(
            original.replace(b'"schema":', b'"schema":"evil","schema":', 1))
        with self.assertRaises(ReleaseDenied):
            self.check()

    def test_19_active_symlink_absolute_or_escaped_denied(self):
        from pve_deepaudit.release_management import _current
        base = self._base()
        for value in ("/opt/other", "../releases/" + self.release_id,
                      "releases/../../etc", "releases/invalid"):
            active = base / "active"
            if active.is_symlink():
                active.unlink()
            active.symlink_to(value)
            with patch("pve_deepaudit.release_management._pointer_root_owned",
                       return_value=True), self.assertRaises(ReleaseDenied):
                _current(base)

    def test_20_stage_rejects_existing_active_release_without_mutation(self):
        base, _ = self._stage()
        active = base / "active"
        active.symlink_to("releases/" + self.release_id)
        with (patch("pve_deepaudit.release_management._require_root"),
              patch("pve_deepaudit.release_management._root_tree")):
            with self.assertRaises(ReleaseDenied):
                stage_release(self.bundle, self.signers, base=base)
        self.assertEqual(os.readlink(active), "releases/" + self.release_id)

    def test_21_staged_permissions_are_immutable_for_nonroot(self):
        base, _ = self._stage()
        staged = base / "releases" / self.release_id
        self.assertEqual(staged.stat().st_mode & 0o777, 0o555)
        self.assertEqual((staged / "entrypoint.py").stat().st_mode & 0o777, 0o444)
        self.assertEqual((staged / "src").stat().st_mode & 0o777, 0o555)


    def test_22_switch_fails_closed_on_policy_schema_incompatibility(self):
        base, _ = self._stage()
        newer_source = self.root / "schema-upgrade"
        shutil.copytree(self.source, newer_source)
        package = newer_source / "src" / "pve_deepaudit"
        (package / "__init__.py").write_text('__version__ = "0.5.41"\n')
        (package / "privileged_broker.py").write_text(
            'SCHEMA = "pve-deepaudit-privileged-broker-policy-v2"\n')
        bundle = self.root / "new-schema"
        target = build_bundle(newer_source, bundle, "f"*40, "0.5.41", self.key,
                              verify_git=False)
        self._stage(bundle, base)
        (base / "active").symlink_to("releases/" + self.release_id)
        with (patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._root_files"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True),
              patch("pve_deepaudit.release_management._pointer_root_owned", return_value=True)):
            with self.assertRaises(ReleaseDenied):
                plan_switch(target, "activate", self.signers, base=base)


    def test_native_control_stages_only_pinned_signed_commit(self):
        from pve_deepaudit import release_management as rm
        control = self.root / "control"
        with (patch.object(rm, "CONTROL", control),
              patch.object(rm, "_require_root"),
              patch.object(rm, "_control_anchor", return_value=(self.signers, SHA)),
              patch.object(rm, "_protected_parent"),
              patch.object(rm, "native_services_inactive", return_value=True),
              patch.object(rm, "_root_tree")):
            with self.assertRaises(ReleaseDenied):
                rm.native_control_stage(self.bundle, SHA, "wrong")
            self.assertFalse(control.exists())
            with self.assertRaises(ReleaseDenied):
                rm.native_control_stage(self.bundle, "d"*40, "STAGE-CONTROL:"+"d"*40)
            self.assertFalse(control.exists())
            result = rm.native_control_stage(self.bundle, SHA, "STAGE-CONTROL:"+SHA)
            self.assertTrue(result["staged"])
            self.assertFalse(result["service_restarted"])
            self.assertEqual(verify_bundle(control, self.signers)["commit"], SHA)
            with self.assertRaises(ReleaseDenied):
                rm.native_control_stage(self.bundle, SHA, "STAGE-CONTROL:"+SHA)

    def test_23_concurrent_root_switch_lock_fails_closed(self):
        from pve_deepaudit.release_management import _operator_lock
        base = self._base()
        with (patch("pve_deepaudit.release_management._root_tree"),
              patch("pve_deepaudit.release_management._trusted_lock", return_value=True)):
            with _operator_lock(base):
                with self.assertRaises(ReleaseDenied):
                    with _operator_lock(base):
                        self.fail("Concurrent operator release lock acquired")


if __name__ == "__main__":
    unittest.main()
