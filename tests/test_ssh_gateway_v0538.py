"""SSH forced-command gateway RED/GREEN regression and malicious client cases."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.ssh_gateway import (
    COMMANDS, GatewayPolicyError, dispatch_gateway, load_gateway_config,
    select_latest_run, append_event, exclusive_audit_session,
    ssh_gateway_main,
)
from pve_deepaudit.autonomous_runtime import run_autonomous_audit


class SSHGatewayTests(unittest.TestCase):
    def fixture(self, temp: str, *, commands: list[str] | None = None,
                allow_root: bool | None = None):
        root = Path(temp) / "pve-deepaudit" / "audits"
        root.mkdir(parents=True, mode=0o700)
        root.chmod(0o700)
        policy = {
            "schema": "pve-deepaudit-ssh-gateway-config-v1",
            "audit_root": str(root),
            "enabled_commands": commands or [
                "capabilities", "audit-stdio", "audit-deterministic",
                "latest-findings", "latest-coverage", "latest-verify", "latest-bundle"],
            "max_rounds": 2,
            "allow_root": os.geteuid() == 0 if allow_root is None else allow_root,
            "allow_lxc_processes": False, "include_volume_metadata": False,
        }
        cfg = Path(temp) / "gateway.json"
        cfg.write_text(json.dumps(policy))
        cfg.chmod(0o600)
        return cfg, root

    def test_config_is_exact_schema_owner_only_and_no_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            policy = load_gateway_config(cfg)
            self.assertEqual(policy["audit_root"], root)
            self.assertIn("audit-stdio", policy["enabled_commands"])
            self.assertEqual(set(policy["enabled_commands"]), COMMANDS)
            cfg.chmod(0o644)
            with self.assertRaises(GatewayPolicyError):
                load_gateway_config(cfg)
            cfg.chmod(0o600)
            alias = Path(td) / "alias"
            alias.symlink_to(cfg)
            with self.assertRaises(GatewayPolicyError):
                load_gateway_config(alias)
            payload = json.loads(cfg.read_text())
            payload["command"] = "/bin/bash"
            cfg.write_text(json.dumps(payload))
            with self.assertRaises(GatewayPolicyError):
                load_gateway_config(cfg)
            cfg.write_text('{"schema":"x","schema":"y"}')
            with self.assertRaises(GatewayPolicyError):
                load_gateway_config(cfg)

    def test_no_root_execution_without_explicit_private_flag(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td, allow_root=False)
            with patch("pve_deepaudit.ssh_gateway.os.geteuid", return_value=0):
                with self.assertRaises(GatewayPolicyError):
                    load_gateway_config(cfg)

    def test_denies_arbitrary_shell_sftp_port_forward_path_and_subcommand(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            policy = load_gateway_config(cfg)
            payloads = (
                "", "bash", "sh -c whoami", "audit-stdio --output /etc/pve",
                "audit-stdio; touch /etc/pve/z", "latest-bundle /etc/shadow",
                "latest-findings\\nrm -rf /", "sftp", "scp -t /tmp",
                "audit-stdio --", "latest-bundle && pwd", "/bin/sh",
                "audit-stdio ", "capabilities\\x00", "latest-evidence",
            )
            with patch("pve_deepaudit.ssh_gateway.run_autonomous_audit",
                       side_effect=AssertionError("unexpected host execution")):
                for query in payloads:
                    with self.subTest(query=query):
                        with self.assertRaises(GatewayPolicyError):
                            dispatch_gateway(policy, query)
            self.assertFalse(list(root.iterdir()))

    def test_capabilities_omits_operator_paths_and_credential_data(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            policy = load_gateway_config(cfg)
            resp = dispatch_gateway(policy, "capabilities")
            text = json.dumps(resp)
            self.assertEqual(resp["schema"], "pve-deepaudit-ssh-gateway-v1")
            self.assertFalse(resp["arbitrary_shell"])
            self.assertFalse(resp["host_write_allowed"])
            self.assertTrue(resp["requires_sshd_disableforwarding"])
            self.assertFalse(resp["sshd_forwarding_policy_verified"])
            self.assertNotIn(str(root), text)
            self.assertNotIn("token_file", text)
            self.assertNotIn("ssh_original_command", text)
            self.assertTrue(set(resp["commands"]) <= COMMANDS)

    def test_latest_is_owner_only_and_refuses_symlink_and_unverified_content(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            policy = load_gateway_config(cfg)
            with self.assertRaises(GatewayPolicyError):
                select_latest_run(root)
            p = root / "20261115T171100Z-abcdef12"
            p.mkdir(mode=0o700)
            p.chmod(0o700)
            self.assertEqual(select_latest_run(root), p)
            with self.assertRaises(ValueError):
                dispatch_gateway(policy, "latest-bundle")
            p.rmdir()
            p.symlink_to(Path(td), target_is_directory=True)
            with self.assertRaises(GatewayPolicyError):
                select_latest_run(root)

    def test_valid_mock_run_can_be_read_from_latest_without_raw_evidence(self):
        import pve_deepaudit.command as command
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            policy = load_gateway_config(cfg)
            with (patch.object(command.shutil, "which", return_value="/usr/bin/fake"),
                  patch.object(command, "bounded_capture",
                               return_value=("PRIVATE_HOST_SECRET", "", 0, False, False))):
                result = run_autonomous_audit(
                    root, decide=lambda _: '{"next_action":"docker"}',
                    max_rounds=1)
            self.assertEqual(select_latest_run(root), Path(result["report_dir"]))
            for verb in ("latest-findings", "latest-coverage",
                         "latest-verify", "latest-bundle"):
                payload = dispatch_gateway(policy, verb)
                self.assertNotIn("PRIVATE_HOST_SECRET", json.dumps(payload))
                self.assertNotIn(str(root), json.dumps(payload))
            self.assertTrue(dispatch_gateway(policy, "latest-verify")["verified"])
            self.assertTrue(dispatch_gateway(policy, "latest-bundle")
                            ["source_integrity"]["verified"])

    def test_stdio_work_bridge_only_emits_sanitized_request_and_completion(self):
        import pve_deepaudit.command as command
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            policy = load_gateway_config(cfg)
            snapshots = []
            def decide(frame):
                snapshots.append(frame)
                return '{"next_action":"pbs"}'
            with patch.object(command, "bounded_capture",
                              side_effect=AssertionError("No PBS configured; no host calls")):
                result = dispatch_gateway(policy, "audit-stdio", decide=decide)
            self.assertEqual(result["type"], "audit-complete")
            self.assertFalse(result["run_path_disclosed"])
            self.assertNotIn(str(root), json.dumps(result))
            self.assertNotIn(str(root), json.dumps(snapshots))
            self.assertEqual(len(snapshots), policy["max_rounds"])
            self.assertEqual(result["rounds"], 1)

    def test_disabled_command_is_denied_even_when_in_registry(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td, commands=["capabilities"])
            policy = load_gateway_config(cfg)
            self.assertEqual(dispatch_gateway(policy, "capabilities")["commands"],
                             ["capabilities"])
            with self.assertRaises(GatewayPolicyError):
                dispatch_gateway(policy, "audit-stdio")

    def test_gateway_audit_event_is_enum_only_private_and_no_symlink_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            append_event(root, "audit-stdio", "denied")
            logs = root / "ssh-gateway-events.jsonl"
            self.assertEqual(logs.stat().st_mode & 0o777, 0o600)
            record = json.loads(logs.read_text().strip())
            self.assertEqual(record["action"], "audit-stdio")
            self.assertNotIn("username", json.dumps(record))
            logs.unlink()
            logs.symlink_to(Path(td) / "gateway.json")
            before = cfg.read_bytes()
            with self.assertRaises((OSError, GatewayPolicyError)):
                append_event(root, "capabilities", "ok")
            self.assertEqual(cfg.read_bytes(), before)

    def test_two_concurrent_ssh_sessions_cannot_run_overlapping_audits(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            policy = load_gateway_config(cfg)
            with exclusive_audit_session(root):
                with patch("pve_deepaudit.ssh_gateway.run_autonomous_audit",
                           side_effect=AssertionError("host execution bypassed lock")):
                    with self.assertRaises(GatewayPolicyError):
                        dispatch_gateway(policy, "audit-deterministic")
            self.assertEqual((root / "ssh-gateway-audit.lock").stat().st_mode & 0o777,
                             0o600)
            # Once the first session exits, the lock must become available.
            with exclusive_audit_session(root):
                pass

    def test_entrypoint_requires_original_ssh_command_and_generic_error_only(self):
        with tempfile.TemporaryDirectory() as td:
            cfg, root = self.fixture(td)
            from contextlib import redirect_stderr
            import io
            errors = io.StringIO()
            with (patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "bash -c 'secret!'"}, clear=True),
                  redirect_stderr(errors)):
                code = ssh_gateway_main(cfg)
            self.assertEqual(code, 2)
            self.assertNotIn("secret!", errors.getvalue())
            self.assertNotIn(str(root), errors.getvalue())


if __name__ == "__main__":
    unittest.main()
