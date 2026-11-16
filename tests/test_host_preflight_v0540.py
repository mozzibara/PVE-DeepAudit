"""Isolated v0.5.40 host compatibility preflight: never changes the host."""
from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import stat
import types
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "ops/preflight/readonly_preflight.py"
spec = importlib.util.spec_from_file_location("readonly_host_preflight", SRC)
host = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(host)


def meta(kind="file", uid=0, gid=0, mode=0o600):
    return types.SimpleNamespace(st_uid=uid, st_gid=gid,
                                 st_mode=(stat.S_IFDIR if kind == "dir" else
                                          stat.S_IFLNK if kind == "link" else
                                          stat.S_IFREG) | mode)


class FakeHost:
    def __init__(self):
        self.paths = {
            "/opt": meta("dir", mode=0o755),
            "/opt/pve-deepaudit": meta("dir", mode=0o755),
            "/opt/pve-deepaudit/releases": meta("dir", mode=0o755),
            "/etc/pve-deepaudit": meta("dir", mode=0o755),
            "/etc/pve-deepaudit/privileged-broker.json": meta(),
            "/etc/pve-deepaudit/ssh-gateway.json": meta(mode=0o640),
            "/etc/pve-deepaudit/release-allowed-signers": meta(mode=0o644),
            "/opt/pve-deepaudit/active": meta(kind="link"),
        }
        for name, path in host.BINARIES.items():
            self.paths[path] = meta(mode=0o755)
        self.raw = {
            "/usr/lib/os-release": b'ID=debian\nVERSION_ID="13"\n',
            "/etc/pve-deepaudit/release-allowed-signers":
                b"pve-deepaudit-release ssh-ed25519 " + b"A" * 68 + b" reviewer\n",
            "/etc/pve-deepaudit/privileged-broker.json": json.dumps({
                "schema": host.BROKER_SCHEMA, "socket_path": host.POLICY_SOCKET,
                "node": "pve-test", "client_uid": 1001, "client_gid": 1001,
                "scope_mode": "pinned",
            }).encode(),
            "/etc/pve-deepaudit/ssh-gateway.json": json.dumps({
                "schema": host.GATEWAY_SCHEMA, "allow_root": False,
                "audit_root": "/var/lib/pve-deepaudit/audits",
                "broker_socket": host.POLICY_SOCKET,
            }).encode(),
        }
        self.links = {"/opt/pve-deepaudit/active": "releases/v0.5.40-" + "a" * 12}
        self.commands = {
            "python": "3.13\n",
            "pveversion": "pve-manager/9.2.24/abcde (running kernel: 7.0)\n",
            "systemctl": "LoadState=loaded\nActiveState=inactive\n"
                         "ExecStart={ path=/usr/bin/python3 ; argv[]=" +
                         host.EXPECTED_BROKER + " ; }\n",
        }
        self.invocations = []

    def stat(self, path, *, follow=False):
        return self.paths.get(path)

    def read(self, path, size=8192):
        return self.raw.get(path)

    def run(self, name, args):
        self.invocations.append((name, args))
        return self.commands.get(name)

    def readlink(self, path):
        return self.links.get(path)

    def uid(self):
        return 0

    def machine(self):
        return "x86_64"

    def nodename(self):
        return "pve-test"


def results(data):
    return {item["check"]: item["status"] for item in data["checks"]}


class HostPreflightTests(unittest.TestCase):
    def test_no_probe_writes_and_no_pve_or_smart_commands_issued(self):
        p = FakeHost()
        out = host.check_host(p)
        self.assertEqual(out["schema"], host.SCHEMA)
        self.assertFalse(out["deployment_performed"])
        self.assertFalse(out["service_modified"])
        self.assertTrue(out["read_only_commands_only"])
        self.assertEqual({name for name, _ in p.invocations},
                         {"python", "pveversion", "systemctl"})
        self.assertIn(("pveversion", ()), p.invocations)
        self.assertNotIn(("pveversion", ("--version",)), p.invocations)
        self.assertEqual(results(out)["live_pve_readonly_probe"], "UNKNOWN")

    def test_preparation_not_misclassified_as_healthy(self):
        p = FakeHost()
        for x in ("/opt/pve-deepaudit", "/opt/pve-deepaudit/releases",
                  "/etc/pve-deepaudit", "/etc/pve-deepaudit/privileged-broker.json",
                  "/etc/pve-deepaudit/ssh-gateway.json",
                  "/etc/pve-deepaudit/release-allowed-signers",
                  "/opt/pve-deepaudit/active"):
            p.paths.pop(x)
        p.commands["systemctl"] = "LoadState=not-found\nActiveState=inactive\nExecStart=\n"
        out = host.check_host(p)
        self.assertEqual(out["decision"], "NOT_READY", out["checks"])
        self.assertGreater(out["summary"]["PREPARE"], 0)
        self.assertEqual(results(out)["ssh_forced_command"], "UNKNOWN")

    def test_real_runner_invokes_supported_no_argument_pveversion_only(self):
        probe = host.HostReadOnly()
        proc = types.SimpleNamespace(
            returncode=0,
            stdout=b"pve-manager/9.2.24/abcde (running kernel: 7.0)\n",
        )
        with (patch.object(probe, "stat", return_value=meta(mode=0o755)),
              patch.object(host.subprocess, "run", return_value=proc) as command):
            self.assertTrue(probe.run("pveversion", ()).startswith("pve-manager/9."))
            self.assertIsNone(probe.run("pveversion", ("--version",)))
        command.assert_called_once()
        self.assertEqual(command.call_args.args[0], ["/usr/bin/pveversion"])

    def test_pve_8_is_blocked_as_eol_not_silently_supported(self):
        p = FakeHost()
        p.commands["pveversion"] = "pve-manager/8.4.1/abcdef\n"
        out = host.check_host(p)
        self.assertEqual(results(out)["pve_version"], "BLOCK")
        self.assertEqual(out["decision"], "BLOCKED")

    def test_pve_unknown_and_python_old_fail_closed(self):
        p = FakeHost()
        p.commands["pveversion"] = None
        p.commands["python"] = "3.10\n"
        out = host.check_host(p)
        self.assertEqual(results(out)["pve_version"], "UNKNOWN")
        self.assertEqual(results(out)["pinned_python"], "BLOCK")
        self.assertEqual(out["decision"], "BLOCKED")

    def test_missing_pinned_critical_binary_blocks_optional_only_warns(self):
        p = FakeHost()
        p.paths.pop(host.BINARIES["pvesh"])
        p.paths.pop(host.BINARIES["nvme"])
        out = host.check_host(p)
        self.assertEqual(results(out)["binary_pvesh"], "BLOCK")
        self.assertEqual(results(out)["binary_nvme"], "WARN")

    def test_existing_broker_execstart_mismatch_blocks(self):
        p = FakeHost()
        p.commands["systemctl"] = (
            "LoadState=loaded\nActiveState=active\n"
            "ExecStart={ path=/old/venv/bin/pve-deepaudit ; }\n")
        out = host.check_host(p)
        self.assertEqual(results(out)["broker_service"], "BLOCK")
        self.assertEqual(out["decision"], "BLOCKED")

    def test_well_formed_but_missing_service_is_preparation(self):
        p = FakeHost()
        p.commands["systemctl"] = "LoadState=not-found\nActiveState=inactive\nExecStart=\n"
        self.assertEqual(results(host.check_host(p))["broker_service"], "PREPARE")

    def test_policy_node_scope_and_root_client_rejected_without_disclosure(self):
        p = FakeHost()
        x = json.loads(p.raw["/etc/pve-deepaudit/privileged-broker.json"])
        x["node"] = "PRIVATE_HOSTNAME"
        x["client_uid"] = 0
        p.raw["/etc/pve-deepaudit/privileged-broker.json"] = json.dumps(x).encode()
        out = host.check_host(p)
        self.assertEqual(results(out)["broker_policy"], "BLOCK")
        self.assertNotIn("PRIVATE_HOSTNAME", json.dumps(out))
        self.assertNotIn("pve-test", json.dumps(out))

    def test_weak_policy_permissions_block_even_if_content_parses(self):
        p = FakeHost()
        p.paths["/etc/pve-deepaudit/privileged-broker.json"] = meta(mode=0o666)
        self.assertEqual(results(host.check_host(p))["broker_policy"], "BLOCK")

    def test_duplicate_json_policy_keys_fail_closed_unknown(self):
        p = FakeHost()
        p.raw["/etc/pve-deepaudit/ssh-gateway.json"] = (
            b'{"schema":"pve-deepaudit-ssh-gateway-config-v1","schema":"evil"}')
        self.assertEqual(results(host.check_host(p))["gateway_policy"], "UNKNOWN")

    def test_known_ssh_match_with_secure_pinned_immutable_command(self):
        p = FakeHost()
        good = ("forcecommand " + host.EXPECTED_GATEWAY + "\n"
                "disableforwarding yes\npasswordauthentication no\n"
                "permittty no\nallowtcpforwarding no\nallowagentforwarding no\n"
                "permituserenvironment no\n")
        p.commands["sshd"] = good
        out = host.check_host(p, ssh_client_addr="192.0.2.10")
        self.assertEqual(results(out)["ssh_forced_command"], "PASS")
        self.assertNotIn("192.0.2.10", json.dumps(out))
        self.assertEqual(p.invocations[-1][0], "sshd")

    def test_existing_legacy_ssh_forcecommand_is_blocked(self):
        p = FakeHost()
        p.commands["sshd"] = (
            "forcecommand /opt/pve-deepaudit/venv/bin/pve-deepaudit ssh-gateway "
            "--config /etc/pve-deepaudit/ssh-gateway.json\n")
        out = host.check_host(p, ssh_client_addr="192.0.2.10")
        self.assertEqual(results(out)["ssh_forced_command"], "BLOCK")

    def test_ssh_match_without_forwarding_restrictions_blocks(self):
        p = FakeHost()
        p.commands["sshd"] = "forcecommand " + host.EXPECTED_GATEWAY + "\n"
        self.assertEqual(results(host.check_host(p, ssh_client_addr="192.0.2.10"))[
            "ssh_forced_command"], "BLOCK")

    def test_absent_real_ssh_address_does_not_guess_match(self):
        p = FakeHost()
        p.commands["sshd"] = "forcecommand " + host.EXPECTED_GATEWAY
        out = host.check_host(p)
        self.assertEqual(results(out)["ssh_forced_command"], "UNKNOWN")
        self.assertNotIn("sshd", [name for name, _ in p.invocations])

    def test_no_raw_private_content_makes_it_into_structured_output(self):
        p = FakeHost()
        p.raw["/etc/pve-deepaudit/privileged-broker.json"] = b"PRIVATE_TOKEN"
        out = host.check_host(p)
        self.assertNotIn("PRIVATE_TOKEN", json.dumps(out))
        self.assertNotIn("abcde", json.dumps(out))

    def test_extra_broker_socket_path_in_gateway_is_blocked(self):
        p = FakeHost()
        x = json.loads(p.raw["/etc/pve-deepaudit/ssh-gateway.json"])
        x["broker_socket"] = "/tmp/attacker.sock"
        p.raw["/etc/pve-deepaudit/ssh-gateway.json"] = json.dumps(x).encode()
        self.assertEqual(results(host.check_host(p))["gateway_policy"], "BLOCK")

    def test_symlink_release_root_is_not_accepted(self):
        p = FakeHost()
        p.paths["/opt/pve-deepaudit/releases"] = meta(kind="link")
        self.assertEqual(results(host.check_host(p))["release_versions"], "BLOCK")

    def test_no_shell_no_filesystem_mutation_primitives_in_module_ast(self):
        tree = ast.parse(SRC.read_text(encoding="utf-8"))
        imported = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                imported.extend(a.name for a in n.names)
            elif isinstance(n, ast.ImportFrom) and n.module:
                imported.append(n.module)
        self.assertFalse({"tempfile", "shutil", "requests", "socket", "ctypes",
                          "urllib.request", "pathlib2"} & set(imported))
        source = SRC.read_text(encoding="utf-8")
        for forbidden in (".write_text(", ".write_bytes(", "os.makedirs(",
                          "os.chmod(", "os.chown(", "os.rename(", "os.replace(",
                          "systemctl start", "systemctl stop", "systemctl restart",
                          "pvesh get", "smartctl -a", "sudo ", "shell=True",
                          "os.O_WRONLY", "os.O_RDWR", "os.O_CREAT", "os.O_TRUNC"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)


    def test_existing_active_pointer_path_traversal_blocks(self):
        p = FakeHost()
        p.links["/opt/pve-deepaudit/active"] = "releases/../../etc"
        self.assertEqual(results(host.check_host(p))["active_release_pointer"], "BLOCK")

    def test_suspicious_broker_socket_collision_blocks_without_unlink(self):
        p = FakeHost()
        p.paths[host.POLICY_SOCKET] = meta()
        self.assertEqual(results(host.check_host(p))["broker_socket"], "BLOCK")
        self.assertEqual(p.paths[host.POLICY_SOCKET].st_uid, 0)

    def test_broker_policy_group_and_trust_anchor_owner_checked(self):
        p = FakeHost()
        p.paths["/etc/pve-deepaudit/privileged-broker.json"] = meta(gid=101)
        p.paths["/etc/pve-deepaudit/release-allowed-signers"] = meta(gid=101, mode=0o644)
        out = host.check_host(p)
        self.assertEqual(results(out)["broker_policy"], "BLOCK")
        self.assertEqual(results(out)["release_trust_anchor"], "BLOCK")

    def test_gateway_output_directory_prefix_spoof_denied(self):
        p = FakeHost()
        obj = json.loads(p.raw["/etc/pve-deepaudit/ssh-gateway.json"])
        obj["audit_root"] = "/var/lib/pve-deepaudit/audits-fake"
        p.raw["/etc/pve-deepaudit/ssh-gateway.json"] = json.dumps(obj).encode()
        self.assertEqual(results(host.check_host(p))["gateway_policy"], "BLOCK")


    def test_pve9_mixed_debian12_base_blocks(self):
        p = FakeHost()
        p.raw["/usr/lib/os-release"] = b'ID=debian\nVERSION_ID="12"\n'
        out = host.check_host(p)
        self.assertEqual(results(out)["debian_base"], "BLOCK")
        self.assertEqual(out["decision"], "BLOCKED")

    def test_no_os_release_remains_unknown_not_healthy(self):
        p = FakeHost()
        p.raw.pop("/usr/lib/os-release")
        self.assertEqual(results(host.check_host(p))["debian_base"], "UNKNOWN")


    def test_fqdn_kernel_nodename_uses_short_proxmox_scope(self):
        p = FakeHost()
        p.nodename = lambda: "pve-test.example.invalid"
        self.assertEqual(results(host.check_host(p))["broker_policy"], "PASS")


if __name__ == "__main__":
    unittest.main()
