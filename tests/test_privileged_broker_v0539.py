"""RED/GREEN: privileged broker must be a second independent read-only gate."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

from pve_deepaudit.privileged_broker import (
    BrokerDenied, BrokerClient, SCHEMA, REQUEST_SCHEMA,
    _validate_policy, validate_request, handle_request,
    handle_connection, enforce_peer, broker_capture,
)
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.autonomous_runtime import run_autonomous_audit


def policy(**changes):
    result = {
        "schema": SCHEMA, "socket_path": "/run/pve-deepaudit/broker.sock",
        "client_uid": 1001, "client_gid": 1001,
        "node": "pve1", "scope_mode": "pinned",
        "vmids": ["100"], "storages": ["local"], "devices": ["sda"],
        "enabled_families": ["pvesh", "smartctl", "nvme", "mdadm"],
        "allow_qga": False, "allow_storage_content": False,
        "max_capture_seconds": 8, "max_requests_per_minute": 96,
    }
    result.update(changes)
    return result


def request(argv, name):
    return {"schema": REQUEST_SCHEMA, "name": name, "argv": list(argv), "timeout": 8}


class BrokerBoundaryTests(unittest.TestCase):
    def test_private_policy_is_exact_and_cannot_grant_root_client(self):
        self.assertEqual(_validate_policy(policy())["node"], "pve1")
        for bad in (
            {"client_uid": 0}, {"client_gid": -1}, {"scope_mode": "all"},
            {"vmids": ["100", "100"]}, {"devices": ["/dev/sda"]},
            {"node": "../evil"}, {"enabled_families": ["bash"]},
            {"allow_qga": "yes"}, {"max_capture_seconds": 600},
            {"token": "sensitive"}, {"socket_path": "relative.sock"},
            {"vmids": ["999999999999999999999"]},
        ):
            with self.subTest(bad=bad), self.assertRaises(BrokerDenied):
                _validate_policy(policy(**bad))

    def test_exact_registered_readonly_pve_get(self):
        argv = ("pvesh", "get", "/nodes", "--output-format", "json")
        self.assertEqual(validate_request(policy(), request(argv, "nodes-list")), argv)
        resources = ("pvesh", "get", "/cluster/resources", "--type", "vm",
                     "--output-format", "json")
        self.assertEqual(validate_request(policy(), request(resources, "resources")),
                         resources)

    def test_injection_and_json_smuggling_rejected(self):
        good = request(("pvesh", "get", "/nodes", "--output-format", "json"), "nodes-list")
        for delta in (
            {"argv": ["bash", "-c", "id"]},
            {"argv": ["pvesh", "get", "/nodes;id", "--output-format", "json"]},
            {"argv": ["pvesh", "post", "/nodes", "--output-format", "json"]},
            {"argv": ["pvesh", "get", "/nodes", "--output-format", "json", "--help"]},
            {"argv": ["pvesh", "get", "/nodes", "--output-format", "json", "/../../"]},
            {"name": "node-disks"}, {"timeout": True}, {"timeout": 90},
            {"extra": "freeform"}, {"argv": "pvesh get /nodes"},
        ):
            with self.subTest(delta=delta), self.assertRaises(BrokerDenied):
                validate_request(policy(), {**good, **delta})

    def test_pinned_vm_and_storage_scope_rejects_others(self):
        for argv, name in (
            (("pvesh", "get", "/nodes/pve1/qemu/101/config", "--output-format", "json"),
             "qemu-101-config"),
            (("pvesh", "get", "/nodes/pve2/qemu/100/config", "--output-format", "json"),
             "qemu-100-config"),
            (("pvesh", "get", "/nodes/pve1/storage/other/status", "--output-format", "json"),
             "storage-status-other"),
            (("pvesh", "get", "/nodes/pve1/storage/local/content", "--content", "backup",
              "--output-format", "json"), "backup-content-local"),
            (("pvesh", "get", "/nodes/pve1/qemu/100/agent/get-osinfo",
              "--output-format", "json"), "qemu-100-agent-osinfo"),
        ):
            with self.subTest(argv=argv), self.assertRaises(BrokerDenied):
                validate_request(policy(), request(argv, name))

    def test_device_scope_and_standby_requirement(self):
        good = ("smartctl", "-j", "-a", "-n", "standby", "/dev/sda")
        self.assertEqual(validate_request(policy(), request(good, "smart-sda")), good)
        for argv in (
            ("smartctl", "-j", "-a", "-n", "standby", "/dev/sdb"),
            ("smartctl", "-j", "-a", "/dev/sda"),
            ("smartctl", "-t", "long", "/dev/sda"),
            ("smartctl", "-j", "-a", "-n", "standby", "/dev/../sda"),
            ("nvme", "format", "/dev/nvme0n1"),
        ):
            with self.subTest(argv=argv), self.assertRaises(BrokerDenied):
                validate_request(policy(), request(argv, "smart-sda"))

    def test_discovered_mode_requires_fresh_verified_scope(self):
        p = policy(scope_mode="verified-inventory", vmids=[], storages=[], devices=[])
        argv = ("pvesh", "get", "/nodes/pve1/qemu/100/config",
                "--output-format", "json")
        with self.assertRaises(BrokerDenied):
            validate_request(p, request(argv, "qemu-100-config"))
        def discover(family):
            return {"guests": {"qemu": {"100"}, "lxc": set()},
                    "storages": {"local"}, "devices": {"sda"}}[family]
        self.assertEqual(validate_request(p, request(argv, "qemu-100-config"),
                                          discover=discover), argv)
        wrong = ("pvesh", "get", "/nodes/pve1/qemu/101/config",
                 "--output-format", "json")
        with self.assertRaises(BrokerDenied):
            validate_request(p, request(wrong, "qemu-101-config"),
                             discover=discover)

    def test_invalid_response_never_runs_host_command(self):
        invoked = []
        def execute(*args):
            invoked.append(args)
            return ('{"data":[]}', "PRIVATE_STDERR", 0, False, False)
        invalid = request(("pvesh", "get", "/nodes/../etc/shadow",
                           "--output-format", "json"), "nodes-list")
        with self.assertRaises(BrokerDenied):
            handle_request(policy(), invalid, execute=execute)
        self.assertEqual(invoked, [])

    def test_broker_discards_sensitive_stderr_and_preserves_raw_for_safe_runner(self):
        argv = ("pvesh", "get", "/nodes", "--output-format", "json")
        def execute(args, timeout, cap):
            self.assertEqual(args[0], "/usr/bin/pvesh")
            return ('[{"node":"pve1"}]', "TOKEN-SECRET", 0, False, False)
        result = handle_request(policy(), request(argv, "nodes-list"), execute=execute)
        self.assertEqual(result["stdout"], '[{"node":"pve1"}]')
        self.assertNotIn("TOKEN-SECRET", json.dumps(result))
        self.assertFalse(result["limited"])
        self.assertEqual(result["schema"], "pve-deepaudit-broker-response-v1")

    def test_peer_uid_authentication_does_not_trust_request_body(self):
        self.assertTrue(enforce_peer(policy(), 1001))
        with self.assertRaises(BrokerDenied):
            enforce_peer(policy(), 0)
        with self.assertRaises(BrokerDenied):
            enforce_peer(policy(), 1002)

    def test_safe_runner_uses_explicit_broker_and_never_falls_back(self):
        with tempfile.TemporaryDirectory() as td:
            store = EvidenceStore(Path(td))
            runner = SafeRunner(store)
            calls = []
            def fake(args, name, timeout, cap):
                calls.append((args, name))
                return ('[{"node":"pve1"}]', "", 0, False, False)
            runner.privileged_capture = fake
            with patch("pve_deepaudit.command.bounded_capture",
                       side_effect=AssertionError("local escalation fallback")):
                rec = runner.run("host", "nodes-list", (
                    "pvesh", "get", "/nodes", "--output-format", "json"))
            self.assertEqual(rec["status"], "ok")
            self.assertEqual(calls[0][1], "nodes-list")

    def test_broker_errors_fail_closed_with_no_sensitive_exception(self):
        with patch("pve_deepaudit.privileged_broker.socket.socket",
                   side_effect=OSError("/run/secret-token-file")):
            with self.assertRaisesRegex(OSError, "^Privileged broker unavailable$"):
                broker_capture(Path("/run/pve-deepaudit/broker.sock"), (
                    "pvesh", "get", "/nodes", "--output-format", "json"),
                    "nodes-list", 8, 120000)

    def test_runtime_accepts_explicit_broker_path_not_ai_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "pve-deepaudit" / "audits"
            root.mkdir(parents=True, mode=0o700)
            root.chmod(0o700)
            with (patch("pve_deepaudit.autonomous_runtime.BrokerClient") as client,
                  patch("pve_deepaudit.command.bounded_capture",
                        side_effect=AssertionError("no host call needed"))):
                run_autonomous_audit(root, max_rounds=1,
                                     decide=lambda _: '{"next_action":"pbs"}',
                                     privileged_broker=Path("/run/pve-deepaudit/broker.sock"))
            self.assertTrue(client.called)


class BrokerAdversarialTransportTests(unittest.TestCase):
    def test_strict_json_rejects_duplicate_keys_nan_and_garbage(self):
        from pve_deepaudit.privileged_broker import _json
        for bad in (
            b'{"schema":"x","schema":"x"}',
            b'{"value":NaN}',
            b'{"value":Infinity}',
            b'\xff',
            b'{"unterminated":',
        ):
            with self.subTest(data=bad), self.assertRaises(BrokerDenied):
                _json(bad)

    def test_verified_inventory_cannot_mix_pinned_whitelists(self):
        with self.assertRaises(BrokerDenied):
            _validate_policy(policy(scope_mode="verified-inventory", vmids=["100"]))

    def test_storage_content_explicit_opt_in_and_name_binding(self):
        argv = ("pvesh", "get", "/nodes/pve1/storage/local/content",
                "--content", "backup", "--output-format", "json")
        enabled = policy(allow_storage_content=True)
        self.assertEqual(validate_request(enabled, request(argv, "backup-content-local")),
                         argv)
        with self.assertRaises(BrokerDenied):
            validate_request(enabled, request(argv, "volume-content-images-local"))

    def test_real_unix_socketpair_auth_and_one_request(self):
        if os.getuid() == 0:
            self.skipTest("SO_PEERCRED positive test requires a nonroot runner")
        cfg = policy(client_uid=os.getuid())
        argv = ("pvesh", "get", "/nodes", "--output-format", "json")
        calls = []
        def execute(args, timeout, cap):
            calls.append(args)
            return ('[{"node":"pve1"}]', "SECRET-IN-STDERR", 0, False, False)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a.sendall((json.dumps(request(argv, "nodes-list")) + "\n").encode())
            handle_connection(cfg, b, execute=execute)
            response = json.loads(a.recv(4096).decode())
            self.assertEqual(response["returncode"], 0)
            self.assertEqual(len(calls), 1)
            self.assertNotIn("SECRET-IN-STDERR", json.dumps(response))
        finally:
            a.close()
            b.close()

    def test_peer_mismatch_denied_before_invoking_child(self):
        cfg = policy(client_uid=os.getuid() + 10000)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a.sendall((json.dumps(request(
                ("pvesh", "get", "/nodes", "--output-format", "json"),
                "nodes-list")) + "\n").encode())
            def no_execute(*_):
                raise AssertionError("peer mismatch reached privileged child")
            handle_connection(cfg, b, execute=no_execute)
            response = json.loads(a.recv(4096).decode())
            self.assertEqual(response["returncode"], 126)
            self.assertEqual(response["stdout"], "")
        finally:
            a.close()
            b.close()

    def test_per_minute_rate_budget_is_independent_of_ssh_flock(self):
        from collections import deque
        import time
        cfg = policy(client_uid=os.getuid(), max_requests_per_minute=1)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            a.sendall((json.dumps(request(
                ("pvesh", "get", "/nodes", "--output-format", "json"),
                "nodes-list")) + "\n").encode())
            def no_execute(*_):
                raise AssertionError("rate-limited operation executed")
            handle_connection(cfg, b, execute=no_execute,
                              rate=deque([time.monotonic()]))
            result = json.loads(a.recv(4096).decode())
            self.assertEqual(result["returncode"], 126)
        finally:
            a.close()
            b.close()

    def test_smart_nonzero_status_retained_for_unknown_not_false_ok(self):
        argv = ("smartctl", "-j", "-a", "-n", "standby", "/dev/sda")
        result = handle_request(policy(), request(argv, "smart-sda"),
             execute=lambda *_: ('{"smart_status":{"passed":false}}',
                                  "private error", 8, False, False))
        self.assertEqual(result["returncode"], 8)
        self.assertEqual(result["stderr"], "")
        self.assertIn("passed", result["stdout"])

    def test_no_untrusted_socket_selection_or_symlink_parent(self):
        from pve_deepaudit.privileged_broker import _trusted_socket
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "broker.sock"
            target.touch()
            alias = Path(td) / "alias.sock"
            alias.symlink_to(target)
            for p in (target, alias, Path("../broker.sock")):
                with self.subTest(path=p), self.assertRaises(BrokerDenied):
                    _trusted_socket(p)


if __name__ == "__main__":
    unittest.main()
