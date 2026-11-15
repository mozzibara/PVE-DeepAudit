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

if __name__ == "__main__":
    unittest.main()
