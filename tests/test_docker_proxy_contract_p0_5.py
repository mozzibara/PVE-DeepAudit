"""P0-5 RED/GREEN: independent guest Docker proxy request/response boundary.

All requests and Docker daemon results here are synthetic; no Docker socket,
host-root daemon, PVE or miniPC connection is opened.
"""
from __future__ import annotations

import json
import os
import socket
import unittest

from pve_deepaudit.docker_proxy_guard import (
    ProxyDenied, ALLOWED_PATHS, authorize_docker_request,
    minimize_docker_response, serve_one,
)
from pve_deepaudit.guest_readonly_collector import (
    _DOCKER_GET_PATHS, _docker_list,
)

IMAGE_ID = "sha256:" + "a" * 64
CONTAINER_ID = "b" * 64


def get(path: str) -> bytes:
    return ("GET " + path + " HTTP/1.1\r\nHost: localhost\r\n"
            "Connection: close\r\n\r\n").encode("ascii")


def daemon_fixture(path: str) -> bytes:
    if path == "/images/json?all=1":
        body = [{
            "Id": IMAGE_ID, "RepoTags": ["private-registry/test:1"],
            "Labels": {"secret": "PASSWORD-EXPOSED"},
            "Size": 123, "Created": 1234,
        }]
    elif path == "/containers/json?all=1":
        body = [{
            "Id": CONTAINER_ID, "ImageID": IMAGE_ID, "State": "running",
            "Mounts": [
                {"Type": "volume", "Name": "db-data",
                 "Source": "/home/operator/private", "Destination": "/var/lib/db"},
                {"Type": "bind", "Source": "/etc/secret", "Destination": "/tmp/private"},
            ],
            "NetworkSettings": {"Networks": {
                "internal": {"IPAddress": "198.51.100.44", "MacAddress": "SECRET-MAC"},
            }},
            "Labels": {
                "com.docker.compose.project": "app", "com.docker.compose.service": "db",
                "private.login": "PASSWORD-EXPOSED",
            },
            "Env": ["TOKEN=PASSWORD-EXPOSED"], "Command": "/bin/sh",
            "Ports": [{"PublicPort": 8006}], "Names": ["/operator-db"],
        }]
    elif path == "/volumes":
        body = {"Volumes": [{
            "Name": "db-data", "Driver": "local",
            "Mountpoint": "/var/lib/docker/volumes/secret",
            "Options": {"password": "PASSWORD-EXPOSED"},
        }], "Warnings": ["OPERATOR-SECRET"]}
    elif path == "/networks":
        body = [{"Name": "internal", "Driver": "bridge",
                 "Id": "private-net", "IPAM": {"Config": [{"Subnet": "10.0.0.0/8"}]}}]
    else:
        raise AssertionError("unexpected unregistered upstream path")
    return json.dumps(body).encode("utf-8")


class DockerProxySourceContractTests(unittest.TestCase):
    def test_01_exact_four_gets_shared_with_guest_collector(self):
        self.assertEqual(ALLOWED_PATHS, _DOCKER_GET_PATHS)
        for path in ALLOWED_PATHS:
            with self.subTest(path=path):
                self.assertEqual(authorize_docker_request(get(path)), path)

    def test_02_mutation_exec_inspect_query_smuggling_and_pipelining_denied(self):
        rejected = [
            b"POST /containers/json?all=1 HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: close\r\n\r\n",
            b"DELETE /volumes HTTP/1.1\r\nHost: localhost\r\n"
            b"Connection: close\r\n\r\n",
            get("/containers/" + CONTAINER_ID + "/json"),
            get("/containers/" + CONTAINER_ID + "/exec"),
            get("/images/json?all=0"), get("/images/json?all=1&filters={}"),
            get("/volumes/../containers/json?all=1"), get("/secrets"),
            get("http://evil.invalid/images/json?all=1"),
            get("/images/json%3Fall=1"), get("/networks?"),
            get("/networks") + get("/volumes"),
            get("/images/json?all=1") + b"POST /containers/create",
            get("/volumes").replace(b"Host: localhost", b"Host: attacker"),
            get("/volumes").replace(
                b"Host: localhost", b"Host: localhost\r\nHost: localhost"),
            get("/volumes").replace(
                b"Connection: close", b"Connection: close\r\nContent-Length: 0"),
            get("/volumes").replace(
                b"Connection: close", b"Connection: close\r\nTransfer-Encoding: chunked"),
            get("/volumes").replace(b"HTTP/1.1", b"HTTP/1.0"),
            get("/volumes").replace(b"\r\n", b"\n"),
            b"GET /volumes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n",
            b"",
            b"A" * 2048,
        ]
        for value in rejected:
            with self.subTest(value=value[:60]), self.assertRaises(ProxyDenied):
                authorize_docker_request(value)

    def test_03_upstream_projection_discards_secrets_and_remains_collector_compatible(self):
        for path in ALLOWED_PATHS:
            with self.subTest(path=path):
                transformed = minimize_docker_response(path, daemon_fixture(path))
                text = transformed.decode("utf-8")
                for forbidden in ("PASSWORD-EXPOSED", "/home/operator/private",
                                  "/etc/secret", "SECRET-MAC", "198.51.100.44",
                                  "OPERATOR-SECRET", "Mountpoint", "PublicPort",
                                  "10.0.0.0/8"):
                    self.assertNotIn(forbidden, text)
                body = json.loads(transformed)
                if path == "/containers/json?all=1":
                    rows, bad = _docker_list(body, "containers")
                    self.assertEqual(bad, 0)
                    self.assertEqual(rows[0]["volumes"], ["db-data"])
                    self.assertEqual(rows[0]["networks"], ["internal"])
                    self.assertEqual(rows[0]["compose"], {"project": "app", "service": "db"})
                    self.assertEqual(body[0]["Labels"], {
                        "com.docker.compose.project": "app",
                        "com.docker.compose.service": "db"})
                    self.assertEqual(set(body[0]), {
                        "Id", "ImageID", "State", "Mounts",
                        "NetworkSettings", "Labels"})
                if path == "/volumes":
                    rows, bad = _docker_list(body, "volumes")
                    self.assertEqual((len(rows), bad), (1, 0))
                if path == "/networks":
                    rows, bad = _docker_list(body, "networks")
                    self.assertEqual((len(rows), bad), (1, 0))
                if path == "/images/json?all=1":
                    self.assertEqual(body, [{"Id": IMAGE_ID,
                                             "RepoTags": ["private-registry/test:1"]}])

    def test_04_bad_or_truncated_daemon_responses_never_return_empty_success(self):
        rejected = [
            b'{"Volumes":[],"Volumes":[]}', b"{}",
            b"[]", b'{"Volumes":null}', b'{"Volumes":[{"Name":"bad"}]}',
            b'{"Volumes":[{"Name":"bad","Driver":"local", "Name":"changed"}]}',
            b'{"Volumes":[],"secret": NaN}', b'not-json',
            b" " * 2_000_001, b'{"Volumes":[]}' + b"\x00",
            json.dumps({"Volumes": [{"Name": "/root/private", "Driver": "local"}]}).encode(),
            json.dumps({"Volumes": [{"Name": "x", "Driver": "local"}] * 1001}).encode(),
        ]
        for response in rejected:
            with self.subTest(length=len(response), first=response[:16]):
                with self.assertRaises(ProxyDenied):
                    minimize_docker_response("/volumes", response)
        with self.assertRaises(ProxyDenied):
            minimize_docker_response("/containers/json?all=1", b"[]{}")
        with self.assertRaises(ProxyDenied):
            minimize_docker_response("/unknown", b"[]")

    def test_05_malformed_partial_container_data_fails_closed(self):
        good = json.loads(daemon_fixture("/containers/json?all=1"))
        for field, value in (
            ("ImageID", "latest"), ("Id", 42), ("Mounts", "oops"),
            ("NetworkSettings", None), ("Labels", []), ("State", {"run": True}),
        ):
            row = dict(good[0])
            row[field] = value
            with self.subTest(field=field), self.assertRaises(ProxyDenied):
                minimize_docker_response("/containers/json?all=1",
                                         json.dumps([row]).encode())

    def test_06_wrong_unix_peer_denied_before_upstream(self):
        server, client = socket.socketpair()
        with server, client:
            client.sendall(get("/volumes"))
            called = []
            serve_one(server, lambda path: called.append(path) or b"[]",
                      authorized_uid=os.geteuid() + 1)
            self.assertEqual(called, [])
            response = client.recv(512)
            self.assertTrue(response.startswith(b"HTTP/1.1 403 "))
            self.assertNotIn(b"secret", response.lower())

    @unittest.skipIf(os.geteuid() == 0 or not hasattr(socket, "SO_PEERCRED"),
                     "UNIX nonroot peer credential required")
    def test_07_unix_peer_get_one_minimized_http200_and_no_raw_data(self):
        server, client = socket.socketpair()
        with server, client:
            client.sendall(get("/containers/json?all=1"))
            calls = []
            def upstream(path):
                calls.append(path)
                return daemon_fixture(path)
            serve_one(server, upstream, authorized_uid=os.geteuid())
            response = client.recv(4096)
            self.assertEqual(calls, ["/containers/json?all=1"])
            head, sep, body = response.partition(b"\r\n\r\n")
            self.assertEqual(sep, b"\r\n\r\n")
            self.assertTrue(head.startswith(b"HTTP/1.1 200 OK\r\n"))
            self.assertIn(b"Connection: close", head)
            self.assertIn(b"Content-Length: " + str(len(body)).encode(), head)
            self.assertNotIn(b"PASSWORD-EXPOSED", response)
            rows, bad = _docker_list(json.loads(body), "containers")
            self.assertEqual((len(rows), bad), (1, 0))

    @unittest.skipIf(os.geteuid() == 0 or not hasattr(socket, "SO_PEERCRED"),
                     "UNIX nonroot peer credential required")
    def test_08_mutation_and_daemon_error_never_touch_upstream_or_leak(self):
        server, client = socket.socketpair()
        with server, client:
            client.sendall(get("/containers/abc/exec"))
            calls = []
            serve_one(server, lambda path: calls.append(path) or daemon_fixture(path),
                      authorized_uid=os.geteuid())
            self.assertEqual(calls, [])
            self.assertTrue(client.recv(512).startswith(b"HTTP/1.1 403 "))
        server, client = socket.socketpair()
        with server, client:
            client.sendall(get("/volumes"))
            def reject(path):
                raise RuntimeError("/private/docker-token")
            serve_one(server, reject, authorized_uid=os.geteuid())
            answer = client.recv(512)
            self.assertTrue(answer.startswith(b"HTTP/1.1 503 "))
            self.assertNotIn(b"/private/docker-token", answer)

    def test_09_operator_callback_is_only_upstream_caller_not_docker_root_socket(self):
        # No root, Docker client SDK, /var/run/docker.sock or subprocess in
        # the guard. A separate operator-owned transport would be needed.
        import ast
        from pathlib import Path
        import pve_deepaudit.docker_proxy_guard as module
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        imported = {n.module for n in tree.body if isinstance(n, ast.ImportFrom)}
        self.assertNotIn("subprocess", imported)
        self.assertNotIn("docker", imported)
        from ops.worker import autodeploy as gate
        classification = gate.classify_changes([{"path": "src/pve_deepaudit/docker_proxy_guard.py", "status": "A"}])
        self.assertEqual(classification["level"], "L3")
        self.assertFalse(classification["automatic"])
        self.assertFalse(any(isinstance(n, ast.Call) and
                             isinstance(n.func, ast.Attribute) and
                             n.func.attr in {"Popen", "system", "exec", "connect"}
                             for n in ast.walk(tree)))


    def test_10_proxy_minimized_docker_passes_signed_guest_into_private_docs(self):
        """P0-6 synthetic: guarded Docker->guest->source receipt->technical MD/JSON."""
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.command import SafeRunner
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.guest_readonly_collector import docker_inventory
        from pve_deepaudit.guest_evidence_import import seal_guest_inventory
        from pve_deepaudit.predeploy_integration import assemble_signed_reports
        from pve_deepaudit.technical_reports import write_technical_bundle
        from pve_deepaudit.reports import write_reports
        from pve_deepaudit.verify import verify_run
        from pve_deepaudit.ai_audit_tools import export_safe_bundle
        from test_guest_evidence_import_p0_1 import fixture, NOW
        from test_predeploy_p0_5_6 import host_document, KEY_Q, NONCE_Q

        sanitized = {p: json.loads(minimize_docker_response(p, daemon_fixture(p)))
                     for p in ALLOWED_PATHS}
        with patch("pve_deepaudit.guest_readonly_collector._docker_get",
                   side_effect=lambda p: (sanitized[p], "observed")) as getter:
            inventory = docker_inventory(enabled=True)
        self.assertEqual(getter.call_count, 4)
        self.assertEqual(inventory["status"], "observed")
        guest = fixture()
        guest["docker"] = inventory
        envelope = seal_guest_inventory(guest, kind="qemu", vmid="101",
                                         key=KEY_Q, nonce=NONCE_Q)

        with TemporaryDirectory() as td:
            store = EvidenceStore(Path(td))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            collector.guests = host["summary"]["guests"]
            bundle, receipt = assemble_signed_reports(
                collector, host, [envelope],
                {("qemu", "101"): KEY_Q}, {("qemu", "101"): NONCE_Q}, now=NOW)
            guest_doc = bundle["guests"]["qemu:101"]
            self.assertEqual(guest_doc["coverage"]["docker_routes"],
                             dict.fromkeys(("images", "containers", "volumes",
                                            "networks"), "observed"))
            self.assertEqual(guest_doc["services"]["docker:app/db"]["volumes"],
                             ["db-data"])
            self.assertEqual(guest_doc["services"]["docker:app/db"]["networks"],
                             ["internal"])
            self.assertEqual(guest_doc["services"]["docker:app/db"]["backup_restored"],
                             "UNKNOWN")
            self.assertEqual(guest_doc["services"]["docker:app/db"]["package_usage"],
                             "unknown")
            self.assertEqual(guest_doc["relations"]["backup"]["status"], "unknown")
            for key in ("qemu:103", "lxc:104", "lxc:102"):
                self.assertEqual(bundle["guests"][key]["evaluation"], "UNKNOWN")
            private = store.path / "technical"
            private.mkdir(mode=0o700)
            write_technical_bundle(private, bundle)
            write_reports(store.path, host, secret=collector.runner._volume_join_key,
                          trusted_manifest=store.manifest())
            self.assertTrue(verify_run(store.path)["ok"])
            export = Path(td) / "safe"
            export.mkdir(mode=0o700)
            safe = export_safe_bundle(store.path, export).read_text()
            self.assertIn("docker:app/db",
                          (private / "guests" / "qemu-101.md").read_text())
            for forbidden in ("docker:app/db", "private-registry",
                              "db-data", "internal", "/home/operator/private",
                              "PASSWORD-EXPOSED", "app.service", "test-pve"):
                self.assertNotIn(forbidden, safe)
                self.assertNotIn(forbidden, json.dumps(bundle["external_summary"]))
            self.assertTrue(all(x["vmid"].startswith("id-hmac:")
                                for x in receipt["items"]))

    def test_11_denied_container_route_stays_unknown_not_zero_services(self):
        """A blocked Docker GET must not imply zero containers or no risk."""
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.command import SafeRunner
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.guest_readonly_collector import docker_inventory
        from pve_deepaudit.guest_evidence_import import seal_guest_inventory
        from pve_deepaudit.predeploy_integration import assemble_signed_reports
        from test_guest_evidence_import_p0_1 import fixture, NOW
        from test_predeploy_p0_5_6 import host_document, KEY_Q, NONCE_Q

        sanitized = {p: json.loads(minimize_docker_response(p, daemon_fixture(p)))
                     for p in ALLOWED_PATHS}
        def _get(path):
            if path == "/containers/json?all=1":
                return None, "unavailable"
            return sanitized[path], "observed"
        with patch("pve_deepaudit.guest_readonly_collector._docker_get",
                   side_effect=_get):
            inventory = docker_inventory(enabled=True)
        self.assertEqual(inventory["status"], "partial")
        guest = fixture()
        guest["docker"] = inventory
        envelope = seal_guest_inventory(guest, kind="qemu", vmid="101",
                                         key=KEY_Q, nonce=NONCE_Q)
        with TemporaryDirectory() as td:
            store = EvidenceStore(Path(td))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            collector.guests = host["summary"]["guests"]
            bundle, receipt = assemble_signed_reports(
                collector, host, [envelope],
                {("qemu", "101"): KEY_Q}, {("qemu", "101"): NONCE_Q}, now=NOW)
            doc = bundle["guests"]["qemu:101"]
            self.assertIsNone(doc["docker"]["containers"])
            self.assertEqual(doc["coverage"]["docker_routes"]["containers"],
                             "not-collected")
            self.assertNotIn("docker:app/db", doc["services"])
            self.assertEqual(doc["evaluation"], "UNKNOWN")
            self.assertEqual(receipt["items"][-2]["status"], "partial")

if __name__ == "__main__":
    unittest.main()
