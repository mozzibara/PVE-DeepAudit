"""P0-2 RED tests: bounded guest-local sources and P0-1 privacy parity."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pve_deepaudit import guest_readonly_collector as c
from pve_deepaudit.guest_evidence_import import _summarize
from test_guest_evidence_import_p0_1 import NOW, fixture


def _docker_payloads():
    ident = "sha256:" + "a" * 64
    cid = "b" * 64
    return {
        "/containers/json?all=1": [
            {"Id": cid, "ImageID": ident, "State": "running",
             "Names": ["/private-name"], "Ports": [{"PrivatePort": 1234}],
             "Labels": {"com.docker.compose.project": "demo-project",
                        "com.docker.compose.service": "api",
                        "password": "DO-NOT-PERSIST-SECRET"},
             "Mounts": [{"Type": "volume", "Name": "data-volume",
                         "Source": "/home/private/database"},
                        {"Type": "bind", "Source": "/root/secret"}],
             "NetworkSettings": {"Networks": {"devnet": {"IPAddress": "192.0.2.3"}}}},
            {"Id": "c" * 64, "ImageID": ident, "State": "exited",
             "Labels": {}, "Mounts": [],
             "NetworkSettings": {"Networks": {}}},
        ],
        "/volumes": {"Volumes": [{"Name": "data-volume", "Driver": "local",
                                  "Mountpoint": "/root/hidden",
                                  "Labels": {"secret": "DO-NOT-PERSIST-SECRET"}}]},
        "/networks": [{"Name": "devnet", "Id": "d" * 64, "Driver": "bridge",
                       "IPAM": {"Config": [{"Subnet": "10.0.0.0/16"}]}}],
    }


class P02GuestCollectorTests(unittest.TestCase):
    def test_01_pipx_layout_identifies_only_explicitly_approved_venvs(self):
        with TemporaryDirectory() as td:
            root = Path(td) / "pipx" / "venvs"
            root.mkdir(parents=True)
            child = root / "httpie"
            child.mkdir()
            (child / "pyvenv.cfg").write_text("home=/usr/bin\n")
            with patch.object(c, "_approved_root", return_value=True), \
                 patch.object(c, "_venv_sites", side_effect=lambda p: ["/allowed/site"]
                              if p == child else []), \
                 patch.object(c, "_package_dists", side_effect=lambda paths, label: {
                     "environment": label, "status": "observed", "packages": [],
                     "malformed": 0}) as dists:
                got = c.python_environments([root])
            self.assertEqual(got["pipx_observed"], 1)
            self.assertEqual(got["environments"][1]["environment"], "pipx-01")
            self.assertEqual(dists.call_args_list[-1].args[1], "pipx-01")
            self.assertNotIn(str(root), json.dumps(got))

    def test_02_conda_restricted_manifest_name_version_only(self):
        with TemporaryDirectory() as td:
            root = Path(td) / "envs"
            child = root / "research"
            meta = child / "conda-meta"
            meta.mkdir(parents=True)
            (meta / "lib-a-1.2-0.json").write_text(json.dumps({
                "name": "lib-a", "version": "1.2", "build": "0",
                "url": "https://secret.invalid/PASSWORD", "channel": "PRIVATE-CHANNEL",
                "depends": ["lib-b >=2"]}))
            with patch.object(c, "_approved_root", return_value=True), \
                 patch.object(c, "_package_dists", return_value={
                     "environment": "interpreter-current", "status": "observed",
                     "packages": [], "malformed": 0}):
                got = c.python_environments([root])
            env = next(x for x in got["environments"] if x["environment"] == "conda-01")
            self.assertEqual(env["packages"][0]["name"], "lib-a")
            self.assertEqual(env["packages"][0]["version"], "1.2")
            self.assertEqual(env["packages"][0]["ecosystem"], "conda")
            for secret in ("PASSWORD", "PRIVATE-CHANNEL", str(meta)):
                self.assertNotIn(secret, json.dumps(got))
            self.assertTrue(got["venv_search_limited"])

    def test_03_conda_symlink_escape_and_malformed_manifest_are_partial(self):
        with TemporaryDirectory() as td:
            root = Path(td) / "envs"
            root.mkdir()
            env = root / "work"
            meta = env / "conda-meta"
            meta.mkdir(parents=True)
            (meta / "bad.json").write_text('{"name":"bad","version":"1","token":"SECRET"}')
            (meta / "link.json").symlink_to("/etc/passwd")
            with patch.object(c, "_approved_root", return_value=True), \
                 patch.object(c, "_package_dists", return_value={
                     "environment": "interpreter-current", "status": "observed",
                     "packages": [], "malformed": 0}):
                got = c.python_environments([root])
            envs = [x for x in got["environments"] if x["environment"].startswith("conda-")]
            self.assertEqual(envs[0]["status"], "partial")
            self.assertNotIn("SECRET", json.dumps(got))
            self.assertEqual(len(envs[0]["packages"]), 1)

    def test_04_systemd_service_timer_and_failed_observations(self):
        calls = [
            ("app.service enabled\n", "observed"),
            ("app.service loaded failed failed\n", "observed"),
            ("cleanup.timer enabled\n", "observed"),
            ("cleanup.timer loaded active waiting\n", "observed"),
        ]
        with patch.object(c.Path, "is_file", lambda p: str(p) == "/usr/bin/systemctl"), \
             patch.object(c, "_fixed_run", side_effect=calls) as cmd:
            result = c.systemd_services()
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["failed"], ["app.service"])
        self.assertEqual(result["timers"][0]["unit"], "cleanup.timer")
        self.assertEqual(result["timer_runtime"][0]["active"], "active")
        self.assertEqual(len(cmd.call_args_list), 4)
        self.assertTrue(all("restart" not in str(x) for x in cmd.call_args_list))

    def test_05_timer_timeout_preserves_service_evidence_as_partial(self):
        calls = [
            ("app.service enabled\n", "observed"),
            ("app.service loaded active running\n", "observed"),
            (None, "timeout"), (None, "unavailable"),
        ]
        with patch.object(c.Path, "is_file", return_value=True), \
             patch.object(c, "_fixed_run", side_effect=calls):
            got = c.systemd_services()
        self.assertEqual(got["status"], "partial")
        self.assertEqual(got["timer_files_status"], "timeout")
        self.assertEqual(got["timer_runtime_status"], "unavailable")
        self.assertEqual(got["timers"], [])

    def test_06_docker_only_fixed_get_paths_are_accepted(self):
        for path in ("/containers/abc/json", "/containers/abc/exec", "/secrets",
                     "/images/json?all=0", "http://bad.local/"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                c._docker_get(path)

    def test_07_docker_containers_images_volumes_networks_compose_private(self):
        responses = _docker_payloads()
        with patch.object(c, "docker_images", return_value={
            "status": "observed", "images": [{"image_id": "sha256:" + "a"*64,
                                             "tags": ["example:v1"]}],
            "proxy_required": True}), \
             patch.object(c, "_docker_get", side_effect=lambda path:
                          (responses[path], "observed")) as fetch:
            got = c.docker_inventory(enabled=True)
        self.assertEqual(got["status"], "observed")
        self.assertEqual(len(got["containers"]), 2)
        self.assertEqual(got["containers"][1]["state"], "exited")
        self.assertEqual(got["containers"][0]["volumes"], ["data-volume"])
        self.assertEqual(got["containers"][0]["networks"], ["devnet"])
        self.assertEqual(got["containers"][0]["compose"], {
            "project": "demo-project", "service": "api"})
        self.assertEqual(got["volumes"][0]["name"], "data-volume")
        self.assertEqual(got["networks"][0]["name"], "devnet")
        self.assertEqual(set(p.args[0] for p in fetch.call_args_list),
                         set(responses))
        for secret in ("DO-NOT-PERSIST-SECRET", "/root/hidden",
                       "/home/private/database", "192.0.2.3", "10.0.0.0/16"):
            self.assertNotIn(secret, str(got))

    def test_08_docker_missing_container_get_does_not_claim_empty_scope(self):
        responses = _docker_payloads()
        def stub(path):
            if path == "/containers/json?all=1":
                return None, "timeout"
            return responses[path], "observed"
        with patch.object(c, "docker_images", return_value={
                "status": "observed", "images": [], "proxy_required": True}), \
             patch.object(c, "_docker_get", side_effect=stub):
            got = c.docker_inventory(enabled=True)
        self.assertEqual(got["status"], "partial")
        self.assertEqual(got["sources"]["containers"], "timeout")
        self.assertEqual(got["containers"], [])

    def test_09_docker_malformed_response_rejects_hostile_labels(self):
        data = _docker_payloads()
        data["/containers/json?all=1"][0]["Labels"] = {
            "com.docker.compose.project": "../secret",
            "com.docker.compose.service": "backend"}
        with patch.object(c, "docker_images", return_value={
                "status": "observed", "images": [], "proxy_required": True}), \
             patch.object(c, "_docker_get", side_effect=lambda path: (data[path], "observed")):
            got = c.docker_inventory(enabled=True)
        self.assertNotIn("../secret", str(got))
        self.assertNotIn("project", got["containers"][0]["compose"])

    def test_10_docker_disabled_requires_zero_socket_requests(self):
        with patch.object(c, "_docker_get", side_effect=AssertionError("socket called")), \
             patch.object(c, "docker_images", side_effect=AssertionError("socket called")):
            got = c.docker_inventory(enabled=False)
        self.assertEqual(got["status"], "not-enabled")
        self.assertEqual(got["sources"]["containers"], "not-enabled")

    def test_11_package_apk_hyphen_version_parsing(self):
        with patch.object(c.Path, "is_file", lambda p: str(p) == "/sbin/apk"), \
             patch.object(c, "_fixed_run", return_value=(
                 "busybox-1.36.1-r2\nlib-foo-2.1.0-r0\n", "observed")):
            got = c.os_packages()
        self.assertEqual([(x["name"], x["version"]) for x in got["packages"]],
                         [("busybox", "1.36.1-r2"), ("lib-foo", "2.1.0-r0")])

    def test_12_p01_import_validator_accepts_only_normalized_extended_sections(self):
        raw = fixture()
        raw["python"]["pipx_observed"] = 1
        raw["python"]["conda_observed"] = 1
        raw["python"]["environments"].append({
            "environment": "conda-01", "status": "observed", "malformed": 0,
            "packages": [{"ecosystem": "conda", "environment": "conda-01",
                          "name": "lib-a", "version": "1.2", "dependencies": [],
                          "direct_install": "unknown"}]})
        raw["systemd"].update({
            "timer_files_status": "observed", "timer_runtime_status": "observed",
            "timers": [{"unit": "cleanup.timer", "state": "enabled"}],
            "timer_runtime": [{"unit": "cleanup.timer", "load": "loaded",
                               "active": "active", "sub": "waiting"}],
            "failed": []})
        raw["docker"]["status"] = "observed"
        raw["docker"].update({
            "sources": {"images": "observed", "containers": "observed",
                        "volumes": "observed", "networks": "observed"},
            "containers": [{"id": "a"*64, "image_id": "sha256:" + "b"*64,
                            "state": "exited", "volumes": ["safevolume"],
                            "networks": ["safenet"], "compose": {}}],
            "volumes": [{"name": "safevolume", "driver": "local"}],
            "networks": [{"name": "safenet", "driver": "bridge"}]})
        sources, count = _summarize(raw, now=NOW)
        self.assertEqual(sources, ["observed", "partial", "observed", "observed",
                                   "observed", "observed", "observed", "observed"])
        self.assertEqual(count, 3)

    def test_13_import_validator_rejects_nested_secret_in_new_sections(self):
        raw = fixture()
        raw["docker"].update({"containers": [{
            "id": "a"*64, "state": "running", "password": "SECRET"}]})
        with self.assertRaises(ValueError):
            _summarize(raw, now=NOW)


    def test_14_docker_http_parser_rejects_header_json_and_output_abuse(self):
        import stat
        from itertools import count
        from types import SimpleNamespace

        class FakeSocket:
            def __init__(self, payload):
                self.payload = payload
                self.requests = []
                self.timeouts = []
            def __enter__(self):
                return self
            def __exit__(self, *_unused):
                return None
            def settimeout(self, timeout):
                self.timeouts.append(timeout)
            def connect(self, address):
                self.address = address
            def sendall(self, request):
                self.requests.append(request)
            def recv(self, count):
                raw, self.payload = self.payload[:count], self.payload[count:]
                return raw

        def lstat(path):
            if path == c.IMAGE_SOCKET:
                return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0)
            if path == c.IMAGE_SOCKET.parent:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            raise FileNotFoundError

        bodies = [
            (b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n'
             b'Content-Length: 2\r\n\r\n[]', "unavailable"),
            (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n',
             "unavailable"),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 27\r\n\r\n'
             b'{"Volumes":[],"Volumes":[]}', "unavailable"),
            (b'z' * 2_000_010, "partial:response-cap"),
        ]
        for raw, expected in bodies:
            with self.subTest(expected=expected, length=len(raw)):
                sock = FakeSocket(raw)
                # A cumulative deadline must decrease, not reset on each read.
                ticks = count(100.0, 0.001)
                with patch.object(c.Path, "lstat", lstat), \
                     patch.object(c.socket, "socket", return_value=sock), \
                     patch.object(c.time, "monotonic", side_effect=ticks):
                    value, state = c._docker_get("/volumes")
                self.assertIsNone(value)
                self.assertEqual(state, expected)
                self.assertEqual(len(sock.requests), 1)
                self.assertEqual(sock.requests[0],
                                 b"GET /volumes HTTP/1.1\r\nHost: localhost\r\n"
                                 b"Connection: close\r\n\r\n")
                self.assertGreaterEqual(len(sock.timeouts), 3)
                self.assertTrue(all(0 < t <= 5.0 for t in sock.timeouts))
                self.assertTrue(all(a > b for a, b in zip(sock.timeouts, sock.timeouts[1:])))

    def test_15_docker_proxy_wrong_owner_never_connects(self):
        import stat
        from types import SimpleNamespace
        with patch.object(c.Path, "lstat", lambda p: (
                SimpleNamespace(st_mode=stat.S_IFSOCK | 0o666, st_uid=1000)
                if p == c.IMAGE_SOCKET else
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0))), \
             patch.object(c.socket, "socket", side_effect=AssertionError("must not connect")):
            value, state = c._docker_get("/containers/json?all=1")
        self.assertIsNone(value)
        self.assertEqual(state, "unavailable")

    def test_16_import_preserves_unknown_route_when_other_docker_gets_pass(self):
        raw = fixture()
        raw["docker"].update({"status": "partial",
                              "sources": {"images": "observed",
                                          "containers": "timeout",
                                          "volumes": "observed",
                                          "networks": "unavailable"}})
        states, count = _summarize(raw, now=NOW)
        self.assertEqual(states[3:], ["partial", "observed", "not-collected",
                                      "observed", "not-collected"])
        self.assertEqual(count, 2)

    def test_17_rpm_fixed_query_preserves_version_release_architecture(self):
        with patch.object(c.Path, "is_file", lambda p: str(p) == "/usr/bin/rpm"), \
             patch.object(c, "_binary", return_value="/usr/bin/rpm"), \
             patch.object(c, "_fixed_run", return_value=(
                 "openssl-libs\t3.0.2-12.el9\tx86_64\n"
                 "bad/../../token\t1.2\tx86_64\n", "observed")):
            got = c.os_packages()
        self.assertEqual(got["manager"], "rpm")
        self.assertEqual(got["status"], "partial")
        self.assertEqual(len(got["packages"]), 1)
        self.assertEqual(got["packages"][0]["version"], "3.0.2-12.el9")
        self.assertEqual(got["packages"][0]["architecture"], "x86_64")
        self.assertEqual(got["packages"][0]["direct_install"], "unknown")

    def test_18_docker_endpoint_partial_scope_is_not_empty_success(self):
        data = {"sources": {"images": "observed", "containers": "timeout",
                            "volumes": "observed", "networks": "observed"},
                "status": "partial"}
        raw = fixture()
        raw["docker"].update(data)
        checks, _count = _summarize(raw, now=NOW)
        self.assertEqual(checks[-3], "not-collected")
        self.assertNotEqual(checks[3], "observed")

if __name__ == "__main__":
    unittest.main()
