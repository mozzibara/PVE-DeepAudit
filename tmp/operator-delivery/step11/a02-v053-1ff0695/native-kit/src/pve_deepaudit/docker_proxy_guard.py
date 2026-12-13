"""Independent fixed-path Docker GET-only request and response policy (P0-5).

This module owns NO socket listener, Docker daemon/root socket, root privilege,
installation, command execution, or signing authority. It is a source/test-only
policy+one-request handler for a future independently operator-provisioned
read-only transport. The real daemon-facing connector/OS sandbox is NOT here.

A malicious Docker response must be reduced to the fields the existing
guest_readonly_collector already understands BEFORE it can reach the client.
"""
from __future__ import annotations

import json
import re
import socket
import struct
from typing import Any, Callable

ALLOWED_PATHS = frozenset({
    "/images/json?all=1", "/containers/json?all=1", "/volumes", "/networks",
})
REQUEST_LIMIT = 256
RESPONSE_LIMIT = 2_000_000
MAX_ROWS = 1000
MAX_MOUNTS = 64
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,199}\Z")
IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@+-]{0,199}\Z")
HASH = re.compile(r"sha256:[a-f0-9]{64}\Z")
CONTAINER = re.compile(r"[a-f0-9]{64}\Z")
STATES = frozenset({
    "created", "restarting", "running", "removing", "paused", "exited", "dead",
})


class ProxyDenied(ValueError):
    """The untrusted Docker request or response cannot be safely handled."""


def authorize_docker_request(raw: bytes) -> str:
    """One canonical HTTP/1.1 GET; no path decoding or parser ambiguity."""
    if type(raw) is not bytes or not 1 <= len(raw) <= REQUEST_LIMIT:
        raise ProxyDenied("Docker proxy request size rejected")
    for path in ALLOWED_PATHS:
        expected = ("GET " + path + " HTTP/1.1\r\nHost: localhost\r\n"
                    "Connection: close\r\n\r\n").encode("ascii")
        if raw == expected:
            return path
    raise ProxyDenied("Docker proxy method/path/headers/body rejected")


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for field, value in items:
        if field in result:
            raise ProxyDenied("Duplicate Docker response JSON key")
        result[field] = value
    return result


def _literal(value: Any, pattern: re.Pattern[str]) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        raise ProxyDenied("Untrusted Docker metadata field")
    return value


def _list(value: Any) -> list[dict[str, Any]]:
    if type(value) is not list or len(value) > MAX_ROWS:
        raise ProxyDenied("Unbounded or invalid Docker inventory response")
    if any(type(x) is not dict for x in value):
        raise ProxyDenied("Malformed Docker inventory entry")
    return value


def minimize_docker_response(path: str, response: bytes) -> bytes:
    """Project Docker daemon metadata to an exact guest-client-compatible API.

    Reject incomplete/malformed data rather than silently dropping rows and
    claiming an empty successfully observed inventory. No env, command, bind
    source, IP/MAC, port, arbitrary label, volume mountpoint or secrets pass.
    """
    if path not in ALLOWED_PATHS or type(path) is not str:
        raise ProxyDenied("Unregistered Docker response endpoint")
    if type(response) is not bytes or not 1 <= len(response) <= RESPONSE_LIMIT:
        raise ProxyDenied("Unbounded Docker response")
    try:
        source = json.loads(
            response.decode("utf-8"), object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(
                ProxyDenied("Nonfinite Docker JSON")))
        if path == "/images/json?all=1":
            out = []
            for item in _list(source):
                tags = item.get("RepoTags")
                if type(tags) not in (list, type(None)):
                    raise ProxyDenied("Malformed image repo tags")
                tags = tags or []
                if len(tags) > 20:
                    raise ProxyDenied("Unbounded image tags")
                out.append({
                    "Id": _literal(item.get("Id"), HASH),
                    "RepoTags": [_literal(v, IMAGE) for v in tags],
                })
        elif path == "/containers/json?all=1":
            out = []
            for item in _list(source):
                mounts = item.get("Mounts")
                net = item.get("NetworkSettings")
                labels = item.get("Labels")
                state = item.get("State")
                if (type(mounts) is not list or len(mounts) > MAX_MOUNTS or
                        type(net) is not dict or
                        type(net.get("Networks")) is not dict or
                        len(net["Networks"]) > MAX_MOUNTS or
                        type(labels) not in (dict, type(None)) or
                        type(state) is not str):
                    raise ProxyDenied("Incomplete container metadata")
                volumes = []
                for mount in mounts:
                    if type(mount) is not dict or type(mount.get("Type")) is not str:
                        raise ProxyDenied("Malformed Docker mount metadata")
                    if mount["Type"] == "volume":
                        volumes.append({
                            "Type": "volume",
                            "Name": _literal(mount.get("Name"), NAME),
                        })
                networks = {
                    _literal(name, NAME): {}
                    for name in net["Networks"]
                }
                compose = {}
                for field in ("com.docker.compose.project", "com.docker.compose.service"):
                    value = (labels or {}).get(field)
                    if value is not None:
                        compose[field] = _literal(value, NAME)
                out.append({
                    "Id": _literal(item.get("Id"), CONTAINER),
                    "ImageID": _literal(item.get("ImageID"), HASH),
                    "State": state if state in STATES else "unknown",
                    "Mounts": volumes,
                    "NetworkSettings": {"Networks": networks},
                    "Labels": compose,
                })
        elif path == "/volumes":
            if type(source) is not dict or type(source.get("Volumes")) is not list:
                raise ProxyDenied("Docker volume list unobserved or incomplete")
            out = {"Volumes": [
                {"Name": _literal(v.get("Name"), NAME),
                 "Driver": _literal(v.get("Driver"), NAME)}
                for v in _list(source["Volumes"])
            ]}
        else:
            out = [
                {"Name": _literal(v.get("Name"), NAME),
                 "Driver": _literal(v.get("Driver"), NAME)}
                for v in _list(source)
            ]
        encoded = json.dumps(out, separators=(",", ":"), ensure_ascii=True,
                             allow_nan=False).encode("ascii")
        if len(encoded) > RESPONSE_LIMIT:
            raise ProxyDenied("Projected Docker response exceeds bound")
        return encoded
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError) as exc:
        raise ProxyDenied("Docker response not safely projectable") from None


def _http(status: str, body: bytes = b"") -> bytes:
    return (("HTTP/1.1 " + status + "\r\nContent-Length: " +
             str(len(body)) + "\r\nConnection: close\r\n\r\n").encode("ascii") + body)


def serve_one(conn: socket.socket, query: Callable[[str], bytes], *,
              authorized_uid: int) -> None:
    """A one-request local handler: peer auth, strict GET, bounded projection.

    query is an operator-owned, separately trusted *read-only* upstream adapter.
    This module cannot and does not open /var/run/docker.sock, create a
    root-owned listener, grant daemon access or bootstrap an OS sandbox.
    """
    request_allowed = False
    try:
        if (type(authorized_uid) is not int or authorized_uid <= 0 or
                conn.family != socket.AF_UNIX or
                not hasattr(socket, "SO_PEERCRED")):
            raise ProxyDenied("Untrusted local Docker client policy")
        raw_peer = conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw_peer)
        if uid != authorized_uid or uid == 0:
            raise ProxyDenied("Untrusted Docker proxy local peer")
        conn.settimeout(3.0)
        raw = bytearray()
        while len(raw) <= REQUEST_LIMIT and b"\r\n\r\n" not in raw:
            chunk = conn.recv(REQUEST_LIMIT + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        path = authorize_docker_request(bytes(raw))
        request_allowed = True
        output = query(path)
        projected = minimize_docker_response(path, output)
        reply = _http("200 OK", projected)
    except (ProxyDenied, OSError, ValueError, TypeError, RuntimeError,
            TimeoutError, struct.error):
        reply = _http("503 Service Unavailable" if request_allowed else "403 Forbidden")
    try:
        conn.sendall(reply)
    except (OSError, TimeoutError):
        pass
