"""Root-owned, single-client local read-only collection broker (v0.5.39).

Unprivileged SSH/Work never supplies arbitrary shell commands or destinations.
The broker REVALIDATES a second independent allowlist, operator-pinned scopes
and SO_PEERCRED. Raw stdout exists only in local process/socket memory; the
calling SafeRunner still enforces evidence binding and pre-persistence projection.

Operational boundary: this module must be installed in a root-owned immutable
release, NOT imported from an SSH-user writable Git checkout or virtualenv.
"""
from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import syslog
import time
from typing import Any, Callable

from .command import OUTPUT_LIMIT, STATIC, allowed, bounded_capture
from .evidence_routes import projection_route
from .safeio import read_regular_bounded

SCHEMA = "pve-deepaudit-privileged-broker-policy-v1"
REQUEST_SCHEMA = "pve-deepaudit-broker-request-v1"
RESPONSE_SCHEMA = "pve-deepaudit-broker-response-v1"
SOCKET_PATH = "/run/pve-deepaudit/broker.sock"
MAX_REQUEST = 4096
MAX_RESPONSE = OUTPUT_LIMIT * 2
MAX_CAPTURE_SECONDS = 12
PRIVILEGED_FAMILIES = frozenset({
    "pvesh", "smartctl", "nvme", "mdadm", "udevadm", "nft", "lsblk",
})
BINARIES = {
    "pvesh": "/usr/bin/pvesh",
    "smartctl": "/usr/sbin/smartctl",
    "nvme": "/usr/sbin/nvme",
    "mdadm": "/usr/sbin/mdadm",
    "udevadm": "/usr/bin/udevadm",
    "nft": "/usr/sbin/nft",
    "lsblk": "/usr/bin/lsblk",
}
POLICY_FIELDS = frozenset({
    "schema", "socket_path", "client_uid", "client_gid", "node",
    "scope_mode", "vmids", "storages", "devices", "enabled_families",
    "allow_qga", "allow_storage_content", "max_capture_seconds",
    "max_requests_per_minute",
})
NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
VMID = re.compile(r"[1-9][0-9]{1,9}\Z")
DEVICE = re.compile(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+|md[0-9]+)\Z")
STORAGE = NODE


class BrokerDenied(ValueError):
    """No permitted identity, executable, selector or complete schema."""


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise BrokerDenied("Duplicate broker JSON key")
        result[key] = value
    return result


def _json(data: bytes) -> Any:
    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(BrokerDenied("Nonfinite JSON")),
        )
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise BrokerDenied("Invalid broker JSON") from None


def _validate_policy(raw: Any) -> dict[str, Any]:
    if (type(raw) is not dict or set(raw) != POLICY_FIELDS or
            raw.get("schema") != SCHEMA or raw.get("socket_path") != SOCKET_PATH):
        raise BrokerDenied("Broker policy schema or pinned socket invalid")
    if (type(raw["client_uid"]) is not int or raw["client_uid"] <= 0 or
            type(raw["client_gid"]) is not int or raw["client_gid"] <= 0):
        raise BrokerDenied("Only one explicit non-root client account is permitted")
    if type(raw["node"]) is not str or not NODE.fullmatch(raw["node"]):
        raise BrokerDenied("Invalid pinned Proxmox node")
    if raw["scope_mode"] not in ("pinned", "verified-inventory"):
        raise BrokerDenied("Unknown resource scope authorization")
    for key, pattern, limit in (
        ("vmids", VMID, 128), ("storages", STORAGE, 128),
        ("devices", DEVICE, 128),
    ):
        values = raw[key]
        if (type(values) is not list or len(values) > limit or
                any(type(v) is not str or not pattern.fullmatch(v) for v in values)
                or len(values) != len(set(values))):
            raise BrokerDenied("Broker resource scopes must be exact unique identifiers")
    if raw["scope_mode"] == "verified-inventory" and any(raw[k] for k in ("vmids", "storages", "devices")):
        raise BrokerDenied("Verified discovery and pinned selector lists must not be mixed")
    families = raw["enabled_families"]
    if (type(families) is not list or not families or
            len(families) != len(set(families)) or
            any(type(f) is not str or f not in PRIVILEGED_FAMILIES for f in families)):
        raise BrokerDenied("Unrecognized privileged command family")
    if (type(raw["allow_qga"]) is not bool or
            type(raw["allow_storage_content"]) is not bool):
        raise BrokerDenied("Explicit side-effect risk flags required")
    for key, minimum, maximum in (
        ("max_capture_seconds", 1, MAX_CAPTURE_SECONDS),
        ("max_requests_per_minute", 1, 120),
    ):
        val = raw[key]
        if type(val) is not int or not minimum <= val <= maximum:
            raise BrokerDenied("Invalid privileged command resource budget")
    return raw


def load_broker_policy(file: Path) -> dict[str, Any]:
    """Trust only root-owned regular policy (0400/0600) and root-owned parents."""
    path = Path(file)
    if not path.is_absolute():
        raise BrokerDenied("Broker policy must be absolute")
    for parent in (path, *path.parents):
        if parent.is_symlink():
            raise BrokerDenied("Symlink in privileged policy path")
    try:
        meta = path.stat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                or stat.S_IMODE(meta.st_mode) not in (0o400, 0o600)):
            raise BrokerDenied("Privileged policy must be root-only")
        for parent in path.parents:
            info = parent.stat()
            if (info.st_uid != 0 or
                    stat.S_IMODE(info.st_mode) & 0o022):
                raise BrokerDenied("Privileged policy parent is writable")
        data = read_regular_bounded(path, 8192)
    except (OSError, ValueError):
        raise BrokerDenied("Broker policy inaccessible or untrusted") from None
    return _validate_policy(_json(data))


def enforce_peer(policy: dict[str, Any], uid: int) -> bool:
    if type(uid) is not int or uid != policy["client_uid"] or uid == 0:
        raise BrokerDenied("Untrusted local broker peer")
    return True


def _scoped(policy: dict[str, Any], family: str, value: str,
            discover: Callable[[str], Any] | None) -> bool:
    if policy["scope_mode"] == "pinned":
        keys = {"guests": "vmids", "storages": "storages", "devices": "devices"}
        return value in policy[keys[family]]
    if discover is None:
        return False
    # The discovery callback is server-owned, never supplied over the socket.
    try:
        observed = discover(family)
    except (ValueError, OSError, RuntimeError, TypeError):
        return False
    if family == "guests":
        # value = 'qemu/100' or 'lxc/100': verify BOTH type and ID.
        if not isinstance(observed, dict):
            return False
        kind, sep, vmid = value.partition("/")
        return bool(sep and kind in {"qemu", "lxc"} and
                    isinstance(observed.get(kind), set) and
                    vmid in observed[kind])
    return isinstance(observed, set) and value in observed


def _allow_pve_path(policy: dict[str, Any], args: tuple[str, ...],
                    discover: Callable[[str], Any] | None) -> bool:
    if len(args) < 4 or args[:2] != ("pvesh", "get"):
        return False
    path = args[2]
    if path in {"/nodes", "/cluster/backup", "/cluster/backup-info/not-backed-up",
                "/cluster/status"}:
        return args[3:] == ("--output-format", "json")
    if path == "/cluster/resources":
        return args[3:] == ("--type", "vm", "--output-format", "json")
    node = re.fullmatch(r"/nodes/([^/]+)(?:/(.*))?", path)
    if not node or node.group(1) != policy["node"]:
        return False
    tail = node.group(2)
    if tail in ("status", "network", "storage"):
        return args[3:] == ("--output-format", "json")
    vm = re.fullmatch(r"(qemu|lxc)/([1-9][0-9]{1,9})/(.+)", tail or "")
    if vm:
        kind, vmid, suffix = vm.groups()
        if not _scoped(policy, "guests",
                       vmid if policy["scope_mode"] == "pinned" else kind + "/" + vmid,
                       discover):
            return False
        if suffix in ("config", "pending", "status/current", "snapshot"):
            return args[3:] == ("--output-format", "json")
        if kind == "lxc" and suffix == "interfaces":
            return args[3:] == ("--output-format", "json")
        if (kind == "qemu" and policy["allow_qga"] and
                suffix in ("agent/get-osinfo", "agent/get-fsinfo")):
            return args[3:] == ("--output-format", "json")
        return False
    storage = re.fullmatch(r"storage/([A-Za-z0-9][A-Za-z0-9_.-]{0,100})"
                           r"/(status|content)", tail or "")
    if storage:
        ident, section = storage.groups()
        if not _scoped(policy, "storages", ident, discover):
            return False
        if section == "status":
            return args[3:] == ("--output-format", "json")
        return (policy["allow_storage_content"] and args[3:] in {
            ("--content", "backup", "--output-format", "json"),
            ("--content", "images", "--output-format", "json"),
            ("--content", "rootdir", "--output-format", "json"),
        })
    return False


def validate_request(policy: dict[str, Any], request: Any, *,
                     discover: Callable[[str], Any] | None = None
                     ) -> tuple[str, ...]:
    """Independent full validation; SafeRunner's outer gate is NOT trusted."""
    if (type(request) is not dict or set(request) !=
            {"schema", "argv", "name", "timeout"} or
            request.get("schema") != REQUEST_SCHEMA):
        raise BrokerDenied("Privileged request schema denied")
    args = request["argv"]
    name = request["name"]
    timeout = request["timeout"]
    if (type(args) is not list or not 1 <= len(args) <= 12 or
            any(type(arg) is not str or not arg or len(arg) > 256 for arg in args) or
            sum(len(arg) for arg in args) > 1024 or
            type(name) is not str or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) or
            type(timeout) is not int or not 1 <= timeout <=
            policy["max_capture_seconds"]):
        raise BrokerDenied("Unbounded or invalid privileged arguments")
    argv = tuple(args)
    if (argv[0] not in policy["enabled_families"] or not
            allowed(argv, guest_enabled=False) or
            argv[0] not in PRIVILEGED_FAMILIES):
        raise BrokerDenied("Privileged command is not independently read-only")
    try:
        route = projection_route(argv, name)
    except (ValueError, KeyError, TypeError):
        raise BrokerDenied("Missing privacy-bound evidence route") from None
    if not route:
        raise BrokerDenied("Untrusted evidence projector")
    if argv[0] == "pvesh":
        if not _allow_pve_path(policy, argv, discover):
            raise BrokerDenied("Proxmox endpoint or resource not in broker scope")
        # Source-specific binding is checked AGAIN in SafeRunner before this
        # invocation. Here the evidence route must at least be registered.
        from .command import _bound_pve_probe_name
        storage_status = re.fullmatch(r"/nodes/[^/]+/storage/([^/]+)/status", argv[2])
        storage_content = re.fullmatch(r"/nodes/[^/]+/storage/([^/]+)/content", argv[2])
        if storage_status:
            if not re.fullmatch(r"storage-status-[a-f0-9]{24}", name):
                raise BrokerDenied("Storage status name must be HMAC-bound")
        elif storage_content:
            kind = argv[4]
            ident = storage_content.group(1)
            expected = ("backup-content-" + ident if kind == "backup"
                        else "volume-content-" + kind + "-" + ident)
            if name != expected:
                raise BrokerDenied("Storage GET evidence name not bound to selector")
        elif _bound_pve_probe_name(argv) != name:
            raise BrokerDenied("PVE evidence name not bound to GET path")
    elif argv[0] == "smartctl":
        if "-n" not in argv or not _scoped(
                policy, "devices", argv[-1].removeprefix("/dev/"), discover):
            raise BrokerDenied("SMART device or standby guard denied")
        disk = argv[-1].removeprefix("/dev/")
        expected = ("smart-sat-" if "-d" in argv else "smart-") + disk
        if name != expected:
            raise BrokerDenied("SMART evidence identifier mismatch")
    elif argv[0] in ("nvme", "mdadm", "udevadm"):
        path = argv[-1].removeprefix("--name=/dev/").removeprefix("/dev/")
        if not _scoped(policy, "devices", path, discover):
            raise BrokerDenied("Unregistered physical device")
        if argv[0] == "nvme" and name != "nvme-" + path:
            raise BrokerDenied("NVMe source name mismatch")
        if argv[0] == "udevadm" and name != "udev-" + path:
            raise BrokerDenied("Udev source name mismatch")
        if argv[0] == "mdadm" and name != "mdadm-" + path:
            raise BrokerDenied("mdRAID source name mismatch")
    elif argv not in STATIC:
        raise BrokerDenied("Non-PVE privileged probes must be static")
    return argv


def _discover_scope(policy: dict[str, Any], family: str) -> Any:
    """Fresh root-side source inventories, never client-supplied selectors."""
    if family == "guests":
        cmd = ("pvesh", "get", "/cluster/resources", "--type", "vm",
               "--output-format", "json")
    elif family == "storages":
        cmd = ("pvesh", "get", "/nodes/" + policy["node"] + "/storage",
               "--output-format", "json")
    elif family == "devices":
        cmd = ("lsblk", "-b", "-J", "-o",
               "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME")
    else:
        raise BrokerDenied("Unknown discovery scope")
    if not allowed(cmd) or cmd[0] not in BINARIES:
        raise BrokerDenied("Unregistered source inventory")
    raw, _, rc, limited, expired = bounded_capture(
        [BINARIES[cmd[0]], *cmd[1:]], min(5, policy["max_capture_seconds"]), OUTPUT_LIMIT)
    if rc != 0 or limited or expired:
        raise BrokerDenied("Source inventory not verified")
    value = _json(raw.encode("utf-8"))
    if isinstance(value, dict) and set(value) == {"data"}:
        value = value["data"]
    if family == "guests":
        if not isinstance(value, list) or len(value) > 4096:
            raise BrokerDenied("Guest inventory shape invalid")
        result: dict[str, set[str]] = {"qemu": set(), "lxc": set()}
        for x in value:
            if not isinstance(x, dict):
                continue
            k, vmid = x.get("type"), str(x.get("vmid", ""))
            if (k in result and x.get("node") == policy["node"]
                    and VMID.fullmatch(vmid)):
                result[k].add(vmid)
        return result
    if family == "storages":
        if not isinstance(value, list) or len(value) > 4096:
            raise BrokerDenied("Storage inventory shape invalid")
        return {x["storage"] for x in value if isinstance(x, dict) and
                type(x.get("storage")) is str and STORAGE.fullmatch(x["storage"])}
    disks = value.get("blockdevices") if isinstance(value, dict) else None
    if not isinstance(disks, list) or len(disks) > 256:
        raise BrokerDenied("Device inventory shape invalid")
    return {x["name"] for x in disks if isinstance(x, dict) and
            x.get("type") in ("disk", "raid1", "raid0", "raid5", "raid6", "raid10")
            and type(x.get("name")) is str and DEVICE.fullmatch(x["name"])}


def handle_request(policy: dict[str, Any], request: Any, *,
                   execute: Callable[[list[str], int, int], tuple] = bounded_capture,
                   discover: Callable[[str], Any] | None = None) -> dict[str, Any]:
    """One verified privileged command, no arbitrary subprocess or raw stderr."""
    if discover is None and policy["scope_mode"] == "verified-inventory":
        discover = lambda family: _discover_scope(policy, family)
    argv = validate_request(policy, request, discover=discover)
    absolute_argv = [BINARIES[argv[0]], *argv[1:]]
    stdout, _discarded_stderr, rc, limited, expired = execute(
        absolute_argv, request["timeout"], OUTPUT_LIMIT)
    if (type(stdout) is not str or len(stdout.encode("utf-8")) > OUTPUT_LIMIT or
            (rc is not None and type(rc) is not int) or
            type(limited) is not bool or type(expired) is not bool):
        raise BrokerDenied("Untrusted privileged executable response")
    return {
        "schema": RESPONSE_SCHEMA, "stdout": stdout, "stderr": "",
        "returncode": rc, "limited": limited, "expired": expired,
    }


def _failure() -> dict[str, Any]:
    return {"schema": RESPONSE_SCHEMA, "stdout": "", "stderr": "",
            "returncode": 126, "limited": False, "expired": False}


def _frame(conn: socket.socket, maximum: int) -> bytes:
    buffer = bytearray()
    while len(buffer) <= maximum:
        fragment = conn.recv(min(4096, maximum + 1 - len(buffer)))
        if not fragment:
            break
        buffer.extend(fragment)
        if b"\n" in fragment:
            break
    if len(buffer) > maximum or buffer.count(b"\n") != 1 or not buffer.endswith(b"\n"):
        raise BrokerDenied("Broker frame size, termination or multiplicity invalid")
    return bytes(buffer[:-1])


def handle_connection(policy: dict[str, Any], conn: socket.socket, *,
                      execute: Callable[[list[str], int, int], tuple] = bounded_capture,
                      discover: Callable[[str], Any] | None = None,
                      rate: deque[float] | None = None) -> None:
    """Authenticate SO_PEERCRED BEFORE reading any user-supplied JSON."""
    conn.settimeout(policy["max_capture_seconds"] + 3)
    try:
        credentials = conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", credentials)
        enforce_peer(policy, uid)
        if rate is not None:
            now = time.monotonic()
            while rate and now - rate[0] >= 60:
                rate.popleft()
            if len(rate) >= policy["max_requests_per_minute"]:
                raise BrokerDenied("Broker request rate exceeded")
            rate.append(now)
        request = _json(_frame(conn, MAX_REQUEST))
        response = handle_request(policy, request, execute=execute, discover=discover)
        outcome = "ok" if response["returncode"] == 0 else "error"
    except (BrokerDenied, OSError, ValueError, TypeError, socket.timeout):
        response = _failure()
        outcome = "denied"
    # Journald/syslog receives ONLY an outcome enum. No peer IP, raw arguments,
    # command output, tokens, VMIDs, disk IDs or untrusted exception message.
    try:
        syslog.syslog(syslog.LOG_INFO, "pve-deepaudit-broker outcome=" + outcome)
    except OSError:
        pass
    try:
        data = (json.dumps(response, separators=(",", ":"), ensure_ascii=True,
                           allow_nan=False) + "\n").encode("ascii")
        if len(data) <= MAX_RESPONSE:
            conn.sendall(data)
    except (OSError, ValueError, TypeError, socket.timeout):
        pass


def _trusted_socket(path: Path) -> None:
    """Client refuses socket replacement, symlinks and world access."""
    if str(path) != SOCKET_PATH or path.is_symlink() or path.parent.is_symlink():
        raise BrokerDenied("Untrusted privileged socket path")
    try:
        parent = path.parent.stat()
        meta = path.lstat()
        if (parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) & 0o022
                or not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != 0
                or stat.S_IMODE(meta.st_mode) != 0o660
                or meta.st_gid not in (os.getegid(), *os.getgroups())):
            raise BrokerDenied("Untrusted privileged socket permissions")
    except OSError:
        raise BrokerDenied("Privileged broker socket not provisioned") from None


def broker_capture(path: Path, args: tuple[str, ...], name: str,
                   timeout: int, cap: int
                   ) -> tuple[str, str, int | None, bool, bool]:
    """Drop all connection errors to one opaque denial; no local fallback."""
    try:
        _trusted_socket(Path(path))
        if (type(timeout) is not int or not 1 <= timeout <= MAX_CAPTURE_SECONDS or
                cap != OUTPUT_LIMIT):
            raise BrokerDenied("Invalid broker capture budget")
        req = {"schema": REQUEST_SCHEMA, "argv": list(args),
               "name": name, "timeout": timeout}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout + 3)
            conn.connect(SOCKET_PATH)
            conn.sendall((json.dumps(req, separators=(",", ":")) + "\n").encode())
            response = _json(_frame(conn, MAX_RESPONSE))
        if (type(response) is not dict or set(response) !=
                {"schema", "stdout", "stderr", "returncode", "limited", "expired"}
                or response["schema"] != RESPONSE_SCHEMA or
                type(response["stdout"]) is not str or
                len(response["stdout"].encode()) > OUTPUT_LIMIT or
                response["stderr"] != "" or
                (response["returncode"] is not None and
                 type(response["returncode"]) is not int) or
                type(response["limited"]) is not bool or
                type(response["expired"]) is not bool):
            raise BrokerDenied("Untrusted broker response")
        return (response["stdout"], "", response["returncode"],
                response["limited"], response["expired"])
    except (OSError, ValueError, TypeError, socket.timeout):
        raise OSError("Privileged broker unavailable") from None


class BrokerClient:
    """Explicitly injected into a session; never selected by external AI."""
    def __init__(self, path: Path):
        if str(path) != SOCKET_PATH:
            raise BrokerDenied("Broker endpoint must be operator-pinned")
        self.path = Path(path)

    def capture(self, args: tuple[str, ...], name: str, timeout: int, cap: int
                ) -> tuple[str, str, int | None, bool, bool]:
        return broker_capture(self.path, args, name, timeout, cap)


def serve_broker(policy_file: Path) -> int:
    """Root-only serial Unix socket service. Provisioning/deployment is external."""
    if os.geteuid() != 0 or os.environ.get("SSH_ORIGINAL_COMMAND") is not None:
        raise BrokerDenied("Privileged broker requires root-owned local service context")
    policy = load_broker_policy(policy_file)
    path = Path(policy["socket_path"])
    parent = path.parent
    info = parent.stat()
    if (parent.is_symlink() or info.st_uid != 0 or
            stat.S_IMODE(info.st_mode) & 0o022 or path.exists() or path.is_symlink()):
        raise BrokerDenied("Privileged socket directory not root-protected or socket exists")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        old = os.umask(0o077)
        try:
            server.bind(str(path))
        finally:
            os.umask(old)
        try:
            os.chown(path, 0, policy["client_gid"])
            os.chmod(path, 0o660)
            server.listen(4)
            rate: deque[float] = deque()
            while True:
                conn, _ = server.accept()
                with conn:
                    handle_connection(policy, conn, rate=rate)
        finally:
            # Only the root process may unlink its own socket on shutdown.
            try:
                info = path.lstat()
                if stat.S_ISSOCK(info.st_mode) and info.st_uid == 0:
                    path.unlink()
            except OSError:
                pass
    return 0
