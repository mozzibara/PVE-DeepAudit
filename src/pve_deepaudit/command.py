"""Closed command policy. No shell, templates, or arbitrary user commands."""
from __future__ import annotations

import os
import json
import hashlib
import hmac
import re
import selectors
import shutil
import signal
import subprocess
import time
from typing import Any

SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TIMEOUT = 20
OUTPUT_LIMIT = 120_000
# Exact existing read-only local probes only; the broker and persisted
# evidence limits remain unchanged. These ceilings are not caller policy.
BRIDGE_VLAN_CAPTURE_LIMIT = 480_000
RRD_CAPTURE_LIMIT = 480_000
NFT_RULESET_CAPTURE_LIMIT = 960_000
# Exact existing nonroot guest-local commands; not part of host allowed().
GUEST_LOCAL_CAPTURE_LIMIT = 4_000_000
GUEST_LOCAL_COMMANDS = frozenset({
        ("/usr/bin/dpkg-query", "-W",
         "-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${Depends}\n"),
        ("/usr/bin/rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"),
        ("/bin/rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"),
        ("/sbin/apk", "info", "-v"), ("/usr/sbin/apk", "info", "-v"),
        ("/usr/bin/systemctl", "list-unit-files", "--type=service", "--all",
         "--no-legend", "--no-pager", "--plain"),
        ("/usr/bin/systemctl", "list-units", "--type=service", "--all",
         "--no-legend", "--no-pager", "--plain"),
        ("/usr/bin/systemctl", "list-unit-files", "--type=timer", "--all",
         "--no-legend", "--no-pager", "--plain"),
        ("/usr/bin/systemctl", "list-units", "--type=timer", "--all",
         "--no-legend", "--no-pager", "--plain"),
    })

class _PrivacyBudgetExceeded(ValueError):
    """No portable report can be trusted after an identifier budget overflow."""


STATIC = {
    ("pveversion", "-v"),
    ("timedatectl", "show", "--property=NTP", "--property=NTPSynchronized"),
    ("systemctl", "is-active", "pveproxy"),
    ("systemctl", "is-active", "pvedaemon"),
    ("systemctl", "is-active", "pve-cluster"),
    ("systemctl", "is-active", "pvestatd"),
    ("test", "-f", "/etc/pve/local/pveproxy-ssl.key"),
    ("test", "-f", "/run/reboot-required"),
    ("openssl", "x509", "-in", "/etc/pve/local/pveproxy-ssl.pem", "-noout", "-text"),
    ("openssl", "x509", "-in", "/etc/pve/local/pve-ssl.pem", "-noout", "-text"),
    ("sshd", "-T"),
    ("systemctl", "is-enabled", "pve-firewall"),
    ("systemctl", "is-enabled", "proxmox-firewall"),
    ("systemctl", "is-active", "pve-firewall"),
    ("systemctl", "is-active", "proxmox-firewall"),
    ("nft", "-j", "list", "tables"),
    ("nft", "-j", "list", "ruleset"),
    ("tls-local", "127.0.0.1:8006"),
    ("journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200"),
    ("lscpu", "-J"),
    ("sensors", "-j"),
    ("lsusb", "-t"),
    ("ls", "-l", "/dev/disk/by-id"),
    ("cat", "/proc/mdstat"),
    ("cat", "/proc/net/dev"),
    ("cat", "/proc/diskstats"),
    ("cat", "/proc/pressure/cpu"),
    ("cat", "/proc/pressure/memory"),
    ("cat", "/proc/pressure/io"),
    ("cat", "/etc/default/pveproxy"),
    ("mdadm", "--detail", "--scan"),
    ("pve-firewall", "status"),
    ("systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain"),
    ("hostname",),
    ("uname", "-a"),
    ("qm", "list"),
    ("pct", "list"),
    ("pvesm", "status"),
    ("lsblk", "-b", "-J", "-o", "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME"),
    ("df", "-P"),
    ("free", "-b"),
    ("ip", "-j", "addr"),
    ("ip", "-j", "route"),
    ("ip", "-j", "-d", "link", "show"),
    ("bridge", "-j", "vlan", "show"),
    ("ss", "-tuln"),
    ("systemctl", "--failed", "--no-pager", "--plain"),
    ("journalctl", "--no-pager", "-p", "warning", "-n", "200"),
    ("zpool", "status", "-x"),
    ("zpool", "status", "-v"),
    ("zpool", "list", "-H", "-o", "name,size,alloc,free,health"),
    ("zfs", "list", "-H", "-o", "name,used,avail,mountpoint"),
    ("pvs", "--reportformat", "json"),
    ("vgs", "--reportformat", "json"),
    ("lvs", "--reportformat", "json"),
    ("docker", "ps", "-a", "--format", "{{json .}}"),
}
GUEST_PROBES = {
    ("cat", "/etc/os-release"),
    ("uname", "-a"),
    ("df", "-P"),
    ("systemctl", "--failed", "--no-pager", "--plain"),
    ("docker", "ps", "-a", "--format", "{{json .}}"),
}
NODE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}"
VMID = r"[1-9][0-9]{1,9}"
SNAPNAME = r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}"
STORAGE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}"
UPID = r"UPID:[A-Za-z0-9_.:@!-]{8,240}"
PVE_PATHS = (
    r"/cluster/resources",
    r"/nodes",
    r"/cluster/backup",
    r"/cluster/backup/[A-Za-z0-9_][A-Za-z0-9_-]{0,99}",
    r"/cluster/backup/[A-Za-z0-9_][A-Za-z0-9_-]{0,99}/included_volumes",
    r"/cluster/backup-info/not-backed-up",
    r"/cluster/status",
    r"/cluster/ha/status/current",
    r"/cluster/ha/resources",
    r"/cluster/ceph/status",
    rf"/nodes/{NODE}/replication",
    r"/cluster/firewall/options",
    r"/cluster/firewall/rules",
    r"/access/users",
    rf"/nodes/{NODE}/certificates/info",
    r"/access/tfa",
    r"/cluster/sdn/vnets",
    r"/cluster/sdn/zones",
    r"/access/users/[A-Za-z0-9][A-Za-z0-9_.-]{0,90}@[A-Za-z0-9][A-Za-z0-9_.-]{0,30}/token",
    r"/access/permissions",
    r"/storage",
    r"/access/acl",
    rf"/nodes/{NODE}/network",
    rf"/nodes/{NODE}/firewall/options",
    rf"/nodes/{NODE}/firewall/rules",
    rf"/nodes/{NODE}/disks/list",
    rf"/nodes/{NODE}/status",
    rf"/nodes/{NODE}/storage",
    rf"/nodes/{NODE}/storage/{STORAGE}/status",
    rf"/nodes/{NODE}/tasks",
    rf"/nodes/{NODE}/tasks/{UPID}/status",
    rf"/nodes/{NODE}/tasks/{UPID}/log",
    rf"/nodes/{NODE}/storage/{STORAGE}/content",
    rf"/nodes/{NODE}/qemu/{VMID}/config",
    rf"/nodes/{NODE}/qemu/{VMID}/pending",
    rf"/nodes/{NODE}/qemu/{VMID}/status/current",
    rf"/nodes/{NODE}/qemu/{VMID}/snapshot",
    rf"/nodes/{NODE}/qemu/{VMID}/snapshot/{SNAPNAME}/config",
    rf"/nodes/{NODE}/lxc/{VMID}/snapshot",
    rf"/nodes/{NODE}/lxc/{VMID}/snapshot/{SNAPNAME}/config",
    rf"/nodes/{NODE}/lxc/{VMID}/interfaces",
    rf"/nodes/{NODE}/lxc/{VMID}/config",
    rf"/nodes/{NODE}/lxc/{VMID}/pending",
    rf"/nodes/{NODE}/lxc/{VMID}/status/current",
    rf"/nodes/{NODE}/qemu/{VMID}/agent/get-osinfo",
    rf"/nodes/{NODE}/qemu/{VMID}/agent/get-fsinfo",
    rf"/nodes/{NODE}/qemu/{VMID}/agent/get-disks",
    rf"/nodes/{NODE}/qemu/{VMID}/agent/get-diskstats",
    rf"/nodes/{NODE}/qemu/{VMID}/agent/network-get-interfaces",
)
PVE_OPTIONS = {
    ("--output-format", "json"),
    ("--type", "vm", "--output-format", "json"),
    ("--typefilter", "vzdump", "--limit", "200", "--output-format", "json"),
    ("--typefilter", "vzdump", "--source", "all", "--limit", "200", "--output-format", "json"),
    ("--content", "backup", "--output-format", "json"),
    ("--start", "0", "--limit", "3000", "--output-format", "json"),
}


def _bounded_task_page_options(options: tuple[str, ...]) -> bool:
    """Allow fixed five-page 90-day task window; optional pinned end cutoff."""
    if len(options) not in (12, 14):
        return False
    if options[:6] != ("--typefilter", "vzdump", "--source", "all", "--limit", "200"):
        return False
    if options[6] != "--start" or options[8] != "--since":
        return False
    if options[7] not in {"0", "200", "400", "600", "800"}:
        return False
    since = options[9]
    if not re.fullmatch(r"[12][0-9]{9}", since) or not 1420070400 <= int(since) <= 4102444800:
        return False
    if len(options) == 12:
        return options[10:] == ("--output-format", "json")
    until = options[11]
    return (options[10] == "--until" and
            options[12:] == ("--output-format", "json") and
            bool(re.fullmatch(r"[12][0-9]{9}", until)) and
            int(since) <= int(until) <= min(4102444800, int(since) + 93 * 86400))



def _safe_openssl_certificate_text(raw: str) -> str | None:
    """Persist bounded certificate cryptographic metadata, not Subject/SAN."""
    if not isinstance(raw, str) or len(raw) > OUTPUT_LIMIT:
        return None
    key = re.search(r"(?mi)^\s*Public-Key:\s*\(([0-9]{2,5})\s+bit\)\s*$", raw)
    if not key:
        return None
    bits = int(key.group(1))
    if not 128 <= bits <= 32768:
        return None
    algorithm = re.search(
        r"(?mi)^\s*Signature Algorithm:\s*([A-Za-z0-9_.-]{1,70})\s*$", raw)
    return json.dumps({
        "key_bits": bits,
        "signature_algorithm": algorithm.group(1) if algorithm else "unknown",
        "scope": "cryptographic-metadata-only-subject-and-SAN-not-persisted",
    }, separators=(",", ":"))


def _safe_journal_events(raw: str) -> str | None:
    """Keep exact, finite diagnostic event classes, not raw journal text.

    Canonical messages are constrained to phrases the downstream health
    predicates already recognize. Never describe an NVMe timeout as a buffer
    I/O error or a UAS abort as a USB port reset.
    """
    if not isinstance(raw, str) or len(raw) > OUTPUT_LIMIT:
        return None
    lines = raw.splitlines()
    if len(lines) > 4096:
        return None
    safe: list[str] = []
    io_cases = (
        (r"\bBuffer I/O error\b", "Buffer I/O error"),
        (r"\bblk_update_request: I/O error\b", "blk_update_request: I/O error"),
        (r"\bEXT4-fs error\b", "EXT4-fs error"),
        (r"\bZFS:.*I/O error\b", "ZFS: I/O error"),
        (r"\bnvme.*I/O error\b", "nvme I/O error"),
        (r"\bnvme.*timeout\b", "nvme timeout"),
    )
    usb_cases = (
        (r"\breset\s+SuperSpeed\s+USB device\b", "reset SuperSpeed USB device"),
        (r"\breset\s+high-speed\s+USB device\b", "reset high-speed USB device"),
        (r"\breset\s+full-speed\s+USB device\b", "reset full-speed USB device"),
        (r"\buas_eh_abort_handler\b", "uas_eh_abort_handler"),
        (r"\buas_eh_device_reset_handler\b", "uas_eh_device_reset_handler"),
    )
    for line in lines:
        for expression, label in io_cases:
            if re.search(expression, line, re.IGNORECASE):
                safe.append(label)
                break
        for expression, label in usb_cases:
            if re.search(expression, line, re.IGNORECASE):
                safe.append(label)
                break
    return "\n".join(safe)


def _safe_proxy_excerpt(raw: str) -> str:
    """Project only literal PVE access settings; never persist shell content.

    /etc/default/pveproxy is sourced by the service. The audit must neither
    evaluate shell nor persist untrusted expansions as literal IP policies.
    Anything dynamic becomes UNKNOWN with no original text retained.
    """
    selected: list[str] = []
    unsupported = False
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.fullmatch(
            r"(?:export\s+)?(ALLOW_FROM|DENY_FROM|POLICY|LISTEN_IP)\s*=\s*(.*)",
            stripped,
        )
        if match:
            name, rhs = match.groups()
            rhs = rhs.strip()
            if rhs.startswith(("'", '"')):
                quote = rhs[0]
                end = rhs.find(quote, 1)
                if end < 0 or (rhs[end + 1:].strip() and
                               not rhs[end + 1:].strip().startswith("#")):
                    unsupported = True
                    continue
                literal = rhs[1:end]
            else:
                literal = rhs.split("#", 1)[0].strip()
            # CIDR, IPv4/IPv6, comma-separated lists and all/allow/deny
            # are supported literals. Shell substitutions and assignments,
            # unbalanced quoting and invisible/control characters are not.
            if len(literal) > 256 or not re.fullmatch(
                    r"[A-Za-z0-9_ .,:/\-\[\]*]*", literal):
                unsupported = True
                continue
            selected.append(f'{name}="{literal}"')
        elif re.match(r"^(?:source\b|\.\s|eval\b|if\b|case\b|for\b|while\b|function\b)", stripped):
            unsupported = True
        # Unknown static environment settings are intentionally omitted.
    if re.search(r"(?m)^(?:export\s+)?TLS_KEY_FILE\s*=", raw):
        selected.append("PVE_DEEPAUDIT_TLS_KEY_OVERRIDE=1")
    if unsupported:
        selected.append("PVE_DEEPAUDIT_UNSUPPORTED_CONFIG=1")
    return "\n".join(selected)

def allowed(argv: tuple[str, ...], *, guest_enabled: bool = False,
            volume_detail_enabled: bool = False,
            prune_preview_enabled: bool = False) -> bool:
    if argv in STATIC:
        return True
    if argv and argv[0] == "smartctl":
        # Stable JSON format, no SMART self-test or configuration operations.
        safe_device = lambda value: bool(re.fullmatch(
            r"/dev/(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", value))
        allowed_args = {
            ("-j", "-a"),
            ("-j", "-a", "-n", "standby"),
            ("-j", "-a", "-d", "sat"),
            ("-j", "-a", "-n", "standby", "-d", "sat"),
        }
        return len(argv) >= 4 and safe_device(argv[-1]) and argv[1:-1] in allowed_args
    if (len(argv) == 4 and argv[:3] == ("udevadm", "info", "--query=property")):
        return bool(re.fullmatch(r"--name=/dev/(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", argv[3]))
    if len(argv) == 3 and argv[:2] == ("mdadm", "--detail"):
        return bool(re.fullmatch(r"/dev/md[0-9]+", argv[2]))
    if len(argv) == 3 and argv[:2] == ("nvme", "smart-log"):
        return bool(re.fullmatch(r"/dev/nvme[0-9]+n[0-9]+", argv[2]))
    if (len(argv) == 7 and argv[:4] == ("pvesh", "get", "/pools", "--poolid")
            and argv[5:] == ("--output-format", "json")):
        # Pool.Audit permission-scoped GET; exact binding and HMAC projection
        # are enforced by SafeRunner before any report/evidence record.
        return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", argv[4]))
    if len(argv) >= 4 and argv[0:2] == ("pvesh", "get"):
        # These two API routes are not standard passive GETs. Both can access
        # storage backends, and prune GET may activate/mount storage. Explicit
        # independent opt-in is required; no generic GET path admission.
        from .storage_detail_preview import volume_target, preview_target
        detail = re.fullmatch(
            rf"/nodes/{NODE}/storage/({STORAGE})/content/(.+)", argv[2])
        if detail:
            return bool(volume_detail_enabled and len(argv) == 5 and
                        argv[3:] == ("--output-format", "json") and
                        volume_target(detail.group(1) + ":" + detail.group(2)))
        prune = re.fullmatch(
            rf"/nodes/{NODE}/storage/({STORAGE})/prunebackups", argv[2])
        if prune:
            return bool(prune_preview_enabled and len(argv) == 9 and
                        argv[3] == "--type" and argv[5] == "--vmid" and
                        argv[7:] == ("--output-format", "json") and
                        preview_target(
                            prune.group(1) + ":" + argv[4] + ":" + argv[6]))
        if re.fullmatch(rf"/nodes/{NODE}/rrddata", argv[2]):
            return argv[3:] == (
                "--timeframe", "day", "--cf", "AVERAGE", "--output-format", "json")
        # All storage/content GETs must have fixed content filters and be
        # projected before evidence persistence; generic GET leaks raw volids.
        if re.fullmatch(rf"/nodes/{NODE}/storage/{STORAGE}/content", argv[2]):
            return argv[3:] in {
                ("--content", "backup", "--output-format", "json"),
                ("--content", "images", "--output-format", "json"),
                ("--content", "rootdir", "--output-format", "json"),
            }
        if argv[3:] in {
                ("--content", "backup", "--output-format", "json"),
                ("--content", "images", "--output-format", "json"),
                ("--content", "rootdir", "--output-format", "json")}:
            return False
        return (any(re.fullmatch(p, argv[2]) for p in PVE_PATHS)
                and (argv[3:] in PVE_OPTIONS or (
                    bool(re.fullmatch(rf"/nodes/{NODE}/tasks", argv[2]))
                    and _bounded_task_page_options(argv[3:]))))
    if len(argv) >= 5 and argv[:2] == ("pct", "exec") and guest_enabled:
        return (bool(re.fullmatch(VMID, argv[2]))
                and argv[3] == "--" and argv[4:] in GUEST_PROBES)
    return False


def _capture_ceiling(argv: tuple[str, ...]) -> int:
    if argv == ("bridge", "-j", "vlan", "show"):
        return BRIDGE_VLAN_CAPTURE_LIMIT
    if argv == ("nft", "-j", "list", "ruleset"):
        return NFT_RULESET_CAPTURE_LIMIT
    if (len(argv) == 9 and argv[:2] == ("pvesh", "get") and
            re.fullmatch(rf"/nodes/{NODE}/rrddata", argv[2]) and
            argv[3:] == ("--timeframe", "day", "--cf", "AVERAGE", "--output-format", "json")):
        return RRD_CAPTURE_LIMIT
    return OUTPUT_LIMIT


def _source_null(raw: str, *, qga: bool) -> bool:
    """Only explicit API null is unavailable; malformed/empty text is rejected."""
    try:
        value = json.loads(raw)
        if isinstance(value, dict) and set(value) == {"data"}:
            value = value["data"]
        if qga and isinstance(value, dict) and set(value) == {"result"}:
            value = value["result"]
        return value is None
    except (ValueError, TypeError, RecursionError):
        return False


class CaptureNotStarted(OSError):
    """Only Popen's ENOENT/EACCES before successful exec; never a guest exit proof."""
    def __init__(self, exc):
        if isinstance(exc, FileNotFoundError):
            self.reason = "target-executable-unavailable"
        elif isinstance(exc, PermissionError):
            self.reason = "target-permission-denied"
        else:
            raise ValueError("Unclassified spawn failure")
        super().__init__(exc.errno, "Fixed command failed before exec")


def bounded_capture(argv: list[str], timeout: int, cap: int = OUTPUT_LIMIT, *, guest_local: bool = False) -> tuple[str, str, int | None, bool, bool]:
    """Read both pipes incrementally. Kill the entire command process group on limit/timeout.

    Never spool unbounded command output to disk or RAM. argv is expected to
    have already passed allowed(); this function itself is not an exposed tool.
    """
    normalized = (os.path.basename(argv[0]), *argv[1:]) if argv else ()
    ceiling = _capture_ceiling(normalized)
    if guest_local:
        if (tuple(argv) not in GUEST_LOCAL_COMMANDS or os.geteuid() == 0 or
                "SSH_ORIGINAL_COMMAND" in os.environ):
            raise ValueError("Invalid nonroot guest-local capture")
        ceiling = GUEST_LOCAL_CAPTURE_LIMIT
    budget = max(4096, min(cap, ceiling))
    chunks: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    overflow = False
    expired = False
    try:
        child = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, shell=False, start_new_session=True,
            env={"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C",
                 "SYSTEMD_PAGER": "cat", "PAGER": "cat"},
        )
    except (FileNotFoundError, PermissionError) as exc:
        # Popen did not successfully execute the fixed wrapper. Do not infer
        # this from stderr, a nonzero wrapper exit, or a later I/O exception.
        raise CaptureNotStarted(exc) from None
    def terminate() -> None:
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    streams = selectors.DefaultSelector()
    try:
        for name in ("stdout", "stderr"):
            streams.register(getattr(child, name), selectors.EVENT_READ, name)
        deadline = time.monotonic() + max(1, timeout)
        while streams.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                expired = True
                terminate()
                break
            ready = streams.select(timeout=remaining)
            if not ready:
                expired = True
                terminate()
                break
            for key, _ in ready:
                data = os.read(key.fileobj.fileno(), 8192)
                if not data:
                    streams.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                bucket = chunks[key.data]
                pipe_budget = budget if key.data == "stdout" else min(budget, OUTPUT_LIMIT)
                free = pipe_budget + 1 - len(bucket)
                if free > 0:
                    bucket.extend(data[:free])
                if len(bucket) > pipe_budget or len(data) > free:
                    overflow = True
                    terminate()
                    break
            if overflow:
                break
        # A child process that closes streams but does not exit also has a deadline.
        remaining = deadline - time.monotonic()
        if child.poll() is None and remaining <= 0:
            expired = True
            terminate()
        try:
            rc = child.wait(timeout=max(0.01, remaining) if not expired else 2)
        except subprocess.TimeoutExpired:
            expired = True
            terminate()
            rc = child.wait(timeout=2)
    finally:
        streams.close()
        for stream in (child.stdout, child.stderr):
            if stream is not None and not stream.closed:
                stream.close()
        if child.poll() is None:
            terminate()
            child.wait(timeout=2)
    return (chunks["stdout"].decode("utf-8", "replace"),
            chunks["stderr"].decode("utf-8", "replace"),
            rc, overflow, expired)


_RAW_UPID = re.compile(r"UPID:[A-Za-z0-9_.:@!-]{8,240}\Z")
_TASK_INDEX = re.compile(r"backup-tasks|backup-task-page-[1-4]\Z")
_TASK_DETAIL = re.compile(r"backup-task-(?:status|log)-[0-7]\Z")


def _task_state(value: Any) -> str | None:
    """Only preserve recognized outcomes; arbitrary PVE exception text is dropped."""
    if not isinstance(value, str) or len(value) > 1024:
        return None
    state = value.strip().upper()
    if state in {"OK", "RUNNING", "STOPPED"}:
        return state
    if re.fullmatch(r"WARNINGS:\s*[0-9]{1,5}", state):
        return "WARNINGS:" + str(int(state.split(":", 1)[1]))
    if state.startswith(("ERROR", "FAIL", "ABORT", "TASK ERROR")):
        return "ERROR"  # no arbitrary failure message, URL or token
    return None


def _safe_task_index(stdout: str, expected_node: str | None = None,
                     private_key: bytes | None = None) -> tuple[str, list[dict[str, Any]]] | None:
    """Fail closed on malformed/duplicate fields BEFORE storing a page.

    Exact raw UPIDs are transient only for subsequent status/log GETs.
    """
    from .task_response import decode_task_page
    document = decode_task_page(stdout, expected_node=expected_node)
    if document is None:
        return None
    if not isinstance(document, list) or len(document) > 200:
        return None
    visible: list[dict[str, Any]] = []
    private: list[dict[str, Any]] = []
    for row in document:
        if not isinstance(row, dict):
            return None
        upid = row.get("upid")
        normalized: dict[str, Any] = {}
        if isinstance(upid, str) and _RAW_UPID.fullmatch(upid):
            if private_key is not None:
                if not isinstance(private_key, bytes) or len(private_key) < 32:
                    return None
                digest = hmac.new(private_key, ("task-upid\0" + upid).encode(),
                                  hashlib.sha256).hexdigest()
                normalized["upid_hmac"] = digest
            else:
                # Legacy test/direct parser compatibility only; production
                # SafeRunner always supplies a per-run secret.
                digest = hashlib.sha256(upid.encode("utf-8")).hexdigest()
                normalized["upid_sha256"] = digest
            private.append({"upid": upid, "starttime": row.get("starttime")})
        elif upid is not None:
            # Unrecognized identifiers cannot be used for detail requests.
            normalized["invalid_upid"] = True
        raw_type = row.get("type")
        normalized["type"] = raw_type if raw_type in ("vzdump",) else "unknown"
        stamp = row.get("starttime")
        if type(stamp) is int and 0 < stamp < 4_102_444_800:
            normalized["starttime"] = stamp
        elif isinstance(stamp, str) and re.fullmatch(r"[0-9]{1,10}", stamp):
            normalized["starttime"] = int(stamp) if int(stamp) < 4_102_444_800 else None
        else:
            normalized["starttime"] = None
        for field in ("status", "exitstatus"):
            if field in row:
                normalized[field] = _task_state(row[field])
        visible.append(normalized)
    return json.dumps(visible, separators=(",", ":")), private


def _safe_task_detail(name: str, stdout: str) -> str | None:
    try:
        document = json.loads(stdout)
        if isinstance(document, dict) and set(document) == {"data"}:
            document = document["data"]
    except (ValueError, TypeError):
        return None
    if name.startswith("backup-task-status-"):
        if not isinstance(document, dict):
            return None
        return json.dumps({
            "exitstatus": _task_state(document.get("exitstatus")),
            "status": _task_state(document.get("status")),
        }, separators=(",", ":"))
    if not isinstance(document, list) or len(document) > 3000:
        return None
    safe: list[dict[str, str]] = []
    for item in document:
        if not isinstance(item, dict) or not isinstance(item.get("t"), str):
            return None
        text = item["t"][:4096]
        finished = re.search(r"(?i)\bFinished Backup of (VM|CT)\s+([1-9][0-9]{0,9})\b", text)
        failed = re.search(r"(?i)\bBackup of (VM|CT)\s+([1-9][0-9]{0,9})\s+failed\b", text)
        if finished:
            safe.append({"t": f"Finished Backup of {finished[1].upper()} {finished[2]}"})
        if failed:
            safe.append({"t": f"Backup of {failed[1].upper()} {failed[2]} failed"})
        if len(safe) >= 128:
            break
    return json.dumps(safe, separators=(",", ":"))


def _safe_docker_response(stdout: str, private_key: bytes | None = None) -> str | None:
    """Whitelist Docker ps fields and HMAC operator-controlled identities.

    Production calls supply the run-local key. The keyless direct-parser
    compatibility path remains for legacy synthetic unit fixtures only.
    """
    if private_key is not None and (
            not isinstance(private_key, bytes) or len(private_key) < 32):
        return None
    projected = []
    rows = stdout.splitlines()
    if len(rows) > 1000:
        return None
    for line in rows:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            return None
        if not isinstance(obj, dict):
            return None
        identifier = obj.get("ID", obj.get("Id", ""))
        if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{12,64}", identifier):
            return None
        name = obj.get("Names", obj.get("Name", ""))
        if not isinstance(name, str) or not re.fullmatch(r"/?[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name):
            return None
        image = obj.get("Image", "")
        if not isinstance(image, str) or len(image) > 256:
            return None
        state = obj.get("State")
        status = obj.get("Status", "")
        if state is not None and not isinstance(state, str):
            return None
        if not isinstance(status, str) or len(status) > 256:
            return None
        if private_key is not None:
            from .privacy_projection import token
            identifier = token(private_key, "docker-container-id", identifier)
            name = "container-hmac-" + token(private_key, "docker-name", name, length=24)
            image = "image-hmac:" + token(private_key, "docker-image", image)
        state = (state.lower() if state and state.lower() in
                 {"running", "restarting", "exited", "created",
                  "paused", "dead", "removing"} else "unknown")
        lower = status.lower()
        status = (
            "Up (unhealthy)" if lower.startswith("up") and "unhealthy" in lower else
            "Up (healthy)" if lower.startswith("up") and "healthy" in lower else
            "Up" if lower.startswith("up") else
            "Restarting" if lower.startswith("restarting") else
            "Exited" if lower.startswith("exited") else
            "Paused" if lower.startswith("paused") else
            "Created" if lower.startswith("created") else
            "Dead" if lower.startswith("dead") else "unknown"
        )
        doc = {"ID": identifier, "Names": name, "Image": image,
               "State": state, "Status": status}
        labels = obj.get("Labels", "")
        if isinstance(labels, str) and len(labels) <= 10000:
            for field, target in (("project", "ComposeProjectHash"),
                                  ("service", "ComposeServiceHash")):
                match = re.search(
                    rf"(?:^|,)com\.docker\.compose\.{field}=([^,]*)", labels)
                if match and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", match.group(1)):
                    value = match.group(1)
                    if private_key is not None:
                        doc[target] = token(private_key, "docker-compose-" + field,
                                            value, length=16)
                    else:
                        # Backward-compatible direct fixture parsing only.
                        doc[target] = hashlib.sha256(value.encode()).hexdigest()[:16]
        projected.append(json.dumps(doc, separators=(",", ":"), ensure_ascii=True))
    return "\n".join(projected)


def _safe_auth_response(name: str, stdout: str, *, principal_key: bytes | None = None) -> str | None:
    """Whitelist authentication metadata before writing *any* evidence.

    Raw TFA entries might include credential material. Never retain them,
    token IDs, user comments or error responses.
    """
    try:
        data = json.loads(stdout)
        if isinstance(data, dict) and set(data) == {"data"}:
            data = data["data"]
    except (ValueError, TypeError):
        return None
    if not isinstance(data, list) or len(data) > 1000:
        return None
    if principal_key is not None and (not isinstance(principal_key, bytes)
                                      or len(principal_key) < 32):
        return None

    def principal_digest(userid: str) -> str:
        # The production runner uses a per-scan ephemeral HMAC key. Bare SHA
        # is reserved for direct legacy fixtures without an injected key.
        return (hmac.new(principal_key, userid.encode("utf-8"), hashlib.sha256).hexdigest()
                if principal_key is not None else hashlib.sha256(userid.encode("utf-8")).hexdigest())

    if name == "pve-users":
        items = []
        for item in data:
            if not isinstance(item, dict):
                return None
            userid = item.get("userid")
            if isinstance(userid, str) and re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,90}@[A-Za-z0-9][A-Za-z0-9_.-]{0,30}", userid):
                enabled = item.get("enable")
                expires = item.get("expire")
                items.append({"principal_sha256": principal_digest(userid),
                              "enable": enabled if enabled in (0, 1, "0", "1", True, False) else None,
                              "expire": expires if type(expires) is int and expires >= 0 else None})
            else:
                return None
        return json.dumps(items)
    if name == "pve-tfa-metadata":
        methods: dict[str, int] = {}
        active_methods: dict[str, int] = {}
        total = enabled_count = disabled_count = uncertain_count = 0
        principals: dict[str, dict[str, int]] = {}
        for item in data:
            if not isinstance(item, dict) or not isinstance(item.get("entries"), list):
                return None
            userid = item.get("userid")
            if not isinstance(userid, str) or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,90}@[A-Za-z0-9][A-Za-z0-9_.-]{0,30}", userid):
                return None
            principal = principal_digest(userid)
            if principal in principals:
                return None
            counts = {"enabled": 0, "disabled": 0, "uncertain": 0,
                      "enabled_factors": 0, "recovery": 0}
            principals[principal] = counts
            for entry in item["entries"]:
                if not isinstance(entry, dict):
                    return None
                kind = str(entry.get("type", "")).lower()
                if kind not in ("totp", "webauthn", "u2f", "yubico", "recovery"):
                    kind = "unknown"
                methods[kind] = methods.get(kind, 0) + 1
                if kind == "recovery":
                    counts["recovery"] += 1
                state = entry.get("enable")
                if state is True or state in (1, "1") and type(state) is not bool:
                    enabled_count += 1
                    counts["enabled"] += 1
                    if kind not in ("recovery", "unknown"):
                        counts["enabled_factors"] += 1
                    active_methods[kind] = active_methods.get(kind, 0) + 1
                elif state is False or state in (0, "0") and type(state) is not bool:
                    disabled_count += 1
                    counts["disabled"] += 1
                else:
                    uncertain_count += 1
                    counts["uncertain"] += 1
                total += 1
                if total > 1000:
                    return None
        return json.dumps({"visible_users": len(data), "entries_total": total,
                           "enabled_total": enabled_count, "disabled_total": disabled_count,
                           "uncertain_total": uncertain_count, "methods": methods,
                           "enabled_methods": active_methods, "principals": principals,
                           "scope": "caller-permissions"})
    if name.startswith("token-metadata-"):
        unrestricted = no_expiry = uncertain = 0
        for item in data:
            if not isinstance(item, dict):
                return None
            priv, exp = item.get("privsep"), item.get("expire")
            if priv in (False, 0, "0"):
                unrestricted += 1
            elif priv not in (True, 1, "1"):
                uncertain += 1
            if exp in (0, "0"):
                no_expiry += 1
            elif exp is None:
                uncertain += 1
        return json.dumps({"count": len(data), "unrestricted": unrestricted,
                           "no_expiry": no_expiry, "uncertain": uncertain})
    return None


def _safe_acl_response(raw: str, secret: bytes) -> str | None:
    """Minimize sensitive PVE ACL principal and resource path before evidence.

    Preserve only non-root administrator grants needed by security_checks.
    The default root@pam marker is intentionally retained for role semantics,
    while every other principal and resource path is run-specific HMACed.
    """
    if not isinstance(raw, str) or len(raw) > 120000 or not isinstance(secret, bytes) or len(secret) < 32:
        return None
    try:
        data = json.loads(raw)
        if isinstance(data, dict) and set(data) == {"data"}:
            data = data["data"]
    except (ValueError, TypeError):
        return None
    if not isinstance(data, list) or len(data) > 2000:
        return None
    output: list[dict[str, str]] = []
    for row in data:
        if not isinstance(row, dict):
            return None
        role = row.get("roleid")
        if role != "Administrator":
            continue
        entity, path = row.get("ugid"), row.get("path")
        if not isinstance(entity, str) or not entity or len(entity) > 200:
            return None
        if not isinstance(path, str) or not path.startswith("/") or len(path) > 512:
            return None
        principal = ("root@pam" if entity == "root@pam"
                     else "principal-hmac:" + hmac.new(
                         secret, ("principal:" + entity).encode(), hashlib.sha256).hexdigest()[:24])
        resource = "resource-hmac:" + hmac.new(
            secret, ("resource:" + path).encode(), hashlib.sha256).hexdigest()[:24]
        output.append({"roleid": "Administrator", "ugid": principal, "path": resource})
    return json.dumps(output, separators=(",", ":"))


def _safe_certificate_response(stdout: str, expected_host: str = "") -> str | None:
    """PVE returns *PEM* in certificates/info; never store it.

    Project only official certificate scalar metadata, excluding subject,
    issuer, SAN values, and the raw certificate to protect hostnames/IPs.
    """
    try:
        data = json.loads(stdout)
        if isinstance(data, dict) and set(data) == {"data"}:
            data = data["data"]
    except (ValueError, TypeError):
        return None
    if not isinstance(data, list) or len(data) > 16:
        return None
    output = []
    for item in data:
        if not isinstance(item, dict):
            return None
        filename = str(item.get("filename") or "").rsplit("/", 1)[-1]
        if filename not in ("pve-root-ca.pem", "pve-ssl.pem", "pveproxy-ssl.pem"):
            return None
        fp = str(item.get("fingerprint") or "").replace(":", "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", fp):
            return None
        before, after, bits = (item.get("notbefore"),
                               item.get("notafter"), item.get("public-key-bits"))
        if any(x is not None and (type(x) is not int or x < 0)
               for x in (before, after, bits)):
            return None
        san = item.get("san")
        if san is not None and (not isinstance(san, list)
                                or any(not isinstance(x, str) for x in san)
                                or len(san) > 500):
            return None
        san_matches = None
        if expected_host and san is not None:
            query = expected_host.casefold().rstrip(".")
            candidates = [x.casefold().rstrip(".") for x in san]
            san_matches = any(x == query or (
                x.startswith("*.") and query.endswith(x[1:]) and
                query.count(".") == x.count(".")) for x in candidates)
        type_name = str(item.get("public-key-type") or "").lower()
        if not re.fullmatch(r"[a-z0-9_.-]{1,40}", type_name):
            type_name = "unknown"
        output.append({"file": filename, "sha256": fp,
                       "notbefore": before, "notafter": after,
                       "san_entries": len(san) if san is not None else None,
                       "key_bits": bits, "key_type": type_name,
                       "san_matches_requested_host": san_matches})
    return json.dumps(output)


def _safe_nft_tables(stdout: str) -> str | None:
    """Keep only nft family counts and presence of Proxmox-named tables."""
    try:
        data = json.loads(stdout)
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        return None
    tables = data["nftables"]
    if len(tables) > 4096:
        return None
    families = {}
    proxmox = 0
    for entry in tables:
        if not isinstance(entry, dict):
            return None
        if "metainfo" in entry:
            continue
        table = entry.get("table")
        if not isinstance(table, dict):
            return None
        family = table.get("family")
        name = table.get("name")
        if family not in ("inet", "ip", "ip6", "bridge", "arp", "netdev"):
            return None
        if not isinstance(name, str) or len(name) > 120:
            return None
        families[family] = families.get(family, 0) + 1
        if "proxmox" in name.casefold() or name.casefold().startswith("pve"):
            proxmox += 1
    return json.dumps({"family_counts": families, "total_tables": sum(families.values()),
                       "proxmox_tables": proxmox})


def _safe_nft_ruleset(stdout: str) -> str | None:
    """Read-only structural projection of nft rules; never keep match details."""
    if not isinstance(stdout, str) or len(stdout) > NFT_RULESET_CAPTURE_LIMIT:
        return None
    try:
        data = json.loads(stdout)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        return None
    entries = data["nftables"]
    if len(entries) > 20000:
        return None
    hooks = 0
    drop_hooks = 0
    rules = 0
    tables: set[tuple[str, str]] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        for kind in ("table", "chain", "rule"):
            obj = entry.get(kind)
            if not isinstance(obj, dict):
                continue
            name = obj.get("name") if kind == "table" else obj.get("table")
            family = obj.get("family")
            if not isinstance(name, str) or len(name) > 120 or family not in (
                    "ip", "ip6", "inet", "bridge", "arp", "netdev"):
                return None
            if "proxmox" not in name.casefold() and not name.casefold().startswith("pve"):
                continue
            if kind == "table":
                tables.add((family, name.casefold()))
            elif kind == "chain" and obj.get("hook") in ("input", "forward", "output"):
                hooks += 1
                if obj.get("policy") == "drop":
                    drop_hooks += 1
            elif kind == "rule":
                rules += 1
    return json.dumps({"proxmox_tables": len(tables), "hook_chains": hooks,
                       "drop_policy_hooks": drop_hooks, "rule_count": rules,
                       "scope": "observed-nft-structure-not-packet-effectiveness"})



def _bound_pve_probe_name(argv: tuple[str, ...]) -> str | None:
    """Bind every allowlisted PVE GET path to the collector's evidence name.

    Returning None rejects a command that is allowed at the API-path level
    but lacks an approved projector/collector evidence slot. The caller must
    not be able to change the label to skip privacy minimization.
    """
    if len(argv) < 4 or argv[:2] != ("pvesh", "get"):
        return None
    path = argv[2]
    fixed = {
        "/nodes": "nodes-list",
        "/cluster/resources": "resources",
        "/cluster/backup": "backup-jobs",
        "/cluster/backup-info/not-backed-up": "backup-policy-not-backed-up",
        "/cluster/status": "cluster-status",
        "/cluster/ha/status/current": "ha-current",
        "/cluster/ha/resources": "ha-resources",
        "/cluster/ceph/status": "ceph-health",
        "/cluster/firewall/options": "firewall",
        "/cluster/firewall/rules": "cluster-firewall-rules",
        "/access/users": "pve-users",
        "/access/tfa": "pve-tfa-metadata",
        "/access/permissions": "pve-effective-permissions",
        "/access/acl": "pve-acls",
        "/cluster/sdn/zones": "sdn-zones",
        "/cluster/sdn/vnets": "sdn-vnets",
        "/storage": "cluster-storage-config",
    }
    if path in fixed:
        return fixed[path]
    if re.fullmatch(rf"/nodes/{NODE}/rrddata", path):
        return "node-rrd-day"
    if path == "/pools":
        return None  # pool names are bound to per-run HMAC in SafeRunner.
    dynamic = (
        (rf"/nodes/{NODE}/replication", "replication-status"),
        (rf"/nodes/{NODE}/network", "node-network"),
        (rf"/nodes/{NODE}/firewall/options", "node-firewall"),
        (rf"/nodes/{NODE}/firewall/rules", "node-firewall-rules"),
        (rf"/nodes/{NODE}/disks/list", "node-disks"),
        (rf"/nodes/{NODE}/status", "node-status"),
        (rf"/nodes/{NODE}/storage", "node-storage"),
        (rf"/nodes/{NODE}/certificates/info", "pve-certificates-info"),
    )
    for regex, expected in dynamic:
        if re.fullmatch(regex, path):
            return expected
    match = re.fullmatch(
        rf"/access/users/([A-Za-z0-9][A-Za-z0-9_.-]{{0,90}}@[A-Za-z0-9][A-Za-z0-9_.-]{{0,30}})/token",
        path,
    )
    if match:
        return "token-metadata-" + hashlib.sha256(
            match.group(1).encode()).hexdigest()[:16]
    match = re.fullmatch(rf"/nodes/{NODE}/lxc/({VMID})/interfaces", path)
    if match:
        return f"lxc-{match.group(1)}-runtime-interfaces"
    match = re.fullmatch(rf"/nodes/{NODE}/(qemu|lxc)/({VMID})/(pending|status/current)", path)
    if match:
        kind, vmid, suffix = match.groups()
        return f"{kind}-{vmid}-" + ("pending" if suffix == "pending" else "current")
    match = re.fullmatch(rf"/nodes/{NODE}/(qemu|lxc)/({VMID})/(config|snapshot)", path)
    if match:
        kind, vmid, suffix = match.groups()
        return f"{kind}-{vmid}-" + ("config" if suffix == "config" else "snapshots")
    match = re.fullmatch(
        rf"/nodes/{NODE}/qemu/({VMID})/agent/(get-osinfo|get-fsinfo|network-get-interfaces|get-disks|get-diskstats)", path,
    )
    if match:
        vmid, suffix = match.groups()
        kind = {"get-osinfo": "os", "get-fsinfo": "filesystems",
                "network-get-interfaces": "interfaces", "get-disks": "disks",
                "get-diskstats": "diskstats"}[suffix]
        return f"qemu-{vmid}-agent-{kind}"
    match = re.fullmatch(rf"/nodes/{NODE}/tasks/({UPID})/(status|log)", path)
    if match:
        return "backup-task-" + match.group(2) + "-"  # slot 0..7 appended
    if re.fullmatch(rf"/nodes/{NODE}/tasks", path):
        opts = argv[3:]
        if "--start" in opts:
            i = opts.index("--start")
            if i + 1 < len(opts) and opts[i + 1] in ("0", "200", "400", "600", "800"):
                page = int(opts[i + 1]) // 200
                return "backup-tasks" if page == 0 else f"backup-task-page-{page}"
            return None
        return "backup-tasks"
    if re.fullmatch(rf"/nodes/{NODE}/storage/{STORAGE}/content", path):
        return None  # storage/content requires separate mandatory projector.
    return None


class SafeRunner:
    def __init__(self, store: Any, *, guest_enabled: bool = False,
                 timeout: int = TIMEOUT) -> None:
        self.store = store
        self.guest_enabled = guest_enabled
        self.timeout = max(1, min(timeout, 120))
        self._auth_join_key = os.urandom(32)
        self._volume_join_key = os.urandom(32)
        # SafeRunner and direct evidence can describe the same guest/disk.
        # One private per-run key is required for deterministic field joins;
        # do not replace a key already used by direct evidence in this store.
        from .evidence import EvidenceStore
        if isinstance(store, EvidenceStore):
            existing = getattr(store, "_direct_evidence_key", None)
            if existing is None:
                store._direct_evidence_key = self._volume_join_key
            elif type(existing) is bytes and len(existing) == 32:
                self._volume_join_key = existing
            else:
                raise ValueError("Invalid evidence-store HMAC key")
        # An operator-injected bounded Unix-socket capture backend, never AI input.
        # None retains the existing direct read-only command execution path.
        self.privileged_capture = None
        self.enable_volume_detail = False
        self.enable_prune_preview = False
        self.allowed_volume_targets: frozenset[str] = frozenset()
        self.allowed_prune_targets: frozenset[str] = frozenset()
        # Run-local reporting substitutions, never included in persisted evidence.
        self._privacy_values: dict[str, str] = {}

    def run(self, category: str, name: str, args: tuple[str, ...]) -> dict[str, Any]:
        if not allowed(args, guest_enabled=self.guest_enabled,
                       volume_detail_enabled=self.enable_volume_detail,
                       prune_preview_enabled=self.enable_prune_preview):
            raise ValueError("Command rejected by immutable read-only policy")
        from .evidence_routes import projection_route, safe_evidence_category
        # A command may be syntactically allowlisted yet still lack a safe
        # evidence route. Reject it *before* executable lookup or PVE access.
        evidence_route = projection_route(args, name)
        safe_category = safe_evidence_category(category, self._volume_join_key)
        # The collector normally supplies a standby guard; the immutable
        # command execution boundary must independently enforce it.
        if (args and args[0] == "smartctl" and "-n" not in args
                and not getattr(self, "wake_disks", False)):
            raise ValueError("SMART disk-wakeup probe requires explicit opt-in")
        journal_commands = {
            ("journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200"):
                "kernel-warnings",
            ("journalctl", "--no-pager", "-p", "warning", "-n", "200"):
                "journal",
        }
        if args in journal_commands and name != journal_commands[args]:
            raise ValueError("Journal probe requires a projection-bound name")
        guest_probe_labels = {
            ("cat", "/etc/os-release"): "os",
            ("uname", "-a"): "uname",
            ("df", "-P"): "df",
            ("systemctl", "--failed", "--no-pager", "--plain"): "services",
            ("docker", "ps", "-a", "--format", "{{json .}}"): "docker",
        }
        if args[:2] == ("pct", "exec") and len(args) >= 5:
            suffix = guest_probe_labels.get(args[4:])
            if name != f"lxc-{args[2]}-{suffix}":
                raise ValueError("Guest command requires its immutable evidence name")
        cert_commands = {
            ("openssl", "x509", "-in", "/etc/pve/local/pveproxy-ssl.pem",
             "-noout", "-text"): "pve-custom-cert",
            ("openssl", "x509", "-in", "/etc/pve/local/pve-ssl.pem",
             "-noout", "-text"): "pve-default-cert",
        }
        if args in cert_commands and name != cert_commands[args]:
            raise ValueError("Certificate text requires a projection-bound name")
        network_commands = {
            ("ip", "-j", "addr"): "ip-address",
            ("ip", "-j", "route"): "ip-route",
            ("ip", "-j", "-d", "link", "show"): "ip-links",
        }
        if args in network_commands and name != network_commands[args]:
            raise ValueError("Host network metadata requires a projection-bound name")
        from .storage_detail_preview import (
            volume_target, preview_target, volume_evidence_name,
            preview_evidence_name,
        )
        volume_detail_match = (re.fullmatch(
            rf"/nodes/{NODE}/storage/({STORAGE})/content/(.+)", args[2])
            if len(args) >= 4 and args[:2] == ("pvesh", "get") else None)
        volume_detail_target = (
            volume_detail_match.group(1) + ":" + volume_detail_match.group(2)
            if volume_detail_match else None)
        if volume_detail_target:
            if volume_detail_target not in self.allowed_volume_targets:
                raise ValueError("Volume GET target was not explicitly requested")
            if (volume_target(volume_detail_target) is None or
                    name != volume_evidence_name(
                        self._volume_join_key, volume_detail_target)):
                raise ValueError("Volume detail GET requires bound private selector")
        prune_preview_match = (re.fullmatch(
            rf"/nodes/{NODE}/storage/({STORAGE})/prunebackups", args[2])
            if len(args) >= 4 and args[:2] == ("pvesh", "get") else None)
        prune_preview_target = (
            prune_preview_match.group(1) + ":" + args[4] + ":" + args[6]
            if prune_preview_match and len(args) == 9 else None)
        if prune_preview_target:
            if prune_preview_target not in self.allowed_prune_targets:
                raise ValueError("Prune-preview target was not explicitly requested")
            if (preview_target(prune_preview_target) is None or
                    name != preview_evidence_name(
                        self._volume_join_key, prune_preview_target)):
                raise ValueError("Prune-preview GET requires bound private selector")
        included_match = (re.fullmatch(
            r"/cluster/backup/([A-Za-z0-9_][A-Za-z0-9_-]{0,99})/included_volumes",
            args[2]) if len(args) >= 4 and args[:2] == ("pvesh", "get") else None)
        job_detail_match = (re.fullmatch(
            r"/cluster/backup/([A-Za-z0-9_][A-Za-z0-9_-]{0,99})", args[2])
            if len(args) >= 4 and args[:2] == ("pvesh", "get") else None)
        if job_detail_match:
            from .official_backup_inclusion import job_token
            expected = "backup-job-detail-" + job_token(
                self._volume_join_key, job_detail_match.group(1))
            if name != expected or args[3:] != ("--output-format", "json"):
                raise ValueError("Backup job detail requires HMAC-bound name and path")
        snapshot_config_match = (re.fullmatch(
            rf"/nodes/{NODE}/(qemu|lxc)/({VMID})/snapshot/({SNAPNAME})/config", args[2])
            if len(args) >= 4 and args[:2] == ("pvesh", "get") else None)
        if snapshot_config_match:
            from .privacy_projection import token
            skind, sid, sname = snapshot_config_match.groups()
            expected = f"{skind}-{sid}-snapshot-config-" + token(
                self._volume_join_key, "pve-snapshot-name", sname, length=24)
            if name != expected or args[3:] != ("--output-format", "json"):
                raise ValueError("Snapshot config GET requires HMAC-bound evidence name")
        storage_status_match = (re.fullmatch(
            rf"/nodes/{NODE}/storage/({STORAGE})/status", args[2])
            if len(args) >= 4 and args[:2] == ("pvesh", "get") else None)
        if storage_status_match:
            from .privacy_projection import token
            expected = "storage-status-" + token(
                self._volume_join_key, "pve-storage-selector", storage_status_match.group(1),
                length=24)
            if name != expected or args[3:] != ("--output-format", "json"):
                raise ValueError("Storage status GET requires HMAC-bound evidence name")
        if included_match:
            from .official_backup_inclusion import job_token
            expected = "backup-included-" + job_token(self._volume_join_key, included_match.group(1))
            if name != expected or args[3:] != ("--output-format", "json"):
                raise ValueError("Official backup disk GET requires HMAC-bound job and name")
        if len(args) >= 4 and args[:2] == ("pvesh", "get") and args[2] != "/pools":
            # Command path and evidence name form one immutable policy. In
            # particular, no raw PVE task log, certificate, QGA or account
            # JSON can be persisted under a label that skips its projector.
            path_is_storage_content = bool(re.fullmatch(
                rf"/nodes/{NODE}/storage/{STORAGE}/content", args[2]))
            if (not path_is_storage_content and not included_match and
                    not storage_status_match and not snapshot_config_match and
                    not job_detail_match and not volume_detail_target and
                    not prune_preview_target):
                expected = _bound_pve_probe_name(args)
                if expected is None or not (
                    name == expected or
                    (expected in ("backup-task-status-", "backup-task-log-")
                     and re.fullmatch(re.escape(expected) + r"[0-7]", name))
                ):
                    raise ValueError("PVE GET path/evidence name binding rejected")
        lsblk_args = ("lsblk", "-b", "-J", "-o",
                       "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME")
        if args == lsblk_args and name != "lsblk":
            raise ValueError("lsblk output requires pre-persistence privacy projection")
        if args and args[0] in ("udevadm", "nvme"):
            disk = args[-1].removeprefix("--name=/dev/").removeprefix("/dev/")
            expected = ("udev-" if args[0] == "udevadm" else "nvme-") + disk
            if name != expected:
                raise ValueError("Device property probe requires privacy-bound name")
        if args and args[0] == "smartctl":
            disk = args[-1].removeprefix("/dev/")
            expected = ("smart-sat-" if "-d" in args else "smart-") + disk
            if name != expected:
                raise ValueError("smartctl output requires pre-persistence privacy projection")
        for fixed, bound in (
            (("bridge", "-j", "vlan", "show"), "bridge-vlan-runtime"),
            (("nft", "-j", "list", "tables"), "nft-tables"),
            (("nft", "-j", "list", "ruleset"), "nft-ruleset"),
            (("cat", "/etc/default/pveproxy"), "pveproxy-defaults"),
            (("docker", "ps", "-a", "--format", "{{json .}}"), "host-docker"),
        ):
            if args == fixed and name != bound:
                raise ValueError("Sensitive fixed probe requires its projection-bound name")
        # Fixed commands can still leak sensitive stdout if a caller chooses
        # a different probe name and bypasses its pre-persistence projector.
        for fixed, bound_name in (
            (("ls", "-l", "/dev/disk/by-id"), "zfs-device-aliases"),
            (("zpool", "status", "-v"), "zpool-status-verbose"),
        ):
            if args == fixed and name != bound_name:
                raise ValueError("Sensitive fixed probe requires its projection-bound name")
        if (len(args) == 7 and args[:2] == ("pvesh", "get")
                and args[3:] in {
                    ("--content", "images", "--output-format", "json"),
                    ("--content", "rootdir", "--output-format", "json"),
                    ("--content", "backup", "--output-format", "json")}):
            matched = re.fullmatch(
                rf"/nodes/{NODE}/storage/({STORAGE})/content", args[2])
            prefix = ("backup-content-" if args[4] == "backup"
                      else "volume-content-" + args[4] + "-")
            if matched is None or name != prefix + matched.group(1):
                raise ValueError("Storage inventory must use its fixed pre-persistence projection")
        pool_selector = (
            len(args) == 7 and args[:4] == ("pvesh", "get", "/pools", "--poolid")
            and args[5:] == ("--output-format", "json"))
        if pool_selector:
            from .pool_membership_assurance import pool_hash
            if name != "pool-members-" + pool_hash(self._volume_join_key, args[4]):
                raise ValueError("Pool membership GET must use HMAC-bound selector")
        from .diagnostic_labels import safe_probe_type, fallback_failure
        probe_type = safe_probe_type(name, "guest-exec" if args[:2] == ("pct", "exec") else evidence_route)
        if args == ("tls-local", "127.0.0.1:8006"):
            from .tls_probe import local_tls_fingerprint
            from .evidence_routes import project_local_tls_metadata
            data = project_local_tls_metadata(local_tls_fingerprint())
            state = "ok" if data.get("sha256") else "error"
            return self.store.record(
                safe_category, name, ["tls-local", "projection=" + evidence_route],
                state, json.dumps(data, separators=(",", ":")), "",
                0 if state == "ok" else 1, 0.0, OUTPUT_LIMIT,
                probe_type=probe_type,
                failure_kind="none" if state == "ok" else "unknown")
        binary = shutil.which(args[0], path=SAFE_PATH)
        status, stdout, stderr, rc = "unavailable", "", "", None
        started = time.monotonic()
        capture_failure = "executable-unavailable"
        broker_enabled = (self.privileged_capture is not None and
                          args[0] in ("pvesh", "smartctl", "nvme", "mdadm",
                                      "udevadm", "nft", "lsblk"))
        if binary or broker_enabled:
            try:
                if broker_enabled:
                    # All allowlist/evidence-name checks above already passed.
                    # Broker independently authenticates and checks scopes.
                    # Broker failure never falls back to a local root command.
                    stdout, stderr, rc, limited, expired = self.privileged_capture(
                        args, name, self.timeout, OUTPUT_LIMIT)
                else:
                    stdout, stderr, rc, limited, expired = bounded_capture(
                        [binary, *args[1:]], self.timeout,
                        _capture_ceiling(args) if self.privileged_capture is None else OUTPUT_LIMIT
                    )
                status = ("timeout" if expired else "error" if limited or rc != 0 else "ok")
                capture_failure = ("timeout" if expired else "capture-limit" if limited
                                   else fallback_failure(status, rc))
                if name == "pveproxy-defaults":
                    stdout = _safe_proxy_excerpt(stdout)
                if limited:
                    stderr += "\n[capture exceeded bounded output limit]"
            except OSError as exc:
                status, stderr = "error", str(exc)
                capture_failure = "capture-error"
        else:
            stderr = "Executable not installed or not found on safe system PATH"
        capture_status = status
        # Official LXC can return null when namespace access is unavailable;
        # QGA can likewise return an absent result. Never turn it into zero
        # interfaces/filesystems or a successful empty inventory.
        lxc_interfaces = bool(re.fullmatch(r"lxc-[1-9][0-9]{1,9}-runtime-interfaces", name))
        qga_core = bool(re.fullmatch(r"qemu-[1-9][0-9]{1,9}-agent-(?:os|filesystems|interfaces)", name))
        source_unavailable = (status == "ok" and (lxc_interfaces or qga_core)
                              and _source_null(stdout, qga=qga_core))
        if source_unavailable:
            status, stdout, stderr = "unavailable", "", "API source returned no data"
        # A larger raw budget never grants partial capture a successful projection.
        if (name in ("node-rrd-day", "bridge-vlan-runtime", "nft-ruleset") and
                capture_failure in ("capture-limit", "timeout")):
            stdout = ""
        # The raw stdout may be consumed by in-process analytic routines to
        # preserve historical topology/SMART/backup behavior, but must NEVER
        # reach EvidenceStore. Persist a bounded schema allowlist instead.
        private_raw_stdout: str | None = None
        source_sensitive = (
            name in ("lsblk", "backup-jobs", "backup-policy-not-backed-up", "node-disks",
                     "resources", "node-network", "ip-address", "ip-route", "ip-links",
                     "node-storage", "cluster-storage-config")
            or bool(re.fullmatch(
                r"(?:qemu|lxc)-[1-9][0-9]{1,9}-snapshots", name))
            or name == "host-docker"
            or bool(re.fullmatch(r"lxc-[0-9]+-docker", name))
            or bool(re.fullmatch(
                r"smart-(?:sat-)?(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", name))
            or bool(re.fullmatch(
                r"(?:udev|nvme)-(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", name))
            or bool(re.fullmatch(r"(?:qemu|lxc)-[1-9][0-9]{1,9}-(?:config|pending|current)", name))
            or bool(storage_status_match) or bool(snapshot_config_match)
            or bool(job_detail_match)
            or bool(volume_detail_target) or bool(prune_preview_target)
            or name in ("node-rrd-day",)
            or bool(re.fullmatch(r"lxc-[1-9][0-9]{1,9}-runtime-interfaces", name))
            or bool(re.fullmatch(r"qemu-[1-9][0-9]{1,9}-agent-(?:disks|diskstats)", name))
        )
        if source_sensitive:
            if status in ("ok", "error") and stdout:
                from .privacy_projection import (
                    project_lsblk, project_smartctl, project_guest_config,
                    project_backup_jobs, project_udev, project_node_disks,
                    project_nvme_cli, project_backup_policy, project_cluster_resources,
                    project_network_metadata, project_storage_inventory,
                    project_guest_snapshot_list, token,
                    _wwn as privacy_wwn, _id as privacy_serial,
                )
                if name == "lsblk":
                    projected = project_lsblk(stdout, self._volume_join_key)
                elif name.startswith("smart-"):
                    projected = project_smartctl(stdout, self._volume_join_key)
                elif name == "backup-jobs":
                    projected = project_backup_jobs(stdout, self._volume_join_key)
                elif name == "backup-policy-not-backed-up":
                    projected = project_backup_policy(stdout, self._volume_join_key)
                elif name == "resources":
                    projected = project_cluster_resources(stdout, self._volume_join_key)
                elif name == "host-docker" or re.fullmatch(r"lxc-[0-9]+-docker", name):
                    projected = _safe_docker_response(stdout, self._volume_join_key)
                elif name in ("ip-address", "ip-route", "ip-links", "node-network"):
                    projected = project_network_metadata(stdout, name)
                elif name in ("node-storage", "cluster-storage-config"):
                    projected = project_storage_inventory(stdout, name, self._volume_join_key)
                elif re.fullmatch(r"(?:qemu|lxc)-[1-9][0-9]{1,9}-snapshots", name):
                    projected = project_guest_snapshot_list(stdout, self._volume_join_key)
                elif name.startswith("udev-"):
                    projected = project_udev(stdout, self._volume_join_key)
                elif name.startswith("nvme-"):
                    projected = project_nvme_cli(stdout, self._volume_join_key)
                elif name == "node-disks":
                    projected = project_node_disks(stdout, self._volume_join_key)
                elif volume_detail_target:
                    from .storage_detail_preview import project_volume_detail
                    projected = project_volume_detail(
                        stdout, self._volume_join_key, volume_detail_target)
                elif prune_preview_target:
                    from .storage_detail_preview import project_prune_preview
                    projected = project_prune_preview(
                        stdout, self._volume_join_key, prune_preview_target)
                elif job_detail_match:
                    from .p1_api_assurance import project_backup_job_detail
                    projected = project_backup_job_detail(stdout, self._volume_join_key)
                elif snapshot_config_match:
                    from .p1_api_assurance import project_snapshot_summary
                    projected = project_snapshot_summary(stdout, self._volume_join_key)
                elif name == "node-rrd-day":
                    from .p1_api_assurance import project_rrd
                    projected = project_rrd(stdout)
                elif name.endswith("-runtime-interfaces"):
                    from .p1_api_assurance import project_lxc_interfaces
                    projected = project_lxc_interfaces(stdout)
                elif re.fullmatch(r"qemu-[1-9][0-9]{1,9}-agent-(?:disks|diskstats)", name):
                    from .p1_api_assurance import project_qga_disk
                    projected = project_qga_disk(stdout, name.rsplit("-", 1)[-1])
                elif storage_status_match:
                    from .runtime_api_assurance import project_storage_status
                    projected = project_storage_status(stdout)
                elif name.endswith("-pending"):
                    from .runtime_api_assurance import project_guest_pending
                    projected = project_guest_pending(stdout)
                elif name.endswith("-current"):
                    from .runtime_api_assurance import project_guest_current
                    projected = project_guest_current(stdout)
                else:
                    projected = project_guest_config(stdout, self._volume_join_key)
                if projected is None:
                    status, stdout, stderr = "error", "", "Sensitive evidence projection rejected"
                else:
                    private_raw_stdout = stdout
                    stdout, stderr = projected, ""
                    # Docker names/images are operator-controlled. Persist only
                    # HMACs while allowing read-only analysis of the raw source
                    # in process memory.
                    if name == "host-docker" or re.fullmatch(r"lxc-[0-9]+-docker", name):
                        for source_line in private_raw_stdout.splitlines()[:1000]:
                            try:
                                docker_row = json.loads(source_line)
                            except (ValueError, TypeError):
                                continue
                            if not isinstance(docker_row, dict):
                                continue
                            for field in ("ID", "Names", "Name", "Image"):
                                val = docker_row.get(field)
                                if isinstance(val, str) and 4 <= len(val) <= 512:
                                    self._privacy_values[val] = (
                                        "docker-" + field + "-hmac:" +
                                        token(self._volume_join_key, "docker-" + field, val))
                    # Register optional report-only substitutions. Never
                    # persist this dictionary or any raw selector.
                    try:
                        obj = json.loads(private_raw_stdout)
                        if isinstance(obj, dict) and set(obj) == {"data"}:
                            obj = obj["data"]
                        sensitive_strings: list[tuple[str, str]] = []
                        if name == "lsblk" and isinstance(obj, dict):
                            def walk(items, depth=0):
                                if not isinstance(items, list) or depth > 6:
                                    return
                                for item in items[:512]:
                                    if isinstance(item, dict):
                                        for key in ("serial", "wwn", "mountpoint"):
                                            v = item.get(key)
                                            # Standard OS mount labels remain
                                            # structural in reports and must
                                            # not be mistaken for private paths.
                                            if key == "mountpoint" and v in (
                                                    "/", "/boot", "/boot/efi",
                                                    "/proc", "/sys", "/dev", "[SWAP]"):
                                                continue
                                            if key == "wwn" and privacy_wwn(v) is None:
                                                continue
                                            if key == "serial" and (
                                                    privacy_serial(v) is None or
                                                    re.fullmatch(
                                                        r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+|loop[0-9]+)",
                                                        v.strip()) is not None):
                                                continue
                                            if isinstance(v, str) and v:
                                                sensitive_strings.append((key, v))
                                        walk(item.get("children"), depth + 1)
                            walk(obj.get("blockdevices"))
                        elif name.startswith("smart-") and isinstance(obj, dict):
                            for key in ("serial_number",):
                                if isinstance(obj.get(key), str):
                                    sensitive_strings.append((key, obj[key]))
                        elif name == "backup-jobs" and isinstance(obj, list):
                            for job in obj[:500]:
                                if isinstance(job, dict):
                                    for key in ("id", "pool", "storage"):
                                        if isinstance(job.get(key), str):
                                            sensitive_strings.append(("backup-" + key, job[key]))
                        elif name in ("node-storage", "cluster-storage-config") and isinstance(obj, list):
                            for row in obj[:1024]:
                                if isinstance(row, dict) and isinstance(row.get("storage"), str):
                                    sensitive_strings.append(("storage-id", row["storage"]))
                        elif re.fullmatch(r"(?:qemu|lxc)-[1-9][0-9]{1,9}-snapshots", name) and isinstance(obj, list):
                            for row in obj[:512]:
                                if isinstance(row, dict):
                                    for field in ("name", "parent", "description"):
                                        value = row.get(field)
                                        if isinstance(value, str) and value and value != "current":
                                            sensitive_strings.append(("snapshot-" + field, value))
                        elif name == "resources" and isinstance(obj, list):
                            for row in obj[:4096]:
                                if isinstance(row, dict):
                                    for field in ("name", "pool", "description", "tags"):
                                        value = row.get(field)
                                        if isinstance(value, str) and value:
                                            sensitive_strings.append(("guest-" + field, value))
                        elif name in ("ip-address", "ip-route", "ip-links", "node-network") and isinstance(obj, list):
                            private_fields = ("address", "gateway", "local", "peer",
                                "broadcast", "ifalias", "comments", "cidr",
                                "netmask", "address6", "gateway6", "hwaddr",
                                "macaddr", "src", "prefsrc", "dst", "via")
                            for row in obj[:4096]:
                                if not isinstance(row, dict):
                                    continue
                                sources = [row]
                                addr_info = row.get("addr_info")
                                if isinstance(addr_info, list):
                                    sources.extend(v for v in addr_info[:128] if isinstance(v, dict))
                                for source in sources:
                                    for field in private_fields:
                                        value = source.get(field)
                                        if isinstance(value, str) and value and value != "default":
                                            sensitive_strings.append(("network-" + field, value))
                        elif isinstance(obj, dict):
                            for key, value in obj.items():
                                if re.fullmatch(
                                        r"(?:scsi|sata|virtio|ide|mp|unused)[0-9]{1,3}|rootfs|efidisk0|tpmstate0",
                                        str(key)) and isinstance(value, str):
                                    sensitive_strings.append(("volume-selector", value.split(",", 1)[0]))
                        # If we cannot register every eligible private
                        # selector, we cannot truthfully guarantee that the
                        # later derived portable report will be anonymized.
                        if len(sensitive_strings) > 4096:
                            raise _PrivacyBudgetExceeded("Private selector projection budget exceeded")
                        for field, value in sensitive_strings:
                            if not 4 <= len(value) <= 512:
                                continue
                            if value not in self._privacy_values and len(self._privacy_values) >= 4096:
                                raise _PrivacyBudgetExceeded("Private selector projection budget exceeded")
                            self._privacy_values[value] = (
                                field + "-hmac:" + token(self._volume_join_key, field, value))
                    except _PrivacyBudgetExceeded:
                        # Do not silently discard a private selector. The
                        # source must fail before any new evidence is saved.
                        raise
                    except (ValueError, TypeError, RecursionError):
                        pass  # successful allowlisted projection remains authoritative
            else:
                stdout, stderr = "", "Sensitive source unavailable or returned malformed data"
        if included_match:
            if status == "ok":
                from .official_backup_inclusion import project_included_volumes
                projected = project_included_volumes(stdout, self._volume_join_key)
                if projected is None:
                    status, stdout, stderr = "error", "", "Official backup disk projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "Official backup included-volumes GET unavailable"
        if pool_selector:
            if status == "ok":
                from .pool_membership_assurance import project_pool_members
                projected = project_pool_members(stdout, args[4], self._volume_join_key)
                if projected is None:
                    status, stdout, stderr = "error", "", "Pool membership projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "Pool GET unavailable, denied or malformed"
        if name == "zfs-device-aliases":
            if args != ("ls", "-l", "/dev/disk/by-id"):
                raise ValueError("ZFS by-id alias probe requires fixed read-only command")
            if status == "ok":
                from .zfs_disk_aliases import project_disk_by_id_aliases
                projected = project_disk_by_id_aliases(stdout, self._volume_join_key)
                if projected is None:
                    status, stdout, stderr = "error", "", "Disk alias projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "Disk symlink directory unavailable"
        if name == "zpool-status-verbose":
            if status == "ok":
                from .storage_risk_assurance import project_zpool_status
                projected = project_zpool_status(stdout, self._volume_join_key)
                if projected is None:
                    status, stdout, stderr = "error", "", "ZFS status projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "ZFS pool status unavailable"
        if name == "bridge-vlan-runtime":
            if status == "ok":
                from .bridge_vlan_runtime import project_bridge_vlans
                minimized = project_bridge_vlans(stdout)
                if minimized is None or len(minimized) > OUTPUT_LIMIT:
                    status, stdout, stderr = "error", "", "Bridge VLAN JSON minimization rejected"
                else:
                    stdout, stderr = minimized, ""
            else:
                stdout, stderr = "", "Bridge VLAN runtime unavailable"
        if name.startswith("volume-content-"):
            matched = re.fullmatch(
                rf"/nodes/{NODE}/storage/({STORAGE})/content", args[2])
            actual_storage = matched.group(1) if matched else None
            if status == "ok" and actual_storage is not None and (
                    len(args) == 7 and args[4] in ("images", "rootdir") and
                    name == "volume-content-" + args[4] + "-" + actual_storage):
                from .volume_assurance import project_volume_inventory
                projected = project_volume_inventory(
                    stdout, actual_storage, self._volume_join_key, args[4])
                if projected is None:
                    status, stdout, stderr = "error", "", "Volume inventory projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                status, stdout, stderr = "error", "", "Volume inventory not observed"
        if name.startswith("backup-content-"):
            matched = re.fullmatch(
                rf"/nodes/{NODE}/storage/({STORAGE})/content", args[2])
            actual_storage = matched.group(1) if matched else None
            if status == "ok" and actual_storage is not None and (
                    name == "backup-content-" + actual_storage):
                from .volume_assurance import project_backup_content
                projected = project_backup_content(stdout, actual_storage)
                if projected is None:
                    status, stdout, stderr = "error", "", "Backup inventory projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                status, stdout, stderr = "error", "", "Backup inventory not observed"
        if name == "pve-acls":
            if status == "ok":
                projected = _safe_acl_response(stdout, self._auth_join_key)
                if projected is None:
                    status, stdout, stderr = "error", "", "PVE ACL projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "PVE ACL visibility unavailable or denied"
        private_auth_users: list[str] | None = None
        if name in ("pve-users", "pve-tfa-metadata") or name.startswith("token-metadata-"):
            if status == "ok":
                if name == "pve-users":
                    try:
                        original_users = json.loads(stdout)
                        if isinstance(original_users, dict) and set(original_users) == {"data"}:
                            original_users = original_users["data"]
                        if isinstance(original_users, list) and len(original_users) <= 1000:
                            private_auth_users = [v["userid"] for v in original_users
                                if isinstance(v, dict) and isinstance(v.get("userid"), str)]
                    except (ValueError, TypeError, KeyError):
                        pass
                projected = _safe_auth_response(name, stdout,
                                               principal_key=self._auth_join_key)
                if projected is None:
                    status, stdout, stderr = "error", "", "Access metadata projection failed"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "Access metadata unavailable or permission denied"
        if re.fullmatch(r"qemu-[1-9][0-9]{1,9}-agent-(?:os|filesystems|interfaces)", name):
            if status == "ok":
                from .qga_assurance import project_qga_get
                area = name.rsplit("-", 1)[-1]
                projected = project_qga_get(area, stdout)
                if projected is None:
                    status, stdout, stderr = "error", "", "QGA projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "QGA GET unavailable, denied or timed out"
        elif name in ("sdn-zones", "sdn-vnets"):
            if status == "ok":
                from .sdn_assurance import project_sdn_response
                projected = project_sdn_response(name, stdout)
                if projected is None:
                    status, stdout, stderr = "error", "", "SDN schema projection failed"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "SDN permission/schema/endpoint unavailable"
        elif name == "pve-certificates-info":
            if status == "ok":
                projected = _safe_certificate_response(
                    stdout, getattr(self, "expected_management_host", ""))
                if projected is None:
                    status, stdout, stderr = "error", "", "Certificate metadata projection failed"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "Certificate metadata unavailable"
        elif name in ("nft-tables", "nft-ruleset"):
            if status == "ok":
                projected = (_safe_nft_tables(stdout) if name == "nft-tables"
                             else _safe_nft_ruleset(stdout))
                if projected is None:
                    status, stdout, stderr = "error", "", "Firewall metadata projection failed"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "Firewall metadata unavailable"
        if args in cert_commands:
            if status == "ok":
                projected = _safe_openssl_certificate_text(stdout)
                if projected is None:
                    status, stdout, stderr = "error", "", "Certificate text projection rejected"
                else:
                    private_raw_stdout = stdout
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "Certificate text unavailable"
        if args in journal_commands:
            if status == "ok":
                projected = _safe_journal_events(stdout)
                if projected is None:
                    status, stdout, stderr = "error", "", "Journal projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                # Diagnostic stderr can include unstructured source content.
                stdout, stderr = "", "Journal unavailable or incomplete"
        private_tasks: list[dict[str, Any]] | None = None
        private_task_total: int | None = None
        if _TASK_INDEX.fullmatch(name):
            if status == "ok":
                from .task_response import safe_task_total
                private_task_total = safe_task_total(stdout)
                node_match = re.fullmatch(r"/nodes/([A-Za-z0-9][A-Za-z0-9_.-]{0,100})/tasks", args[2])
                indexed = _safe_task_index(
                    stdout, expected_node=node_match.group(1) if node_match else None,
                    private_key=self._volume_join_key)
                if indexed is None:
                    status, stdout, stderr = "error", "", "PVE task page projection rejected"
                else:
                    stdout, private_tasks = indexed
                    stderr = ""
            else:
                stdout, stderr = "", "PVE task page unavailable"
        elif _TASK_DETAIL.fullmatch(name):
            if status == "ok":
                detail = _safe_task_detail(name, stdout)
                if detail is None:
                    status, stdout, stderr = "error", "", "PVE task detail projection rejected"
                else:
                    stdout, stderr = detail, ""
                    if name.startswith("backup-task-log-"):
                        from .privacy_projection import project_task_log_events
                        redacted_guest_events = project_task_log_events(
                            stdout, self._volume_join_key)
                        if redacted_guest_events is None:
                            status, stdout, stderr = "error", "", "Task guest projection rejected"
                        else:
                            # Only pre-sanitized event strings persist in
                            # process memory; evidence uses HMAC guest IDs.
                            private_raw_stdout = detail
                            stdout = redacted_guest_events
            else:
                stdout, stderr = "", "PVE task detail unavailable"
        if name in ("ha-current", "ha-resources", "replication-status", "ceph-health"):
            if status == "ok":
                from .pve_resilience import project_resilience_source
                projected = project_resilience_source(name, stdout)
                if projected is None:
                    status, stdout, stderr = "error", "", "Resilience metadata projection rejected"
                else:
                    stdout, stderr = projected, ""
            else:
                stdout, stderr = "", "PVE resilience GET unavailable"
        # One source route, one durable projection. Every command path
        # arriving here is in the closed evidence registry. Specialist
        # projectors above remain authoritative; still-unprojected sources
        # are deliberately recorded as an *uninterpreted* sealed envelope.
        from .evidence_routes import opaque_evidence, safe_evidence_name
        if evidence_route == "opaque":
            if private_raw_stdout is None:
                private_raw_stdout = stdout
            stdout = opaque_evidence(evidence_route) if status == "ok" else ""
        # Source-specific routes above already validated, bounded and
        # minimized successful *and partial* source data. In particular,
        # SMART status bits can be nonzero while its projected numeric
        # failure counters remain useful; do not erase those safe counters.
        # stderr is an untrusted output channel on *every* probe, including
        # otherwise safely projected successful commands. Never persist it.
        stderr = (
            "Untrusted subprocess diagnostics withheld"
            if stderr else ""
        )
        # Avoid node names, VMIDs, storage selectors, user realms and UPIDs
        # in argv metadata. Command identity is carried by its audited route,
        # not by reconstructing source selectors in saved evidence.
        stored_args = [args[0], "projection=" + evidence_route]
        # Keep historical non-sensitive redaction markers for evidence
        # interpretability, without storing any actual selector bytes.
        privacy_markers = {
            "pool-members": ("<redacted-pool>",),
            "backup-included": ("<redacted-job>",),
            "backup-job-detail": ("<redacted-job>",),
            "volume-detail": ("<redacted-volume>",),
            "prune-preview": ("<redacted-storage>", "<redacted-vmid>"),
            "storage-status": ("<redacted-storage>",),
            "snapshot-config": ("<redacted-snapshot>",),
            "task-detail": ("UPID:REDACTED-BOUND-PROBE",),
            "backup-content": ("<redacted-storage>",),
            "volume-content": ("<redacted-storage>",),
        }
        stored_args.extend(privacy_markers.get(evidence_route, ()))
        if name.startswith("token-metadata-"):
            stored_args.append("<redacted-principal>")
        stored_name = safe_evidence_name(name, evidence_route, self._volume_join_key)
        failure_kind = ("unavailable" if source_unavailable else
                        "postprocess-rejected" if capture_status == "ok" and status != "ok"
                        else "none" if status == "ok" else capture_failure)
        record = self.store.record(
            safe_category, stored_name, stored_args, status, stdout, stderr, rc,
            round(time.monotonic() - started, 3), OUTPUT_LIMIT,
            probe_type=probe_type, failure_kind=failure_kind
        )
        if private_auth_users is not None and status == "ok":
            # Ephemeral account selectors; never part of stored evidence.
            record["_private_user_index"] = private_auth_users
        if private_task_total is not None and status == "ok":
            record["_task_page_total"] = private_task_total
        if private_tasks is not None:
            # Used only for immediate GET detail selection; never in manifest,
            # report, evidence JSON or saved probe stdout.
            record["_private_task_index"] = private_tasks
        if volume_detail_target or prune_preview_target:
            # No downstream analyzer needs raw volume IDs or prune selectors.
            private_raw_stdout = None
        if private_raw_stdout is not None:
            # This transient in-memory analysis view restores historical
            # parser compatibility without writing raw source bytes to disk.
            record["_stdout"] = private_raw_stdout
            record["_privacy_projected"] = True
        return record

