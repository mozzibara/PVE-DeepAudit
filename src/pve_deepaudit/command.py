"""Closed command policy. No shell, templates, or arbitrary user commands."""
from __future__ import annotations

import re
import shutil
import subprocess
import time
from typing import Any

SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TIMEOUT = 20
OUTPUT_LIMIT = 120_000

STATIC = {
    ("pveversion", "-v"),
    ("hostname",),
    ("uname", "-a"),
    ("qm", "list"),
    ("pct", "list"),
    ("pvesm", "status"),
    ("lsblk", "-J", "-o", "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL"),
    ("df", "-P"),
    ("free", "-b"),
    ("ip", "-j", "addr"),
    ("ip", "-j", "route"),
    ("ss", "-tuln"),
    ("systemctl", "--failed", "--no-pager", "--plain"),
    ("journalctl", "--no-pager", "-p", "warning", "-n", "200"),
    ("zpool", "status", "-x"),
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
PVE_PATHS = (
    r"/cluster/resources",
    r"/cluster/backup",
    r"/cluster/firewall/options",
    rf"/nodes/{NODE}/status",
    rf"/nodes/{NODE}/storage",
    rf"/nodes/{NODE}/tasks",
    rf"/nodes/{NODE}/qemu/{VMID}/config",
    rf"/nodes/{NODE}/lxc/{VMID}/config",
    rf"/nodes/{NODE}/qemu/{VMID}/agent/get-osinfo",
)
PVE_OPTIONS = {
    ("--output-format", "json"),
    ("--type", "vm", "--output-format", "json"),
    ("--typefilter", "vzdump", "--limit", "200", "--output-format", "json"),
}


def allowed(argv: tuple[str, ...], *, guest_enabled: bool = False) -> bool:
    if argv in STATIC:
        return True
    if len(argv) == 3 and argv[:2] == ("smartctl", "-a"):
        return bool(re.fullmatch(r"/dev/(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", argv[2]))
    if len(argv) == 3 and argv[:2] == ("nvme", "smart-log"):
        return bool(re.fullmatch(r"/dev/nvme[0-9]+n[0-9]+", argv[2]))
    if len(argv) >= 4 and argv[0:2] == ("pvesh", "get"):
        return (any(re.fullmatch(p, argv[2]) for p in PVE_PATHS)
                and argv[3:] in PVE_OPTIONS)
    if len(argv) >= 5 and argv[:2] == ("pct", "exec") and guest_enabled:
        return (bool(re.fullmatch(VMID, argv[2]))
                and argv[3] == "--" and argv[4:] in GUEST_PROBES)
    return False


class SafeRunner:
    def __init__(self, store: Any, *, guest_enabled: bool = False,
                 timeout: int = TIMEOUT) -> None:
        self.store = store
        self.guest_enabled = guest_enabled
        self.timeout = max(1, min(timeout, 120))

    def run(self, category: str, name: str, args: tuple[str, ...]) -> dict[str, Any]:
        if not allowed(args, guest_enabled=self.guest_enabled):
            raise ValueError("Command rejected by immutable read-only policy")
        binary = shutil.which(args[0], path=SAFE_PATH)
        status = "unavailable"
        stdout = ""
        stderr = ""
        rc = None
        started = time.monotonic()
        if binary:
            try:
                p = subprocess.run(
                    [binary, *args[1:]], shell=False, capture_output=True,
                    text=True, errors="replace", timeout=self.timeout,
                    env={"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C",
                         "SYSTEMD_PAGER": "cat", "PAGER": "cat"},
                    check=False,
                )
                stdout, stderr, rc = p.stdout, p.stderr, p.returncode
                status = "ok" if rc == 0 else "error"
            except subprocess.TimeoutExpired as exc:
                status = "timeout"
                stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            except OSError as exc:
                status, stderr = "error", str(exc)
        else:
            stderr = "Executable not installed or not found on safe system PATH"
        return self.store.record(
            category, name, list(args), status, stdout, stderr, rc,
            round(time.monotonic() - started, 3), OUTPUT_LIMIT
        )
