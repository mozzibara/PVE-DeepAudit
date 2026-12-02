"""Fixed Linux sandbox launcher; never executes candidate on the host.

Only an operator-pinned root coordinator may select distinct non-root
test/runtime UIDs. Requires a dedicated reviewed rootfs, non-setuid bwrap
and fixed test suite, not the host root or an AI-writable checkout.
"""
from __future__ import annotations

import os
from pathlib import Path
import signal
import stat
import subprocess

from ops.worker import approval_issuer as issuer, autodeploy as gate

BWRAP = Path("/usr/bin/bwrap")
PRLIMIT = Path("/usr/bin/prlimit")
PYTHON = {"python311": "/usr/bin/python3.11", "python313": "/usr/bin/python3.13"}
ACTIONS = {"tests": "run_fixed.py", "security": "security_fixed.py",
           "health": "health_fixed.py", "probe": "probe_fixed.py"}
ROOTFS = Path("/opt/pve-deepaudit-trusted/sandbox-rootfs")
FIXED = Path("/opt/pve-deepaudit-trusted/fixed-suite")
TIMEOUT = {"tests": 600, "security": 180, "health": 30, "probe": 15}


def sandbox_command(rootfs: Path, candidate: Path, fixed: Path,
                    interpreter: str, action: str) -> list[str]:
    if (interpreter not in PYTHON or action not in ACTIONS or
            any(not isinstance(p, Path) or not p.is_absolute() or p == Path("/")
                for p in (rootfs, candidate, fixed))):
        raise gate.DeploymentDenied("Invalid sandbox request")
    return [str(BWRAP), "--unshare-all", "--unshare-user", "--unshare-net",
            "--disable-userns", "--die-with-parent", "--new-session",
            "--clearenv", "--cap-drop", "ALL", "--uid", "65534", "--gid", "65534",
            "--ro-bind", str(rootfs), "/", "--proc", "/proc", "--dev", "/dev",
            "--size", "268435456", "--tmpfs", "/tmp", "--tmpfs", "/run",
            "--ro-bind", str(fixed), "/fixed",
            "--ro-bind", str(candidate / "src"), "/fixed/src",
            "--chdir", "/fixed", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp",
            "--setenv", "PYTHONPATH", "/fixed/src:/fixed",
            "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            "--", PYTHON[interpreter], "-I", "-B", "/fixed/" + ACTIONS[action]]


def _check_rootfs(rootfs: Path) -> None:
    issuer._protected_dir(rootfs)
    if rootfs != ROOTFS:
        raise gate.DeploymentDenied("Dedicated rootfs not pinned")
    # A recursive bind must not import an operator's additional host mounts.
    from pathlib import PurePosixPath
    def unescape(value: str) -> str:
        import re
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)
    with open("/proc/self/mountinfo", encoding="utf-8") as mounts:
        for line in mounts:
            parts = line.split()
            if len(parts) < 6:
                raise gate.DeploymentDenied("Mount inventory invalid")
            path = PurePosixPath(unescape(parts[4]))
            if path != rootfs and path.is_relative_to(rootfs):
                raise gate.DeploymentDenied("Nested rootfs mount denied")
    for path in ("proc", "dev", "tmp", "run", "fixed"):
        child = rootfs / path
        if child.is_symlink() or not child.is_dir() or any(child.iterdir()):
            raise gate.DeploymentDenied("Rootfs mount point not empty")


def _tool(path: Path) -> None:
    gate._trusted_root_file(path)
    info = path.lstat()
    if info.st_mode & (stat.S_ISUID | stat.S_ISGID) or not info.st_mode & 0o111:
        raise gate.DeploymentDenied("Setuid or non-executable sandbox tool")


def run_fixed(candidate: Path, interpreter: str, action: str, *,
              uid: int, gid: int, fixed: Path = FIXED,
              rootfs: Path = ROOTFS) -> bool:
    """Run only fixed actions, under a different host UID with a closed mount set.

    The protected coordinator must additionally provide a resource-limited
    cgroup and independently review rootfs contents. No output is exported.
    """
    if (os.geteuid() != 0 or type(uid) is not int or type(gid) is not int or
            uid <= 0 or gid <= 0 or fixed != FIXED):
        raise gate.DeploymentDenied("Protected coordinator required")
    _tool(BWRAP)
    _tool(PRLIMIT)
    _check_rootfs(rootfs)
    issuer._protected_dir(fixed, recursive=True)
    issuer._protected_dir(candidate, recursive=True)
    if not (fixed / "src").is_dir() or any((fixed / "src").iterdir()):
        raise gate.DeploymentDenied("Fixed suite overlay point not empty")
    argv = [str(PRLIMIT), "--as=2147483648", "--nproc=64", "--nofile=128",
            "--fsize=33554432", "--core=0", "--cpu=600", "--"]
    argv += sandbox_command(rootfs, candidate, fixed, interpreter, action)
    try:
        with subprocess.Popen(argv, user=uid, group=gid, extra_groups=[],
                              umask=0o077, cwd="/", start_new_session=True,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, close_fds=True) as proc:
            try:
                return proc.wait(timeout=TIMEOUT[action]) == 0
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.kill()
                proc.wait()
                return False
    except OSError:
        return False
