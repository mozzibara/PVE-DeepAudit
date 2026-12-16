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
import tempfile
import time

from ops.worker import approval_issuer as issuer, autodeploy as gate

BWRAP = Path("/usr/bin/bwrap")
PRLIMIT = Path("/usr/bin/prlimit")
PYTHON = {"python311": "/usr/bin/python3.11", "python313": "/usr/bin/python3.13"}
ACTIONS = {"tests": "run_fixed.py", "security": "security_fixed.py",
           "health": "health_fixed.py", "probe": "probe_fixed.py",
           "runtime": "runtime_fixed.py"}
ROOTFS = Path("/opt/pve-deepaudit-trusted/sandbox-rootfs")
FIXED = Path("/opt/pve-deepaudit-trusted/fixed-suite")
TIMEOUT = {"tests": 600, "security": 180, "health": 30, "probe": 15, "runtime": 30}


def sandbox_command(rootfs: Path, candidate: Path, fixed: Path,
                    interpreter: str, action: str, *, input_dir: Path | None = None) -> list[str]:
    if (interpreter not in PYTHON or action not in ACTIONS or
            any(not isinstance(p, Path) or not p.is_absolute() or p == Path("/")
                for p in (rootfs, candidate, fixed))):
        raise gate.DeploymentDenied("Invalid sandbox request")
    if ((action == "runtime") != (input_dir is not None) or
            (input_dir is not None and (not isinstance(input_dir, Path) or
                                       not input_dir.is_absolute() or input_dir == Path("/")))):
        raise gate.DeploymentDenied("Projected input required only for runtime")
    command = [str(BWRAP), "--unshare-all", "--unshare-user", "--unshare-net",
            "--disable-userns", "--die-with-parent", "--new-session",
            "--clearenv", "--cap-drop", "ALL", "--uid", "65534", "--gid", "65534",
            "--ro-bind", str(rootfs), "/", "--proc", "/proc", "--dev", "/dev",
            "--perms", "1777", "--size", "268435456", "--tmpfs", "/tmp",
            "--size", "16777216", "--tmpfs", "/run",
            "--ro-bind", str(fixed), "/fixed",
            "--ro-bind", str(candidate / "src"), "/fixed/src",
            "--chdir", "/fixed", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp",
            "--setenv", "PYTHONPATH", "/fixed/src:/fixed",
            "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            ]
    if input_dir is not None:
        command += ["--ro-bind", str(input_dir), "/input"]
    return command + ["--", PYTHON[interpreter], "-I", "-B", "/fixed/" + ACTIONS[action]]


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
    for path in ("proc", "dev", "tmp", "run", "fixed", "input"):
        child = rootfs / path
        if child.is_symlink() or not child.is_dir() or any(child.iterdir()):
            raise gate.DeploymentDenied("Rootfs mount point not empty")


def _tool(path: Path) -> None:
    gate._trusted_root_file(path)
    info = path.lstat()
    if info.st_mode & (stat.S_ISUID | stat.S_ISGID) or not info.st_mode & 0o111:
        raise gate.DeploymentDenied("Setuid or non-executable sandbox tool")


def _fixed_failure(interpreter, action, reason, status=None):
    # Emit only trusted, bounded classifications on hosted CI. Never export
    # candidate stdout/stderr or change the boolean admission contract.
    if (os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"):
        try:
            print("FIXED_SUITE_FAILURE", interpreter, action, reason,
                  status if status is not None else "-", flush=True)
        except OSError:
            pass
    return False


def _fixed_timing(interpreter, action, started_ns, outcome):
    # Trusted parent clock only. No child output, no new acceptance condition.
    if (os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"):
        try:
            print("FIXED_SUITE_TIMING", interpreter, action, outcome,
                  (time.monotonic_ns() - started_ns) // 1_000_000,
                  TIMEOUT[action] * 1000, flush=True)
        except OSError:
            pass


def run_fixed(candidate: Path, interpreter: str, action: str, *,
              uid: int, gid: int, fixed: Path = FIXED,
              rootfs: Path = ROOTFS) -> bool:
    """Run only fixed actions, under a different host UID with a closed mount set.

    The protected coordinator must additionally provide a resource-limited
    cgroup and independently review rootfs contents. No output is exported.
    """
    if (os.geteuid() != 0 or type(uid) is not int or type(gid) is not int or
            uid <= 0 or gid <= 0 or fixed != FIXED or action == "runtime"):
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
    started_ns, outcome = time.monotonic_ns(), "ABORTED"
    try:
        with subprocess.Popen(argv, user=uid, group=gid, extra_groups=[],
                              umask=0o077, cwd="/", start_new_session=True,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, close_fds=True) as proc:
            try:
                rc = proc.wait(timeout=TIMEOUT[action])
                outcome = "PASS" if rc == 0 else "SIGNAL" if rc < 0 else "NONZERO_EXIT"
                return True if rc == 0 else _fixed_failure(interpreter, action, outcome, rc)
            except subprocess.TimeoutExpired:
                outcome = "WALL_TIMEOUT"
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.kill()
                proc.wait()
                return _fixed_failure(interpreter, action, "WALL_TIMEOUT")
    except OSError:
        outcome = "OS_ERROR"
        return _fixed_failure(interpreter, action, outcome)
    finally:
        _fixed_timing(interpreter, action, started_ns, outcome)


def run_projected(candidate: Path, input_dir: Path, *, uid: int, gid: int) -> bytes:
    """Fixed advisory-only runtime; return bounded bytes to the trusted parser."""
    if (os.geteuid() != 0 or type(uid) is not int or type(gid) is not int or
            uid <= 0 or gid <= 0):
        raise gate.DeploymentDenied("Protected runtime coordinator required")
    _tool(BWRAP)
    _tool(PRLIMIT)
    _check_rootfs(ROOTFS)
    for p in (candidate, FIXED, input_dir):
        issuer._protected_dir(p, recursive=True)
    if (not (FIXED / "src").is_dir() or any((FIXED / "src").iterdir()) or
            sorted(x.name for x in input_dir.iterdir()) != ["projected.json"] or
            not 0 < (input_dir / "projected.json").stat().st_size <= 4096):
        raise gate.DeploymentDenied("Invalid closed runtime input")
    argv = [str(PRLIMIT), "--as=536870912", "--nproc=16", "--nofile=64",
            "--fsize=8192", "--core=0", "--cpu=30", "--"]
    argv += sandbox_command(ROOTFS, candidate, FIXED, "python311", "runtime",
                            input_dir=input_dir)
    with tempfile.TemporaryFile() as out:
        try:
            with subprocess.Popen(argv, user=uid, group=gid, extra_groups=[],
                                  umask=0o077, cwd="/", start_new_session=True,
                                  env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                  stdin=subprocess.DEVNULL, stdout=out,
                                  stderr=subprocess.DEVNULL, close_fds=True) as proc:
                try:
                    status = proc.wait(timeout=TIMEOUT["runtime"])
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.kill()
                    proc.wait()
                    raise gate.DeploymentDenied("Runtime timed out") from None
        except OSError:
            raise gate.DeploymentDenied("Runtime unavailable") from None
        out.seek(0)
        data = out.read(4097)
        if status != 0 or not 0 < len(data) <= 4096:
            raise gate.DeploymentDenied("Runtime failed or exceeded output budget")
        return data
