"""Actual disposable GitHub-hosted Linux cgroup test. Never run on PVE.

The workflow launches this as a bounded transient service with Delegate=yes.
Only that service's own descendant fixture hierarchy may be modified.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    require(os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and not Path("/etc/pve").exists(),
            "Only disposable GitHub-hosted non-PVE fixture permitted")
    group = "/system.slice/pve-deepaudit-local-ci.service"
    require(Path("/proc/self/cgroup").read_text().strip() == "0::" + group,
            "Not inside exact delegated fixture service")
    parent = Path("/sys/fs/cgroup") / group.lstrip("/")
    require((parent / "cgroup.procs").read_text().split() == [str(os.getpid())],
            "Fixture service contains unexpected processes")
    require({"cpu", "memory", "pids"} <= set((parent / "cgroup.controllers").read_text().split()),
            "Fixture controllers unavailable")
    supervisor = parent / "supervisor"
    supervisor.mkdir()
    (supervisor / "cgroup.procs").write_text(str(os.getpid()))
    require(not (parent / "cgroup.procs").read_text().strip(), "Fixture parent not empty")
    (parent / "cgroup.subtree_control").write_text("+cpu +memory +pids")
    dedicated = parent / "audit-parent"
    dedicated.mkdir()
    (dedicated / "cgroup.subtree_control").write_text("+cpu +memory +pids")
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from pve_deepaudit import local_audit as audit
    with tempfile.TemporaryDirectory(prefix="local-cgroup-fixture-") as output:
        with patch.object(audit, "CGROUP_PARENT", dedicated), audit._cgroup_session() as boundary:
            leaf = Path(os.readlink(f"/proc/self/fd/{boundary.fd}"))
            require(leaf.parent == dedicated, "Wrong audit leaf")
            for control, expected in audit.CGROUP_LIMITS.items():
                require(audit._control_read(boundary.fd, control) == expected, "Actual limit mismatch")
            token = audit._BOUNDARY.set(boundary)
            fd = audit._private_dir(Path(output))
            try:
                # Fixed synthetic Python; no PVE, guest, network or storage commands.
                program = ("from pathlib import Path; "
                           "assert Path('/proc/self/cgroup').read_text().strip() == " +
                           repr("0::" + str(leaf).removeprefix("/sys/fs/cgroup")) + "; print('joined')")
                result = audit._capture(fd, "join", (sys.executable, "-I", "-B", "-c", program),
                                        timeout=5, cap=4096, reserve=0, segment_bytes=4096)
                require(result["state"] == "SUCCESS" and not boundary.populated(), "Actual join failed")
                require((Path(output) / "join.stdout.part-0000.bin").read_bytes() == b"joined\n", "Actual join proof absent")
                # Child explicitly escapes its POSIX process group, but not the
                # cgroup. Parent exits and closes the capture pipes. It must
                # not be classified as completed merely because wait() succeeded.
                program = ("import subprocess; "
                           "subprocess.Popen(['/usr/bin/sleep','20'], start_new_session=True, "
                           "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); print('descendant')")
                result = audit._capture(fd, "escape", (sys.executable, "-I", "-B", "-c", program),
                                        timeout=5, cap=4096, reserve=0, segment_bytes=4096)
                require(result["state"] == "PROCESS_GROUP_UNCERTAIN" and not boundary.populated(),
                        "setsid descendant not detected/contained")
                # Bounded actual PID controller pressure: at most 70 attempts,
                # all children are short-lived sleep fixtures in this leaf.
                before = audit._control_fields(boundary.fd, "pids.events").get("max", 0)
                program = '''import errno, subprocess
children=[]
denied=False
try:
    for _ in range(70):
        try: children.append(subprocess.Popen(['/usr/bin/sleep','15'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
        except OSError as exc:
            if exc.errno != errno.EAGAIN: raise
            denied=True
            break
    assert denied and len(children) < 64
    print('pid-limit-denied')
finally:
    for child in children: child.terminate()
    for child in children: child.wait(timeout=2)
'''
                result = audit._capture(fd, "pids", (sys.executable, "-I", "-B", "-c", program),
                                        timeout=10, cap=4096, reserve=0, segment_bytes=4096)
                require(result["state"] == "SUCCESS" and not boundary.populated(), "PID pressure fixture failed")
                require(audit._control_fields(boundary.fd, "pids.events").get("max", 0) > before, "Kernel PID denial not observed")
                require((Path(output) / "pids.stdout.part-0000.bin").read_bytes() == b"pid-limit-denied\n", "PID limit proof absent")
            finally:
                os.close(fd)
                audit._BOUNDARY.reset(token)
        require(not any(p.is_dir() for p in dedicated.iterdir()), "Audit leaf not cleaned")
    dedicated.rmdir()
    print(json.dumps({"status": "ACTUAL_LOCAL_CGROUP_FIXTURE_VERIFIED", "attach_before_exec": True,
                      "setsid_descendant_detected_and_killed": True, "kernel_pid_denial_observed": True,
                      "memory_cpu_limit_readback": True, "memory_pressure_test": False,
                      "cpu_300s_pressure_test": False, "guest_execution_contained": False,
                      "actual_pve": False, "installation_authorized": False}, sort_keys=True))


if __name__ == "__main__":
    main()
