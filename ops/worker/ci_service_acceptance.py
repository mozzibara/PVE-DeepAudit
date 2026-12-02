"""Exercise the existing service resource contract in disposable CI only.

ExecStart is substituted with a fixed synthetic probe; all Service settings
are taken from the existing example. No production unit is installed/enabled.
"""
import configparser
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import time

TRUSTED = Path("/opt/pve-deepaudit-trusted")
ROOT = Path("/var/lib/pve-deepaudit-attestor")
UNIT = TRUSTED / "ops/worker/prepare-worker.service.example"
UID = 39101
TMP_SENTINEL = Path('/tmp/pve-deepaudit-ci-private-tmp-sentinel')
HOME_SENTINEL = Path('/root/pve-deepaudit-ci-protected-home-sentinel')
EXPECTED = {
    "Type": "oneshot", "User": "root", "Group": "root",
    "UMask": "0077", "NoNewPrivileges": "yes", "PrivateTmp": "yes",
    "ProtectSystem": "strict", "ProtectHome": "yes",
    "ReadWritePaths": str(ROOT), "TasksMax": "128", "MemoryMax": "2G",
    "CPUQuota": "200%", "TimeoutStartSec": "1800",
}
ENTRY = "/usr/bin/python3 -I -B /opt/pve-deepaudit-trusted/operator_entry.py prepare"


def settings(path):
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str
    parser.read_string(path.read_text(encoding="utf-8"))
    if set(parser.sections()) != {"Unit", "Service"}:
        raise ValueError("Unexpected unit sections")
    service = dict(parser["Service"])
    if service.pop("ExecStart", None) != ENTRY or service != EXPECTED:
        raise ValueError("Service example changed; resource acceptance requires review")
    return service


def guard():
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists()):
        raise RuntimeError("Disposable hosted Linux only")


def kernel_limits():
    lines = Path("/proc/self/cgroup").read_text().splitlines()
    entries = [line[3:] for line in lines if line.startswith("0::")]
    if len(entries) != 1 or not entries[0].endswith("/pve-deepaudit-ci-resource-probe.service"):
        raise RuntimeError("Expected actual cgroup v2 service")
    cgroup = Path("/sys/fs/cgroup") / entries[0].lstrip("/")
    memory = int((cgroup / "memory.max").read_text())
    tasks = int((cgroup / "pids.max").read_text())
    quota, period = map(int, (cgroup / "cpu.max").read_text().split())
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    if memory != 2*1024**3 or tasks != 128 or period <= 0 or quota != 2*period or status["NoNewPrivs"].strip() != "1":
        raise RuntimeError("Effective resource limits differ from service example")
    return {"memory_max_bytes": memory, "tasks_max": tasks, "cpu_quota_percent": 200, "no_new_privileges": True}


def probe():
    guard()
    if Path(__file__).resolve() != TRUSTED / "ops/worker/ci_service_acceptance.py":
        raise RuntimeError("Protected fixture entrypoint required")
    sys.path[:0] = [str(TRUSTED / "src"), str(TRUSTED)]
    from ops.worker import isolated_runner as sandbox
    result = kernel_limits()
    if TMP_SENTINEL.exists() or HOME_SENTINEL.exists():
        raise RuntimeError("Service private tmp/home boundary failed")
    # Root in the service mount namespace must not be able to write trusted
    # source. Only an empty fixture file is attempted, never an existing file.
    target = TRUSTED / ".ci-service-write-probe"
    try:
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError as exc:
        if exc.errno != errno.EROFS:
            raise
    else:
        os.close(fd)
        target.unlink()
        raise RuntimeError("Trusted tree writable in service")
    writable = ROOT / ".ci-service-write-probe"
    fd = os.open(writable, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    writable.unlink()
    source = ROOT / "baseline-source"
    for interpreter in sandbox.PYTHON:
        for action in ("probe", "health"):
            if not sandbox.run_fixed(source, interpreter, action, uid=UID, gid=UID):
                raise RuntimeError("Real service sandbox probe or health failed")
    # Actual bounded child timeout, using the existing exact fixed test suite.
    # Only the disposable fixture changes the in-memory time limit; the
    # production TIMEOUT policy and fixed suite remain unchanged.
    from unittest.mock import patch
    started = time.monotonic()
    with patch.dict(sandbox.TIMEOUT, {"tests": 1}):
        if sandbox.run_fixed(source, "python311", "tests", uid=UID, gid=UID):
            raise RuntimeError("Expected actual test timeout")
    elapsed = time.monotonic() - started
    if not 0.9 <= elapsed <= 15:
        raise RuntimeError("Timeout path not observed")
    rel = next(line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::"))
    procs = Path("/sys/fs/cgroup") / rel.lstrip("/") / "cgroup.procs"
    for _ in range(30):
        if {int(p) for p in procs.read_text().split()} <= {os.getpid()}:
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("Timed-out sandbox descendants survived")
    print(json.dumps({**result, "status":"ACTUAL_SERVICE_RESOURCE_BOUNDARY_VERIFIED",
          "trusted_tree_readonly":True,"attestor_writable":True,
          "actual_bwrap":True,"both_interpreters":True,
          "actual_sandbox_timeout":True,"timed_out_descendants_gone":True,
          "private_tmp":True,"protected_home":True,
          "production_service_started":False,"installation_authorized":False},sort_keys=True),flush=True)


def run():
    guard()
    service = settings(UNIT)
    # Transient service, not a persistent unit and never enabled.
    args = ["/usr/bin/systemd-run", "--unit=pve-deepaudit-ci-resource-probe",
            "--wait", "--pipe", "--collect", "--quiet",
            "--setenv=GITHUB_ACTIONS=true", "--setenv=RUNNER_ENVIRONMENT=github-hosted"]
    args += ["--property="+key+"="+value for key,value in service.items()]
    args += ["/usr/bin/python3","-I","-B",str(TRUSTED/"ops/worker/ci_service_acceptance.py")]
    # Synthetic sentinels only in a fresh hosted VM. Never overwrite an
    # existing path or leave the fixture after a successful/failed service.
    created = []
    try:
        for path in (TMP_SENTINEL, HOME_SENTINEL):
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            created.append(path)
        subprocess.run(args, check=True, timeout=180, stdin=subprocess.DEVNULL,
                       env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    finally:
        for path in reversed(created):
            path.unlink()


if __name__ == "__main__":
    probe()
