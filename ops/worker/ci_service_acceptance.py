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

TRUSTED = Path("/opt/pve-deepaudit-trusted")
ROOT = Path("/var/lib/pve-deepaudit-attestor")
UNIT = TRUSTED / "ops/worker/prepare-worker.service.example"
UID = 39101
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
    print(json.dumps({**result, "status":"ACTUAL_SERVICE_RESOURCE_BOUNDARY_VERIFIED",
          "trusted_tree_readonly":True,"attestor_writable":True,
          "actual_bwrap":True,"both_interpreters":True,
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
    subprocess.run(args, check=True, timeout=180, stdin=subprocess.DEVNULL,
                   env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})


if __name__ == "__main__":
    probe()
