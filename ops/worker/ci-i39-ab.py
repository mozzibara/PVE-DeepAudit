#!/usr/bin/env python3
"""One-shot hosted CI timing experiment; not acceptance or deployment authority."""
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

PINS = (("I38", "68566a547059dadf6ab33ff402c7eceac9dff9a0", 2642),
        ("I39", "d7add155b37f6ef707abde9a38aabf3db129fec9", 2647))
UID = 39101
ID = re.compile(r"test_[A-Za-z0-9_]+\.[A-Za-z0-9_]+\.test_[A-Za-z0-9_]+\Z")
# Run the exact pinned entry point. Observe only the outer TextTestRunner.
# Restore the original runner before executing tests (including nested runners).
INSTRUMENT = r'''
import json, runpy, sys, time, unittest
original = unittest.TextTestRunner
class Timing(unittest.TextTestResult):
    def startTest(self, test):
        super().startTest(test)
        self._ab_start = time.monotonic_ns()
        print("AB " + json.dumps(["start", test.id()]), flush=True)
    def stopTest(self, test):
        print("AB " + json.dumps(["end", test.id(), time.monotonic_ns()-self._ab_start]), flush=True)
        super().stopTest(test)
    def stopTestRun(self):
        print("AB " + json.dumps(["finish", self.testsRun, len(self.failures), len(self.errors), len(self.skipped), len(self.expectedFailures), len(self.unexpectedSuccesses)]), flush=True)
        super().stopTestRun()
class Outer(original):
    def __init__(self, *args, **kwargs):
        if sys._getframe(1).f_code.co_filename == "/fixed/run_fixed.py":
            unittest.TextTestRunner = original
            kwargs["resultclass"] = Timing
        super().__init__(*args, **kwargs)
unittest.TextTestRunner = Outer
runpy.run_path("/fixed/run_fixed.py", run_name="__main__")
'''


def summary(stream):
    modules, timings = {}, []
    completed = 0
    active = None
    finish = None
    invalid = 0
    for line in stream:
        if not line.startswith(b"AB "):
            continue  # Never export fixture stdout, stderr or tracebacks.
        try:
            if len(line) > 512:
                raise ValueError
            a = json.loads(line[3:])
            if (type(a) is list and len(a) == 2 and a[0] == "start" and
                    isinstance(a[1], str) and ID.fullmatch(a[1]) and
                    active is None and completed < 5000 and finish is None):
                active = a[1]
            elif (type(a) is list and len(a) == 3 and a[0] == "end" and
                    isinstance(a[1], str) and a[1] == active and type(a[2]) is int and
                    0 <= a[2] <= 600_000_000_000 and finish is None):
                name, elapsed = a[1:]
                completed += 1
                active = None
                row = modules.setdefault(name.split(".")[0], [0, 0])
                row[0] += 1
                row[1] += elapsed
                timings.append((elapsed, name))
            elif (type(a) is list and len(a) == 7 and a[0] == "finish" and
                    all(type(v) is int and 0 <= v <= 5000 for v in a[1:]) and finish is None):
                finish = a[1:]
            else:
                raise ValueError
        except (ValueError, TypeError, UnicodeError):
            invalid += 1
    return {"completed": completed, "last_unfinished": active,
            "finish_counts": finish, "invalid_metric_rows": invalid,
            "modules": {k: {"count": v[0], "wall_ns": v[1]} for k, v in sorted(modules.items())},
            "slowest": [[n, t] for t, n in sorted(timings, reverse=True)[:10]]}


def cgroup_sample():
    """Runner cgroup counters, not sandbox-exclusive attribution."""
    out = {}
    try:
        path = next(x.split(":", 2)[2] for x in Path("/proc/self/cgroup").read_text().splitlines() if x.startswith("0::"))
        base = Path("/sys/fs/cgroup")
        group = (base / path.lstrip("/")).resolve()
        if not group.is_relative_to(base):
            return out
        for filename, keys in (("cpu.stat", {"usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled", "throttled_usec"}),
                               ("memory.events", {"high", "max", "oom", "oom_kill"})):
            try:
                for line in (group / filename).read_text().splitlines():
                    k, v = line.split()
                    if k in keys:
                        out[filename + "." + k] = int(v)
            except (OSError, ValueError):
                pass
        for filename in ("memory.current", "memory.peak"):
            try:
                out[filename] = int((group / filename).read_text())
            except (OSError, ValueError):
                pass
        try:
            for line in (group / "io.stat").read_text().splitlines():
                for field in line.split()[1:]:
                    k, v = field.split("=")
                    if k in {"rbytes", "wbytes", "rios", "wios"}:
                        out["io.stat." + k] = out.get("io.stat." + k, 0) + int(v)
        except (OSError, ValueError):
            pass
        for filename in ("cpu.pressure", "io.pressure", "memory.pressure"):
            try:
                for line in (group / filename).read_text().splitlines():
                    fields = line.split()
                    if fields[0] in {"some", "full"}:
                        out[filename + "." + fields[0]] = int(next(x.split("=")[1] for x in fields[1:] if x.startswith("total=")))
            except (OSError, ValueError, StopIteration):
                pass
    except (OSError, ValueError, StopIteration):
        pass
    return out


def measured(ci, sandbox, issuer, source):
    # Same sandbox command and prlimit values as I38/I39 run_fixed. No output
    # from the tested code is published; only validated fixture timing rows.
    sandbox._tool(sandbox.BWRAP)
    sandbox._tool(sandbox.PRLIMIT)
    sandbox._check_rootfs(sandbox.ROOTFS)
    for p in (sandbox.FIXED, source):
        issuer._protected_dir(p, recursive=True)
    if not (sandbox.FIXED / "src").is_dir() or any((sandbox.FIXED / "src").iterdir()):
        raise RuntimeError("Fixed overlay invalid")
    cmd = [str(sandbox.PRLIMIT), "--as=2147483648", "--nproc=64", "--nofile=128",
           "--fsize=33554432", "--core=0", "--cpu=600", "--"]
    cmd += sandbox.sandbox_command(sandbox.ROOTFS, source, sandbox.FIXED, "python311", "tests")
    if cmd[-1] != "/fixed/run_fixed.py" or sandbox.TIMEOUT["tests"] != 600:
        raise RuntimeError("Unexpected pinned test boundary")
    cmd[-1:] = ["-c", INSTRUMENT]
    before = cgroup_sample()
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic_ns()
    timed_out = False
    with tempfile.TemporaryFile() as out:
        with subprocess.Popen(cmd, user=UID, group=UID, extra_groups=[], umask=0o077, cwd="/",
                              start_new_session=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                              stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL,
                              close_fds=True) as proc:
            try:
                rc = proc.wait(timeout=600)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.kill()
                rc = proc.wait()
        wall = time.monotonic_ns() - started
        after_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        after = cgroup_sample()
        out.seek(0)
        details = summary(iter(out.readline, b""))
    counters = {k: after[k] - v for k, v in before.items() if k in after and k not in {"memory.current", "memory.peak"}}
    return {**details, "wall_ns": wall, "returncode": rc, "timeout": timed_out,
            "child_user_seconds": round(after_usage.ru_utime - usage.ru_utime, 6),
            "child_system_seconds": round(after_usage.ru_stime - usage.ru_stime, 6),
            "child_io_blocks": [after_usage.ru_inblock - usage.ru_inblock, after_usage.ru_oublock - usage.ru_oublock],
            "child_context_switches": [after_usage.ru_nvcsw - usage.ru_nvcsw, after_usage.ru_nivcsw - usage.ru_nivcsw],
            "children_maxrss_kib_cumulative": after_usage.ru_maxrss,
            "runner_cgroup_delta": counters,
            "runner_memory_samples": {k: [before.get(k), after.get(k)] for k in ("memory.current", "memory.peak")}}


def main():
    repo = Path(__file__).resolve().parents[2]
    sys.path[:0] = [str(repo / "src"), str(repo)]
    from ops.worker import ci_runtime_acceptance as ci, coordinator as co, isolated_runner as sandbox, pipeline, approval_issuer as issuer
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true" or
            os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or
            os.environ.get("GITHUB_REF") != "refs/heads/diagnostic/i39-protected-ab" or len(sys.argv) != 5 or
            Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists() or co.TRUSTED.exists() or co.ROOT.exists()):
        raise RuntimeError("Clean disposable diagnostic hosted runner only")
    opt = Path("/opt")
    meta = opt.lstat()
    if not stat.S_ISDIR(meta.st_mode):
        raise RuntimeError("Invalid /opt")
    if meta.st_uid != 0 or meta.st_mode & 0o022:
        os.chown(opt, 0, 0)
        opt.chmod(stat.S_IMODE(meta.st_mode) & ~0o022)
    issuer._protected_dir(opt)
    ci.mkdir(co.TRUSTED)
    ci.mkdir(co.ROOT)
    ci.execute(["/usr/sbin/groupadd", "--gid", UID, "pve-ci-test"])
    ci.execute(["/usr/sbin/useradd", "--uid", UID, "--gid", UID, "--no-create-home", "--no-log-init", "--shell", "/usr/sbin/nologin", "--home-dir", "/nonexistent", "pve-ci-test"])
    ci.build_rootfs({"python311": sys.argv[1], "python313": sys.argv[2]})
    ci.add_fixture_tools(sandbox.ROOTFS)
    root_digest = co.rootfs_digest(sandbox.ROOTFS)
    ci.require(bool(root_digest), "same closed diagnostic rootfs")
    print("AB_ENV " + json.dumps({"scope": "diagnostic_only", "interpreter": "python311", "affinity_cpu_count": len(os.sched_getaffinity(0)), "rootfs_sha256": root_digest, "order": ["I38", "I39"], "limit_seconds": 600}), flush=True)
    valid = True
    for (label, commit, count), kit_path in zip(PINS, sys.argv[3:]):
        kit = Path(kit_path)
        pins = json.loads((kit / "pins.json").read_bytes())
        if pins["commit"] != commit:
            raise RuntimeError("Wrong diagnostic commit")
        source = co.ROOT / ("source-" + label)
        ci.mkdir(source)
        shutil.copytree(kit / "trusted/src", source / "src")
        shutil.copytree(kit / "fixed-suite", sandbox.FIXED)
        ci.protected_tree(source)
        ci.protected_tree(sandbox.FIXED)
        ci.require(pipeline.fixed_suite_digest(sandbox.FIXED) == pins["fixed_suite_sha256"], "exact " + label + " fixed digest")
        ci.require(co.rootfs_digest(sandbox.ROOTFS) == root_digest, "same " + label + " rootfs")
        probe = sandbox.run_fixed(source, "python311", "probe", uid=UID, gid=UID)
        security = probe and sandbox.run_fixed(source, "python311", "security", uid=UID, gid=UID)
        record = {"case": label, "commit": commit, "fixed_suite_sha256": pins["fixed_suite_sha256"], "expected_count": count,
                  "probe": probe, "security": security, "acceptance_authority": False}
        if security:
            record.update(measured(ci, sandbox, issuer, source))
            # A timeout is a measured diagnostic result, not a passing test.
            record["complete_success"] = (record["returncode"] == 0 and not record["timeout"] and record["completed"] == count and record["finish_counts"] == [count, 0, 0, 0, 0, 0] and record["invalid_metric_rows"] == 0)
            valid &= record["invalid_metric_rows"] == 0 and (record["timeout"] and record["completed"] > 0 or record["complete_success"])
        else:
            valid = False
        print("AB_RESULT " + json.dumps(record, sort_keys=True), flush=True)
        # No concurrent execution; remove only the disposable pinned copy.
        sandbox.FIXED.rename(co.TRUSTED / ("fixed-" + label))
    print("AB_DIAGNOSTIC_END " + json.dumps({"comparison_record_valid": bool(valid), "acceptance_authority": False}), flush=True)
    return 0 if valid else 2


if __name__ == "__main__":
    raise SystemExit(main())
