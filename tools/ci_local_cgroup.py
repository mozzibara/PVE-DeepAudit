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


def pressure_fixtures(audit, dedicated, output):
    """Two bounded, independent leaves; never exhaust the service parent."""
    fd = audit._private_dir(Path(output))
    try:
        limits = {**audit.CGROUP_LIMITS, "memory.max": str(64 * 1024**2)}
        with patch.object(audit, "CGROUP_PARENT", dedicated), patch.object(audit, "CGROUP_LIMITS", limits), audit._cgroup_session() as boundary:
            require(audit._control_read(boundary.fd, "memory.max") == limits["memory.max"], "Short memory fixture limit mismatch")
            before = audit._control_fields(boundary.fd, "memory.events").get("oom_kill", 0)
            token = audit._BOUNDARY.set(boundary)
            try:
                program = ("pages=[]\nfor _ in range(24):\n b=bytearray(8*1024**2)\n"
                           " for i in range(0,len(b),4096): b[i]=1\n pages.append(b)\n"
                           "raise AssertionError('memory limit did not stop allocation')")
                result = audit._capture(fd, "memory-pressure", (sys.executable, "-I", "-B", "-c", program),
                                        timeout=8, cap=4096, reserve=0, segment_bytes=4096)
                require(result["state"] == "SIGNALLED" and result["execution_uncertain"] and not boundary.populated(),
                        "OOM termination must remain uncertain and contained")
                require(audit._control_fields(boundary.fd, "memory.events").get("oom_kill", 0) > before,
                        "Kernel OOM kill not observed")
            finally:
                audit._BOUNDARY.reset(token)
        budget = 200000
        with patch.object(audit, "CGROUP_PARENT", dedicated), patch.object(audit, "CPU_BUDGET_USEC", budget), audit._cgroup_session() as boundary:
            token = audit._BOUNDARY.set(boundary)
            try:
                result = audit._capture(fd, "cpu-pressure", (sys.executable, "-I", "-B", "-c", "while True: pass"),
                                        timeout=8, cap=4096, reserve=0, segment_bytes=4096)
                require(result["state"] == "RESOURCE_LIMIT" and result["execution_uncertain"] and not boundary.populated(),
                        "Short CPU budget not enforced")
                require(boundary.usage() >= budget, "Kernel CPU budget not exhausted")
                try:
                    attach = boundary.spawn_kwargs()
                except audit.LocalAuditError:
                    pass
                else:
                    os.close(attach)
                    raise RuntimeError("Exhausted boundary allowed another launch")
            finally:
                audit._BOUNDARY.reset(token)
    finally:
        os.close(fd)


def full_cpu_budget_fixture(audit, dedicated, output):
    """Exercise the unmodified aggregate 300 CPU-second limit across two children.

    Called only after main's disposable-service identity checks. The existing
    1-CPU service quota bounds CPU demand; each capture has a wall timeout.
    No live PVE route or production command is used.
    """
    budget = 300_000_000
    require(audit.CPU_BUDGET_USEC == budget, "Default CPU budget changed")
    fd = audit._private_dir(Path(output))
    try:
        with patch.object(audit, "CGROUP_PARENT", dedicated), audit._cgroup_session() as boundary:
            require(audit._control_read(boundary.fd, "cpu.max") == "100000 100000", "CPU quota mismatch")
            token = audit._BOUNDARY.set(boundary)
            try:
                first = ("import time; end=time.process_time_ns()+100_000_000_000\n"
                         "while time.process_time_ns()<end: pass\nprint('first-completed')")
                result = audit._capture(fd, "cpu-default-first", (sys.executable, "-I", "-B", "-c", first),
                                        timeout=180, cap=4096, reserve=0, segment_bytes=4096)
                first_usage = boundary.usage()
                require(result["state"] == "SUCCESS" and not boundary.populated() and
                        100_000_000 <= first_usage < budget, "First cumulative CPU stage failed")
                result = audit._capture(fd, "cpu-default-second", (sys.executable, "-I", "-B", "-c", "while True: pass"),
                                        timeout=300, cap=4096, reserve=0, segment_bytes=4096)
                final_usage = boundary.usage()
                require(result["state"] == "RESOURCE_LIMIT" and result["execution_uncertain"] and
                        final_usage >= budget and not boundary.populated(), "Default aggregate CPU budget not enforced")
                try:
                    attach = boundary.spawn_kwargs()
                except audit.LocalAuditError:
                    pass
                else:
                    os.close(attach)
                    raise RuntimeError("Default exhausted boundary allowed another launch")
                return {"cpu_300s_pressure_test": True, "cpu_300s_multiple_commands": True,
                        "cpu_300s_first_usage_usec": first_usage, "cpu_300s_final_usage_usec": final_usage}
            finally:
                audit._BOUNDARY.reset(token)
    finally:
        os.close(fd)


def mvp02_fixture(dedicated, output):
    """Reuse this exact disposable service; no PVE, new delegation or privileges."""
    from dataclasses import replace
    from pve_deepaudit import mvp02_execution as e
    from pve_deepaudit.mvp02_scheduler import NS, Unit, SessionDeadline
    policy = replace(e.Policy(), batch_ns=30*NS, command_ns=8*NS,
                     term_ns=200_000_000, kill_ns=2*NS, replay_ns=40*NS)
    tasks = [(Unit("a", "synthetic-a", "g", 1), "ok"),
             (Unit("b", "synthetic-b", "g", 1), "detached"),
             (Unit("c", "synthetic-c", "g", 1), "ok")]
    with patch.object(e, "PARENT", dedicated):
        path = e.run_fixture_session(Path(output), tasks, policy=policy)
    result = e.verify_fixture_session(path)
    receipt = json.loads((path.parent / (path.name + "-verification.json")).read_text())
    closure = json.loads((path / "closure.json").read_text())
    require(result["integrity_verified"] and result["cgroup_enforced_recorded"] and
            result["cpu_record_consistency_verified"] and closure["cpu_total_usec"] > 0,
            "MVP02 cgroup/accounting replay failed")
    require(result["dispositions"] == {"a": ("OBSERVED", None), "b": ("UNCERTAIN_EXECUTION", None),
                                       "c": ("OBSERVED", None)}, "MVP02 target uncertainty isolation failed")
    require(receipt["replay"]["state"] == "REPLAY_VERIFIED", "MVP02 bounded replay failed")
    for i in range(3):
        capture = json.loads((path / f"unit-{i:06d}.result.json").read_text())["capture"]
        require(capture["host_containment_verified"], "MVP02 owned host boundary not closed")
    require(not any(p.is_dir() for p in dedicated.iterdir()), "MVP02 leaf not cleaned")
    print(json.dumps({"status": "MVP02_ACTUAL_DELEGATED_FIXTURE_VERIFIED", "actual_pve": False,
                      "cpu_recorded_usec": closure["cpu_total_usec"], "limits": dict(e.LIMITS),
                      "replay": True, "detached_uncertainty_preserved": True}, sort_keys=True))
    # Exercise the separate R0-R5 ledger using real gated workers and replay.
    # All bytes and target identities remain synthetic; no production vectors run.
    from pve_deepaudit import mvp02_collector as collector, local_audit as raw
    from pve_deepaudit.admin_readonly_runtime import _NODES, _RESOURCES, _target_path, fixed_lxc_argv, Operation
    window = {"node": "fixture", "since": 1700000000, "until": 1700000000 + 90*86400}
    target = {"type": "lxc", "vmid": "100", "route": "pct", "state": "running", "reason": "candidate-only"}
    fixtures = {_NODES: b'[{"node":"fixture","status":"online"}]',
                _RESOURCES: b'[{"node":"fixture","type":"lxc","vmid":100,"status":"running"}]',
                _target_path("fixture", target, "config"): json.dumps({"digest": "a"*40}).encode(),
                _target_path("fixture", target, "status/current"): b'{"status":"running","pid":1,"uptime":10,"vmid":100}',
                fixed_lxc_argv(target, Operation.KERNEL): b"Linux 6.1 x86_64\n",
                fixed_lxc_argv(target, Operation.OS): b"ID=debian\nVERSION_ID=12\n",
                raw._fixed_host_vectors("host-block-transport", v2=False, window=window)[0]:
                    b'{"blockdevices":[{"name":"zd0","type":"disk","size":10}]}'}
    with patch.object(e, "PARENT", dedicated):
        path = collector.run_fixture(Path(output), node="fixture", window=window,
                                     fixtures=fixtures, bounded=True, delegated=True, fixed_platform=True)
    result = collector.verify_session(path)
    require(result["integrity_verified"] and result["delegated_fixture_recorded"] and
            result["block_rows"] == 1 and result["guest_reports"] == 1 and result["actual_pve"] is False,
            "MVP02 integrated delegated collector replay failed")
    guest = json.loads((path / "guest-000.json").read_text())
    require(guest["observations"]["platform"]["distribution_id"] == "debian",
            "Integrated collector guarded guest projection failed")
    require(not any(p.is_dir() for p in dedicated.iterdir()), "Integrated collector leaf not cleaned")
    print(json.dumps({"status": "MVP02_C06_INTEGRATED_DELEGATED_FIXTURE_VERIFIED", "actual_pve": False,
                      "limits": dict(e.LIMITS), "replay": True, "block_rows": result["block_rows"]}, sort_keys=True))
    require(collector.verify_receipt(path)["replay"]["integrity_verified"], "C06 independent receipt mismatch")
    require(json.loads((path / "manifest.json").read_text())["outer_supervisor_fixture"],
            "Outer supervisor fixture not selected")
    fixed_start = json.loads((path / "host-platform.start.json").read_text())
    fixed_result = json.loads((path / "host-platform.result.json").read_text())
    require(result["fixed_platform_fixture_recorded"] and fixed_start["transport"] == "fixed-platform-fixture" and
            fixed_result["state"] == "SUCCESS" and fixed_result["streams"]["stdout"]["bytes"] > 0,
            "Integrated fixed platform dispatcher capture failed")
    print(json.dumps({"status": "MVP02_C06_SUPERVISED_FIXED_DISPATCH_FIXTURE_VERIFIED",
                      "actual_pve": False, "outer_supervisor": True, "fixed_platform_capture": True}, sort_keys=True))
    # Reuse the same sources through the projected ledger. Only the exact
    # non-PVE uname command executes; PVE/guest responses are synthetic.
    projected = dict(fixtures)
    projected[fixed_lxc_argv(target, Operation.KERNEL)] = collector.ProjectedFixtureFailure("TIMEOUT")
    projected[_target_path("fixture", target, "config")] = json.dumps({"digest":"a"*40,"password":"PRIVATE_SENTINEL"}).encode()
    with patch.object(e, "PARENT", dedicated):
        projected_path = collector.run_fixture(Path(output), node="fixture", window=window,
                         fixtures=projected, bounded=True, delegated=True, fixed_platform=True, projected=True)
    projected_report = collector.verify_session(projected_path)
    platform_record = json.loads((projected_path/"host-platform.capture.json").read_text())
    guest_record = json.loads((projected_path/"g000-kernel-read.capture.json").read_text())
    require(projected_report["projected_fixture_recorded"] and projected_report["actual_pve"] is False and
            platform_record["transport"] == "registered-platform-fixture" and platform_record["outcome"]["state"] == "SUCCESS" and
            platform_record["evidence"]["host_containment_verified"] and guest_record["outcome"]["stop_scope"] == "target" and
            not (projected_path/"g000-os-read.start.json").exists() and
            collector.verify_receipt(projected_path)["replay"]["integrity_verified"] and
            not any(p.is_dir() for p in dedicated.iterdir()), "Projected registered collector integration failed")
    print(json.dumps({"status":"MVP02_C06_PROJECTED_REGISTERED_LEDGER_FIXTURE_VERIFIED",
                      "actual_pve":False,"actual_registered_platform":True,"synthetic_guest_failure":True,
                      "target_blocked":True,"replay":True},sort_keys=True))
    # Actual parent/child watchdog with no useful work. The heartbeats are
    # synthetic, the parent stop and owned disposable leaf are real.
    def heartbeat_only():
        while True:
            e._notify_progress()
            e.time.sleep(.02)
    watchdog = replace(policy, stale_ns=300_000_000)
    started = e.time.monotonic()
    with patch.object(e, "PARENT", dedicated), e.delegated_leaf() as leaf:
        try:
            e._supervise_fixture(heartbeat_only, boundary=leaf,
                                 deadline=SessionDeadline(), policy=watchdog)
        except raw.LocalAuditError as exc:
            require("no semantic progress" in str(exc), "Wrong semantic watchdog outcome")
        else:
            raise RuntimeError("Heartbeat-only child incorrectly succeeded")
        require(not leaf.populated() and e.time.monotonic()-started < 5, "Supervisor stop/cleanup not bounded")
    inspected = collector.inspect_interrupted_session(projected_path)
    require(inspected["receipt_verified"] and not inspected["resume_authorized"] and
            not any(p.is_dir() for p in dedicated.iterdir()), "Read-only ledger inspection failed")
    print(json.dumps({"status":"MVP02_C06_SUPERVISOR_PROGRESS_DEADLINE_FIXTURE_VERIFIED",
                      "actual_pve":False,"actual_parent_stop":True,"heartbeat_only_stopped":True,
                      "read_only_receipt_reverified":True,"resume_authorized":False},sort_keys=True))
    with patch.object(e, "PARENT", dedicated), e.delegated_leaf() as leaf:
        leaf.set_rate(10)
        require(raw._control_read(leaf.fd, "cpu.max") == "10000 100000", "Actual reduced rate mismatch")
        leaf.set_rate(25)
        require(raw._control_read(leaf.fd, "cpu.max") == "25000 100000", "Actual restored rate mismatch")
    sample = dict(memory_kib=1024*1024, cpu_psi=2000, memory_psi=0, io_psi=0, cpu_busy=0, load_per_cpu=0)
    with patch.object(e, "PARENT", dedicated):
        partial = collector.run_fixture(Path(output), node="fixture", window=window,
                                        fixtures=fixtures, bounded=True, delegated=True, pressure_samples={0: sample})
    proof = collector.verify_session(partial)
    pressure = json.loads((partial / "pressure-000000.json").read_text())
    require(proof["stop_reason"] == "RESOURCE_PRESSURE" and proof["completed_operations"] == 1 and
            pressure["requested_rate"] == 10 and pressure["kernel_readback_recorded"] and
            collector.verify_receipt(partial)["replay"]["integrity_verified"] and
            not any(p.is_dir() for p in dedicated.iterdir()), "Actual pressure partial fixture failed")
    print(json.dumps({"status": "MVP02_C06_DYNAMIC_RATE_PARTIAL_FIXTURE_VERIFIED", "actual_pve": False,
                      "synthetic_pressure": True, "rate_transition_readback": True, "partial_replay": True}, sort_keys=True))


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
        pressure_fixtures(audit, dedicated, output)
        require(not any(p.is_dir() for p in dedicated.iterdir()), "Pressure fixture leaf not cleaned")
        full_cpu = full_cpu_budget_fixture(audit, dedicated, output)
        require(not any(p.is_dir() for p in dedicated.iterdir()), "Default CPU fixture leaf not cleaned")
        mvp02_fixture(dedicated, output)
    dedicated.rmdir()
    print(json.dumps({"status": "ACTUAL_LOCAL_CGROUP_FIXTURE_VERIFIED", "attach_before_exec": True,
                      "setsid_descendant_detected_and_killed": True, "kernel_pid_denial_observed": True,
                      "memory_cpu_limit_readback": True, "memory_pressure_test": True,
                      "memory_pressure_limit_bytes": 64 * 1024**2, "cpu_short_budget_pressure_test": True,
                      "cpu_short_budget_usec": 200000, **full_cpu, "guest_execution_contained": False,
                      "actual_pve": False, "installation_authorized": False}, sort_keys=True))
    # The same already-authorized disposable fixture service runs a separate
    # private mount namespace. No new workflow, deployment or physical device.
    subprocess.run(['/usr/bin/unshare', '--mount', '--propagation', 'private',
                    '/usr/bin/python3', '-I', '-B',
                    str(Path(__file__).resolve().with_name('ci_local_crash_replay.py'))],
                   check=True, timeout=240)


if __name__ == "__main__":
    main()
