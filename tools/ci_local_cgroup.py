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


def _resource_workload(total, running):
    """Deterministic count-model, not private historical TEST-01 inventory."""
    from pve_deepaudit import local_audit as raw
    from pve_deepaudit.admin_readonly_runtime import _NODES, _RESOURCES, _target_path, fixed_lxc_argv, Operation
    active = {i*(total-1)//(running-1) for i in range(running)}
    rows = [{"vmid":100+i,"type":"lxc","node":"fixture",
             "status":"running" if i in active else "stopped"} for i in range(total)]
    def blob(obj):
        return json.dumps(obj,separators=(",",":")).encode()
    window = {"node":"fixture","since":1700000000,"until":1700000000+90*86400}
    fixtures = {_NODES:blob([{"node":"fixture","status":"online"}]),_RESOURCES:blob(rows)}
    for i,row in enumerate(rows):
        target = {"type":"lxc","vmid":str(row["vmid"]),"route":"pct",
                  "state":"running","reason":"candidate-only"}
        # Supply every eligible guard, and representative stopped configs.
        # Missing stopped/detail sources remain unavailable, never fabricated.
        if i in active or total == 12 or i in (1,total-2):
            fixtures[_target_path("fixture",target,"config")] = blob({"digest":"a"*40})
        if i in active:
            fixtures[_target_path("fixture",target,"status/current")] = blob(
                {"status":"running","pid":i+1,"uptime":100,"vmid":row["vmid"]})
            fixtures[fixed_lxc_argv(target,Operation.KERNEL)] = b"Linux 6.1 x86_64\n"
            fixtures[fixed_lxc_argv(target,Operation.OS)] = b"ID=alpine\nVERSION_ID=3.22\n"
            fixtures[fixed_lxc_argv(target,Operation.APK)] = b"busybox-1.37.0-r1\n"
    fixtures[raw._fixed_host_vectors("host-block-transport",v2=False,window=window)[0]] = blob(
        {"blockdevices":[{"name":"zd0","type":"disk","size":10}]})
    return rows,window,fixtures,len(fixtures[_RESOURCES])


def _resource_cpu(which):
    import resource
    value=resource.getrusage(which)
    return round((value.ru_utime+value.ru_stime)*1_000_000)


def _resource_input_hash(fixtures):
    from pve_deepaudit import mvp02_execution as e
    import hashlib
    return e._digest([[list(argv),hashlib.sha256(value).hexdigest()]
                      for argv,value in sorted(fixtures.items())])


def _resource_fields(rows):
    """Count qualified normalized fields, not successful command records."""
    core,fields,packages=0,0,0
    for row in rows:
        if row["inventory_state"] != "running":
            continue
        platform=row["observations"].get("platform",{})
        core+=int(all(row["operations"].get(p)=="OBSERVED" for p in ("kernel","os")))
        fields+=sum(platform.get(p) is not None for p in
                    ("distribution_id","distribution_version","kernel_release","architecture"))
        package=row["observations"].get("packages",{})
        if package.get("status")=="observed":
            packages+=len(package["packages"])
    return core,fields,packages


def _resource_fixture_boundary(dedicated):
    require(os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and
            os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and not Path("/etc/pve").exists() and
            Path("/proc/self/cgroup").read_text().strip()=="0::/system.slice/pve-deepaudit-local-ci.service/supervisor" and
            dedicated==Path("/sys/fs/cgroup/system.slice/pve-deepaudit-local-ci.service/audit-parent"),
            "Resource fixture boundary denied")


def _resource_peak(raw,leaf):
    return {"worker_cpu_usec":leaf.usage(),
            "worker_memory_peak_bytes":int(raw._control_read(leaf.fd,"memory.peak")),
            "worker_pids_peak":int(raw._control_read(leaf.fd,"pids.peak")),
            "worker_memory_events":raw._control_fields(leaf.fd,"memory.events"),
            "worker_pids_events":raw._control_fields(leaf.fd,"pids.events")}


def _resource_case(dedicated,output,total,running):
    """Actual gated synthetic subprocesses, kernel peak counters and independent replay."""
    from collections import Counter,defaultdict
    from contextlib import contextmanager
    import resource
    import re
    import time
    from pve_deepaudit import local_audit as raw,mvp02_execution as e,mvp02_collector as c
    _resource_fixture_boundary(dedicated)
    rows,window,fixtures,inventory_bytes=_resource_workload(total,running)
    limits,measured={},{}
    original_leaf,original_drive,original_capture=e.delegated_leaf,c._drive,e.capture_fixture
    @contextmanager
    def measured_leaf():
        with original_leaf() as leaf:
            limits.update({k:raw._control_read(leaf.fd,k) for k in e.LIMITS})
            yield leaf
            leaf.check_limits(force=True)
            require(not leaf.populated(),"Resource fixture leaf populated")
            measured.update(_resource_peak(raw,leaf))
    guard=Counter()
    def timed_capture(fd,prefix,mode,**kwargs):
        if not re.fullmatch(r"g[0-9]+-.+-(?:pre|post)-(?:config|status)",prefix):
            return original_capture(fd,prefix,mode,**kwargs)
        leaf=kwargs["boundary"]
        start,before=time.monotonic_ns(),leaf.usage()
        result=original_capture(fd,prefix,mode,**kwargs)
        guard["calls"]+=1
        guard["successful_captures"]+=result["state"]=="OBSERVED"
        guard["wall_ns"]+=time.monotonic_ns()-start
        guard["worker_cpu_usec"]+=leaf.usage()-before
        return result
    def timed_drive(ledger,manifest,deadline):
        if ledger.fixtures is None:
            return original_drive(ledger,manifest,deadline)
        start,before=time.monotonic_ns(),_resource_cpu(resource.RUSAGE_SELF)
        result=original_drive(ledger,manifest,deadline)
        print(json.dumps({"status":"MVP02_C06_T19_T25_COLLECTION_METRICS","total":total,"running":running,
              "guard":dict(guard),"collection_wall_ns":time.monotonic_ns()-start,
              "coordinator_cpu_usec":_resource_cpu(resource.RUSAGE_SELF)-before,
              "coordinator_peak_rss_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
              "coordinator_inside_worker_leaf":False},sort_keys=True),flush=True)
        return result
    start=time.monotonic_ns()
    with patch.object(e,"PARENT",dedicated),patch.object(e,"delegated_leaf",measured_leaf), \
            patch.object(c,"_drive",timed_drive),patch.object(e,"capture_fixture",timed_capture):
        path=c.run_fixture(Path(output),node="fixture",window=window,fixtures=fixtures,bounded=True,delegated=True)
    elapsed=time.monotonic_ns()-start
    proof=c.verify_session(path)
    receipt=c.verify_receipt(path)
    require(receipt["replay"]["integrity_verified"] and proof["integrity_verified"] and
            proof["stop_reason"]=="PLAN_EXHAUSTED" and proof["discovered"]==total and
            proof["eligible"]==running and not proof["full_inventory_verified"],"Resource ledger/receipt mismatch")
    def docs(prefix):
        pages=sorted(path.glob(prefix+"-page-*.json"))
        if pages:
            return [row for p in pages for row in json.loads(p.read_text())["rows"]]
        return [json.loads(p.read_text()) for p in sorted(path.glob(prefix+"-*.json"))]
    plans,dispositions=docs("plan"),docs("disposition")
    keys={p["unit"]["key"] for p in plans}
    require(len(keys)==len(plans)==len(dispositions)==proof["planned"] and
            keys=={d["key"] for d in dispositions},"Missing or duplicate work disposition")
    guests=[json.loads((path/f"guest-{i:03d}.json").read_text()) for i in range(total)]
    require([g["vmid"] for g in guests]==[str(row["vmid"]) for row in rows],"Guest report identity mismatch")
    core,fields,packages=_resource_fields(guests)
    require((core,fields,packages)==(running,4*running,running),"Synthetic qualified observations missing")
    require(total<513 or proof["planned"]>900,"Large plan did not exceed historical bound")
    batches=[json.loads(p.read_text()) for p in sorted(path.glob("batch-*.json"))]
    require(len(batches)>1 and all(0<b["end"]-b["first"]<=e.Policy().batch_units and
            b["elapsed_end_ns"]-b["elapsed_start_ns"]<=e.Policy().batch_ns and
            0<=b["cpu_end_usec"]-b["cpu_start_usec"]<e.Policy().hard_usec for b in batches),
            "Batch rollover/bounds not exercised")
    collection_cpu=sum(b["cpu_end_usec"]-b["cpu_start_usec"] for b in batches)
    require(limits==dict(e.LIMITS) and 0<collection_cpu<=measured["worker_cpu_usec"] and
            0<measured["worker_memory_peak_bytes"]<=int(e.LIMITS["memory.max"]) and
            0<measured["worker_pids_peak"]<=int(e.LIMITS["pids.max"]) and
            measured["worker_memory_events"]["oom_kill"]==0 and measured["worker_pids_events"]["max"]==0,
            "Actual kernel resource bounds not verified")
    require(not any(p.is_dir() for p in dedicated.iterdir()),"Resource fixture leaf not cleaned")
    results=[json.loads(p.read_text()) for p in path.glob("*.result.json")]
    sources=defaultdict(Counter)
    for d in dispositions:
        sources[d["source"]][d["state"]]+=1
    print(json.dumps({"status":"MVP02_C06_T19_T25_RESOURCE_METRICS","total":total,"running":running,
          "actual_pve":False,"fixture_only":True,"limits":limits,"workload_sha256":_resource_input_hash(fixtures),
          "inventory_bytes":inventory_bytes,"planned":proof["planned"],"disposition_counts":proof["counts"],
          "source_state_counts":{k:dict(v) for k,v in sources.items()},
          "missing_reasons":dict(Counter(d["reason"] or "UNSPECIFIED" for d in dispositions if d["state"]!="OBSERVED")),
          "core_targets_observed":core,"platform_fields_observed":fields,"platform_fields_expected":4*running,
          "package_rows_observed":packages,"field_scope":"four normalized guest platform fields and qualified package rows",
          "capture_successes":sum(r["state"]=="SUCCESS" for r in results),"capture_records":len(results),
          "batches":len(batches),"collection_worker_cpu_usec":collection_cpu,"collection_and_replay_wall_ns":elapsed,
          "raw_bytes":proof["raw_bytes"],"ledger_file_bytes":sum(p.stat().st_size for p in path.iterdir()),
          "ledger_allocated_file_bytes":sum(p.stat().st_blocks*512 for p in path.iterdir()),
          "worker_memory_target_met":measured["worker_memory_peak_bytes"]<=int(e.LIMITS["memory.high"]),
          "kernel_metrics":measured,"receipt_result_sha256":receipt["replay"]["result_sha256"],
          "replay_verified":True,"full_inventory_verified":False},sort_keys=True),flush=True)


def _legacy_fixture_capture(raw, leaf, capture, fd, op, argv, **kwargs):
    # A legacy SYNTHETIC_FIXTURE manifest cannot carry a LOCAL_HOST
    # containment contract. Keep kernel attachment scoped to the actual
    # capture; the external fixture records measured limits separately.
    require(raw._BOUNDARY.get() is None and not leaf.exhausted() and not leaf.populated(),
            "Legacy synthetic capture boundary unavailable")
    token=raw._BOUNDARY.set(leaf)
    try:
        result=capture(fd,op,argv,**kwargs)
        require(not leaf.populated() and not leaf.exhausted() and
                result["state"]!="RESOURCE_LIMIT" and not result["execution_uncertain"],
                "Legacy synthetic capture resource/containment failure")
        return result
    finally:
        raw._BOUNDARY.reset(token)


def _legacy_resource_case(dedicated,output):
    """Frozen v2 guest path on the identical 12/9 synthetic input, not TEST-01 replay."""
    from collections import Counter
    import resource
    import re
    import time
    from pve_deepaudit import local_audit as raw
    from pve_deepaudit.admin_readonly_runtime import _RESOURCES
    _resource_fixture_boundary(dedicated)
    rows,_,fixtures,inventory_bytes=_resource_workload(12,9)
    limits=dict(timeout=30,whole_timeout=1800,per_command_bytes=65536,total_bytes=raw.MAX_RAW,
                reserve=0,segment_bytes=4096)
    def payload(data):
        return (sys.executable,"-I","-B","-c","import os; os.write(1,"+repr(data)+")")
    guard=Counter()
    original_capture=raw._capture
    start,before=time.monotonic_ns(),_resource_cpu(resource.RUSAGE_SELF)
    with patch.object(raw,"CGROUP_PARENT",dedicated),raw._cgroup_session() as leaf:
        limit_values={k:raw._control_read(leaf.fd,k) for k in raw.CGROUP_LIMITS}
        def timed_capture(fd,op,argv,**kwargs):
            is_guard=re.fullmatch(r"g[0-9]+-.+-(?:pre|post)-(?:config|status)",op)
            started,cpu=time.monotonic_ns(),leaf.usage()
            result=_legacy_fixture_capture(raw,leaf,original_capture,fd,op,argv,**kwargs)
            if is_guard:
                guard["calls"]+=1
                guard["successful_captures"]+=result["state"]=="SUCCESS"
                guard["wall_ns"]+=time.monotonic_ns()-started
                guard["worker_cpu_usec"]+=leaf.usage()-cpu
            return result
        with patch.object(raw,"_capture",timed_capture):
            host=raw._run(Path(output),("pve-guests",),lambda op:payload(fixtures[_RESOURCES]),
                          execution_mode="SYNTHETIC_FIXTURE",
                          **{k:v for k,v in limits.items() if k!="segment_bytes"})
            schedule={"profile":raw.GUEST_DYNAMIC_PROFILE,"timeout":limits["timeout"],
                      "whole_timeout":limits["whole_timeout"],"total_bytes":limits["total_bytes"]}
            plan=raw._guest_source_plan(host,"fixture",fixture=True,partition=True,metadata=True,
                                       qga_metadata=True,guest_runtime_paths=True,schedule=schedule)
            def resolve(op,fd):
                argv=raw._guest_expected_argv(fd,plan,op,limits["segment_bytes"])
                if argv is None or argv not in fixtures:
                    raise PermissionError("Synthetic source unavailable")
                require(raw._registered_local_guest_argv(argv),"Unregistered legacy fixture route")
                return payload(fixtures[argv])
            guest=raw._run(Path(output),raw._guest_operations(plan),resolve,guest_plan=plan,
                           execution_mode="SYNTHETIC_FIXTURE",**limits)
        verdict=raw.verify_local(guest)
        report=raw.analyze_guest_local(guest)
        require(verdict["integrity_verified"] and verdict["execution_mode"]=="SYNTHETIC_FIXTURE" and
                "containment" not in verdict and raw.verify_guest_origin(guest,host),
                "Legacy fixture replay/origin failed")
        require(not leaf.populated() and raw._BOUNDARY.get() is None,"Legacy fixture leaf/context not clean")
        measured=_resource_peak(raw,leaf)
        require(limit_values==dict(raw.CGROUP_LIMITS) and
                0<measured["worker_cpu_usec"]<raw.CPU_BUDGET_USEC and
                0<measured["worker_memory_peak_bytes"]<=int(raw.CGROUP_LIMITS["memory.max"]) and
                0<measured["worker_pids_peak"]<=int(raw.CGROUP_LIMITS["pids.max"]) and
                measured["worker_memory_events"]["oom_kill"]==0 and measured["worker_pids_events"]["max"]==0,
                "Legacy external fixture kernel bounds not verified")
    core,fields,packages=_resource_fields(report["guests"])
    states=Counter(state for op,state in verdict["outcomes"])
    operations=raw._guest_operations(plan)
    states["NOT_ATTEMPTED"]+=len(operations)-len(verdict["outcomes"])
    normalized=Counter(state for row in report["guests"] for state in row["operations"].values())
    print(json.dumps({"status":"MVP02_C06_T25_LEGACY_COMPARISON_METRICS","total":12,"running":9,
          "actual_pve":False,"fixture_only":True,"workload_sha256":_resource_input_hash(fixtures),
          "inventory_bytes":inventory_bytes,"legacy_scope":"guest path with sealed synthetic host discovery; not full historical audit",
          "legacy_schedule":schedule,"legacy_limits":limit_values,"planned_capture_operations":len(operations),
          "external_capture_leaf_measured":True,"manifest_local_host_containment_claim":False,
          "coordinator_inside_worker_leaf":False,
          "capture_state_counts":dict(states),"guest_normalized_operation_states":dict(normalized),
          "core_targets_observed":core,"platform_fields_observed":fields,"platform_fields_expected":36,
          "package_rows_observed":packages,"guard":dict(guard),"collection_and_replay_wall_ns":time.monotonic_ns()-start,
          "coordinator_cpu_usec":_resource_cpu(resource.RUSAGE_SELF)-before,
          "coordinator_peak_rss_bytes":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
          "raw_bytes":verdict["raw_bytes_sealed"],"host_discovery_raw_bytes":raw.verify_local(host)["raw_bytes_sealed"],
          "ledger_file_bytes":sum(p.stat().st_size for d in (host,guest) for p in d.iterdir()),
          "kernel_metrics":measured,"replay_verified":True,"full_inventory_verified":False},sort_keys=True),flush=True)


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
        _legacy_resource_case(dedicated, output)
        _resource_case(dedicated, output, 12, 9)
        _resource_case(dedicated, output, 513, 24)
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
