"""C06 disposable Linux fixtures; never invoke PVE or require live delegation."""
from dataclasses import replace
import errno
import hashlib
import json
import fcntl
import os
from pathlib import Path
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from pve_deepaudit import local_audit as raw
from pve_deepaudit import mvp02_execution as e
from pve_deepaudit.mvp02_scheduler import NS, SessionDeadline, Unit


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        # The fixed Worker sandbox intentionally uses a 256 MiB tmpfs. Unit
        # fixtures write only small files; model storage geometry explicitly
        # without relaxing the production reserve or changing the sandbox.
        geometry = patch.object(e.os, "fstatvfs", return_value=SimpleNamespace(
            f_blocks=5_242_880, f_bavail=2_621_440, f_frsize=4096))
        geometry.start()
        self.addCleanup(geometry.stop)
        self.policy = replace(e.Policy(), batch_ns=12*NS, command_ns=4*NS,
                              term_ns=100_000_000, kill_ns=300_000_000, output_cap=8192, replay_ns=10*NS)

    def tasks(self, *modes):
        return [(Unit(f"work-{i}", f"target-{i}", "generation", 1), mode) for i, mode in enumerate(modes)]

    def run_plan(self, tasks, policy=None):
        with patch.object(e, "_memory_ready", return_value=True):
            path = e.run_fixture_session(self.base, tasks, policy=policy or self.policy, allow_uncontained_fixture=True)
        return path, e.verify_fixture_session(path)

    def test_t25_legacy_fixture_scope_does_not_forge_containment(self):
        import importlib.util
        import sys
        spec = importlib.util.spec_from_file_location("ci_local_cgroup_fixture",
                    Path(__file__).resolve().parents[1] / "tools" / "ci_local_cgroup.py")
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)
        # No actual delegation in the unit test. Prove the historical
        # manifest contract and capture-scoped context restoration.
        leaf = SimpleNamespace(usage=lambda: 0, exhausted=lambda: False,
                               populated=lambda: False, spawn_kwargs=lambda: None)
        argv = (sys.executable, "-I", "-B", "-c", "print('[]')")
        opts = dict(timeout=5, whole_timeout=10, per_command_bytes=4096,
                    total_bytes=4096, reserve=0, execution_mode="SYNTHETIC_FIXTURE")
        original = raw._capture
        token = raw._BOUNDARY.set(leaf)
        try:
            invalid = raw._run(self.base, ("pve-guests",), lambda op: argv, **opts)
        finally:
            raw._BOUNDARY.reset(token)
        with self.assertRaisesRegex(raw.LocalAuditError, "Unknown containment contract"):
            raw.verify_local(invalid)
        def scoped(fd, op, vector, **kwargs):
            return harness._legacy_fixture_capture(raw, leaf, original, fd, op, vector, **kwargs)
        with patch.object(raw, "_capture", scoped):
            valid = raw._run(self.base, ("pve-guests",), lambda op: argv, **opts)
        verdict = raw.verify_local(valid)
        self.assertTrue(verdict["integrity_verified"])
        self.assertEqual(verdict["execution_mode"], "SYNTHETIC_FIXTURE")
        self.assertNotIn("containment", verdict)
        self.assertIsNone(raw._BOUNDARY.get())
        def fail(*args, **kwargs):
            self.assertIs(raw._BOUNDARY.get(), leaf)
            raise RuntimeError("synthetic capture failure")
        with self.assertRaisesRegex(RuntimeError, "synthetic capture failure"):
            harness._legacy_fixture_capture(raw, leaf, fail, None, "fixture", argv)
        self.assertIsNone(raw._BOUNDARY.get())

    def test_t19_bounded_large_fixture_payload(self):
        payload = bytes(range(256)) * 256
        fd = raw._private_dir(self.base)
        try:
            boundary = e.FixtureGroup()
            policy = replace(self.policy, output_cap=e.FIXTURE_PAYLOAD_CAP)
            budget = e.BatchBudget(SessionDeadline(), policy, boundary.usage())
            args = dict(boundary=boundary, budget=budget, duration_ns=policy.command_ns,
                        cap=policy.output_cap, check=lambda: None)
            result = e.capture_fixture(fd, "large", "payload", payload=payload, **args)
            self.assertEqual(result["state"], "OBSERVED")
            self.assertEqual(result["streams"]["stdout"]["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(result["streams"]["stdout"]["bytes"], len(payload))
            self.assertFalse(result["host_containment_verified"])
            with self.assertRaisesRegex(ValueError, "Invalid capture admission"):
                e.capture_fixture(fd, "too-large", "payload", payload=payload+b"x", **args)
            self.assertFalse(list(self.base.glob("too-large*")))
        finally:
            os.close(fd)

    def test_t19_accelerated_multi_batch_cpu_and_absolute_cutoff(self):
        clock = [0]
        deadline = SessionDeadline(clock_ns=lambda: clock[0])
        budget = e.BatchBudget(deadline, e.Policy(), 0)
        for i in range(6):
            self.assertEqual(budget.admit(i*60_000_000), 30*NS)
            clock[0] += 240*NS
            self.assertEqual(budget.admit((i+1)*60_000_000), 0)
            budget.rollover((i+1)*60_000_000)
        self.assertEqual(budget.total_usec, 360_000_000)
        self.assertEqual(budget.sequence, 6)
        self.assertEqual(budget.admit(360_000_000), 30*NS)
        clock[0] = 82_800*NS
        self.assertEqual(budget.admit(360_000_000), 0)
        self.assertEqual(deadline.remaining_ns(), 3600*NS)
        clock[0] = 86_400*NS
        self.assertEqual(deadline.remaining_ns(), 0)

    def test_fixed_host_dispatch_uses_shared_gated_capture(self):
        fd = raw._private_dir(self.base)
        try:
            boundary = e.FixtureGroup()
            budget = e.BatchBudget(SessionDeadline(), self.policy, boundary.usage())
            window = {"node": "fixture", "since": 1700000000, "until": 1700000000+90*86400}
            # The fixed Worker suite runs in a user namespace: host-root
            # ownership is not an invariant of its stat view. Model only
            # successful trusted-vector resolution in this unit test; the
            # actual exact executable, gate and capture remain exercised.
            # ci_local_cgroup.py exercises the unmocked host trust check.
            vector = ("/usr/bin/uname", "-srm")
            with patch.object(raw, "_trusted_vector", return_value=vector) as trusted:
                result = e.capture_fixed_host_fixture(fd, "platform", "host-platform", window=window,
                            boundary=boundary, budget=budget, duration_ns=self.policy.command_ns,
                            cap=4096, check=lambda: None)
            trusted.assert_called_once_with(vector)
            self.assertEqual(result["state"], "OBSERVED")
            self.assertTrue(result["released"])
            self.assertFalse(result["host_containment_verified"])
            self.assertGreater(result["streams"]["stdout"]["bytes"], 0)
            with self.assertRaisesRegex(raw.LocalAuditError, "dispatch denied"):
                e.capture_fixed_host_fixture(fd, "denied", "pve-version", window=window,
                        boundary=boundary, budget=budget, duration_ns=self.policy.command_ns,
                        cap=4096, check=lambda: None)
        finally:
            os.close(fd)

    def test_fixed_host_dispatch_denies_untrusted_executable_before_worker(self):
        fd = raw._private_dir(self.base)
        try:
            boundary = e.FixtureGroup()
            budget = e.BatchBudget(SessionDeadline(), self.policy, boundary.usage())
            window = {"node": "fixture", "since": 1700000000, "until": 1700000000+90*86400}
            with patch.object(raw, "_trusted_vector", side_effect=PermissionError("Untrusted executable path")) as trusted, \
                    patch.object(e, "_capture_worker") as worker:
                with self.assertRaisesRegex(PermissionError, "Untrusted executable path"):
                    e.capture_fixed_host_fixture(fd, "platform", "host-platform", window=window,
                                boundary=boundary, budget=budget, duration_ns=self.policy.command_ns,
                                cap=4096, check=lambda: None)
            trusted.assert_called_once_with(("/usr/bin/uname", "-srm"))
            worker.assert_not_called()
            self.assertEqual(list(self.base.iterdir()), [])
        finally:
            os.close(fd)

    def test_outer_supervisor_bounded_exit_and_timeout(self):
        boundary = e.FixtureGroup()
        self.assertEqual(e._supervise_fixture(lambda: {"ok": True}, boundary=boundary,
                         deadline=SessionDeadline(), policy=self.policy), {"ok": True})
        with self.assertRaisesRegex(raw.LocalAuditError, "child failed"):
            e._supervise_fixture(lambda: os._exit(7), boundary=boundary,
                                 deadline=SessionDeadline(), policy=self.policy)
        with self.assertRaisesRegex(raw.LocalAuditError, "child failed"):
            e._supervise_fixture(lambda: "x"*5000, boundary=boundary,
                                 deadline=SessionDeadline(), policy=self.policy)
        # Shorten only the test's existing absolute clock origin.
        deadline = SessionDeadline()
        deadline._start -= 86_399 * NS
        start = time.monotonic()
        with self.assertRaisesRegex(raw.LocalAuditError, "outer deadline"):
            e._supervise_fixture(lambda: time.sleep(60), boundary=boundary,
                                 deadline=deadline, policy=self.policy)
        self.assertLess(time.monotonic()-start, 3)

    def test_t20_parent_progress_distinguishes_heartbeat_and_bounded_wait(self):
        policy = replace(self.policy, stale_ns=NS, pressure_ns=3*NS)
        watch = e.ProgressWatch(0, policy)
        watch.accept(b"H", NS//2)
        with self.assertRaisesRegex(raw.LocalAuditError, "no semantic progress"):
            watch.check(NS)
        watch = e.ProgressWatch(0, policy)
        watch.accept(b"P", NS//2)
        watch.check(NS)
        self.assertEqual(watch.sequence, 1)
        with self.assertRaisesRegex(raw.LocalAuditError, "stale heartbeat"):
            watch.check(2*NS)
        watch = e.ProgressWatch(0, policy)
        watch.accept(b"W", NS//2)
        for at in (NS, 3*NS//2, 2*NS, 5*NS//2):
            watch.accept(b"H", at)
            watch.check(at)
        watch.accept(b"E", 3*NS)
        watch.check(3*NS)
        with self.assertRaisesRegex(raw.LocalAuditError,"Invalid supervisor progress event"):
            watch.accept(b"X", 3*NS)

    def test_t20_actual_parent_stops_heartbeat_only_child(self):
        policy = replace(self.policy, stale_ns=300_000_000)
        def heartbeat_only():
            while True:
                e._notify_progress()
                time.sleep(.02)
        started = time.monotonic()
        with self.assertRaisesRegex(raw.LocalAuditError,"no semantic progress"):
            e._supervise_fixture(heartbeat_only, boundary=e.FixtureGroup(),
                                 deadline=SessionDeadline(), policy=policy)
        self.assertLess(time.monotonic()-started, 3)

    def test_t20_uncontained_leaf_cleanup_has_its_own_cap(self):
        class StuckBoundary(e.FixtureGroup):
            calls = 0
            def populated(self):
                self.calls += 1
                return self.calls > 1
        started = time.monotonic()
        with self.assertRaisesRegex(raw.LocalAuditError,"containment uncertain"):
            e._supervise_fixture(lambda: {"ok":True}, boundary=StuckBoundary(),
                                 deadline=SessionDeadline(), policy=self.policy)
        self.assertLess(time.monotonic()-started, 3)

    def test_t20_repeated_pressure_phases_cannot_renew_stall_budget(self):
        watch = e.ProgressWatch(0, replace(self.policy, stale_ns=60*NS, pressure_ns=NS))
        watch.accept(b"W",0)
        watch.accept(b"E",10*NS)
        watch.accept(b"W",10*NS)
        with self.assertRaisesRegex(raw.LocalAuditError,"pressure wait limit"):
            watch.check(16*NS)
        watch = e.ProgressWatch(0, replace(self.policy, stale_ns=60*NS, pressure_ns=NS))
        watch.accept(b"W",0)
        watch.accept(b"E",10*NS)
        watch.accept(b"P",10*NS)
        watch.accept(b"W",10*NS)
        watch.check(16*NS)

    def test_t22_actual_partial_segment_write_never_finishes(self):
        fd = raw._private_dir(self.base)
        boundary = e.FixtureGroup()
        budget = e.BatchBudget(SessionDeadline(), self.policy, boundary.usage())
        def short_write(handle, data):
            os.write(handle, data[:1])
            raise OSError(errno.ENOSPC, "synthetic partial write")
        try:
            with patch.object(raw,"_write_all",side_effect=short_write), \
                    patch.object(raw._SegmentSink,"finish",autospec=True) as finish:
                with self.assertRaises(e.StorageInterrupted):
                    e.capture_fixture(fd,"storage","ok",boundary=boundary,budget=budget,
                                      duration_ns=self.policy.command_ns,cap=4096,check=lambda:None)
                finish.assert_not_called()
            self.assertEqual([p.read_bytes() for p in self.base.iterdir()],[b"f"])
        finally:
            os.close(fd)

    def test_t20_replay_result_after_final_boundary_check_is_not_accepted(self):
        class SlowFinalBoundary(e.FixtureGroup):
            force_calls = 0
            def check_limits(self, *, force=False):
                if force:
                    self.force_calls += 1
                    if self.force_calls == 2:
                        time.sleep(1.0)
        policy = replace(self.policy,replay_ns=1_200_000_000)
        program = e.GATE + "print('{\"integrity_verified\":true,\"result_sha256\":\"" + "a"*64 + "\"}')"
        with patch.object(e,"REPLAY_PROGRAM",program):
            result = e._bounded_replay(self.base,SessionDeadline(),policy,SlowFinalBoundary())
        self.assertEqual(result,{"state":"REPLAY_TIMEOUT","integrity_verified":False})

    def test_t21_parent_reports_storage_interruption_without_success(self):
        def no_space():
            raise OSError(errno.ENOSPC, "synthetic")
        with self.assertRaisesRegex(e.StorageInterrupted,"storage write interrupted"):
            e._supervise_fixture(no_space, boundary=e.FixtureGroup(),
                                 deadline=SessionDeadline(), policy=self.policy)

    def test_t17_absolute_endpoint_does_not_move(self):
        ticks = [10*NS]
        deadline = SessionDeadline(clock_ns=lambda:ticks[0])
        endpoint = deadline.absolute_ns()
        cutoff = deadline.absolute_ns(collection=True)
        ticks[0] += 82_800*NS
        self.assertEqual(deadline.remaining_ns(collection=True),0)
        self.assertEqual(deadline.remaining_ns(),3600*NS)
        self.assertEqual(deadline.absolute_ns(),endpoint)
        self.assertEqual(deadline.absolute_ns(collection=True),cutoff)

    def test_guest_executable_summary_privacy_and_replay(self):
        kind = "guest-executable-summary"
        data = b"1 /opt/PRIVATE_SENTINEL/python3\n2 /usr/bin/bash\n"
        state, payload = e._project_stdout(kind,data,node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertNotIn(b"PRIVATE_SENTINEL",payload)
        self.assertNotIn(b"/usr/",payload)
        observed = json.loads(payload)
        self.assertEqual(observed["rows_observed"],2)
        self.assertEqual(observed["runtime_basename_counts"],{"python3":1})
        self.assertTrue(e._verify_projected_stdout(kind,payload,node="fixture"))
        partial = e._project_stdout(kind,b"1 /opt/PRIVATE_SENTINEL/python3\n2 /bad path\n",node="fixture")[1]
        self.assertEqual(json.loads(partial)["state"],"PARTIAL")
        self.assertTrue(e._verify_projected_stdout(kind,partial,node="fixture"))
        with self.assertRaises(ValueError):
            e._project_stdout(kind,b"1 /usr/bin/bash\n1 /bin/bash\n",node="fixture")
        for changed in ({**observed,"process_identity_verified":True}, {**observed,"qualified_paths":1},
                        {**observed,"path_categories":{"PRIVATE_SENTINEL":2}}):
            self.assertFalse(e._verify_projected_stdout(kind,json.dumps(changed,sort_keys=True,separators=(",", ":")).encode(),node="fixture"))
        envelope=json.dumps({"exited":1,"exitcode":0,"out-data":data.decode()}).encode()
        state, wrapped=e._project_stdout("qga-"+kind,envelope,node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertNotIn(b"PRIVATE_SENTINEL",wrapped)
        self.assertTrue(e._verify_projected_stdout("qga-"+kind,wrapped,node="fixture"))

    def test_production_projection_minimizes_fields_and_rejects_duplicates(self):
        def project(kind, doc):
            return e._project_stdout(kind, json.dumps(doc).encode(), node="fixture")
        state, data = project("guard-config", {"digest": "a"*40, "sshkeys": "PRIVATE", "password": "PRIVATE", "lock": "backup"})
        self.assertEqual(state, "SUCCESS")
        self.assertEqual(json.loads(data), {"digest": "a"*40, "lock": "locked"})
        state, data = project("guard-status", {"pid": 12, "uptime": 9, "vmid": 100, "status": "running", "name": "PRIVATE"})
        self.assertEqual(json.loads(data), {"pid": 12, "uptime": 9, "vmid": 100, "status": "running", "lock": None})
        state, data = project("resources", [{"node": "fixture", "vmid": 100, "type": "lxc", "status": "running", "name": "PRIVATE"}])
        self.assertEqual(state, "SUCCESS")
        self.assertNotIn(b"PRIVATE", data)
        self.assertEqual(json.loads(data)[0]["vmid"], "100")
        state, data = e._project_stdout("os-release", b'ID=debian\nVERSION_ID="12"\nSECRET=PRIVATE\n', node="fixture")
        self.assertEqual((state, data), ("SUCCESS", b"ID=debian\nVERSION_ID=12\n"))
        state, data = project("qga-kernel", {"exited": 1, "exitcode": 0, "out-truncated": 0,
                                              "out-data": "Linux 6.1 x86_64\n", "err-data": "PRIVATE"})
        self.assertEqual(state, "SUCCESS")
        self.assertNotIn(b"PRIVATE", data)
        for kind, payload in (("guard-config", b'{"digest":"a","digest":"b"}'),
                              ("kernel", b"Linux 6.1 x86_64 PRIVATE"),
                              ("os-release", b"ID=debian\nID=ubuntu\n")):
            with self.assertRaises(ValueError):
                e._project_stdout(kind, payload, node="fixture")

    def test_extended_projection_reuses_legacy_parser_inputs(self):
        def project(kind, value):
            return e._project_stdout(kind, json.dumps(value).encode(), node="fixture")
        state, value = project("storage-config", [{"storage":"local","type":"dir","content":"backup,iso","password":"PRIVATE","path":"/private"}])
        self.assertEqual(state, "SUCCESS")
        self.assertEqual(json.loads(value), [{"storage":"local","type":"dir","content":"backup,iso"}])
        state, value = project("node-status", {"cpuinfo":{"cpus":4,"model":"PRIVATE"},"uptime":10,"memory":{"total":100,"used":30},"secret":"PRIVATE"})
        self.assertEqual(json.loads(value), {"cpuinfo":{"cpus":4},"uptime":10,"memory":{"total":100,"used":30}})
        state, value = project("direct-vcpus", [{"logical-id":0,"online":True,"private":"PRIVATE"}])
        self.assertEqual(json.loads(value), [{"logical-id":0,"online":True}])
        state, value = project("direct-osinfo", {"id":"debian","pretty-name":"PRIVATE"})
        self.assertEqual(json.loads(value), {"id":"debian"})
        state, value = e._project_stdout("service-units", b"ssh.service loaded active running PRIVATE DESCRIPTION\n", node="fixture")
        self.assertEqual(value, b"ssh.service loaded active running\n")
        state, value = e._project_stdout("packages-deb", b"bash\t5.2\tamd64\tii \tlibc6 (>= 2.36)\n", node="fixture")
        self.assertEqual(state,"SUCCESS")
        with self.assertRaises(ValueError):
            e._project_stdout("packages-deb", b"bash\t5.2\tamd64\tii \thttps://secret\n", node="fixture")
        with self.assertRaises(ValueError):
            e._project_stdout("pressure-cpu", b"some avg10=1 avg10=2\n", node="fixture")

    def test_direct_osinfo_optional_identity_minimized_and_replayable(self):
        kind = "direct-osinfo"
        optional = {"name": "PRIVATE_SENTINEL", "kernel-release": "14.2-RELEASE", "machine": "amd64"}
        for value in (optional, {"data": optional}, {"result": optional}, {}, {"name": " "}):
            with self.subTest(value=value):
                state, normalized = e._project_stdout(kind, json.dumps(value).encode(), node="fixture")
                self.assertEqual(state, "SUCCESS")
                self.assertTrue(e._verify_projected_stdout(kind, normalized, node="fixture"))
                self.assertNotIn(b"PRIVATE_SENTINEL", normalized)
                self.assertNotIn(b"14.2-RELEASE", normalized)
                self.assertNotIn(b"amd64", normalized)
                self.assertEqual(raw._qga_direct_projection("qga-get-osinfo", normalized.decode()),
                                 raw._qga_direct_projection("qga-get-osinfo", json.dumps(value)))
                self.assertIsNone(raw._qga_direct_projection("qga-get-osinfo", normalized.decode())["reported_os_id"])
        for value in ({"id":"freebsd","name":"PRIVATE_SENTINEL"}, {"id":"private-unknown"}):
            state, normalized = e._project_stdout(kind, json.dumps(value).encode(), node="fixture")
            self.assertEqual(state, "SUCCESS")
            self.assertEqual(json.loads(normalized), {"id": "freebsd" if value["id"] == "freebsd" else "other"})
            self.assertTrue(e._verify_projected_stdout(kind, normalized, node="fixture"))
        for payload in (b'{"id":null}', b'{"id":""}', b'{"id":1}', b'{"id":"bad/id"}',
                        b'{"name":1}', b'{"unexpected":"PRIVATE_SENTINEL"}', b'{"name":"a","name":"b"}',
                        b'{"data":{"result":{}}}', b'{"data":{},"result":{}}', b'[]', b'null', b'{"name":NaN}'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                e._project_stdout(kind, payload, node="fixture")
        self.assertFalse(e._verify_projected_stdout(kind, b'{"name":"PRIVATE_SENTINEL"}', node="fixture"))

    def test_p1_qga_selector_and_typed_systemd_projection(self):
        page=raw.DEB_PAGES[0]
        empty={"exited":1,"exitcode":1,"out-data":"","err-data":"dpkg-query: no packages found matching "+raw._deb_pattern(page)+"\n"}
        state,value=e._project_stdout("qga-"+page,json.dumps(empty).encode(),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertEqual(json.loads(value)["exitcode"],1)
        self.assertTrue(e._verify_projected_stdout("qga-"+page,value,node="fixture"))
        for wrong in ({**empty,"err-data":"PRIVATE"},{**empty,"out-truncated":1},{**empty,"exitcode":2}):
            self.assertNotEqual(e._project_stdout("qga-"+page,json.dumps(wrong).encode(),node="fixture")[0],"SUCCESS")
        with self.assertRaises(ValueError):
            e._project_stdout("qga-"+page,json.dumps({"exited":1,"exitcode":0,"out-data":"bash\t5.2\tamd64\tii \t\n"}).encode(),node="fixture")
        payload=b"foo\\x2dbar.service enabled\nbad/PRIVATE.service enabled\n"
        state,value=e._project_stdout("service-files",payload,node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertEqual(value,b"foo\\x2dbar.service enabled\n!mvp02-rejected-unit-row!\n")
        self.assertTrue(e._verify_projected_stdout("service-files",value,node="fixture"))
        self.assertNotIn(b"PRIVATE",value)
        for kind in ("qga-kernel","qga-os-release","qga-service-files","qga-packages-rpm","qga-"+page):
            self.assertTrue(e._qga_exec_projection(kind))
        for kind in ("qga-capabilities","direct-osinfo","qga-unregistered"):
            self.assertFalse(e._qga_exec_projection(kind))

    def test_p1_actual_worker_remote_completion_is_not_kernel_containment(self):
        import sys
        fd=raw._private_dir(self.base)
        try:
            boundary=e.FixtureGroup()
            budget=e.BatchBudget(SessionDeadline(),self.policy,boundary.usage())
            for i,(kind,value,expected) in enumerate((
                    ("qga-service-files",{"exited":1,"exitcode":0,"out-data":"ssh.service enabled\n"},True),
                    ("qga-service-files",{"exited":1,"exitcode":0,"out-truncated":1,"out-data":"ssh.service enabled\n"},False),
                    ("qga-capabilities",{"supported_commands":[{"name":"guest-exec","enabled":True}]},False))):
                payload=json.dumps(value).encode()
                program=e.GATE+"sys.stdout.buffer.write("+repr(payload)+")"
                result=e._capture_worker(fd,"p1-"+str(i),(sys.executable,"-I","-B","-c",program),
                    mode="fixed-registered",expected=None,boundary=boundary,budget=budget,
                    duration_ns=self.policy.command_ns,cap=self.policy.output_cap,check=lambda:None,
                    stored=0,reserve=0,projection=kind,node="fixture")
                self.assertEqual(result["remote_completion_verified"],expected)
                self.assertFalse(result["host_containment_verified"])
                self.assertNotEqual(e.production_failure(result,family="guest",remote=True)["state"],"SUCCESS")
        finally:
            os.close(fd)

    def test_p3_network_management_projection_and_privacy(self):
        def project(kind, obj):
            data=json.dumps(obj).encode()
            state, value=e._project_stdout(kind, data, node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertTrue(e._verify_projected_stdout(kind,value,node="fixture"))
            self.assertNotIn(b"PRIVATE_SENTINEL",value)
            return json.loads(value)
        links=project("p3-links",[{"ifname":"vmbr0","ifindex":3,"linkinfo":{"info_kind":"bridge","info_data":{"vlan_filtering":1}},"address":"PRIVATE_SENTINEL"},
                                 {"ifname":"eno1","ifindex":2,"master":"vmbr0","mtu":1500},
                                 {"ifname":"vlan20","ifindex":4,"linkinfo":{"info_kind":"vlan","info_data":{"id":20}}}])
        self.assertEqual(links[0]["linkinfo"]["info_data"],{"vlan_filtering":True})
        self.assertEqual(links[1]["master"],"vmbr0")
        self.assertEqual(links[2]["linkinfo"]["info_data"],{"id":20})
        self.assertEqual(project("p3-bridge-vlan",[{"ifname":"vmbr0","vlans":[{"vlan":20,"vlanEnd":30,"flags":["PVID"]}]}])[0]["vlans"][0]["vlanEnd"],30)
        self.assertEqual(project("p3-network-config",[{"iface":"vmbr0","type":"bridge","bridge_ports":"eno1","method6":"static","address":"PRIVATE_SENTINEL"}])[0]["bridge_ports"],"eno1")
        self.assertEqual(project("p3-dns",{"dns1":"192.0.2.1","dns2":"2001:db8::1","search":"PRIVATE_SENTINEL"}),{"dns1":"ipv4","dns2":"ipv6"})
        self.assertEqual(project("p3-firewall-options",{"enable":1,"policy_in":"DROP","log_level_in":"PRIVATE_SENTINEL"}),{"enable":True,"policy_in":"DROP"})
        self.assertEqual(project("p3-users",[{"userid":"PRIVATE_SENTINEL@pam","enable":1,"expire":0,"email":"PRIVATE_SENTINEL"}]),[{"enable":True,"expire":0}])
        self.assertEqual(project("p3-roles",[{"roleid":"PRIVATE_SENTINEL","privs":"VM.Audit,Sys.Audit"}]),[{"privilege_count":2}])
        self.assertEqual(project("p3-acl",[{"type":"user","path":"/vms/100","ugid":"PRIVATE_SENTINEL","propagate":1}]),[{"type":"user","path_scope":"vms","propagate":True}])
        self.assertEqual(project("p3-sdn-vnets",[{"vnet":"vnet20","zone":"zone1","tag":20,"alias":"PRIVATE_SENTINEL"}]),[{"vnet":"vnet20","zone":"zone1","tag":20}])
        self.assertEqual(project("p3-sdn-zones",[{"zone":"zone1","type":"vlan","ipam":"PRIVATE_SENTINEL"}]),[{"zone":"zone1","type":"vlan"}])
        self.assertEqual(project("p3-ha",[{"sid":"vm:100","state":"started","max_restart":1,"comment":"PRIVATE_SENTINEL"}]),[{"state":"started","max_restart":1}])
        self.assertEqual(project("p3-replication",[{"id":"100-0","type":"local","disable":1,"target":"PRIVATE_SENTINEL"}]),[{"type":"local","disable":True}])
        self.assertEqual(project("p3-time",{"time":1700000000,"localtime":1700000001,"timezone":"PRIVATE_SENTINEL"}),{"time":1700000000,"localtime":1700000001})
        self.assertEqual(project("p3-subscription",{"status":"active","key":"PRIVATE_SENTINEL"}),{"status":"active"})
        for kind,data,expected in (("p3-time-sync", b"NTP=yes\nNTPSynchronized=no\n", {"NTP":True,"NTPSynchronized":False}),
                                   ("p3-kernel-log", b'{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"4","MESSAGE":"PRIVATE_SENTINEL"}\n', [{"priority":4,"realtime_usec":1700000000000000}])):
            state, receipt = e._project_stdout(kind,data,node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertTrue(e._verify_projected_stdout(kind,receipt,node="fixture"))
            self.assertEqual(json.loads(receipt),expected)
            self.assertNotIn(b"PRIVATE_SENTINEL",receipt)
        for kind,data in (("p3-time-sync",b"NTP=yes\nNTP=no\n"),("p3-kernel-log",b'{"PRIORITY":"7","__REALTIME_TIMESTAMP":"1"}'),("p3-users",b'[{}]')):
            with self.assertRaises(ValueError):
                e._project_stdout(kind,data,node="fixture")
        for kind,payload in (("p3-links",[{"ifname":"eno1","ifindex":2},{"ifname":"eno1","ifindex":3}]),
                             ("p3-bridge-vlan",[{"ifname":"eno1","vlans":[{"vlan":4095}]}]),
                             ("p3-network-config",[{"iface":"../etc"}]),("p3-dns",{"dns1":"not-an-address"})):
            with self.subTest(kind=kind),self.assertRaises((ValueError,TypeError)):
                e._project_stdout(kind,json.dumps(payload).encode(),node="fixture")

    def test_bridge_vlan_expanded_ranges_preserve_membership_and_replay(self):
        kind = "p3-bridge-vlan"
        def project(rows):
            return e._project_stdout(kind, json.dumps(rows).encode(), node="fixture")
        def membership(rows):
            return {r["ifname"]: {(vid, tuple(sorted(set(v.get("flags", [])))))
                    for v in r["vlans"] for vid in range(v["vlan"], v.get("vlanEnd", v["vlan"]) + 1)}
                    for r in rows}
        source = [{"ifname": "br"+str(i), "vlans": [{"vlan": vid,
                   **({"flags": ["PVID", "Egress Untagged"]} if vid == 1 else
                      {"flags": ["Egress Untagged"]} if 20 <= vid <= 30 else {})}
                   for vid in range(1,4095) if vid != 100]} for i in range(3)]
        source[0]["private"] = "PRIVATE_SENTINEL"
        state, data = project(source)
        self.assertEqual(state, "SUCCESS")
        clean = json.loads(data)
        self.assertEqual(membership(clean), membership(source))
        self.assertLess(sum(len(r["vlans"]) for r in clean), 30)
        self.assertNotIn(b"PRIVATE_SENTINEL", data)
        self.assertTrue(e._verify_projected_stdout(kind, data, node="fixture"))
        historical = [{"ifname":"br0","vlans":[{"vlan":20,"flags":[]},{"vlan":21,"flags":[]}]}]
        self.assertEqual(project(historical)[1], json.dumps(historical, sort_keys=True, separators=(",",":")).encode())
        boundary = [{"ifname":"br"+str(i),"vlans":[{"vlan":v} for v in range(1,n+1)]}
                    for i,n in enumerate((4094,4094,4))]
        self.assertEqual(sum(len(r["vlans"]) for r in json.loads(project(boundary)[1])),8192)
        irreducible = [{"ifname":"br"+str(i),"vlans":[{"vlan":v,"flags":["Egress Untagged"] if v%2 else []}
                       for v in range(1,4095)]} for i in range(3)]
        with self.assertRaisesRegex(ValueError,"VLAN source cap"):
            project(irreducible)
        for invalid in ({"vlan":4095},{"vlan":100,"vlanEnd":99},{"vlan":100,"flags":["PRIVATE_SENTINEL"]}):
            broken = source[:-1]+[{**source[-1],"vlans":[*source[-1]["vlans"][:-1],invalid]}]
            with self.assertRaises(ValueError):
                project(broken)
        with self.assertRaises(ValueError):
            project([*source,source[0]])
        with self.assertRaisesRegex(ValueError,"Projection input bound"):
            e._project_stdout(kind,b" "* (e.PROJECTION_CAP+1),node="fixture")

    def test_pci_optional_devicename_is_discarded_and_replayable(self):
        kind = "p2-pci"
        header = b"0000:00:01.0 0106: 8086:1234 (rev 02)\n"
        driver = b"\tKernel driver in use: ahci\n"
        state, original = e._project_stdout(kind,header+driver,node="fixture")
        self.assertEqual(state,"SUCCESS")
        for label in (b"\tDeviceName: PRIVATE_SENTINEL\n",
                      b"\tDeviceName: PRIVATE_SENTINEL\tSubsystem: 8086:5678\n"):
            state, data = e._project_stdout(kind,header+label+driver,node="fixture")
            self.assertEqual((state,data),("SUCCESS",original))
            self.assertNotIn(b"PRIVATE_SENTINEL",data)
            self.assertTrue(e._verify_projected_stdout(kind,data,node="fixture"))
            self.assertEqual(json.loads(data)[0]["driver"],"ahci")
        state, no_driver = e._project_stdout(kind,header+b"\tDeviceName: PRIVATE_SENTINEL\n",node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertIsNone(json.loads(no_driver)[0]["driver"])
        for invalid in (b"\tDeviceName: x\n\tDeviceName: y\n", b"\tDeviceName: x\tKernel driver in use: fake\n",
                        b"\tDeviceName: "+b"x"*1024+b"\n",b"\tDeviceName: x\x1b[31m\n",
                        b"\tDeviceName: x0000:00:02.0 0106: 8086:1234\n",
                        b"\tUnknown: x\n",driver+b"\tDeviceName: x\n",
                        driver+driver,header):
            with self.subTest(invalid=invalid[:40]), self.assertRaises(ValueError):
                e._project_stdout(kind,header+invalid,node="fixture")
        self.assertFalse(e._verify_projected_stdout(kind,b'[{"address":"PRIVATE_SENTINEL"}]',node="fixture"))

    def test_p3_residual_network_and_management_metadata(self):
        for kind,value in (("p3-nft-rules",json.dumps({"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"PRIVATE_SENTINEL"}},{"chain":{"family":"inet","name":"PRIVATE_SENTINEL"}},{"rule":{"family":"inet","expr":["PRIVATE_SENTINEL"]}}]}).encode()),("p3-iptables-rules",b"*filter\n:INPUT DROP [0:0]\n-A INPUT -m comment --comment PRIVATE_SENTINEL -j ACCEPT\nCOMMIT\n")):
            state,projected=e._project_stdout(kind,value,node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertTrue(e._verify_projected_stdout(kind,projected,node="fixture"))
            self.assertEqual(json.loads(projected),{"tables":1,"chains":1,"rules":1,"other_objects":0,"effective_rules_verified":False})
            self.assertNotIn(b"PRIVATE_SENTINEL",projected)
        with self.assertRaises(ValueError):
            e._p3_rule_counts("p3-iptables-rules",b"*filter\n-A INPUT -j ACCEPT\n")
        def project(kind, raw):
            if not isinstance(raw,bytes): raw=json.dumps(raw).encode()
            state, data=e._project_stdout(kind, raw, node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertTrue(e._verify_projected_stdout(kind,data,node="fixture"))
            self.assertNotIn(b"PRIVATE_SENTINEL",data)
            return json.loads(data)
        self.assertEqual(project("p3-ipv6-runtime",[{"ifname":"eno1","ifindex":2,"addr_info":[{"family":"inet6","local":"2001:db8::1","prefixlen":64,"scope":"global","dynamic":True,"label":"PRIVATE_SENTINEL"}]}]),[{"ifname":"eno1","ifindex":2,"addresses":[{"prefixlen":64,"scope":"global","dynamic":True}]}])
        self.assertEqual(project("p3-nic-driver",b"driver: igc\nfirmware-version: 1.2.3\nbus-info: 0000:01:00.0\nprivate: PRIVATE_SENTINEL\n"),{"driver":"igc","firmware_version":"1.2.3","firmware_state":"OBSERVED","bus_kind":"pci"})
        self.assertEqual(project("p3-nic-link",b"Settings for eno1:\n Speed: 2500Mb/s\n Duplex: Full\n Link detected: yes\n"),{"speed_mbps":2500,"duplex":"full","link_detected":True})
        self.assertIsNone(project("p3-nic-driver",b"driver: igc\nfirmware-version: PRIVATE_SENTINEL\n")["firmware_version"])
        self.assertEqual(project("p3-uptime",b"86400.25 1234.5\n"),{"uptime_seconds":86400})
        self.assertEqual(project("p3-firewall-nft",b"Id=proxmox-firewall.service\nLoadState=loaded\nActiveState=active\nSubState=running\n")["ActiveState"],"active")
        self.assertEqual(project("p3-repositories",{"files":[{"path":"PRIVATE_SENTINEL","repositories":[{"Enabled":True,"URIs":["PRIVATE_SENTINEL"]},{"Enabled":False},{"URIs":["PRIVATE_SENTINEL"]}]}],"errors":[]}),{"files":1,"entries":3,"enabled":1,"disabled":1,"unknown":1,"errors":0,"complete":False})
        self.assertEqual(project("p3-snapshot",[{"name":"private_snapshot","snaptime":1700000000,"description":"PRIVATE_SENTINEL"},{"name":"current","parent":"private_snapshot","running":0}]),[{"current":False,"parent_present":False,"snaptime":1700000000},{"current":True,"parent_present":True,"running":False}])
        self.assertEqual(project("p3-pending",[{"key":"memory","value":512,"pending":1024},{"key":"net0","value":"PRIVATE_SENTINEL","delete":1}]),[{"category":"memory","pending":True,"delete":False,"current_present":True},{"category":"network","pending":False,"delete":True,"current_present":True}])
        for kind, value in (("p3-ipv6-runtime",[{"ifname":"eno1","ifindex":2,"addr_info":[{"family":"inet6","local":"192.0.2.1","scope":"global","prefixlen":64}]}]),("p3-snapshot",[{"name":"current"},{"name":"current"}]),("p3-pending",[{"key":"memory"},{"key":"memory"}]),("p3-repositories",{"files":[{}]}),("p3-nic-driver",b"driver: igc\ndriver: bad\n"),("p3-firewall-nft",b"Id=other.service\nLoadState=loaded\nActiveState=active\nSubState=running\n")):
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                e._project_stdout(kind,value if isinstance(value,bytes) else json.dumps(value).encode(),node="fixture")

    def test_p3_pbs_projection_and_docker_guarded_candidate(self):
        for kind,payload in (("pbs-datastores",[{"name":"store1","path":"/PRIVATE_SENTINEL"}]),
                             ("pbs-verify",[{"id":"verify1","store":"store1","schedule":"PRIVATE_SENTINEL","ns":"PRIVATE_SENTINEL","ignore-verified":True}]),
                             ("pbs-prune",[{"id":"prune1","store":"store1","schedule":"PRIVATE_SENTINEL","keep-last":2}]),
                             ("pbs-gc",[{"store":"store1","comment":"PRIVATE_SENTINEL"}]),
                             ("pbs-sync",[{"store":"store1","remote":"PRIVATE_SENTINEL"}]),
                             ("pbs-tasks",[{"status":"ERROR: PRIVATE_SENTINEL","upid":"PRIVATE_SENTINEL"}])):
            state,data=e._project_stdout(kind,json.dumps(payload).encode(),node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertTrue(e._verify_projected_stdout(kind,data,node="fixture"))
            self.assertNotIn(b"PRIVATE_SENTINEL",data)
        with self.assertRaises(ValueError):
            e._project_stdout("pbs-prune",b'[{"id":"p","store":"s","schedule":"daily","keep-last":"PRIVATE_SENTINEL"}]',node="fixture")
        unit=b"Id=docker.service\nLoadState=loaded\nActiveState=active\nMainPID=42\nControlGroup=/PRIVATE_SENTINEL\n"
        state,data=e._project_stdout("app-docker-unit",unit,node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout("app-docker-unit",data,node="fixture"))
        self.assertNotIn(b"PRIVATE_SENTINEL",data)
        container={"Id":"a"*64,"ImageID":"sha256:"+"b"*64,"State":"running","Ports":[{"PrivatePort":80,"PublicPort":8080,"Type":"tcp","IP":"PRIVATE_SENTINEL"}],
                   "Mounts":[{"Type":"volume","Name":"data","Source":"PRIVATE_SENTINEL"},{"Type":"bind","Source":"PRIVATE_SENTINEL"}],
                   "NetworkSettings":{"Networks":{"default":{"IPAddress":"PRIVATE_SENTINEL"}}},"Labels":{"com.docker.compose.project":"proj","private":"PRIVATE_SENTINEL"},"Env":["PRIVATE_SENTINEL"]}
        for active,excluded in ((False,True),(True,False),(False,False)):
            with self.assertRaises(ValueError):
                e._p3_docker_projection("containers",[container],daemon_active=active,activation_excluded=excluded)
        doc=e._p3_docker_projection("containers",[container],daemon_active=True,activation_excluded=True)
        self.assertFalse(doc["transport_verified"])
        self.assertEqual(doc["rows"][0]["ports"],[{"protocol":"tcp","private_port":80,"public_port":8080}])
        self.assertEqual(doc["rows"][0]["mount_types"],["bind","volume"])
        self.assertIsNone(doc["rows"][0]["restart_policy"])
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(doc))
        with self.assertRaises(ValueError):
            e._p3_docker_projection("containers",[container,container],daemon_active=True,activation_excluded=True)

    def test_p3_pbs_detail_and_docker_inspect_projection_candidates(self):
        acl=[{"path":"/datastore/PRIVATE_SENTINEL","ugid":"PRIVATE_SENTINEL@pbs!token","roleid":"DatastoreReader","propagate":1}]
        state,data=e._project_stdout("pbs-acl",json.dumps(acl).encode(),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout("pbs-acl",data,node="fixture"))
        self.assertNotIn(b"PRIVATE_SENTINEL",data)
        with self.assertRaises(ValueError):
            e._p3_pbs_acl(acl+acl)
        self.assertEqual(e._p3_pbs_detail_candidate("version",{"version":"4.2.0","repoid":"PRIVATE_SENTINEL"}),{"version":"4.2.0","transport_verified":False})
        self.assertEqual(e._p3_pbs_detail_candidate("status",{"total":100,"used":20,"avail":80})["total"],100)
        self.assertEqual(e._p3_pbs_detail_candidate("groups",[{"backup-type":"vm","backup-count":2}])["reported_snapshots"],2)
        self.assertEqual(e._p3_pbs_detail_candidate("namespace",[{"ns":"PRIVATE_SENTINEL"}])["visible_namespaces"],1)
        rows=[{"backup-type":"vm","backup-id":"100","backup-time":1700000000,"owner":"PRIVATE_SENTINEL@pbs","protected":True,"verification":{"state":"ok"}}]
        detail=e._p3_pbs_detail_candidate("snapshots",rows)
        self.assertTrue(detail["rows"][0]["owner_present"])
        self.assertTrue(detail["rows"][0]["protected"])
        self.assertFalse(detail["all_namespaces_visible_proven"])
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(detail))
        with self.assertRaises(ValueError):
            e._p3_pbs_detail_candidate("snapshots",rows+rows)
        ident="a"*64
        payload={"Id":ident,"HostConfig":{"RestartPolicy":{"Name":"on-failure","MaximumRetryCount":3},"Binds":["PRIVATE_SENTINEL"]},"Config":{"Env":["PRIVATE_SENTINEL"]}}
        detail=e._p3_docker_inspect_candidate(ident,payload,selected_ids=[ident])
        self.assertEqual(detail["restart_policy"],{"name":"on-failure","maximum_retry_count":3})
        self.assertFalse(detail["transport_verified"])
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(detail))
        with self.assertRaises(ValueError):
            e._p3_docker_inspect_candidate(ident,payload,selected_ids=["b"*64])
        responses={"version":{"version":"4.2.0"},"admin/datastore":[{"store":"store1"}],
                   "admin/datastore/store1/namespace?max-depth=1":[{"ns":"private_ns"}],
                   "admin/datastore/store1/snapshots?ns=private_ns":rows}
        scope=e._p3_pbs_query_candidate(responses)
        self.assertEqual(scope["planned_requests"],8)
        self.assertFalse(scope["transport_verified"])
        self.assertNotIn("private_ns",json.dumps(scope))
        self.assertTrue(any(r["state"]=="ACCESS_UNAVAILABLE" for r in scope["results"]))
        with self.assertRaises(ValueError):
            e._p3_pbs_query_candidate({**responses,"admin/datastore/other/status":{}})
        container={"Id":ident,"ImageID":"sha256:"+"b"*64,"State":"running","Ports":[],"Mounts":[],"NetworkSettings":{"Networks":{}},"Labels":{}}
        docker=e._p3_docker_query_candidate({"/containers/json?all=1":[container],f"/containers/{ident}/json":payload},daemon_active=True,activation_excluded=True)
        self.assertEqual(docker["inventory"]["containers"]["rows"][0]["restart_policy"]["name"],"on-failure")
        self.assertFalse(docker["transport_verified"])
        with self.assertRaises(ValueError):
            e._p3_docker_query_candidate({f"/containers/{ident}/json":payload},daemon_active=True,activation_excluded=True)

    def test_i44_transport_projection_and_pbs_scope(self):
        ident="a"*64
        container={"Id":ident,"ImageID":"sha256:"+"b"*64,"State":"running","Ports":[{"Type":"tcp","PrivatePort":80,"PublicPort":8080}],"Mounts":[{"Type":"bind","Source":"/PRIVATE_SENTINEL"}],"NetworkSettings":{"Networks":{}},"Labels":{}}
        path=f"/containers/{ident}/json"
        payload={"guard":"DIRECT_LISTENER_PINNED","responses":{"/containers/json?all=1":[container],path:{"Id":ident,"HostConfig":{"RestartPolicy":{"Name":"on-failure","MaximumRetryCount":3}},"Config":{"Env":["PRIVATE_SENTINEL"]}}}}
        state,data=e._project_stdout(e.P3_DOCKER,json.dumps(payload).encode(),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout(e.P3_DOCKER,data,node="fixture"))
        self.assertNotIn(b"PRIVATE_SENTINEL",data)
        self.assertFalse(e._verify_projected_stdout(e.P3_DOCKER,b'{}',node="fixture"))
        calls=[]
        def get(route):
            calls.append(route)
            return {"version":{"version":"4.2.0"},"admin/datastore":[{"store":"store1"}],
                    "admin/datastore/store1/status":{"total":100,"used":20,"avail":80},
                    "admin/datastore/store1/namespace?max-depth=1":[{"ns":"unapproved"}],
                    "admin/datastore/store1/snapshots?ns=approved":[],
                    "admin/datastore/store1/groups?ns=approved":[],
                    "admin/datastore/store1/namespace?parent=approved&max-depth=1":[]}[route]
        receipt=e._p3_pbs_native_detail(get,("store1/approved",),namespace_children=True,check=lambda:None)
        self.assertEqual(len(calls),7)
        self.assertFalse(any("unapproved" in route for route in calls))
        self.assertEqual(len(calls),len(set(calls)))
        state,data=e._project_stdout(e.P3_NATIVE_PBS,json.dumps(receipt).encode(),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout(e.P3_NATIVE_PBS,data,node="fixture"))
        self.assertFalse(e._verify_projected_stdout(e.P3_NATIVE_PBS,b'{}',node="fixture"))

    def test_w3_pbs_get_failure_phase_and_visible_empty(self):
        from http.client import IncompleteRead
        from urllib.error import HTTPError, URLError
        from unittest.mock import MagicMock
        from pve_deepaudit import pbs_readonly as pbs
        cases = (
            (HTTPError("https://PRIVATE.invalid", 403, "PRIVATE", {}, None), "ACCESS_UNAVAILABLE"),
            (HTTPError("https://PRIVATE.invalid", 500, "PRIVATE", {}, None), "EXECUTION_FAILED"),
            (URLError("PRIVATE"), "TRANSPORT_FAILED"),
            (TimeoutError("PRIVATE"), "TRANSPORT_FAILED"),
            (IncompleteRead(b"PRIVATE"), "TRANSPORT_FAILED"),
            (b"x" * (pbs.MAX_RESPONSE + 1), "LIMIT_EXCEEDED"),
            (b"not JSON PRIVATE", "PARSE_FAILED"),
            (b'{"data":[],"data":[]}', "PARSE_FAILED"),
            (b'{"other":"PRIVATE"}', "PARSE_FAILED"),
            (json.dumps({"data": [{}] * 1001}).encode(), "LIMIT_EXCEEDED"),
            (b'{"data":[]}', "PARTIAL"),
        )
        for value, expected in cases:
            with self.subTest(expected=expected, value_type=type(value).__name__):
                opener = MagicMock()
                if isinstance(value, Exception):
                    opener.open.side_effect = value
                else:
                    response = opener.open.return_value.__enter__.return_value
                    response.status = 200
                    response.read.return_value = value
                def get(path):
                    if path == "version":
                        return {"version": "3.4.0"}
                    return pbs._get_json("https://fixture.invalid:8007", path, "fixture", None, 1, classify_failures=True)[0]
                with patch.object(pbs, "build_opener", return_value=opener):
                    receipt = e._p3_pbs_native_detail(get, ("store1",), namespace_children=False, check=lambda:None)
                record = receipt["results"][1]
                self.assertEqual(record["state"], expected)
                if expected == "PARTIAL":
                    self.assertEqual(record["metadata"]["visible_snapshots"], 0)
                else:
                    self.assertIsNone(record["metadata"])
                self.assertFalse(receipt["all_namespaces_visible_proven"])
                self.assertFalse(receipt["restore_proven"])
                state, data = e._project_stdout(e.P3_NATIVE_PBS, json.dumps(receipt).encode(), node="fixture")
                self.assertEqual(state, "SUCCESS")
                self.assertTrue(e._verify_projected_stdout(e.P3_NATIVE_PBS, data, node="fixture"))
                self.assertNotIn(b"PRIVATE", data)
                if expected != "PARTIAL":
                    record["metadata"] = {"private": "PRIVATE"}
                    with self.assertRaises(ValueError):
                        e._p3_pbs_native_receipt(receipt)

    def test_w3_docker_inspect_minimization_and_request_phases(self):
        import contextlib
        import io
        import stat
        from copy import deepcopy
        program = {"__name__":"fixture"}
        exec(compile(e.P3_DOCKER_PROGRAM,"<fixed-docker-worker>","exec"),program)
        ids = [f"{n:064x}" for n in range(1,10)]
        routes = [f"/containers/{ident}/json" for ident in ids]
        rows = [{"Id":ident,"ImageID":"sha256:"+"b"*64,"State":"running","Ports":[],
                 "Mounts":[{"Type":"volume","Name":"safe-volume"}],"NetworkSettings":{"Networks":{}},"Labels":{}} for ident in ids]
        policy = {"Name":"no","MaximumRetryCount":0}
        inspect = {"Id":ids[0],"HostConfig":{"RestartPolicy":policy,"Memory":0,"MemorySwap":-1,
                   "NanoCpus":10**9,"CpuQuota":-1,"CpuPeriod":100000,"PidsLimit":None,"Privileged":False,
                   "CapAdd":["CAP_NET_ADMIN","NET_ADMIN"],"CapDrop":None,"Binds":["PRIVATE_SENTINEL"]},
                   "State":{"Health":{"Status":"unhealthy","Log":["PRIVATE_SENTINEL"]}},
                   "Mounts":[{"Type":"volume","Name":"safe-volume","RW":False,"Destination":"/PRIVATE_SENTINEL"},
                             {"Type":"bind","RW":True,"Source":"/PRIVATE_SENTINEL"},
                             {"Type":"volume","Name":"PRIVATE_SENTINEL","RW":False}],
                   "Config":{"Env":["PRIVATE_SENTINEL"]}}
        clean = e._w3_docker_inspect_fields(inspect,["safe-volume"])
        self.assertEqual(clean,program["_w3_docker_inspect_fields"](inspect,["safe-volume"]))
        self.assertEqual(clean["HostConfig"]["CapAdd"],["NET_ADMIN"])
        self.assertIsNone(clean["HostConfig"]["PidsLimit"])
        self.assertEqual(clean["HostConfig"]["Memory"],0)
        self.assertEqual(clean["HostConfig"]["MemorySwap"],-1)
        self.assertIs(clean["HostConfig"]["Privileged"],False)
        self.assertEqual(clean["Mounts"],[{"Type":"volume","Name":"safe-volume","RW":False},
                         {"Type":"bind","RW":True},{"Type":"volume","RW":False}])
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(clean))
        for key,value in (("Memory",True),("PidsLimit",-2),("CapAdd",["PRIVATE_SENTINEL"]),("Privileged",0)):
            bad = deepcopy(inspect);bad["HostConfig"][key]=value
            with self.assertRaises(ValueError):e._w3_docker_inspect_fields(bad)
            with self.assertRaises(ValueError):program["_w3_docker_inspect_fields"](bad)
        calls=[]
        def get(fd,path,pid):
            calls.append(path)
            if path==program["LISTS"][0]:return rows
            if path==program["LISTS"][1]:return []
            if path==program["LISTS"][2]:raise OSError("PRIVATE_SENTINEL")
            if path==program["LISTS"][3]:return {"Volumes":[]}
            index=routes.index(path)
            if index==0:return inspect
            if index==1:raise program["RequestFailure"]("EXECUTION_FAILED")
            if index==2:raise PermissionError("PRIVATE_SENTINEL")
            if index==3:raise program["RequestFailure"]("PARSE_FAILED")
            if index==4:return {"Id":ids[index],"HostConfig":{"RestartPolicy":policy,"CapAdd":["PRIVATE_SENTINEL"]}}
            if index==5:return {"Id":ids[index],"HostConfig":{"RestartPolicy":policy},"Mounts":[{"Type":"bind"}]*65}
            return {"Id":ids[index],"HostConfig":{"RestartPolicy":policy}}
        fake_os=SimpleNamespace(geteuid=lambda:0,lstat=lambda _:SimpleNamespace(st_uid=0,st_mode=stat.S_IFDIR|0o700),
                 open=lambda *args:3,fstat=lambda _:SimpleNamespace(st_uid=0,st_mode=stat.S_IFSOCK|0o660),close=lambda _:None,
                 O_PATH=1,O_NOFOLLOW=2,O_CLOEXEC=4)
        program.update(os=fake_os,bounded=lambda *args:"systemd",guard=lambda _:((42,),"inode"),get=get)
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf):program["main"]()
        self.assertEqual(calls,[*program["LISTS"],*routes[:8]])
        worker=buf.getvalue().encode()
        self.assertNotIn(b"PRIVATE_SENTINEL",worker)
        state, projected=e._project_stdout(e.P3_DOCKER,worker,node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout(e.P3_DOCKER,projected,node="fixture"))
        value=json.loads(projected)
        self.assertEqual(value["responses"][routes[0]]["Mounts"],clean["Mounts"])
        self.assertEqual([value["dispositions"][route] for route in routes[:6]],
                         ["PARTIAL","EXECUTION_FAILED","ACCESS_UNAVAILABLE","PARSE_FAILED","PARSE_FAILED","LIMIT_EXCEEDED"])
        self.assertEqual(value["dispositions"][program["LISTS"][2]],"TRANSPORT_FAILED")
        inventory=e._p3_docker_query_candidate(value["responses"],daemon_active=True,activation_excluded=True,dispositions=value["dispositions"])
        self.assertEqual(inventory["inventory"]["images"]["rows"],[])
        self.assertIsNone(inventory["inventory"]["networks"])
        self.assertEqual(inventory["unplanned_inspect_count"],1)
        self.assertFalse(inventory["full_inventory_verified"])
        for mutation in ("missing_disposition","unplanned","private_field"):
            bad=deepcopy(value)
            if mutation=="missing_disposition":bad["dispositions"].pop(routes[1])
            if mutation=="unplanned":bad["dispositions"][routes[8]]="ACCESS_UNAVAILABLE"
            if mutation=="private_field":bad["responses"][routes[0]]["Config"]={"Env":["PRIVATE_SENTINEL"]}
            self.assertFalse(e._verify_projected_stdout(e.P3_DOCKER,json.dumps(bad,sort_keys=True,separators=(",",":")).encode(),node="fixture"))
        # Each real worker list projection must agree with the host, before
        # independently valid list/inspect evidence is committed to stdout.
        lists = program["LISTS"]
        valid = {lists[0]: rows, lists[1]: [], lists[2]: [], lists[3]: {"Volumes": []}}
        cases = (
            (lists[1], [{"Id":"sha256:"+"c"*64,"RepoTags":["invalid tag PRIVATE_SENTINEL"]}], "PARSE_FAILED"),
            (lists[1], [{"Id":"sha256:"+"c"*64,"RepoTags":["image:tag"]*21}], "LIMIT_EXCEEDED"),
            (lists[2], [{"Name":"invalid network","Driver":"bridge"}], "PARSE_FAILED"),
            (lists[3], {"Volumes":[{"Name":"volume","Driver":"invalid driver"}]}, "PARSE_FAILED"),
            (lists[0], [{**rows[0],"ImageID":"invalid hash"}], "PARSE_FAILED"),
            (lists[0], [{**rows[0],"Ports":[{"Type":"tcp","PrivatePort":True}]}], "PARSE_FAILED"),
            (lists[0], [{**rows[0],"Mounts":[{"Type":"volume","Name":"invalid volume"}]}], "PARSE_FAILED"),
            (lists[0], [{**rows[0],"Labels":{"com.docker.compose.project":"invalid name"}}], "PARSE_FAILED"),
            (lists[0], [{**rows[0],"NetworkSettings":{"Networks":{"invalid network":{}}}}], "PARSE_FAILED"),
        )
        for failed, bad_response, expected in cases:
            with self.subTest(route=failed, expected=expected, response=bad_response):
                calls.clear()
                responses = {**valid, failed:bad_response}
                def list_case(fd, path, pid):
                    calls.append(path)
                    return responses[path] if path in lists else {"Id":path.split("/")[2],"HostConfig":{"RestartPolicy":policy,"Memory":1024}}
                program["get"] = list_case
                buf=io.StringIO()
                with contextlib.redirect_stdout(buf):program["main"]()
                worker=buf.getvalue().encode()
                self.assertNotIn(b"PRIVATE_SENTINEL",worker)
                state, projected=e._project_stdout(e.P3_DOCKER,worker,node="fixture")
                self.assertEqual(state,"SUCCESS")
                self.assertTrue(e._verify_projected_stdout(e.P3_DOCKER,projected,node="fixture"))
                envelope=json.loads(projected)
                self.assertEqual(envelope["dispositions"][failed],expected)
                self.assertNotIn(failed,envelope["responses"])
                self.assertEqual(calls,[*lists,*(routes[:8] if failed!=lists[0] else [])])
                for peer in set(lists)-{failed}:
                    self.assertEqual(envelope["dispositions"][peer],"PARTIAL")
                    self.assertIn(peer,envelope["responses"])
                if failed!=lists[0]:
                    self.assertEqual(envelope["responses"][routes[0]]["HostConfig"]["Memory"],1024)
                # Never accept a receipt that reintroduces the rejected route.
                envelope["responses"][failed]=bad_response
                self.assertFalse(e._verify_projected_stdout(e.P3_DOCKER,json.dumps(envelope,sort_keys=True,separators=(",",":")).encode(),node="fixture"))
        # Peer identity failures remain global fail-closed, not retryable request dispositions.
        calls.clear()
        def reject(fd,path,pid):
            calls.append(path);raise ValueError("peer")
        program["get"]=reject
        with self.assertRaises(ValueError):program["main"]()
        self.assertEqual(calls,[program["LISTS"][0]])
        # Guard drift and duplicate container identity still abort the entire
        # envelope; list-local rejection must not admit a new target.
        calls.clear()
        program["get"]=list_case
        responses=valid
        identities=iter([((42,),"inode"),((42,),"inode"),((43,),"changed")])
        program["guard"]=lambda _:next(identities)
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf), self.assertRaises(ValueError):program["main"]()
        self.assertEqual(calls,[lists[0]])
        self.assertEqual(buf.getvalue(),"")
        program["guard"]=lambda _:((42,),"inode")
        responses={**valid,lists[0]:[rows[0],rows[0]]}
        calls.clear()
        with contextlib.redirect_stdout(buf), self.assertRaises(ValueError):program["main"]()
        self.assertEqual(calls,list(lists))
        self.assertEqual(buf.getvalue(),"")
        # Valid literal values and existing null/unknown semantics stay accepted.
        responses={**valid,lists[1]:[{"Id":"sha256:"+"c"*64,"RepoTags":["image:tag"]},{"Id":"sha256:"+"d"*64,"RepoTags":None}],
                   lists[2]:[{"Name":"bridge","Driver":"bridge"}],lists[3]:{"Volumes":[{"Name":"safe-volume","Driver":"local"}]}}
        calls.clear()
        with contextlib.redirect_stdout(buf):program["main"]()
        state,projected=e._project_stdout(e.P3_DOCKER,buf.getvalue().encode(),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout(e.P3_DOCKER,projected,node="fixture"))
        self.assertTrue(all(v=="PARTIAL" for v in json.loads(projected)["dispositions"].values()))

    def test_w3_pbs_legacy_http_error_and_existing_job_receipts(self):
        from urllib.error import HTTPError
        from unittest.mock import MagicMock
        from copy import deepcopy
        from pve_deepaudit import pbs_readonly as pbs
        opener=MagicMock();opener.open.side_effect=HTTPError("https://fixture.invalid",403,"denied",{},None)
        # Preserve pre-existing Native provisioning's HTTPError(403) contract.
        with patch.object(pbs,"build_opener",return_value=opener),self.assertRaises(HTTPError) as denied:
            pbs._get_json("https://fixture.invalid:8007","version","fixture",None,1)
        self.assertEqual(denied.exception.code,403)
        calls=[]
        def get(path):
            calls.append(path)
            return {"version":{"version":"4.2.0"},"admin/datastore":[],"admin/verify":[{"last-run-state":"OK","id":"PRIVATE_SENTINEL"}],
                    "admin/gc":[],"admin/prune":[{"last-run-state":"ERROR PRIVATE_SENTINEL"}],"config/verify":[],
                    "config/prune":[{"id":"job","store":"store","schedule":"daily","keep-last":2,"comment":"PRIVATE_SENTINEL"}]}[path]
        doc=e._p3_pbs_native_detail(get,(),namespace_children=False,check=lambda:None,job_metadata=True)
        self.assertEqual(calls,["version","admin/datastore",*pbs.PATHS,"config/verify","config/prune"])
        self.assertEqual(doc["schema"],"pve-deepaudit-c06-pbs-detail-v2")
        by_kind={r["kind"]:r for r in doc["results"]}
        self.assertEqual(by_kind["job-gc"]["metadata"]["visible_jobs"],0)
        self.assertEqual(by_kind["job-prune"]["metadata"]["last_run_state_counts"]["failure"],1)
        self.assertEqual(by_kind["config-prune"]["metadata"]["retention_setting_counts"]["keep-last"],1)
        self.assertNotIn("PRIVATE_SENTINEL",json.dumps(doc))
        state,data=e._project_stdout(e.P3_NATIVE_PBS,json.dumps(doc).encode(),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout(e.P3_NATIVE_PBS,data,node="fixture"))
        for mutation in ("omission","private","bool_count"):
            bad=deepcopy(doc)
            if mutation=="omission":bad["results"].pop()
            elif mutation=="private":bad["results"][-1]["metadata"]["secret"]="PRIVATE_SENTINEL"
            else:bad["results"][-1]["metadata"]["visible_jobs"]=True
            with self.assertRaises(ValueError):e._p3_pbs_native_receipt(bad)
        calls.clear()
        def old(path):
            calls.append(path)
            return {"version":"4.0.20"} if path=="version" else []
        older=e._p3_pbs_native_detail(old,(),namespace_children=False,check=lambda:None,job_metadata=True)
        self.assertEqual(calls,["version",*pbs.PATHS])
        self.assertEqual(e._p3_pbs_native_receipt(older),older)
        self.assertFalse(older["extended_api_qualified"])

    def test_i44_docker_activation_guard_rejects_before_socket_connect(self):
        from unittest.mock import Mock
        program={"__name__":"fixture"}
        exec(compile(e.P3_DOCKER_PROGRAM,"<fixed-docker-worker>","exec"),program)
        program["remaining"]=lambda:10
        active={"LoadState":"loaded","ActiveState":"active","SubState":"running","MainPID":"42"}
        for service,socket_unit in (({**active,"ActiveState":"inactive"},{"LoadState":"masked","ActiveState":"inactive"}),
                                    (active,{"LoadState":"loaded","ActiveState":"active"}),
                                    (active,{"LoadState":"loaded","ActiveState":"inactive"})):
            program["unit"]=lambda name:service if name=="docker.service" else socket_unit
            program["proc_identity"]=Mock(side_effect=AssertionError("guard passed"))
            with self.assertRaises(ValueError):
                program["guard"](0)
            program["proc_identity"].assert_not_called()

    def test_p2_passive_and_freebsd_projection_negatives(self):
        for kind,payload in (("kernel",b"FreeBSD 14.2 amd64\n"),
                             ("packages-freebsd",b"pkg\t2.0\npkg\t3.0\n"),
                             ("packages-freebsd",b"pkg\tPRIVATE/SECRET\n"),
                             ("usb-tree-summary",b"unqualified device path\n"),
                             ("zpool-capacity",b"tank 100G 20G 80G ONLINE\ntank 100G 20G 80G ONLINE\n"),
                             ("cpu-topology",b'{"lscpu":[{"field":"CPU(s):","data":"4"},{"field":"CPU(s):","data":"8"}]}')):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                e._project_stdout(kind,payload,node="fixture")
        state,data=e._project_stdout("qga-kernel",b'{"exited":1,"exitcode":0,"out-data":"FreeBSD 14.2 amd64"}',node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout("qga-kernel",data,node="fixture"))
        state,data=e._project_stdout("packages-freebsd",b"pkg\t2.0_1,1\n",node="fixture")
        self.assertTrue(e._verify_projected_stdout("packages-freebsd",data,node="fixture"))
        self.assertFalse(e._verify_projected_stdout("usb-tree-summary",b'{"root_hub_rows":1}',node="fixture"))

    def test_p2_storage_projection_rejects_malformed_and_duplicate_rows(self):
        for kind, data in (
            ("zfs-datasets", b"tank/data\t10G\t80G\t/tank/data\n" * 2),
            ("zfs-datasets", b"tank/data\twrong\t80G\t/tank/data\n"),
            ("dm-info", b"vg-lv|253|0|LVM-abc|L--w\n" * 2),
            ("dm-deps", b"vg-lv: 2 dependencies : (8, 1)\n")):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                e._project_stdout(kind, data, node="fixture")
        state, data = e._project_stdout("dm-info", b"vg-lv|253|0|LVM-PRIVATE_SENTINEL|L--w\n", node="fixture")
        self.assertEqual(state, "SUCCESS")
        self.assertNotIn(b"PRIVATE_SENTINEL", data)
        self.assertTrue(e._verify_projected_stdout("dm-info", data, node="fixture"))
        self.assertFalse(e._verify_projected_stdout("dm-info", b"vg-lv|253|0|LVM-PRIVATE_SENTINEL|L--w\n", node="fixture"))

    def test_p2_mount_capacity_fixed_child_and_drift(self):
        import subprocess
        text = Path("/proc/self/mountinfo").read_text()
        rows = {}
        for line in text.splitlines():
            left, sep, right = line.partition(" - ")
            a, b = left.split(), right.split()
            if not sep or len(a) < 6 or len(b) != 3:
                self.fail("Unqualified disposable mount fixture")
            rows.setdefault(a[4], []).append([a[0], a[2], a[3], b[0], b[1]])
        base = next((p for p in ("/dev/shm", "/tmp") if len(rows.get(p, [])) == 1 and rows[p][0][3] == "tmpfs" and Path(p).is_dir()), None)
        self.assertIsNotNone(base, "No supported memory-backed fixture mount")
        with tempfile.TemporaryDirectory(dir=base) as fixture:
            path = str(Path(fixture) / "data")
            Path(path).mkdir()
            chain = {p:v[0] for p,v in rows.items() if p == "/" or path == p or path.startswith(p+"/")}
            self.assertTrue(all(len(rows[p]) == 1 for p in chain))
            def run(target, expected):
                payload = json.dumps([target,expected,"",0],separators=(",", ":"))
                result = subprocess.run(("/usr/bin/python3","-I","-B","-c",e.P2_MOUNT_PROGRAM,payload),capture_output=True,check=True,timeout=10)
                return e._p2_mount_result(json.loads(result.stdout))
            self.assertEqual(run(path,chain)["state"],"OBSERVED")
            drift = {**chain, base:["0",*chain[base][1:]]}
            self.assertEqual(run(path,drift)["state"],"ACCESS_UNAVAILABLE")
            link = Path(fixture)/"link"; link.symlink_to(path)
            self.assertEqual(run(str(link),chain)["state"],"ACCESS_UNAVAILABLE")

    def test_p2_freebsd_detail_projection_replay_and_privacy(self):
        samples = {
            "freebsd-interfaces": b"em0 lo0 PRIVATE_SENTINEL\n",
            "freebsd-process-names": b"sshd\n[thread]\nPRIVATE_SENTINEL\n",
            "freebsd-listeners": b"USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\nroot sshd 12 3 tcp4 *:22 *:*\nroot PRIVATE_SENTINEL 13 4 udp6 *:53 *:*\n",
            "freebsd-route": b"Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGS em0\n192.0.2.0/24 link#1 U em0\nInternet6:\nDestination Gateway Flags Netif Expire\n::1 link#2 UH lo0\n",
            "freebsd-mountinfo": b"/dev/ada0p2 / ufs rw 1 1\nPRIVATE_SENTINEL /private tmpfs ro 0 0\n",
            "freebsd-df": b"Filesystem 1024-blocks Used Avail Capacity iused ifree %iused Mounted on\n/dev/ada0p2 100 20 80 20% 10 90 10% /\nPRIVATE_SENTINEL 100 20 80 20% 10 90 10% /private\n",
        }
        docs={}
        for kind,data in samples.items():
            state, normalized=e._project_stdout(kind,data,node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertTrue(e._verify_projected_stdout(kind,normalized,node="fixture"))
            self.assertNotIn(b"PRIVATE_SENTINEL",normalized)
            self.assertNotIn(b"192.0.2.",normalized)
            self.assertNotIn(b"/private",normalized)
            docs[kind]=json.loads(normalized)
        self.assertEqual(docs["freebsd-interfaces"]["interface_types"],{"em":1,"lo":1,"other":1})
        self.assertEqual(docs["freebsd-process-names"]["process_types"],{"sshd":1,"bracketed":1,"other":1})
        self.assertEqual(docs["freebsd-listeners"]["protocol_families"],{"tcp4":1,"udp6":1})
        self.assertEqual(docs["freebsd-route"]["families_observed"],["ipv4","ipv6"])
        self.assertEqual(docs["freebsd-route"]["route_types"],{"gateway":1,"non_gateway":2})
        self.assertEqual(docs["freebsd-mountinfo"]["access_modes"],{"ro":1,"rw":1})
        self.assertEqual([r["mount_scope"] for r in docs["freebsd-df"]["rows"]],["root","other"])
        for kind,key,value in (("freebsd-interfaces","interface_types",{"em":3,"PRIVATE_SENTINEL":1}),
                ("freebsd-listeners","protocol_families",{"tcp4":2}),
                ("freebsd-route","families_observed",["ipv4"]),
                ("freebsd-mountinfo","root_access_mode","invalid"),
                ("freebsd-process-names","process_types",{"other":1})):
            candidate={**docs[kind],key:value}
            self.assertFalse(e._verify_projected_stdout(kind,json.dumps(candidate,sort_keys=True,separators=(",",":")).encode(),node="fixture"))
        with self.assertRaises(ValueError):
            e._project_stdout("freebsd-route",b"Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\nDestination Gateway Flags Netif Expire\n",node="fixture")

    def test_p2_hardware_storage_and_freebsd_negative_projections(self):
        for kind,data in (("p2-dmi",b"No SMBIOS available\n"),
                          ("p2-pci",b"0000:00:01.0 0106: 8086:1234\n0000:00:01.0 0106: 8086:1234\n"),
                          ("p2-usb-ids",b'[{"bus":"001","device":"001","vid":"1234","pid":"5678","serial":"SECRET"}]'),
                          ("p2-sensors",b'{"chip":{"channel":{"temp1_input":NaN}}}'),
                          ("p2-zfs-snapshots",b"tank/data@s1\t10\t20\tbad\n"),
                          ("freebsd-route",b"default via 192.0.2.1 dev eth0\n"),
                          ("freebsd-route",b"Routing tables\nInternet:\nInternet6:\nDestination Gateway Flags Netif Expire\ndefault fe80::1 UGS em0\n"),
                          ("freebsd-mountinfo",b"1 1 8:1 / / rw - ext4 /dev/sda rw\n"),
                          ("freebsd-df",b"Filesystem 1K-blocks Used Available Use% Mounted on\n")):
            with self.subTest(kind=kind),self.assertRaises((ValueError,TypeError)):
                e._project_stdout(kind,data,node="fixture")
        with self.assertRaises(ValueError):
            e._p2_mount_result({"state":"OBSERVED","counters":{"f_frsize":1,"f_blocks":1,"f_bfree":2,"f_bavail":1,"f_files":0,"f_ffree":0,"f_favail":0}})
        self.assertFalse(e._verify_projected_stdout("p2-pci",b"[]",node="fixture"))
        self.assertEqual(e._project_stdout("init-kind",b"PRIVATE_SENTINEL\n",node="fixture"),("SUCCESS",b"unknown\n"))

    def test_p2_lvm_scoped_metadata_and_rejections(self):
        from copy import deepcopy
        uid=lambda n: (str(n)*6)+("-"+str(n)*4)*5+"-"+str(n)*6
        pv={"pv_name":"/dev/nvme0n1p3","pv_uuid":uid(1),"vg_name":"pve","vg_uuid":uid(2),"pv_size":"1000","pv_free":"100","pv_attr":"a--"}
        vg={"vg_name":"pve","vg_uuid":uid(2),"vg_attr":"wz--n-","vg_size":"1000","vg_free":"100","pv_count":"1","lv_count":"2"}
        pool={"vg_name":"pve","vg_uuid":uid(2),"lv_name":"data","lv_uuid":uid(3),"lv_attr":"twi---tz--","lv_size":"800","pool_lv":""}
        lv={"vg_name":"pve","vg_uuid":uid(2),"lv_name":"vm-100-disk-0","lv_uuid":uid(4),"lv_attr":"Vwi---tz--","lv_size":"500","pool_lv":"data"}
        payload={"report":[{"pv":[pv],"vg":[vg],"lv":[pool,lv],"pvseg":[],"seg":[]}]}
        selector=[["nvme0n1p3","nvme0n1","259:0",4,"a"*64]]
        calls=[]
        capture=e._p2_lvm_capture_candidate(selector,binding=lambda _: ("bound",),report=lambda argv:(calls.append(argv),json.dumps(payload).encode())[1])
        self.assertEqual(capture["state"],"CAPTURED")
        self.assertEqual(calls[0][:5],("/usr/sbin/lvm","fullreport","--readonly","--devices","/dev/nvme0n1p3"))
        state,projected=e._project_stdout(e.P2_LVM_OPERATION,json.dumps(capture).encode(),node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout(e.P2_LVM_OPERATION,projected,node="fixture"))
        self.assertTrue(json.loads(projected)["report"]["vgs"][0]["complete"])
        self.assertNotIn(uid(2).encode(),projected)
        partial=deepcopy(capture); partial["report"]["report"][0]["vg"][0]["pv_count"]="2"
        self.assertFalse(e._p2_lvm_result(partial)["report"]["vgs"][0]["complete"])
        for field,value in (("pv_name","/dev/sda"),("vg_uuid",uid(9)),("pv_free","1001")):
            bad=deepcopy(capture);bad["report"]["report"][0]["pv"][0][field]=value
            with self.assertRaises(ValueError):e._p2_lvm_result(bad)
        bad=deepcopy(capture);bad["report"]["report"][0]["pv"].append(pv)
        with self.assertRaises(ValueError):e._p2_lvm_result(bad)
        bad=deepcopy(capture);bad["devices"]=["nvme0n2p3"]
        with self.assertRaises(ValueError):e._p2_lvm_result(bad)
        bindings=iter([("before",),("after",)])
        self.assertEqual(e._p2_lvm_capture_candidate(selector,binding=lambda _:next(bindings),report=lambda _:json.dumps(payload).encode())["state"],"TARGET_CHANGED")
        with patch.object(e,"_p2_lvm_vector",side_effect=AssertionError("no scan")):
            def deny(_):raise PermissionError("standby")
            self.assertEqual(e._p2_lvm_capture_candidate(selector,binding=deny,report=lambda _:b"")["state"],"POWER_UNQUALIFIED")
        with self.assertRaises(ValueError):e._p2_lvm_vector([["../../sda","nvme0n1","259:0",4,"a"*64]])

    def test_p2_lvm_confined_transport_mock(self):
        from contextlib import nullcontext
        from unittest.mock import MagicMock
        selected=[["nvme0n1p3","nvme0n1","259:0",4,"a"*64]]
        binding=("00000000-0000-0000-0000-000000000001", (("nvme0n1p3",(259,3),4,(),"pv","pci"),))
        argv=e._p2_lvm_vector(selected)
        proc=MagicMock(); proc.__enter__.return_value=proc
        proc.poll.return_value=0; proc.wait.return_value=0
        proc.stdout.fileno.return_value=99
        poll=MagicMock(); poll.__enter__.return_value=poll; poll.select.return_value=[1]
        with patch.object(raw,"_trusted_vector",side_effect=lambda a:a), \
                patch.object(e,"_executable_stamp",return_value=("same",)), \
                patch.object(e.os,"open",return_value=77) as op, \
                patch.object(e.os,"close"), \
                patch.object(raw,"_bound_health_handle",return_value=nullcontext(78)), \
                patch.object(e,"_p2_lvm_live_binding",return_value=binding), \
                patch.object(e.subprocess,"Popen",return_value=proc) as launch, \
                patch.object(e.selectors,"DefaultSelector",return_value=poll), \
                patch.object(e.os,"read",side_effect=[b"  LVM version: 2.03.16(2) (2022-05-18)\n",b"",b"{}",b""]):
            self.assertEqual(e._p2_lvm_confined_report(selected,binding,argv),b"{}")
            self.assertEqual(launch.call_count,2)
            preflight=launch.call_args_list[0].args[0]
            self.assertNotIn("--dev-bind",preflight)
            self.assertEqual(preflight[-3:],["version","--driverloaded","n"])
            command=launch.call_args.args[0]
            self.assertEqual(command[command.index("--dev-bind")+1:command.index("--dev-bind")+3],
                             ["/proc/self/fd/78","/dev/nvme0n1p3"])
            self.assertIn("--unshare-all",command)
            self.assertEqual(command[command.index("--")+1:],list(argv))
            self.assertEqual(launch.call_args.kwargs["pass_fds"],(78,))
            self.assertEqual(op.call_args.args[0],"/dev/nvme0n1p3")
        with patch.object(raw,"_trusted_vector",side_effect=FileNotFoundError), \
                patch.object(e.os,"open",side_effect=AssertionError("no device access")):
            with self.assertRaises(FileNotFoundError):
                e._p2_lvm_confined_report(selected,binding,argv)

    def test_native_lvm_version_before_bound_device_access(self):
        self.assertEqual(e._p2_lvm_version(b"LVM version: 2.03.31(2) (2025-03-04)\n"),"2.03.31(2) (2025-03-04)")
        for payload in (b"", b"LVM version: 2.03.99\n", b"LVM version: 2.03.16\nLVM version: 2.03.31\n"):
            with self.assertRaises(PermissionError):
                e._p2_lvm_version(payload)
        selected=[["nvme0n1p3","nvme0n1","259:0",4,"a"*64]]
        binding=("boot",(("nvme0n1p3",(259,3),4,(),"pv","pci"),))
        with patch.object(raw,"_trusted_vector",side_effect=lambda a:a), \
                patch.object(e,"_executable_stamp",return_value=("same",)), \
                patch.object(e,"_guarded_stdout",return_value=b"LVM version: 2.03.99\n") as query, \
                patch.object(e.os,"open",side_effect=AssertionError("device opened before version gate")):
            with self.assertRaises(PermissionError):
                e._p2_lvm_confined_report(selected,binding,e._p2_lvm_vector(selected))
            self.assertEqual(query.call_count,1)
            self.assertNotIn("--dev-bind",query.call_args.args[0])

    def test_native_network_worker_discards_drifted_output(self):
        import io
        for selector, helper, expected in ((["p3-nic-driver-00","eno1",2],"_native_nic_binding",("/usr/sbin/ethtool","-i","eno1")),
                                           (["p3-nft-rules"],"_native_firewall_binding",e.P3_HOST_VECTORS["p3-nft-rules"]),
                                           (["p3-iptables-rules"],"_native_firewall_binding",e.P3_HOST_VECTORS["p3-iptables-rules"])):
            for drift in (False,True):
                output=io.BytesIO()
                with patch.object(e.sys,"argv",["-c",json.dumps(selector)]), \
                        patch.object(e.sys,"stdout",SimpleNamespace(buffer=output)), \
                        patch.object(e,helper,side_effect=[("before",),("after" if drift else "before",)]), \
                        patch.object(e,"_executable_stamp",return_value=("/usr/sbin/xtables-legacy-multi" if selector[0]=="p3-iptables-rules" else expected[0],)), \
                        patch.object(raw,"_trusted_vector",side_effect=lambda argv:argv), \
                        patch.object(e,"_guarded_stdout",return_value=b"projectable transient") as query:
                    if drift:
                        with self.assertRaises(PermissionError):
                            e._native_guarded_network_worker()
                    else:
                        e._native_guarded_network_worker()
                    self.assertEqual(output.getvalue(),b"" if drift else b"projectable transient")
                    self.assertEqual(query.call_args.args[0],expected)
                    self.assertEqual(query.call_args.kwargs["executable"],"/usr/sbin/xtables-legacy-multi" if selector[0]=="p3-iptables-rules" else expected[0])

    def test_native_firewall_rejects_possible_module_activation(self):
        with patch.object(e,"_p2_usb_field",return_value="0"), \
                patch.object(e,"_guarded_stdout") as query:
            with self.assertRaises(PermissionError):
                e._native_firewall_binding("p3-nft-rules",end=123)
            query.assert_not_called()

    def test_native_firewall_backend_and_module_qualification(self):
        def service(source, active):
            return ("Id="+e.P3_FIREWALL_UNITS[source]+"\nLoadState=loaded\nActiveState="+active+
                    "\nSubState="+("running" if active=="active" else "dead")+"\n").encode()
        legacy=service("p3-firewall-legacy","inactive")
        nft=service("p3-firewall-nft","active")
        def field(path):
            return "1" if path.name=="modules_disabled" else "live"
        with patch.object(e,"_p2_usb_field",side_effect=field), \
                patch.object(raw,"_trusted_vector",side_effect=lambda argv:argv), \
                patch.object(e,"_guarded_stdout",side_effect=[legacy,nft]), \
                patch.object(e,"_native_netns_stamp",return_value=("boot",1,2)), \
                patch.object(e.Path,"stat",return_value=SimpleNamespace(st_dev=1,st_ino=2)):
            stamp=e._native_firewall_binding("p3-nft-rules",end=123)
            self.assertEqual(stamp[2],(("nf_tables",1,2),))
        with patch.object(e,"_p2_usb_field",side_effect=field), \
                patch.object(raw,"_trusted_vector",side_effect=lambda argv:argv), \
                patch.object(e,"_guarded_stdout",side_effect=[service("p3-firewall-legacy","active"),nft]):
            with self.assertRaises(PermissionError):
                e._native_firewall_binding("p3-nft-rules",end=123)
        with patch.object(e,"_p2_usb_field",side_effect=lambda path: "1" if path.name=="modules_disabled" else "coming"), \
                patch.object(raw,"_trusted_vector",side_effect=lambda argv:argv), \
                patch.object(e,"_guarded_stdout",side_effect=[legacy,nft]):
            with self.assertRaises(PermissionError):
                e._native_firewall_binding("p3-nft-rules",end=123)

    def test_native_nic_saved_index_and_physical_binding(self):
        link=Path("/sys/devices/pci0/eth/net/eno1")
        device=Path("/sys/devices/pci0/eth")
        driver=Path("/sys/bus/pci/drivers/igc")
        resolved={"/sys/class/net/eno1":link,str(link/"device"):device,str(device/"driver"):driver}
        with patch.object(e.Path,"resolve",autospec=True,side_effect=lambda path,**kw:resolved[str(path)]), \
                patch.object(e.Path,"stat",return_value=SimpleNamespace(st_dev=1,st_ino=2)), \
                patch.object(e,"_p2_usb_field",side_effect=lambda path:"active" if path.name=="runtime_status" else "2"), \
                patch.object(e,"_native_netns_stamp",return_value=("boot",1,2)):
            stamp=e._native_nic_binding("eno1",2)
            self.assertEqual(stamp[1][2][0],str(driver))
            with self.assertRaises(PermissionError):
                e._native_nic_binding("eno1",3)
            with self.assertRaises(PermissionError):
                e._native_nic_binding("../eno1",2)

    def test_native_worker_prepares_fixed_selectors_not_caller_argv(self):
        from pve_deepaudit import mvp02_collector as c
        window={"node":"fixture","since":1700000000,"until":1700000000+90*86400}
        op=e.P3_NIC_IDS[0]
        dispatch=c.Dispatch(op,"host",("/usr/sbin/ethtool","-i","eno1"))
        with patch.object(c,"production_dispatch",return_value=(dispatch,"p3-nic-driver")), \
                patch.object(c,"_p3_nic_targets",return_value=[{"ifname":"eno1","ifindex":2}]), \
                patch.object(raw,"_trusted_vector",side_effect=lambda argv:argv):
            _,_,command=e._prepare_registered_worker(None,node="fixture",window=window,operation=op,native=True)
            self.assertEqual(json.loads(command[-1]),[op,"eno1",2])
            self.assertIn("_native_guarded_network_worker",command[-2])
        with patch.object(c,"production_dispatch",return_value=(dispatch,"p3-nic-driver")), \
                patch.object(c,"_p3_nic_targets",return_value=[{"ifname":"eno2","ifindex":3}]), \
                patch.object(raw,"_trusted_vector",side_effect=lambda argv:argv):
            with self.assertRaises(PermissionError):
                e._prepare_registered_worker(None,node="fixture",window=window,operation=op,native=True)

    def test_p2_cached_usb_inventory_drift_and_path_guard(self):
        devices=self.base/"devices"; root=self.base/"usb"; devices.mkdir(); root.mkdir()
        usb=devices/"1-1";usb.mkdir()
        for k,v in {"busnum":"1","devnum":"2","idVendor":"152d","idProduct":"0578","serial":"PRIVATE_SENTINEL"}.items():
            (usb/k).write_text(v+"\n")
        (root/"1-1").symlink_to(usb)
        self.assertEqual(e._p2_usb_inventory(root,devices),[{"bus":"001","device":"002","vid":"152d","pid":"0578"}])
        (root/"1-2").symlink_to(self.base)
        with self.assertRaises(ValueError):
            e._p2_usb_inventory(root,devices)

    def test_p2_usb_sysfs_attachment_and_power(self):
        bridge = Path("/sys/devices/pci0000:00/usb1/1-2")
        interface = bridge / "1-2:1.0"
        scsi = interface / "host6/target6:0:0/6:0:0:0"
        real = scsi / "block/sdb"
        links = {Path("/sys/class/block/sdb"): real, real / "device": scsi,
                 interface / "driver": Path("/sys/bus/usb/drivers/uas")}
        fields = {real / "dev": "8:16", real / "diskseq": "7", scsi / "type": "0",
                  interface / "bInterfaceClass": "08", interface / "bInterfaceSubClass": "06",
                  interface / "bInterfaceProtocol": "62", bridge / "idVendor": "152d",
                  bridge / "idProduct": "0578", bridge / "bcdDevice": "0204",
                  scsi / "wwid": "naa.5000123456789abc", scsi / "state": "running"}
        fields.update({p / "power/runtime_status": "active" for p in (bridge, interface, scsi)})
        with patch.object(Path, "resolve", lambda p, strict: links[p]), \
                patch.object(Path, "exists", return_value=False), \
                patch.object(e, "_p2_usb_field", side_effect=lambda p: fields[p]):
            self.assertEqual(e._p2_usb_sysfs("sdb", (8, 16), 7),
                             ((real, interface, ("152d", "0578", "0204"), "uas", fields[scsi / "wwid"]), True))
            fields[bridge / "power/runtime_status"] = "suspended"
            self.assertFalse(e._p2_usb_sysfs("sdb", (8, 16), 7)[1])
            with self.assertRaises(PermissionError):
                e._p2_usb_sysfs("sdb", (8, 16), 8)
            fields[interface / "bInterfaceProtocol"] = "50"
            with self.assertRaises(PermissionError):
                e._p2_usb_sysfs("sdb", (8, 16), 7)

    def test_p2_usb_same_fd_power_and_identity_guard(self):
        import base64
        import ctypes
        import stat
        import struct
        from pve_deepaudit.smart_state import smart_exit_bits
        boot = e._boot_id()
        selector = ["sdb", "8:16", 7, hashlib.sha256(boot.encode()).hexdigest()]
        file = self.base / "ordinary-fixture"
        file.write_bytes(b"fixture")
        fd = os.open(file, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        block = SimpleNamespace(st_mode=stat.S_IFBLK | 0o400, st_rdev=os.makedev(8,16))
        wwn = "5000123456789abc"
        binding = (Path("/sys/devices/fixture/block/sdb"), Path("/sys/devices/fixture/1-1:1.0"),
                   ("152d", "0578", "0204"), "uas", "naa."+wwn)
        ata = bytearray(512)
        struct.pack_into("<H", ata, 168, 0x4100)
        for i, chunk in enumerate([b"PR", b"IV", b"AT", b"E_", b"SE", b"NT", b"IN", b"EL", b"  ", b"  "]):
            struct.pack_into("<H", ata, 20+i*2, int.from_bytes(chunk, "big"))
        for i in range(4):
            struct.pack_into("<H", ata, 216+i*2, int(wwn[i*4:i*4+4],16))
        ata[510] = 0xa5
        ata[511] = -sum(ata) % 256
        smart = bytearray(512)
        smart[0] = 1
        smart[2:7] = bytes([5, 1, 0, 99, 90])
        smart[7:13] = b"SECRET"
        smart[511] = -sum(smart) % 256
        calls = []
        real_fstat = os.fstat
        inode = real_fstat(fd).st_ino
        for scenario in ("active", "standby", "late-standby", "bad-power", "unknown-bridge", "runtime-inactive", "wwn-mismatch", "drift"):
            calls.clear()
            power_calls = 0
            seq_calls = 0
            def ioctl(handle, request, buf, mutate):
                nonlocal power_calls, seq_calls
                self.assertEqual(real_fstat(handle).st_ino, inode)
                self.assertEqual(os.lseek(handle, 0, os.SEEK_CUR), 1) # dup shares one open file description
                if request == 0x80081280:
                    seq_calls += 1
                    struct.pack_into("=Q", buf, 0, 8 if scenario == "drift" and seq_calls > 2 else 7)
                    return 0
                self.assertEqual(request, 0x2285)
                addr, cdb, sense, timeout = struct.unpack_from("=QQQI", buf, 16)
                vector = ctypes.string_at(cdb,16)
                command = vector[14]
                calls.append(command)
                self.assertEqual(timeout,5000)
                if command == 0xe5:
                    self.assertEqual(vector, bytes.fromhex("8506200000000000000000000000e500"))
                    power_calls += 1
                    if scenario == "bad-power":
                        return 0
                    payload = bytearray(22)
                    payload[:4] = b"\x72\x01\x00\x1d"
                    payload[7:10] = b"\x0e\x09\x0c"
                    payload[13] = 0 if scenario == "standby" or (scenario == "late-standby" and power_calls == 2) else 0xff
                    payload[21] = 0x50
                    ctypes.memmove(sense,bytes(payload),22)
                    buf[64:68] = bytes([2,1,0,22])
                    struct.pack_into("=I",buf,80,1)
                elif command == 0xec:
                    self.assertEqual(vector, bytes.fromhex("85080e0000000100000000000000ec00"))
                    ctypes.memmove(addr,bytes(ata),512)
                elif command == 0xb0:
                    self.assertEqual(vector, bytes.fromhex("85080e00d000010000004f00c200b000"))
                    ctypes.memmove(addr,bytes(smart),512)
                else:
                    self.fail("unexpected command")
                return 0
            actual = (binding if scenario not in ("unknown-bridge","wwn-mismatch") else
                (*binding[:2], ("ffff","ffff","0000"), *binding[3:]) if scenario == "unknown-bridge" else
                (*binding[:4], "naa.5000000000000001"))
            # No real device access: use a pre-opened ordinary file.
            os.lseek(fd,1,os.SEEK_SET)
            duplicate = os.dup(fd)
            with patch.object(e, "_p2_usb_sysfs", return_value=(actual,scenario!="runtime-inactive")), \
                 patch.object(e.os,"open",return_value=duplicate) as opened, \
                 patch.object(e.os,"fstat",return_value=block), patch.object(fcntl,"ioctl",side_effect=ioctl):
                result = e._p2_usb_capture(selector)
            if not opened.called:
                os.close(duplicate)
            expected = {"active":"CAPTURED", "standby":"STANDBY_REPORTED", "late-standby":"STANDBY_REPORTED",
                        "bad-power":"POWER_UNQUALIFIED", "unknown-bridge":"UNSUPPORTED_BRIDGE",
                        "runtime-inactive":"RUNTIME_POWER_UNQUALIFIED", "wwn-mismatch":"MEDIA_IDENTITY_UNQUALIFIED", "drift":"TARGET_CHANGED"}[scenario]
            self.assertEqual(result["state"],expected,scenario)
            if scenario == "active":
                self.assertEqual(calls,[0xe5,0xec,0xe5,0xb0])
                self.assertEqual(base64.b64decode(result["payload_b64"]),smart)
            elif scenario in ("standby","late-standby"):
                self.assertEqual(calls,[0xe5] if scenario=="standby" else [0xe5,0xec,0xe5])
            elif scenario in ("unknown-bridge","runtime-inactive"):
                self.assertFalse(opened.called)
                self.assertEqual(calls,[])
            elif scenario != "drift":
                self.assertNotIn(0xb0,calls)
            state, projected = e._project_stdout("usb-health",json.dumps(result).encode(),node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertTrue(e._verify_projected_stdout("usb-health",projected,node="fixture"))
            self.assertNotIn(b"PRIVATE_SENTINEL",projected)
            self.assertNotIn(wwn.encode(),projected)
            self.assertIsNone(json.loads(projected)["smartctl_exit_bits"])
            self.assertFalse(json.loads(projected)["no_wake_verified"])
            if scenario != "active":
                self.assertIsNone(json.loads(projected)["health"])
        for name in ("sdb1","dm-0","zd0","loop0","md0"):
            with self.assertRaises(ValueError):
                e._p2_usb_selector([name,*selector[1:]])
        self.assertEqual(smart_exit_bits({"smartctl":{"exit_status":8}},4),12)

    def test_p2_usb_binding_drift_and_thin_negative(self):
        block = {"blockdevices":[{"name":"sdb","type":"disk","tran":"usb"},{"name":"sdb1","type":"part","tran":"usb"}]}
        snap = {"blockdevices":[{"name":"sdb","kname":"sdb","type":"disk","tran":"usb","maj:min":"8:16","disk-seq":3}]}
        for after, boot_after in ((None,"a"*64),(snap,"b"*64),
            ({"blockdevices":[{**snap["blockdevices"][0],"disk-seq":4}]},"a"*64)):
            rows = e._p2_usb_binding(block,snap,after,"a"*64,boot_after)
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]["instance_state"],"UNQUALIFIED")
            self.assertFalse(rows[0]["smart_execution_authorized"])
        for data in (b"vg: 0 1024 thin-pool 1 11/10 1/2 rw\n", b"vg: 0 1024 thin-pool Fail\n",
                     b"vg: 0 1024 linear 8:1 0\n"*2):
            with self.assertRaises(ValueError):
                e._project_stdout("dm-status",data,node="fixture")
        for kind,data in (("freebsd-process-names",b"sshd --secret\n"),
                          ("freebsd-listeners",b"tcp LISTEN 0 0 *:22 *:*\n")):
            with self.assertRaises(ValueError):
                e._project_stdout(kind,data,node="fixture")

    def test_w4_host_model_nic_and_firewall_qualification(self):
        from pve_deepaudit import mvp02_collector as collector
        block={"blockdevices":[{"name":"sda","type":"disk","model":"Fixture SSD 1","serial":"PRIVATE_SENTINEL","tran":"sata","children":[{"name":"sda1","type":"part","model":"PRIVATE_SENTINEL"}]},
                                {"name":"zd0","type":"disk","model":"PRIVATE_SENTINEL"},
                                {"name":"nvme0n1","type":"disk","model":"/PRIVATE_SENTINEL"}]}
        payload=json.dumps(block).encode()
        state,doc=e._project_stdout("usb-block-topology",payload,node="fixture")
        self.assertEqual(state,"SUCCESS")
        self.assertTrue(e._verify_projected_stdout("usb-block-topology",doc,node="fixture"))
        self.assertEqual(json.loads(doc)["blockdevices"][0]["model"],"Fixture SSD 1")
        self.assertNotIn(b"PRIVATE_SENTINEL",doc)
        self.assertNotIn(b"model",e._project_stdout("block-topology",payload,node="fixture")[1])
        for index, model in ((0,"/PRIVATE_SENTINEL"),(1,"Fixture SSD 1")):
            tampered=json.loads(doc)
            tampered["blockdevices"][index]["model"]=model
            self.assertFalse(e._verify_projected_stdout("usb-block-topology",json.dumps(tampered,sort_keys=True,separators=(",",":")).encode(),node="fixture"))
        self.assertEqual(collector._p3_disposition("p3-firewall-options",{"enable":False})[0],"PARTIAL")
        self.assertEqual(collector._p3_disposition("p3-firewall-options",{"enable":False,"ebtables":False,"nftables":False,"policy_in":"DROP","policy_out":"ACCEPT","policy_forward":"DROP"})[0],"OBSERVED")
        for suffix,expected in ((b"", "ABSENT"),(b"firmware-version:\n", "EMPTY"),(b"firmware-version: PRIVATE_SENTINEL\n", "UNQUALIFIED"),(b"firmware-version: 1.2.3\n", "OBSERVED")):
            with self.subTest(expected=expected):
                state,doc=e._project_stdout("p3-nic-driver",b"driver: igc\nbus-info: 0000:01:00.0\n"+suffix,node="fixture")
                self.assertEqual(state,"SUCCESS")
                self.assertTrue(e._verify_projected_stdout("p3-nic-driver",doc,node="fixture"))
                self.assertEqual(json.loads(doc)["firmware_state"],expected)
                self.assertNotIn(b"PRIVATE_SENTINEL",doc)
        self.assertTrue(e._verify_projected_stdout("p3-nic-driver",b'{"bus_kind":"pci","driver":"igc","firmware_version":null}',node="fixture"))
        for version,state in ((None,"OBSERVED"),("1.2.3","ABSENT"),(None,"PRIVATE_SENTINEL")):
            invalid={"bus_kind":"pci","driver":"igc","firmware_version":version,"firmware_state":state}
            self.assertFalse(e._verify_projected_stdout("p3-nic-driver",json.dumps(invalid,sort_keys=True,separators=(",",":")).encode(),node="fixture"))

    def test_normalized_network_and_block_projection_is_replayable(self):
        for kind, raw_bytes, excluded in (
            ("network-ip-route", b'[{"dst":"default","gateway":"PRIVATE"}]', b"PRIVATE"),
            ("count-linux-process-names", b"PRIVATE\n", b"PRIVATE"),
            ("count-qga-get-fsinfo", b'[{"name":"PRIVATE","mountpoint":"/PRIVATE","type":"ext4","disk":[]}]', b"PRIVATE"),
            ("block-topology", b'{"blockdevices":[{"name":"zd0","type":"disk","size":10,"serial":"PRIVATE"}]}', b"PRIVATE")):
            state, data = e._project_stdout(kind, raw_bytes, node="fixture")
            self.assertEqual(state,"SUCCESS")
            self.assertNotIn(excluded,data)
            self.assertTrue(e._verify_projected_stdout(kind,data,node="fixture"))
        self.assertFalse(e._verify_projected_stdout("count-linux-process-names",b'{"items_observed":-1,"status":"observed"}',node="fixture"))

    def test_registered_worker_preparation_never_executes_pve(self):
        window = {"node": "fixture", "since": 1700000000, "until": 1700000000+90*86400}
        from pve_deepaudit import mvp02_collector as collector
        with patch.object(raw, "_trusted_vector", side_effect=lambda argv: argv), \
                patch.object(e.subprocess, "Popen") as launch:
            dispatch, kind, command = e._prepare_registered_worker(None, node="fixture",
                                                    window=window, operation="guest-nodes")
            self.assertEqual(kind, "nodes")
            self.assertEqual(command[5:], dispatch.argv)
            self.assertEqual(command[1:4], ("-I", "-B", "-c"))
            warning, kind, command = e._prepare_registered_worker(None, node="fixture",
                                                    window=window, operation="kernel-warnings")
            self.assertEqual(warning.argv,e.P3_HOST_VECTORS["p3-kernel-log"])
            self.assertEqual(kind,"p3-kernel-log")
            self.assertEqual(command[5:],warning.argv)
            denied, kind, command = e._prepare_registered_worker(None, node="fixture",
                                                    window=window, operation="personal-nft-ruleset")
            self.assertIsNone(denied.argv)
            self.assertIsNone(command)
            self.assertIsNone(kind)
            launch.assert_not_called()

    def test_registered_candidate_maps_prelaunch_and_never_runs_on_pve(self):
        window = {"node": "fixture", "since": 1700000000, "until": 1700000000+90*86400}
        boundary = e.Leaf(None, lambda: None)
        budget = SimpleNamespace(policy=self.policy)
        args = dict(node="fixture", window=window, operation="guest-nodes", plan=None,
                    boundary=boundary, budget=budget, duration_ns=self.policy.command_ns,
                    cap=4096, check=lambda: None)
        with patch.object(boundary, "check_limits"), \
                patch.object(e, "_capture_worker") as worker, \
                patch.object(raw, "_trusted_vector", side_effect=FileNotFoundError("missing")):
            result = e._capture_registered_candidate(None, **args)
            self.assertEqual(result["outcome"]["state"], "TOOL_MISSING")
            self.assertEqual(result["outcome"]["stop_scope"], "session")
            self.assertFalse(result["outcome"]["execution_uncertain"])
            worker.assert_not_called()
        with patch.object(e.Path, "exists", return_value=True), \
                patch.object(e, "_capture_worker") as worker:
            with self.assertRaisesRegex(raw.LocalAuditError, "signed Native admission"):
                e._capture_registered_candidate(None, **args)
            worker.assert_not_called()

    def test_production_failure_is_conservative_and_never_retries(self):
        capture = dict(state="OBSERVED", reason="COMMAND_COMPLETE", returncode=0,
                       released=True, host_containment_verified=True)
        self.assertEqual(e.production_failure(capture, family="host")["state"], "SUCCESS")
        self.assertTrue(e.production_failure(capture, family="guest", remote=True)["execution_uncertain"])
        self.assertEqual(e.production_failure(capture, family="guest", remote=True)["stop_scope"], "target")
        capture["remote_completion_verified"] = True
        self.assertEqual(e.production_failure(capture, family="guest", remote=True)["state"], "SUCCESS")
        for reason, state, scope in (("CGROUP_LIMIT_DRIFT", "RESOURCE_LIMIT", "session"),
                                     ("STORAGE_LIMIT", "STORAGE_LIMIT", "session"),
                                     ("TIMEOUT", "TIMEOUT", "target"),
                                     ("OUTPUT_LIMIT", "OUTPUT_TRUNCATED", "target")):
            mapped = e.production_failure({**capture, "reason": reason}, family="guest", remote=True)
            self.assertEqual((mapped["state"], mapped["stop_scope"], mapped["retry"]), (state, scope, False))
            self.assertTrue(mapped["execution_uncertain"])
        mapped = e.production_failure({**capture, "reason": "COMMAND_COMPLETE", "state": "COMMAND_FAILED", "returncode": 7}, family="host")
        self.assertEqual(mapped["state"], "COMMAND_FAILED")
        self.assertFalse(mapped["execution_uncertain"])

    def test_t17_t19_batch_accounting(self):
        clock = [0]
        d = SessionDeadline(clock_ns=lambda: clock[0])
        b = e.BatchBudget(d, e.Policy(), 10)
        self.assertEqual(b.admit(10), 30*NS)
        self.assertEqual(b.admit(60_000_010), 0)
        b.rollover(60_000_010)
        self.assertEqual(b.admit(60_000_010), 30*NS)
        self.assertEqual(b.total_usec, 60_000_000)
        clock[0] = 600*NS
        self.assertEqual(b.admit(61_000_010), 0)
        with self.assertRaises(raw.LocalAuditError):
            b.sample(1)
        b.rollover(61_000_010)
        clock[0] = 82_800*NS
        self.assertEqual(b.admit(61_000_010), 0)

    def test_t18_actual_serial_batch_and_replay(self):
        tasks = self.tasks(*(["ok"]*6))
        short = replace(self.policy, batch_units=2)
        path, result = self.run_plan(tasks, short)
        self.assertTrue(result["integrity_verified"])
        self.assertEqual(result["state"], "SEALED_FIXTURE")
        self.assertEqual(result["raw_bytes"], 48)
        self.assertFalse(result["cgroup_enforced_recorded"])
        self.assertFalse(result["cpu_accounting_verified"])
        self.assertTrue(all(state == "OBSERVED" for state, _ in result["dispositions"].values()))
        self.assertEqual(len(list(path.glob("unit-*.start.json"))), 6)
        self.assertEqual(e.verify_fixture_session(path), result)
        self.assertEqual(result["batch_count"], 3)
        receipt = json.loads((path.parent / (path.name + "-verification.json")).read_text())
        self.assertEqual(receipt["replay"]["state"], "REPLAY_VERIFIED")
        self.assertEqual(receipt["replay"]["result_sha256"], e._digest(result))

    def test_t20_hang_ignored_term_and_flood(self):
        for mode in ("hang", "ignore-term", "flood"):
            with self.subTest(mode=mode):
                start = time.monotonic()
                path, result = self.run_plan(self.tasks(mode, "ok"))
                self.assertLess(time.monotonic()-start, 18)
                self.assertEqual(result["state"], "SEALED_PARTIAL")
                self.assertEqual(result["dispositions"]["work-0"][0], "UNCERTAIN_EXECUTION")
                self.assertEqual(result["dispositions"]["work-1"], ("NOT_ATTEMPTED", "SHARED_CONTAINMENT_UNCERTAIN"))
                self.assertLessEqual(result["raw_bytes"], self.policy.output_cap)
                self.assertEqual(len(list(path.glob("unit-*.start.json"))), 1)
                fd = raw._private_dir(path)
                try:
                    cap = raw._meta(fd, "unit-000000.result.json")["capture"]
                finally:
                    os.close(fd)
                self.assertEqual(cap["reason"], "OUTPUT_LIMIT" if mode == "flood" else "TIMEOUT")
                self.assertTrue(cap["unread_output_possible"])
                self.assertIsNotNone(cap["returncode"])
                if mode == "ignore-term":
                    self.assertEqual(cap["returncode"], -9)

    def test_t20_heartbeat_does_not_reset_progress_watchdog(self):
        path, result = self.run_plan(self.tasks("heartbeat"), replace(self.policy, stale_ns=2*NS))
        cap = json.loads((path / "unit-000000.result.json").read_text())["capture"]
        self.assertEqual(cap["reason"], "NO_PROGRESS")
        self.assertGreater(cap["streams"]["stdout"]["bytes"], 0)
        self.assertEqual(result["state"], "SEALED_PARTIAL")

    def test_t20_detached_uncertain(self):
        _, result = self.run_plan(self.tasks("detached", "ok"))
        self.assertEqual(result["dispositions"]["work-0"][0], "UNCERTAIN_EXECUTION")
        self.assertEqual(result["dispositions"]["work-1"][0], "NOT_ATTEMPTED")

    def test_t21_no_resume_and_tamper(self):
        path, _ = self.run_plan(self.tasks("ok", "fail", "ok"))
        old = path / "closure.json"
        original = old.read_bytes()
        old.unlink()
        self.assertEqual(e.verify_fixture_session(path)["state"], "UNSEALED_NO_REPLAY")
        other, result = self.run_plan(self.tasks("ok"))
        self.assertNotEqual(path, other)
        self.assertTrue(result["integrity_verified"])
        old.write_bytes(original)
        old.chmod(0o600)
        segment = next(path.glob("unit-*.stdout.part-*"))
        segment.write_bytes(b"tamper!!")
        with self.assertRaises(raw.LocalAuditError):
            e.verify_fixture_session(path)

    def test_t21_rechained_unreleased_observation_rejected(self):
        path, _ = self.run_plan(self.tasks("ok"))
        result_path = path / "unit-000000.result.json"
        batch_path = path / "batch-000000.json"
        closure_path = path / "closure.json"
        terminal = json.loads(result_path.read_text())
        batch = json.loads(batch_path.read_text())
        closure = json.loads(closure_path.read_text())
        # A valid stream digest and an internally consistent hash chain do
        # not establish that the worker release actually happened.
        terminal["capture"]["released"] = False
        batch["record_chain"] = e._chain("0" * 64, terminal)
        closure["record_chain"] = batch["record_chain"]
        closure["checkpoint_chain"] = e._chain("0" * 64, batch)
        for file, document in ((result_path, terminal), (batch_path, batch), (closure_path, closure)):
            file.write_bytes(raw._metadata_bytes(document))
        with self.assertRaises(raw.LocalAuditError):
            e.verify_fixture_session(path)

    def test_t21_rechained_shared_error_continuation_rejected(self):
        path, _ = self.run_plan(self.tasks("ok", "ok"))
        first_path = path / "unit-000000.result.json"
        second_path = path / "unit-000001.result.json"
        batch_path = path / "batch-000000.json"
        closure_path = path / "closure.json"
        first = json.loads(first_path.read_text())
        second = json.loads(second_path.read_text())
        batch = json.loads(batch_path.read_text())
        closure = json.loads(closure_path.read_text())
        first["capture"].update(state="UNCERTAIN_EXECUTION", reason="SUPERVISOR_ERROR",
                                unread_output_possible=True)
        batch["record_chain"] = e._chain(e._chain("0" * 64, first), second)
        closure["record_chain"] = batch["record_chain"]
        closure["checkpoint_chain"] = e._chain("0" * 64, batch)
        closure["dispositions_sha256"] = e._digest({"work-0": ("UNCERTAIN_EXECUTION", None),
                                                   "work-1": ("OBSERVED", None)})
        for file, document in ((first_path, first), (batch_path, batch), (closure_path, closure)):
            file.write_bytes(raw._metadata_bytes(document))
        with self.assertRaisesRegex(raw.LocalAuditError, "Launch after shared boundary uncertainty"):
            e.verify_fixture_session(path)

    def test_t21_checkpoint_publication_guard(self):
        path, _ = self.run_plan(self.tasks("ok"))
        guard = path / ("closure.json" + raw._CHECKPOINT_SUFFIX)
        guard.touch(mode=0o600)
        self.assertFalse(e.verify_fixture_session(path)["integrity_verified"])

    def test_t22_raw_ceiling_and_pressure(self):
        path, result = self.run_plan(self.tasks("ok", "ok"), replace(self.policy, raw_cap=8))
        self.assertEqual(result["raw_bytes"], 8)
        self.assertEqual(result["dispositions"]["work-1"], ("NOT_ATTEMPTED", "STORAGE_LIMIT"))
        with patch.object(e, "_memory_ready", return_value=False):
            path = e.run_fixture_session(self.base, self.tasks("ok"), policy=replace(self.policy, pressure_ns=40_000_000, cooldown_ns=10_000_000), allow_uncontained_fixture=True)
        self.assertEqual(e.verify_fixture_session(path)["dispositions"]["work-0"], ("NOT_ATTEMPTED", "RESOURCE_PRESSURE"))

    def test_t19_fixed_kernel_pressure_normalization(self):
        psi = "some avg10=20.25 avg60=0.00 avg300=0.00 total=123\n"
        mem = "MemAvailable: 1048576 kB\n"
        before = "cpu 100 0 100 800 0 0 0 0 0 0\n"
        after = "cpu 120 0 110 870 0 0 0 0 0 0\n"
        sample = e._pressure_sample(mem, psi, psi, psi, "2.00 0.00 0.00 1/1 1", before, after, 4)
        self.assertEqual(sample, dict(memory_kib=1048576, cpu_psi=2025, memory_psi=2025,
                                     io_psi=2025, cpu_busy=3000, load_per_cpu=5000))
        self.assertIsNone(e._pressure_sample(mem, psi, psi, psi, "2.00", after, before, 4))
        self.assertIsNone(e._pressure_sample(mem, "invalid", psi, psi, "2.00", before, after, 4))
        self.assertIsNone(e._pressure_sample(mem, psi, psi, psi, "2.00", before, before, 4))

    def test_t22_finalization_reserve_is_not_raw_capacity(self):
        fd = raw._private_dir(self.base)
        try:
            available = e._space(fd, e.Policy(), 0)
            self.assertGreater(available, 1024**2)
            self.assertEqual(e._space(fd, e.Policy(), 0, reserve=1024**2), available-1024**2)
            self.assertEqual(e._space(fd, e.Policy(), 0, reserve=available), 0)
        finally:
            os.close(fd)

    def test_t22_real_reserve_calculation_rejects_256mib_geometry(self):
        with patch.object(e.os, "fstatvfs", return_value=SimpleNamespace(
                f_blocks=65536, f_bavail=65000, f_frsize=4096)):
            fd = raw._private_dir(self.base)
            try:
                self.assertEqual(e._space(fd, self.policy, 0), 0)
            finally:
                os.close(fd)
            path, verdict = self.run_plan(self.tasks("ok"))
        self.assertEqual(verdict["dispositions"]["work-0"], ("NOT_ATTEMPTED", "STORAGE_LIMIT"))
        self.assertFalse(list(path.glob("unit-*.start.json")))

    def test_t20_replay_watchdog_retains_raw(self):
        with patch.object(e, "REPLAY_PROGRAM", e.GATE + "time.sleep(60)"), patch.object(e, "_memory_ready", return_value=True):
            path = e.run_fixture_session(self.base, self.tasks("ok"), policy=replace(self.policy, replay_ns=600_000_000), allow_uncontained_fixture=True)
        receipt = json.loads((path.parent / (path.name + "-verification.json")).read_text())
        self.assertFalse(receipt["replay"]["integrity_verified"])
        self.assertIn(receipt["replay"]["state"], ("REPLAY_TIMEOUT", "REPLAY_FAILED", "FINALIZATION_DEADLINE"))
        self.assertTrue(e.verify_fixture_session(path)["integrity_verified"])

    def test_t21_boot_identity_and_lock(self):
        with patch.object(e, "_boot_id", side_effect=["boot-one", "boot-two"]):
            with self.assertRaises(raw.LocalAuditError):
                e.run_fixture_session(self.base, self.tasks("ok"), policy=self.policy, allow_uncontained_fixture=True)
        paths = list(self.base.glob("session-*"))
        self.assertEqual(len(paths), 1)
        self.assertFalse(e.verify_fixture_session(paths[0])["integrity_verified"])
        fd = raw._private_dir(self.base)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                e.run_fixture_session(self.base, self.tasks("ok"), policy=self.policy, allow_uncontained_fixture=True)
        finally:
            os.close(fd)
        self.assertEqual(len(list(self.base.glob("session-*"))), 1)

    def test_t22_segment_streaming(self):
        fd = raw._private_dir(self.base)
        sink = raw._SegmentSink(fd, "fixture.stdout", e.SEGMENT)
        try:
            data = b"x" * 65536
            digest = hashlib.sha256()
            for _ in range(65):
                sink.append(data)
                digest.update(data)
            sink.finish()
            self.assertEqual(len(sink.parts), 2)
            expected = set()
            info = {"bytes": 65*len(data), "sha256": digest.hexdigest(), "parts": sink.parts}
            self.assertEqual(sum(len(x) for x in raw._segment_chunks(fd, "fixture.stdout", info, e.SEGMENT, e.OUTPUT_CAP, expected)), info["bytes"])
        finally:
            sink.close()
            os.close(fd)

    def test_t19_sampled_limits_drift_and_readback_failure(self):
        controls = dict(e.LIMITS)
        clock = [0]
        leaf = e.Leaf(-1, lambda: None)
        with patch.object(e, "_boottime_ns", side_effect=lambda: clock[0]), \
                patch.object(raw, "_control_read", side_effect=lambda fd, key: controls[key]):
            leaf.check_limits(force=True)
            controls["cpu.max"] = "max 100000"
            clock[0] = NS
            with self.assertRaises(e.SharedBoundaryError):
                leaf.check_limits()
            controls["cpu.max"] = e.LIMITS["cpu.max"]
            leaf.check_limits(force=True)
            controls["pids.max"] = "max"
            with self.assertRaises(e.SharedBoundaryError):
                leaf.check_limits(force=True)
        with patch.object(raw, "_control_read", side_effect=OSError("fixture readback")):
            with self.assertRaises(e.SharedBoundaryError):
                leaf.check_limits(force=True)

    def test_dynamic_rate_only_owned_empty_leaf_and_readback(self):
        controls = dict(e.LIMITS)
        leaf = e.Leaf(-1, lambda: None)
        with patch.object(raw, "_control_read", side_effect=lambda fd, key: controls[key]), \
                patch.object(leaf, "populated", return_value=False), \
                patch.object(e, "_write_control", side_effect=lambda fd, key, value, **kw: controls.update({key: value})):
            leaf.set_rate(10)
            self.assertEqual(controls["cpu.max"], "10000 100000")
            leaf.set_rate(25)
            self.assertEqual(controls["cpu.max"], "25000 100000")
            with self.assertRaises(e.SharedBoundaryError):
                leaf.set_rate(50)
            with patch.object(leaf, "populated", return_value=True):
                with self.assertRaises(e.SharedBoundaryError):
                    leaf.set_rate(10)
            with patch.object(e, "_write_control", return_value=None):
                with self.assertRaises(e.SharedBoundaryError):
                    leaf.set_rate(10)
        with self.assertRaises(raw.LocalAuditError):
            e._write_control(-1, "cpu.max", "10000 100000")

    def test_t19_shared_error_stops_other_targets_even_after_cleanup(self):
        # Simulated cgroup boundary; the actual subprocess is the harmless
        # fixed Linux worker. No kernel enforcement is asserted by this test.
        for exception, reason in ((e.SharedBoundaryError, "CGROUP_LIMIT_DRIFT"),
                                  (ValueError, "SUPERVISOR_ERROR")):
            with self.subTest(reason=reason):
                class SimulatedBoundary(e.FixtureGroup):
                    enforced = True
                    checks = 0
                    def check_limits(self, *, force=False):
                        if force:
                            self.checks += 1
                            if self.checks >= 2:
                                raise exception("injected shared boundary failure")
                with patch.object(e, "_memory_ready", return_value=True):
                    path = e._run_session(self.base, self.tasks("ok", "ok"), self.policy,
                                          SimulatedBoundary(), SessionDeadline())
                capture = json.loads((path / "unit-000000.result.json").read_text())["capture"]
                self.assertEqual(capture["reason"], reason)
                self.assertTrue(capture["host_containment_verified"])
                self.assertEqual(capture["state"], "UNCERTAIN_EXECUTION")
                self.assertEqual(len(list(path.glob("unit-*.start.json"))), 1)
                verdict = e.verify_fixture_session(path)
                self.assertEqual(verdict["dispositions"]["work-1"], ("NOT_ATTEMPTED", "SHARED_CONTAINMENT_UNCERTAIN"))
                self.assertEqual(verdict["state"], "SEALED_PARTIAL")
                receipt = json.loads((path.parent / (path.name + "-verification.json")).read_text())
                self.assertFalse(receipt["replay"]["integrity_verified"])

    def test_cgroup_requires_explicit_delegation_and_exact_controls(self):
        self.assertEqual(dict(e.LIMITS), {"cpu.max":"25000 100000", "memory.high":"268435456", "memory.max":"536870912", "memory.swap.max":"0", "memory.oom.group":"1", "pids.max":"32"})
        with self.assertRaises(raw.LocalAuditError):
            e._write_control(-1, "cgroup.subtree_control", "+cpu")
        with self.assertRaises(raw.LocalAuditError):
            e._write_control(-1, "cpu.max", "max 100000")
        with patch.object(e, "PARENT", Path("/sys/fs/cgroup/nonexistent-mvp02-test")):
            try:
                e.run_fixture_session(self.base, self.tasks("ok"), policy=self.policy)
            except OSError:
                pass  # The predelegated parent is absent.
            except raw.LocalAuditError as exc:
                # A Worker sandbox may expose no cgroup mount at all.
                self.assertEqual(str(exc), "Unified cgroup v2 required")
            else:
                self.fail("Missing cgroup delegation was admitted")
        with patch.object(Path, "read_text", return_value=""):
            with self.assertRaisesRegex(raw.LocalAuditError, "Unified cgroup v2 required"):
                e.run_fixture_session(self.base, self.tasks("ok"), policy=self.policy)
        self.assertEqual(list(self.base.iterdir()), [])


class W2FixtureTests(unittest.TestCase):
    def test_w2_registered_projection_retains_guard_and_drops_unqualified_gauges(self):
        profile = ("lxc", "6.0.14")
        source = {"status":"running","vmid":100,"pid":10,"uptime":10,"mem":1234567}
        for pid in (10, 11, None):
            _, data = e._w2_registered_projection("guard-status",json.dumps(source).encode(),node="fixture",release=profile,vmid=100,pid=pid)
            doc = json.loads(data)
            self.assertEqual(doc["pid"],10)
            self.assertEqual("_w2" in doc, pid == 10)
        with self.assertRaises(ValueError):
            e._w2_registered_projection("guard-status",json.dumps(source).encode(),node="fixture",release=profile,vmid=101,pid=10)
        malformed = {"digest":"a"*40,"vmid":100,"memory":512,"net10":"type=veth"}
        _, data = e._w2_registered_projection("guard-config",json.dumps(malformed).encode(),node="fixture",release=profile,vmid=100)
        self.assertEqual(json.loads(data)["digest"],"a"*40)
        self.assertNotIn("_w2", json.loads(data))
        with self.assertRaises(ValueError):
            e._w2_registered_projection(e.W2_CURRENT,json.dumps(malformed).encode(),node="fixture",release=profile,vmid=100)

    def test_w2_fixed_native_workload_worker_receipt_scope(self):
        from io import BytesIO
        from types import SimpleNamespace
        profile, target = ("qemu", "9.0.15"), ("qemu", 100)
        boot = "11111111-2222-3333-4444-555555555555"
        proof = {"state":"OBSERVED_RUNTIME","fixture_only":False,"before_after_match":True,"ancestry_complete":True,
            "attribution_verified":True,"ancestor_limits_verified":False,"shared_ancestor_quota_dedicated":False,"memory_events_scope":"UNKNOWN",
            "local_fields":e._w2_cgroup_fixture({"memory.current":"1234567"})["fields"],
            "ancestor_hard_controls":[{k:{"state":"NOT_OBSERVED"} for k in e._W2_HARD_CONTROLS}]}
        selector = json.dumps([list(profile),list(target),1234,boot])
        output = BytesIO()
        with patch.object(e.sys,"argv",["worker",selector]),patch.object(e.sys,"stdout",SimpleNamespace(buffer=output)),patch.object(e,"_w2_native_workload_candidate",return_value=proof) as sample:
            e._native_w2_workload_worker()
            self.assertEqual(sample.call_args.args,(profile,target,1234))
            self.assertEqual(sample.call_args.kwargs["expected_boot"],boot)
        data = output.getvalue()
        self.assertTrue(e._verify_projected_stdout(e.W2_WORKLOAD,data,node="fixture"))
        self.assertFalse(e._w2_g_receipt({**json.loads(data),"fixture_only":True}))
        self.assertFalse(e._w2_g_receipt({**json.loads(data),"release":"9.0.99"}))
        self.assertFalse(e._w2_g_receipt({**json.loads(data),"release":[]}))
        self.assertFalse(e._w2_g_receipt({**json.loads(data),"path":"PRIVATE_SENTINEL"}))
        with patch.object(e.sys,"argv",["worker",json.dumps([["qemu","9.0.99"],list(target),1234,boot])]),patch.object(e,"_w2_native_workload_candidate") as sample:
            with self.assertRaises(ValueError):
                e._native_w2_workload_worker()
            sample.assert_not_called()

    def test_w2_exact_release_profiles_and_schema(self):
        for (guest, version), (major, package, _) in e._W2_RELEASES.items():
            with self.subTest(guest=guest, version=version):
                manager = f"pve-manager: {major}.0.1\n".encode()
                rows = f"pve-manager\t{major}.0.1\tall\tii \t\n{package}\t{version}\tamd64\tii \t\n".encode()
                profile = (guest, version)
                self.assertEqual(e._w2_release_profile(guest, manager, rows, node="fixture"), profile)
                self.assertIsNone(e._w2_release_profile(guest, manager, rows.replace(version.encode(), (version+"-unknown").encode()), node="fixture"))
                self.assertIsNone(e._w2_release_profile(guest, manager, rows.replace(b"ii ", b"rc "), node="fixture"))
                self.assertIsNone(e._w2_release_profile(guest, manager, rows.splitlines(keepends=True)[0], node="fixture"))
                self.assertIsNone(e._w2_release_profile(guest, manager, rows + rows.splitlines(keepends=True)[1], node="fixture"))
                self.assertIsNone(e._w2_release_profile(guest, b"pve-manager: 7.0.1\n", rows, node="fixture"))
                source = {"digest":"a"*40, "vmid":100, "memory":"current=512" if guest == "qemu" else 512}
                state, data = e._w2_typed_projection(e.W2_CURRENT, json.dumps(source).encode(), node="fixture", guest=guest, fixture_only=True, release=profile)
                self.assertEqual(state, "SUCCESS")
                result = json.loads(data)
                self.assertEqual(result["_w2"]["fields"]["memory"]["value"], 512*1024**2)
                self.assertEqual(result["_w2"]["release"], version)
                self.assertTrue(e._verify_projected_stdout(e.W2_CURRENT, data, node="fixture"))
                malformed = json.loads(data)
                malformed["_w2"]["fields"]["memory"] = 5
                self.assertFalse(e._verify_projected_stdout(e.W2_CURRENT, json.dumps(malformed,sort_keys=True,separators=(",",":")).encode(), node="fixture"))
                result["_w2"]["release"] = "0.0.0"
                self.assertFalse(e._verify_projected_stdout(e.W2_CURRENT, json.dumps(result,sort_keys=True,separators=(",",":")).encode(), node="fixture"))
                source["memory"] = "current=512,current=1024" if guest == "qemu" else "current=512"
                _, data = e._w2_typed_projection("guard-config", json.dumps(source).encode(), node="fixture", guest=guest, fixture_only=True, release=profile)
                self.assertEqual(json.loads(data)["_w2"]["fields"]["memory"], {"state":"UNQUALIFIED"})
                source["scsi31" if guest == "qemu" else "net10"] = "local:volume,size=1G" if guest == "qemu" else "type=veth"
                with self.assertRaises(ValueError):
                    e._w2_typed_projection("guard-config", json.dumps(source).encode(), node="fixture", guest=guest, fixture_only=True, release=profile)

    def test_w2_release_authority_fixed_provider_and_denials(self):
        profile, target = ("qemu", "9.0.15"), ("qemu", 100)
        good = b"Id=100.scope\nLoadState=loaded\nActiveState=active\nSubState=running\nSlice=qemu.slice\nControlGroup=/qemu.slice/100.scope\n"
        self.assertEqual(e._w2_authority_path(profile, target, good), "/qemu.slice/100.scope")
        self.assertEqual(e._w2_authority_vector(profile, target)[-1], "100.scope")
        for bad in (good.replace(b"100.scope",b"101.scope"), good.replace(b"active\n",b"inactive\n"), good+b"Id=100.scope\n", good.replace(b"qemu.slice/100.scope",b"qemu.slice/../100.scope")):
            with self.assertRaises(ValueError):
                e._w2_authority_path(profile, target, bad)
        lxc = ("lxc","6.0.14")
        vector = e._w2_authority_vector(lxc, ("lxc",100))
        self.assertIn("get_cgroup_path($ARGV[0], undef, 1)", vector[3])
        self.assertEqual(vector[-1], "100")
        self.assertEqual(e._w2_authority_path(lxc, ("lxc",100), b"/lxc/100/payload\n"), "/lxc/100/payload")
        for bad in (b"/\n", b"relative\n", b"/lxc/../private\n", b"/lxc/a\n/other\n", b"/" + b"x"*4096 + b"\n"):
            with self.assertRaises(ValueError):
                e._w2_authority_path(lxc, ("lxc",100), bad)
        for bad in (("qemu", True), ("qemu", "100"), ("lxc",100), ("qemu",99)):
            with self.assertRaises(ValueError):
                e._w2_authority_vector(profile, bad)
        with patch.object(e,"_executable_stamp",return_value=("/usr/bin/systemctl",1,2,3,4,5)), patch.object(e,"_guarded_stdout",return_value=good) as reader:
            self.assertEqual(e._w2_read_authority(profile,target,end=123),"/qemu.slice/100.scope")
            reader.assert_called_once_with(e._w2_authority_vector(profile,target),end=123,cap=4096)
        with patch.object(e,"_executable_stamp",side_effect=[("/usr/bin/systemctl",1),("/usr/bin/systemctl",2)]), patch.object(e,"_guarded_stdout",return_value=good):
            with self.assertRaises(PermissionError):
                e._w2_read_authority(profile,target,end=123)

    def test_w2_kernel_mount_and_bounded_source_validation(self):
        procdev, cgdev = os.makedev(0, 18), os.makedev(0, 19)
        mount = "11 1 0:18 / /proc rw - proc proc rw\n12 1 0:19 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
        self.assertEqual(e._w2_kernel_mounts(mount,procdev,cgdev),((11,procdev),(12,cgdev)))
        for bad in (mount.replace("0:19","0:20"),mount.replace("/ /sys/fs/cgroup","/sub /sys/fs/cgroup"),mount+"13 12 0:20 / /sys/fs/cgroup/sub rw - tmpfs tmpfs rw\n",mount+"14 1 0:20 / /other rw - cgroup cgroup rw\n",mount+mount, mount.replace("cgroup2","tmpfs"), mount+"x"*4096):
            with self.assertRaises(ValueError):
                e._w2_kernel_mounts(bad,procdev,cgdev)
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            (base/"stat").write_text("bounded\n")
            (base/"mountinfo").write_bytes(b"x"*4097)
            (base/"cgroup").symlink_to(base/"stat")
            (base/"ns").mkdir()
            for name in ("pid","mnt","cgroup"):
                (base/"ns"/name).symlink_to(name+":[123]")
            fd=os.open(base, os.O_RDONLY|os.O_DIRECTORY)
            try:
                self.assertEqual(e._w2_kernel_text(fd,"stat"),"bounded\n")
                self.assertEqual(e._w2_kernel_namespaces(fd),(123,123,123))
                for name in ("mountinfo","cgroup","../stat","unregistered"):
                    with self.assertRaises((ValueError,OSError)):
                        e._w2_kernel_text(fd,name)
                with self.assertRaises(ValueError):
                    with e._w2_kernel_dirs(fd,("..",)):
                        pass
            finally:
                os.close(fd)
        self.assertFalse(e._w2_g_receipt({"state":"UNQUALIFIED","fixture_only":False}))

    def test_w2_native_candidate_composed_without_host_reads(self):
        from contextlib import contextmanager
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proc = root/"proc"
            cg = root/"sys/fs/cgroup"
            member = cg/"qemu.slice/100.scope/leaf"
            member.mkdir(parents=True)
            (member/"cgroup.procs").write_text("1234\n")
            (member.parent/"memory.current").write_text("4096\n")
            (cg/"memory.max").write_text("8192\n")
            boot = proc/"sys/kernel/random"
            boot.mkdir(parents=True)
            (boot/"boot_id").write_text("11111111-2222-3333-4444-555555555555\n")
            for pid in ("1", str(os.getpid()), "1234"):
                ns = proc/pid/"ns"
                ns.mkdir(parents=True,exist_ok=True)
                for name in ("pid","mnt","cgroup"):
                    link = ns/name
                    if not link.is_symlink():
                        link.symlink_to(name+":[123]")
            dev = root.stat().st_dev
            device = f"{os.major(dev)}:{os.minor(dev)}"
            (proc/str(os.getpid())/"mountinfo").write_text(f"11 1 {device} / /proc rw - proc proc rw\n12 1 {device} / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
            fields = ["0"]*49
            fields[18] = "123"
            (proc/"1234/stat").write_text("1234 (PRIVATE_PROC) S " + " ".join(fields) + "\n")
            (proc/"1234/cgroup").write_text("0::/qemu.slice/100.scope/leaf\n")
            original = e._w2_kernel_dirs
            @contextmanager
            def dirs(parent, parts):
                if parent is None:
                    handle = os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                    try:
                        yield handle
                    finally:
                        os.close(handle)
                else:
                    with original(parent,parts) as handle:
                        yield handle
            def mount_id(self_fd,handle):
                return 11 if os.fstat(handle).st_ino == proc.stat().st_ino else 12
            profile, target = ("qemu","9.0.15"),("qemu",100)
            with patch.object(e,"_w2_kernel_dirs",side_effect=dirs), patch.object(e,"_w2_kernel_fd_mount",side_effect=mount_id), patch.object(e,"_w2_read_authority",return_value="/qemu.slice/100.scope") as authority:
                result = e._w2_native_workload_candidate(profile,target,1234,end=time.monotonic()+5)
                self.assertEqual(result["state"],"OBSERVED_RUNTIME")
                self.assertEqual(result["local_fields"]["memory.current"]["value"],4096)
                self.assertFalse(result["ancestor_limits_verified"])
                self.assertEqual(authority.call_count,2)
                self.assertNotIn("PRIVATE_PROC",json.dumps(result))
                self.assertFalse(e._w2_g_receipt(result))  # not yet sealable
            with patch.object(e,"_w2_kernel_dirs",side_effect=dirs), patch.object(e,"_w2_kernel_fd_mount",side_effect=mount_id), patch.object(e,"_w2_read_authority",side_effect=["/qemu.slice/100.scope","/other"]):
                result = e._w2_native_workload_candidate(profile,target,1234,end=time.monotonic()+5)
                self.assertEqual(result,{"state":"TARGET_CHANGED","fixture_only":False})

    def test_w2_reviewed_machine_and_lxc_trunk_shapes(self):
        for name in ("pc", "pc-8.1", "pc-i440fx-8.1"):
            fields = e._w2_scalar_fields({"machine":name},"qemu","guard-config")
            self.assertEqual(fields["machine"]["value"]["family"],"i440fx")
        fields = e._w2_scalar_fields({"net0":"type=veth,trunks=20;30-31"},"lxc","guard-config")
        self.assertEqual(fields["net0"],{"state":"UNQUALIFIED"})

    def test_declared_explicit_zero_and_false(self):
        out = e._w2_declared_fixture({"balloon": 0, "onboot": False, "cores": 4, "memory": 512}, "qemu")
        self.assertEqual(out["fields"]["balloon"], {"state": "DECLARED", "value": 0})
        self.assertIs(out["fields"]["onboot"]["value"], False)
        self.assertEqual(out["fields"]["sockets"]["state"], "NOT_OBSERVED")
        self.assertFalse(out["current_verified"])
    def test_declared_wrong_type_and_bounds(self):
        for bad in (True, -1, 1.2, float("nan"), "1e3", "9"*21):
            with self.subTest(bad=bad):
                self.assertEqual(e._w2_declared_fixture({"cores": bad}, "qemu")["fields"]["cores"]["state"], "UNQUALIFIED")
    def test_mount_source_and_privacy(self):
        out = e._w2_declared_fixture({"mp0": "/private/SECRET_SENTINEL,mp=/guest/SECRET_SENTINEL,ro=0,backup=1,size=2G", "unprivileged": 1, "swap": 0}, "lxc")
        self.assertEqual(out["slots"]["mp0"]["source_kind"], "path")
        self.assertIs(out["slots"]["mp0"]["ro"], False)
        self.assertEqual(out["slots"]["mp0"]["size_bytes"], 2*1024**3)
        self.assertFalse(out["slots"]["mp0"]["effective_attachment_verified"])
        self.assertNotIn("SECRET_SENTINEL", json.dumps(out))
    def test_duplicate_and_bad_options(self):
        for raw in ("store:vm-100-disk-0,ro=1,ro=0", "store:vm-100-disk-0,volume=other", "store:vm-100-disk-0,size=999999P", "store:vm-100-disk-0,cache=secret"):
            with self.subTest(raw=raw):
                self.assertEqual(e._w2_declared_fixture({"scsi0": raw}, "qemu")["slots"]["scsi0"], {"state":"UNQUALIFIED"})
    def test_w2_synthetic_cgroup_identity_and_ancestors(self):
        target = ("lxc", 100)
        stamp = {"target": target, "boot": "a"*64, "pid": 12, "starttime": 42, "namespace": 5,
                 "group": (1, 20), "ancestors": ((1, 10), (1, 1)), "member": True, "root_reached": True}
        local = ((1, 20), {"cpu.weight": "100", "memory.current": "0", "memory.min": "4096"})
        ancestors = (((1, 10), {"cpu.max": "20000 100000", "memory.max": "1000000"}), ((1, 1), {"memory.max": "max"}))
        out = e._w2_cgroup_binding_fixture(target, stamp, dict(stamp), local, ancestors)
        self.assertTrue(out["fixture_binding_verified"])
        self.assertFalse(out["attribution_verified"])
        self.assertFalse(out["ancestor_limits_verified"])
        self.assertFalse(out["shared_ancestor_quota_dedicated"])
        self.assertEqual(out["local_fields"]["memory.current"]["value"], 0)
        self.assertEqual(out["ancestor_hard_controls"][0]["cpu.max"]["value"]["quota_usec"], 20000)
        self.assertEqual(out["ancestor_hard_controls"][1]["memory.swap.max"]["state"], "NOT_OBSERVED")
        self.assertNotIn(stamp["boot"], json.dumps(out))
        for change in ({"pid": 13}, {"starttime": 43}, {"namespace": 6}, {"boot": "b"*64}, {"group": (1, 21)}, {"ancestors": ((1, 11), (1, 1))}):
            with self.subTest(change=change):
                self.assertEqual(e._w2_cgroup_binding_fixture(target, stamp, {**stamp, **change}, local, ancestors)["state"], "TARGET_CHANGED")
        for before, sample, chain in (({**stamp, "member": False}, local, ancestors),
                                      ({**stamp, "root_reached": False}, local, ancestors),
                                      (stamp, ((1, 21), local[1]), ancestors),
                                      (stamp, local, ancestors[::-1]), (stamp, local, ancestors[:1]),
                                      (stamp, ((1, 20), {"../PRIVATE_SENTINEL": "1"}), ancestors)):
            self.assertEqual(e._w2_cgroup_binding_fixture(target, before, before, sample, chain)["state"], "UNQUALIFIED")

    def test_w2_approved_scalar_fixture_projection_and_receipt(self):
        data = {"digest": "a"*40, "memory": 1024, "balloon": 0, "cores": 2, "cpulimit": 0.5,
                "onboot": False, "bios": "PRIVATE_SENTINEL", "swap": 5, "sshkeys": "PRIVATE_SENTINEL",
                "_w2": {"fields": {"memory": 99}}}
        _, projected = e._w2_fixture_projection("guard-config", json.dumps(data).encode(), node="fixture", guest="qemu")
        doc = json.loads(projected)
        fields = doc["_w2"]["fields"]
        self.assertEqual(fields["memory"]["value"], 1024**3)
        self.assertEqual(fields["balloon"]["value"], 0)
        self.assertIs(fields["onboot"]["value"], False)
        self.assertEqual(fields["bios"]["value"], "unknown")
        self.assertNotIn("swap", fields)
        self.assertNotIn(b"PRIVATE_SENTINEL", projected)
        self.assertTrue(e._verify_projected_stdout("guard-config", projected, node="fixture"))
        for name, value in (("cores", {"state": "DECLARED_API_REPORTED", "value": True, "unit": "count"}),
                            ("memory", {"state": "DECLARED_API_REPORTED", "value": 1, "unit": "bytes"}),
                            ("password", {"state": "UNQUALIFIED"})):
            changed = json.loads(projected)
            changed["_w2"]["fields"][name] = value
            self.assertFalse(e._verify_projected_stdout("guard-config", json.dumps(changed, sort_keys=True, separators=(",", ":")).encode(), node="fixture"))
        self.assertNotIn(b'"_w2"', e._project_stdout("guard-config", json.dumps(data).encode(), node="fixture")[1])

    def test_w2_approved_pending_and_runtime_receipts(self):
        raw = [{"key": "memory", "value": "512", "pending": "1024"},
               {"key": "onboot", "pending": "0"}, {"key": "cores", "value": "2", "delete": 2},
               {"key": "sshkeys", "pending": "PRIVATE_SENTINEL"}]
        _, pending = e._w2_fixture_projection("p3-pending", json.dumps(raw).encode(), node="fixture", guest="lxc")
        rows = json.loads(pending)
        self.assertEqual([r["_w2"]["state"] for r in rows[:3]], ["PENDING_CHANGE", "PENDING_ADD", "PENDING_DELETE"])
        self.assertEqual(rows[0]["_w2"]["fields"]["value"]["value"], 512*1024**2)
        self.assertIs(rows[1]["_w2"]["fields"]["pending"]["value"], False)
        self.assertNotIn("_w2", rows[3])
        self.assertNotIn(b"PRIVATE_SENTINEL", pending)
        self.assertTrue(e._verify_projected_stdout("p3-pending", pending, node="fixture"))
        rows[0]["_w2"]["state"] = "PENDING_DELETE"
        self.assertFalse(e._verify_projected_stdout("p3-pending", json.dumps(rows, sort_keys=True, separators=(",", ":")).encode(), node="fixture"))
        _, status = e._w2_fixture_projection("guard-status", b'{"status":"running","pid":1,"uptime":0,"cpu":0,"mem":0,"maxmem":512,"swap":0,"balloon":0}', node="fixture", guest="lxc")
        self.assertTrue(e._verify_projected_stdout("guard-status", status, node="fixture"))
        self.assertEqual(json.loads(status)["_w2"]["fields"]["mem"]["value"], 0)
        self.assertNotIn("balloon", json.loads(status)["_w2"]["fields"])
        self.assertEqual(e._w2_cgroup_fixture({"cpu.weight":"0"})["fields"]["cpu.weight"], {"state":"UNQUALIFIED"})

    def test_w2_compound_qemu_projection_and_receipt(self):
        source = {'digest':'a'*40, 'cpu':'custom-PRIVATE_SENTINEL,flags=+PRIVATE_SENTINEL', 'numa0':'cpus=0-3;5,hostnodes=7;9,memory=512',
                  'ostype':'win11', 'machine':'pc-q35-8.1+pve0,viommu=virtio', 'agent':'enabled=0,type=isa',
                  'startup':'order=0,up=30,down=0', 'boot':'order=scsi0;net0', 'bootdisk':'scsi0',
                  'scsi0':'local-zfs:vm-100-disk-0,size=10G,cache=writeback,discard=on,ro=0,iothread=1,backup=0,replicate=1,ssd=1,serial=PRIVATE_SENTINEL',
                  'ide2':'none,media=cdrom', 'ide3':'local:cloudinit,media=cdrom', 'unused0':'local:vm-100-disk-1',
                  'efidisk0':'local:vm-100-disk-2,size=4M', 'tpmstate0':'local:vm-100-disk-3,size=4M',
                  'net0':'virtio=PRIVATE_SENTINEL,bridge=vmbr0,tag=20,firewall=0,trunks=4;2-3,link_down=0',
                  'usb0':'host=1234:abcd', 'usb1':'host=1-2.3', 'usb2':'spice', 'hostpci0':'mapping=PRIVATE_SENTINEL',
                  'hostpci1':'0000:ab:cd.1', 'mp0':'/PRIVATE_SENTINEL,mp=/PRIVATE_SENTINEL'}
        _, projected = e._w2_fixture_projection('guard-config', json.dumps(source).encode(), node='fixture', guest='qemu')
        fields = json.loads(projected)['_w2']['fields']
        self.assertEqual(fields['cpu']['value'], {'family':'custom'})
        self.assertEqual(fields['numa0']['value'], {'cpu_count':5,'host_node_count':2,'memory_bytes':512*1024**2})
        self.assertEqual(fields['machine']['value'], {'family':'q35','version':[8,1]})
        self.assertEqual(fields['ostype']['value'], {'family':'windows'})
        self.assertEqual(fields['agent']['value'], {'enabled':False,'type':'isa'})
        self.assertEqual(fields['startup']['value'], {'order':0,'up':30,'down':0})
        self.assertEqual(fields['boot']['value'], {'order':['scsi0','net0']})
        self.assertEqual(fields['bootdisk']['value'], {'slot':'scsi0'})
        self.assertEqual(fields['scsi0']['value'], {'source_kind':'managed','size_bytes':10*1024**3,'cache':'writeback','discard':'on','ro':False,'iothread':True,'backup':False,'replicate':True,'ssd':True})
        self.assertEqual(fields['ide2']['value']['source_kind'], 'empty')
        self.assertEqual(fields['ide3']['value']['source_kind'], 'cloudinit')
        self.assertEqual(fields['unused0']['value'], {'source_kind':'managed'})
        self.assertEqual(fields['efidisk0']['value']['size_bytes'], 4*1024**2)
        self.assertEqual(fields['tpmstate0']['value']['size_bytes'], 4*1024**2)
        self.assertEqual(fields['net0']['value'], {'model':'virtio','trunks':[[2,4]],'link_down':False})
        self.assertEqual([fields[k]['value']['category'] for k in ('usb0','usb1','usb2','hostpci0','hostpci1')], ['usb-id','usb-port','spice','mapped','pci-address'])
        self.assertNotIn('mp0', fields)
        for marker in (b'PRIVATE_SENTINEL', b'1234:abcd', b'1-2.3', b'0000:ab:cd.1', b'hostnodes', b'flags'):
            self.assertNotIn(marker, projected)
        self.assertTrue(e._verify_projected_stdout('guard-config', projected, node='fixture'))
        for key, forged in (('net0', {'trunks':[[2,3],[4,4]]}), ('cpu', {'family':'PRIVATE_SENTINEL'}), ('scsi0', {'source_kind':'managed','size_bytes':True}), ('ide2', {'source_kind':'empty','iothread':True}), ('hostpci0', {'category':'mapped','mapping':'PRIVATE_SENTINEL'}), ('boot', {'order':['scsi0','scsi0']})):
            altered = json.loads(projected)
            altered['_w2']['fields'][key]['value'] = forged
            self.assertFalse(e._verify_projected_stdout('guard-config', json.dumps(altered, sort_keys=True, separators=(',',':')).encode(), node='fixture'))
        self.assertNotIn(b'"_w2"', e._project_stdout('guard-config', json.dumps(source).encode(), node='fixture')[1])

    def test_w2_compound_lxc_and_pending_projection(self):
        source = {'digest':'a'*40, 'ostype':'debian','features':'nesting=1,keyctl=0,mount=ext4;cifs;PRIVATE_SENTINEL',
                  'rootfs':'local:subvol-100-disk-0,size=8G,ro=0,acl=1,quota=0',
                  'mp0':'/PRIVATE_SENTINEL,mp=/guest/PRIVATE_SENTINEL,backup=0,ro=1',
                  'mp1':'/dev/PRIVATE_SENTINEL,mp=/data,replicate=0',
                  'net0':'name=PRIVATE_SENTINEL,type=veth,ip=192.0.2.77/24,hwaddr=PRIVATE_SENTINEL,trunks=20;30;31,link_down=1',
                  'hostpci0':'mapping=PRIVATE_SENTINEL'}
        _, projected = e._w2_fixture_projection('guard-config', json.dumps(source).encode(), node='fixture', guest='lxc')
        f = json.loads(projected)['_w2']['fields']
        self.assertEqual(f['features']['value'], {'nesting':True,'keyctl':False,'mount':['cifs','ext4','other']})
        self.assertEqual(f['rootfs']['value'], {'source_kind':'managed','destination_kind':'root','size_bytes':8*1024**3,'ro':False,'acl':True,'quota':False})
        self.assertEqual(f['mp0']['value'], {'source_kind':'bind','destination_kind':'other','backup':False,'ro':True})
        self.assertEqual(f['mp1']['value']['source_kind'], 'device')
        self.assertEqual(f['net0']['value'], {'type':'veth','trunks':[[20,20],[30,31]],'link_down':True})
        self.assertNotIn('hostpci0', f)
        self.assertNotIn(b'PRIVATE_SENTINEL', projected)
        self.assertNotIn(b'192.0.2.77', projected)
        self.assertTrue(e._verify_projected_stdout('guard-config', projected, node='fixture'))
        raw = [{'key':'mp0','value':source['mp0'],'pending':'/new/PRIVATE_SENTINEL,mp=/data,ro=0'},
               {'key':'net0','pending':source['net0']},{'key':'features','value':source['features'],'delete':2}, {'key':'sshkeys','pending':'PRIVATE_SENTINEL'}]
        _, pending = e._w2_fixture_projection('p3-pending', json.dumps(raw).encode(), node='fixture', guest='lxc')
        rows = json.loads(pending)
        self.assertEqual([r['_w2']['state'] for r in rows[:3]], ['PENDING_CHANGE','PENDING_ADD','PENDING_DELETE'])
        self.assertEqual(rows[0]['_w2']['fields']['pending']['value']['ro'], False)
        self.assertNotIn('_w2', rows[3])
        self.assertTrue(e._verify_projected_stdout('p3-pending', pending, node='fixture'))
        self.assertNotIn(b'PRIVATE_SENTINEL', pending)
        rows[0]['category'] = 'cpu'
        self.assertFalse(e._verify_projected_stdout('p3-pending', json.dumps(rows, sort_keys=True, separators=(',',':')).encode(), node='fixture'))

    def test_w2_compound_rejects_duplicate_invalid_and_overflow(self):
        for key, value in (('cpu','host,cputype=kvm64'), ('numa0','cpus=0-2;2-3'), ('agent','enabled=2'),
                           ('scsi0','local:vm-100-disk-0,ro=1,ro=0'), ('scsi0','local:vm-100-disk-0,size=999999P'),
                           ('ide0','local:vm-100-disk-0,iothread=1'), ('net0','virtio=SECRET,e1000=SECRET'),
                           ('net0','virtio=SECRET,trunks=1;1'), ('net0','virtio=SECRET,trunks=4095'),
                           ('usb0','host=1-2,mapping=SECRET'), ('boot','order=net0;net0'), ('boot','order=PRIVATE_SENTINEL')):
            with self.subTest(key=key, value=value):
                out = e._w2_scalar_fields({key:value}, 'qemu','guard-config')
                self.assertEqual(out[key], {'state':'UNQUALIFIED'})
        with self.assertRaises(ValueError):
            e._w2_scalar_fields({f'scsi{i}':'local:vm-100-disk-0' for i in range(129)},'qemu','guard-config')

    def test_w2_current_configuration_projection_contract(self):
        source = json.dumps({"digest": "a"*40, "vmid": 100, "memory": 512,
            "mp0": "/PRIVATE_SENTINEL,mp=/data,ro=0", "_w2": {"fixture_only": False},
            "sshkeys": "PRIVATE_SENTINEL"}).encode()
        for fixture in (True, False):
            _, projected = e._w2_typed_projection(e.W2_CURRENT, source, node="fixture", guest="lxc", fixture_only=fixture)
            doc = json.loads(projected)
            self.assertIs(doc["_w2"]["fixture_only"], fixture)
            self.assertEqual(doc["_w2"]["fields"]["memory"], {"state":"CURRENT_CONFIG_REPORTED", "value":512*1024**2, "unit":"bytes"})
            self.assertNotIn(b"PRIVATE_SENTINEL", projected)
            self.assertTrue(e._verify_projected_stdout(e.W2_CURRENT, projected, node="fixture"))
            self.assertFalse(e._verify_projected_stdout("guard-config", projected, node="fixture"))
            doc["_w2"]["fields"]["memory"]["state"] = "DECLARED_API_REPORTED"
            self.assertFalse(e._verify_projected_stdout(e.W2_CURRENT, json.dumps(doc, sort_keys=True, separators=(",", ":")).encode(), node="fixture"))
        self.assertFalse(e._verify_projected_stdout(e.W2_CURRENT, e._project_stdout("guard-config", source, node="fixture")[1], node="fixture"))

    def test_w2_workload_root_dirfd_binding_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / 'PRIVATE_SLICE' / 'PRIVATE_PAYLOAD'
            leaf = root / 'PRIVATE_LEAF'
            leaf.mkdir(parents=True)
            (leaf / 'cgroup.procs').write_text('42\n')
            (leaf / 'memory.current').write_text('999999\n')
            (root / 'memory.current').write_text('0\n')
            (root / 'cpu.weight').write_text('100\n')
            (root / 'memory.max').write_text('2048\n')
            (root.parent / 'memory.max').write_text('1024\n')
            (base / 'memory.max').write_text('max\n')
            (root / 'cpu.max').symlink_to(leaf / 'memory.current')
            fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY)
            try:
                target = ('lxc', 100)
                stat_fields = ['0'] * 49
                stat_fields[18] = '456'
                stamp = {'target':target, 'authority':'lxc-limiting-payload', 'authority_pid':42,
                         'root':'/PRIVATE_SLICE/PRIVATE_PAYLOAD', 'proc_cgroup':'0::/PRIVATE_SLICE/PRIVATE_PAYLOAD/PRIVATE_LEAF\n',
                         'proc_stat':'42 (PRIVATE_PROCESS) S '+' '.join(stat_fields)+'\n',
                         'boot':'11111111-2222-3333-4444-555555555555', 'pidns':123, 'mntns':124, 'cgroupns':125,
                         'mount_identity':e._w2_g_identity(fd), 'mount_root':'/', 'filesystem':'cgroup2'}
                doc = e._w2_workload_fixture(fd, target, 42, lambda: dict(stamp))
                self.assertEqual(doc['state'], 'SYNTHETIC_BOUND')
                self.assertFalse(doc['attribution_verified'])
                self.assertFalse(doc['ancestor_limits_verified'])
                self.assertEqual(doc['local_fields']['memory.current']['value'], 0)
                self.assertEqual(doc['local_fields']['cpu.max'], {'state':'UNQUALIFIED'})
                self.assertEqual([a['memory.max']['value'] for a in doc['ancestor_hard_controls']], [1024,'max'])
                encoded = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
                self.assertNotIn(b'PRIVATE_', encoded)
                self.assertNotIn(stamp['boot'].encode(), encoded)
                self.assertTrue(e._verify_projected_stdout(e.W2_WORKLOAD, encoded, node='fixture'))
                for bad in ({**doc, 'fixture_only':False}, {**doc,'attribution_verified':True},
                            {**doc,'ancestor_hard_controls':doc['ancestor_hard_controls']*17},
                            {**doc,'local_fields':{**doc['local_fields'],'memory.current':{'state':'PARSED','value':True}}}):
                    self.assertFalse(e._verify_projected_stdout(e.W2_WORKLOAD, json.dumps(bad, sort_keys=True, separators=(',', ':')).encode(), node='fixture'))
                for change in ({'root':'/PRIVATE_SLICE/../PRIVATE_PAYLOAD'}, {'root':'/'}, {'root':'/wrong'},
                               {'authority_pid':43}, {'authority':'qemu-scope'}, {'mount_root':'/subtree'},
                               {'proc_cgroup':'0::/PRIVATE_SLICE/PRIVATE_PAYLOAD/PRIVATE_LEAF\n1:cpu:/foo\n'}):
                    self.assertEqual(e._w2_workload_fixture(fd, target, 42, lambda: {**stamp, **change})['state'],'UNQUALIFIED')
                self.assertEqual(e._w2_workload_fixture(fd, target, 42, lambda: {**stamp,'filesystem':'hybrid'})['state'],'UNSUPPORTED')
                for changed in ({'pidns':987}, {'mntns':987}, {'cgroupns':987}, {'boot':'21111111-2222-3333-4444-555555555555'}):
                    observations = iter((stamp, {**stamp,**changed}))
                    self.assertEqual(e._w2_workload_fixture(fd,target,42,lambda:next(observations))['state'],'TARGET_CHANGED')
                # Actual directory replacement, membership loss and symlink negatives.
                def replace_leaf():
                    leaf.rename(root / 'old')
                    leaf.mkdir()
                    (leaf / 'cgroup.procs').write_text('42\n')
                    return stamp
                observations = iter((lambda:stamp,replace_leaf))
                self.assertEqual(e._w2_workload_fixture(fd,target,42,lambda:next(observations)())['state'],'TARGET_CHANGED')
                (leaf / 'cgroup.procs').write_text('43\n')
                self.assertEqual(e._w2_workload_fixture(fd,target,42,lambda:stamp)['state'],'UNQUALIFIED')
                (root / 'alias').symlink_to(leaf, target_is_directory=True)
                self.assertEqual(e._w2_workload_fixture(fd,target,42,lambda:{**stamp,'proc_cgroup':'0::/PRIVATE_SLICE/PRIVATE_PAYLOAD/alias\n'})['state'],'UNQUALIFIED')
            finally:
                os.close(fd)

    def test_w2_fixed_dirfd_sample_rejects_symlink_and_overflow(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "cpu.weight").write_text("100")
            (base / "memory.max").write_text("max")
            (base / "memory.current").write_text("9" * 4097)
            (base / "PRIVATE_SENTINEL").write_text("PRIVATE_SENTINEL")
            (base / "cpu.max").symlink_to(base / "PRIVATE_SENTINEL")
            fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fields = e._w2_fixture_dirfd_sample(fd)
                self.assertEqual(fields["cpu.weight"]["value"], 100)
                self.assertEqual(fields["memory.max"]["value"], "max")
                self.assertEqual(fields["cpu.max"], {"state": "UNQUALIFIED"})
                self.assertEqual(fields["memory.current"], {"state": "UNQUALIFIED"})
                self.assertEqual(fields["memory.swap.current"], {"state": "NOT_OBSERVED"})
                self.assertNotIn("PRIVATE_SENTINEL", json.dumps(fields))
                self.assertEqual(set(e._w2_fixture_dirfd_sample(fd, ancestors=True)), {"cpu.max", "memory.max", "memory.swap.max"})
            finally:
                os.close(fd)
        self.assertEqual(e._w2_cgroup_fixture({"memory.low": "max"})["fields"]["memory.low"], {"state": "UNQUALIFIED"})

    def test_cgroup_local_and_missing(self):
        out = e._w2_cgroup_fixture({"cpu.weight":"100", "cpu.max":"max 100000", "memory.current":"0", "memory.events":"oom 0\noom_kill 1\n"})
        self.assertEqual(out["fields"]["cpu.max"]["value"], {"quota_usec":"max", "period_usec":100000})
        self.assertEqual(out["fields"]["memory.current"]["value"], 0)
        self.assertEqual(out["fields"]["memory.events"]["value"]["oom"], 0)
        self.assertEqual(out["fields"]["memory.max"]["state"], "NOT_OBSERVED")
        self.assertFalse(out["attribution_verified"])
        self.assertFalse(out["ancestor_limits_verified"])
    def test_cgroup_malformed(self):
        for name, text in (("cpu.max", "max 0"), ("memory.current", "max"), ("memory.max", "9"*21), ("cpu.stat", "usage_usec 1\nusage_usec 2"), ("cpu.weight", "10001"), ("memory.events", "oom -1")):
            with self.subTest(name=name, text=text):
                self.assertEqual(e._w2_cgroup_fixture({name:text})["fields"][name], {"state":"UNQUALIFIED"})
    def test_psi_and_unknown_key(self):
        out = e._w2_cgroup_fixture({"cpu.pressure":"some avg10=0.00 avg60=1.20 avg300=2.50 total=100\n"})
        self.assertEqual(out["fields"]["cpu.pressure"]["value"]["some"]["avg60"], 1.2)
        with self.assertRaises(ValueError):
            e._w2_cgroup_fixture({"../../SECRET_SENTINEL":"1"})
    def test_bounds(self):
        with self.assertRaises(ValueError):
            e._w2_declared_fixture({f"scsi{i}":"store:disk" for i in range(129)}, "qemu")
        self.assertEqual(e._w2_cgroup_fixture({"memory.current":"1"*4097})["fields"]["memory.current"]["state"], "UNQUALIFIED")


if __name__ == "__main__":
    unittest.main()
