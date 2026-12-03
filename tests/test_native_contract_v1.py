"""Native integration RED/GREEN: only inert fixtures and disposable files."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from pve_deepaudit import cli
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.verify import verify_run
from pve_deepaudit.ai_audit_tools import export_safe_bundle
from pve_deepaudit.predeploy_integration import load_guest_intake
from pve_deepaudit.native_protocol import NativeSession, ProtocolDenied, run_controller, SCHEMA
from pve_deepaudit.release_management import ReleaseDenied, native_release_session, native_exec
from test_predeploy_p0_5_6 import signed_payload, KEY_Q, NONCE_Q
from test_guest_evidence_import_p0_1 import fixture as guest_fixture
from pve_deepaudit.guest_evidence_import import seal_guest_inventory
from pve_deepaudit import guest_readonly_collector as guest_collector


class NativeContractTests(unittest.TestCase):

    def test_integrated_guest_policy_root_scope_and_legacy_default(self):
        from pve_deepaudit import predeploy_integration as bridge
        policy = {"schema": "pve-deepaudit-guest-collection-policy-v1",
                  "python_roots": ["/opt/fixture/venvs", "/srv/fixture/pipx/venvs",
                                   "/var/lib/fixture/conda"],
                  "docker_inventory": True}
        with patch.object(guest_collector, "_approved_root", return_value=True):
            self.assertEqual(bridge._parse_guest_collection_policy(policy),
                             ([Path(x) for x in policy["python_roots"]], True))
            for roots, docker in ((["/opt/../etc"], False),
                                  (["/opt/a", "/opt/a"], False),
                                  (["/opt/a", "/opt/a/b"], False),
                                  (["/opt/" + str(i) for i in range(9)], False),
                                  (["/opt/a"], 1),
                                  (["relative"], False)):
                with self.subTest(roots=roots, docker=docker):
                    with self.assertRaises(ValueError):
                        bridge._parse_guest_collection_policy({
                            **policy, "python_roots": roots, "docker_inventory": docker})
        with patch.object(guest_collector, "_approved_root", return_value=False):
            with self.assertRaises(ValueError):
                bridge._parse_guest_collection_policy(policy)

    def test_integrated_guest_batch_preserves_all_outcomes(self):
        from pve_deepaudit import predeploy_integration as bridge
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.evidence import EvidenceStore
        from test_predeploy_p0_5_6 import host_document
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            source = next(r["id"] for r in store.manifest()
                          if r["name"] == "resources" and r["status"] == "ok")
            collector.guests = [
                {"type": "qemu" if i % 2 else "lxc", "vmid": str(200+i),
                 "status": "stopped" if i == 12 else "running",
                 "inventory_source": source}
                for i in range(14)]
            host["summary"]["guests"] = collector.guests
            config = {(g["type"], g["vmid"]):
                      {"key": bytes([i+1])*32, "address": "192.168.1."+str(i+10),
                       "pin": "a"*64}
                      for i, g in enumerate(collector.guests) if i != 13}
            outcomes = {}
            def request(endpoint, ledger, context, ident, run_id, deadline):
                if ident[1] == "200":
                    raise TimeoutError("PRIVATE_FIXTURE_TIMEOUT")
                if ident[1] == "201":
                    raise OSError("PRIVATE_FIXTURE_CONNECT")
                if ident[1] == "202":
                    raise ValueError("PRIVATE_FIXTURE_ENVELOPE")
                nonce = ("a"*60)+format(int(ident[1]), "04x")
                payload = seal_guest_inventory(guest_fixture(when=datetime.now(timezone.utc)), kind=ident[0],
                    vmid=ident[1], nonce=nonce, key=endpoint["key"])
                return nonce, payload
            with patch.object(bridge, "_host_tls_policy",
                              return_value=(config, object(), object())), patch.object(
                                  bridge, "_request_endpoint", side_effect=request) as called:
                batch = bridge.collect_guest_tls_batch(collector, host, outcomes=outcomes)
            self.assertEqual(called.call_count, 12)
            self.assertEqual(len(batch[0]), 9)
            self.assertEqual(len(outcomes), 14)
            self.assertEqual(outcomes[("lxc","200")], "collection-timeout")
            self.assertEqual(outcomes[("qemu","201")], "connect-unavailable")
            self.assertEqual(outcomes[("lxc","202")], "envelope-rejected")
            self.assertEqual(outcomes[("lxc","212")], "not-running")
            self.assertEqual(outcomes[("qemu","213")], "not-enrolled")
            detailed, receipt = bridge.assemble_signed_reports(
                collector, host, *batch, now=datetime.now(timezone.utc),
                transport_outcomes=outcomes)
            self.assertEqual(len(receipt["items"]), 14)
            self.assertEqual(sum(r["transport_attempted"] for r in receipt["items"]), 12)
            self.assertEqual(sum(r["transport_status"] == "verified-partial"
                                 for r in receipt["items"]), 9)
            self.assertNotIn("PRIVATE_FIXTURE", json.dumps(receipt))
            self.assertTrue(all(r["vmid"].startswith("id-hmac:")
                                for r in receipt["items"]))
            self.assertEqual(detailed["external_summary"]["guests_with_private_detail"], 9)
    def test_integrated_guest_root_policy_file_rejects_untrusted_metadata(self):
        import stat
        from types import SimpleNamespace
        from pve_deepaudit import predeploy_integration as bridge
        path = bridge.GUEST_COLLECTION_POLICY
        payload = json.dumps({"schema":"pve-deepaudit-guest-collection-policy-v1",
            "python_roots":[], "docker_inventory":False}).encode()
        def info(p):
            return SimpleNamespace(st_mode=(stat.S_IFREG | 0o644) if p == path
                                   else (stat.S_IFDIR | 0o755), st_uid=0, st_nlink=1)
        with patch.object(Path, "lstat", autospec=True, side_effect=info), patch.object(
                bridge, "read_regular_bounded", return_value=payload) as read:
            self.assertEqual(bridge._guest_collection_policy(), ([], False))
            read.assert_called_once_with(path, 16384, min_bytes=1, require_single_link=True)
        for mode, uid, links in ((stat.S_IFLNK|0o777,0,1), (stat.S_IFREG|0o666,0,1),
                                 (stat.S_IFREG|0o644,1000,1), (stat.S_IFREG|0o644,0,2)):
            def bad(p):
                if p == path:
                    return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links)
                return info(p)
            with self.subTest(mode=mode,uid=uid,links=links), patch.object(
                    Path,"lstat",autospec=True,side_effect=bad), patch.object(
                    bridge,"read_regular_bounded") as read:
                with self.assertRaises(ValueError):
                    bridge._guest_collection_policy()
                read.assert_not_called()
        def absent(p):
            if p == path:
                raise FileNotFoundError
            return info(p)
        with patch.object(Path,"lstat",autospec=True,side_effect=absent):
            self.assertEqual(bridge._guest_collection_policy(), ([], False))

    def test_integrated_guest_parallel_challenge_replay_guard(self):
        from concurrent.futures import ThreadPoolExecutor
        from pve_deepaudit import predeploy_integration as bridge
        with tempfile.TemporaryDirectory() as tmp:
            ledger = bridge.GuestChallengeLedger(Path(tmp), b"L"*32)
            ids = [("qemu",str(300+i)) for i in range(12)]
            with ThreadPoolExecutor(max_workers=4) as pool:
                nonces = list(pool.map(lambda ident: ledger.issue(
                    ident,"a"*32,now=100), ids))
                self.assertEqual(len(set(nonces)),12)
                def consume(pair):
                    ident, nonce = pair
                    try:
                        ledger.consume(ident,"a"*32,nonce,now=101)
                        return True
                    except ValueError:
                        return False
                pairs = list(zip(ids,nonces))*2
                self.assertEqual(sum(pool.map(consume,pairs)),12)
            self.assertEqual(len(list(Path(tmp).glob("*.issued"))),12)
            self.assertEqual(len(list(Path(tmp).glob("*.used"))),12)

    def test_integrated_guest_full_native_multi_guest_receipt_and_bundle(self):
        import time
        from threading import Lock
        from pve_deepaudit import predeploy_integration as bridge
        guests = [{"type":"qemu" if i%2 else "lxc","vmid":200+i,
                   "status":"stopped" if i==12 else "running"} for i in range(14)]
        config = {(g["type"],str(g["vmid"])):
                  {"key":bytes([i+1])*32,"address":"192.168.1."+str(20+i),
                   "pin":"a"*64} for i,g in enumerate(guests) if i!=13}
        def capture(argv, timeout, cap):
            command = (Path(argv[0]).name,*argv[1:])
            if command == ("hostname",):
                return "test-pve\n","",0,False,False
            if command[:3] == ("pvesh","get","/nodes"):
                return '[{"node":"test-pve"}]',"",0,False,False
            if command[:3] == ("pvesh","get","/cluster/resources"):
                return json.dumps(guests),"",0,False,False
            if command == ("qm","list"):
                return "VMID NAME STATUS\n","",0,False,False
            if command == ("pct","list"):
                return "VMID Status Lock Name\n","",0,False,False
            return "","",127,False,False
        active = peak = 0
        attempted = []
        lock = Lock()
        def request(endpoint, ledger, context, ident, run_id, deadline):
            nonlocal active,peak
            with lock:
                active += 1
                peak = max(peak,active)
                attempted.append(ident)
            try:
                time.sleep(0.02)
                if ident[1] == "200":
                    raise TimeoutError("PRIVATE_FIXTURE_TIMEOUT")
                if ident[1] == "201":
                    raise bridge.GuestTLSRejected("PRIVATE_FIXTURE_TLS")
                if ident[1] == "202":
                    raise ValueError("PRIVATE_FIXTURE_ENVELOPE")
                nonce = "b"*60+format(int(ident[1]),"04x")
                payload = guest_fixture(when=datetime.now(timezone.utc))
                payload["os"]["packages"][0]["name"] = "fixture-private-package"
                return nonce,seal_guest_inventory(payload,kind=ident[0],vmid=ident[1],
                                                  nonce=nonce,key=endpoint["key"])
            finally:
                with lock:
                    active -= 1
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_id = "native-"+"c"*32
            with patch("pve_deepaudit.command.bounded_capture",side_effect=capture), patch(
                    "pve_deepaudit.command.shutil.which",side_effect=lambda name,**kw:"/usr/bin/"+name), patch.object(
                    bridge,"_host_tls_policy",return_value=(config,object(),object())), patch.object(
                    bridge,"_request_endpoint",side_effect=request), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["scan","--output",tmp,"--technical-report",
                                           "--guest-tls","--native-run-id",run_id]),0)
            self.assertEqual(len(set(attempted)),12)
            self.assertEqual(len(attempted),12)
            self.assertGreater(peak,1)
            self.assertLessEqual(peak,4)
            run = root/run_id
            self.assertTrue(verify_run(run,require_native=True)["ok"])
            report = json.loads((run/"report.json").read_text())
            self.assertEqual(report["coverage"]["guest-inventory"]["attempted"],12)
            self.assertEqual(report["coverage"]["guest-inventory"]["successful"],9)
            receipt = json.loads((run/"metadata/guest-import.json").read_text())
            self.assertEqual(len(receipt["items"]),14)
            self.assertEqual(sum(r["transport_attempted"] for r in receipt["items"]),12)
            self.assertNotIn("fixture-private-package",json.dumps(receipt))
            self.assertNotIn("PRIVATE_FIXTURE",json.dumps(receipt))
            dest = root/"safe"
            dest.mkdir(mode=0o700)
            export_safe_bundle(run,dest)
            self.assertNotIn("fixture-private-package",(dest/"ai-safe-bundle.json").read_text())
            (run/"metadata/guest-import.json").write_text("{}")
            self.assertFalse(verify_run(run,require_native=True)["ok"])

    def test_integrated_guest_large_report_respects_native_verifier_caps(self):
        from pve_deepaudit import predeploy_integration as bridge
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.technical_reports import technical_digest
        from test_predeploy_p0_5_6 import host_document
        now = datetime.now(timezone.utc)
        payload = guest_fixture(when=now)
        payload["os"]["packages"] = [
            {"ecosystem":"deb","environment":"os","name":"fixture-pkg-"+str(i),
             "version":"1.0","architecture":"amd64","dependencies":[],
             "direct_install":"unknown"} for i in range(4000)]
        payload["python"]["environments"] = []
        payload["systemd"] = {"status":"observed","installed":[],"runtime":[]}
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            source = host["summary"]["guests"][0]["inventory_source"]
            identities = [("qemu",str(300+i)) for i in range(12)]
            collector.guests = [{"type":k,"vmid":v,"status":"running",
                                 "inventory_source":source} for k,v in identities]
            host["summary"]["guests"] = collector.guests
            keys = {ident:bytes([i+1])*32 for i,ident in enumerate(identities)}
            challenges = {ident:"a"*60+format(i,"04x") for i,ident in enumerate(identities)}
            envelopes = [seal_guest_inventory(payload,kind=k,vmid=v,
                          key=keys[(k,v)],nonce=challenges[(k,v)]) for k,v in identities]
            self.assertLess(sum(map(len,envelopes)),32_000_000)
            coverage = bridge.write_native_technical(
                collector,host,envelopes,keys,challenges,now=now,
                transport_outcomes={ident:"verified-partial" for ident in identities})
            self.assertEqual(coverage["successful"],12)
            self.assertEqual(coverage["source_sha256"],technical_digest(store.path))
            system = json.loads((store.path/"technical/system.json").read_text())
            self.assertEqual(system["document_layout"],"indexed-guest-service-details-v1")
            for k,v in identities:
                detail = json.loads((store.path/"technical/guests"/(k+"-"+v+".json")).read_text())
                self.assertEqual(len(detail["packages"]),4000)
                self.assertEqual(detail["transport"]["status"],"verified-partial")
            self.assertLessEqual(max(p.stat().st_size for p in
                (store.path/"technical").rglob("*") if p.is_file()),20_000_000)
            system["guests"]["qemu:300"]["document"] = "guests/qemu-301.json"
            (store.path/"technical/system.json").write_text(json.dumps(system))
            with self.assertRaises(ValueError):
                technical_digest(store.path)

    def test_integrated_guest_aggregate_package_cap_matches_assurance(self):
        from pve_deepaudit.guest_evidence_import import _summarize
        now = datetime.now(timezone.utc)
        payload = guest_fixture(when=now)
        payload["os"]["packages"] = [
            {"ecosystem":"deb","environment":"os","name":"fixture-pkg-"+str(i),
             "version":"1.0"} for i in range(10000)]
        with self.assertRaises(ValueError):
            _summarize(payload,now=now)
        with patch.object(guest_collector.os,"geteuid",return_value=1000), patch.object(
                guest_collector,"os_packages",return_value=payload["os"]), patch.object(
                guest_collector,"python_environments",return_value=payload["python"]), patch.object(
                guest_collector,"systemd_services",return_value=payload["systemd"]), patch.object(
                guest_collector,"docker_inventory",return_value=payload["docker"]):
            bounded = guest_collector.collect_guest([])
        self.assertEqual(_summarize(bounded,now=now)[1],10000)
        self.assertEqual(bounded["python"]["status"],"partial:aggregate-package-cap")
        self.assertEqual(bounded["python"]["environments"][0]["status"],"partial:package-cap")

    def test_integrated_guest_batch_byte_budget_and_unattempted_targets(self):
        from pve_deepaudit import predeploy_integration as bridge
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.evidence import EvidenceStore
        from test_predeploy_p0_5_6 import host_document
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            source = host["summary"]["guests"][0]["inventory_source"]
            identities = [("qemu",str(400+i)) for i in range(12)]
            collector.guests = [{"type":k,"vmid":v,"status":"running",
                                 "inventory_source":source} for k,v in identities]
            host["summary"]["guests"] = collector.guests
            config = {ident:{"key":bytes([i+1])*32} for i,ident in enumerate(identities)}
            outcomes = {}
            def request(endpoint,ledger,context,ident,run_id,deadline):
                length = 7 if int(ident[1]) < 404 else 8 if ident[1]=="404" else 4
                return "a"*64,b"x"*length
            # Scaled synthetic byte budgets exercise the same scheduling branches.
            with patch.object(bridge,"MAX_BYTES",8), patch.object(
                    bridge,"GUEST_BATCH_BYTES",32), patch.object(
                    bridge,"_host_tls_policy",return_value=(config,object(),object())), patch.object(
                    bridge,"_request_endpoint",side_effect=request) as called:
                payloads,keys,challenges = bridge.collect_guest_tls_batch(
                    collector,host,outcomes=outcomes)
            self.assertEqual(called.call_count,6)
            self.assertEqual(sum(map(len,payloads)),32)
            self.assertEqual(outcomes[identities[4]],"response-budget-exceeded")
            self.assertEqual(outcomes[identities[5]],"verified-partial")
            self.assertTrue(all(outcomes[ident]=="budget-exhausted" for ident in identities[6:]))

    def test_integrated_guest_wave_deadlines_and_later_attempts(self):
        from threading import Lock
        from pve_deepaudit import predeploy_integration as bridge
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.evidence import EvidenceStore
        from test_predeploy_p0_5_6 import host_document
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            source = host["summary"]["guests"][0]["inventory_source"]
            identities = [("qemu",str(500+i)) for i in range(12)]
            collector.guests = [{"type":k,"vmid":v,"status":"running",
                                 "inventory_source":source} for k,v in identities]
            host["summary"]["guests"] = collector.guests
            config = {ident:{"key":bytes([i+1])*32} for i,ident in enumerate(identities)}
            lock = Lock()
            clock = [0.0]
            deadlines = {}
            def request(endpoint,ledger,context,ident,run_id,deadline):
                with lock:
                    deadlines[ident] = deadline
                    if int(ident[1]) % 4 == 0:
                        clock[0] = deadline
                        raise TimeoutError("synthetic slow target")
                return "a"*64,b"x"
            outcomes = {}
            with patch.object(bridge.time,"monotonic",side_effect=lambda:clock[0]), patch.object(
                    bridge,"_host_tls_policy",return_value=(config,object(),object())), patch.object(
                    bridge,"_request_endpoint",side_effect=request) as called:
                bridge.collect_guest_tls_batch(collector,host,outcomes=outcomes)
            self.assertEqual(called.call_count,12)
            # Once a response is retained, fewer full-size slots fit in the
            # remaining byte reservation. Waves are 4, 3, 3, 2, not fixed 4.
            expected = [40.0]*4+[200.0/3]*3+[280.0/3]*3+[120.0]*2
            for ident, limit in zip(identities, expected):
                self.assertAlmostEqual(deadlines[ident], limit)
            self.assertEqual(sum(code=="collection-timeout" for code in outcomes.values()),3)

    def test_integrated_guest_envelope_limit_rejects_oversize_mixed_inventory(self):
        from pve_deepaudit import predeploy_integration as bridge
        from pve_deepaudit.guest_evidence_import import MAX_BYTES, _verify
        now = datetime.now(timezone.utc)
        payload = guest_fixture(when=now)
        small = seal_guest_inventory(payload,kind="qemu",vmid="101",nonce="a"*64,key=b"Q"*32)
        self.assertLess(len(small),MAX_BYTES)
        self.assertEqual(_verify(json.loads(small),b"Q"*32,"a"*64,now)[1],2)
        payload["os"]["packages"] = [
            {"ecosystem":"deb","environment":"os","name":f"p{i:05d}"+"x"*190,
             "version":"1"+"v"*199,"dependencies":["d"+str(j)+"x"*195 for j in range(4)]}
            for i in range(9999)]
        with self.assertRaises(ValueError):
            seal_guest_inventory(payload,kind="qemu",vmid="101",nonce="b"*64,key=b"Q"*32)
        from unittest.mock import Mock
        conn = Mock()
        with self.assertRaises(ValueError):
            bridge._tls_read(conn,MAX_BYTES+1,0)
        conn.recv.assert_not_called()

    def test_technical_integrity_detects_tampering_and_refuses_export(self):
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["scan", "--output", tmp, "--technical-report"]), 0)
            run = next(root.iterdir())
            self.assertTrue(verify_run(run)["ok"])
            report = json.loads((run / "report.json").read_text())
            self.assertEqual(len(report["coverage"]["guest-inventory"]["source_sha256"]), 64)
            (run / "technical/host.md").write_text("tampered")
            self.assertFalse(verify_run(run)["ok"])
            dest = root / "export"
            dest.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                export_safe_bundle(run, dest)

    def test_native_technical_artifacts_require_coverage_binding(self):
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["scan", "--output", tmp, "--technical-report"]), 0)
            run = next(root.iterdir())
            self.assertTrue(verify_run(run)["ok"])
            report_file = run / "report.json"
            report = json.loads(report_file.read_text())
            del report["coverage"]["guest-inventory"]
            report_file.write_text(json.dumps(report))
            self.assertFalse(verify_run(run)["ok"])
            dest = root / "export"
            dest.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                export_safe_bundle(run, dest)

    def test_malformed_coverage_diagnostic_withholds_dynamic_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "evidence").mkdir()
            private_label = "PRIVATE-SYNTHETIC-LABEL"
            (run / "report.json").write_text(json.dumps({
                "evidence_manifest": [],
                "coverage": {private_label: {"evidence_ids": "invalid"}},
            }))
            verdict = verify_run(run)
            self.assertFalse(verdict["ok"])
            self.assertNotIn(private_label, json.dumps(verdict))

    def test_native_protocol_rejects_unbound_portable_report(self):
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["scan", "--output", tmp]), 0)
            run = next(Path(tmp).iterdir())
            self.assertTrue(verify_run(run)["ok"])
            digest = hashlib.sha256((run / "report.json").read_bytes()).hexdigest()
            session = NativeSession("a"*40, lambda family: digest, lambda d: run)
            def request(op, rid, **fields):
                return session.handle({"schema": SCHEMA, "operation": op,
                                       "request_id": rid, **fields})
            sid = request("CAPABILITIES", "00000001")["session_id"]
            request("REQUEST_SCAN", "00000002", session_id=sid, expected_commit="a"*40)
            with self.assertRaises(ProtocolDenied):
                request("GET_SAFE_RESULT", "00000003", session_id=sid,
                        expected_report_sha256=digest)
            self.assertTrue(session.stopped)

    def test_native_report_rejects_hardlinked_report(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            def inert(self, category, name, args):
                return self.store.record(category, name, ["synthetic-inert-collector"],
                                         "unavailable", "", "", None, 0.0, 8192)
            with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["scan", "--output", tmp, "--technical-report"]), 0)
            run = next(Path(tmp).iterdir())
            os.link(run / "report.json", Path(tmp) / "alias")
            self.assertFalse(verify_run(run, require_native=True)["ok"])

    def test_native_semantic_progress_excludes_volatile_hashes(self):
        from pve_deepaudit.native_protocol import semantic_signature
        first = {"overview":{"guest_count":1}, "findings":[], "coverage":[
            {"index":0,"area":"guest-inventory","status":"partial","successful":1,"evidence_ids":["0001"]}],
            "truncated":{"findings":False,"coverage":False,"evidence":False}}
        second = json.loads(json.dumps(first))
        second["coverage"][0]["index"] = 1
        second["coverage"][0]["evidence_ids"] = ["0002"]
        self.assertEqual(semantic_signature(first), semantic_signature(second))
        second["coverage"][0]["successful"] = 2
        self.assertNotEqual(semantic_signature(first), semantic_signature(second))

    def test_persistent_guest_challenge_cannot_replay_after_reopen(self):
        from pve_deepaudit.predeploy_integration import GuestChallengeLedger
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ledger = GuestChallengeLedger(root, b"L"*32)
            nonce = ledger.issue(("qemu","101"), "a"*32, now=100)
            with self.assertRaises(ValueError):
                ledger.consume(("lxc","101"), "a"*32, nonce, now=101)
            ledger.consume(("qemu","101"), "a"*32, nonce, now=101)
            with self.assertRaises(ValueError):
                GuestChallengeLedger(root, b"L"*32).consume(("qemu","101"), "a"*32, nonce, now=102)
            expired = ledger.issue(("lxc","102"), "b"*32, now=100)
            with self.assertRaises(ValueError):
                ledger.consume(("lxc","102"), "b"*32, expired, now=1000)

    def test_legacy_switch_default_requires_native_service_inactive(self):
        from pve_deepaudit import release_management as rm
        from contextlib import nullcontext
        target = "v0.5.43-" + "a"*12
        with (patch.object(rm, "_require_root"),
              patch.object(rm, "_operator_lock", return_value=nullcontext()),
              patch.object(rm, "plan_switch", return_value={"from":"none"}),
              patch.object(rm, "_service_inactive", return_value=True),
              patch.object(rm, "native_services_inactive", return_value=False),
              patch.object(rm, "_current", return_value=None),
              patch.object(rm.os, "symlink") as link,
              patch.object(rm.os, "replace")):
            with self.assertRaises(ReleaseDenied):
                rm.switch_release(target, expected_current="none",
                                  confirmation="SWITCH:"+target, action="activate")
            link.assert_not_called()

    def test_actual_unix_peer_gate_and_bounded_json_exchange(self):
        import os
        import socket
        from pve_deepaudit.native_protocol import native_socket_request, native_socket_reply
        from concurrent.futures import ThreadPoolExecutor
        session = NativeSession("a"*40, lambda family: "b"*64, lambda digest: None)
        for allowed in (os.geteuid(), os.geteuid()+1):
            left, right = socket.socketpair()
            with left, right, ThreadPoolExecutor(max_workers=1) as pool:
                task = pool.submit(native_socket_reply, left, session, allowed)
                request = {"schema": SCHEMA, "operation": "CAPABILITIES", "request_id": "00000001"}
                if allowed == os.geteuid():
                    reply = native_socket_request(right, request, expected_uid=os.geteuid())
                    self.assertEqual(reply["commit"], "a"*40)
                    self.assertTrue(task.result(timeout=5))
                else:
                    self.assertFalse(task.result(timeout=5))

    def test_github_candidate_requires_exact_merged_tree_and_completed_ci(self):
        from pve_deepaudit.native_protocol import verify_github_candidate
        repo = "mozzibara/PVE-DeepAudit"
        head, merged, tree = "a"*40, "b"*40, "c"*40
        paths = (".github/workflows/tests.yml",)
        def run(sha, event, branch):
            return {"id":1, "path":paths[0], "head_sha":sha, "event":event,
                    "head_branch":branch, "status":"completed", "conclusion":"success"}
        rows = {
            "/pulls/128":{"merged":True, "merge_commit_sha":merged,
                "base":{"ref":"main","repo":{"full_name":repo}},
                "head":{"sha":head,"ref":"feature","repo":{"full_name":repo}}},
            "/branches/main":{"commit":{"sha":merged,"commit":{"tree":{"sha":tree}}}},
            "/git/commits/"+head:{"sha":head,"tree":{"sha":tree}},
            "/actions/runs?head_sha="+head+"&per_page=100":{"total_count":1,"workflow_runs":[run(head,"pull_request","feature")]},
            "/actions/runs?head_sha="+merged+"&per_page=100":{"total_count":1,"workflow_runs":[run(merged,"push","main")]},
        }
        def verify():
            return verify_github_candidate(rows.__getitem__, merged, 128,
                    repository=repo, required_pr=paths, required_main=paths)
        self.assertTrue(verify())
        # GitHub lists CI for every ref sharing the exact SHA. A new
        # development branch must neither invalidate nor substitute main CI.
        page = rows["/actions/runs?head_sha="+merged+"&per_page=100"]
        unrelated = run(merged,"push","other-development")
        unrelated["conclusion"] = "failure"
        page["workflow_runs"].append(unrelated)
        page["total_count"] = 2
        self.assertTrue(verify())
        main_run = page["workflow_runs"].pop(0)
        page["total_count"] = 1
        unrelated["conclusion"] = "success"
        self.assertFalse(verify())
        page["workflow_runs"] = [main_run]
        main_run["event"] = "workflow_dispatch"
        self.assertFalse(verify())
        main_run["event"] = "push"
        self.assertTrue(verify())
        rows["/git/commits/"+head]["tree"]["sha"] = "d"*40
        self.assertFalse(verify())
        rows["/git/commits/"+head]["tree"]["sha"] = tree
        rows["/actions/runs?head_sha="+merged+"&per_page=100"]["workflow_runs"][0]["conclusion"] = "failure"
        self.assertFalse(verify())

    def test_guest_transport_rejects_non_tls_before_collection(self):
        import socket
        from pve_deepaudit.predeploy_integration import tls_guest_reply
        left, right = socket.socketpair()
        with left, right, patch("pve_deepaudit.predeploy_integration._identity") as identity:
            with self.assertRaises(ValueError):
                tls_guest_reply(left, "a"*64, ("qemu","101"), KEY_Q,
                                lambda: self.fail("unauthenticated collection"))
            identity.assert_not_called()


    def test_guest_intake_is_owner_only_and_one_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "qemu-101.key"
            key.write_bytes(KEY_Q)
            key.chmod(0o600)
            env = root / "qemu-101.json"
            env.write_bytes(signed_payload("qemu", "101"))
            env.chmod(0o600)
            profile = root / "intake.json"
            profile.write_text(json.dumps({"schema":"pve-deepaudit-native-guest-intake-v1",
                "guests":[{"type":"qemu","vmid":"101","nonce":NONCE_Q}]}))
            profile.chmod(0o600)
            payloads, keys, challenges = load_guest_intake(profile)
            self.assertEqual(payloads, [env.read_bytes()])
            self.assertEqual(keys, {("qemu","101"): KEY_Q})
            self.assertEqual(challenges, {("qemu","101"): NONCE_Q})
            with self.assertRaises((OSError, ValueError)):
                load_guest_intake(profile)

    def test_controller_runs_bounded_requests_and_stops_for_new_root_code(self):
        calls, runs, development = [], {}, []
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        with tempfile.TemporaryDirectory() as tmp:
            def collect(family):
                calls.append(family)
                output = Path(tmp) / str(len(calls))
                with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(["scan", "--output", str(output), "--technical-report"]), 0)
                run = next(output.iterdir())
                digest = hashlib.sha256((run / "report.json").read_bytes()).hexdigest()
                runs[digest] = run
                return digest
            def decide(state):
                safe = state["safe_result"]
                self.assertTrue(safe["source_integrity"]["verified"])
                self.assertNotIn(tmp, json.dumps(safe))
                self.assertTrue(any(r["area"] == "guest-inventory" for r in safe["coverage"]))
                return "backup" if state["rounds"] == 0 else "source-defect"
            def develop(state):
                development.append(state["report_sha256"])
                return {"status": "MERGED_CI_VERIFIED", "commit": "c"*40}
            session = NativeSession("a"*40, collect, runs.__getitem__)
            result = run_controller(lambda req: json.loads(session.handle_json(json.dumps(req).encode())),
                                    "a"*40, decide, develop=develop)
            self.assertEqual(calls, [None, "backup"])
            self.assertEqual(development, [])
            self.assertEqual(result["status"], "COMPLETE_WITH_LIMITATIONS")
            self.assertIsNone(result["candidate_commit"])
            for verified in (False, True):
                fresh = NativeSession("a"*40, collect, runs.__getitem__)
                candidate = run_controller(fresh.handle, "a"*40, lambda state: "source-defect",
                    develop=develop, verify_candidate=lambda commit: verified)
                self.assertEqual(candidate["status"], "WAITING_OPERATOR_RELEASE_APPROVAL"
                                 if verified else "SOURCE_DEFECT_REVIEW_REQUIRED")
                self.assertEqual(candidate["candidate_commit"], "c"*40 if verified else None)
                self.assertFalse(candidate["installation_authorized"])
                self.assertTrue(fresh.stopped)
            self.assertFalse(result["automatic_deployment_enabled"])
            self.assertTrue(session.stopped)

    def test_protocol_denies_unknown_extra_and_stale_requests(self):
        s = NativeSession("a"*40, lambda family:"b"*64, lambda digest:digest)
        cap = s.handle({"schema":SCHEMA,"operation":"CAPABILITIES","request_id":"00000001"})
        sid = cap["session_id"]
        with self.assertRaises(ProtocolDenied):
            s.handle_json(b'{"schema":"pve-deepaudit-native-request-v1","operation":"CAPABILITIES","request_id":"00000008","request_id":"00000009"}')
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"CAPABILITIES","request_id":"00000001"})
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"REQUEST_SCAN","request_id":"00000002",
                      "session_id":sid,"command":"id","expected_commit":"a"*40})
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"REQUEST_SCAN","request_id":"00000003",
                      "session_id":sid,"expected_commit":"c"*40})
        with self.assertRaises(ProtocolDenied):
            s.handle({"schema":SCHEMA,"operation":"REQUEST_FAMILY","request_id":"00000004",
                      "session_id":sid,"family":"backup","expected_report_sha256":"b"*64})

    def test_guest_collector_seal_to_cli_intake(self):
        from pve_deepaudit.guest_evidence_import import _decode, _verify
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "seal.json"
            profile.write_text(json.dumps({"type":"qemu","vmid":"101","nonce":NONCE_Q}))
            profile.chmod(0o600)
            key = root / "guest.key"
            key.write_bytes(KEY_Q)
            key.chmod(0o600)
            output = root / "qemu-101.json"
            payload = guest_fixture()
            now = datetime.now(timezone.utc)
            payload["collection_time_utc"] = now.isoformat()
            with patch.object(guest_collector, "collect_guest", return_value=payload), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(guest_collector.main(["--private-output", str(output), "--seal-profile", str(profile)]), 0)
            _verify(_decode(output.read_bytes()), KEY_Q, NONCE_Q, now)
            intake = root / "intake"
            intake.mkdir(mode=0o700)
            for filename, data in (("qemu-101.json", output.read_bytes()),
                                   ("qemu-101.key", KEY_Q),
                                   ("intake.json", json.dumps({"schema":"pve-deepaudit-native-guest-intake-v1",
                                      "guests":[{"type":"qemu","vmid":"101","nonce":NONCE_Q}]}).encode())):
                file = intake / filename
                file.write_bytes(data)
                file.chmod(0o600)
            def capture(argv, timeout, cap):
                command = (Path(argv[0]).name, *argv[1:])
                if command == ("hostname",):
                    return "test-pve\n", "", 0, False, False
                if command[:3] == ("pvesh", "get", "/nodes"):
                    return '[{"node":"test-pve"}]', "", 0, False, False
                if command[:3] == ("pvesh", "get", "/cluster/resources"):
                    return '[{"type":"qemu","vmid":101,"status":"running"}]', "", 0, False, False
                if command == ("qm", "list"):
                    return "VMID NAME STATUS\n101 VM running", "", 0, False, False
                if command == ("pct", "list"):
                    return "VMID Status Lock Name\n", "", 0, False, False
                return "", "", 127, False, False
            audits = root / "audits"
            with (patch("pve_deepaudit.command.bounded_capture", side_effect=capture),
                  patch("pve_deepaudit.command.shutil.which", side_effect=lambda name, **kw: "/usr/bin/" + name),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(["scan", "--output", str(audits),
                    "--technical-report", "--guest-intake", str(intake/"intake.json")]), 0)
            run = next(audits.iterdir())
            self.assertTrue(verify_run(run)["ok"])
            report = json.loads((run/"report.json").read_text())
            self.assertEqual(report["coverage"]["guest-inventory"]["successful"], 1)
            self.assertTrue((intake/"consumed").is_file())
            docs = json.loads((run/"technical/system.json").read_text())
            self.assertIsNotNone(docs["guests"]["qemu:101"]["packages"])

    def test_native_scan_requires_exclusive_transport_choice(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            with patch.object(SafeRunner, "run") as run:
                self.assertEqual(cli.main(["scan", "--output", tmp, "--guest-tls"]), 2)
                self.assertEqual(cli.main(["scan", "--output", tmp, "--technical-report",
                    "--guest-tls", "--guest-intake", str(Path(tmp)/"intake.json")]), 2)
                run.assert_not_called()

    def test_fixed_transport_joins_only_discovered_running_guests(self):
        from pve_deepaudit import predeploy_integration as bridge
        from test_predeploy_p0_5_6 import host_document
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.evidence import EvidenceStore
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            collector.guests = host["summary"]["guests"]
            identities = {("qemu","101"), ("qemu","103"), ("qemu","999")}
            config = {ident: {"key": KEY_Q, "address": "192.168.1.10", "pin": "a"*64}
                      for ident in identities}
            with patch.object(bridge, "_host_tls_policy",
                              return_value=(config, object(), object())), patch.object(
                                  bridge, "_request_endpoint",
                                  return_value=(NONCE_Q, signed_payload("qemu","101"))) as request:
                result = bridge.collect_guest_tls_batch(collector, host)
            self.assertEqual(request.call_count, 1)
            self.assertEqual(result, ([signed_payload("qemu","101")],
                                     {("qemu","101"):KEY_Q}, {("qemu","101"):NONCE_Q}))

    def test_native_exec_exit_zero_without_verified_report_denied(self):
        from types import SimpleNamespace
        from contextlib import nullcontext
        release = "v0.5.43-" + "a"*12
        with tempfile.TemporaryDirectory() as tmp:
            with (patch("pve_deepaudit.release_management._require_root"),
                  patch("pve_deepaudit.release_management._verify_control_origin"),
                  patch("pve_deepaudit.release_management.native_release_session",
                        return_value=nullcontext({"release_id":release,"commit":"a"*40})),
                  patch("pve_deepaudit.release_management.native_audit_root", return_value=Path(tmp)),
                  patch("pve_deepaudit.release_management.subprocess.run",
                        return_value=SimpleNamespace(returncode=0))):
                with self.assertRaises(ReleaseDenied):
                    native_exec("a"*40)

    def test_executor_session_advertises_registered_scoped_families(self):
        from pve_deepaudit.release_management import native_executor_session
        with patch("pve_deepaudit.release_management._verify_control_origin"), patch(
                "pve_deepaudit.release_management._require_root"):
            session = native_executor_session("a"*40)
        caps = session.handle({"schema":SCHEMA,"operation":"CAPABILITIES","request_id":"00000001"})
        from pve_deepaudit.autonomous_runtime import ACTIONS
        self.assertEqual(caps["families"], list(ACTIONS))

    def test_operator_session_claim_is_durable_one_use(self):
        from pve_deepaudit.release_management import _claim_native_session
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _claim_native_session(root, "a"*32)
            self.assertEqual(len(list(root.iterdir())), 1)
            with self.assertRaises(ReleaseDenied):
                _claim_native_session(root, "a"*32)
            self.assertEqual(len(list(root.iterdir())), 1)

    def test_native_relay_rejects_non_safe_response(self):
        from pve_deepaudit.native_protocol import validate_native_reply
        request = {"schema":SCHEMA,"operation":"CAPABILITIES","request_id":"00000001"}
        reply = {"session_id":"b"*32,"commit":"a"*40,"families":[],
                 "automatic_deployment_enabled":False}
        self.assertEqual(validate_native_reply(request, reply), reply)
        with self.assertRaises(ProtocolDenied):
            validate_native_reply(request, dict(reply, raw_stdout="private"))
        with self.assertRaises(ProtocolDenied):
            validate_native_reply(request, dict(reply, automatic_deployment_enabled=True))

    def test_connected_executor_stream_full_scan_and_safe_result(self):
        import os
        import socket
        from concurrent.futures import ThreadPoolExecutor
        from types import SimpleNamespace
        from contextlib import nullcontext
        from pve_deepaudit.release_management import native_executor_session
        from pve_deepaudit.native_protocol import serve_native_session, native_socket_request
        release = "v0.5.43-" + "a"*12
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        def child(argv, **kwargs):
            with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv[4:]), 0)
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (patch("pve_deepaudit.release_management._require_root"),
                  patch("pve_deepaudit.release_management._verify_control_origin"),
                  patch("pve_deepaudit.release_management._root_tree"),
                  patch("pve_deepaudit.release_management.native_release_session",
                        return_value=nullcontext({"release_id":release,"commit":"a"*40})),
                  patch("pve_deepaudit.release_management.native_audit_root", return_value=root),
                  patch("pve_deepaudit.release_management.subprocess.run", side_effect=child) as run):
                session = native_executor_session("a"*40)
                left,right = socket.socketpair()
                with left,right,ThreadPoolExecutor(max_workers=1) as pool:
                    task = pool.submit(serve_native_session, left, session, os.geteuid())
                    observed = []
                    def decide(state):
                        observed.append(state["safe_result"])
                        return "stop"
                    result = run_controller(lambda request: native_socket_request(
                        right, request, expected_uid=os.geteuid()), "a"*40, decide)
                    self.assertTrue(task.result(timeout=5))
                self.assertEqual(run.call_count, 1)
                self.assertEqual(result["status"], "COMPLETE_WITH_LIMITATIONS")
                self.assertEqual(len(observed), 1)
                self.assertNotIn(tmp, json.dumps(observed))

    def test_native_exec_verifies_before_fixed_child_and_never_echoes_output(self):
        from types import SimpleNamespace
        from contextlib import nullcontext
        release = "v0.5.43-" + "a"*12
        def inert(self, category, name, args):
            return self.store.record(category, name, ["synthetic-inert-collector"],
                                     "unavailable", "", "", None, 0.0, 8192)
        def child(argv, **kwargs):
            with patch.object(SafeRunner, "run", inert), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(argv[4:]), 0)
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (patch("pve_deepaudit.release_management._require_root"),
                  patch("pve_deepaudit.release_management._verify_control_origin"),
                  patch("pve_deepaudit.release_management._root_tree"),
                  patch("pve_deepaudit.release_management.native_release_session",
                        return_value=nullcontext({"release_id":release,"commit":"a"*40})),
                  patch("pve_deepaudit.release_management.native_audit_root", return_value=root),
                  patch("pve_deepaudit.release_management.subprocess.run", side_effect=child) as run):
                result = native_exec("a"*40)
                self.assertEqual(result["status"], "SCAN_EXITED_ZERO")
                self.assertEqual(run.call_args.args[0], ["/usr/bin/python3", "-I", "-B",
                    "/opt/pve-deepaudit/releases/"+release+"/entrypoint.py", "scan",
                    "--output", tmp, "--technical-report", "--native-run-id", result["run_id"]])
                self.assertEqual(hashlib.sha256((root/result["run_id"]/"report.json").read_bytes()).hexdigest(),
                                 result["report_sha256"])
                self.assertFalse(run.call_args.kwargs["shell"])
        with (patch("pve_deepaudit.release_management._require_root"),
              patch("pve_deepaudit.release_management._verify_control_origin", side_effect=ReleaseDenied("control")),
              patch("pve_deepaudit.release_management.subprocess.run") as run):
            with self.assertRaises(ReleaseDenied):
                native_exec("a"*40)
            run.assert_not_called()

    def test_native_release_session_requires_exact_verified_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with (patch("pve_deepaudit.release_management._require_root"),
                  patch("pve_deepaudit.release_management._root_tree"),
                  patch("pve_deepaudit.release_management._trusted_lock",return_value=True),
                  patch("pve_deepaudit.release_management._current",return_value="v0.5.43-"+"a"*12),
                  patch("pve_deepaudit.release_management.verify_bundle",
                        return_value={"commit":"b"*40,"release_id":"v0.5.43-"+"a"*12})):
                with self.assertRaises(ReleaseDenied):
                    with native_release_session("a"*40, base=base, trusted_signers=base/"trust"):
                        self.fail("must not start mismatched release")


if __name__ == "__main__":
    unittest.main()
