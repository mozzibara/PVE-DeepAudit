"""Fixed administrative route tests: no real host command execution."""
import unittest
from pve_deepaudit.admin_readonly_projection import plan_admin_routes
from pve_deepaudit.admin_readonly_runtime import (
    Operation, fixed_lxc_argv, rehearse_admin_inventory,
)

def guests():
    return [{"type":"lxc","vmid":"123","status":"running"},
            {"type":"qemu","vmid":"124","status":"running"},
            {"type":"lxc","vmid":"125","status":"stopped"}]

class AdminRouteTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
    def capture(self, argv, timeout, cap):
        self.calls.append(argv)
        self.assertEqual(argv[:4], ("/usr/sbin/pct", "exec", "123", "--"))
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 8)
        self.assertEqual(cap, 120000)
        responses = {
            "/bin/cat": 'ID=debian\nVERSION_ID="13"\nPRIVATE=secret\n',
            "/usr/bin/uname": "Linux 6.1.0 x86_64\n",
            "/usr/bin/dpkg-query": "example\t1.2-1\tamd64\tii \tbase (>= 1)\n",
            "/usr/bin/systemctl": "example.service enabled\n" if argv[5]=="list-unit-files" and argv[6]=="--type=service" else
                "example.service loaded active running private description\n" if argv[5]=="list-units" and argv[6]=="--type=service" else "",
        }
        return responses[argv[4]], "private-stderr", 0, False, False

    def test_fixed_mixed_inventory_rehearsal(self):
        r = rehearse_admin_inventory(guests(), guests, self.capture, secret=b"x"*32)
        self.assertEqual(len(self.calls), 7)
        self.assertEqual(r["private_rows"][0]["observations"]["packages"]["packages"][0]["name"], "example")
        self.assertFalse(r["safe"]["native_authenticated_guest_evidence"])
        self.assertFalse(r["safe"]["production_execution_enabled"])
        self.assertNotIn("private-stderr", str(r))
        self.assertNotIn("private description", str(r))
        self.assertNotIn("example", str(r["safe"]))
        self.assertNotIn("vmid", str(r["safe"]))
        self.assertEqual(sum(x["status"] == "partial" for x in r["private_rows"]), 1)

    def test_inventory_drift_prevents_execution(self):
        r = rehearse_admin_inventory(guests(), lambda: [], self.capture, secret=b"x"*32)
        self.assertEqual(self.calls, [])
        self.assertTrue(r["safe"]["inventory_drift_or_unverified"])

    def test_inventory_drift_discards_collected_data(self):
        seen = 0
        def discover():
            nonlocal seen
            seen += 1
            return guests() if seen == 1 else []
        r = rehearse_admin_inventory(guests(), discover, self.capture, secret=b"x"*32)
        self.assertEqual(r["private_rows"][0]["observations"], {})
        self.assertTrue(r["safe"]["inventory_drift_or_unverified"])

    def test_timeout_stops_no_retry(self):
        def failure(argv, timeout, cap):
            self.calls.append(argv)
            return "raw", "secret", None, False, True
        r = rehearse_admin_inventory(guests(), guests, failure, secret=b"x"*32)
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(r["safe"]["execution_uncertain"])
        self.assertNotIn("secret", str(r))

    def test_reject_arbitrary_operation_and_selector(self):
        target = plan_admin_routes(guests())[0]
        with self.assertRaises(ValueError):
            fixed_lxc_argv(target, "sh")
        with self.assertRaises(ValueError):
            fixed_lxc_argv({**target,"vmid":"123;sh"}, Operation.OS)
        with self.assertRaises(ValueError):
            fixed_lxc_argv(plan_admin_routes(guests())[1], Operation.OS)

    def test_empty_inventory_not_complete(self):
        r = rehearse_admin_inventory([], lambda: [], self.capture, secret=b"x"*32)
        self.assertEqual(r["safe"]["status"], "unknown")
        self.assertEqual(r["safe"]["calls"], 0)


class AdminAuthorityContractTests(unittest.TestCase):
    def plan(self):
        from pve_deepaudit.admin_readonly_runtime import build_admin_approval
        return build_admin_approval(guests(), commit="a"*40,
            control_manifest="b"*64, release_manifest="c"*64,
            prior_plan_sha256="d"*64, approval_id="e"*32,
            issued=1000, expires=1300)

    def test_approval_binds_exact_scope_and_time(self):
        from pve_deepaudit.admin_readonly_runtime import validate_admin_approval
        p = self.plan()
        kw = dict(commit="a"*40, control_manifest="b"*64, release_manifest="c"*64,
                  prior_plan_sha256="d"*64, now=1100)
        self.assertEqual(validate_admin_approval(p, guests(), **kw), p)
        for change in ({"max_calls":97}, {"approval_id":"f"*32,"automatic_retry":True},
                       {"routes":[]}, {"release_manifest":"f"*64}):
            with self.assertRaises(ValueError):
                validate_admin_approval({**p, **change}, guests(), **kw)
        with self.assertRaises(ValueError):
            validate_admin_approval(p, guests()[:-1], **kw)
        with self.assertRaises(ValueError):
            validate_admin_approval(p, guests(), **{**kw,"now":1300})

    def test_fixed_qga_operation_no_shell_or_unapproved_capability(self):
        from pve_deepaudit.admin_readonly_runtime import fixed_qga_argv, Operation
        q = plan_admin_routes(guests())[1]
        caps = frozenset({"guest-exec", "guest-exec-status"})
        self.assertEqual(fixed_qga_argv(q, Operation.KERNEL, caps),
                         ("/usr/sbin/qm","guest","exec","124","--synchronous","1","--timeout","8","--","/usr/bin/uname","-srm"))
        with self.assertRaises(ValueError):
            fixed_qga_argv(q, Operation.KERNEL, frozenset({"guest-exec"}))
        with self.assertRaises(ValueError):
            fixed_qga_argv(q, "sh", caps)
        with self.assertRaises(ValueError):
            fixed_qga_argv({**q,"vmid":"124;sh"}, Operation.KERNEL, caps)

    def test_qga_protocol_encoding_separation(self):
        import json, base64
        from pve_deepaudit.admin_readonly_projection import decode_qga_completion
        payload = base64.b64encode(b"Linux 6.1 x86_64\n").decode()
        raw = json.dumps({"exited":True,"exitcode":0,"out-truncated":False,
                          "out-data":payload})
        self.assertEqual(decode_qga_completion(raw, encoding="qga-base64")["output"],
                         "Linux 6.1 x86_64\n")
        self.assertEqual(decode_qga_completion(raw)["output"], payload)
        self.assertTrue(decode_qga_completion(raw.replace(payload,"%%%"), encoding="qga-base64")["execution_uncertain"])
        with self.assertRaises(ValueError):
            decode_qga_completion(raw, encoding="auto")


class AdminFixedApplianceTests(unittest.TestCase):
    def test_appliance_registry_has_no_mutation_or_arbitrary_selector(self):
        from pve_deepaudit.admin_readonly_runtime import ApplianceOperation, fixed_appliance_candidate
        ct,q,_ = plan_admin_routes(guests())
        caps=frozenset({"guest-exec","guest-exec-status"})
        self.assertEqual(fixed_appliance_candidate(q,ApplianceOperation.FREEBSD_PF,
            reviewed_platform="opnsense",capabilities=caps)[-3:],("/sbin/pfctl","-s","info"))
        self.assertEqual(fixed_appliance_candidate(ct,ApplianceOperation.PBS_VERIFY,
            reviewed_platform="pbs")[-5:],("/usr/sbin/proxmox-backup-manager","verify-job","list","--output-format","json"))
        for op in ApplianceOperation:
            with self.assertRaises(ValueError):
                fixed_appliance_candidate(q,op,reviewed_platform="unknown",capabilities=caps)
        with self.assertRaises(ValueError):
            fixed_appliance_candidate(q,"restore",reviewed_platform="pbs",capabilities=caps)
        with self.assertRaises(ValueError):
            fixed_appliance_candidate(ct,ApplianceOperation.HA_CORE,reviewed_platform="haos")

    def test_docker_guard_and_exact_gets(self):
        from pve_deepaudit.admin_readonly_runtime import fixed_docker_get_candidate
        self.assertEqual(fixed_docker_get_candidate("containers",daemon_active=True,activation_excluded=True),
                         ("GET","/containers/json?all=1"))
        for bad in ("exec","/containers/123/json","volumes/prune"):
            with self.assertRaises(ValueError):
                fixed_docker_get_candidate(bad,daemon_active=True,activation_excluded=True)
        with self.assertRaises(ValueError):
            fixed_docker_get_candidate("images",daemon_active=True,activation_excluded=False)


class AdminReportBindingTests(unittest.TestCase):
    def test_synthetic_private_report_and_safe_bundle_binding(self):
        import json, tempfile
        from pathlib import Path
        from datetime import datetime, timezone
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.command import SafeRunner
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.predeploy_integration import write_native_technical
        from pve_deepaudit.privacy_projection import project_portable_report
        from pve_deepaudit.reports import write_reports
        from pve_deepaudit.verify import verify_run
        from pve_deepaudit.ai_audit_tools import _bundle
        from test_predeploy_p0_5_6 import host_document
        with tempfile.TemporaryDirectory() as tmp:
            store=EvidenceStore(Path(tmp),native_run_id="native-"+"a"*32)
            host=host_document(store)
            host.update(tool_version="0.5.47",read_only_policy=True,
                        guest_probes_enabled=False,wake_disks_enabled=False)
            runner=SafeRunner(store)
            collector=Collector(runner)
            collector.guests=host["summary"]["guests"]
            r=rehearse_admin_inventory(collector.guests,lambda:collector.guests,
                lambda *args: ("", "", None, False, True),secret=runner._volume_join_key)
            host["coverage"]["guest-inventory"]=write_native_technical(
                collector,host,[],{}, {},now=datetime.now(timezone.utc),
                admin_rehearsal=r,admin_commit="b"*40,admin_approval_sha256="c"*64)
            manifest=store.manifest()
            report=project_portable_report(host,runner._volume_join_key,runner._privacy_values,trusted_manifest=manifest)
            write_reports(store.path,report,secret=runner._volume_join_key,trusted_manifest=manifest)
            verdict=verify_run(store.path,require_native=True)
            self.assertTrue(verdict["ok"],verdict)
            safe=_bundle(report,(store.path/"report.json").read_bytes(),verdict)
            row=next(x for x in safe["coverage"] if x["area"]=="admin-rehearsal")
            self.assertEqual(row["successful"],0)
            self.assertEqual(row["status"],"not-collected")
            self.assertNotIn("admin_approval_sha256",json.dumps(safe))
            private=store.path/"technical/guests/lxc-102.json"
            data=json.loads(private.read_bytes())
            data["admin_rehearsal"]["live_verified"]=True
            private.write_text(json.dumps(data))
            self.assertFalse(verify_run(store.path,require_native=True)["ok"])


class AdminFinalAuthorityTests(unittest.TestCase):
    def doc(self, **changes):
        from pve_deepaudit.admin_readonly_runtime import build_admin_approval
        return build_admin_approval(guests(),commit="a"*40,control_manifest="b"*64,
            release_manifest="c"*64,prior_plan_sha256="d"*64,approval_id="e"*32,
            issued=1000,expires=1300,old_commit="1"*40,
            bundle_approval_sha256="2"*64,**changes)

    def test_every_registry_family_is_bound(self):
        from pve_deepaudit.admin_readonly_runtime import admin_registry, validate_admin_approval
        from pve_deepaudit.policy_generation import digest
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        doc=self.doc()
        registry=admin_registry()
        self.assertEqual(doc["registry_sha256"],digest(registry))
        self.assertEqual(set(registry["appliance"]),{op.value for op in r.ApplianceOperation})
        self.assertEqual(set(registry["docker"]["paths"]),{"containers","images","networks","volumes"})
        kw=dict(commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
                prior_plan_sha256="d"*64,now=1100)
        for field in ("linux","appliance","docker","qga_prefix","pbs_local_relation_host","pbs_local_relation_scope"):
            altered={**registry,field:None}
            with patch.object(r,"admin_registry",return_value=altered):
                with self.assertRaises(ValueError):
                    validate_admin_approval(doc,guests(),**kw)

    def test_actual_dual_openssh_signature_and_tampering(self):
        import tempfile, pathlib, shutil, subprocess
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r, policy_generation as pg
        if shutil.which("ssh-keygen") is None:
            self.skipTest("OpenSSH executable unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            base=pathlib.Path(tmp)
            doc=self.doc()
            raw=pg.canonical(doc)
            (base/"approval.json").write_bytes(raw)
            anchors=[]
            for name in ("control","release"):
                key=base/(name+".key")
                subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
                pub=key.with_suffix(".key.pub").read_text().split()
                anchor=base/(name+".allowed")
                anchor.write_text("pve-deepaudit-release "+" ".join(pub[:2])+"\n")
                anchors.append(anchor)
                signature=subprocess.run(["ssh-keygen","-Y","sign","-f",str(key),
                    "-n",r.ADMIN_APPROVAL_NAMESPACE],input=raw,stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,check=True,timeout=15).stdout
                (base/(name+".sig")).write_bytes(signature)
            # Test real crypto; disposable unprivileged fixture substitutes only
            # protected filesystem ownership checks, never the signature command.
            with patch.object(pg,"root_dir"),patch.object(pg,"root_bytes",side_effect=lambda path,cap:path.read_bytes()),patch.object(r,"_read_review_signer",side_effect=lambda path:path.read_bytes()):
                self.assertEqual(r.verify_admin_review_signatures(doc,base,control_signers=anchors[0],release_signers=anchors[1]),pg.digest(doc))
                with self.assertRaises(ValueError):
                    r.verify_admin_review_signatures(doc,base,control_signers=anchors[0],release_signers=anchors[0])
                (base/"approval.json").write_bytes(pg.canonical({**doc,"max_calls":1}))
                with self.assertRaises(ValueError):
                    r.verify_admin_review_signatures(doc,base,control_signers=anchors[0],release_signers=anchors[1])
                (base/"approval.json").write_bytes(raw)
                (base/"release.sig").write_bytes((base/"control.sig").read_bytes())
                with self.assertRaises(ValueError):
                    r.verify_admin_review_signatures(doc,base,control_signers=anchors[0],release_signers=anchors[1])

    def test_existing_update_slot_consumed_once_even_with_new_signed_nonce(self):
        import tempfile, pathlib
        from unittest.mock import patch
        from contextlib import ExitStack
        from pve_deepaudit import release_management as rm, admin_readonly_runtime as r, policy_generation as pg
        with tempfile.TemporaryDirectory() as tmp:
            base=pathlib.Path(tmp)
            ledger=base/"native-sessions";ledger.mkdir(mode=0o700)
            audit=base/"audits";audit.mkdir(mode=0o700)
            doc=self.doc()
            record={"schema":"pve-deepaudit-native-update-attempt-v1","old_commit":"1"*40,
                    "new_commit":"a"*40,"plan_sha256":"d"*64,"bundle_approval_sha256":"2"*64}
            data={"approval.json":doc,"integration-update-"+"a"*40+".reserved":record,
                  "integration-update-"+"a"*40+".audit-consumed":record}
            with ExitStack() as s:
                for attr,value in (("NATIVE_SESSION_LEDGER",ledger),("NATIVE_AUDIT_ROOT",audit)):
                    s.enter_context(patch.object(rm,attr,value))
                for attr in ("_require_root","_verify_control_origin","_host_trust_anchor"):
                    s.enter_context(patch.object(rm,attr))
                s.enter_context(patch.object(rm,"_control_anchor",return_value=(rm.CONTROL_TRUST,"a"*40)))
                s.enter_context(patch.object(rm,"verify_bundle",return_value={"commit":"a"*40,"manifest_sha256":"b"*64}))
                s.enter_context(patch.object(pg,"root_dir"))
                s.enter_context(patch.object(pg,"root_json",side_effect=lambda path,cap:data[path.name]))
                verify=s.enter_context(patch.object(r,"verify_admin_review_signatures",side_effect=lambda doc,*a,**k:pg.digest(doc)))
                verified={"commit":"a"*40,"manifest_sha256":"c"*64}
                # Mismatched reservation fails before signature/ledger consumption.
                consumed="integration-update-"+"a"*40+".audit-consumed"
                data[consumed]={**record,"plan_sha256":"f"*64}
                with self.assertRaises(ValueError):
                    rm._claim_admin_update_approval("a"*40,verified,guests(),pg.digest(doc),now=1100,run_id="native-"+"a"*32)
                self.assertEqual(list(ledger.iterdir()),[])
                verify.assert_not_called()
                data[consumed]=record
                self.assertEqual(rm._claim_admin_update_approval("a"*40,verified,guests(),pg.digest(doc),now=1100,run_id="native-"+"a"*32),doc)
                self.assertEqual(len(list(ledger.iterdir())),1)
                import json
                marker=json.loads(next(ledger.iterdir()).read_bytes())
                self.assertEqual(marker["run_id"],"native-"+"a"*32)
                self.assertEqual(marker["approval_sha256"],pg.digest(doc))
                revised={**doc,"approval_id":"f"*32}
                data["approval.json"]=revised
                with self.assertRaises(ValueError):
                    rm._claim_admin_update_approval("a"*40,verified,guests(),pg.digest(revised),now=1100,run_id="native-"+"b"*32)
                self.assertEqual(len(list(ledger.iterdir())),1)

    def test_pve_selector_range(self):
        for vmid in ("99","1000000000","0100"):
            with self.assertRaises(ValueError):
                plan_admin_routes([{"type":"lxc","vmid":vmid,"status":"running"}])


class AdminAuthoritativeDispatchTests(unittest.TestCase):
    def test_authoritative_inventory_and_command_gate(self):
        from pve_deepaudit.admin_readonly_runtime import project_authoritative_inventory,_registered_admin_argv
        nodes=[{"node":"fixture","status":"online"}]
        rows=[{"node":"fixture","type":"lxc","vmid":123,"id":"lxc/123","status":"running"}]
        self.assertEqual(project_authoritative_inventory(nodes,rows,local_node="fixture")[0]["vmid"],"123")
        for bad in ([{**rows[0],"node":"other"}], rows+rows, [{**rows[0],"id":"qemu/123"}]):
            with self.assertRaises(ValueError):
                project_authoritative_inventory(nodes,bad,local_node="fixture")
        self.assertTrue(_registered_admin_argv(("/usr/sbin/pct","exec","123","--","/bin/cat","/etc/os-release")))
        self.assertFalse(_registered_admin_argv(("/usr/sbin/pct","exec","123","--","/bin/cat","/etc/shadow")))
        self.assertFalse(_registered_admin_argv(("/usr/sbin/pct","exec","123","--","/bin/sh","-c","true")))
        self.assertFalse(_registered_admin_argv(("/usr/bin/pvesh","set","/nodes/fixture/lxc/123/config","--output-format","json")))

    def test_claimed_linux_dispatch_and_target_drift(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        inventory=[{"type":"lxc","vmid":"123","status":"running"},
                   {"type":"qemu","vmid":"124","status":"stopped"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        count=0
        calls=[]
        def capture(argv,timeout,cap):
            nonlocal count
            calls.append(tuple(argv))
            self.assertTrue(r._registered_admin_argv(tuple(argv)))
            if argv[0]=="/usr/bin/pvesh":
                if argv[2].endswith("/config"):
                    raw=json.dumps({"digest":"a"*40})
                else:
                    count+=1
                    raw=json.dumps({"status":"running","pid":12,"uptime":100+count})
            else:
                self.assertEqual(argv[:4],["/usr/sbin/pct","exec","123","--"])
                raw=""
                if argv[4]=="/usr/bin/uname":raw="Linux 6.1 x86_64\n"
                elif argv[4]=="/bin/cat":raw='ID=debian\nVERSION_ID="13"\n'
                elif argv[4]=="/usr/bin/dpkg-query":raw="example\t1.2-1\tamd64\tii \tbase\n"
            return raw,"",0,False,False
        with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
            result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
        self.assertIs(type(result),r._AdminLiveObservation)
        self.assertEqual(result["rows"][0]["status"],"partial")
        self.assertEqual(result["rows"][0]["source"],"pve-admin-pct")
        self.assertEqual(result["rows"][0]["observations"]["packages"]["packages"][0]["name"],"example")
        self.assertFalse(result["rows"][1]["attempted"])
        self.assertFalse(result["native_authenticated_guest_evidence"])
        count=0
        def drift(argv,timeout,cap):
            raw,err,rc,truncated,timed=capture(argv,timeout,cap)
            if argv[0]=="/usr/bin/pvesh" and argv[2].endswith("status/current") and count>=2:
                raw=json.dumps({"status":"running","pid":13,"uptime":100})
            return raw,err,rc,truncated,timed
        with patch("pve_deepaudit.command.bounded_capture",side_effect=drift):
            result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
        self.assertEqual(result["rows"][0]["observations"],{})
        self.assertEqual(result["rows"][0]["status"],"unknown")

class AdminLiveReportAcceptanceTests(unittest.TestCase):
    def test_mixed_signed_and_admin_private_roundtrip_and_tamper(self):
        import json, tempfile
        from pathlib import Path
        from pve_deepaudit.evidence import EvidenceStore
        from pve_deepaudit.command import SafeRunner
        from pve_deepaudit.collect import Collector
        from pve_deepaudit.predeploy_integration import write_native_technical
        from pve_deepaudit.privacy_projection import project_portable_report
        from pve_deepaudit.reports import write_reports
        from pve_deepaudit.verify import verify_run
        from pve_deepaudit.ai_audit_tools import _bundle
        from pve_deepaudit.admin_readonly_runtime import _AdminLiveObservation, Operation, ApplianceOperation
        from pve_deepaudit.admin_readonly_projection import (project_pbs_local, project_system_python_packages,
            project_freebsd_packages,project_process_labels,project_pf_info,project_pbs_relation)
        from pve_deepaudit.guest_readonly_collector import project_systemd_services
        from pve_deepaudit.guest_readonly_collector import project_os_packages
        from test_predeploy_p0_5_6 import host_document, signed_payload, NOW, KEY_Q, NONCE_Q
        with tempfile.TemporaryDirectory() as tmp:
            run_id="native-"+"a"*32
            store=EvidenceStore(Path(tmp),native_run_id=run_id)
            host=host_document(store)
            host.update(tool_version="0.5.47",read_only_policy=True,
                        guest_probes_enabled=False,wake_disks_enabled=False)
            host["summary"]["guests"] += [{"type":kind,"vmid":vmid,"status":"running","inventory_source":host["summary"]["guests"][0]["inventory_source"]} for kind,vmid in (("qemu","105"),("qemu","106"),("lxc","107"))]
            runner=SafeRunner(store)
            collector=Collector(runner)
            collector.guests=host["summary"]["guests"]
            rows=[]
            for guest in collector.guests:
                row={"type":guest["type"],"vmid":guest["vmid"],"state":guest["status"],
                     "source":"none","status":"unknown","reason":"not-running-or-unverified",
                     "attempted":False,"operations":{},"observations":{},
                     "native_authenticated_guest_evidence":False,"independent_incarnation_verified":False}
                if guest["vmid"]=="102":
                    row.update(source="pve-admin-pct",status="partial",reason="bounded-linux-observation-only",
                        attempted=True,operations={op.value:"observed" for op in (Operation.DEB,Operation.SERVICE_FILES,Operation.SERVICE_UNITS,Operation.TIMER_FILES,Operation.TIMER_UNITS)},
                        observations={"packages":project_os_packages("deb","fixture-private-package\t1.2-1\tamd64\tii \tbase\nlibsecret-1-0:amd64\t1.2-1\tamd64\tii \tlibsecret-1-0:any\n","observed"),
                            "systemd":project_systemd_services({"service":(("systemd-ask-password-console.service static\nsystemd-ask-password-wall.service static\n","observed"),("systemd-ask-password-console.service loaded inactive dead\nsystemd-ask-password-wall.service loaded failed failed\n","observed")),
                                "timer":(("","observed"),("","observed"))})})
                elif guest["vmid"]=="105":
                    row.update(source="pve-admin-qga",status="partial",reason="bounded-opnsense-observation-only",
                        attempted=True,operations={op.value:"observed" for op in (Operation.KERNEL,ApplianceOperation.FREEBSD_PACKAGES,ApplianceOperation.FREEBSD_PROCESSES,ApplianceOperation.FREEBSD_PF)},
                        observations={"opnsense":{"kernel_release":"14.3-RELEASE","architecture":"amd64",
                            "packages":project_freebsd_packages("opnsense\t25.7\nexample\t1.0_2,1\n"),
                            "processes":project_process_labels("fixture-private-process\n",secret=b"x"*32),
                            "pf":project_pf_info("Status: Enabled\n  current entries 12\n")}})
                elif guest["vmid"]=="106":
                    row.update(source="pve-admin-qga",status="partial",reason="haos-cli-activation-unverified",
                        attempted=True,operations={"qga-osinfo":"observed"},
                        observations={"platform":{"status":"observed","distribution_id":"haos","distribution_version":"18.2","kernel_release":"6.12.1","architecture":"x86_64"}})
                elif guest["vmid"]=="107":
                    packages=project_os_packages("deb","proxmox-backup-server\t4.0.20-1\tamd64\tii \tbase\npython3\t3.13.5-1\tamd64\tii \tbase\n","observed")
                    systemd=project_systemd_services({"service":(("", "observed"),("proxmox-backup.service loaded active running\nproxmox-backup-proxy.service loaded active running\n","observed")),
                        "timer":(("", "observed"),("", "observed"))})
                    pbs=project_pbs_local("4.0.20-1","Installed: 4.0.20-1\nCandidate: 4.2.15-1",
                        "proxmox-backup-server 4.2.15-1 running version: 4.0.20",
                        [{"name":"fixture-private-store"}],[],[],[],[],[],secret=b"x"*32)
                    from pve_deepaudit.admin_readonly_runtime import PBS_RELATION_OPERATIONS
                    relation_kw=AdminPBSRelationAcceptanceTests().inputs()
                    relation_kw["storage_before"]=[{**relation_kw["storage_before"][0],"datastore":"fixture-private-store"}]
                    relation_kw["storage_after"]=relation_kw["storage_before"]
                    relation_kw["datastores"]=[{**relation_kw["datastores"][0],"name":"fixture-private-store"}]
                    relation_kw["datastores_after"]=relation_kw["datastores"]
                    pbs["local_relation"]=project_pbs_relation(**relation_kw)
                    self.assertEqual(pbs["local_relation"]["status"],"LOCAL_RELATION_CORROBORATED")
                    row.update(source="pve-admin-pct",status="partial",reason="bounded-linux-observation-only",attempted=True,
                        operations={op.value:"observed" for op in (Operation.DEB,Operation.SERVICE_FILES,Operation.SERVICE_UNITS,Operation.TIMER_FILES,Operation.TIMER_UNITS,*[a for a in ApplianceOperation if a.value.startswith("pbs-")])},
                        observations={"packages":packages,"systemd":systemd,"python_system":project_system_python_packages(packages),"pbs_local":pbs})
                    row["operations"].update({key:"observed" for key in PBS_RELATION_OPERATIONS})
                rows.append(row)
            obs=_AdminLiveObservation({"schema":"pve-deepaudit-admin-observation-v1","commit":"b"*40,
                "run_id":run_id,"approval_sha256":"c"*64,"observed_at":NOW.isoformat(),"rows":rows,
                "calls":20,"inventory_stable":True,"execution_uncertain":False,"collection_stopped":False,
                "native_authenticated_guest_evidence":False,"remote_pbs_tls_acl_verified":False,"restore_verified":False})
            host["coverage"]["guest-inventory"]=write_native_technical(
                collector,host,[signed_payload("qemu","101")],{("qemu","101"):KEY_Q},
                {("qemu","101"):NONCE_Q},now=NOW,admin_observation=obs)
            manifest=store.manifest()
            report=project_portable_report(host,runner._volume_join_key,runner._privacy_values,trusted_manifest=manifest)
            write_reports(store.path,report,secret=runner._volume_join_key,trusted_manifest=manifest)
            verdict=verify_run(store.path,require_native=True)
            self.assertTrue(verdict["ok"],verdict)
            safe=_bundle(report,(store.path/"report.json").read_bytes(),verdict)
            row=next(x for x in safe["coverage"] if x["area"]=="admin-observation")
            self.assertEqual((row["status"],row["successful"]),("partial",4))
            for token in ("fixture-private-package","fixture-private-process","fixture-private-store","libsecret-1-0:amd64","systemd-ask-password-console.service","systemd-ask-password-wall.service"):
                self.assertNotIn(token,json.dumps(safe))
            system=json.loads((store.path/"technical/system.json").read_bytes())
            self.assertFalse(system["admin_observation"]["native_authenticated_guest_evidence"])
            pbs_file=store.path/"technical/guests/lxc-107.json"
            original_pbs=pbs_file.read_bytes()
            pbs_doc=json.loads(original_pbs)
            relation=pbs_doc["admin_observation"]["observations"]["pbs_local"]["local_relation"]
            self.assertEqual(relation["status"],"LOCAL_RELATION_CORROBORATED")
            self.assertNotIn(relation["links"][0]["storage_ref"],json.dumps(safe))
            relation["links"][0]["storage_ref"]="f"*32
            pbs_file.write_text(json.dumps(pbs_doc))
            self.assertFalse(verify_run(store.path,require_native=True)["ok"])
            pbs_file.write_bytes(original_pbs)
            self.assertTrue(verify_run(store.path,require_native=True)["ok"])
            receipt=system["admin_observation"]["rows"]["lxc:102"]
            self.assertEqual(len(receipt["evidence_ids"]),1)
            self.assertTrue(set(receipt["evidence_ids"]).isdisjoint(receipt["inventory_evidence_ids"]))
            evidence=store.path/"evidence"/(receipt["evidence_ids"][0]+".json")
            original=evidence.read_bytes()
            evidence_doc=json.loads(original)
            self.assertEqual(evidence_doc["category"],"admin-observation")
            for token in ("fixture-private-package","libsecret-1-0:amd64","systemd-ask-password-console.service","systemd-ask-password-wall.service"):
                self.assertNotIn(token,json.dumps(evidence_doc))
            evidence_doc["stdout"]="{}"
            evidence.write_text(json.dumps(evidence_doc))
            self.assertFalse(verify_run(store.path,require_native=True)["ok"])
            evidence.write_bytes(original)
            self.assertTrue(verify_run(store.path,require_native=True)["ok"])
            private=store.path/"technical/guests/lxc-102.json"
            data=json.loads(private.read_bytes())
            self.assertEqual(data["admin_observation"]["observations"]["packages"]["packages"][0]["name"],"fixture-private-package")
            self.assertEqual(data["admin_observation"]["observations"]["packages"]["packages"][1]["name"],"libsecret-1-0:amd64")
            self.assertEqual(data["admin_observation"]["observations"]["systemd"]["failed"],["systemd-ask-password-wall.service"])
            data["admin_observation"]["status"]="unknown"
            private.write_text(json.dumps(data))
            self.assertFalse(verify_run(store.path,require_native=True)["ok"])


class AdminOperatorPlanAcceptanceTests(unittest.TestCase):
    def test_explicit_admin_mode_bound_to_plan_and_no_legacy_fallback(self):
        import sys
        from pathlib import Path
        from unittest.mock import patch
        from types import SimpleNamespace
        import tempfile
        root=Path(__file__).resolve().parents[1]
        with patch.object(sys,"path",[str(root/"ops/native"),*sys.path]):
            import native_enrollment as en
        ob={"reviewed_commit":"a"*40,"installed":{"commit":"b"*40},
            "guests":[{"type":"lxc","vmid":"123","state":"running"}],
            "preflight":{"checks":{"pbs_storage_count":0}},
            "guest_transport":{"status":"MISSING"},"pbs":{"status":"MISSING"}}
        with patch.object(en,"validate_observation",return_value=set()):
            old=en.make_plan(ob,allow_limited=True)
            baseline={"run_id":"native-"+"c"*32,"report_sha256":"d"*64,"register_sha256":"e"*64}
            new=en.make_plan(ob,allow_limited=True,admin_mode=True,admin_baseline=baseline)
            self.assertEqual(new["admin_baseline"],baseline)
            with self.assertRaises(ValueError):
                en.make_plan(ob,allow_limited=True,admin_mode=True)
            with self.assertRaises(ValueError):
                en.make_plan(ob,allow_limited=True,admin_baseline=baseline)
            other=en.make_plan(ob,allow_limited=True,admin_mode=True,admin_baseline={**baseline,"register_sha256":"f"*64})
            self.assertNotEqual(en.plan_digest(new),en.plan_digest(other))
            self.assertNotIn("admin_mode",old)
            self.assertEqual(new["admin_mode"],"fixed-admin-v1")
            self.assertNotEqual(en.plan_digest(old),en.plan_digest(new))
            self.assertEqual(en._admin_plan_inventory(new),[{"type":"lxc","vmid":"123","status":"running"}])
            for altered in ({**new,"admin_mode":False},{**new,"admin_mode":"other"}):
                with self.assertRaises(ValueError):
                    en.plan_digest(altered)
            with tempfile.TemporaryDirectory() as tmp:
                folder=Path(tmp)
                args=SimpleNamespace(bundles=folder,admin_approval_sha256=None)
                self.assertIsNone(en.stage_admin_approval(None,args,old,None,folder,stage=True))
                with self.assertRaises(ValueError):
                    en.stage_admin_approval(None,args,new,None,folder,stage=True)
                args.admin_approval_sha256="c"*64
                with self.assertRaises(ValueError):
                    en.stage_admin_approval(None,args,old,None,folder,stage=True)
                (folder/"admin-approval").mkdir()
                args.admin_approval_sha256=None
                with self.assertRaises(ValueError):
                    en.stage_admin_approval(None,args,old,None,folder,stage=True)


class AdminQgaFailureAcceptanceTests(unittest.TestCase):
    def test_qga_incomplete_execution_stops_no_retry(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        inventory=[{"type":"qemu","vmid":"124","status":"running"},
                   {"type":"qemu","vmid":"125","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        for failure in ('{"pid":123}', '{"exited":1,"exitcode":0,"out-truncated":1,"out-data":"private"}',
                        '{"exited":1,"exited":0,"exitcode":0,"out-truncated":0,"out-data":"private"}'):
            commands=[]
            def capture(argv,timeout,cap):
                commands.append(tuple(argv))
                if argv[0]=="/usr/bin/pvesh":
                    raw=json.dumps({"digest":"a"*40} if argv[2].endswith("/config") else
                                   {"status":"running","pid":12,"uptime":100})
                elif argv[2]=="cmd":
                    raw=json.dumps({"supported_commands":[{"name":"guest-exec","enabled":True},
                                              {"name":"guest-exec-status","enabled":True}]})
                else:
                    raw=failure
                return raw,"",0,False,False
            with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
                observed=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
            self.assertTrue(observed["execution_uncertain"])
            self.assertEqual(sum(x[:3]==("/usr/sbin/qm","guest","exec") for x in commands),1)
            self.assertTrue(all(row["status"]=="unknown" for row in observed["rows"]))
            self.assertFalse(observed["rows"][1]["attempted"])
            self.assertNotIn("private",json.dumps(observed))


class AdminBudgetSettlementTests(unittest.TestCase):
    def test_reserved_final_reads_never_reopen_guest_execution(self):
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        budget=r._AdminBudget()
        budget.calls=r.MAX_CALLS-2
        guest=r.fixed_lxc_argv(plan_admin_routes(guests())[0],Operation.KERNEL)
        with patch("pve_deepaudit.command.bounded_capture",return_value=("[]","",0,False,False)) as capture:
            self.assertEqual(budget.capture(guest,guest=True),(None,"unavailable"))
            capture.assert_not_called()
            budget.finalizing=True
            with self.assertRaises(ValueError):
                budget.capture(guest,guest=True)
            self.assertEqual(budget.capture(r._NODES),("[]","observed"))
            self.assertEqual(budget.capture(r._RESOURCES),("[]","observed"))
            self.assertEqual(budget.calls,r.MAX_CALLS)
            self.assertEqual(budget.capture(r._RESOURCES),(None,"unavailable"))
            self.assertEqual(capture.call_count,2)
            self.assertTrue(budget.stopped)

    def test_uncertain_package_command_does_not_throw_or_publish_partial_guest(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        inventory=[{"type":"qemu","vmid":"124","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        def capture(argv,timeout,cap):
            if argv[0]=="/usr/bin/pvesh":
                raw=json.dumps({"digest":"a"*40} if argv[2].endswith("/config") else
                               {"status":"running","pid":12,"uptime":100})
            elif argv[2]=="cmd":
                raw=json.dumps({"supported_commands":[{"name":"guest-exec","enabled":True},
                                          {"name":"guest-exec-status","enabled":True}]})
            elif argv[9]=="/usr/bin/dpkg-query":
                raw='{"pid":123}'
            else:
                output="Linux 6.1 x86_64" if argv[9]=="/usr/bin/uname" else 'ID=debian\nVERSION_ID=13'
                raw=json.dumps({"exited":1,"exitcode":0,"out-truncated":0,"out-data":output})
            return raw,"",0,False,False
        with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
            result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
        self.assertTrue(result["execution_uncertain"])
        self.assertEqual(result["rows"][0]["status"],"unknown")
        self.assertEqual(result["rows"][0]["observations"],{})


class AdminOPNsenseAcceptanceTests(unittest.TestCase):
    def test_opnsense_package_identity_gates_read_only_commands(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        from pve_deepaudit.technical_reports import _admin_linux_detail
        inventory=[{"type":"qemu","vmid":"124","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        for is_opnsense in (True,False):
            commands=[]
            def capture(argv,timeout,cap):
                self.assertTrue(r._registered_admin_argv(tuple(argv)))
                if argv[0]=="/usr/bin/pvesh":
                    raw=json.dumps({"digest":"a"*40} if argv[2].endswith("/config") else
                                   {"status":"running","pid":12,"uptime":100})
                elif argv[2]=="cmd":
                    raw=json.dumps({"supported_commands":[{"name":"guest-exec","enabled":True},
                                              {"name":"guest-exec-status","enabled":True}]})
                else:
                    command=tuple(argv[9:])
                    commands.append(command)
                    outputs={("/usr/bin/uname","-srm"):"FreeBSD 14.3-RELEASE-p4 amd64",
                        ("/usr/local/sbin/pkg-static","query","-a","%n\t%v"):
                        ("opnsense\t25.7.7_4\n" if is_opnsense else "pkg\t2.0\n")+"example\t1.0_2,1\n",
                        ("/bin/ps","-ax","-o","comm="):"process-private\ninvalid label with space\n",
                        ("/sbin/pfctl","-s","info"):"Status: Enabled\n  current entries 12\n",
                        ("/usr/bin/sockstat","-46ln","-P","tcp,udp"):"USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n0 sshd 12 3 tcp4 *:22 *:*\n"}
                    raw=json.dumps({"exited":1,"exitcode":0,"out-truncated":0,"out-data":outputs[command]})
                return raw,"",0,False,False
            with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
                result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
            row=result["rows"][0]
            self.assertEqual(len(commands),5 if is_opnsense else 2)
            if is_opnsense:
                obs=row["observations"]
                self.assertEqual(_admin_linux_detail(obs),obs)
                self.assertEqual(obs["opnsense"]["packages"]["epoch_grammar_recovered"],1)
                self.assertEqual(obs["opnsense"]["pf"]["state_entries"],12)
                self.assertEqual(obs["opnsense"]["listeners"]["items_observed"],1)
                self.assertNotIn("process-private",json.dumps(obs))
                self.assertEqual(row["status"],"partial")
                obs["opnsense"]["processes"]["labels"][0]="raw-secret"
                with self.assertRaises(ValueError):
                    _admin_linux_detail(obs)
            else:
                self.assertEqual(row["observations"],{})
                self.assertEqual(row["status"],"unknown")


class AdminRemainingRouteAcceptanceTests(unittest.TestCase):
    def test_pbs_version_sources_and_local_scope(self):
        from pve_deepaudit.admin_readonly_projection import project_pbs_local
        result=project_pbs_local(
            "4.0.20-1\n","Installed: 4.0.20-1\nCandidate: 4.2.15-1\n",
            "proxmox-backup-server 4.2.15-1 running version: 4.0.20\n",
            [{"name":"fixture-store","path":"/private/path"}],
            [{"id":"job","store":"fixture-store","schedule":"daily"}],
            [{"id":"prune","store":"fixture-store","schedule":"daily","keep-last":2}],
            [{"store":"fixture-store"}], [{"id":"sync","store":"fixture-store"}],
            [{"worker-type":"verificationjob","status":"OK","upid":"PRIVATE"}],secret=b"x"*32)
        self.assertEqual(result["versions"]["installed"],"4.0.20-1")
        self.assertEqual(result["versions"]["candidate"],"4.2.15-1")
        self.assertEqual(result["versions"]["cli_running_reported"],"4.0.20")
        self.assertFalse(result["versions"]["cli_package_matches_installed"])
        self.assertEqual(result["datastores"]["visible_count"],1)
        self.assertEqual(result["jobs"]["verify"]["linked_visible_count"],1)
        self.assertFalse(result["configured_pve_storage_link_verified"])
        self.assertFalse(result["remote_tls_acl_verified"])
        self.assertFalse(result["restore_verified"])
        self.assertNotIn("fixture-store",str(result))
        self.assertNotIn("/private/path",str(result))
        self.assertNotIn("PRIVATE",str(result))

    def test_local_pbs_only_after_installed_package_and_active_services(self):
        from pve_deepaudit.admin_readonly_runtime import _pbs_local_eligible
        packages={"manager":"deb","status":"observed","packages":[{"name":"proxmox-backup-server","version":"4.0.20-1"}]}
        services={"runtime_status":"observed","runtime":[
            {"unit":"proxmox-backup.service","load":"loaded","active":"active","sub":"running"},
            {"unit":"proxmox-backup-proxy.service","load":"loaded","active":"active","sub":"running"}]}
        self.assertTrue(_pbs_local_eligible("lxc",packages,services))
        self.assertFalse(_pbs_local_eligible("qemu",packages,services))
        self.assertFalse(_pbs_local_eligible("lxc",{"manager":"deb","packages":[]},services))
        self.assertFalse(_pbs_local_eligible("lxc",packages,{**services,"runtime":services["runtime"][:1]}))
        self.assertFalse(_pbs_local_eligible("lxc",packages,{**services,"runtime":services["runtime"]+[services["runtime"][0]]}))

    def test_crosscheck_never_closes_by_reused_run_local_reference(self):
        from pve_deepaudit.admin_readonly_projection import compare_finding_instances
        baseline=[{"instance":"F00","rule":"SAME_RULE","evidence_ids":["0001"]},
                  {"instance":"F01","rule":"SAME_RULE","evidence_ids":["0001"]}]
        old={"findings":[{"rule_id":"SAME_RULE","severity":"warning","evidence_ids":["0001"]}]*2}
        new={"findings":[{"rule_id":"SAME_RULE","severity":"warning","evidence_ids":["0001"]}]}
        result=compare_finding_instances(baseline,old,new)
        self.assertEqual([r["instance"] for r in result["instances"]],["F00","F01"])
        self.assertTrue(all(r["verdict"]=="UNKNOWN_RETAINED" for r in result["instances"]))
        self.assertEqual(len(result["shared_evidence_groups"]),1)
        self.assertFalse(result["cross_run_identity_verified"])
        self.assertTrue(result["final_crosscheck_completed"])
        with self.assertRaises(ValueError):
            compare_finding_instances(baseline[:1],old,new)
        with self.assertRaises(ValueError):
            compare_finding_instances(baseline,new,old)
        with self.assertRaises(ValueError):
            compare_finding_instances([{"instance":"F00","rule":"OTHER_RULE","evidence_ids":["0001"]}],old,new)


    def test_pbs_final_installed_version_must_match_or_discard(self):
        from pve_deepaudit import admin_readonly_runtime as r
        for final,state,accepted in (("4.0.20-1\n","observed",True),
                                      ("4.1.0-1\n","observed",False),
                                      (None,"unavailable",False)):
            calls=[]
            def appliance(op,platform):
                self.assertEqual(platform,"pbs")
                calls.append(op)
                if op==r.ApplianceOperation.PBS_INSTALLED:
                    return "4.0.20-1\n","observed"
                if op==r.ApplianceOperation.PBS_INSTALLED_FINAL:
                    return final,state
                return "[]","observed"
            with self.subTest(final=final,state=state):
                result=r._collect_local_pbs(appliance,b"x"*32,"4.0.20-1")
                self.assertEqual(result is not None,accepted)
                self.assertEqual(calls[-1],r.ApplianceOperation.PBS_INSTALLED_FINAL)
                self.assertEqual(len(calls),10)

    def test_actual_fixed_pbs_dispatch_and_projection_with_version_drift(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        from pve_deepaudit.technical_reports import _admin_linux_detail
        inventory=[{"type":"lxc","vmid":"123","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        for active,drift in ((True,False),(True,True),(False,False)):
            calls=[]
            def capture(argv,timeout,cap):
                cmd=tuple(argv)
                self.assertTrue(r._registered_admin_argv(cmd))
                if argv[0]=="/usr/bin/pvesh":
                    raw=json.dumps({"digest":"a"*40} if argv[2].endswith("/config") else
                                   {"status":"running","pid":12,"uptime":100})
                else:
                    cmd=tuple(argv[4:]);calls.append(cmd)
                    if cmd==r._FIXED[r.Operation.KERNEL]:raw="Linux 6.1 x86_64"
                    elif cmd==r._FIXED[r.Operation.OS]:raw="ID=debian\nVERSION_ID=13"
                    elif cmd==r._FIXED[r.Operation.DEB]:raw="proxmox-backup-server\t4.0.20-1\tamd64\tii \tbase\npython3\t3.13.5-1\tamd64\tii \tbase\n"
                    elif cmd==r._FIXED[r.Operation.SERVICE_UNITS]:
                        raw="proxmox-backup.service loaded active running\n"+("proxmox-backup-proxy.service loaded active running\n" if active else "")
                    elif cmd in r._FIXED.values():raw=""
                    elif cmd==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_INSTALLED][1]:raw="4.1.0-1\n" if drift else "4.0.20-1\n"
                    elif cmd==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_CANDIDATE][1]:raw="Installed: 4.0.20-1\nCandidate: 4.2.15-1\n"
                    elif cmd==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_VERSIONS][1]:raw="proxmox-backup-server 4.2.15-1 running version: 4.0.20"
                    else:raw="[]"
                return raw,"",0,False,False
            with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
                result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
            obs=result["rows"][0]["observations"]
            self.assertEqual(_admin_linux_detail(obs),obs)
            self.assertEqual(obs["python_system"]["packages"][0]["name"],"python3")
            self.assertFalse(obs["python_system"]["runtime_version_verified"])
            self.assertEqual("pbs_local" in obs,active and not drift)
            count=sum(cmd in [v[1] for v in r._APPLIANCE_FIXED.values() if v[0]=="pbs"] for cmd in calls)
            self.assertEqual(count,10 if active and not drift else 1 if active else 0)
            if "pbs_local" in obs:
                obs["pbs_local"]["remote_tls_acl_verified"]=True
                with self.assertRaises(ValueError):
                    _admin_linux_detail(obs)

    def test_haos_os_projection_does_not_launch_docker_wrapped_cli(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        inventory=[{"type":"qemu","vmid":"124","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        calls=[]
        def capture(argv,timeout,cap):
            if argv[0]=="/usr/bin/pvesh":
                raw=json.dumps({"digest":"a"*40} if argv[2].endswith("/config") else
                               {"status":"running","pid":12,"uptime":100})
            elif argv[2]=="cmd":
                raw=json.dumps({"supported_commands":[{"name":"guest-exec","enabled":True},
                                          {"name":"guest-exec-status","enabled":True}]})
            else:
                cmd=tuple(argv[9:]);calls.append(cmd)
                output={r._FIXED[r.Operation.KERNEL]:"Linux 6.12.1-haos x86_64",
                        r._FIXED[r.Operation.OS]:"ID=haos\nVERSION_ID=18.2\nPRIVATE=secret"}[cmd]
                raw=json.dumps({"exited":1,"exitcode":0,"out-truncated":0,"out-data":output})
            return raw,"",0,False,False
        with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
            result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
        self.assertEqual(calls,[r._FIXED[r.Operation.KERNEL],r._FIXED[r.Operation.OS]])
        self.assertEqual(result["rows"][0]["reason"],"haos-cli-activation-unverified")
        self.assertEqual(result["rows"][0]["observations"]["platform"]["distribution_id"],"haos")
        self.assertNotIn("PRIVATE",json.dumps(result))


class AdminSinglePacketOfflineTests(unittest.TestCase):
    def test_pinned_crosscheck_no_retry_or_private_export(self):
        import sys,tempfile,json
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        from pve_deepaudit import policy_generation as pg
        root=Path(__file__).resolve().parents[1]
        with patch.object(sys,"path",[str(root/"ops/native"),*sys.path]):
            import native_enrollment as en
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            base="native-"+"a"*32
            new="native-"+"b"*32
            registry=[{"instance":"F00","rule":"FIXTURE_RULE","evidence_ids":["0001"]}]
            path=folder/"register.json"
            path.write_bytes(pg.canonical(registry))
            old={"findings":[{"rule_id":"FIXTURE_RULE","severity":"unknown","evidence_ids":["0001"]}]}
            report={"findings":[]}
            args=SimpleNamespace(commit="c"*40,baseline_run_id=base,baseline_report_sha256="d"*64,
                baseline_register=path,baseline_register_sha256=en.kit.sha(path.read_bytes()))
            rm=SimpleNamespace(native_audit_root=lambda:folder)
            plan={"admin_mode":"fixed-admin-v1","admin_baseline":{"run_id":base,"report_sha256":args.baseline_report_sha256,"register_sha256":args.baseline_register_sha256}}
            with patch.object(pg,"root_dir"),patch.object(pg,"root_bytes",side_effect=lambda p,cap:p.read_bytes()), \
                 patch.object(en,"checked_comparison_report",side_effect=lambda root,run,sha:old if run==base else report):
                prepared=en.prepare_admin_crosscheck(rm,args,plan)
                args.baseline_run_id="native-"+"f"*32
                with self.assertRaises(ValueError):
                    en.prepare_admin_crosscheck(rm,args,plan)
                args.baseline_run_id=base
                result={"_private_run_id":new,"_private_report_sha256":"e"*64}
                safe=en.finalize_admin_crosscheck(rm,args,prepared,result,folder)
                self.assertEqual(safe["unknown_retained"],1)
                self.assertNotIn("FIXTURE_RULE",json.dumps(safe))
                self.assertNotIn("F00",json.dumps(safe))
                self.assertEqual(result,{})
                with self.assertRaises(OSError):
                    en.finalize_admin_crosscheck(rm,args,prepared,
                        {"_private_run_id":new,"_private_report_sha256":"e"*64},folder)
                args.baseline_register_sha256="f"*64
                with self.assertRaises(ValueError):
                    en.prepare_admin_crosscheck(rm,args,plan)


    def test_haos_agent_osinfo_only_fixed_systemd_exec(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        inventory=[{"type":"qemu","vmid":"124","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        calls=[]
        def capture(argv,timeout,cap):
            self.assertTrue(r._registered_admin_argv(tuple(argv)))
            if argv[0]=="/usr/bin/pvesh":
                raw=json.dumps({"digest":"a"*40} if argv[2].endswith("/config") else
                               {"status":"running","pid":12,"uptime":100})
            elif argv[2]=="cmd":
                calls.append(argv[4])
                raw=json.dumps({"supported_commands":[{"name":n,"enabled":True} for n in
                    ("guest-exec","guest-exec-status","guest-get-osinfo")]} if argv[4]=="info" else
                    {"id":"haos","version-id":"18.2","kernel-release":"6.12.1-haos","machine":"x86_64","pretty-name":"PRIVATE"})
            else:
                calls.append(tuple(argv[9:]))
                self.assertEqual(calls[-1], r._FIXED[r.Operation.SERVICE_UNITS])
                raw=json.dumps({"exited":1,"exitcode":0,"out-truncated":0,
                    "out-data":"haos-supervisor.service loaded active running\n"})
            return raw,"",0,False,False
        with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
            result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
        self.assertEqual(calls,["info","get-osinfo",r._FIXED[r.Operation.SERVICE_UNITS]])
        self.assertEqual(result["rows"][0]["operations"],{"qga-osinfo":"observed","linux-service-units":"observed"})
        self.assertEqual(result["rows"][0]["observations"]["haos_runtime"]["status"],"partial")
        self.assertEqual(result["rows"][0]["reason"],"haos-cli-activation-unverified")
        self.assertNotIn("PRIVATE",json.dumps(result))


class AdminSignedPacketFixtureTests(unittest.TestCase):
    def test_actual_dual_signature_preparation_staging_and_one_use(self):
        import json,sys,tempfile,subprocess,shutil
        from pathlib import Path
        from types import SimpleNamespace
        from unittest.mock import patch
        from contextlib import ExitStack
        from pve_deepaudit import release_management as rm,admin_readonly_runtime as r,policy_generation as pg
        if not shutil.which("ssh-keygen"):
            self.skipTest("OpenSSH fixture unavailable")
        root=Path(__file__).resolve().parents[1]
        with patch.object(sys,"path",[str(root/"ops/native"),*sys.path]):
            import native_enrollment as en
        ob={"reviewed_commit":"a"*40,"installed":{"commit":"b"*40},
            "guests":[{"type":"lxc","vmid":"123","state":"running"}],
            "preflight":{"checks":{"pbs_storage_count":0}},
            "guest_transport":{"status":"MISSING"},"pbs":{"status":"MISSING"}}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as s:
            folder=Path(tmp)
            s.enter_context(patch.object(en,"validate_observation",return_value=set()))
            plan=en.make_plan(ob,allow_limited=True,admin_mode=True,admin_baseline={"run_id":"native-"+"e"*32,"report_sha256":"f"*64,"register_sha256":"1"*64})
            bundles=folder/"bundles";bundles.mkdir(mode=0o700)
            keys={}
            for name in ("control","release"):
                key=folder/name
                subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True,capture_output=True,timeout=15)
                keys[name]=key
                pub=key.with_suffix(".pub").read_text().split()
                (bundles/(name+"-allowed-signers")).write_text("pve-deepaudit-release "+" ".join(pub[:2])+"\n")
            bundle={"control_manifest_sha256":"c"*64,"release_manifest_sha256":"d"*64}
            (bundles/"approval.json").write_bytes(pg.canonical(bundle))
            bd=en.kit.sha((bundles/"approval.json").read_bytes())
            args=SimpleNamespace(output=bundles,bundles=bundles,commit="a"*40,
                 control_key=keys["control"],release_key=keys["release"],bundle_approval_sha256=bd)
            args.admin_approval_sha256=en.prepare_admin_approval(rm,args,plan,bd)
            s.enter_context(patch.object(rm,"CONTROL_TRUST",bundles/"control-allowed-signers"))
            s.enter_context(patch.object(rm,"TRUST",bundles/"release-allowed-signers"))
            s.enter_context(patch.object(pg,"root_dir"))
            s.enter_context(patch.object(pg,"root_bytes",side_effect=lambda p,cap:p.read_bytes()))
            s.enter_context(patch.object(pg,"root_json",side_effect=lambda p,cap:json.loads(p.read_bytes())))
            s.enter_context(patch.object(r,"_read_review_signer",side_effect=lambda p:p.read_bytes()))
            s.enter_context(patch.object(r,"read_admin_inventory",return_value=(en._admin_plan_inventory(plan),"fixture")))
            s.enter_context(patch.object(en.op,"protected_dir",side_effect=lambda rm,p,mode:p.mkdir(mode=mode,exist_ok=True)))
            digest=args.admin_approval_sha256
            self.assertEqual(en.stage_admin_approval(rm,args,plan,bundle,folder,stage=True),digest)
            self.assertEqual(en.stage_admin_approval(rm,args,plan,bundle,folder,stage=False),digest)
            with self.assertRaises(ValueError):
                en.stage_admin_approval(rm,args,plan,bundle,folder,stage=True)
            sig=bundles/"admin-approval"/"control.sig"
            original=sig.read_bytes()
            sig.write_bytes((bundles/"admin-approval"/"release.sig").read_bytes())
            with self.assertRaises((ValueError,RuntimeError,subprocess.SubprocessError)):
                en.stage_admin_approval(rm,args,plan,bundle,folder,stage=False)
            sig.write_bytes(original)
            confirm="UPDATE_AND_AUDIT:"+"b"*40+":"+"a"*40+":"+en.plan_digest(plan)
            en.reserve_attempt(folder,plan,bd,confirm)
            en.consume_audit(folder,plan,bd)
            with self.assertRaises(OSError):
                en.consume_audit(folder,plan,bd)


class AdminFinalBoundaryTests(unittest.TestCase):
    def test_haos_metadata_only_capability_does_not_require_exec(self):
        import json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        inventory=[{"type":"qemu","vmid":"124","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        for os_id in ("haos","debian"):
            calls=[]
            def capture(argv,timeout,cap):
                if argv[0]=="/usr/bin/pvesh":
                    raw=json.dumps({"digest":"a"*40} if argv[2].endswith("/config") else
                                   {"status":"running","pid":12,"uptime":100})
                elif argv[2]=="cmd":
                    calls.append(argv[4])
                    raw=json.dumps({"supported_commands":[{"name":"guest-get-osinfo","enabled":True},
                      {"name":"guest-exec","enabled":False},{"name":"guest-exec-status","enabled":False}]}
                      if argv[4]=="info" else {"id":os_id,"version-id":"18.2","kernel-release":"6.12.1","machine":"x86_64"})
                else:
                    self.fail("A metadata-only agent must never execute a guest command")
                return raw,"",0,False,False
            with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
                result=r._collect_claimed_linux(doc,inventory,secret=b"x"*32,read_inventory=lambda _: (inventory,"fixture"))
            row=result["rows"][0]
            self.assertEqual(calls,["info","get-osinfo"])
            self.assertEqual(row["operations"],{"qga-osinfo":"observed"})
            if os_id=="haos":
                self.assertEqual(row["observations"]["platform"]["distribution_id"],"haos")
                self.assertEqual(row["status"],"partial")
            else:
                self.assertEqual(row["observations"],{})
                self.assertEqual(row["status"],"unknown")
            self.assertFalse(result["execution_uncertain"])

    def test_pbs_projection_requires_observed_source_per_field(self):
        from pve_deepaudit.admin_readonly_projection import project_pbs_local,project_system_python_packages
        from pve_deepaudit.guest_readonly_collector import project_os_packages,project_systemd_services
        from pve_deepaudit.technical_reports import _validate_admin_detail_sources
        packages=project_os_packages("deb","proxmox-backup-server\t4.0.20-1\tamd64\tii \tbase\n","observed")
        services=project_systemd_services({"service":(("","observed"),("proxmox-backup.service loaded active running\nproxmox-backup-proxy.service loaded active running\n","observed")),
                   "timer":(("","observed"),("","observed"))})
        pbs=project_pbs_local("4.0.20-1","Installed: 4.0.20-1\nCandidate: 4.2.15-1",
            "proxmox-backup-server 4.2.15-1 running version: 4.0.20",[{"name":"fixture"}],[],[],[],[],[],secret=b"x"*32)
        ops={key:"observed" for key in ("linux-deb","linux-service-files","linux-service-units","linux-timer-files","linux-timer-units","pbs-installed","pbs-installed-final","pbs-candidate","pbs-versions","pbs-datastores","pbs-verify","pbs-prune","pbs-gc","pbs-sync","pbs-history")}
        row={"source":"pve-admin-pct","attempted":True,"operations":ops,"observations":{
            "packages":packages,"systemd":services,"python_system":project_system_python_packages(packages),"pbs_local":pbs}}
        _validate_admin_detail_sources("lxc",row)
        for key in ops:
            altered={**row,"operations":{**ops,key:"unavailable"}}
            with self.subTest(key=key),self.assertRaises(ValueError):
                _validate_admin_detail_sources("lxc",altered)
        with self.assertRaises(ValueError):
            _validate_admin_detail_sources("qemu",{**row,"source":"pve-admin-qga"})

    def test_blocked_admin_routes_cannot_claim_observed_data(self):
        from pve_deepaudit.technical_reports import _validate_admin_detail_sources
        for key in ("ha-core","ha-supervisor","ha-addons","docker-images"):
            with self.subTest(key=key),self.assertRaises(ValueError):
                _validate_admin_detail_sources("qemu",{"source":"pve-admin-qga","attempted":True,
                    "operations":{key:"observed"},"observations":{}})

    def test_native_admin_stop_preserves_private_report_and_denies_success(self):
        import json,tempfile
        from pathlib import Path
        from contextlib import contextmanager,ExitStack
        from unittest.mock import patch
        from pve_deepaudit import release_management as rm, policy_generation as pg
        from pve_deepaudit import admin_readonly_runtime as ar, verify
        commit,approval="a"*40,"b"*64
        release="v0.5.47-"+commit[:12]
        for stable,uncertain,stopped,accepted in (
                (True,False,False,True),(False,False,True,False),
                (True,True,True,False),(True,False,True,False),
                (True,False,None,False)):
            with self.subTest(stable=stable,uncertain=uncertain,stopped=stopped):
                with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
                    root=Path(tmp)
                    order=[]
                    locked=False
                    @contextmanager
                    def session(*args,**kwargs):
                        nonlocal locked
                        locked=True
                        order.append("lock")
                        try:
                            yield {"commit":commit,"release_id":release}
                        finally:
                            locked=False
                            order.append("unlock")
                    capacity=ar.admin_capacity_plan([])
                    def claim(*args,**kwargs):
                        self.assertTrue(locked)
                        order.append("claim")
                        return {"capacity":capacity}
                    def child(argv,*args):
                        self.assertTrue(locked)
                        order.append("child")
                        self.assertEqual(argv[-2:],["--native-admin-approval",approval])
                        run_id=argv[argv.index("--native-run-id")+1]
                        run=root/run_id
                        run.mkdir(mode=0o700)
                        (run/"technical").mkdir(mode=0o700)
                        (run/"report.json").write_bytes(b"{}")
                        (run/"report.json").chmod(0o600)
                        target=run/"technical/system.json"
                        target.write_text(json.dumps({"admin_observation":{
                            "run_id":run_id,"commit":commit,"approval_sha256":approval,
                            "inventory_stable":stable,"execution_uncertain":uncertain,
                            "collection_stopped":stopped,
                            "schema":"pve-deepaudit-admin-observation-receipt-v3",
                            "capacity":capacity,"inventory_calls":4,
                            "completion":"COMPLETED_BOUNDED_ROUTES" if accepted else "STOPPED"}}),encoding="utf-8")
                        target.chmod(0o600)
                        return 0
                    def check(*args,**kwargs):
                        self.assertTrue(locked)
                        order.append("verify")
                        return {"ok":True}
                    stack.enter_context(patch.object(rm,"_require_root"))
                    stack.enter_context(patch.object(rm,"_verify_control_origin"))
                    stack.enter_context(patch.object(rm,"_root_tree"))
                    stack.enter_context(patch.object(rm,"native_release_session",side_effect=session))
                    stack.enter_context(patch.object(rm,"native_audit_root",return_value=root))
                    stack.enter_context(patch.object(rm,"_claim_admin_update_approval",side_effect=claim))
                    stack.enter_context(patch.object(rm,"_run_native_child",side_effect=child))
                    stack.enter_context(patch.object(pg,"resolve_roots",return_value=(None,None)))
                    stack.enter_context(patch.object(ar,"read_admin_inventory",return_value=([],"fixture")))
                    stack.enter_context(patch.object(verify,"verify_run",side_effect=check))
                    if accepted:
                        self.assertEqual(rm.native_exec(commit,admin_approval_sha256=approval)["status"],"SCAN_EXITED_ZERO")
                    else:
                        with self.assertRaises(rm.ReleaseDenied):
                            rm.native_exec(commit,admin_approval_sha256=approval)
                    self.assertEqual(order,["lock","claim","child","verify","unlock"])
                    self.assertFalse(locked)
                    self.assertEqual(len(list(root.glob("native-*/report.json"))),1)


class AdminPBSRelationAcceptanceTests(unittest.TestCase):
    """All metadata is synthetic; no actual host or guest operation."""
    def inputs(self):
        storage=[{"type":"pbs","storage":"fixture-storage","server":"192.0.2.11",
                  "fingerprint":"ab"*32,"datastore":"fixture-store","digest":"a"*40}]
        ds=[{"name":"fixture-store","path":"/fixture/guest"}]
        config={"mp0":"/fixture/host,mp=/fixture/guest"}
        addresses=[{"addr_info":[{"local":"192.0.2.11"}]}]
        cert="Fingerprint (SHA-256): "+":".join(["AB"]*32)
        host="10 1 8:1 / /fixture/host rw - ext4 /dev/fixture rw\n"
        guest="20 1 8:1 / /fixture/guest rw - ext4 /dev/fixture rw\n"
        return dict(storage_before=storage,storage_after=storage,datastores=ds,
                    datastores_after=ds,config=config,addresses=addresses,
                    certificate=cert,host_mountinfo=host,guest_mountinfo=guest,
                    node="fixture",secret=b"x"*32)

    def test_pbs_local_relation_projection_and_negative_cases(self):
        import copy,json
        from pve_deepaudit.admin_readonly_projection import project_pbs_relation
        kw=self.inputs()
        good=project_pbs_relation(**kw)
        self.assertEqual(good["status"],"LOCAL_RELATION_CORROBORATED")
        self.assertEqual(len(good["links"]),1)
        for text in ("fixture-storage","fixture-store","192.0.2.11","/fixture/","/dev/fixture","AB:AB"):
            self.assertNotIn(text,json.dumps(good))
        for field,value in (
            ("storage_after",[]),("datastores_after",[]),
            ("addresses",[{"addr_info":[{"local":"192.0.2.12"}]}]),
            ("addresses",[{"addr_info":[{"local":"192.0.2.11"},{"local":"192.0.2.11"}]}]),
            ("certificate","Fingerprint: "+"cd"*32),
            ("certificate",None),
            ("config",{"mp0":"/fixture/host,mp=/fixture/other"}),
            ("config",{"mp0":"/fixture/host,mp=/fixture/guest","mp1":"/fixture/host,mp=/fixture/guest"}),
            ("host_mountinfo",kw["host_mountinfo"]*2),
            ("guest_mountinfo",kw["guest_mountinfo"].replace("8:1","8:2")),
            ("guest_mountinfo",kw["guest_mountinfo"].replace(" / "," /other ")),
            ("guest_mountinfo",None)):
            with self.subTest(field=field):
                result=project_pbs_relation(**{**kw,field:value})
                self.assertEqual(result["links"],[])
                self.assertEqual(result["status"],"UNKNOWN")
        for field,value in (("disable",1),("nodes","other"),("port",9000),
                            ("server","fixture.example"),("fingerprint","not-a-pin")):
            altered=copy.deepcopy(kw["storage_before"])
            altered[0][field]=value
            self.assertEqual(project_pbs_relation(**{**kw,"storage_before":altered,
                "storage_after":altered})["links"],[])
        dup=kw["storage_before"]*2
        self.assertEqual(project_pbs_relation(**{**kw,"storage_before":dup,"storage_after":dup})["links"],[])

    def test_pbs_relation_requires_bound_sources_and_datastore(self):
        from pve_deepaudit.admin_readonly_projection import project_pbs_relation,project_pbs_local
        from pve_deepaudit.guest_readonly_collector import project_os_packages,project_systemd_services
        from pve_deepaudit.technical_reports import _admin_linux_detail,_validate_admin_detail_sources
        from pve_deepaudit.admin_readonly_runtime import PBS_RELATION_OPERATIONS
        kw=self.inputs()
        packages=project_os_packages("deb","proxmox-backup-server\t4.0.20-1\tamd64\tii \tbase\n","observed")
        services=project_systemd_services({"service":(("","observed"),("proxmox-backup.service loaded active running\nproxmox-backup-proxy.service loaded active running\n","observed")),
                   "timer":(("","observed"),("","observed"))})
        pbs=project_pbs_local("4.0.20-1",None,None,kw["datastores"],None,None,None,None,None,secret=kw["secret"])
        pbs["local_relation"]=project_pbs_relation(**kw)
        observations={"packages":packages,"systemd":services,"pbs_local":pbs}
        ops={k:"observed" for k in ("linux-deb","linux-service-files","linux-service-units",
              "linux-timer-files","linux-timer-units","pbs-installed","pbs-installed-final","pbs-datastores",*PBS_RELATION_OPERATIONS)}
        row={"source":"pve-admin-pct","attempted":True,"operations":ops,"observations":observations}
        self.assertEqual(_admin_linux_detail(observations),observations)
        _validate_admin_detail_sources("lxc",row)
        for key in PBS_RELATION_OPERATIONS:
            with self.subTest(key=key),self.assertRaises(ValueError):
                _validate_admin_detail_sources("lxc",{**row,"operations":{**ops,key:"unavailable"}})
        with self.assertRaises(ValueError):
            _validate_admin_detail_sources("qemu",{**row,"source":"pve-admin-qga"})
        pbs["local_relation"]["links"][0]["datastore_ref"]="f"*32
        with self.assertRaises(ValueError):
            _admin_linux_detail(observations)

    def test_registered_dispatch_and_ambiguity_settlement(self):
        import copy,json,time
        from unittest.mock import patch
        from pve_deepaudit import admin_readonly_runtime as r
        from pve_deepaudit.technical_reports import _admin_linux_detail,_validate_admin_detail_sources,_validate_pbs_relation_uniqueness
        kw=self.inputs()
        inventory=[{"type":"lxc","vmid":"123","status":"running"}]
        now=int(time.time())
        doc=r.build_admin_approval(inventory,commit="a"*40,control_manifest="b"*64,release_manifest="c"*64,
            prior_plan_sha256="d"*64,approval_id="e"*32,issued=now-1,expires=now+300,
            old_commit="1"*40,bundle_approval_sha256="2"*64)
        for drift in (False,True):
            calls=[]
            storage_reads=0
            def capture(argv,timeout,cap):
                nonlocal storage_reads
                cmd=tuple(argv)
                self.assertTrue(r._registered_admin_argv(cmd))
                calls.append(cmd)
                if cmd==r._PBS_RELATION_HOST["pbs-storage-config-before"]:
                    storage_reads+=1
                    raw=json.dumps([] if drift and storage_reads==2 else kw["storage_before"])
                elif cmd==r._PBS_RELATION_HOST["pbs-host-mountinfo"]:
                    raw=kw["host_mountinfo"]
                elif cmd[0]=="/usr/bin/pvesh":
                    raw=json.dumps({**kw["config"],"digest":"a"*40} if cmd[2].endswith("/config") else
                        {"status":"running","pid":12,"uptime":100})
                else:
                    self.assertEqual(cmd[:4],("/usr/sbin/pct","exec","123","--"))
                    body=cmd[4:]
                    if body==r._FIXED[r.Operation.KERNEL]:raw="Linux 6.1 x86_64"
                    elif body==r._FIXED[r.Operation.OS]:raw="ID=debian\nVERSION_ID=13"
                    elif body==r._FIXED[r.Operation.DEB]:raw="proxmox-backup-server\t4.0.20-1\tamd64\tii \tbase\n"
                    elif body==r._FIXED[r.Operation.SERVICE_UNITS]:raw="proxmox-backup.service loaded active running\nproxmox-backup-proxy.service loaded active running\n"
                    elif body in r._FIXED.values():raw=""
                    elif body==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_INSTALLED][1]:raw="4.0.20-1\n"
                    elif body==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_DATASTORES][1]:raw=json.dumps(kw["datastores"])
                    elif body==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_ADDRESS][1]:raw=json.dumps(kw["addresses"])
                    elif body==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_CERT_INFO][1]:raw=kw["certificate"]
                    elif body==r._APPLIANCE_FIXED[r.ApplianceOperation.PBS_MOUNTINFO][1]:raw=kw["guest_mountinfo"]
                    else:raw="[]"
                return raw,"",0,False,False
            with patch("pve_deepaudit.command.bounded_capture",side_effect=capture):
                result=r._collect_claimed_linux(doc,inventory,secret=kw["secret"],read_inventory=lambda _: (inventory,"fixture"))
            row=result["rows"][0]
            self.assertTrue(result["inventory_stable"])
            self.assertFalse(result["collection_stopped"])
            self.assertEqual(storage_reads,2)
            self.assertLessEqual(result["calls"],r.MAX_CALLS)
            self.assertEqual(_admin_linux_detail(row["observations"]),row["observations"])
            _validate_admin_detail_sources("lxc",row)
            relation=row["observations"]["pbs_local"]["local_relation"]
            self.assertEqual(relation["status"],"UNKNOWN" if drift else "LOCAL_RELATION_CORROBORATED")
            if not drift:
                seen=set()
                _validate_pbs_relation_uniqueness(row,seen)
                with self.assertRaises(ValueError):
                    _validate_pbs_relation_uniqueness(row,seen)
                duplicate=copy.deepcopy(row)
                duplicate["vmid"]="124"
                r._discard_ambiguous_pbs_links([row,duplicate])
                for entry in (row,duplicate):
                    self.assertEqual(entry["observations"]["pbs_local"]["local_relation"],
                                     {"status":"UNKNOWN","links":[]})
