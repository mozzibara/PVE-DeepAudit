"""RED: fixed SSH transport and bounded authoritative-list reconciliation."""
import base64
import copy
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"ops/native"))
from test_native_universal_lifecycle import profile,state,binding,inventory,guest,intent,action

class StrictTransportInventoryTests(unittest.TestCase):
    def test_ed25519_exact_independent_fingerprint(self):
        import native_remote_transfer as t
        blob=b"\0\0\0\x0bssh-ed25519\0\0\0 "+b"x"*32
        raw=b"ssh-ed25519 "+base64.b64encode(blob)+b"\n"
        pin="SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        self.assertEqual(t.host_key(raw,pin),raw.strip())
        for invalid in (raw+b"ssh-ed25519 AAAA\n", b"ssh-rsa "+raw.split()[1],b"@cert-authority "+raw):
            with self.assertRaises(ValueError):t.host_key(invalid,pin)
        with self.assertRaises(ValueError):t.host_key(raw,"SHA256:"+"A"*43)

    def test_remote_path_injection_denied(self):
        import native_remote_transfer as t
        self.assertEqual(t.remote_path("/incoming/native.zip"),"/incoming/native.zip")
        for bad in ("-x","/incoming/../native.zip","/a/*","/a/x\nput key","/a/x;id","/a/ space.zip","/a//b"):
            with self.assertRaises(ValueError):t.remote_path(bad)

    def test_deep_fetch_exact_archive_and_no_remote_execution(self):
        import native_remote_transfer as t
        import tempfile, zipfile, shutil
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            session="run-"+"1"*32
            receipt={"schema":"pve-deepaudit-native-deep-receipt-v1","profile":"personal-local-v3","session":session,
                "commit":"a"*40,"admission_sha256":"b"*64,"plan_sha256":"c"*64,"manifest_sha256":"d"*64,"registry_sha256":"e"*64,
                "report_sha256":"f"*64,"actual_options":{"usb_smart":True,"mounted_backup_metadata":True,"safe_export":False},
                "actual_options_verified":True,"actual_pve":True,"observation_scope":"recorded-native-discovery-not-live-replay",
                "full_inventory_verified":False,"audit_status":"PARTIAL","exit_code":1,"integrity_verified":True}
            receipt["replay"]={"state":"REPLAY_VERIFIED","integrity_verified":True,"result_sha256":t.kit.sha(t.kit.canonical(receipt))}
            payload=b"disposable report"
            manifest={"schema":t.DEEP_SCHEMA,"session":session,"commit":receipt["commit"],"admission_sha256":receipt["admission_sha256"],
                      "receipt_sha256":t.kit.sha(t.kit.canonical(receipt)),"files":[{"path":"session/report.json","bytes":len(payload),"sha256":t.kit.sha(payload)}]}
            source=base/"source.zip"
            with zipfile.ZipFile(source,"w",compression=zipfile.ZIP_STORED) as z:
                z.writestr("manifest.json",t.kit.canonical(manifest));z.writestr("receipt.json",t.kit.canonical(receipt));z.writestr("session/report.json",payload)
            source.chmod(0o600)
            descriptor={k:manifest[k] for k in ("schema","session","commit","admission_sha256","receipt_sha256")}
            descriptor.update(manifest_sha256=t.kit.sha(t.kit.canonical(manifest)),archive_sha256=t.kit.sha(source.read_bytes()),archive_bytes=source.stat().st_size,
                              archive_name=session+"-native-audit.zip",audit_exit_code=1,private_only=True,audit_reexecuted=False)
            for name,value in (("receipt.json",receipt),("descriptor.json",descriptor)):
                (base/name).write_bytes(t.kit.canonical(value));(base/name).chmod(0o600)
            # Only the local ancestor/root policy is mocked for the temp directory.
            with patch.object(t,"private_path"),patch.object(t,"_deep_ssh") as ssh:
                self.assertTrue(t.verify_deep_archive(source,descriptor,receipt,t._deep_clock()+10))
                wrong={**descriptor,"archive_sha256":"0"*64}
                with self.assertRaises(ValueError):t.verify_deep_archive(source,wrong,receipt,t._deep_clock()+10)
                for failed in (False,True):
                    stage=base/("failed" if failed else "success");stage.mkdir(mode=0o700)
                    def receive(doc,folder,desc,end):
                        if failed:raise ValueError("simulated transfer failure")
                        path=folder/"received.zip";shutil.copyfile(source,path);path.chmod(0o600);return path
                    args=SimpleNamespace(command="deep-fetch",receipt=str(base/"receipt.json"),descriptor=str(base/"descriptor.json"))
                    with patch.object(t,"_deep_stage",return_value=({},stage)),patch.object(t,"deep_download",side_effect=receive):
                        result,code=t.deep_run(args)
                    self.assertEqual(code,5 if failed else 1)
                    self.assertFalse(result["automatic_audit_retry"])
                    self.assertTrue((stage/"receipt.json").exists())
                    self.assertTrue((stage/"descriptor.json").exists())
                    self.assertEqual((stage/descriptor["archive_name"]).exists(),not failed)
                stage=base/"lost-reply";stage.mkdir(mode=0o700)
                args=SimpleNamespace(command="fetch-only",receipt=str(base/"receipt.json"),descriptor=None)
                def get_descriptor(doc,folder,name,local_name,cap,end):
                    self.assertEqual((name,local_name,cap),(session+"-native-archive.json","received-descriptor.json",8192))
                    path=folder/local_name;shutil.copyfile(base/"descriptor.json",path);path.chmod(0o600);return path
                failed=False
                with patch.object(t,"_deep_stage",return_value=({},stage)),patch.object(t,"deep_download",side_effect=receive),patch.object(t,"_deep_sftp",side_effect=get_descriptor) as fetch:
                    result,code=t.deep_run(args)
                self.assertEqual(code,1);fetch.assert_called_once()
                self.assertTrue((stage/descriptor["archive_name"]).exists())
                # Even a matching outer hash does not bless changed payloads.
                forged=base/"forged.zip"
                with zipfile.ZipFile(forged,"w",compression=zipfile.ZIP_STORED) as z:
                    z.writestr("manifest.json",t.kit.canonical(manifest));z.writestr("receipt.json",t.kit.canonical(receipt));z.writestr("session/report.json",b"x"*len(payload))
                forged.chmod(0o600)
                bad={**descriptor,"archive_bytes":forged.stat().st_size,"archive_sha256":t.kit.sha(forged.read_bytes())}
                with self.assertRaises(ValueError):t.verify_deep_archive(forged,bad,receipt,t._deep_clock()+10)
                ssh.assert_not_called()

    def test_deep_sftp_final_size_sampled_after_child_exit(self):
        import native_remote_transfer as t
        import io, tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            stage=Path(tmp)
            path=stage/"received.zip"
            class Child:
                stdin=io.BytesIO()
                returncode=0
                def poll(self):
                    if not path.exists():
                        path.write_bytes(b"abc")
                        path.chmod(0o600)
                    return 0
            doc={"target":"root@fixture.invalid","port":22,"identity":"/fixture/identity"}
            with patch.object(t.subprocess,"Popen",return_value=Child()), \
                 patch.object(t.shutil,"disk_usage",return_value=SimpleNamespace(free=128*1024**2)):
                result=t._deep_sftp(doc,stage,"run-"+"1"*32+"-native-audit.zip","received.zip",3,t._deep_clock()+5,exact=3)
            self.assertEqual(result.read_bytes(),b"abc")

    @unittest.skipUnless(sys.platform=="linux", "Linux disposable subprocess required")
    def test_deep_sftp_owned_child_progress_and_deadlines(self):
        import native_remote_transfer as t
        import tempfile, subprocess
        from types import SimpleNamespace
        # Replace only the external SFTP executable. The actual subprocess,
        # pipe, file-size cap, progress monitor and cleanup remain active.
        original=subprocess.Popen
        writer="import os,sys,time;sys.stdin.buffer.read();f=os.open('received.zip',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.write(f,b'a');time.sleep(.3);os.write(f,b'bc');os.close(f)"
        silent="import sys,time;sys.stdin.buffer.read();time.sleep(30)"
        doc={"target":"root@fixture.invalid","port":22,"identity":"/fixture/identity"}
        with tempfile.TemporaryDirectory() as tmp, patch.object(t.shutil,"disk_usage",return_value=SimpleNamespace(free=128*1024**2)):
            base=Path(tmp)
            for mode,program,absolute in (("progress",writer,5),("idle",silent,3600),("absolute",silent,80)):
                stage=base/mode;stage.mkdir(mode=0o700)
                children=[]
                def spawn(argv,**kwargs):
                    self.assertEqual(argv[0],"/usr/bin/sftp")
                    self.assertIn("StrictHostKeyChecking=yes",argv)
                    self.assertIn("GlobalKnownHostsFile=/dev/null",argv)
                    child=original([sys.executable,"-I","-c",program],**kwargs)
                    children.append(child);return child
                clock=t._deep_clock
                start=clock()
                scale=1 if mode=="progress" else 1000
                accelerated=lambda: start+(clock()-start)*scale
                with patch.object(t.subprocess,"Popen",side_effect=spawn),patch.object(t,"_deep_clock",side_effect=accelerated):
                    # Allow the actual child to start before the accelerated
                    # clock is checked by the transfer monitor.
                    end=start+absolute
                    if mode=="progress":
                        result=t._deep_sftp(doc,stage,"run-"+"1"*32+"-native-audit.zip","received.zip",3,end,exact=3)
                        self.assertEqual(result.read_bytes(),b"abc")
                    else:
                        with self.assertRaises(ValueError):
                            t._deep_sftp(doc,stage,"run-"+"1"*32+"-native-audit.zip","received.zip",3,end,exact=3)
                self.assertEqual(len(children),1)
                self.assertIsNotNone(children[0].poll())
                if mode!="progress":self.assertNotEqual(children[0].returncode,0)

    def test_deep_windows_redirected_downloads_command_contract(self):
        import native_remote_transfer as t
        import tempfile
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"archive.zip";path.write_bytes(b"verified fixture");path.chmod(0o600)
            descriptor={"archive_name":"run-"+"1"*32+"-native-audit.zip","archive_bytes":path.stat().st_size,
                        "archive_sha256":hashlib.sha256(path.read_bytes()).hexdigest()}
            source=r"\\wsl.localhost\Fixture\private\archive.zip"
            def invoke(argv,**kwargs):
                self.assertTrue(kwargs["check"])
                if argv[0]=="/usr/bin/wslpath":
                    self.assertEqual(argv[1:],["-w",str(path)])
                    return SimpleNamespace(stdout=(source+"\n").encode())
                self.assertEqual(argv[1:4],["-NoProfile","-NonInteractive","-EncodedCommand"])
                script=base64.b64decode(argv[4]).decode("utf-16-le")
                import re,json
                request=re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)",script)[1]
                self.assertEqual(json.loads(base64.b64decode(request)),{"source":source,"name":descriptor["archive_name"],
                    "bytes":descriptor["archive_bytes"],"sha256":descriptor["archive_sha256"]})
                for token in ("shell:Downloads","SetAccessRuleProtection($true,$false)","CreateNew","Get-FileHash","ReparsePoint"):
                    self.assertIn(token,script)
                self.assertNotIn(source,script)
                return SimpleNamespace(stdout=b"VERIFIED\n")
            with patch.object(t,"private_path"),patch.object(Path,"read_text",return_value="microsoft-standard-WSL2"), \
                 patch.object(Path,"is_file",return_value=True),patch.object(t.subprocess,"run",side_effect=invoke) as run:
                self.assertTrue(t.copy_windows_downloads(path,descriptor,t._deep_clock()+10))
                self.assertEqual(run.call_count,2)

    def test_inventory_rejects_ambiguous_list(self):
        import native_preflight as p
        good=b'[{"type":"qemu","vmid":101,"node":"fixture","status":"running","id":"qemu/101"}]'
        self.assertEqual(p.guest_inventory(good),[{"type":"qemu","vmid":"101","state":"running"}])
        for raw in (None,b'[] trailing',b'[{"type":"qemu","type":"lxc","vmid":101}]',
                    b'[{"type":"qemu","vmid":101},{"type":"lxc","vmid":101}]',
                    b'[{"type":"lxc","vmid":true}]',b'[{"type":"lxc","vmid":101,"id":"qemu/101"}]',
                    b'[{"type":"lxc","vmid":101,"node":"a"},{"type":"lxc","vmid":102,"node":"b"}]'):
            with self.assertRaises(ValueError):p.guest_inventory(raw)
        self.assertEqual(p.guest_inventory(b'[]'),[])
        self.assertEqual(p.guest_inventory(b'[{"type":"lxc","vmid":101}]')[0]["state"],"unknown")

    def test_current_inventory_drift_and_unknown_not_zero(self):
        import native_universal as u
        import native_preflight as p
        b=binding()
        plan=u.make_plan(profile(Path("/tmp/review")),state([b]),inventory(guest(b)),intent(),issued=1000,expires=1300)
        rows=[{"type":"lxc","vmid":"101","state":"running"}]
        with patch.object(p,"read_inventory",return_value=(rows,0)):
            result=u.revalidate_current_inventory(plan)
            self.assertFalse(result["incarnation_verified"])
        for result in (([],0),(rows,None),([{**rows[0],"state":"stopped"}],0)):
            with patch.object(p,"read_inventory",return_value=result),self.assertRaises(ValueError):
                u.revalidate_current_inventory(plan)

    def test_two_fixed_snapshots_and_node_drift(self):
        import native_preflight as p
        def rows(node,status="running"):
            return ('[{"type":"qemu","vmid":101,"node":"'+node+'","status":"'+status+'"}]').encode()
        storage=b'[{"storage":"fixture","type":"pbs"}]'
        with patch.object(p,"bounded_fixed",side_effect=[rows("a"),storage,rows("a"),storage]) as read:
            self.assertEqual(p.read_inventory(),([{"type":"qemu","vmid":"101","state":"running"}],1))
            self.assertEqual(read.call_count,4)
        for other in (rows("b"),rows("a","stopped"),b"[]"):
            with patch.object(p,"bounded_fixed",side_effect=[rows("a"),storage,other,storage]),self.assertRaises(ValueError):
                p.read_inventory()
        with patch.object(p,"bounded_fixed",side_effect=[rows("a"),storage,rows("a"),storage.replace(b"fixture",b"other")]),self.assertRaises(ValueError):
            p.read_inventory()
        with patch.object(p,"bounded_fixed",side_effect=[b"[]",None,b"[]",None]):
            self.assertEqual(p.read_inventory(),([],None))

    def test_same_type_vmid_reuse_needs_explicit_new_incarnation(self):
        import native_universal as u
        old=binding()
        fresh=binding(incarnation="4"*64,pin="5"*64,key_id="6"*64)
        prior=state([old])
        p=profile(Path("/tmp/review"))
        inv=inventory(guest(fresh))
        with self.assertRaises(ValueError):u.make_plan(p,prior,inv,intent(),issued=1000,expires=1300)
        with self.assertRaises(ValueError):u.make_plan(p,prior,inv,intent(action("ROTATE",old,fresh)),issued=1000,expires=1300)
        plan=u.make_plan(p,prior,inv,intent(action("REPLACE",old,fresh)),issued=1000,expires=1300)
        self.assertIn(old["credential_id"],plan["candidate_state"]["retired_credentials"])
        self.assertIn(old["certificate_sha256"],plan["candidate_state"]["retired_certificates"])
        no_proof=inventory({**guest(old),"incarnation":None})
        with self.assertRaises(ValueError):u.make_plan(p,prior,no_proof,intent(),issued=1000,expires=1300)

if __name__=="__main__":unittest.main()
