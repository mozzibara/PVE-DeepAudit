"""Real independent signatures, root-protected transaction and local material fixtures.

Only disposable github-hosted Linux, never PVE. Ephemeral keys/certs and loopback
HTTPS; no production keys, real guest/PBS service, or installed policy changes.
"""
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
import time
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"ops/native"))
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"tests"))
from test_native_universal_lifecycle import binding, guest, profile, state, inventory, intent, action
import native_authority as a
import native_provisioning as n
u=a.u
kit=a.kit
d=a.d


def write(path,data,uid=0,gid=0):
    if not isinstance(data,bytes):
        data=kit.canonical(data)
    path.write_bytes(data)
    path.chmod(0o600)
    os.chown(path,uid,gid)


def directory(path,mode=0o700,uid=0,gid=0):
    path.mkdir(mode=mode)
    path.chmod(mode)
    os.chown(path,uid,gid)
    return path


def run(args,*,uid=0,gid=0,ok=True):
    p=subprocess.run([str(x) for x in args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,check=False,timeout=90,user=uid,group=gid,extra_groups=[],
          env={"PATH":"/usr/bin:/bin","LANG":"C"})
    assert p.returncode==(0 if ok else 2),(str(args[0]),p.returncode,p.stderr[-1000:])
    return p.stdout


def system(args):
    subprocess.run([str(x) for x in args],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,check=True,timeout=20)


def cert(folder,name,usage,ip=None):
    cmd=["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
         "-subj","/CN=disposable-fixture","-keyout",folder/(name+".key"),"-out",folder/(name+".crt"),
         "-addext","extendedKeyUsage="+usage]
    if ip:cmd+=["-addext","subjectAltName=IP:"+ip]
    system(cmd)
    (folder/(name+".key")).chmod(0o600)
    (folder/(name+".crt")).chmod(0o600)


def pin(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()


def main(kit_source,pins_path):
    assert os.geteuid()==os.getegid()==0 and not Path("/etc/pve").exists()
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    pins=json.loads(pins_path.read_text())
    root=directory(Path("/run")/("pve-deepaudit-authority-ci-"+secrets.token_hex(8)),0o755)
    stores=[]
    try:
        bootstrap=root/"kit"
        shutil.copytree(kit_source,bootstrap)
        for current,dirs,files in os.walk(bootstrap):
            Path(current).chmod(0o755)
            for file in files:(Path(current)/file).chmod(0o644)
        source={k:pins[k] for k in ("commit","tree","manifest_sha256")}
        assert kit.verify(bootstrap,source["commit"],source["manifest_sha256"])["tree"]==source["tree"]
        keys=directory(root/"signers")
        anchors={}
        for name in ("approval","control","release"):
            key=keys/name
            system(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",key])
            ident=a.IDENTITY if name=="approval" else "pve-deepaudit-release"
            pub=key.with_suffix(".pub").read_bytes().split()
            anchors[name]=ident.encode()+b" "+b" ".join(pub[:2])+b"\n"
        p=profile(root)
        p["source"]=source
        now=int(time.time())
        g=binding(commit=source["commit"])
        def make(old,inv,want):
            return u.make_plan(p,old,inv,want,issued=now-2,expires=now+600)
        def setup(prior):
            folder=directory(Path("/run")/("pve-deepaudit-universal-fixture-"+secrets.token_hex(8)))
            stores.append(folder)
            directory(folder/"inbox")
            for name,raw in anchors.items():write(folder/(name+"-allowed-signers"),raw)
            trust={"schema":u.P+"authority-trust-v1","enabled":True,
                   "installation_id":prior["state"]["installation_id"],"source":source,
                   **{name+"_signer_sha256":kit.sha(raw) for name,raw in anchors.items()}}
            write(folder/"trust.json",trust)
            write(folder/"active.json",prior)
            return folder,trust
        def cli(folder,command,*args,ok=True):
            raw=run(["/usr/bin/python3","-I","-B",bootstrap/"ops/native/native_authority.py",
                     command,"--fixture",folder,*args],ok=ok)
            ret=json.loads(raw)
            assert ret["runtime_policy_applied"] is False and ret["installation_authorized"] is False
            return ret
        def readiness(plan):
            return [{"type":r["type"],"vmid":r["vmid"],"binding_sha256":d.digest(r["next"]),
                     "package_sha256":"a"*64,"local_preparation_sha256":"b"*64}
                    for r in plan["intent"]["actions"] if r["next"] is not None]
        def prepare(folder,plan,*,key="approval",guest_ready=None,pbs_ready=None):
            inbox=folder/"inbox"
            # Test simulates the operator supplying a new exact inbox after a
            # successful generation; never touches any reservation or ledger.
            for f in ("plan.json","unsigned-approval.json","approval.json","approval.sig"):
                path=inbox/f
                if path.exists():path.unlink()
            write(inbox/"plan.json",plan)
            pb=None if plan["intent"]["pbs_action"] not in ("REGISTER","REPLACE") else {
                "profile_sha256":plan["candidate_state"]["pbs_profile_sha256"],"local_preparation_sha256":"c"*64}
            ev=a.evidence_for_review(plan,int(time.time()),readiness(plan) if guest_ready is None else guest_ready,
                                     pb if pbs_ready is None else pbs_ready)
            write(folder/"evidence.json",ev)
            receipt=cli(folder,"review","--confirm","REVIEW:"+u.plan_digest(plan))
            approval=inbox/"unsigned-approval.json"
            # Sign outside the authority store; the authority only has public keys.
            msg=keys/("message-"+secrets.token_hex(6))
            write(msg,approval.read_bytes())
            system(["/usr/bin/ssh-keygen","-Y","sign","-f",keys/key,"-n",a.NAMESPACE,msg])
            write(inbox/"approval.json",msg.read_bytes())
            write(inbox/"approval.sig",Path(str(msg)+".sig").read_bytes())
            return receipt["approval_sha256"],ev
        initial=state(commit=source["commit"])
        first=make(initial,inventory(guest(g)),intent(action("ADD",g,g)))
        import native_transition as transition
        from pve_deepaudit import policy_generation as generation_module
        # UVE-11: pre-publication failure closure must preserve the exact
        # reserved attempt, authenticate both original and independent closure
        # signatures, and allow only a separately observed, newly signed plan.
        def prepublication_fixture(scenario):
            f,tr=setup(a.snapshot(initial,None))
            ri=directory(f/"recovery-inbox")
            base_time=10000
            def prepare_at(issued):
                pl=u.make_plan(p,initial,inventory(),intent(),issued=issued,expires=issued+300)
                ev=a.evidence_for_review(pl,issued+1,[],None)
                doc=a.approval_document(pl,a.snapshot(initial,None),ev,d.digest(tr),
                    tr["approval_signer_sha256"],now=issued+1)
                msg=keys/("failure-original-"+secrets.token_hex(6))
                write(msg,doc)
                system(["/usr/bin/ssh-keygen","-Y","sign","-f",keys/"approval","-n",a.NAMESPACE,msg])
                sig=Path(str(msg)+".sig").read_bytes()
                for name,data in (("plan.json",pl),("approval.json",doc),("approval.sig",sig)):
                    write(f/"inbox"/name,data)
                write(f/"evidence.json",ev)
                return doc,sig
            def act(command,doc,at):
                return a.operate(f,bootstrap,command,command.upper()+":"+d.digest(doc),fixture=True,now=at)
            def denied(fn):
                try:fn()
                except (OSError,ValueError):return
                raise AssertionError("unsafe attempt accepted")
            original,sig=prepare_at(base_time)
            old=f/"generation-1"
            stage=f/(old.name+".staged")
            if scenario=="reserved_only":
                original_mkdir=Path.mkdir
                def stop_mkdir(path,*args,**kwargs):
                    if path==stage:raise OSError("disposable after reservation")
                    return original_mkdir(path,*args,**kwargs)
                with patch.object(Path,"mkdir",stop_mkdir):
                    denied(lambda:act("stage",original,base_time+2))
            elif scenario=="partial_stage":
                original_new=a.op.private_new
                def stop_new(path,raw):
                    if path==stage/"candidate.json":raise OSError("disposable partial stage")
                    return original_new(path,raw)
                with patch.object(a.op,"private_new",stop_new):
                    denied(lambda:act("stage",original,base_time+2))
            else:
                act("stage",original,base_time+2)
                if scenario=="candidate_tampered":
                    write(stage/"candidate.json",{"tampered":True})
                    denied(lambda:act("commit",original,base_time+3))
                elif scenario=="expired":
                    denied(lambda:act("commit",original,base_time+301))
                elif scenario=="before_pointer":
                    replace=os.replace
                    def stop_replace(src,dst):
                        if dst==f/"active.json":raise OSError("disposable before pointer")
                        return replace(src,dst)
                    with patch.object(os,"replace",stop_replace):
                        denied(lambda:act("commit",original,base_time+3))
            prior=a.read_doc(f/"active.json")
            reserved=f/(old.name+".reserved.json")
            assert a.read_doc(reserved)==original and prior==a.snapshot(initial,None)
            close_at=base_time+(310 if scenario=="expired" else 10)
            write(ri/"original-approval.sig",sig)
            def close(command,confirmation,at=close_at):
                return transition.close_failure(f,bootstrap,command,confirmation,fixture=True,now=at)
            reviewed=close("failure-review","REVIEW:"+d.digest(prior))
            raw=(ri/"unsigned-failure.json").read_bytes()
            receipt=reviewed["failure_sha256"]
            def sign_close(namespace):
                msg=keys/("failure-close-"+secrets.token_hex(6))
                write(msg,raw)
                system(["/usr/bin/ssh-keygen","-Y","sign","-f",keys/"approval","-n",namespace,msg])
                write(ri/"failure.json",raw)
                write(ri/"failure.sig",Path(str(msg)+".sig").read_bytes())
            sign_close(a.NAMESPACE)
            denied(lambda:close("failure-close","CLOSE:"+receipt))
            sign_close(transition.RECOVERY_NAMESPACE)
            if scenario=="closure_interrupted":
                original_new=a.op.private_new
                def stop_completion(path,raw):
                    if path==f/"generation-1.failed/completed.json":
                        raise OSError("disposable interrupted closure")
                    return original_new(path,raw)
                with patch.object(a.op,"private_new",stop_completion):
                    denied(lambda:close("failure-close","CLOSE:"+receipt))
                denied(lambda:close("failure-close","CLOSE:"+receipt))
                fresh,_=prepare_at(close_at+1)
                denied(lambda:act("stage",fresh,close_at+2))
                assert a.read_doc(f/"active.json")==prior and a.read_doc(reserved)==original
                return
            assert close("failure-close","CLOSE:"+receipt,close_at+10)["status"]=="UNPUBLISHED_DESIRED_FAILURE_CLOSED"
            assert a.read_doc(f/"active.json")==prior and a.read_doc(reserved)==original
            denied(lambda:close("failure-close","CLOSE:"+receipt,close_at+11))
            denied(lambda:act("stage",original,close_at+11))
            # The completion marker is root-private but not independently signed.
            # Moving its time backwards within the signed window must never
            # unlock an approval that predates durable closure.
            completion=f/"generation-1.failed/completed.json"
            original_completion=a.read_doc(completion)
            write(completion,{**original_completion,"closed_at":close_at})
            early,_=prepare_at(close_at+1)
            denied(lambda:act("stage",early,close_at+11))
            write(completion,original_completion)
            fresh,fresh_sig=prepare_at(close_at+301)
            act("stage",fresh,close_at+302)
            if scenario=="second_failure_blocks":
                nextfile=f/"generation-1-attempt-2.next.json"
                original_new=a.op.private_new
                def stop_second(path,raw):
                    if path==nextfile:raise OSError("disposable second failure")
                    return original_new(path,raw)
                with patch.object(a.op,"private_new",stop_second):
                    denied(lambda:act("commit",fresh,close_at+303))
                write(ri/"original-approval.sig",fresh_sig)
                (ri/"unsigned-failure.json").unlink()
                denied(lambda:close("failure-review","REVIEW:"+d.digest(prior),close_at+304))
                assert a.read_doc(f/"active.json")==prior and a.read_doc(reserved)==original
                assert a.read_doc(f/"generation-1-attempt-2.reserved.json")==fresh
                assert not (f/"generation-1-attempt-2.failed").exists()
                denied(lambda:generation_module.desired_stem(1,3))
                return
            act("commit",fresh,close_at+303)
            snap,*_=generation_module.desired(f,tr,1)
            assert snap==a.read_doc(f/"active.json") and snap["state"]["generation"]==1
            assert a.read_doc(reserved)==original and (f/"generation-1.failed/approval.sig").is_file()
            assert a.read_doc(f/"generation-1-attempt-2.committed.json")==fresh
            # Any changed historical attempt must block later verification.
            write(reserved,{"tampered":True})
            denied(lambda:generation_module.desired(f,tr,1))
        for failure_scenario in ("reserved_only","partial_stage","candidate_tampered",
                                 "expired","before_pointer","closure_interrupted"):
            prepublication_fixture(failure_scenario)
        prepublication_fixture("second_failure_blocks")
        print(json.dumps({"second_failure_blocks_without_recursive_recovery":True,
            "unsigned_completion_time_rollback_denied":True,
            "actual_prepublication_desired_failure_closure":True,
            "actual_fresh_signed_generation_after_failure":True,
            "six_interruption_scenarios":True,"failure_signature_namespace_separated":True,
            "original_reservation_preserved":True,"closed_attempt_replay_denied":True,
            "historical_attempt_tamper_denied":True,"live_pve_verified":False}))
        def recover_marker(folder,kind,pointer):
            inbox=directory(folder/"recovery-inbox")
            def rc(command,*args,ok=True):
                raw=run(["/usr/bin/python3","-I","-B",bootstrap/"ops/native/native_transition.py",
                         command,"--kind",kind,"--fixture",folder,*args],ok=ok)
                return json.loads(raw)
            sha=rc("review","--confirm","REVIEW:"+d.digest(pointer))["recovery_sha256"]
            raw=(inbox/"unsigned-recovery.json").read_bytes()
            def sign_with(namespace):
                msg=keys/("recovery-"+secrets.token_hex(6))
                write(msg,raw)
                system(["/usr/bin/ssh-keygen","-Y","sign","-f",keys/"approval","-n",namespace,msg])
                write(inbox/"recovery.json",raw)
                write(inbox/"recovery.sig",Path(str(msg)+".sig").read_bytes())
            sign_with(a.NAMESPACE)
            rc("complete","--confirm","COMPLETE:"+sha,ok=False)
            sign_with(transition.RECOVERY_NAMESPACE)
            result=rc("complete","--confirm","COMPLETE:"+sha)
            assert result["status"]=="PUBLISHED_MARKER_RECOVERED" and result["pointer_changed"] is False
            rc("complete","--confirm","COMPLETE:"+sha,ok=False)
        def interrupt_marker(original,marker):
            def wrapped(path,raw):
                if path==marker:
                    raise OSError("disposable interruption before final marker")
                return original(path,raw)
            return wrapped
        # Interrupt actual desired transaction after pointer publication, not
        # by deleting a committed record. Separate new recovery signature.
        rec,rt=setup(a.snapshot(initial,None))
        sha,_=prepare(rec,first)
        cli(rec,"stage","--confirm","STAGE:"+sha)
        marker=rec/"generation-1.committed.json"
        with patch.object(a.op,"private_new",side_effect=interrupt_marker(a.op.private_new,marker)):
            try:a.operate(rec,bootstrap,"commit","COMMIT:"+sha,fixture=True)
            except OSError:pass
            else:raise AssertionError("fixture did not interrupt")
        assert not marker.exists()
        assert a.read_doc(rec/"active.json")==a.snapshot(first["candidate_state"],None)
        recover_marker(rec,"desired",a.read_doc(rec/"active.json"))
        assert marker.is_file() and (rec/"generation-1.recovery/approval.sig").is_file()
        assert cli(rec,"status")["status"]=="READY_FOR_SEPARATE_APPROVAL"
        # Review-only trust rotation: real old and new Ed25519 signatures and
        # exact same Kit, no trust files altered in the active store.
        newkey=keys/"new-approval"
        system(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",newkey])
        oldanchors=directory(root/"old-anchors")
        newanchors=directory(root/"new-anchors")
        for role,raw in anchors.items():
            write(oldanchors/(role+"-allowed-signers"),raw)
            write(newanchors/(role+"-allowed-signers"),raw)
        newraw=a.IDENTITY.encode()+b" "+b" ".join(newkey.with_suffix(".pub").read_bytes().split()[:2])+b"\n"
        write(newanchors/"approval-allowed-signers",newraw)
        nexttrust={**rt,"approval_signer_sha256":kit.sha(newraw)}
        prior=a.read_doc(rec/"active.json")
        migration=transition.migration_document(prior,rt,nexttrust,now=int(time.time()),expires=int(time.time())+300)
        signatures=[]
        for key in (keys/"approval",newkey):
            msg=keys/("migration-"+secrets.token_hex(6))
            write(msg,migration)
            system(["/usr/bin/ssh-keygen","-Y","sign","-f",key,"-n",transition.MIGRATION_NAMESPACE,msg])
            sig=Path(str(msg)+".sig");sig.chmod(0o600)
            signatures.append(sig)
        assert transition.verify_migration(migration,prior,rt,nexttrust,bootstrap,bootstrap,oldanchors,newanchors,
                *signatures,now=int(time.time()))["status"]=="DUAL_SIGNED_MIGRATION_REVIEW_ONLY"
        try:transition.verify_migration(migration,prior,rt,nexttrust,bootstrap,bootstrap,oldanchors,newanchors,
                signatures[0],signatures[0],now=int(time.time()))
        except ValueError:pass
        else:raise AssertionError("missing new approval accepted")
        print(json.dumps({"actual_signed_desired_marker_recovery":True,"wrong_recovery_namespace_denied":True,
              "recovery_replay_denied":True,"actual_dual_signed_trust_migration_review":True,
              "old_new_approval_separation_verified":True,"runtime_migration_applied":False,"live_pve_verified":False}))
        folder,trust=setup(a.snapshot(initial,None))
        sha,ev=prepare(folder,first,key="control")
        cli(folder,"verify",ok=False)
        sha,ev=prepare(folder,first)
        assert cli(folder,"verify")["status"]=="INDEPENDENT_SIGNATURE_VERIFIED"
        cli(folder,"stage","--confirm","STAGE:"+sha)
        cli(folder,"stage","--confirm","STAGE:"+sha,ok=False)
        assert cli(folder,"status")["status"]=="RECOVERY_REQUIRED"
        cli(folder,"commit","--confirm","COMMIT:"+sha)
        assert json.loads((folder/"active.json").read_bytes())["state"]==first["candidate_state"]
        assert cli(folder,"status")["generation"]==1
        assert cli(folder,"status")["status"]=="READY_FOR_SEPARATE_APPROVAL"
        cli(folder,"commit","--confirm","COMMIT:"+sha,ok=False)
        # Second signed generation rotates identity credentials; third revokes.
        rotated={**g,"certificate_sha256":"4"*64,"credential_id":"5"*64,"address":"10.2.0.6"}
        second=make(first["candidate_state"],inventory(guest(rotated)),intent(action("ROTATE",g,rotated)))
        sha,_=prepare(folder,second)
        cli(folder,"stage","--confirm","STAGE:"+sha)
        cli(folder,"commit","--confirm","COMMIT:"+sha)
        assert g["credential_id"] in second["candidate_state"]["retired_credentials"]
        third=make(second["candidate_state"],inventory(),intent(action("REVOKE",rotated)))
        sha,_=prepare(folder,third)
        cli(folder,"stage","--confirm","STAGE:"+sha)
        cli(folder,"commit","--confirm","COMMIT:"+sha)
        assert cli(folder,"status")["generation"]==3
        assert (folder/"generation-1.staged/prior.json").is_file()
        # Tamper and observed drift consume the signed commit attempt.
        for scenario in ("tamper","drift"):
            failed,_=setup(a.snapshot(initial,None))
            sha,ev=prepare(failed,first)
            cli(failed,"stage","--confirm","STAGE:"+sha)
            file=(failed/"generation-1.staged/candidate.json" if scenario=="tamper" else failed/"evidence.json")
            saved=file.read_bytes()
            write(file,b"{}" if scenario=="tamper" else {**ev,"inventory":inventory(guest(g,status="stopped"))})
            cli(failed,"commit","--confirm","COMMIT:"+sha,ok=False)
            assert (failed/"generation-1.started.json").exists()
            assert json.loads((failed/"active.json").read_bytes())==a.snapshot(initial,None)
            write(file,saved)
            cli(failed,"commit","--confirm","COMMIT:"+sha,ok=False)
            assert cli(failed,"status")["status"]=="RECOVERY_REQUIRED"
        # Real nonroot guest-local material check, exact account, cert/key,
        # mutual CA direction and IP SAN. No service is installed.
        user=pwd.getpwnam("nobody")
        tls=directory(root/"certificates")
        cert(tls,"guest","serverAuth","10.2.0.5")
        cert(tls,"host","clientAuth")
        guest_root=directory(root/"guest",uid=user.pw_uid,gid=user.pw_gid)
        material=directory(guest_root/"material",uid=user.pw_uid,gid=user.pw_gid)
        index=b"I"*32
        key=b"K"*32
        g={**g,"user":user.pw_name,"certificate_sha256":pin(tls/"guest.crt"),
           "credential_id":n.credential_id(index,key)}
        gplan=make(initial,inventory(guest(g)),{**intent(action("ADD",g,g)),
                   "host_certificate_sha256":pin(tls/"host.crt")})
        write(guest_root/"plan.json",gplan,user.pw_uid,user.pw_gid)
        guestdoc=u.render_guest_review(gplan,"lxc","101",pin(tls/"host.crt"))["guest.json"]
        for name,data in {"guest.json":guestdoc,"guest.key":key,"host-ca.crt":(tls/"host.crt").read_bytes(),
           "server.crt":(tls/"guest.crt").read_bytes(),"server.key":(tls/"guest.key").read_bytes(),
           "guest-ca.crt":(tls/"guest.crt").read_bytes(),"host-client.crt":(tls/"host.crt").read_bytes()}.items():
            write(material/name,data,user.pw_uid,user.pw_gid)
        # Runtime requires root-owned ancestors; separate private plan and
        # guest material directly below a protected root-owned parent.
        local=directory(root/"local-guest-material",uid=user.pw_uid,gid=user.pw_gid)
        for f in material.iterdir():write(local/f.name,f.read_bytes(),user.pw_uid,user.pw_gid)
        args=["/usr/bin/python3","-I","-B",bootstrap/"ops/native/native_provisioning.py","guest-material",
              "--plan",guest_root/"plan.json","--material",local,"--kit",bootstrap,
              "--commit",source["commit"],"--manifest-sha256",source["manifest_sha256"],"--type","lxc","--vmid","101"]
        result=json.loads(run(args,uid=user.pw_uid,gid=user.pw_gid))
        assert result["local_certificate_chain_verified"] and result["local_key_pair_verified"]
        assert not result["actual_guest_identity_verified"]
        write(local/"server.key",(tls/"host.key").read_bytes(),user.pw_uid,user.pw_gid)
        run(args,uid=user.pw_uid,gid=user.pw_gid,ok=False)
        host=directory(root/"host-material")
        for name,data in {"host.json":d.policy_documents(gplan)["host.json"],"ledger.key":b"L"*32,
                "lxc-101.key":key,"guest-ca.crt":(tls/"guest.crt").read_bytes(),
                "client.crt":(tls/"host.crt").read_bytes(),"client.key":(tls/"host.key").read_bytes()}.items():write(host/name,data)
        assert n.host_material(gplan,host,now=int(time.time()),index=index)["credential_ids_key_bound"]
        write(host/"lxc-101.key",b"L"*32)
        try:n.host_material(gplan,host,now=int(time.time()),index=index)
        except ValueError:pass
        else:raise AssertionError("duplicate HMAC key accepted")
        # Actual disposable HTTPS endpoint. Fixed GET paths and no redirects.
        cert(tls,"pbs","serverAuth","127.0.0.1")
        token="PBSAPIToken=fixture@pbs!audit:fixture-0123456789"
        seen=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                seen.append(self.path)
                if self.headers.get("Authorization")!=token:
                    self.send_error(403);return
                allowed={"/api2/json/version","/api2/json/admin/verify","/api2/json/admin/gc",
                         "/api2/json/admin/prune","/api2/json/admin/datastore/backup/snapshots"}
                if self.path not in allowed:self.send_error(404);return
                data={"data":{"version":server.family}} if self.path.endswith("/version") else {"data":[]}
                raw=json.dumps(data).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls/"pbs.crt",tls/"pbs.key")
        server.socket=context.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            pb={"schema":"pve-deepaudit-native-pbs-v2","url":"https://127.0.0.1:"+str(server.server_port),
                "snapshot_targets":["backup"],"namespace_children":False}
            pbplan=make(initial,inventory(pbs_count=1),intent(pbs_action="REGISTER",pbs_profile=pb))
            pbdir=directory(root/"pbs-material")
            write(pbdir/"profile.json",pb);write(pbdir/"token",(token+"\n").encode());write(pbdir/"ca.crt",(tls/"pbs.crt").read_bytes())
            for version in ("4.0.20","4.2.15"):
                server.family=version
                info=n.pbs_material(pbplan,pbdir,now=int(time.time()),probe=True)
                assert info["tls_endpoint"]=="VERIFIED" and info["scope_gets_ok"]==4 and info["scope_gets_failed"]==0,info
                assert not info["restore_proven"] and not info["all_datastores_visible_proven"]
            write(pbdir/"token",b"PBSAPIToken=fixture@pbs!audit:wrong-0123456789\n")
            assert n.pbs_material(pbplan,pbdir,now=int(time.time()),probe=True)["token_scope"]=="DENIED"
            write(pbdir/"ca.crt",(tls/"guest.crt").read_bytes())
            assert n.pbs_material(pbplan,pbdir,now=int(time.time()),probe=True)["tls_endpoint"]=="UNKNOWN"
            assert set(seen)<={"/api2/json/version","/api2/json/admin/verify","/api2/json/admin/gc",
                         "/api2/json/admin/prune","/api2/json/admin/datastore/backup/snapshots"}
            # Independent signed PBS register / KEEP / REVOKE state transitions.
            pf,_=setup(a.snapshot(initial,None))
            sha,_=prepare(pf,pbplan);cli(pf,"stage","--confirm","STAGE:"+sha);cli(pf,"commit","--confirm","COMMIT:"+sha)
            keep=make(pbplan["candidate_state"],inventory(pbs_count=1),intent())
            sha,_=prepare(pf,keep);cli(pf,"stage","--confirm","STAGE:"+sha);cli(pf,"commit","--confirm","COMMIT:"+sha)
            assert json.loads((pf/"active.json").read_bytes())["pbs_profile"]==pb
            revoke=make(keep["candidate_state"],inventory(),intent(pbs_action="REVOKE"))
            sha,_=prepare(pf,revoke);cli(pf,"stage","--confirm","STAGE:"+sha);cli(pf,"commit","--confirm","COMMIT:"+sha)
            assert json.loads((pf/"active.json").read_bytes())["pbs_profile"] is None
            # Actual separate signed runtime publication and read-only loader.
            from pve_deepaudit import policy_generation as pg,predeploy_integration as bridge
            from pve_deepaudit import autonomous_runtime as ar,release_management as rm,__version__
            from pve_deepaudit import pbs_readonly as pbs_reader
            import native_activation as activation
            from concurrent.futures import ThreadPoolExecutor
            from datetime import datetime,timezone
            from test_guest_evidence_import_p0_1 import fixture as guest_fixture
            import socket

            collection=kit.canonical({"schema":"pve-deepaudit-guest-collection-policy-v1",
                                      "python_roots":[],"docker_inventory":False})
            g={**g,"collection_policy_sha256":kit.sha(collection)}
            want={**intent(action("ADD",g,g),pbs_action="REGISTER",pbs_profile=pb),
                  "host_certificate_sha256":pin(tls/"host.crt")}
            combined=make(initial,inventory(guest(g),pbs_count=1),want)
            write(guest_root/"plan.json",combined,user.pw_uid,user.pw_gid)
            write(local/"server.key",(tls/"guest.key").read_bytes(),user.pw_uid,user.pw_gid)
            # Build the ephemeral signed release from the exact independently
            # verified Kit, then render the same deployment package bytes.
            release=root/"guest-release"
            rm.build_bundle(bootstrap,release,source["commit"],__version__,keys/"release",verify_git=False)
            d.op.bundle_matches_kit(release,bootstrap)
            anchor=guest_root/"release-allowed-signers"
            write(anchor,anchors["release"],user.pw_uid,user.pw_gid)
            verify_anchor=keys/"release-allowed-signers"
            write(verify_anchor,anchors["release"])
            verified=rm.verify_bundle(release,verify_anchor)
            pkg=directory(guest_root/"package",uid=user.pw_uid,gid=user.pw_gid)
            payloads={"release/"+k:v for k,v in d.release_payloads(release,verified["manifest_sha256"]).items()}
            payloads.update({"review/"+k:v for k,v in u.guest_review_payloads(combined,"lxc","101").items()})
            payloads["review/collection.json"]=collection
            binding_doc=d.guest_package_binding(combined,"lxc","101",verified,kit.sha(anchors["release"]),now=int(time.time()))
            manifest=d.package_manifest(binding_doc,payloads)
            payloads["deployment-manifest.json"]=kit.canonical(manifest)
            dirs={Path(name).parent for name in payloads if Path(name).parent!=Path(".")}
            dirs|={p for name in payloads for p in Path(name).parents if p!=Path(".")}
            for subdir in sorted(dirs,key=lambda p:(len(p.parts),str(p))):
                directory(pkg/subdir,uid=user.pw_uid,gid=user.pw_gid)
            for name,raw in payloads.items():write(pkg/name,raw,user.pw_uid,user.pw_gid)
            guest_args=list(args);guest_args[4]="guest-ready"
            guest_args+=["--package",pkg,"--package-manifest-sha256",d.digest(manifest),
                         "--release-signers",anchor,"--signer-sha256",kit.sha(anchors["release"])]
            ready=json.loads(run(guest_args,uid=user.pw_uid,gid=user.pw_gid))
            assert ready["local_collection_policy_checked"] and ready["package_sha256"]==d.digest(manifest)
            assert ready["service_installed"] is False and ready["hmac_pair_verified"] is False
            write(pkg/"review/collection.json",b"{}",user.pw_uid,user.pw_gid)
            run(guest_args,uid=user.pw_uid,gid=user.pw_gid,ok=False)
            write(pkg/"review/collection.json",collection,user.pw_uid,user.pw_gid)
            write(pbdir/"token",(token+"\n").encode());write(pbdir/"ca.crt",(tls/"pbs.crt").read_bytes())
            pbready=n.pbs_material(combined,pbdir,now=int(time.time()),probe=True)
            assert pbready["token_scope"]=="REQUESTED_BASELINE_GETS_OK"
            root_store,rt=setup(a.snapshot(initial,None))
            ainbox=directory(root_store/"activation-inbox")
            cfg=root_store/"runtime-config.json"
            write(root_store/"credential-index.key",index)
            write(cfg,{"schema":u.P+"runtime-config-v1","installation_id":rt["installation_id"],
                       "trust_sha256":d.digest(rt),"approval_signer_sha256":rt["approval_signer_sha256"],
                       "index_tag":pg.index_tag(index)})
            def desired_commit(plan,**kwargs):
                sha,_=prepare(root_store,plan,**kwargs)
                cli(root_store,"stage","--confirm","STAGE:"+sha)
                cli(root_store,"commit","--confirm","COMMIT:"+sha)
            def materials(plan,guest_key,guest_cert,pbs_profile=None,*,attempt=1):
                gen=plan["candidate_state"]["generation"]
                stem="material-generation-"+str(gen)+(("-attempt-"+str(attempt)) if attempt>1 else "")
                base=directory(root_store/stem)
                hd=directory(base/"guest-transport")
                rows=plan["candidate_state"]["bindings"]
                for name,data in {"host.json":d.policy_documents(plan)["host.json"],
                    "ledger.key":b"L"*32,"guest-ca.crt":guest_cert.read_bytes(),
                    "client.crt":(tls/"host.crt").read_bytes(),"client.key":(tls/"host.key").read_bytes()}.items():write(hd/name,data)
                if rows:write(hd/"lxc-101.key",guest_key)
                if pbs_profile is not None:
                    pd=directory(base/"pbs-readonly")
                    write(pd/"profile.json",pbs_profile)
                    write(pd/"token",(token+"\n").encode())
                    write(pd/"ca.crt",(tls/"pbs.crt").read_bytes())
                return base
            def ac(command,*args,ok=True):
                out=run(["/usr/bin/python3","-I","-B",bootstrap/"ops/native/native_activation.py",
                         command,"--fixture",root_store,*args],ok=ok)
                value=json.loads(out)
                assert value["installation_authorized"] is False and value["automatic_deployment_enabled"] is False
                return value
            def activation_review(*,wrong_namespace=False):
                for f in ("unsigned-activation.json","activation.json","activation.sig"):
                    if (ainbox/f).exists():(ainbox/f).unlink()
                active=a.read_doc(root_store/"active.json")
                review=ac("review","--confirm","REVIEW:"+d.digest(active))
                raw=(ainbox/"unsigned-activation.json").read_bytes()
                def sign_with(namespace):
                    msg=keys/("activation-"+secrets.token_hex(6))
                    write(msg,raw)
                    system(["/usr/bin/ssh-keygen","-Y","sign","-f",keys/"approval","-n",namespace,msg])
                    write(ainbox/"activation.json",raw)
                    write(ainbox/"activation.sig",Path(str(msg)+".sig").read_bytes())
                if wrong_namespace:
                    sign_with(a.NAMESPACE)
                    ac("verify",ok=False)
                sign_with(activation.NAMESPACE)
                assert ac("verify")["approval_sha256"]==review["approval_sha256"]
                return review["approval_sha256"]
            def publish(sha):
                ac("stage","--confirm","STAGE:"+sha)
                ac("commit","--confirm","COMMIT:"+sha)
                ac("commit","--confirm","COMMIT:"+sha,ok=False)
            def blocked(fn):
                try:fn()
                except (OSError,ValueError,RuntimeError):return
                raise AssertionError("unsafe runtime generation accepted")
            desired_commit(combined,guest_ready=[{"type":"lxc","vmid":"101","binding_sha256":d.digest(g),
                "package_sha256":ready["package_sha256"],"local_preparation_sha256":d.digest(ready)}],
                pbs_ready={"profile_sha256":u.pbs_digest(pb),"local_preparation_sha256":d.digest(pbready)})
            mat=materials(combined,key,tls/"guest.crt",pb)
            with patch.object(pg,"AUTHORITY_ROOT",root_store),patch.object(pg,"RUNTIME_CONFIG",cfg):
                blocked(lambda:pg.resolve_roots(root/"legacy-host",root/"legacy-pbs"))
                actsha=activation_review(wrong_namespace=True)
                ac("stage","--confirm","STAGE:"+actsha)
                marker=root_store/"activation-1.committed.json"
                with patch.object(a.op,"private_new",side_effect=interrupt_marker(a.op.private_new,marker)):
                    try:activation.operate(root_store,bootstrap,"commit","COMMIT:"+actsha,fixture=True)
                    except OSError:pass
                    else:raise AssertionError("fixture did not interrupt runtime publication")
                assert not marker.exists()
                blocked(lambda:pg.resolve_roots(None,None))
                recover_marker(root_store,"activation",a.read_doc(root_store/"runtime-active.json"))
                assert marker.is_file() and (root_store/"activation-1.recovery/approval.sig").is_file()
                ac("commit","--confirm","COMMIT:"+actsha,ok=False)
                print(json.dumps({"actual_signed_activation_marker_recovery":True,
                    "incomplete_runtime_denied":True,"runtime_policy_recovery_fixture_only":True}))
                gen1=(root_store/"runtime-active.json").read_bytes()
                assert ac("status")["generation"]==1
                assert pg.resolve_roots(None,None)==(mat/"guest-transport",mat/"pbs-readonly")
                # Real host loader uses signed generation, actual mutual TLS
                # and HMAC envelope exchange over local socketpair.
                challenge=directory(root/"challenges")
                with patch.object(bridge,"CHALLENGE_ROOT",challenge):
                    endpoints,ledger,client=bridge._host_tls_policy()
                    ep=endpoints[("lxc","101")]
                    assert ep["pin"]==g["certificate_sha256"] and ep["key"]==key
                    guest_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    guest_context.verify_mode=ssl.CERT_REQUIRED
                    guest_context.load_verify_locations(cafile=str(tls/"host.crt"))
                    guest_context.load_cert_chain(tls/"guest.crt",tls/"guest.key")
                    left,right=socket.socketpair()
                    with left,right,ThreadPoolExecutor(max_workers=1) as pool:
                        def serve():
                            with guest_context.wrap_socket(left,server_side=True) as conn:
                                bridge.tls_guest_reply(conn,pin(tls/"host.crt"),("lxc","101"),key,
                                    lambda:guest_fixture(when=datetime.now(timezone.utc)))
                        job=pool.submit(serve)
                        with client.wrap_socket(right,server_hostname=g["address"]) as conn:
                            nonce,envelope=bridge.request_guest_tls(conn,ep["pin"],ledger,("lxc","101"),"a"*32,ep["key"])
                        job.result(timeout=15)
                    assert json.loads(envelope)["guest"]=={"type":"lxc","vmid":"101"}
                config=ar.load_native_pbs_config()
                assert config["token_file"]==str(mat/"pbs-readonly/token")
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations(cafile=config["ca_file"])
                data,_=pbs_reader._get_json(config["url"],"version",pbs_reader._token(Path(config["token_file"])),ctx,5)
                assert data["version"]=="4.2.15"
                write(mat/"guest-transport/lxc-101.key",b"Z"*32)
                blocked(lambda:pg.resolve_roots(None,None))
                write(mat/"guest-transport/lxc-101.key",key)
                cert(tls,"rotated","serverAuth","10.2.0.6")
                key2=b"R"*32
                g2={**g,"address":"10.2.0.6","certificate_sha256":pin(tls/"rotated.crt"),
                    "credential_id":pg.credential_id(index,key2)}
                change=make(combined["candidate_state"],inventory(guest(g2),pbs_count=1),
                      {**intent(action("ROTATE",g,g2)),"host_certificate_sha256":pin(tls/"host.crt")})
                desired_commit(change)
                failed_material=materials(change,key2,tls/"rotated.crt",pb)
                old_sha=activation_review()
                old_doc=a.read_doc(ainbox/"activation.json")
                old_sig=(ainbox/"activation.sig").read_bytes()
                ac("stage","--confirm","STAGE:"+old_sha)
                # Corrupt only candidate material after its exact signed approval.
                write(failed_material/"guest-transport/lxc-101.key",b"Z"*32)
                ac("commit","--confirm","COMMIT:"+old_sha,ok=False)
                assert (root_store/"runtime-active.json").read_bytes()==gen1
                assert pg.resolve_roots(None,None)==(mat/"guest-transport",mat/"pbs-readonly")
                ri=root_store/"recovery-inbox"
                write(ri/"original-approval.sig",old_sig)
                close_at=old_doc["expires"]+1
                def close_activation(command,confirmation,at=close_at):
                    return transition.close_activation_failure(root_store,bootstrap,command,confirmation,fixture=True,now=at)
                review=close_activation("failure-review","REVIEW:"+d.digest(a.read_doc(root_store/"runtime-active.json")))
                raw=(ri/"unsigned-failure.json").read_bytes()
                msg=keys/("activation-failure-"+secrets.token_hex(6))
                write(msg,raw)
                system(["/usr/bin/ssh-keygen","-Y","sign","-f",keys/"approval","-n",transition.RECOVERY_NAMESPACE,msg])
                write(ri/"failure.json",raw);write(ri/"failure.sig",Path(str(msg)+".sig").read_bytes())
                confirmation="CLOSE:"+review["failure_sha256"]
                assert close_activation("failure-close",confirmation,close_at+10)["status"]=="UNPUBLISHED_ACTIVATION_FAILURE_CLOSED"
                blocked(lambda:close_activation("failure-close",confirmation))
                assert (root_store/"runtime-active.json").read_bytes()==gen1
                assert a.read_doc(root_store/"activation-2.reserved.json")==old_doc
                assert pg.resolve_roots(None,None)==(mat/"guest-transport",mat/"pbs-readonly")
                blocked(lambda:activation.operate(root_store,bootstrap,"stage","STAGE:"+old_sha,fixture=True,now=close_at))
                for f in ("unsigned-activation.json","activation.json","activation.sig"):
                    (ainbox/f).unlink()
                completion=root_store/"activation-2.failed/completed.json"
                original_completion=a.read_doc(completion)
                write(completion,{**original_completion,"closed_at":close_at})
                early_time=close_at+2
                early_material=materials(change,key2,tls/"rotated.crt",pb,attempt=2)
                early_evidence=a.evidence_for_review(change,early_time,readiness(change),None)
                write(root_store/"evidence.json",early_evidence)
                blocked(lambda:activation.operate(root_store,bootstrap,"review",
                    "REVIEW:"+d.digest(a.read_doc(root_store/"active.json")),fixture=True,now=close_at+11))
                write(completion,original_completion)
                retry_time=close_at+301
                # New independent observation and a new material directory;
                # preserve all failed bytes and the still-active prior runtime.
                mat2=early_material
                fresh=a.evidence_for_review(change,retry_time,readiness(change),None)
                write(root_store/"evidence.json",fresh)
                retry_review=activation.operate(root_store,bootstrap,"review",
                    "REVIEW:"+d.digest(a.read_doc(root_store/"active.json")),fixture=True,now=retry_time)
                raw=(ainbox/"unsigned-activation.json").read_bytes()
                retry_doc=json.loads(raw)
                assert retry_doc["attempt"]==2 and retry_doc["evidence_sha256"]==d.digest(fresh)
                msg=keys/("activation-retry-"+secrets.token_hex(6))
                write(msg,raw)
                system(["/usr/bin/ssh-keygen","-Y","sign","-f",keys/"approval","-n",activation.NAMESPACE,msg])
                write(ainbox/"activation.json",raw);write(ainbox/"activation.sig",Path(str(msg)+".sig").read_bytes())
                retry_sha=retry_review["approval_sha256"]
                activation.operate(root_store,bootstrap,"stage","STAGE:"+retry_sha,fixture=True,now=retry_time+1)
                activation.operate(root_store,bootstrap,"commit","COMMIT:"+retry_sha,fixture=True,now=retry_time+2)
                assert pg.resolve_roots(None,None)==(mat2/"guest-transport",mat2/"pbs-readonly")
                assert a.read_doc(root_store/"activation-2-attempt-2.committed.json")==retry_doc
                assert (failed_material/"guest-transport/lxc-101.key").read_bytes()==b"Z"*32
                write(failed_material/"guest-transport/lxc-101.key",b"Y"*32)
                blocked(lambda:pg.resolve_roots(None,None))
                write(failed_material/"guest-transport/lxc-101.key",b"Z"*32)
                assert ac("status")["generation"]==2
                print(json.dumps({"actual_unpublished_activation_closed":True,
                    "previous_populated_runtime_preserved":True,"fresh_activation_after_expiry":True,
                    "activation_completion_time_rollback_denied":True,
                    "failed_secret_material_preserved":True,"failed_material_tamper_denied":True,
                    "live_pve_verified":False}))
                gen2=(root_store/"runtime-active.json").read_bytes()
                write(root_store/"runtime-active.json",gen1)
                blocked(lambda:pg.resolve_roots(None,None))
                write(root_store/"runtime-active.json",gen2)
                rev=make(change["candidate_state"],inventory(),
                    {**intent(action("REVOKE",g2),pbs_action="REVOKE"),"host_certificate_sha256":pin(tls/"host.crt")})
                desired_commit(rev)
                mat3=materials(rev,None,tls/"rotated.crt")
                publish(activation_review())
                assert ac("status")["generation"]==3
                assert pg.resolve_roots(root/"legacy-host",root/"legacy-pbs")== (mat3/"guest-transport",None)
                with patch.object(bridge,"CHALLENGE_ROOT",challenge):
                    assert bridge._host_tls_policy()[0]=={}
                blocked(ar.load_native_pbs_config)
                with patch.object(pg,"RUNTIME_CONFIG",root/"missing-config"):
                    blocked(lambda:pg.resolve_roots(root/"legacy-host",root/"legacy-pbs"))
                # Reused raw HMAC under a new declared ID fails keyed material
                # validation; prior verified generation is preserved.
                reused={**g,"incarnation":"7"*64,"certificate_sha256":"8"*64,
                         "credential_id":"f"*64}
                new=make(rev["candidate_state"],inventory(guest(reused)),
                      {**intent(action("ADD",reused,reused)),"host_certificate_sha256":pin(tls/"host.crt")})
                desired_commit(new)
                materials(new,key,tls/"guest.crt")
                ac("review","--confirm","REVIEW:"+d.digest(a.read_doc(root_store/"active.json")),ok=False)
                assert ac("status")["generation"]==3
            print(json.dumps({"actual_signed_runtime_publication":True,"runtime_generations_committed":3,
                   "actual_runtime_guest_loader_and_mtls":True,"actual_runtime_pbs_loader_and_get":True,
                   "actual_guest_ready_package_and_credentials":True,"wrong_namespace_denied":True,
                   "active_material_tamper_denied":True,"prior_pointer_restore_denied":True,
                   "revocation_no_legacy_fallback":True,"retired_raw_hmac_reuse_denied":True,
                   "production_runtime_policy_applied":False,"live_pve_verified":False}))
        finally:
            server.shutdown();server.server_close();thread.join(timeout=5)
        print(json.dumps({"actual_independent_ed25519_approval":True,"wrong_signer_denied":True,
             "actual_root_authority_cli":True,"signed_generations_committed":6,
             "tamper_and_drift_consumed":True,"replay_denied":True,"prior_retained":True,
             "actual_nonroot_guest_material":True,"wrong_key_pair_denied":True,
             "keyed_credential_id_checked":True,"duplicate_hmac_denied":True,
             "actual_loopback_pbs_tls_4_0_4_2":True,"wrong_token_and_ca_denied":True,
             "pbs_keep_revoke_verified":True,"runtime_policy_applied":False,"live_pve_verified":False}))
    finally:
        for folder in stores:shutil.rmtree(folder)
        shutil.rmtree(root)

if __name__=="__main__":main(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
