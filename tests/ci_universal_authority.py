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
        def prepare(folder,plan,*,key="approval"):
            inbox=folder/"inbox"
            # Test simulates the operator supplying a new exact inbox after a
            # successful generation; never touches any reservation or ledger.
            for f in ("plan.json","unsigned-approval.json","approval.json","approval.sig"):
                path=inbox/f
                if path.exists():path.unlink()
            write(inbox/"plan.json",plan)
            pb=None if plan["intent"]["pbs_action"] not in ("REGISTER","REPLACE") else {
                "profile_sha256":plan["candidate_state"]["pbs_profile_sha256"],"local_preparation_sha256":"c"*64}
            ev=a.evidence_for_review(plan,int(time.time()),readiness(plan),pb)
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
