"""Actual loopback read-only SFTP transport; disposable GitHub-hosted CI only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import subprocess
import sys
import time
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"ops/native"))
import native_kit as kit


def call(args,**kwargs):
    return subprocess.run([str(x) for x in args],stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=100,check=True,**kwargs)


def main(kit_source,pins_path):
    assert os.geteuid()==os.getegid()==0 and not Path("/etc/pve").exists()
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    pins=json.loads(pins_path.read_bytes())
    root=Path("/run")/("pve-deepaudit-sftp-ci-"+secrets.token_hex(6))
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    server=root/"server";server.mkdir(mode=0o700)
    public=root/"public";public.mkdir(mode=0o755);public.chmod(0o755)
    user="pvesftp"+secrets.token_hex(4)
    receiver="pvercv"+secrets.token_hex(4)
    users=[];daemon=None;added_sshd=False
    try:
        for name in (user,receiver):
            call(["/usr/sbin/useradd","--system","--no-create-home","--home-dir",root/"nonexistent",
                  "--shell","/bin/sh","--password","x",name]);users.append(name)
        account=pwd.getpwnam(receiver)
        uid,gid=account.pw_uid,account.pw_gid
        assert uid!=0 and gid!=0
        workspace=root/"receiver";workspace.mkdir(mode=0o700);os.chown(workspace,uid,gid)
        bootstrap=root/"kit"
        shutil.copytree(kit_source,bootstrap)
        for current,dirs,files in os.walk(bootstrap):
            Path(current).chmod(0o755)
            for name in files:(Path(current)/name).chmod(0o644)
        for name in ("host","wrong-host","client"):
            call(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",server/name])
        authorized=public/"authorized_keys"
        authorized.write_text("restrict "+(server/"client.pub").read_text())
        authorized.chmod(0o644)
        identity=workspace/"identity"
        identity.write_bytes((server/"client").read_bytes());identity.chmod(0o600);os.chown(identity,uid,gid)
        def anchor(name):
            path=workspace/(name+".pub")
            path.write_bytes((server/(name+".pub")).read_bytes())
            path.chmod(0o600);os.chown(path,uid,gid)
            blob=base64.b64decode(path.read_bytes().split()[1])
            return path,"SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        host,pin=anchor("host")
        wrong,wrong_pin=anchor("wrong-host")
        archive=public/"Native-Install-Kit-REVIEW-ONLY.zip"
        with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED) as z:
            for path in sorted(kit_source.rglob("*")):
                if path.is_file():z.write(path,"native-kit/"+path.relative_to(kit_source).as_posix())
        archive.chmod(0o644)
        digest=kit.sha(archive.read_bytes())
        tampered=public/"unsafe.zip"
        with zipfile.ZipFile(tampered,"w") as z:z.writestr("native-kit/../../escape","fixture")
        tampered.chmod(0o644)
        with socket.socket() as s:
            s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        config=server/"sshd_config"
        config.write_text("\n".join(["Port "+str(port),"ListenAddress 127.0.0.1",
            "HostKey "+str(server/"host"),"PidFile "+str(server/"pid"),"AuthorizedKeysFile "+str(authorized),
            "StrictModes yes","UsePAM no","PermitRootLogin no","PasswordAuthentication no",
            "KbdInteractiveAuthentication no","PubkeyAuthentication yes","AuthenticationMethods publickey",
            "AllowUsers "+user,"PermitTTY no","DisableForwarding yes","PermitUserRC no",
            "PermitUserEnvironment no","ForceCommand internal-sftp -R","Subsystem sftp internal-sftp",
            "PrintMotd no","LogLevel ERROR"])+"\n")
        if not Path("/run/sshd").exists():
            Path("/run/sshd").mkdir(mode=0o755);added_sshd=True
        call(["/usr/sbin/sshd","-t","-f",config])
        daemon=subprocess.Popen(["/usr/sbin/sshd","-D","-e","-f",str(config)],
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            assert daemon.poll() is None
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=.2):break
            except OSError:time.sleep(.1)
        else:raise AssertionError("loopback sshd unavailable")
        tool=bootstrap/"ops/native/native_remote_transfer.py"
        def run(command,*args,ok=True):
            p=subprocess.run([str(x) for x in ["/usr/bin/python3","-I","-B",tool,command,*args]],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=105,
                user=uid,group=gid,extra_groups=[],env={"PATH":"/usr/bin:/bin","LANG":"C","HOME":str(workspace)})
            assert p.returncode==(0 if ok else 2),(command,p.returncode,p.stdout[-500:],p.stderr[-500:])
            return json.loads(p.stdout)
        def args(name,*,remote=archive,sha=digest,key=host,fingerprint=pin):
            return ["--target",user+"@127.0.0.1","--port",port,"--remote",remote,
                    "--output",workspace/name,"--identity",identity,"--host-key",key,
                    "--host-fingerprint",fingerprint,"--commit",pins["commit"],"--tree",pins["tree"],
                    "--manifest-sha256",pins["manifest_sha256"],"--archive-sha256",sha]
        def attempt(name,*,ok=True,**kwargs):
            a=args(name,**kwargs)
            review=run("review",*a)
            confirmed=[*a,"--confirm","PULL:"+review["request_sha256"]]
            value=run("pull",*confirmed,ok=ok)
            run("pull",*confirmed,ok=False)
            receipt=json.loads((workspace/(name+".transfer")/"result.json").read_bytes())
            if ok:
                assert value["remote_transport_verified"] and not value["installation_authorized"]
                assert kit.verify(workspace/name,pins["commit"],pins["manifest_sha256"])["tree"]==pins["tree"]
            else:
                assert receipt["status"]=="TRANSFER_FAILED_CONSUMED_NO_RETRY"
                assert not (workspace/name).exists()
        attempt("good")
        attempt("wrong-host",key=wrong,fingerprint=wrong_pin,ok=False)
        attempt("wrong-artifact",sha="0"*64,ok=False)
        attempt("missing",remote=public/"missing.zip",ok=False)
        attempt("unsafe",remote=tampered,sha=kit.sha(tampered.read_bytes()),ok=False)
        run("review",*args("bad-pin",fingerprint="SHA256:"+"A"*43),ok=False)
        run("review",*args("path-injection",remote="/incoming/../unsafe.zip"),ok=False)
        assert not (workspace/"bad-pin.transfer").exists()
        assert not (root/"escape").exists() and not (workspace/"escape").exists()
        print(json.dumps({"actual_loopback_pinned_sftp":True,"actual_nonroot_receiver":True,
             "wrong_host_key_denied":True,"independent_fingerprint_mismatch_denied":True,
             "wrong_archive_digest_denied":True,"unsafe_archive_denied":True,"missing_remote_denied":True,
             "exclusive_failure_receipt_and_replay_denied":True,"remote_shell_used":False,
             "remote_writes_performed":False,"production_network_verified":False}))
    finally:
        if daemon is not None and daemon.poll() is None:
            daemon.terminate();daemon.wait(timeout=5)
        for name in reversed(users):call(["/usr/sbin/userdel",name])
        if added_sshd:Path("/run/sshd").rmdir()
        shutil.rmtree(root)

if __name__=="__main__":main(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
