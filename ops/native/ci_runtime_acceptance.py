#!/usr/bin/env python3
"""Actual Native-only disposable OS gates; no PVE or Worker operations."""
from __future__ import annotations
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))
from pve_deepaudit import release_management as rm, __version__

POLICY = {
    "Type": "oneshot", "User": "root", "Group": "root", "UMask": "0077",
    "TimeoutStartSec": "620", "TimeoutStopSec": "15", "KillMode": "control-group",
    "NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes",
    "ReadOnlyPaths": "/run", "SystemCallFilter": "~@mount",
    "PrivateTmp": "yes", "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes", "MemoryMax": "2G", "TasksMax": "128",
    "CPUQuota": "200%",
}


def require_ci():
    if (os.geteuid() != 0 or os.environ.get("GITHUB_ACTIONS") != "true" or
            os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or
            Path("/proc/1/comm").read_text().strip() != "systemd" or
            shutil.which("pveversion") or Path("/etc/pve").exists()):
        raise RuntimeError("Disposable GitHub-hosted Linux only; no PVE")
    unit = (REPO / "ops/native/pve-deepaudit-native.service.example").read_text()
    settings = dict(line.split("=", 1) for line in unit.splitlines()
                    if line and not line.startswith(("#", "[")) and "=" in line)
    assert all(settings.get(k) == v for k, v in POLICY.items()), "Review candidate unit drift"
    assert settings["ReadWritePaths"] == "/var/lib/pve-deepaudit/audits /opt/pve-deepaudit/.release-switch.lock"
    assert "[Install]" not in unit


def call(args, *, timeout=50, check=True):
    result = subprocess.run(args, capture_output=True, text=True, check=False, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError("Disposable command failed: " + result.stderr[-1000:])
    return result


def service(root):
    rw = root / "rw"
    rw.mkdir(mode=0o700)
    ro = root / "readonly"
    ro.write_text("inert")
    probe = root / "probe.py"
    probe.write_text("""import errno, pathlib, sys
root=pathlib.Path(sys.argv[1])
cg=next(x.split(':',2)[2] for x in pathlib.Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::'))
base=pathlib.Path('/sys/fs/cgroup')/cg.lstrip('/')
assert (base/'memory.max').read_text().strip()==str(2*1024**3)
assert (base/'pids.max').read_text().strip()=='128'
q,p=map(int,(base/'cpu.max').read_text().split())
assert q==2*p
assert any(x.split()==['NoNewPrivs:','1'] for x in pathlib.Path('/proc/self/status').read_text().splitlines())
assert not pathlib.Path(sys.argv[2]).exists()
try:
    (root/'readonly').write_text('denied')
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM)
else:
    raise AssertionError('read-only mount write escaped')
(root/'rw'/'verified').write_text('ok')
""")
    timeout_probe = root / "timeout.py"
    timeout_probe.write_text("""import pathlib, subprocess, sys, time
child=subprocess.Popen(['/usr/bin/sleep','60'],start_new_session=True)
(pathlib.Path(sys.argv[1])/'rw'/'pid').write_text(str(child.pid))
time.sleep(60)
""")
    sentinel = Path("/tmp") / ("pve-native-ci-" + secrets.token_hex(8))
    sentinel.write_text("inert")
    unit = "pve-native-ci-" + secrets.token_hex(6)
    def invoke(name, program, limits):
        properties = dict(POLICY)
        properties.update(limits)
        properties["ReadWritePaths"] = str(rw)
        args = ["/usr/bin/systemd-run", "--unit="+name, "--wait", "--collect", "--pipe"]
        args += ["--property="+k+"="+v for k,v in properties.items()]
        return call(args+["/usr/bin/python3","-I","-B",str(program),str(root),str(sentinel)],
                    check=False)
    try:
        first = invoke(unit, probe, {})
        if first.returncode:
            raise RuntimeError("Native service fixture failed: "+first.stderr[-1600:])
        assert (rw/"verified").read_text() == "ok"
        assert ro.read_text() == "inert"
        second = invoke(unit+"-timeout", timeout_probe, {"TimeoutStartSec":"3","TimeoutStopSec":"2"})
        assert second.returncode != 0, "Expected actual service timeout"
        assert (rw/"pid").exists(), "Descendant was not created"
        pid = int((rw/"pid").read_text())
        for _ in range(50):
            proc = Path("/proc")/str(pid)/"stat"
            try:
                if proc.read_text().rsplit(")",1)[1].split()[0] == "Z":
                    break
            except FileNotFoundError:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("Timeout descendant survived cgroup shutdown")
    finally:
        sentinel.unlink(missing_ok=True)
        for name in (unit,unit+"-timeout"):
            call(["/usr/bin/systemctl","stop",name+".service"],check=False)
    return {"actual_systemd":True,"memory_max":2147483648,"tasks_max":128,
            "cpu_quota_percent":200,"no_new_privileges":True,"private_tmp":True,
            "read_only_write_denied":True,"detached_descendant_terminated":True}


def lifecycle(root):
    trust = root / "trust"
    trust.mkdir(mode=0o700)
    def signer(name):
        key = trust / name
        call(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)])
        allowed = trust / (name+"-allowed")
        allowed.write_text("pve-deepaudit-release "+key.with_suffix(".pub").read_text())
        allowed.chmod(0o600)
        return key, allowed
    release_key, release_trust = signer("release")
    control_key, control_trust = signer("control")
    approved = trust / "control-approved"
    control_sha, first_sha, second_sha = "a"*40, "b"*40, "c"*40
    approved.write_text(control_sha+"\n")
    approved.chmod(0o600)
    src = root/"fixture-source"
    package = src/"src"/"pve_deepaudit"
    (package/"data").mkdir(parents=True)
    (package/"cli.py").write_text("def main(): return 0\n")
    (package/"privileged_broker.py").write_text('SCHEMA = "pve-deepaudit-privileged-broker-policy-v1"\n')
    (package/"ssh_gateway.py").write_text('SCHEMA = "pve-deepaudit-ssh-gateway-config-v1"\n')
    (package/"data"/"fixture.json").write_text("{}")
    def bundle(name, version, sha, key):
        (package/"__init__.py").write_text('__version__ = "'+version+'"\n')
        path=root/name
        rid=rm.build_bundle(src,path,sha,version,key,verify_git=False)
        return path,rid
    cb,_=bundle("control-bundle","0.5.43",control_sha,control_key)
    control_next="d"*40
    cb2,_=bundle("control-bundle-next","0.5.44",control_next,control_key)
    first,rid1=bundle("first-bundle","0.5.43",first_sha,release_key)
    second,rid2=bundle("second-bundle","0.5.44",second_sha,release_key)
    with (patch.object(rm,"CONTROL",root/"control"), patch.object(rm,"BASE",root/"native"),
          patch.object(rm,"TRUST",release_trust), patch.object(rm,"CONTROL_TRUST",control_trust),
          patch.object(rm,"CONTROL_APPROVAL",approved)):
        assert rm.native_control_stage(cb,control_sha,"STAGE-CONTROL:"+control_sha)["staged"]
        assert rm.verify_bundle(rm.CONTROL,control_trust,require_root_owned=True)["commit"]==control_sha
        try:
            rm.native_control_stage(cb,control_sha,"STAGE-CONTROL:"+control_sha)
        except rm.ReleaseDenied:
            pass
        else:
            raise AssertionError("Control overwrite accepted")
        with patch.object(rm,"stage_release",side_effect=rm.ReleaseDenied("fixture interruption")):
            try:
                rm.native_initial_stage(first,first_sha,"STAGE-NATIVE:"+first_sha)
            except rm.ReleaseDenied:
                pass
            else:
                raise AssertionError("Injected initial stage failure accepted")
        assert not rm.BASE.exists()
        assert not list(root.glob(".native-initial-*"))
        assert rm.native_initial_stage(first,first_sha,"STAGE-NATIVE:"+first_sha)["staged"]
        assert not (rm.BASE/"active").is_symlink()
        assert rm.native_switch(rid1,expected_current="none",confirmation="SWITCH:"+rid1,action="activate")["active"]==rid1
        rm.stage_release(second,release_trust,base=rm.BASE)
        with rm.native_release_session(first_sha,base=rm.BASE,trusted_signers=release_trust):
            try:
                rm.native_switch(rid2,expected_current=rid1,confirmation="SWITCH:"+rid2,action="activate")
            except rm.ReleaseDenied:
                pass
            else:
                raise AssertionError("Switch during audit accepted")
        assert rm.native_switch(rid2,expected_current=rid1,confirmation="SWITCH:"+rid2,action="activate")["active"]==rid2
        assert rm.native_switch(rid1,expected_current=rid2,confirmation="SWITCH:"+rid1,action="rollback")["active"]==rid1
        assert rm.native_deactivate(rid1,"DEACTIVATE:"+rid1)["active"]=="none"
        assert (rm.BASE/"releases"/rid1).is_dir()
        # Separately approved control update and exact rollback via retained bundle.
        approved.write_text(control_next+"\n")
        assert rm.native_control_transition("replace",control_sha,control_next,
            "CONTROL:replace:"+control_sha+":"+control_next,cb2)["status"]=="CONTROL_SELECTED"
        assert rm.verify_bundle(rm.CONTROL,control_trust,require_root_owned=True)["commit"]==control_next
        old=rm.CONTROL.parent/(rm.CONTROL.name+"-retained-"+control_sha)
        assert rm.verify_bundle(old,control_trust,require_root_owned=True)["commit"]==control_sha
        assert rm.native_control_transition("retire",control_next,control_next,
            "CONTROL:retire:"+control_next+":"+control_next)["status"]=="CONTROL_RETIRED"
        assert not rm.CONTROL.exists()
        approved.write_text(control_sha+"\n")
        assert rm.native_control_transition("restore","none",control_sha,
            "CONTROL:restore:none:"+control_sha)["status"]=="CONTROL_SELECTED"
        assert rm.verify_bundle(rm.CONTROL,control_trust,require_root_owned=True)["commit"]==control_sha
        assert (rm.CONTROL.parent/(rm.CONTROL.name+"-retained-"+control_next)).is_dir()
        # Recovery from an interrupted replacement: approved new source is staged,
        # old signed control retained, active path absent. Restore old exact SHA.
        approved.write_text(control_next+"\n")
        with patch.object(rm,"_sync_directory",side_effect=RuntimeError("injected retirement interruption")):
            try:
                rm.native_control_transition("retire",control_sha,control_sha,
                    "CONTROL:retire:"+control_sha+":"+control_sha)
            except rm.ReleaseDenied:
                pass
            else:
                raise AssertionError("Unapproved old-control retirement accepted")
        approved.write_text(control_sha+"\n")
        with patch.object(rm,"_sync_directory",side_effect=RuntimeError("injected retirement interruption")):
            try:
                rm.native_control_transition("retire",control_sha,control_sha,
                    "CONTROL:retire:"+control_sha+":"+control_sha)
            except RuntimeError:
                pass
            else:
                raise AssertionError("Injected interruption not observed")
        assert not rm.CONTROL.exists() and old.is_dir()
        assert rm.native_control_transition("restore","none",control_sha,
            "CONTROL:restore:none:"+control_sha)["status"]=="CONTROL_SELECTED"
    return {"actual_signed_control":True,"actual_signed_initial":True,"actual_update":True,
            "actual_rollback":True,"actual_deactivation":True,"concurrent_switch_denied":True,"initial_failure_cleanup":True,
            "actual_control_replace":True,"actual_control_retire":True,"actual_control_restore":True,
            "control_interruption_recovery":True}


def tls_transport(root):
    # Native actual OS test only: no openssl dependency in legacy rootfs.
    import ssl
    import socket
    import hashlib
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timezone
    from pve_deepaudit.predeploy_integration import (
        GuestChallengeLedger, tls_guest_reply, request_guest_tls)
    sys.path.insert(0, str(REPO / "tests"))
    from test_guest_evidence_import_p0_1 import fixture as guest_fixture
    folder = root / "tls-fixture"
    folder.mkdir(mode=0o700)
    for name in ("host", "guest"):
        call(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext",
            "subjectAltName=DNS:localhost", "-keyout", str(folder/(name+".key")),
            "-out", str(folder/(name+".crt"))])
    def pin(name):
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(
            (folder/(name+".crt")).read_text())).hexdigest()
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.verify_mode = ssl.CERT_REQUIRED
    server.load_cert_chain(folder/"guest.crt", folder/"guest.key")
    server.load_verify_locations(cafile=str(folder/"host.crt"))
    client = ssl.create_default_context(cafile=str(folder/"guest.crt"))
    client.load_cert_chain(folder/"host.crt", folder/"host.key")
    ledger_dir = folder/"ledger"
    ledger_dir.mkdir(mode=0o700)
    ledger = GuestChallengeLedger(ledger_dir, b"L"*32)
    guest_key = b"Q"*32
    def inventory():
        payload = guest_fixture()
        payload["collection_time_utc"] = datetime.now(timezone.utc).isoformat()
        return payload
    left, right = socket.socketpair()
    with left, right, ThreadPoolExecutor(max_workers=1) as pool:
        def serve():
            with server.wrap_socket(left, server_side=True) as conn:
                tls_guest_reply(conn, pin("host"), ("qemu","101"), guest_key, inventory)
        task = pool.submit(serve)
        with client.wrap_socket(right, server_hostname="localhost") as conn:
            nonce, envelope = request_guest_tls(conn, pin("guest"), ledger,
                ("qemu","101"), "a"*32, guest_key)
        task.result(timeout=10)
    assert json.loads(envelope)["guest"] == {"type":"qemu","vmid":"101"}
    try:
        ledger.consume(("qemu","101"), "a"*32, nonce,
                       now=int(datetime.now(timezone.utc).timestamp()))
    except ValueError:
        pass
    else:
        raise AssertionError("Consumed TLS challenge replay accepted")
    # Wrong client certificate pin must deny before guest collection.
    left, right = socket.socketpair()
    with left, right, ThreadPoolExecutor(max_workers=1) as pool:
        def deny():
            with server.wrap_socket(left, server_side=True) as conn:
                try:
                    tls_guest_reply(conn, "0"*64, ("qemu","101"), guest_key,
                                    lambda: (_ for _ in ()).throw(AssertionError("Collected without pin")))
                except ValueError:
                    return True
                return False
        task = pool.submit(deny)
        with client.wrap_socket(right, server_hostname="localhost"):
            assert task.result(timeout=10)
    return {"actual_mutual_tls":True,"signed_guest_envelope":True,
            "replay_denied":True,"wrong_client_pin_denied":True,"synthetic_inventory":True}



def integrated_execution(root,pbs_policy):
    """Actual signed control -> actual child scan -> mTLS -> private report -> nonroot relay.

    Only disposable keys/loopback connections and synthetic PVE/guest inventory.
    Fixture paths and loopback substitution are confined to this CI harness and
    signed fixture source, not the production defaults.
    """
    import hashlib
    import ssl
    import socket
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timezone
    from pve_deepaudit.native_protocol import run_controller, _read_native_line
    sys.path.insert(0, str(REPO/"tests"))
    from test_guest_evidence_import_p0_1 import fixture as guest_fixture

    root.chmod(0o711)
    folder = root/"integrated"
    folder.mkdir(mode=0o711)
    trust = folder/"trust"
    trust.mkdir(mode=0o700)
    def signer(name):
        key=trust/name
        call(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)])
        allowed=trust/(name+"-allowed")
        allowed.write_text("pve-deepaudit-release "+key.with_suffix(".pub").read_text())
        allowed.chmod(0o600)
        return key,allowed
    control_key,control_trust=signer("control")
    release_key,release_trust=signer("release")
    control_sha,release_sha="d"*40,"e"*40
    approval=trust/"control-approved"
    approval.write_text(control_sha+"\n")
    approval.chmod(0o600)
    uid=65534
    host_policy=folder/"host-policy"
    host_policy.mkdir(mode=0o700)
    guest_policy=folder/"guest-policy"
    guest_policy.mkdir(mode=0o700)
    challenge=folder/"challenges"
    challenge.mkdir(mode=0o700)
    ledger=folder/"sessions"
    ledger.mkdir(mode=0o700)
    audits=folder/"audits"
    audits.mkdir(mode=0o700)
    session_policy=trust/"session.json"
    now=int(time.time())
    session_policy.write_text(json.dumps({"schema":"pve-deepaudit-native-session-approval-v1",
        "approval_id":"f"*32,"commit":release_sha,"uid":uid,
        "not_before":now-1,"expires":now+900,"guest_tls":True}))
    session_policy.chmod(0o600)
    for name in ("client","server"):
        call(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
              "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
              "-keyout",str(trust/(name+".key")),"-out",str(trust/(name+".crt"))])
    def pin(name):
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert((trust/(name+".crt")).read_text())).hexdigest()
    def put(directory,name,data,owner=0):
        path=directory/name
        path.write_bytes(data)
        path.chmod(0o600)
        os.chown(path,owner,owner)
    for directory,names,owner in (
        (host_policy,{"guest-ca.crt":"server.crt","client.crt":"client.crt","client.key":"client.key"},0),
        (guest_policy,{"host-ca.crt":"client.crt","server.crt":"server.crt","server.key":"server.key"},uid)):
        for name,source in names.items():
            put(directory,name,(trust/source).read_bytes(),owner)
    put(host_policy,"ledger.key",b"L"*32)
    put(host_policy,"qemu-101.key",b"Q"*32)
    put(guest_policy,"guest.key",b"Q"*32,uid)
    put(host_policy,"host.json",json.dumps({"schema":"pve-deepaudit-host-tls-v1","guests":[
        {"type":"qemu","vmid":"101","address":"127.0.0.1","certificate_sha256":pin("server")}]}).encode())
    put(guest_policy,"guest.json",json.dumps({"schema":"pve-deepaudit-guest-tls-v1","type":"qemu",
        "vmid":"101","host_certificate_sha256":pin("client")}).encode(),uid)
    inventory=guest_fixture(when=datetime.now(timezone.utc))
    inventory["os"]["packages"][0]["name"]="fixture-private-package"
    for env, ecosystem in (("venv-01","pypi"),("pipx-01","pypi"),("conda-01","conda")):
        inventory["python"]["environments"].append({"environment":env,"status":"observed",
            "packages":[{"ecosystem":ecosystem,"environment":env,"name":"fixture-"+env,"version":"1.0"}]})
    inventory["docker"]={"status":"observed","images":[{"image_id":"sha256:"+"a"*64,"tags":["fixture/example:v1"]}],
        "containers":[{"id":"b"*64,"image_id":"sha256:"+"a"*64,"state":"running",
            "volumes":["fixturevol"],"networks":["fixturenet"],"compose":{"project":"fixture","service":"web"}}],
        "volumes":[{"name":"fixturevol","driver":"local"}],"networks":[{"name":"fixturenet","driver":"bridge"}],
        "sources":{route:"observed" for route in ("images","containers","volumes","networks")}}
    put(guest_policy,"fixture.json",json.dumps(inventory).encode(),uid)
    os.chown(guest_policy,uid,uid)
    # Independently root-owned fixed collection scope, readable by guest UID.
    collection_policy = folder/"collection.json"
    roots = ["/opt/fixture/venvs", "/srv/fixture/pipx/venvs", "/var/lib/fixture/conda"]
    collection_policy.write_text(json.dumps({"schema":"pve-deepaudit-guest-collection-policy-v1",
        "python_roots":roots,"docker_inventory":True}))
    collection_policy.chmod(0o644)

    # A real signed fixture child runs the production scan/report path, with
    # only the existing capture boundary replaced by a deterministic fixture.
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as tcp:
        tcp.bind(("127.0.0.1",0))
        tcp.listen(1)
        tcp.settimeout(90)
        port=tcp.getsockname()[1]
        src=folder/"fixture-source"
        shutil.copytree(REPO/"src/pve_deepaudit",src/"src/pve_deepaudit",
                        ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
        package=src/"src/pve_deepaudit"
        cli=package/"cli.py"
        cli.write_text(cli.read_text()+"""
from . import command as _fixture_command
from . import predeploy_integration as _fixture_bridge
def _fixture_capture(argv, timeout, cap):
    command=(Path(argv[0]).name,*argv[1:])
    if command==("hostname",):
        return "fixture-pve\\n","",0,False,False
    if command[:3]==("pvesh","get","/nodes"):
        return '[{"node":"fixture-pve"}]',"",0,False,False
    if command[:3]==("pvesh","get","/cluster/resources"):
        return '[{"type":"qemu","vmid":101,"status":"running"},{"type":"lxc","vmid":102,"status":"stopped"}]',"",0,False,False
    if command==("qm","list"):
        return "VMID NAME STATUS\\n101 VM running","",0,False,False
    if command==("pct","list"):
        return "VMID Status Lock Name\\n102 stopped - CT","",0,False,False
    return "","",127,False,False
_fixture_command.bounded_capture=_fixture_capture
_fixture_command.shutil.which=lambda name, **kw: "/usr/bin/"+name
"""+f"\n_fixture_bridge.HOST_TLS_ROOT=Path({str(host_policy)!r})"
          +f"\n_fixture_bridge.CHALLENGE_ROOT=Path({str(challenge)!r})"
          +f"\n_fixture_bridge.TLS_PORT={port}"
          +f"\nfrom . import autonomous_runtime as _fixture_ar\n_fixture_ar.NATIVE_PBS_ROOT=Path({str(pbs_policy)!r})"
          +"\n_fixture_bridge._private_endpoint=lambda address: address if address=='127.0.0.1' else (_ for _ in ()).throw(ValueError('fixture endpoint denied'))\n")
        cb,rb=folder/"control-bundle",folder/"release-bundle"
        rm.build_bundle(REPO,cb,control_sha,__version__,control_key,verify_git=False)
        rid=rm.build_bundle(src,rb,release_sha,__version__,release_key,verify_git=False)
        control,base=folder/"control",folder/"native"
        with (patch.object(rm,"CONTROL",control),patch.object(rm,"BASE",base),
              patch.object(rm,"TRUST",release_trust),patch.object(rm,"CONTROL_TRUST",control_trust),
              patch.object(rm,"CONTROL_APPROVAL",approval)):
            assert rm.native_control_stage(cb,control_sha,"STAGE-CONTROL:"+control_sha)["staged"]
            assert rm.native_initial_stage(rb,release_sha,"STAGE-NATIVE:"+release_sha)["staged"]
            assert rm.native_switch(rid,expected_current="none",confirmation="SWITCH:"+rid,
                                    action="activate")["active"]==rid

        prefix=f"import sys; from pathlib import Path; sys.path.insert(0,{str(control/'src')!r}); "
        guest_code=prefix+(
            "import os,json; from datetime import datetime,timezone; "
            "from pve_deepaudit import predeploy_integration as g, guest_readonly_collector as collector; "
            f"g.GUEST_TLS_ROOT=Path({str(guest_policy)!r}); "
            f"g.GUEST_COLLECTION_POLICY=Path({str(collection_policy)!r}); "
            "g._private_endpoint=lambda address: address if address=='127.0.0.1' else (_ for _ in ()).throw(ValueError()); "
            "payload=json.loads((g.GUEST_TLS_ROOT/'fixture.json').read_text()); "
            "payload['collection_time_utc']=datetime.now(timezone.utc).isoformat(); "
            "assert os.geteuid()==65534; "
            f"expected=[Path(p) for p in {roots!r}]; "
            "collector.collect_guest=lambda roots,docker: payload if roots==expected and docker is True else (_ for _ in ()).throw(ValueError('fixture scope mismatch')); "
            "g.guest_tls_stdio()")
        def guest_worker():
            for _ in range(2):
                conn,_=tcp.accept()
                with conn:
                    result=subprocess.run(["/usr/bin/python3","-I","-B","-c",guest_code],
                        stdin=conn,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
                        user=uid,group=uid,extra_groups=[],env={"PATH":"/usr/bin:/bin"},
                        timeout=75,check=False)
                    if result.returncode:
                        raise RuntimeError("Fixture guest service failed: "+result.stderr.decode()[-1200:])
            return True

        unix_path=folder/"gateway.sock"
        control_code=prefix+(
            "from pve_deepaudit import release_management as r, autonomous_runtime as a; "
            f"a.NATIVE_PBS_ROOT=Path({str(pbs_policy)!r}); "
            f"r.CONTROL=Path({str(control)!r}); r.BASE=Path({str(base)!r}); "
            f"r.TRUST=Path({str(release_trust)!r}); r.CONTROL_TRUST=Path({str(control_trust)!r}); "
            f"r.CONTROL_APPROVAL=Path({str(approval)!r}); r.NATIVE_AUDIT_ROOT=Path({str(audits)!r}); "
            f"r.NATIVE_SESSION_POLICY=Path({str(session_policy)!r}); r.NATIVE_SESSION_LEDGER=Path({str(ledger)!r}); "
            "raise SystemExit(0 if r.native_session_stdio() else 2)")
        gateway_code=prefix+(
            "from pve_deepaudit import native_protocol as n; "
            f"n.NATIVE_GATEWAY_SOCKET=Path({str(unix_path)!r}); "
            "raise SystemExit(0 if n.native_gateway_stdio() else 2)")
        properties=dict(POLICY)
        properties["ReadWritePaths"]=" ".join(str(p) for p in (audits,challenge,ledger,base/".release-switch.lock"))
        def session_call(listener, *, replay=False):
            name="pve-native-integrated-"+secrets.token_hex(6)
            relay=subprocess.Popen(["/usr/bin/python3","-I","-B","-c",gateway_code],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                user=uid,group=uid,extra_groups=[],env={"PATH":"/usr/bin:/bin","SSH_ORIGINAL_COMMAND":"native-stdio"})
            engine=None
            try:
                conn,_=listener.accept()
                with conn:
                    argv=["/usr/bin/systemd-run","--unit="+name,"--wait","--collect","--pipe"]
                    argv+=["--property="+k+"="+v for k,v in properties.items()]
                    engine=subprocess.Popen(argv+["/usr/bin/python3","-I","-B","-c",control_code],
                        stdin=conn,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
                observed=[]
                def exchange(request):
                    relay.stdin.write(json.dumps(request,separators=(",",":")).encode()+b"\n")
                    relay.stdin.flush()
                    return json.loads(_read_native_line(relay.stdout.fileno(),2_000_000,time.monotonic()+90))
                def decide(state):
                    observed.append(state["safe_result"])
                    return ("backup", "guests", "pbs", "stop")[min(state["rounds"], 3)]
                if replay:
                    from pve_deepaudit.native_protocol import ProtocolDenied
                    try:
                        run_controller(exchange,release_sha,decide)
                    except (OSError,ProtocolDenied):
                        pass
                    else:
                        raise AssertionError("Consumed session replay accepted")
                    assert engine.wait(timeout=30)!=0
                    assert not observed
                    return None
                result=run_controller(exchange,release_sha,decide)
                rc=engine.wait(timeout=30)
                if rc:
                    raise RuntimeError("Fixture control failed: "+engine.stderr.read().decode()[-1600:])
                assert relay.wait(timeout=10)==0
                assert result["status"]=="COMPLETE_WITH_LIMITATIONS" and not result["installation_authorized"]
                assert len(observed)==4
                assert any(row["area"]=="autonomous-backup" for row in observed[1]["coverage"])
                assert any(row["area"]=="guest-inventory" and row["successful"]==1 for row in observed[2]["coverage"])
                assert any(row["area"]=="autonomous-pbs" and row["successful"]>=3 for row in observed[3]["coverage"])
                assert not any(word in json.dumps(observed) for word in
                               ("fixture-private-package",str(folder),"127.0.0.1","fixture-0123456789"))
                return result,observed[0]
            finally:
                if relay.poll() is None:
                    relay.kill()
                relay.wait(timeout=10)
                if engine is not None and engine.poll() is None:
                    call(["/usr/bin/systemctl","stop",name+".service"],check=False)
                    engine.kill()
                    engine.wait(timeout=10)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener,ThreadPoolExecutor(max_workers=1) as pool:
            listener.bind(str(unix_path))
            os.chown(unix_path,uid,uid)
            unix_path.chmod(0o600)
            listener.listen(1)
            listener.settimeout(10)
            guest=pool.submit(guest_worker)
            result,safe=session_call(listener)
            assert guest.result(timeout=15)
            runs=list(audits.iterdir())
            assert len(runs)==4 and all(run.name.startswith("native-") for run in runs)
            full=next(run for run in runs if (run/"technical").is_dir())
            targeted=next(run for run in runs if run!=full and "autonomous-backup" in json.loads((run/"report.json").read_text())["coverage"])
            guest_target=next(run for run in runs if run not in (full,targeted) and "autonomous-guests" in json.loads((run/"report.json").read_text())["coverage"])
            pbs_target=next(run for run in runs if run not in (full,targeted,guest_target))
            report=full/"report.json"
            assert hashlib.sha256((pbs_target/"report.json").read_bytes()).hexdigest()==result["report_sha256"]
            assert safe["source_integrity"]["report_sha256"]==hashlib.sha256(report.read_bytes()).hexdigest()
            from pve_deepaudit.verify import verify_run
            assert verify_run(full,require_native=True)["ok"]
            assert verify_run(targeted,require_family="backup")["ok"]
            assert not verify_run(targeted,require_native=True)["ok"]
            assert verify_run(guest_target,require_family="guests",require_guest_tls=True)["ok"]
            assert not verify_run(guest_target,require_native=True)["ok"]
            assert verify_run(pbs_target,require_family="pbs")["ok"]
            assert not verify_run(pbs_target,require_native=True)["ok"]
            for run in (full,pbs_target):
                manifest=json.loads((run/"report.json").read_text())["evidence_manifest"]
                assert sum(row["category"]=="pbs-readonly" and row["status"]=="ok" for row in manifest)>=3
            report_data=json.loads(report.read_text())
            assert report_data["coverage"]["guest-inventory"]["successful"]==1
            assert "fixture-private-package" in (full/"technical/guests/qemu-101.json").read_text()
            guest_doc=json.loads((full/"technical/guests/qemu-101.json").read_text())
            assert {env["environment"] for env in guest_doc["python"]["environments"]} >= {"venv-01","pipx-01","conda-01"}
            assert guest_doc["docker"]["containers"][0]["compose"]=={"project":"fixture","service":"web"}
            assert "fixture-venv-01" not in json.dumps(safe) and "fixturevol" not in json.dumps(safe)
            assert json.loads((full/"technical/guests/lxc-102.json").read_text())["packages"] is None
            assert any(row["area"]=="guest-inventory" and row["successful"]==1 for row in safe["coverage"])
            assert len(list(challenge.glob("*.issued")))==2
            assert len(list(challenge.glob("*.used")))==2
            assert len(list(ledger.glob("*.used")))==1
            session_call(listener,replay=True)
            assert list(audits.iterdir())==runs
    return {"actual_signed_control_execution":True,"actual_signed_child_scan":True,
            "actual_systemd_executor":True,"actual_nonroot_guest_tls_service":True,
            "actual_nonroot_unix_relay":True,"actual_controller_safe_result":True,"actual_targeted_family":True,
            "actual_fixed_guest_scope_forwarded":True,"actual_mixed_guest_metadata_over_tls":True,"actual_targeted_guest_mtls":True,"actual_fixed_pbs_full_and_family":True,"actual_session_replay_denied":True,"stopped_guest_unknown":True,
            "private_package_not_exported":True,"synthetic_pve_inventory":True,
            "loopback_fixture_only":True,"actual_ssh_network":False}



def cancellation(root):
    """Actual connection-close cancellation under systemd, including detached child."""
    import socket
    folder=root/"cancel-fixture"
    folder.mkdir(mode=0o700)
    child=folder/"child.py"
    child.write_text("import pathlib,subprocess,sys,time\np=subprocess.Popen(['/usr/bin/sleep','60'],start_new_session=True)\npathlib.Path(sys.argv[1]).write_text(str(p.pid))\ntime.sleep(60)\n")
    pidfile=folder/"pid"
    code=("import sys,socket; sys.path.insert(0,"+repr(str(root/"integrated/control/src"))+"); "
          "from pve_deepaudit.release_management import _run_native_child,ReleaseDenied; "
          "from pve_deepaudit.native_protocol import _transport_input_pending; "
          "s=socket.socket(fileno=0)\n"
          "try:\n _run_native_child(['/usr/bin/python3','-I','-B',"+repr(str(child))+","+repr(str(pidfile))+"],30,lambda:_transport_input_pending(s.fileno()))\n"
          "except ReleaseDenied:\n raise SystemExit(2)\n"
          "raise SystemExit(0)\n")
    name="pve-native-cancel-"+secrets.token_hex(6)
    props=dict(POLICY)
    props["ReadWritePaths"]=str(folder)
    left,right=socket.socketpair()
    engine=None
    try:
        with left,right:
            argv=["/usr/bin/systemd-run","--unit="+name,"--wait","--collect","--pipe"]
            argv+=["--property="+k+"="+v for k,v in props.items()]
            engine=subprocess.Popen(argv+["/usr/bin/python3","-I","-B","-c",code],
                stdin=left,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            left.close()
            end=time.monotonic()+8
            while not pidfile.is_file() and time.monotonic()<end:
                if engine.poll() is not None:
                    raise RuntimeError("Cancellation fixture did not start: "+engine.stderr.read().decode()[-1600:])
                time.sleep(.05)
            pid=int(pidfile.read_text())
            started=time.monotonic()
            right.close()
            assert engine.wait(timeout=10)!=0
            assert time.monotonic()-started<10
            end=time.monotonic()+5
            # A zombie is terminated, not a surviving active process.
            while time.monotonic()<end:
                status=Path("/proc")/str(pid)/"status"
                if not status.exists():
                    break
                try:
                    if any(line.startswith("State:") and "\tZ" in line for line in status.read_text().splitlines()):
                        break
                except FileNotFoundError:
                    break
                time.sleep(.05)
            else:
                raise AssertionError("Detached child survived cancellation")
    finally:
        if engine is not None and engine.poll() is None:
            call(["/usr/bin/systemctl","stop",name+".service"],check=False)
            engine.kill()
            engine.wait(timeout=10)
    return {"actual_transport_disconnect_cancellation":True,
            "actual_detached_descendant_terminated":True,
            "remote_pid_selection":False}



def ssh_socket_acceptance(root):
    """Real loopback SSH + systemd Accept=yes fixture, never operator SSH config.

    All account/unit/key changes are confined to the disposable hosted runner;
    no host access, production keys, audit subprocess or model calls.
    """
    import pwd
    import socket
    from pve_deepaudit.native_protocol import SCHEMA, _read_native_line, validate_native_reply
    folder=root/"ssh-fixture"
    folder.mkdir(mode=0o711)
    trust=folder/"trust"
    trust.mkdir(mode=0o700)
    username="pveci"+secrets.token_hex(5)
    unit="pve-native-ssh-"+secrets.token_hex(5)
    unix=folder/"native.sock"
    units=Path("/run/systemd/system")
    sockfile=units/(unit+".socket")
    servicefile=units/(unit+"@.service")
    sshd=Path("/usr/sbin/sshd")
    if not sshd.is_file() or Path("/etc/pve").exists():
        raise RuntimeError("Disposable OpenSSH server unavailable")
    daemon=None
    client=None
    account=False
    activated=False
    added_sshd_dir=False
    try:
        # A temporary account with no sudo or usable password; only ephemeral
        # public-key authentication through the separate loopback sshd.
        call(["/usr/sbin/useradd","--system","--no-create-home","--home-dir",
              str(folder/"home"),"--shell","/bin/sh","--password","x",username])
        account=True
        uid=pwd.getpwnam(username).pw_uid
        assert uid!=0
        for name in ("host","client"):
            call(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(trust/name)])
        # AuthorizedKeysFile must be accessible to the fixture user; private
        # host/client keys stay under the separate root-only directory.
        authorized=folder/"authorized_keys"
        authorized.write_text("restrict "+(trust/"client.pub").read_text())
        authorized.chmod(0o644)
        source=root/"integrated/control/src"
        gateway=folder/"gateway.py"
        gateway.write_text("import sys\nfrom pathlib import Path\nsys.path.insert(0,"+
            repr(str(source)) +")\nfrom pve_deepaudit import native_protocol as n\n"+
            "n.NATIVE_GATEWAY_SOCKET=Path("+repr(str(unix))+")\n"+
            "try:\n raise SystemExit(0 if n.native_gateway_stdio() else 2)\nexcept (OSError,ValueError,RuntimeError):\n raise SystemExit(2)\n")
        engine=folder/"engine.py"
        engine.write_text("import os,sys,socket\nsys.path.insert(0,"+repr(str(source))+")\n"+
            "from pve_deepaudit.native_protocol import NativeSession,serve_native_session\n"+
            "def denied(*args): raise AssertionError('No collection in transport fixture')\n"+
            "assert os.geteuid()==0\n"+
            "s=NativeSession('a'*40,denied,denied,families=())\n"+
            "with socket.socket(fileno=os.dup(0)) as conn:\n"+
            " raise SystemExit(0 if serve_native_session(conn,s,"+str(uid)+") else 2)\n")
        gateway.chmod(0o644)
        engine.chmod(0o600)
        # Render the reviewed service/socket shape at unique CI paths.
        socket_text=(REPO/"ops/native/pve-deepaudit-native.socket.example").read_text().replace(
            "/run/pve-deepaudit-native.sock",str(unix)).replace(
            "OPERATOR_GATEWAY_USER",username).replace("pve-deepaudit-native-session@.service",unit+"@.service")
        service_text=(REPO/"ops/native/pve-deepaudit-native-session-template.service.example").read_text().replace(
            "/opt/pve-deepaudit-control/entrypoint.py native-session-stdio",str(engine))
        service_text="\n".join("ReadWritePaths="+str(folder) if line.startswith("ReadWritePaths=")
                              else line for line in service_text.splitlines())+"\n"
        sockfile.write_text(socket_text)
        servicefile.write_text(service_text)
        call(["/usr/bin/systemd-analyze","verify",str(sockfile),str(servicefile)])
        call(["/usr/bin/systemctl","daemon-reload"])
        call(["/usr/bin/systemctl","start",unit+".socket"])
        activated=True
        # Bind only the actual loopback SSH fixture; never touch /etc/ssh.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1",0))
            port=probe.getsockname()[1]
        config=trust/"sshd_config"
        config.write_text("\n".join([
            "Port "+str(port),"ListenAddress 127.0.0.1","HostKey "+str(trust/"host"),
            "PidFile "+str(trust/"pid"),"AuthorizedKeysFile "+str(authorized),
            "StrictModes yes","UsePAM no","PermitRootLogin no","PasswordAuthentication no",
            "KbdInteractiveAuthentication no","PubkeyAuthentication yes","AuthenticationMethods publickey",
            "AllowUsers "+username,"PermitTTY no","DisableForwarding yes","PermitUserRC no",
            "PermitUserEnvironment no","ForceCommand /usr/bin/python3 -I -B "+str(gateway),
            "PrintMotd no","LogLevel ERROR"])+"\n")
        if not Path("/run/sshd").exists():
            Path("/run/sshd").mkdir(mode=0o755)
            added_sshd_dir=True
        call([str(sshd),"-t","-f",str(config)])
        daemon=subprocess.Popen([str(sshd),"-D","-e","-f",str(config)],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        end=time.monotonic()+5
        while time.monotonic()<end:
            if daemon.poll() is not None:
                raise RuntimeError("Fixture sshd failed: "+daemon.stderr.read().decode()[-1000:])
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError("Fixture sshd listener not ready")
        known=trust/"known_hosts"
        known.write_text("[127.0.0.1]:"+str(port)+" "+(trust/"host.pub").read_text())
        args=["/usr/bin/ssh","-T","-F","/dev/null","-p",str(port),"-i",str(trust/"client"),
              "-o","IdentitiesOnly=yes","-o","StrictHostKeyChecking=yes",
              "-o","UserKnownHostsFile="+str(known),"-o","GlobalKnownHostsFile=/dev/null",
              "-o","BatchMode=yes","-o","ConnectTimeout=5"]
        dest=username+"@127.0.0.1"
        denied=call(args+[dest,"id"],check=False)
        assert denied.returncode!=0 and "uid=" not in denied.stdout
        forward=call(args+["-W","127.0.0.1:1",dest],check=False)
        assert forward.returncode!=0
        client=subprocess.Popen(args+[dest,"native-stdio"],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        def exchange(req):
            client.stdin.write(json.dumps(req,separators=(",",":")).encode()+b"\n")
            client.stdin.flush()
            raw=_read_native_line(client.stdout.fileno(),2_000_000,time.monotonic()+10)
            return validate_native_reply(req,json.loads(raw))
        cap=exchange({"schema":SCHEMA,"operation":"CAPABILITIES","request_id":"00000001"})
        assert cap["commit"]=="a"*40 and cap["families"]==[]
        assert exchange({"schema":SCHEMA,"operation":"STOP","request_id":"00000002",
                         "session_id":cap["session_id"]})=={"status":"STOPPED"}
        assert client.wait(timeout=10)==0
        return {"actual_loopback_openssh":True,"actual_systemd_socket_activation":True,
                "actual_forced_command":True,"unregistered_command_denied":True,
                "forwarding_denied":True,"production_network_verified":False}
    finally:
        if client is not None and client.poll() is None:
            client.kill()
            client.wait(timeout=5)
        if daemon is not None and daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=5)
        if activated:
            call(["/usr/bin/systemctl","stop",unit+".socket"],check=False)
            call(["/usr/bin/systemctl","stop",unit+"@*.service"],check=False)
        for path in (sockfile,servicefile):
            path.unlink(missing_ok=True)
        call(["/usr/bin/systemctl","daemon-reload"],check=False)
        if account:
            call(["/usr/sbin/userdel",username])
        if added_sshd_dir:
            Path("/run/sshd").rmdir()



def pbs_fixture(root):
    """One disposable TLS GET-only endpoint; never send production credentials."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    import ssl
    policy=root/"pbs-fixture"
    policy.mkdir(mode=0o700)
    call(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
          "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
          "-keyout",str(policy/"server.key"),"-out",str(policy/"ca.crt")])
    token="PBSAPIToken=fixture@pbs!audit:fixture-0123456789"
    (policy/"token").write_text(token+"\n")
    requests=[]
    allowed={"admin/verify","admin/gc","admin/prune","version","admin/datastore","config/verify","config/prune"}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            path=self.path.removeprefix("/api2/json/")
            if self.headers.get("Authorization")!=token or path not in allowed:
                self.send_error(403)
                requests.append("denied")
                return
            requests.append(path)
            value={"version":"4.2.0"} if path=="version" else []
            body=json.dumps({"data":value}).encode()
            self.send_response(200)
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(policy/"ca.crt",policy/"server.key")
    server.socket=context.wrap_socket(server.socket,server_side=True)
    (policy/"profile.json").write_text(json.dumps({"schema":"pve-deepaudit-native-pbs-v1",
        "url":"https://127.0.0.1:"+str(server.server_address[1])}))
    for name in ("profile.json","token","ca.crt","server.key"):
        (policy/name).chmod(0o600)
    worker=Thread(target=server.serve_forever,daemon=True)
    worker.start()
    try:
        result=integrated_execution(root,policy)
        assert "denied" not in requests and all(requests.count(path)==2 for path in allowed if path!="version")
        assert requests.count("version")==4
        return result
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def main():
    require_ci()
    with tempfile.TemporaryDirectory(prefix="pve-native-ci-",dir="/run") as tmp:
        root=Path(tmp)
        # All signer keys are disposable CI fixtures; no production trust.
        result={"service":service(root),"lifecycle":lifecycle(root),"guest_tls":tls_transport(root),
                "integrated_execution":pbs_fixture(root), "cancellation":cancellation(root),
                "ssh_socket":ssh_socket_acceptance(root),
                "fixture_release":True,"live_pve_verified":False,
                "installation_authorized":False,"automatic_deployment_enabled":False}
        print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
