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
from pve_deepaudit import release_management as rm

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
    return {"actual_signed_control":True,"actual_signed_initial":True,"actual_update":True,
            "actual_rollback":True,"actual_deactivation":True,"concurrent_switch_denied":True,"initial_failure_cleanup":True}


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


def main():
    require_ci()
    with tempfile.TemporaryDirectory(prefix="pve-native-ci-",dir="/run") as tmp:
        root=Path(tmp)
        # All signer keys are disposable CI fixtures; no production trust.
        result={"service":service(root),"lifecycle":lifecycle(root),"guest_tls":tls_transport(root),
                "fixture_release":True,"live_pve_verified":False,
                "installation_authorized":False,"automatic_deployment_enabled":False}
        print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
