#!/usr/bin/env python3
"""Disposable CI only: actual offline signing and root installation acceptance."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch

REPO=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(REPO/"ops/native"))
import native_kit as kit

def fixture_preflight():
    return {"schema":"pve-deepaudit-native-preflight-v1","mode":"READ_ONLY_NO_INSTALL",
            "checks":{"pve_marker_present":True,"fixed_binaries_present":True,
              "python_supported":True,"root_observation":True,"project_services_inactive":True,
              "audit_space_at_least_1gib":True,"protected_install_parents":True,"pve_major":9,
              "guest_inventory_counts":{"qemu":1,"lxc":1},"pbs_storage_count":0},
            "trust_verified":False,"live_pve_acceptance_complete":False,
            "installation_authorized":False,"automatic_deployment_enabled":False,
            "status":"OPERATOR_REVIEW_REQUIRED"}

def call(args,**kw):
    return subprocess.run(args,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          text=True,timeout=120,**kw).stdout

def guard():
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert not Path("/etc/pve").exists() and shutil.which("pveversion") is None

def prepare(output):
    assert os.geteuid()!=0
    output.mkdir(mode=0o700)
    commit=call(["git","-C",str(REPO),"rev-parse","HEAD"]).strip()
    result=kit.build(REPO,commit,output/"kit")
    keys=output/"fixture-keys"
    keys.mkdir(mode=0o700)
    for name in ("control","release"):
        call(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(keys/name)])
        (keys/(name+"-allowed")).write_text("pve-deepaudit-release "+(keys/(name+".pub")).read_text())
    (output/"preflight.json").write_text(json.dumps(fixture_preflight()))
    args=[sys.executable,"-I","-B",str(output/"kit/ops/native/native_operator.py"),"prepare",
          "--kit",str(output/"kit"),"--commit",commit,"--manifest-sha256",result["manifest_sha256"],
          "--checkout",str(REPO),"--output",str(output/"bundles"),"--preflight",str(output/"preflight.json"),
          "--control-key",str(keys/"control"),"--release-key",str(keys/"release"),
          "--control-signers",str(keys/"control-allowed"),"--release-signers",str(keys/"release-allowed"),
          "--confirm","PREPARE:"+commit]
    result2=json.loads(call(args))
    assert result2["status"]=="SIGNED_REVIEW_BUNDLES_PREPARED" and not result2["installation_authorized"]
    (output/"pins.json").write_text(json.dumps({"commit":commit,"manifest_sha256":result["manifest_sha256"],
            "approval_sha256":result2["approval_sha256"]}))
    # No private fixture keys may enter the transport directory.
    assert set(p.name for p in (output/"bundles").iterdir())=={"control","release","control-allowed-signers","release-allowed-signers","approval.json","preflight.json"}
    # Independently signed update-only approval, using the same fixture anchors.
    import native_enrollment as en
    old="0"*40
    ob={"schema":en.OBS,"reviewed_commit":commit,"kit_manifest":result["manifest_sha256"],
        "installed":{"commit":old,"release_id":"v0.5.45-"+old[:12],
            "control_manifest":"1"*64,"release_manifest":"2"*64,
            "control_signers":kit.sha((keys/"control-allowed").read_bytes()),
            "release_signers":kit.sha((keys/"release-allowed").read_bytes())},
        "preflight":fixture_preflight(),
        "guests":[{"type":"lxc","vmid":"102","state":"stopped"},
                  {"type":"qemu","vmid":"101","state":"running"}],
        "guest_transport":{"status":"MISSING","profile_sha256":None,
                           "local_binding_sha256":None,"bindings":[]},
        "pbs":{"status":"MISSING","profile_sha256":None,"local_binding_sha256":None,
               "scope_count":0,"namespace_children":False}}
    plan=en.make_plan(ob,allow_limited=True)
    digest=en.plan_digest(plan)
    (output/"update-plan.json").write_bytes(kit.canonical(plan))
    args[3]=str(output/"kit/ops/native/native_enrollment.py")
    args[4]="prepare-update"
    args[args.index("--output")+1]=str(output/"update-bundles")
    args[args.index("--confirm")+1]="SIGN:"+commit+":"+digest
    args+=["--plan",str(output/"update-plan.json"),"--plan-sha256",digest]
    update=json.loads(call(args))
    assert update["status"]=="SIGNED_REVIEW_BUNDLES_PREPARED"
    approval=json.loads((output/"update-bundles/approval.json").read_text())
    assert approval["schema"]=="pve-deepaudit-native-update-bundles-v1"
    assert approval["plan_sha256"]==digest
    (output/"update-pins.json").write_text(json.dumps({"plan_sha256":digest,
        "approval_sha256":update["approval_sha256"]}))
    shutil.rmtree(keys)
    print('{"actual_offline_distinct_signatures":true,"actual_update_plan_bound_signatures":true,"fixture_only":true}')

def root_accept(source):
    assert os.geteuid()==0 and Path("/proc/1/comm").read_text().strip()=="systemd"
    fixed=(Path("/opt/pve-deepaudit"),Path("/opt/pve-deepaudit-control"),
           Path("/etc/pve-deepaudit"),Path("/var/lib/pve-deepaudit"))
    assert all(not os.path.lexists(p) for p in fixed)
    with tempfile.TemporaryDirectory(prefix="native-operator-ci-",dir="/run") as tmp:
        root=Path(tmp)
        for name in ("kit","bundles","update-bundles"):
            shutil.copytree(source/name,root/name)
        shutil.copyfile(source/"update-plan.json",root/"update-plan.json")
        (root/"update-plan.json").chmod(0o600)
        # Independent reviewed bootstrap copies in separate root-protected dir.
        bootstrap=root/"bootstrap"
        bootstrap.mkdir(mode=0o700)
        for name in ("native_operator.py","native_kit.py","native_preflight.py","native_enrollment.py"):
            shutil.copyfile(root/"kit/ops/native"/name,bootstrap/name)
            (bootstrap/name).chmod(0o600)
        pins=json.loads((source/"pins.json").read_text())
        update_pins=json.loads((source/"update-pins.json").read_text())
        code=(
            "import sys,json; from pathlib import Path; from types import SimpleNamespace; "
            "from unittest.mock import patch; sys.path.insert(0,"+repr(str(bootstrap))+"); "
            "import native_operator as op; "
            "a=SimpleNamespace(kit=Path("+repr(str(root/"kit"))+"),bundles=Path("+repr(str(root/"bundles"))+"),"
            "commit="+repr(pins["commit"])+",manifest_sha256="+repr(pins["manifest_sha256"])+","
            "approval_sha256="+repr(pins["approval_sha256"])+",confirm="+repr("INSTALL:"+pins["commit"]+":"+pins["approval_sha256"])+"); "
            "fixture="+repr(fixture_preflight())+"\n"
            "try:\n op.apply(a)\nexcept ValueError:\n pass\nelse:\n raise AssertionError('Non-PVE install accepted')\n"
            "assert not Path('/opt/pve-deepaudit').exists()\n"
            "with patch.object(op.preflight,'inspect',return_value=fixture):\n"
            " r=op.checked_kit(a.kit,a.commit,a.manifest_sha256)\n"
            " signed=a.bundles/'release'/'manifest.json'\n"
            " original=signed.read_bytes()\n"
            " signed.write_bytes(original+b' ')\n"
            " try:\n  op.apply(a)\n except (ValueError,RuntimeError):\n  pass\n else:\n  raise AssertionError('Tampered bundle accepted')\n finally:\n  signed.write_bytes(original)\n"
            " assert not Path('/opt/pve-deepaudit-control').exists()\n"
            " with patch.object(r,'native_initial_stage',side_effect=RuntimeError('fixture interruption')):\n"
            "  try:\n   op.apply(a)\n  except RuntimeError:\n   pass\n  else:\n   raise AssertionError('Fixture interruption not observed')\n"
            " assert Path('/opt/pve-deepaudit-control').is_dir() and not Path('/opt/pve-deepaudit').exists()\n"
            " a.confirm='RESUME:'+a.commit+':'+a.approval_sha256\n"
            " result=op.apply(a,resume=True)\n"
            " assert result['status']=='LOCAL_FIRST_AUDIT_VERIFIED' and result['commit']==a.commit\n"
            " assert result['safe_result']['source_integrity']['verified'] and not result['complete_host_audit_proven']\n"
            " a.confirm='RESUME:'+a.commit+':'+a.approval_sha256\n"
            " try:\n  op.apply(a,resume=True)\n except ValueError:\n  pass\n else:\n  raise AssertionError('Consumed first acceptance replayed')\n"
            " import native_enrollment as en\n"
            " plan=json.loads(Path("+repr(str(root/"update-plan.json"))+").read_bytes())\n"
            " a.bundles=Path("+repr(str(root/"update-bundles"))+")\n"
            " a.bundle_approval_sha256="+repr(update_pins["approval_sha256"])+"\n"
            " approved=en.verify_update_bundles(r,a,plan)\n"
            " assert approved['plan_sha256']==en.plan_digest(plan)\n"
            " # The old installation is synthetic in this fixture; never claim a real update.\n"
            " en.reserve_attempt(r.native_audit_root().parent,plan,a.bundle_approval_sha256,"
            "'UPDATE_AND_AUDIT:'+plan['observation']['installed']['commit']+':'+a.commit+':'+en.plan_digest(plan))\n"
            " args=['audit-update','--kit',str(a.kit),'--commit',a.commit,'--manifest-sha256',a.manifest_sha256,"
            "'--plan',"+repr(str(root/"update-plan.json"))+",'--plan-sha256',en.plan_digest(plan),"
            "'--bundles',str(a.bundles),'--bundle-approval-sha256',a.bundle_approval_sha256,"
            "'--confirm','AUDIT:'+a.commit+':'+en.plan_digest(plan)]\n"
            " from contextlib import redirect_stdout\n"
            " import io\n"
            " with patch.object(en.preflight,'bounded_fixed',side_effect=lambda argv,*args: b'[]' if '/storage' in argv else b'[{\"type\":\"qemu\",\"vmid\":101,\"node\":\"fixture\",\"status\":\"running\"},{\"type\":\"lxc\",\"vmid\":102,\"node\":\"fixture\",\"status\":\"stopped\"}]'):\n"
            "  with redirect_stdout(io.StringIO()) as capture:\n"
            "   assert en.main(args)==0\n"
            "  assert json.loads(capture.getvalue())['status']=='LOCAL_INTEGRATED_AUDIT_VERIFIED'\n"
            "  with redirect_stdout(io.StringIO()):\n"
            "   assert en.main(args)==2\n"
            "print(json.dumps({'actual_update_signature_gate':True,'actual_update_audit_marker_and_transient_scan':True,'synthetic_prior_update_observation':True,'actual_operator_install':True,'actual_signed_bundle_tamper_denied':True,'actual_partial_stage_resume':True,'actual_transient_first_audit':True,'actual_non_pve_denied':True,'actual_first_acceptance_replay_denied':True,'fixture_only':True}))")
        # Hosted runner /opt can be group-writable; preserve and restore its
        # metadata in this disposable fixture. Never change real-host parents.
        opt=Path("/opt")
        before=opt.lstat()
        assert stat.S_ISDIR(before.st_mode) and not opt.is_symlink()
        try:
            os.chown(opt,0,0)
            os.chmod(opt,stat.S_IMODE(before.st_mode)&~0o022)
            proc=subprocess.run(["/usr/bin/python3","-I","-B","-c",code],stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,text=True,timeout=690,check=False)
            if proc.returncode:
                # Error trace is from fixture code only; never print actual audit data.
                raise RuntimeError("Operator CI acceptance failed: "+proc.stderr[-1800:])
            print(proc.stdout.strip())
        finally:
            # All four exact paths were absent before this disposable fixture.
            subprocess.run(["/usr/bin/systemctl","stop","pve-deepaudit-native.service"],
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False,timeout=15)
            try:
                for path in fixed:
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path)
            finally:
                os.chown(opt,before.st_uid,before.st_gid)
                os.chmod(opt,stat.S_IMODE(before.st_mode))

if __name__=="__main__":
    guard()
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=("prepare","accept"))
    p.add_argument("path",type=Path)
    a=p.parse_args()
    if a.mode=="prepare":
        prepare(a.path)
    else:
        root_accept(a.path)
