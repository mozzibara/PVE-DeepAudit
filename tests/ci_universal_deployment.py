"""Actual deployment preparation: disposable local processes, no PVE."""
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"ops/native"))
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"tests"))  # -I intentionally removes script directory
from test_native_universal_lifecycle import binding, guest, profile, state, inventory, intent, action
from test_native_enrollment_gap06_08 import fixture as old_observation
import native_deployment as d
import native_universal as u


def save(path, doc):
    d.op.private_new(path,d.kit.canonical(doc))
    return str(path)


def absent_preflight():
    pre=old_observation()["preflight"]
    pre["checks"].update({f"directory_{i}":"MISSING" for i in range(6)})
    pre["checks"].update({f"trust_metadata_{i}":"MISSING" for i in range(3)})
    pre["checks"].update(guest_inventory_counts={"qemu":0,"lxc":1},pbs_storage_count=0)
    return pre


def offline(kit, checkout, pins_path):
    assert os.geteuid()!=0 and not Path("/etc/pve").exists()
    pins=json.loads(pins_path.read_text())
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);root.chmod(0o700)
        p=profile(root)
        p.update(kit=str(kit),checkout=str(checkout),workspace=str(root/"work"))
        p["source"]={k:pins[k] for k in ("commit","tree","manifest_sha256")}
        work=Path(p["workspace"]);work.mkdir(mode=0o700)
        keys=root/"keys";keys.mkdir(mode=0o700)
        for name in ("control","release"):
            key=Path(p["signing"][name+"_key"])
            subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            pub=key.with_suffix(key.suffix+".pub")
            # Fixture profile stores signer anchor paths separately from private keys.
            public=pub.read_bytes().split()
            anchor=Path(p["signing"][name+"_signers"])
            if anchor==pub:
                pub.unlink()  # test-generated public fixture only
            d.op.private_new(anchor,b"pve-deepaudit-release "+b" ".join(public[:2])+b"\n")
        script=kit/"ops/native/native_deployment.py"
        universal=kit/"ops/native/native_universal.py"
        def run(tool, name,*args,ok=True):
            process=subprocess.run([sys.executable,"-I","-B",str(tool),name,*map(str,args)],
                  stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
            assert process.returncode==(0 if ok else 2), (name,process.returncode,process.stderr[:180])
            result=json.loads(process.stdout)
            assert all(result.get(k) is False for k in ("installation_authorized","automatic_deployment_enabled"))
            return result
        prof=save(root/"profile.json",p)
        pre=save(root/"preflight.json",absent_preflight())
        route=run(script,"host-route","--profile",prof,"--preflight",pre)
        assert route["gate"]=="FIRST_INSTALL_PREPARE"
        # Real existing Native preparation with ephemeral CI-only keys.
        output=work/"host-bundles"
        run(script,"prepare-host","--profile",prof,"--preflight",pre,"--output",output,
            "--confirm","PREPARE-HOST:"+route["route_sha256"]+":FIRST")
        assert (output/"control/manifest.sig").is_file() and (output/"release/manifest.sig").is_file()
        assert not (output/"control.key").exists()
        # Existing-install routing and actual Native update bundle preparation;
        # installed metadata is synthetic, not a live installation observation.
        ob=old_observation()
        ob["reviewed_commit"]=pins["commit"]
        ob["kit_manifest"]=pins["manifest_sha256"]
        for name in ("control","release"):
            ob["installed"][name+"_signers"]=hashlib.sha256(
                Path(p["signing"][name+"_signers"]).read_bytes()).hexdigest()
        checks=ob["preflight"]["checks"]
        checks.update({f"directory_{i}":"PASS" for i in range(6)})
        checks.update({f"trust_metadata_{i}":"PASS" for i in range(3)})
        obpath=save(root/"existing-observation.json",ob)
        existingpre=save(root/"existing-preflight.json",ob["preflight"])
        nativeplan=d.en.make_plan(ob,allow_limited=True)
        updateplan=save(root/"native-update-plan.json",nativeplan)
        update_route=run(script,"host-route","--profile",prof,"--preflight",existingpre,
                         "--observation",obpath)
        assert update_route["gate"]=="UPDATE_REVIEW"
        update_out=work/"update-bundles"
        run(script,"prepare-host","--profile",prof,"--preflight",existingpre,
            "--observation",obpath,"--update-plan",updateplan,"--output",update_out,
            "--confirm","PREPARE-HOST:"+update_route["route_sha256"]+":"+d.en.plan_digest(nativeplan))
        update_approval=json.loads((update_out/"approval.json").read_bytes())
        assert update_approval["schema"]=="pve-deepaudit-native-update-bundles-v1"
        assert update_approval["plan_sha256"]==d.en.plan_digest(nativeplan)
        g=binding(commit=pins["commit"])
        collection={"schema":"pve-deepaudit-guest-collection-policy-v1","python_roots":[],
                    "docker_inventory":False}
        collection_path=save(root/"collection.json",collection)
        g["collection_policy_sha256"]=hashlib.sha256(Path(collection_path).read_bytes()).hexdigest()
        old=save(root/"prior.json",state(commit=pins["commit"]))
        inv=save(root/"inventory.json",inventory(guest(g)))
        want=save(root/"intent.json",intent(action("ADD",g,g)))
        plan=work/"plan.json"
        summary=run(universal,"plan","--profile",prof,"--prior",old,"--inventory",inv,
                    "--intent",want,"--output",plan)
        review=run(script,"review-transaction","--plan",plan,"--preflight",pre)
        policy=work/"policy"
        run(script,"stage-policy","--plan",plan,"--preflight",pre,"--output",policy,
            "--confirm","STAGE-POLICY:"+review["transaction_sha256"])
        assert json.loads((policy/"host.json").read_text())["guests"][0]["vmid"]==g["vmid"]
        run(script,"stage-policy","--plan",plan,"--preflight",pre,"--output",policy,
            "--confirm","STAGE-POLICY:"+review["transaction_sha256"],ok=False)
        release=output/"release"
        release_manifest=hashlib.sha256((release/"manifest.json").read_bytes()).hexdigest()
        signer=hashlib.sha256(Path(p["signing"]["release_signers"]).read_bytes()).hexdigest()
        guestdir=work/"guest-package"
        args=("--plan",plan,"--output",guestdir,"--signer-sha256",signer,"--type","lxc","--vmid",g["vmid"])
        suffix=summary["plan_sha256"]+":lxc:"+g["vmid"]+":"+release_manifest
        run(script,"stage-guest",*args,"--bundle",release,"--confirm","STAGE-GUEST:"+suffix,ok=False)
        assert not guestdir.exists()
        got=run(script,"stage-guest",*args,"--bundle",release,"--collection-policy",collection_path,
                "--confirm","STAGE-GUEST:"+suffix)
        assert got["status"]=="SIGNED_GUEST_PACKAGE_VERIFIED_REVIEW_ONLY"
        assert (guestdir/"release/manifest.sig").read_bytes()==(release/"manifest.sig").read_bytes()
        assert (guestdir/"review/collection.json").read_bytes()==Path(collection_path).read_bytes()
        assert run(script,"verify-guest",*args,"--confirm","VERIFY-GUEST:"+suffix)==got
        # Receiving side has only the exact Kit, transferred package and
        # independent pins; no workstation profile, checkout or private key.
        received=root/"received-package"
        shutil.copytree(guestdir,received)
        transfer=("--kit",kit,"--commit",pins["commit"],"--manifest-sha256",pins["manifest_sha256"],
            "--package",received,"--package-manifest-sha256",got["manifest_sha256"],
            "--release-signers",p["signing"]["release_signers"],"--signer-sha256",signer,
            "--type","lxc","--vmid",g["vmid"])
        checked=run(script,"verify-transferred-guest",*transfer)
        assert checked["status"]=="TRANSFERRED_GUEST_PACKAGE_VERIFIED_REVIEW_ONLY"
        assert checked["checkout_required"] is False
        (received/"review/collection.json").write_bytes(b"{}")
        run(script,"verify-transferred-guest",*transfer,ok=False)
        run(script,"stage-guest",*args,"--bundle",release,"--collection-policy",collection_path,
            "--confirm","STAGE-GUEST:"+suffix,ok=False)
        (guestdir/"review/guest.json").write_bytes(b"{}")
        run(script,"verify-guest",*args,"--confirm","VERIFY-GUEST:"+suffix,ok=False)
        print(json.dumps({"actual_offline_deployment_cli":True,"ephemeral_native_dual_signer_prepare":True,
            "native_update_prepare":True,"signed_guest_package_verified":True,"transferred_guest_verified_without_checkout":True,"collection_policy_pin_verified":True,"tamper_denied":True,"exclusive_policy_stage":True,
            "production_signing":False,"live_pve_verified":False}))


def root_fixture():
    assert os.geteuid()==os.getegid()==0 and not Path("/etc/pve").exists()
    def expect_block(fn):
        try:fn()
        except (OSError,ValueError):return
        raise AssertionError("Expected transaction rejection")
    for scenario in ("success","tamper","drift"):
        folder=Path("/run")/("pve-deepaudit-universal-fixture-"+secrets.token_hex(8))
        folder.mkdir(mode=0o700)
        try:
            p=profile(Path("/tmp/fixture-deploy"))
            g=binding();prior=state();inv=inventory(guest(g))
            now=int(time.time())
            plan=u.make_plan(p,prior,inv,intent(action("ADD",g,g)),issued=now,expires=now+300)
            save(folder/"state.json",prior);save(folder/"inventory.json",inv)
            approved=d.digest(d.transaction_intent(plan))
            d.fixture_stage(folder,plan,approved,now=now+1)
            assert d.fixture_status(folder,plan,approved)["status"]=="STAGED"
            assert json.loads((folder/"generation-1.staged/prior-state.json").read_bytes())==prior
            assert json.loads((folder/"generation-1.staged/inventory.json").read_bytes())==inv
            expect_block(lambda:d.fixture_stage(folder,plan,approved,now=now+2))
            if scenario=="tamper":
                stage=folder/"generation-1.staged/host.json"
                original=stage.read_bytes();stage.write_bytes(b"{}")
            if scenario=="drift":
                old=folder/"inventory.json"
                original=old.read_bytes();old.write_bytes(d.kit.canonical(inventory(guest(g,status="stopped"))))
            commit=lambda:d.fixture_commit(folder,plan,approved,"COMMIT-FIXTURE:"+approved,now=now+3)
            if scenario=="success":
                assert commit()["status"]=="FIXTURE_COMMITTED"
                assert json.loads((folder/"state.json").read_bytes())==plan["candidate_state"]
                assert (folder/"generation-1.committed.json").is_file()
                assert d.fixture_status(folder,plan,approved)["status"]=="COMMITTED"
                assert json.loads((folder/"generation-1.staged/prior-state.json").read_bytes())==prior
            else:
                expect_block(commit)
                assert json.loads((folder/"state.json").read_bytes())==prior
                assert not (folder/"generation-1.committed.json").exists()
                assert d.fixture_status(folder,plan,approved)["status"]=="RECOVERY_REQUIRED"
                if scenario=="tamper":stage.write_bytes(original)
                else:old.write_bytes(original)
            assert (folder/"generation-1.commit-started.json").is_file()
            expect_block(commit)
        finally:
            # Only this newly allocated isolated test fixture is cleaned up.
            shutil.rmtree(folder)
    print(json.dumps({"actual_root_fixture":True,"atomic_state_commit":True,
          "replay_denied":True,"tamper_and_drift_consumed":True,"prior_snapshot_retained":True,"explicit_recovery_status":True,"production_policy_applied":False}))


if __name__=="__main__":
    if sys.argv[1]=="--fixture":
        root_fixture()
    else:
        offline(*(Path(x).resolve() for x in sys.argv[1:]))
