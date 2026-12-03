"""Actual offline CLI acceptance from exact reviewed Kit; never a PVE test."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from test_native_universal_lifecycle import binding, guest, profile, state, inventory, intent, action
from test_native_enrollment_gap06_08 import fixture as old_observation

def main():
    assert os.geteuid()!=0 and not Path("/etc/pve").exists()
    kit=Path(sys.argv[1]).resolve()
    checkout=Path(sys.argv[2]).resolve()
    pins=json.loads(Path(sys.argv[3]).read_text())
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        folder.chmod(0o700)
        def save(name,doc):
            p=folder/name
            with p.open("x") as f:
                os.fchmod(f.fileno(),0o600)
                json.dump(doc,f)
            return str(p)
        p=profile(folder)
        p.update(kit=str(kit),checkout=str(checkout),workspace=str(folder/"work"))
        p["source"]={k:pins[k] for k in ("commit","tree","manifest_sha256")}
        work=Path(p["workspace"]);work.mkdir(mode=0o700)
        ledger=work/"ledger";ledger.mkdir(mode=0o700)
        for q in (work,ledger):q.chmod(0o700)
        script=kit/"ops/native/native_universal.py"
        def run(name,*args,ok=True):
            r=subprocess.run([sys.executable,"-I","-B",str(script),name,*args],
                check=False,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=90)
            if r.returncode!=(0 if ok else 2):
                raise AssertionError(f"unexpected exit for {name}: {r.returncode}; {r.stderr[:200]}")
            result=json.loads(r.stdout)
            assert result["installation_authorized"] is False and result["automatic_deployment_enabled"] is False
            return result
        prof=save("profile.json",p)
        assert run("verify-profile","--profile",prof)["status"]=="PROFILE_SOURCE_VERIFIED_REVIEW_ONLY"
        pre=old_observation()["preflight"]
        pre["checks"].update({f"directory_{i}":"MISSING" for i in range(6)})
        pre["checks"].update({f"trust_metadata_{i}":"MISSING" for i in range(3)})
        assert run("doctor","--preflight",save("preflight.json",pre))["mode"]=="ABSENT"
        for index,(vmid,address,inc,pin,keyid) in enumerate(
            (("201","10.21.0.8","1","2","3"),("302","172.30.0.12","4","5","6"))):
            g=binding(vmid,incarnation=inc*64,pin=pin*64,key_id=keyid*64,
                      address=address,commit=pins["commit"])
            prior=state(commit=pins["commit"])
            prior["installation_id"]=str(index+7)*64
            inv=inventory(guest(g),pbs_count=1)
            inv["installation_id"]=prior["installation_id"]
            pbs={"schema":"pve-deepaudit-native-pbs-v2","url":"https://pbs.example.test:8007",
                 "snapshot_targets":["fixture-store"],"namespace_children":False}
            want=intent(action("ADD",g,g),pbs_action="REGISTER",pbs_profile=pbs)
            old=save(f"prior{index}.json",prior);obs=save(f"inventory{index}.json",inv)
            req=save(f"intent{index}.json",want)
            plan=work/f"plan{index}.json"
            result=run("plan","--profile",prof,"--prior",old,"--inventory",obs,
                       "--intent",req,"--output",str(plan))
            digest=result["plan_sha256"]
            assert result["coverage"]["registered_candidate"]==1
            assert run("review","--plan",str(plan))["plan_sha256"]==digest
            review=work/f"guest{index}"
            r=run("render-guest","--plan",str(plan),"--output",str(review),"--type","lxc",
                  "--vmid",vmid,"--confirm","RENDER:"+digest)
            assert r["files"]==5 and set(x.name for x in review.iterdir())=={
                "guest.json","host-binding.json","review.json","pve-deepaudit-guest-template.service.example",
                "pve-deepaudit-guest.socket.example"}
            assert f"ListenStream={address}:9443" in (review/"pve-deepaudit-guest.socket.example").read_text()
            assert "User=deepaudit" in (review/"pve-deepaudit-guest-template.service.example").read_text()
            args=("--plan",str(plan),"--prior",old,"--inventory",obs,"--ledger",str(ledger),
                  "--confirm","RECORD-REVIEW:"+digest)
            assert run("record-review",*args)["status"]=="REVIEW_RECORDED_NOT_AUTHORIZED"
            run("record-review",*args,ok=False)
            assert run("record-outcome","--plan",str(plan),"--ledger",str(ledger),"--outcome","FAILED",
                       "--confirm","RECORD-OUTCOME:"+digest)["status"]=="FAILED"
            candidate=json.loads(plan.read_text())["candidate_state"]
            oldstate=save(f"candidate{index}.json",candidate)
            newid=("a" if index==0 else "b")*64
            rebuilt=folder/f"rebuilt{index}.json"
            canonical=(json.dumps(candidate,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
            run("rebuild","--prior",oldstate,"--new-installation-id",newid,"--commit",pins["commit"],
                "--output",str(rebuilt),"--confirm","REBUILD-REVIEW:"+hashlib.sha256(canonical).hexdigest()+":"+newid+":"+pins["commit"])
            assert json.loads(rebuilt.read_text())["bindings"]==[]
            assert g["credential_id"] in json.loads(rebuilt.read_text())["retired_credentials"]
        print(json.dumps({"actual_offline_cli":True,"distinct_environment_fixtures":2,
              "actual_exact_kit_checkout_verification":True,"review_template_materialization":True,
              "review_receipt_replay_denied":True,"rebuild_retired_credentials":True,
              "production_provisioning_authorized":False,"live_pve_verified":False}))
if __name__=="__main__":main()
