#!/usr/bin/env python3
"""Independent operator publication of a signed policy generation.

No service or credential creation, remote calls, automatic recovery or legacy
migration. The audit consumes the root-protected signed generation read-only.
"""
from __future__ import annotations
import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).absolute().parent))
import native_authority as a
d=a.d;u=a.u;kit=a.kit;en=a.en;op=a.op;require=a.require
NAMESPACE="pve-deepaudit-universal-activation"
FLAGS=u.FLAGS


def context(folder,bootstrap,fixture):
    trust=a.load_trust(folder,bootstrap,fixture=fixture)
    sys.path.insert(0,str(bootstrap/"src"))
    from pve_deepaudit import policy_generation as g,release_management as rm
    if not fixture:
        for module in (g,rm):
            require(Path(module.__file__).resolve()==bootstrap/"src/pve_deepaudit"/(module.__name__.split(".")[-1]+".py"))
    cfg=folder/"runtime-config.json" if fixture else g.RUNTIME_CONFIG
    config,other,index=g.config_context(folder,cfg)
    require(trust==other)
    return g,rm,cfg,config,trust,index


def derive(folder,g,cfg,config,trust,index,*,now,fixture):
    current=a.read_doc(folder/"active.json")
    generation=current["state"]["generation"]
    snap,prior,plan,original_evidence,approval=g.desired(folder,trust,generation)
    require(current==snap)
    _,ordinal,closed_at,prior_sha=g.activation_attempt(folder,config,trust,index,generation)
    evidence=a.read_doc(folder/"evidence.json")
    if ordinal==1:
        require(plan["issued"]<=now<=plan["expires"] and evidence==original_evidence)
    else:
        # The already committed desired policy cannot be rewritten. Its new
        # activation review binds a fresh observation and exact new material.
        # The old desired approval remains historical, never re-executed.
        require(type(evidence.get("observed_at")) is int and evidence["observed_at"]>closed_at)
    a.validate_evidence(plan,evidence,now=now)
    if not fixture:
        u.revalidate_current_inventory(plan)
        now=int(time.time())
        if ordinal==1:require(plan["issued"]<=now<=plan["expires"])
        a.validate_evidence(plan,evidence,now=now)
    checked=g.material(folder,generation,snap,plan["intent"]["host_certificate_sha256"],index,attempt=ordinal)
    if os.path.lexists(folder/"runtime-active.json"):
        previous,old,previous_material=g.active(folder,cfg)
        require(previous["generation"]+1==generation and old==prior)
        if previous_material["ledger_tag"] is not None:
            require(previous_material["ledger_tag"]==checked["ledger_tag"])
    else:
        previous=None
        require(generation==1 and prior["state"]["generation"]==0 and
                prior["state"]["bindings"]==[] and prior["state"]["retired_certificates"]==[] and
                prior["state"]["retired_credentials"]==[] and prior["pbs_profile"] is None)
        if not fixture:
            # Existing registered legacy environments need independent migration;
            # never silently override existing guest/PBS policy.
            require(not os.path.lexists(Path("/etc/pve-deepaudit/guest-transport/host.json")) and
                    not os.path.lexists(Path("/etc/pve-deepaudit/pbs-readonly/profile.json")))
    # Exact review is deterministic across stage/commit; a fresh desired plan
    # and protected observation are necessary for any new activation.
    issued=evidence["observed_at"]
    expires=min(issued+300,plan["expires"]) if ordinal==1 else issued+300
    require(issued<expires and issued<=now<=expires)
    doc={"schema":u.P+"runtime-activation-v1","operation":"ACTIVATE_RUNTIME_POLICY",
         "installation_id":trust["installation_id"],"generation":generation,"source":trust["source"],
         "config_sha256":g.digest(config),"desired_snapshot_sha256":g.digest(snap),
         "desired_approval_sha256":g.digest(approval),"material_sha256":checked["sha256"],
         "prior_runtime_sha256":None if previous is None else g.digest(previous),"issued":issued,"expires":expires}
    if ordinal>1:
        doc.update(schema=u.P+"runtime-activation-v2",attempt=ordinal,evidence_sha256=g.digest(evidence))
    g.validate_activation(doc,config,trust)
    g.require_fresh_activation_attempt(doc,ordinal,closed_at,prior_sha)
    return doc,previous


def signed(folder,g,config,trust,now):
    inbox=folder/"activation-inbox"
    en.protected_workspace(inbox)
    doc=a.read_doc(inbox/"activation.json",8192)
    g.validate_activation(doc,config,trust)
    require(doc["issued"]<=now<=doc["expires"])
    sig=inbox/"activation.sig"
    g.verify_signature(folder,doc,sig,NAMESPACE)
    return doc,a.private_root_file(sig,32768)


def operate(folder,bootstrap,command,confirmation=None,*,fixture=False,now=None):
    a.protected_root(folder,fixture=fixture)
    require(now is None or fixture)
    now=int(time.time()) if now is None else now
    with a.locked(folder):
        g,rm,cfg,config,trust,index=context(folder,bootstrap,fixture)
        inbox=folder/"activation-inbox"
        en.protected_workspace(inbox)
        if command=="status":
            if not os.path.lexists(folder/"runtime-active.json"):
                status="NOT_ACTIVATED"
                try:
                    stem,_,_,_=g.activation_attempt(folder,config,trust,index,1)
                    if any(os.path.lexists(folder/(stem+s)) for s in (".reserved.json",".started.json",".committed.json",".staged",".next.json")):
                        status="RECOVERY_REQUIRED"
                except (OSError,ValueError,TypeError,KeyError):
                    status="RECOVERY_REQUIRED"
                return {"status":status,"generation":0,"runtime_policy_active":False,**FLAGS}
            doc,_,_=g.active(folder,cfg)
            return {"status":"RUNTIME_GENERATION_VERIFIED","generation":doc["generation"],
                    "runtime_policy_active":True,"live_pve_verified":False,**FLAGS}
        require(command in ("review","verify","stage","commit"))
        if command=="review":
            doc,_=derive(folder,g,cfg,config,trust,index,now=now,fixture=fixture)
            require(confirmation=="REVIEW:"+doc["desired_snapshot_sha256"])
            op.private_new(inbox/"unsigned-activation.json",kit.canonical(doc))
            en.sync(inbox)
            return {"status":"UNSIGNED_ACTIVATION_REVIEW_ONLY","approval_sha256":g.digest(doc),
                    "runtime_policy_active":False,**FLAGS}
        doc,sig=signed(folder,g,config,trust,now)
        sha=g.digest(doc)
        stem,ordinal,closed_at,prior_sha=g.activation_attempt(folder,config,trust,index,doc["generation"])
        g.require_fresh_activation_attempt(doc,ordinal,closed_at,prior_sha)
        stage=folder/(stem+".staged")
        reserved=folder/(stem+".reserved.json")
        started=folder/(stem+".started.json")
        committed=folder/(stem+".committed.json")
        nextfile=folder/(stem+".next.json")
        if command!="verify":
            require(confirmation==command.upper()+":"+sha)
        if command=="commit":
            require(a.read_doc(reserved,8192)==doc and not os.path.lexists(committed))
            op.private_new(started,kit.canonical(doc))
            en.sync(folder)
        expected,previous=derive(folder,g,cfg,config,trust,index,now=now,fixture=fixture)
        require(expected==doc)
        if command=="verify":
            return {"status":"INDEPENDENT_ACTIVATION_SIGNATURE_VERIFIED","approval_sha256":sha,
                    "runtime_policy_active":False,**FLAGS}
        with (nullcontext() if fixture else rm.native_release_session(trust["source"]["commit"])):
            if not fixture:
                require(rm.native_services_inactive())
                # derive checks the same fixed list again inside the release lock.
                require(derive(folder,g,cfg,config,trust,index,now=int(time.time()),fixture=False)==(doc,previous))
            files={"approval.json":kit.canonical(doc),"approval.sig":sig,"prior-runtime.json":kit.canonical(previous)}
            if ordinal>1:
                evidence=a.read_doc(folder/"evidence.json")
                require(g.digest(evidence)==doc["evidence_sha256"])
                files["evidence.json"]=kit.canonical(evidence)
            if command=="stage":
                require(not any(os.path.lexists(p) for p in (stage,reserved,started,committed,nextfile)))
                op.private_new(reserved,kit.canonical(doc))
                en.sync(folder)
                stage.mkdir(mode=0o700)
                for name,raw in sorted(files.items()):op.private_new(stage/name,raw)
                en.sync(stage);en.sync(folder)
                a.stage_matches(stage,files)
                return {"status":"RUNTIME_ACTIVATION_STAGED","approval_sha256":sha,
                        "runtime_policy_active":False,**FLAGS}
            require(a.read_doc(started,8192)==doc)
            a.stage_matches(stage,files)
            fresh_now=now if fixture else int(time.time())
            fresh=context(folder,bootstrap,fixture)
            require(fresh[3:]==(config,trust,index))
            require(signed(folder,g,config,trust,fresh_now)==(doc,sig) and
                    derive(folder,g,cfg,config,trust,index,now=fresh_now,fixture=fixture)==(doc,previous))
            op.private_new(nextfile,kit.canonical(doc))
            os.replace(nextfile,folder/"runtime-active.json")
            en.sync(folder)
            op.private_new(committed,kit.canonical(doc));en.sync(folder)
            # No auto rollback: an interrupted or invalid publication is blocked.
            verified,_,_=g.active(folder,cfg)
            require(verified==doc)
            return {"status":"SIGNED_RUNTIME_GENERATION_COMMITTED","approval_sha256":sha,
                    "runtime_policy_active":True,"live_pve_verified":False,**FLAGS}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("review","verify","stage","commit","status"))
    p.add_argument("--confirm")
    p.add_argument("--fixture")
    args=p.parse_args(argv)
    try:
        os.umask(0o077)
        result=operate(Path(args.fixture) if args.fixture else a.PRODUCTION_ROOT,
                       Path(__file__).absolute().parents[2],args.command,args.confirm,fixture=args.fixture is not None)
        print(kit.canonical(result).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","runtime_policy_active":false,"installation_authorized":false,"provisioning_authorized":false,"automatic_deployment_enabled":false}')
        return 2

if __name__=="__main__":raise SystemExit(main())
