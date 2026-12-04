#!/usr/bin/env python3
"""Independent local recovery and signed migration review; no automatic apply.

Recovery can complete a published marker or close an unpublished desired
attempt under a separate signature. No pointer rewrite, deletion or replay.
Migration review produces an exact continuity contract, not an installation.
"""
from __future__ import annotations
import argparse
from contextlib import nullcontext
import copy
import os
from pathlib import Path
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).absolute().parent))
import native_authority as a
u=a.u;d=a.d;en=a.en;op=a.op;kit=a.kit;require=a.require
RECOVERY_NAMESPACE="pve-deepaudit-universal-recovery"
MIGRATION_NAMESPACE="pve-deepaudit-universal-migration"
FLAGS=u.FLAGS


def migration_state(old,commit):
    u.validate_state(old)
    en.pin(commit,kit.SHA40)
    require(old["active_commit"]!=commit and old["generation"]<u.MAX_GENERATION)
    # Do not use for an already mixed-version prior. Keep every credential,
    # retirement, incarnation, scope and installation identity unchanged.
    require(all(row["collector_commit"]==old["active_commit"] for row in old["bindings"]))
    result=copy.deepcopy(old)
    result["active_commit"]=commit
    result["generation"]+=1
    for row in result["bindings"]:
        row["collector_commit"]=commit
    u.validate_state(result)
    return result


def migration_document(prior,old_trust,new_trust,*,now,expires):
    """Pure review contract; public trust provenance still needs verification."""
    a.validate_snapshot(prior)
    for trust in (old_trust,new_trust):
        en.exact(trust,"schema enabled installation_id source approval_signer_sha256 control_signer_sha256 release_signer_sha256")
        require(trust["schema"]==u.P+"authority-trust-v1" and trust["enabled"] is True and
                trust["installation_id"]==prior["state"]["installation_id"])
        en.exact(trust["source"],"commit tree manifest_sha256")
        en.pin(trust["source"]["commit"],kit.SHA40);en.pin(trust["source"]["tree"],kit.SHA40)
        en.pin(trust["source"]["manifest_sha256"])
        for role in ("approval","control","release"):en.pin(trust[role+"_signer_sha256"])
        require(len({trust[role+"_signer_sha256"] for role in ("approval","control","release")})==3)
    require(old_trust["source"]["commit"]==prior["state"]["active_commit"] and old_trust!=new_trust)
    require(type(now) is int and type(expires) is int and 0<=now<expires<=now+900)
    if old_trust["source"]["commit"]==new_trust["source"]["commit"]:
        require(old_trust["source"]==new_trust["source"])
        next_state=copy.deepcopy(prior["state"])
        require(next_state["generation"]<u.MAX_GENERATION)
        next_state["generation"]+=1
    else:
        next_state=migration_state(prior["state"],new_trust["source"]["commit"])
    candidate=a.snapshot(next_state,prior["pbs_profile"])
    return {"schema":u.P+"migration-review-v1","installation_id":prior["state"]["installation_id"],
            "prior_snapshot_sha256":d.digest(prior),"candidate_snapshot_sha256":d.digest(candidate),
            "old_trust_sha256":d.digest(old_trust),"new_trust_sha256":d.digest(new_trust),
            "old_source":old_trust["source"],"new_source":new_trust["source"],
            "issued":now,"expires":expires,"candidate_snapshot":candidate,**FLAGS}


def check_migration_side(trust,root,anchors,*,historical=False):
    source=trust["source"]
    if historical:
        # Historical exact Kit inventory is accepted only for the old side;
        # candidate installations never use this compatibility path.
        try:checked=kit.verify(root,source["commit"],source["manifest_sha256"])
        except ValueError:checked=kit.verify_previous_universal(root,source["commit"],source["manifest_sha256"])
    else:checked=kit.verify(root,source["commit"],source["manifest_sha256"])
    require(checked["tree"]==source["tree"])
    en.protected_workspace(anchors)
    require(set(os.listdir(anchors))=={role+"-allowed-signers" for role in ("approval","control","release")})
    keys={}
    for role in ("approval","control","release"):
        raw=u.read_private_bytes(anchors/(role+"-allowed-signers"),8192)
        require(kit.sha(raw)==trust[role+"_signer_sha256"])
        keys[role]=a.anchor_key(raw,a.IDENTITY if role=="approval" else "pve-deepaudit-release")
    require(len(set(keys.values()))==3)
    return keys


def signature(raw,anchor,sig,namespace):
    p=subprocess.run(["/usr/bin/ssh-keygen","-Y","verify","-f",str(anchor),
        "-I",a.IDENTITY,"-n",namespace,"-s",str(sig)],input=raw,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,timeout=10,check=False,env={"PATH":"/usr/bin:/bin","LANG":"C"})
    require(p.returncode==0)


def verify_migration(doc,prior,old_trust,new_trust,old_kit,new_kit,old_anchors,new_anchors,old_sig,new_sig,*,now):
    require(doc==migration_document(prior,old_trust,new_trust,now=doc["issued"],expires=doc["expires"]) and
            type(now) is int and doc["issued"]<=now<=doc["expires"])
    old=check_migration_side(old_trust,old_kit,old_anchors,historical=True)
    new=check_migration_side(new_trust,new_kit,new_anchors)
    # Role changes are not allowed even across the trust boundary.
    require(all(old[x]!=new[y] for x in old for y in new if x!=y))
    for path,anchors in ((old_sig,old_anchors),(new_sig,new_anchors)):
        u.read_private_bytes(path,32768)
        signature(kit.canonical(doc),anchors/"approval-allowed-signers",path,MIGRATION_NAMESPACE)
    return {"status":"DUAL_SIGNED_MIGRATION_REVIEW_ONLY","migration_sha256":d.digest(doc),
            "source_and_trust_continuity_verified":True,"installed_state_verified":False,
            "runtime_policy_applied":False,**FLAGS}


def pending(folder,g,cfg,trust,kind):
    require(kind in ("desired","activation"))
    if kind=="desired":
        pointer=a.validate_snapshot(a.read_doc(folder/"active.json"))
        generation=pointer["state"]["generation"]
        snap,prior,plan,evidence,approval=g._desired(folder,trust,generation,completion_pending=True)
        require(snap==pointer)
        if generation>1:
            previous,*_=g.desired(folder,trust,generation-1)
            require(previous==prior)
        expected=a.approval_document(plan,prior,evidence,d.digest(trust),trust["approval_signer_sha256"],
                                     now=evidence["observed_at"])
        require(expected==approval)
        stem=g.desired_attempt(folder,trust,generation)[0]
        stage=folder/(stem+".staged")
        a.stage_matches(stage,a.stage_files(plan,evidence,prior,approval,a.private_root_file(stage/"approval.sig",32768)))
    else:
        approval,snap,_=g._active(folder,cfg,completion_pending=True)
        generation=approval["generation"]
        pointer=approval
        require(a.read_doc(folder/"active.json")==snap)
        config,other,index=g.config_context(folder,cfg)
        require(other==trust)
        stem=g.activation_attempt(folder,config,trust,index,generation)[0]
    # Any later attempt, or a leftover uncommitted temporary pointer, is
    # ambiguous; never complete it from a guessed state.
    require(not os.path.lexists(folder/(stem+".next.json")))
    later=("generation-" if kind=="desired" else "activation-")+str(generation+1)
    require(not any(name.startswith(later+".") or name.startswith(later+"-attempt-")
                    for name in os.listdir(folder)))
    return stem,generation,pointer,approval


def recovery_document(folder,g,cfg,trust,kind,*,issued,expires,now):
    require(type(issued) is int and type(expires) is int and type(now) is int and
            0<=issued<=now<=expires<=issued+300 and issued<expires)
    stem,generation,pointer,approval=pending(folder,g,cfg,trust,kind)
    return {"schema":u.P+"recovery-v1","operation":"COMPLETE_PUBLISHED_MARKER_ONLY",
            "kind":kind,"installation_id":trust["installation_id"],"source":trust["source"],
            "generation":generation,"trust_sha256":d.digest(trust),"pointer_sha256":d.digest(pointer),
            "original_approval_sha256":d.digest(approval),"issued":issued,"expires":expires}


def recover(folder,bootstrap,kind,command,confirmation,*,fixture=False,now=None):
    a.protected_root(folder,fixture=fixture)
    require(now is None or fixture)
    now=int(time.time()) if now is None else now
    with a.locked(folder):
        trust=a.load_trust(folder,bootstrap,fixture=fixture)
        sys.path.insert(0,str(bootstrap/"src"))
        from pve_deepaudit import policy_generation as g,release_management as rm
        if not fixture:
            for module in (g,rm):
                require(Path(module.__file__).resolve()==bootstrap/"src/pve_deepaudit"/(module.__name__.split(".")[-1]+".py"))
        cfg=folder/"runtime-config.json" if fixture else g.RUNTIME_CONFIG
        inbox=folder/"recovery-inbox"
        en.protected_workspace(inbox)
        stem,generation,_,approval=pending(folder,g,cfg,trust,kind)
        reservation=folder/(stem+".recovery")
        require(not os.path.lexists(reservation))
        if command=="review":
            doc=recovery_document(folder,g,cfg,trust,kind,issued=now,expires=now+300,now=now)
            require(confirmation=="REVIEW:"+doc["pointer_sha256"])
            op.private_new(inbox/"unsigned-recovery.json",kit.canonical(doc));en.sync(inbox)
            return {"status":"UNSIGNED_RECOVERY_REVIEW_ONLY","recovery_sha256":d.digest(doc),**FLAGS}
        require(command=="complete")
        doc=a.read_doc(inbox/"recovery.json",8192)
        sig=inbox/"recovery.sig"
        raw_sig=a.private_root_file(sig,32768)
        expected=recovery_document(folder,g,cfg,trust,kind,issued=doc["issued"],expires=doc["expires"],now=now)
        require(doc==expected and confirmation=="COMPLETE:"+d.digest(doc))
        signature(kit.canonical(doc),folder/"approval-allowed-signers",sig,RECOVERY_NAMESPACE)
        with (nullcontext() if fixture else rm.native_release_session(trust["source"]["commit"])):
            if not fixture:
                require(rm.native_services_inactive())
                _,approved=rm._control_anchor()
                require(approved==trust["source"]["commit"])
            # A consumed recovery is never retried. Preserve approval and
            # signature before writing the sole missing committed marker.
            reservation.mkdir(mode=0o700);en.sync(folder)
            op.private_new(reservation/"approval.json",kit.canonical(doc))
            op.private_new(reservation/"approval.sig",raw_sig)
            en.sync(reservation)
            fresh=now if fixture else int(time.time())
            require(a.load_trust(folder,bootstrap,fixture=fixture)==trust and
                    recovery_document(folder,g,cfg,trust,kind,issued=doc["issued"],expires=doc["expires"],now=fresh)==doc)
            signature(kit.canonical(doc),folder/"approval-allowed-signers",reservation/"approval.sig",RECOVERY_NAMESPACE)
            op.private_new(folder/(stem+".committed.json"),kit.canonical(approval));en.sync(folder)
            if kind=="activation":g.active(folder,cfg)
            else:g.desired(folder,trust,generation)
            return {"status":"PUBLISHED_MARKER_RECOVERED","generation":generation,
                    "recovery_sha256":d.digest(doc),"pointer_changed":False,"automatic_retry":False,**FLAGS}


def close_failure(folder,bootstrap,command,confirmation,*,fixture=False,now=None):
    """Separately signed termination of an unpublished desired attempt.

    A partial closure is consumed and blocks further attempts. The old
    pointer, reservation, started marker and all partial bytes stay in place.
    The original detached signature must be supplied again if staging was
    interrupted before it was durably recorded.
    """
    a.protected_root(folder,fixture=fixture)
    require(now is None or fixture)
    now=int(time.time()) if now is None else now
    require(command in ("failure-review","failure-close"))
    with a.locked(folder):
        trust=a.load_trust(folder,bootstrap,fixture=fixture)
        sys.path.insert(0,str(bootstrap/"src"))
        from pve_deepaudit import policy_generation as g,release_management as rm
        if not fixture:
            for module in (g,rm):
                require(Path(module.__file__).resolve()==bootstrap/"src/pve_deepaudit"/(module.__name__.split(".")[-1]+".py"))
        cfg=folder/"runtime-config.json" if fixture else g.RUNTIME_CONFIG
        inbox=folder/"recovery-inbox"
        en.protected_workspace(inbox)
        def state():
            prior=a.validate_snapshot(a.read_doc(folder/"active.json"))
            generation=prior["state"]["generation"]+1
            if generation>1:
                require(g.desired(folder,trust,generation-1)[0]==prior)
            runtime=None
            if os.path.lexists(folder/"runtime-active.json"):
                runtime,_,_=g.active(folder,cfg)
            stem,floor,prior_sha=g.desired_attempt(folder,trust,generation)
            ordinal=1 if stem==g.desired_stem(generation,1) else int(stem.rsplit("-",1)[1])
            original=a.read_doc(folder/(stem+".reserved.json"),8192)
            g.require_fresh_desired_attempt(original,floor,prior_sha)
            require(ordinal<g.MAX_DESIRED_ATTEMPTS)
            return prior,runtime,generation,ordinal,stem,original
        prior,runtime,generation,ordinal,stem,original=state()
        original_path=inbox/"original-approval.sig"
        original_sig=a.private_root_file(original_path,32768)
        g.verify_signature(folder,original,original_path,a.NAMESPACE)
        def document(issued,expires):
            return g.desired_failure_document(folder,trust,generation,ordinal,prior,runtime,
                                               issued=issued,expires=expires)
        if command=="failure-review":
            doc=document(now,now+300)
            require(confirmation=="REVIEW:"+d.digest(prior))
            op.private_new(inbox/"unsigned-failure.json",kit.canonical(doc));en.sync(inbox)
            return {"status":"UNSIGNED_FAILURE_REVIEW_ONLY","failure_sha256":d.digest(doc),**FLAGS}
        doc=a.read_doc(inbox/"failure.json",32768)
        sigpath=inbox/"failure.sig"
        raw_sig=a.private_root_file(sigpath,32768)
        require(doc["issued"]<=now<=doc["expires"] and
                doc==document(doc["issued"],doc["expires"]) and
                confirmation=="CLOSE:"+d.digest(doc))
        g.verify_signature(folder,doc,sigpath,RECOVERY_NAMESPACE)
        with (nullcontext() if fixture else rm.native_release_session(trust["source"]["commit"])):
            if not fixture:
                require(rm.native_services_inactive())
                _,approved=rm._control_anchor()
                require(approved==trust["source"]["commit"])
            require(a.load_trust(folder,bootstrap,fixture=fixture)==trust and
                    state()==(prior,runtime,generation,ordinal,stem,original))
            closure=folder/(stem+".failed")
            closure.mkdir(mode=0o700);en.sync(folder)
            for name,raw in (("approval.json",kit.canonical(doc)),("approval.sig",raw_sig),
                             ("original-approval.sig",original_sig),("prior.json",kit.canonical(prior)),
                             ("prior-runtime.json",kit.canonical(runtime))):
                op.private_new(closure/name,raw)
            en.sync(closure)
            fresh=now if fixture else int(time.time())
            require(doc["issued"]<=fresh<=doc["expires"] and
                    a.load_trust(folder,bootstrap,fixture=fixture)==trust and
                    a.read_doc(folder/"active.json")==prior and
                    (a.read_doc(folder/"runtime-active.json",8192) if runtime is not None else
                     None if not os.path.lexists(folder/"runtime-active.json") else False)==runtime and
                    document(doc["issued"],doc["expires"])==doc)
            g.verify_signature(folder,original,closure/"original-approval.sig",a.NAMESPACE)
            g.verify_signature(folder,doc,closure/"approval.sig",RECOVERY_NAMESPACE)
            completion={"schema":u.P+"desired-failure-completion-v1","failure_sha256":d.digest(doc),
                        "closed_at":fresh}
            op.private_new(closure/"completed.json",kit.canonical(completion));en.sync(closure);en.sync(folder)
            require(g.desired_attempt(folder,trust,generation)==(g.desired_stem(generation,ordinal+1),doc["expires"],d.digest(prior)))
            return {"status":"UNPUBLISHED_DESIRED_FAILURE_CLOSED","generation":generation,
                    "attempt":ordinal,"failure_sha256":d.digest(doc),"pointer_changed":False,
                    "automatic_retry":False,**FLAGS}


def close_activation_failure(folder,bootstrap,command,confirmation,*,fixture=False,now=None):
    """Terminate a failed activation without changing the published runtime."""
    import native_activation as activation
    a.protected_root(folder,fixture=fixture)
    require(now is None or fixture)
    now=int(time.time()) if now is None else now
    require(command in ("failure-review","failure-close"))
    with a.locked(folder):
        g,rm,cfg,config,trust,index=activation.context(folder,bootstrap,fixture)
        inbox=folder/"recovery-inbox"
        en.protected_workspace(inbox)
        def state():
            snap=a.validate_snapshot(a.read_doc(folder/"active.json"))
            generation=snap["state"]["generation"]
            require(g.desired(folder,trust,generation)[0]==snap)
            previous=None
            if os.path.lexists(folder/"runtime-active.json"):
                previous,prior,_=g.active(folder,cfg)
                require(previous["generation"]+1==generation and
                        g.desired(folder,trust,generation)[1]==prior)
            else:require(generation==1)
            stem,ordinal,floor,prior_sha=g.activation_attempt(folder,config,trust,index,generation)
            original=a.read_doc(folder/(stem+".reserved.json"),8192)
            g.require_fresh_activation_attempt(original,ordinal,floor,prior_sha)
            require(ordinal<g.MAX_DESIRED_ATTEMPTS)
            return snap,previous,generation,ordinal,stem,original
        snap,previous,generation,ordinal,stem,original=state()
        original_path=inbox/"original-approval.sig"
        original_sig=a.private_root_file(original_path,32768)
        g.verify_signature(folder,original,original_path,activation.NAMESPACE)
        def document(issued,expires):
            return g.activation_failure_document(folder,config,trust,index,generation,ordinal,previous,
                                                 issued=issued,expires=expires)
        if command=="failure-review":
            doc=document(now,now+300)
            require(confirmation=="REVIEW:"+d.digest(previous))
            op.private_new(inbox/"unsigned-failure.json",kit.canonical(doc));en.sync(inbox)
            return {"status":"UNSIGNED_FAILURE_REVIEW_ONLY","failure_sha256":d.digest(doc),**FLAGS}
        doc=a.read_doc(inbox/"failure.json",32768)
        sigpath=inbox/"failure.sig"
        raw_sig=a.private_root_file(sigpath,32768)
        require(doc["issued"]<=now<=doc["expires"] and doc==document(doc["issued"],doc["expires"]) and
                confirmation=="CLOSE:"+d.digest(doc))
        g.verify_signature(folder,doc,sigpath,RECOVERY_NAMESPACE)
        with (nullcontext() if fixture else rm.native_release_session(trust["source"]["commit"])):
            if not fixture:
                require(rm.native_services_inactive())
                _,approved=rm._control_anchor()
                require(approved==trust["source"]["commit"])
            require(activation.context(folder,bootstrap,fixture)[3:]==(config,trust,index) and
                    state()==(snap,previous,generation,ordinal,stem,original))
            closure=folder/(stem+".failed")
            closure.mkdir(mode=0o700);en.sync(folder)
            for name,raw in (("approval.json",kit.canonical(doc)),("approval.sig",raw_sig),
                             ("original-approval.sig",original_sig),("prior-runtime.json",kit.canonical(previous))):
                op.private_new(closure/name,raw)
            en.sync(closure)
            fresh=now if fixture else int(time.time())
            require(doc["issued"]<=fresh<=doc["expires"] and
                    activation.context(folder,bootstrap,fixture)[3:]==(config,trust,index) and
                    a.read_doc(folder/"active.json")==snap and
                    (a.read_doc(folder/"runtime-active.json",8192) if previous is not None else
                     None if not os.path.lexists(folder/"runtime-active.json") else False)==previous and
                    document(doc["issued"],doc["expires"])==doc)
            g.verify_signature(folder,original,closure/"original-approval.sig",activation.NAMESPACE)
            g.verify_signature(folder,doc,closure/"approval.sig",RECOVERY_NAMESPACE)
            completion={"schema":u.P+"activation-failure-completion-v1","failure_sha256":d.digest(doc),
                        "closed_at":fresh}
            op.private_new(closure/"completed.json",kit.canonical(completion));en.sync(closure);en.sync(folder)
            require(g.activation_attempt(folder,config,trust,index,generation)==
                    (g.activation_stem(generation,ordinal+1),ordinal+1,doc["expires"],None if previous is None else d.digest(previous)))
            return {"status":"UNPUBLISHED_ACTIVATION_FAILURE_CLOSED","generation":generation,
                    "attempt":ordinal,"failure_sha256":d.digest(doc),"pointer_changed":False,
                    "automatic_retry":False,**FLAGS}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("review","complete","failure-review","failure-close","migration-review","migration-verify"))
    p.add_argument("--kind",choices=("desired","activation"))
    p.add_argument("--confirm")
    p.add_argument("--fixture")
    for name in ("prior","old-trust","new-trust","old-kit","new-kit","old-anchors","new-anchors","old-sig","new-sig","document"):
        p.add_argument("--"+name)
    args=p.parse_args(argv)
    try:
        os.umask(0o077)
        now=int(time.time())
        if args.command.startswith("migration-"):
            require(os.geteuid()!=0 and args.fixture is None and args.kind is None and not Path("/etc/pve").exists())
            prior,old,new=[u.read_private(x) for x in (args.prior,args.old_trust,args.new_trust)]
            if args.command=="migration-review":
                doc=migration_document(prior,old,new,now=now,expires=now+900)
                require(args.confirm=="MIGRATION-REVIEW:"+d.digest(prior)+":"+d.digest(new))
                u.new_private(args.document,doc)
                result={"status":"UNSIGNED_MIGRATION_REVIEW_ONLY","migration_sha256":d.digest(doc),**FLAGS}
            else:
                result=verify_migration(u.read_private(args.document),prior,old,new,
                    *[u.path_value(x) for x in (args.old_kit,args.new_kit,args.old_anchors,args.new_anchors,args.old_sig,args.new_sig)],now=now)
        elif args.command.startswith("failure-"):
            require(args.kind in ("desired","activation"))
            closer=close_failure if args.kind=="desired" else close_activation_failure
            result=closer(Path(args.fixture) if args.fixture else a.PRODUCTION_ROOT,
                Path(__file__).absolute().parents[2],args.command,args.confirm,fixture=args.fixture is not None)
        else:
            require(args.kind is not None)
            result=recover(Path(args.fixture) if args.fixture else a.PRODUCTION_ROOT,
                Path(__file__).absolute().parents[2],args.kind,args.command,args.confirm,fixture=args.fixture is not None)
        print(kit.canonical(result).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","installation_authorized":false,"automatic_deployment_enabled":false}')
        return 2

if __name__=="__main__":raise SystemExit(main())
