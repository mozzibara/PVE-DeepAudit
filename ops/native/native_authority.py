#!/usr/bin/env python3
"""Separately reviewed operator policy authority; never an audit runtime command.

Commits a root-protected desired-state snapshot, not live transport policy.
Independent installation of the bootstrap, public trust and observed state
is required. No key issuance, service commands, network calls or rollback.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).absolute().parent))
import native_deployment as d
u=d.u
kit=d.kit
en=d.en
op=d.op
require=en.require
P=u.P
FLAGS=u.FLAGS
NAMESPACE="pve-deepaudit-universal-policy"
IDENTITY="pve-deepaudit-policy-operator"
PRODUCTION_ROOT=Path("/var/lib/pve-deepaudit/universal-policy")
BOOTSTRAP=Path("/opt/pve-deepaudit-universal-control")
MAX_EVIDENCE_AGE=300


def snapshot(state,pbs):
    u.validate_state(state)
    require((pbs is None)==(state["pbs_profile_sha256"] is None))
    if pbs is not None:
        require(u.pbs_digest(pbs)==state["pbs_profile_sha256"])
    host={"schema":"pve-deepaudit-host-tls-v1","guests":[
        {k:row[k] for k in ("type","vmid","address","certificate_sha256")}
        for row in state["bindings"]]}
    return {"schema":P+"authority-snapshot-v1","state":state,
            "host_policy":host,"pbs_profile":pbs}


def validate_snapshot(doc):
    en.exact(doc,"schema state host_policy pbs_profile")
    require(doc==snapshot(doc["state"],doc["pbs_profile"]))
    return doc


def candidate_snapshot(plan,prior):
    u.plan_digest(plan)
    validate_snapshot(prior)
    require(prior["state"]==plan["prior"])
    action=plan["intent"]["pbs_action"]
    pbs=prior["pbs_profile"] if action=="KEEP" else plan["intent"]["pbs_profile"]
    return snapshot(plan["candidate_state"],pbs)


def evidence_for_review(plan,observed_at,guest_readiness,pbs_readiness):
    u.plan_digest(plan)
    return {"schema":P+"authority-evidence-v1","installation_id":plan["prior"]["installation_id"],
            "inventory":plan["inventory"],"observed_at":observed_at,
            "guest_readiness":guest_readiness,"pbs_readiness":pbs_readiness}


def validate_evidence(plan,evidence,*,now):
    en.exact(evidence,"schema installation_id inventory observed_at guest_readiness pbs_readiness")
    require(evidence["schema"]==P+"authority-evidence-v1" and
            evidence["installation_id"]==plan["prior"]["installation_id"] and
            evidence["inventory"]==plan["inventory"] and
            type(evidence["observed_at"]) is int and
            plan["issued"]<=evidence["observed_at"]<=now and
            now-evidence["observed_at"]<=MAX_EVIDENCE_AGE)
    selected={en.identity(row):row["next"] for row in plan["intent"]["actions"] if row["next"] is not None}
    ready=evidence["guest_readiness"]
    require(type(ready) is list and len(ready)==len(selected))
    seen=set()
    for row in ready:
        en.exact(row,"type vmid binding_sha256 package_sha256 local_preparation_sha256")
        ident=en.identity(row)
        require(ident in selected and ident not in seen and row["binding_sha256"]==d.digest(selected[ident]))
        for k in ("package_sha256","local_preparation_sha256"):
            en.pin(row[k])
        seen.add(ident)
    pbs=evidence["pbs_readiness"]
    if plan["intent"]["pbs_action"] in ("REGISTER","REPLACE"):
        en.exact(pbs,"profile_sha256 local_preparation_sha256")
        require(type(plan["inventory"]["pbs_storage_count"]) is int and plan["inventory"]["pbs_storage_count"]>0)
        require(pbs["profile_sha256"]==plan["candidate_state"]["pbs_profile_sha256"])
        en.pin(pbs["local_preparation_sha256"])
    else:
        require(pbs is None)
    return evidence


def approval_document(plan,prior,evidence,trust_sha,signer_sha,*,now):
    u.plan_digest(plan)
    require(type(now) is int and plan["issued"]<=now<=plan["expires"])
    en.pin(trust_sha)
    en.pin(signer_sha)
    candidate=candidate_snapshot(plan,prior)
    validate_evidence(plan,evidence,now=now)
    return {"schema":P+"signed-policy-approval-v1","operation":"COMMIT_DESIRED_POLICY",
            "installation_id":plan["prior"]["installation_id"],
            "generation":plan["candidate_state"]["generation"],
            "source":plan["profile"]["source"],"plan_sha256":u.plan_digest(plan),
            "prior_snapshot_sha256":d.digest(prior),"candidate_snapshot_sha256":d.digest(candidate),
            "evidence_sha256":d.digest(evidence),"trust_sha256":trust_sha,
            "signer_sha256":signer_sha,"issued":plan["issued"],"expires":plan["expires"]}


def protected_root(folder,*,fixture):
    require(os.geteuid()==os.getegid()==0 and "SSH_ORIGINAL_COMMAND" not in os.environ
            and "SSH_CONNECTION" not in os.environ and "SSH_TTY" not in os.environ)
    if fixture:
        return d.fixture_root(folder)
    require(folder==PRODUCTION_ROOT and Path("/etc/pve").is_dir())
    en.protected_workspace(folder)
    for p in (folder,*folder.parents):
        m=p.lstat()
        require(stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)
    return folder


def private_root_file(path,cap=u.MAX_INPUT):
    raw=u.read_private_bytes(path,cap)
    m=path.lstat()
    require(m.st_uid==m.st_gid==0 and m.st_nlink==1)
    return raw


def read_doc(path,cap=u.MAX_INPUT):
    raw=private_root_file(path,cap)
    value=op.load(raw)
    require(raw==kit.canonical(value))
    return value


def anchor_key(raw,identity):
    parts=raw.decode("ascii").split()
    require(len(parts)==3 and len(raw.splitlines())==1 and
            parts[0]==identity and parts[1]=="ssh-ed25519" and
            re.fullmatch(r"[A-Za-z0-9+/=]{40,120}",parts[2]) is not None)
    return parts[2]


def load_trust(folder,bootstrap,*,fixture):
    protected_root(folder,fixture=fixture)
    trust=read_doc(folder/"trust.json",8192)
    en.exact(trust,"schema enabled installation_id source approval_signer_sha256 control_signer_sha256 release_signer_sha256")
    require(trust["schema"]==P+"authority-trust-v1" and trust["enabled"] is True)
    en.pin(trust["installation_id"])
    source=trust["source"]
    en.exact(source,"commit tree manifest_sha256")
    require(fixture or bootstrap==BOOTSTRAP)
    op.protected_input(bootstrap)
    checked=kit.verify(bootstrap,source["commit"],source["manifest_sha256"])
    require(checked["tree"]==source["tree"])
    keys=[]
    for name,identity in (("approval",IDENTITY),("control","pve-deepaudit-release"),("release","pve-deepaudit-release")):
        en.pin(trust[name+"_signer_sha256"])
        raw=private_root_file(folder/(name+"-allowed-signers"),8192)
        require(kit.sha(raw)==trust[name+"_signer_sha256"])
        keys.append(anchor_key(raw,identity))
        if not fixture and name!="approval":
            fixed=Path("/etc/pve-deepaudit")/(name+"-allowed-signers")
            for p in fixed.parents:
                m=p.lstat()
                require(stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)
            m=fixed.lstat()
            require(stat.S_ISREG(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)
            require(kit.read_file(fixed,8192)==raw)
    require(len(set(keys))==3)
    return trust


@contextmanager
def locked(folder):
    fd=os.open(folder/"authority.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        m=os.fstat(fd)
        require(stat.S_ISREG(m.st_mode) and m.st_uid==m.st_gid==0 and
                stat.S_IMODE(m.st_mode)==0o600 and m.st_nlink==1)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verify_signature(folder,raw,sigpath):
    private_root_file(sigpath,32768)
    p=subprocess.run(["/usr/bin/ssh-keygen","-Y","verify","-f",str(folder/"approval-allowed-signers"),
        "-I",IDENTITY,"-n",NAMESPACE,"-s",str(sigpath)],input=raw,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,timeout=10,check=False,env={"PATH":"/usr/bin:/bin","LANG":"C"})
    require(p.returncode==0)


def review_inbox(folder,trust,*,now):
    root=folder/"inbox"
    en.protected_workspace(root)
    plan=read_doc(root/"plan.json")
    evidence=read_doc(folder/"evidence.json")
    prior=read_doc(folder/"active.json")
    require(plan["profile"]["source"]==trust["source"] and
            plan["prior"]["installation_id"]==trust["installation_id"])
    expected=approval_document(plan,prior,evidence,d.digest(trust),trust["approval_signer_sha256"],now=now)
    return plan,evidence,prior,expected


def authenticate_approval(folder,trust,*,now):
    root=folder/"inbox"
    en.protected_workspace(root)
    raw=private_root_file(root/"approval.json",8192)
    doc=op.load(raw)
    en.exact(doc,"schema operation installation_id generation source plan_sha256 prior_snapshot_sha256 candidate_snapshot_sha256 evidence_sha256 trust_sha256 signer_sha256 issued expires")
    require(raw==kit.canonical(doc) and doc["schema"]==P+"signed-policy-approval-v1" and
            doc["operation"]=="COMMIT_DESIRED_POLICY" and doc["installation_id"]==trust["installation_id"] and
            doc["source"]==trust["source"] and doc["trust_sha256"]==d.digest(trust) and
            doc["signer_sha256"]==trust["approval_signer_sha256"] and
            type(doc["generation"]) is int and 1<=doc["generation"]<=u.MAX_GENERATION and
            type(doc["issued"]) is int and type(doc["expires"]) is int and
            doc["issued"]<=now<=doc["expires"]<=doc["issued"]+3600)
    for k in ("plan_sha256","prior_snapshot_sha256","candidate_snapshot_sha256","evidence_sha256"):
        en.pin(doc[k])
    sig=root/"approval.sig"
    verify_signature(folder,raw,sig)
    return doc,private_root_file(sig,32768)


def inbox(folder,trust,*,now):
    approval,sig=authenticate_approval(folder,trust,now=now)
    plan,evidence,prior,expected=review_inbox(folder,trust,now=now)
    require(approval==expected)
    return plan,evidence,prior,expected,sig


def stage_files(plan,evidence,prior,approval,sig):
    docs={"plan.json":plan,"evidence.json":evidence,"prior.json":prior,
          "candidate.json":candidate_snapshot(plan,prior),"approval.json":approval}
    return {**{name:kit.canonical(doc) for name,doc in docs.items()},"approval.sig":sig}


def stage_matches(stage,expected):
    en.protected_workspace(stage)
    require(kit._inventory(stage)==(set(expected),set()))
    require(all(private_root_file(stage/name)==data for name,data in expected.items()))


def pending_generation(folder,prior,g,trust):
    # Logical generation continuity is independent of append-only attempts.
    return g.desired_attempt(folder,trust,prior["state"]["generation"]+1)[0]


def operate(folder,bootstrap,command,confirmation=None,*,fixture=False,now=None):
    """Exact protected store only. Fixture clock injection is test-only."""
    protected_root(folder,fixture=fixture)
    require(now is None or fixture)
    now=int(time.time()) if now is None else now
    with locked(folder):
        trust=load_trust(folder,bootstrap,fixture=fixture)
        # Imports follow root-protected exact Kit verification. The independent
        # bootstrap must be reviewed before execution, not trusted by itself.
        sys.path.insert(0,str(bootstrap/"src"))
        from pve_deepaudit import release_management as rm,policy_generation as g
        if not fixture:
            for module in (rm,g):
                require(Path(module.__file__).resolve()==(bootstrap/"src/pve_deepaudit"/(module.__name__.split(".")[-1]+".py")).resolve())
        if command=="status":
            active=validate_snapshot(read_doc(folder/"active.json"))
            require(active["state"]["installation_id"]==trust["installation_id"])
            status="READY_FOR_SEPARATE_APPROVAL"
            # A started or reserved uncommitted attempt requires operator review.
            try:
                stem=pending_generation(folder,active,g,trust)
                if any(os.path.lexists(folder/(stem+s)) for s in (".reserved.json",".staged",".started.json",".next.json",".committed.json")):
                    status="RECOVERY_REQUIRED"
            except (OSError,ValueError,TypeError,KeyError):
                status="RECOVERY_REQUIRED"
            if active["state"]["generation"]:
                try:
                    last=g.desired_attempt(folder,trust,active["state"]["generation"])[0]
                    old=read_doc(folder/(last+".committed.json"),8192)
                    stage=folder/(last+".staged")
                    en.protected_workspace(stage)
                    require(old["candidate_snapshot_sha256"]==d.digest(active) and
                            read_doc(folder/(last+".reserved.json"),8192)==old and
                            read_doc(folder/(last+".started.json"),8192)==old)
                    plan=read_doc(stage/"plan.json")
                    evidence=read_doc(stage/"evidence.json")
                    prior=read_doc(stage/"prior.json")
                    # Historical proof: expiry prevents new execution, not
                    # verification of an already committed snapshot.
                    expected=approval_document(plan,prior,evidence,old["trust_sha256"],
                        old["signer_sha256"],now=evidence["observed_at"])
                    require(old==expected and old["trust_sha256"]==d.digest(trust) and
                            old["signer_sha256"]==trust["approval_signer_sha256"])
                    verify_signature(folder,kit.canonical(old),stage/"approval.sig")
                    stage_matches(stage,stage_files(plan,evidence,prior,old,
                                                  private_root_file(stage/"approval.sig",32768)))
                except (OSError,ValueError,TypeError,KeyError):
                    status="RECOVERY_REQUIRED"
            return {"status":status,"generation":active["state"]["generation"],
                    "runtime_policy_applied":False,**FLAGS}
        if command=="review":
            plan,evidence,prior,approval=review_inbox(folder,trust,now=now)
            require(confirmation=="REVIEW:"+u.plan_digest(plan))
            _,closed_at,prior_sha=g.desired_attempt(folder,trust,approval["generation"])
            g.require_fresh_desired_attempt(approval,closed_at,prior_sha)
            if not fixture:u.revalidate_current_inventory(plan)
            # Unsigned bytes for the independently held operator signer.
            # Never call a private key or turn a review into an approval.
            op.private_new(folder/"inbox"/"unsigned-approval.json",kit.canonical(approval))
            en.sync(folder/"inbox")
            return {"status":"UNSIGNED_APPROVAL_REVIEW_ONLY","approval_sha256":d.digest(approval),
                    "runtime_policy_applied":False,**FLAGS}
        require(command in ("verify","stage","commit"))
        if command=="commit":
            # Authenticate the exact signed intent without trusting current
            # observations yet. Consume an authenticated attempt before
            # checking drift or staged bytes; a restored file cannot replay it.
            signed,_=authenticate_approval(folder,trust,now=now)
            signed_sha=d.digest(signed)
            require(confirmation=="COMMIT:"+signed_sha)
            stem,closed_at,prior_sha=g.desired_attempt(folder,trust,signed["generation"])
            g.require_fresh_desired_attempt(signed,closed_at,prior_sha)
            require(read_doc(folder/(stem+".reserved.json"),8192)==signed and
                    not os.path.lexists(folder/(stem+".committed.json")))
            op.private_new(folder/(stem+".started.json"),kit.canonical(signed))
            en.sync(folder)
        plan,evidence,prior,approval,sig=inbox(folder,trust,now=now)
        sha=d.digest(approval)
        stem,closed_at,prior_sha=g.desired_attempt(folder,trust,approval["generation"])
        g.require_fresh_desired_attempt(approval,closed_at,prior_sha)
        if prior["state"]["generation"]:
            require(g.desired(folder,trust,prior["state"]["generation"])[0]==prior)
        if command=="verify":
            if not fixture:u.revalidate_current_inventory(plan)
            return {"status":"INDEPENDENT_SIGNATURE_VERIFIED","approval_sha256":sha,
                    "runtime_policy_applied":False,**FLAGS}
        require(confirmation==command.upper()+":"+sha)
        require(stem==pending_generation(folder,prior,g,trust))
        stage=folder/(stem+".staged")
        reserved=folder/(stem+".reserved.json")
        started=folder/(stem+".started.json")
        committed=folder/(stem+".committed.json")
        expected=stage_files(plan,evidence,prior,approval,sig)
        # Existing active release and services are checked under the common
        # release lock in production; this does not activate runtime policy.
        from contextlib import nullcontext
        with (nullcontext() if fixture else rm.native_release_session(plan["prior"]["active_commit"])):
            if not fixture:
                require(plan["prior"]["active_commit"]==trust["source"]["commit"] and rm.native_services_inactive())
                u.revalidate_current_inventory(plan)
            if command=="stage":
                require(not any(os.path.lexists(p) for p in (reserved,stage,started,committed,folder/(stem+".next.json"))))
                op.private_new(reserved,kit.canonical(approval))
                en.sync(folder)
                stage.mkdir(mode=0o700)
                for name,data in sorted(expected.items()):
                    op.private_new(stage/name,data)
                en.sync(stage)
                en.sync(folder)
                stage_matches(stage,expected)
                return {"status":"SIGNED_GENERATION_STAGED","approval_sha256":sha,
                        "runtime_policy_applied":False,**FLAGS}
            require(read_doc(reserved,8192)==approval and read_doc(started,8192)==approval and
                    not os.path.lexists(committed))
            stage_matches(stage,expected)
            # Refresh protected source, exact signature, evidence and active
            # state immediately before the single atomic desired-state commit.
            fresh=inbox(folder,load_trust(folder,bootstrap,fixture=fixture),
                        now=now if fixture else int(time.time()))
            require(fresh==(plan,evidence,prior,approval,sig))
            if not fixture:
                u.revalidate_current_inventory(plan)
                checked_now=int(time.time())
                require(plan["issued"]<=checked_now<=plan["expires"])
                validate_evidence(plan,evidence,now=checked_now)
            new=folder/(stem+".next.json")
            op.private_new(new,expected["candidate.json"])
            os.replace(new,folder/"active.json")
            en.sync(folder)
            op.private_new(committed,kit.canonical(approval))
            en.sync(folder)
            return {"status":"SIGNED_DESIRED_POLICY_COMMITTED","approval_sha256":sha,
                    "runtime_policy_applied":False,**FLAGS}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("review","verify","stage","commit","status"))
    p.add_argument("--confirm")
    p.add_argument("--fixture")
    a=p.parse_args(argv)
    try:
        os.umask(0o077)
        folder=Path(a.fixture) if a.fixture else PRODUCTION_ROOT
        bootstrap=Path(__file__).absolute().parents[2]
        result=operate(folder,bootstrap,a.command,a.confirm,fixture=a.fixture is not None)
        print(kit.canonical(result).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","runtime_policy_applied":false,"installation_authorized":false,"provisioning_authorized":false,"automatic_deployment_enabled":false}')
        return 2

if __name__=="__main__":
    raise SystemExit(main())
