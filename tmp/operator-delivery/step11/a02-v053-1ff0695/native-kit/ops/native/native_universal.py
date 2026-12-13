#!/usr/bin/env python3
"""Offline operator review and lifecycle planning. Never apply or contact a host.

The private input inventory and state are operator assertions, not fresh remote
proof. A review receipt is NOT an execution approval or an installed-state
receipt. Existing signed Native install/update/rollback gates remain mandatory.
"""
from __future__ import annotations
import argparse
import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import native_kit as kit
import native_operator as op
import native_enrollment as en

P="pve-deepaudit-universal-"
MAX_RETIRED=4096
MAX_GENERATION=1000000
MAX_INPUT=2_000_000
FLAGS={"provisioning_authorized":False,"automatic_deployment_enabled":False,
       "installation_authorized":False}
require=en.require
exact=en.exact
pin=en.pin
identity=en.identity


def path_value(value):
    require(type(value) is str and 0<len(value)<=4096 and
            not any(ord(c)<32 or ord(c)==127 for c in value))
    p=Path(value)
    require(p.is_absolute() and str(p)==value and ".." not in p.parts and p!=Path("/"))
    return p


def overlap(a,b):
    return a.is_relative_to(b) or b.is_relative_to(a)


def validate_profile(p):
    exact(p,"schema kit checkout workspace source ssh signing")
    require(p["schema"]==P+"profile-v1")
    locations=[path_value(p[k]) for k in ("kit","checkout","workspace")]
    require(not any(overlap(a,b) for i,a in enumerate(locations) for b in locations[i+1:]))
    exact(p["source"],"commit tree manifest_sha256")
    for k in ("commit","tree"):
        pin(p["source"][k],kit.SHA40)
    pin(p["source"]["manifest_sha256"])
    exact(p["ssh"],"target port")
    require(type(p["ssh"]["target"]) is str and len(p["ssh"]["target"])<=253 and
            re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}@[A-Za-z0-9][A-Za-z0-9.-]{0,187}",p["ssh"]["target"])
            and type(p["ssh"]["port"]) is int and 1<=p["ssh"]["port"]<=65535)
    exact(p["signing"],"control_key release_key control_signers release_signers")
    signers=[path_value(v) for v in p["signing"].values()]
    require(len(set(signers))==4 and not any(overlap(a,b) for a in signers for b in locations))
    return p


def verify_profile(p):
    """Verify exact local source, not SSH identity, signers or deployment."""
    validate_profile(p)
    root=Path(p["kit"])
    checkout=Path(p["checkout"])
    workspace=Path(p["workspace"])
    for folder in (root,checkout,workspace):
        require(not any(x.is_symlink() for x in (folder,*folder.parents)))
    en.protected_workspace(workspace)
    source=p["source"]
    result=kit.verify(root,source["commit"],source["manifest_sha256"])
    require(result["tree"]==source["tree"])
    require(kit._git(checkout,"rev-parse","HEAD",cap=80).strip().decode("ascii")==source["commit"])
    require(kit._git(checkout,"rev-parse","--abbrev-ref","HEAD",cap=256).strip()==b"HEAD")
    require(kit._git(checkout,"-c","core.fsmonitor=false","-c","core.untrackedCache=false","status","--porcelain=v1","--untracked-files=all",cap=MAX_INPUT)==b"")
    tree,files=kit.git_entries(checkout,source["commit"])
    manifest=op.load(kit.read_file(root/kit.MANIFEST))
    require(tree==source["tree"] and set(files)=={row["path"] for row in manifest["files"]})
    require(all(files[row["path"]][0]==row["blob"] and
                kit.sha(files[row["path"]][1])==row["sha256"] and
                kit.sha(kit.read_file(checkout/row["path"]))==row["sha256"]
                for row in manifest["files"]))
    return {"status":"PROFILE_SOURCE_VERIFIED_REVIEW_ONLY","commit":source["commit"],
            "files":result["files"],"ssh_verified":False,"signers_verified":False,**FLAGS}


def install_mode(pre,ob=None,*,allow_stale=False):
    """Classify observed metadata; never promote a supplied JSON to signature proof."""
    result={"mode":"PARTIAL_OR_BLOCKED","signature_verified":False,
            "scope":"fixed-native-preflight-metadata-only",**FLAGS}
    try:
        exact(pre,"schema mode checks trust_verified live_pve_acceptance_complete installation_authorized automatic_deployment_enabled status")
        op.preflight_ok(pre)
        require(pre["live_pve_acceptance_complete"] is False and pre["status"]=="OPERATOR_REVIEW_REQUIRED")
        checks=pre["checks"]
        names=[f"directory_{i}" for i in range(6)]+[f"trust_metadata_{i}" for i in range(3)]
        require(all(checks.get(k) in ("PASS","MISSING") for k in names))
        if all(checks[k]=="MISSING" for k in names) and ob is None:
            result["mode"]="ABSENT"
        elif all(checks[k]=="PASS" for k in names) and ob is not None:
            en.validate_observation(ob,allow_stale=allow_stale)
            require(kit.canonical(ob["preflight"])==kit.canonical(pre))
            result["mode"]="INSTALLED_OBSERVATION_REPORTED"
    except (ValueError,TypeError,KeyError):
        pass
    return result


def private_ip(value):
    require(type(value) is str)
    addr=ipaddress.IPv4Address(value)
    require(str(addr)==value and any(addr in ipaddress.IPv4Network(n) for n in
            ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
    return value


def validate_binding(row):
    exact(row,"type vmid incarnation address certificate_sha256 credential_id collector_commit collection_policy_sha256 user")
    identity(row)
    private_ip(row["address"])
    for field in ("incarnation","certificate_sha256","credential_id"):
        pin(row[field])
    pin(row["collector_commit"],kit.SHA40)
    if row["collection_policy_sha256"] is not None:
        pin(row["collection_policy_sha256"])
    require(type(row["user"]) is str and re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}",row["user"])
            and row["user"]!="root")


def unique_bindings(rows):
    require(type(rows) is list and len(rows)<=32)
    found={}
    for row in rows:
        validate_binding(row)
        ident=identity(row)
        require(ident not in found)
        found[ident]=row
    for k in ("vmid","address","certificate_sha256","credential_id","incarnation"):
        require(len({r[k] for r in rows})==len(rows))
    return found


def retired(values):
    require(type(values) is list and len(values)<=MAX_RETIRED)
    for value in values:
        pin(value)
    require(len(set(values))==len(values) and values==sorted(values))
    return set(values)


def validate_state(s):
    exact(s,"schema installation_id generation active_commit bindings retired_certificates retired_credentials pbs_profile_sha256")
    require(s["schema"]==P+"state-v1" and type(s["generation"]) is int and 0<=s["generation"]<=MAX_GENERATION)
    pin(s["installation_id"])
    pin(s["active_commit"],kit.SHA40)
    rows=unique_bindings(s["bindings"])
    certs=retired(s["retired_certificates"])
    creds=retired(s["retired_credentials"])
    require(not any(r["certificate_sha256"] in certs or r["credential_id"] in creds for r in rows.values()))
    if s["pbs_profile_sha256"] is not None:
        pin(s["pbs_profile_sha256"])
    return rows


def validate_inventory(inv):
    exact(inv,"schema installation_id guests pbs_storage_count")
    require(inv["schema"]==P+"inventory-v1")
    pin(inv["installation_id"])
    count=inv["pbs_storage_count"]
    require(count is None or (type(count) is int and 0<=count<=4096))
    require(type(inv["guests"]) is list and len(inv["guests"])<=4096)
    found={}
    for row in inv["guests"]:
        exact(row,"type vmid state incarnation address os_id python_supported systemd_present")
        ident=identity(row)
        require(ident not in found and row["state"] in en.STATES)
        if row["incarnation"] is not None:
            pin(row["incarnation"])
        if row["address"] is not None:
            private_ip(row["address"])
        require(row["os_id"] is None or (type(row["os_id"]) is str and
                re.fullmatch(r"[a-z0-9_-]{1,64}",row["os_id"])))
        for k in ("python_supported","systemd_present"):
            require(row[k] is None or type(row[k]) is bool)
        found[ident]=row
    require(len({r["vmid"] for r in found.values()})==len(found))
    incarnations=[r["incarnation"] for r in found.values() if r["incarnation"] is not None]
    require(len(incarnations)==len(set(incarnations)))
    return found


def compatible(row):
    # Capability declarations are supplied by the operator; actual nonroot
    # account, filesystem, service and remote identity need separate proof.
    return (row["state"]=="running" and row["python_supported"] is True and
            row["systemd_present"] is True and row["os_id"] in
            ("debian","ubuntu","fedora","rhel","centos","rocky","almalinux","opensuse","alpine","arch"))


def matches(row,binding):
    return row is not None and all(row[k]==binding[k] for k in ("incarnation","address"))


def pbs_digest(profile):
    # Exact same pure parser used by the real fixed Native PBS loader.
    from pve_deepaudit.autonomous_runtime import parse_native_pbs_profile
    parse_native_pbs_profile(profile)
    require(len(kit.canonical(profile))<=4096)
    return kit.sha(kit.canonical(profile))


def make_plan(profile,prior,inventory,intent,*,issued,expires):
    validate_profile(profile)
    current=validate_state(prior)
    observed=validate_inventory(inventory)
    require(prior["installation_id"]==inventory["installation_id"] and prior["generation"]<MAX_GENERATION)
    require(type(issued) is int and type(expires) is int and 0<=issued<expires<=issued+3600)
    exact(intent,"schema actions pbs_action pbs_profile host_certificate_sha256")
    require(intent["schema"]==P+"intent-v1" and type(intent["actions"]) is list and len(intent["actions"])<=64)
    pin(intent["host_certificate_sha256"])
    target_commit=profile["source"]["commit"]
    changed={}
    next_rows=dict(current)
    certs=set(prior["retired_certificates"])
    creds=set(prior["retired_credentials"])
    old_certs={r["certificate_sha256"] for r in current.values()}
    old_creds={r["credential_id"] for r in current.values()}
    for change in intent["actions"]:
        exact(change,"action type vmid next")
        ident=identity(change)
        action=change["action"]
        require(ident not in changed and action in ("ADD","REVOKE","ROTATE","REPLACE","UPGRADE"))
        before=current.get(ident)
        after=change["next"]
        row=observed.get(ident)
        if action=="REVOKE":
            require(before is not None and after is None)
            del next_rows[ident]
        else:
            validate_binding(after)
            require(identity(after)==ident and row is not None and compatible(row) and matches(row,after)
                    and after["collector_commit"]==target_commit)
            if action=="ADD":
                require(before is None)
            else:
                require(before is not None)
                if action=="UPGRADE":
                    require(before["collector_commit"]!=target_commit and all(
                        before[k]==after[k] for k in before if k!="collector_commit"))
                elif action=="ROTATE":
                    require(before["incarnation"]==after["incarnation"])
                else: # REPLACE
                    require(before["incarnation"]!=after["incarnation"])
            if action!="UPGRADE":
                require(after["certificate_sha256"] not in old_certs|certs and
                        after["credential_id"] not in old_creds|creds)
            next_rows[ident]=after
        if before is not None and action in ("REVOKE","ROTATE","REPLACE"):
            certs.add(before["certificate_sha256"])
            creds.add(before["credential_id"])
        changed[ident]=action
    # Stale registered endpoint/identity cannot be silently retained.
    for ident,binding in next_rows.items():
        require(matches(observed.get(ident),binding))
    pbs=prior["pbs_profile_sha256"]
    pbs_action=intent["pbs_action"]
    require(pbs_action in ("KEEP","REGISTER","REPLACE","REVOKE"))
    if pbs_action in ("KEEP","REVOKE"):
        require(intent["pbs_profile"] is None)
        if pbs_action=="REVOKE":
            require(pbs is not None)
            pbs=None
    else:
        require((pbs_action=="REGISTER")== (pbs is None))
        new=pbs_digest(intent["pbs_profile"])
        require(new!=pbs)
        pbs=new
    candidate={**prior,"generation":prior["generation"]+1,
               "bindings":[next_rows[k] for k in sorted(next_rows)],
               "retired_certificates":sorted(certs),"retired_credentials":sorted(creds),
               "pbs_profile_sha256":pbs}
    validate_state(candidate)
    coverage={"discovered":len(observed),"registered_candidate":len(next_rows),
              "unregistered":sum(i not in next_rows for i in observed),
              "not_running":sum(r["state"]!="running" for r in observed.values()),
              "unsupported_or_unknown":sum(r["state"]=="running" and not compatible(r) for r in observed.values()),
              "mixed_version":sum(r["collector_commit"]!=target_commit for r in next_rows.values()),
              "pbs_storage_count":inventory["pbs_storage_count"],
              "pbs_candidate_configured":pbs is not None}
    return copy.deepcopy({"schema":P+"plan-v1","profile":profile,"prior":prior,
            "inventory":inventory,"intent":intent,"issued":issued,"expires":expires,
            "prior_sha256":kit.sha(kit.canonical(prior)),
            "inventory_sha256":kit.sha(kit.canonical(inventory)),
            "candidate_state":candidate,"coverage":coverage,
            "live_guest_verified":False,"live_pbs_verified":False,**FLAGS})


def plan_digest(plan):
    require(type(plan) is dict)
    rebuilt=make_plan(plan["profile"],plan["prior"],plan["inventory"],plan["intent"],
                      issued=plan["issued"],expires=plan["expires"])
    require(kit.canonical(plan)==kit.canonical(rebuilt))
    return kit.sha(kit.canonical(plan))


def reconcile_observation(plan, ob, *, now, pbs_raw=None):
    """Compare existing Native observation metadata, not its provenance or freshness."""
    digest = plan_digest(plan)
    require(type(now) is int and plan["issued"] <= now <= plan["expires"])
    # Only this explicit reconciliation path accepts stale registrations.
    # Existing update/observe paths retain their strict stale-binding denial.
    en.validate_observation(ob,allow_stale=True)
    require(install_mode(ob["preflight"], ob,allow_stale=True)["mode"] == "INSTALLED_OBSERVATION_REPORTED")
    source = plan["profile"]["source"]
    prior = plan["prior"]
    require(ob["reviewed_commit"] == source["commit"] and
            ob["kit_manifest"] == source["manifest_sha256"] and
            ob["installed"]["commit"] == prior["active_commit"])
    observed = {identity(row): row["state"] for row in ob["guests"]}
    declared = validate_inventory(plan["inventory"])
    require(len({vmid for _, vmid in observed}) == len(observed) and
            observed == {ident: row["state"] for ident, row in declared.items()})
    checks = ob["preflight"]["checks"]
    require("pbs_storage_count" in checks and
            checks["pbs_storage_count"] == plan["inventory"]["pbs_storage_count"])
    gt = ob["guest_transport"]
    require(gt["status"] != "BLOCKED")
    fields = ("address", "certificate_sha256")
    require({identity(row): tuple(row[k] for k in fields) for row in gt["bindings"]} ==
            {identity(row): tuple(row[k] for k in fields) for row in prior["bindings"]})
    stale={identity(row) for row in gt["bindings"]}-set(observed)
    revocations={identity(row) for row in plan["intent"]["actions"] if row["action"]=="REVOKE"}
    require(stale<=revocations)
    # A reused VMID with a different kind must be explicitly revoked;
    # a same-kind incarnation claim is never elevated to observed proof.
    pbs = ob["pbs"]
    require(pbs["status"] != "BLOCKED")
    if pbs["status"] == "MISSING":
        require(pbs_raw is None and prior["pbs_profile_sha256"] is None)
    else:
        # Native observes exact file bytes; the Universal state binds a canonical
        # schema-validated document. Both are necessary, even for whitespace drift.
        require(type(pbs_raw) is bytes and 0 < len(pbs_raw) <= 4096 and
                kit.sha(pbs_raw) == pbs["profile_sha256"])
        doc = op.load(pbs_raw)
        require(pbs_digest(doc) == prior["pbs_profile_sha256"] and
                len(doc.get("snapshot_targets", ())) == pbs["scope_count"] and
                doc.get("namespace_children", False) is pbs["namespace_children"])
    return {"schema": P+"native-observation-review-v1", "plan_sha256": digest,
            "observation_sha256": kit.sha(kit.canonical(ob)), "recorded_at": now,
            "status": "NATIVE_OBSERVATION_RECONCILED_REVIEW_ONLY",
            "discovered": len(observed), "registered": len(gt["bindings"]),
            "stale_bindings":len(stale),
            "pbs_storage_count": checks["pbs_storage_count"], "pbs_status": pbs["status"],
            "signature_verified": False, "independent_freshness_verified": False,
            "live_guest_verified": False, "live_pbs_verified": False, **FLAGS}


def revalidate_current_inventory(plan):
    """Fresh host-local projection before protected transition, not incarnation proof."""
    import native_preflight as preflight
    plan_digest(plan)
    rows,pbs_count=preflight.read_inventory()
    declared=validate_inventory(plan["inventory"])
    expected={ident:row["state"] for ident,row in declared.items()}
    actual={identity(row):row["state"] for row in rows}
    require(len(actual)==len(rows) and actual==expected and type(pbs_count) is int and
            pbs_count==plan["inventory"]["pbs_storage_count"])
    return {"status":"CURRENT_FIXED_LIST_REVALIDATED","discovered":len(rows),
            "pbs_storage_count":pbs_count,"incarnation_verified":False,
            "endpoint_verified":False,"live_guest_verified":False,**FLAGS}


def recheck_observation(receipt, plan, ob, *, now, pbs_raw=None):
    """Reject drift and expired local review; never authorize a remote action."""
    require(type(receipt) is dict and type(receipt.get("recorded_at")) is int and
            type(now) is int and receipt["recorded_at"] <= now <= plan["expires"])
    expected = reconcile_observation(plan, ob, now=receipt["recorded_at"], pbs_raw=pbs_raw)
    require(kit.canonical(receipt) == kit.canonical(expected))
    return expected


def safe_plan(plan):
    digest=plan_digest(plan)
    counts={action:sum(r["action"]==action for r in plan["intent"]["actions"])
            for action in ("ADD","REVOKE","ROTATE","REPLACE","UPGRADE")}
    return {"status":"PRIVATE_PLAN_REVIEW_REQUIRED","plan_sha256":digest,
            "commit":plan["profile"]["source"]["commit"],"coverage":plan["coverage"],
            "actions":counts,"pbs_action":plan["intent"]["pbs_action"],
            "live_guest_verified":False,"live_pbs_verified":False,**FLAGS}


def stem(plan):
    state=plan["candidate_state"]
    return state["installation_id"]+"-"+str(state["generation"])


def record_attempt(folder,plan,prior,inventory,confirmation,*,now):
    digest=plan_digest(plan)
    require(confirmation=="RECORD-REVIEW:"+digest and type(now) is int and
            plan["issued"]<=now<=plan["expires"] and
            kit.canonical(prior)==kit.canonical(plan["prior"]) and
            kit.canonical(inventory)==kit.canonical(plan["inventory"]))
    en.protected_workspace(folder)
    record={"schema":P+"review-attempt-v1","plan_sha256":digest,"recorded_at":now,
            "status":"REVIEW_RECORDED_NOT_AUTHORIZED",**FLAGS}
    op.private_new(folder/(stem(plan)+".attempt.json"),kit.canonical(record))
    en.sync(folder)
    return record


def record_outcome(folder,plan,outcome,evidence,confirmation,*,now):
    digest=plan_digest(plan)
    require(confirmation=="RECORD-OUTCOME:"+digest and type(now) is int and
            outcome in ("FAILED","BLOCKED","MANUAL_EVIDENCE_RECORDED"))
    if outcome=="MANUAL_EVIDENCE_RECORDED":
        pin(evidence)
    else:
        require(evidence is None)
    en.protected_workspace(folder)
    attempt=op.load(kit.read_file(folder/(stem(plan)+".attempt.json"),8192))
    exact(attempt,"schema plan_sha256 recorded_at status provisioning_authorized automatic_deployment_enabled installation_authorized")
    require(attempt["schema"]==P+"review-attempt-v1" and attempt["plan_sha256"]==digest and
            attempt["status"]=="REVIEW_RECORDED_NOT_AUTHORIZED" and
            all(attempt[k] is False for k in FLAGS) and type(attempt["recorded_at"]) is int and
            plan["issued"]<=attempt["recorded_at"]<=plan["expires"] and now>=attempt["recorded_at"])
    receipt={"schema":P+"review-outcome-v1","plan_sha256":digest,"recorded_at":now,
             "status":outcome,"evidence_sha256":evidence,"live_verified":False,**FLAGS}
    op.private_new(folder/(stem(plan)+".outcome.json"),kit.canonical(receipt))
    en.sync(folder)
    return receipt


def rebuild_state(prior,new_id,commit):
    current=validate_state(prior)
    pin(new_id)
    pin(commit,kit.SHA40)
    require(new_id!=prior["installation_id"])
    result={"schema":P+"state-v1","installation_id":new_id,"generation":0,
            "active_commit":commit,"bindings":[],
            "retired_certificates":sorted(set(prior["retired_certificates"])|
                                     {r["certificate_sha256"] for r in current.values()}),
            "retired_credentials":sorted(set(prior["retired_credentials"])|
                                    {r["credential_id"] for r in current.values()}),
            "pbs_profile_sha256":None}
    validate_state(result)
    return result


def render_guest_review(plan,kind,vmid,host_pin):
    digest=plan_digest(plan)
    ident=identity({"type":kind,"vmid":vmid})
    require(host_pin==plan["intent"]["host_certificate_sha256"])
    selected=[r for r in plan["intent"]["actions"] if identity(r)==ident and r["next"] is not None]
    require(len(selected)==1)
    row=selected[0]["next"]
    return {"guest.json":{"schema":"pve-deepaudit-guest-tls-v1","type":kind,"vmid":vmid,
                          "host_certificate_sha256":host_pin},
            "host-binding.json":{k:row[k] for k in ("type","vmid","address","certificate_sha256")},
            "review.json":{"schema":P+"guest-review-v1","plan_sha256":digest,
                           "collector_commit":row["collector_commit"],
                           "collection_policy_sha256":row["collection_policy_sha256"],
                           "status":"REVIEW_ONLY_NO_KEYS_OR_SERVICE",**FLAGS}}


def read_private_bytes(path, cap=MAX_INPUT):
    p=path_value(str(path))
    en.protected_workspace(p.parent)
    m=p.lstat()
    require(stat.S_ISREG(m.st_mode) and stat.S_IMODE(m.st_mode)==0o600 and m.st_uid==os.geteuid())
    return kit.read_file(p,cap)


def read_private(path):
    return op.load(read_private_bytes(path))


def new_private(path,value):
    p=path_value(str(path))
    en.protected_workspace(p.parent)
    op.private_new(p,kit.canonical(value))
    en.sync(p.parent)


def verified_source(profile):
    result=verify_profile(profile)
    root=Path(profile["kit"])
    # Only imports from the independently pinned kit, never from a caller
    # path before exact kit verification. No host execution in this tool.
    sys.path.insert(0,str(root/"src"))
    from pve_deepaudit import autonomous_runtime
    require(Path(autonomous_runtime.__file__).resolve()==(root/"src/pve_deepaudit/autonomous_runtime.py").resolve())
    return result


def guest_review_payloads(plan,kind,vmid):
    files=render_guest_review(plan,kind,vmid,plan["intent"]["host_certificate_sha256"])
    row=next(r["next"] for r in plan["intent"]["actions"] if identity(r)==(kind,vmid))
    root=Path(plan["profile"]["kit"])/"ops/native"
    payloads={name:kit.canonical(doc) for name,doc in files.items()}
    for name,placeholder,value in (
        ("pve-deepaudit-guest-template.service.example","OPERATOR_GUEST_USER",row["user"]),
        ("pve-deepaudit-guest.socket.example","OPERATOR_GUEST_IPV4",row["address"])):
        raw=kit.read_file(root/name,8192).decode("ascii")
        require(raw.count(placeholder)==1)
        payloads[name]=raw.replace(placeholder,value).encode("ascii")
    return payloads


def stage_guest_review(plan,folder,kind,vmid,confirmation):
    require(confirmation=="RENDER:"+plan_digest(plan))
    verified_source(plan["profile"])
    payloads=guest_review_payloads(plan,kind,vmid)
    require(folder.is_absolute() and folder.parent==Path(plan["profile"]["workspace"]))
    en.protected_workspace(folder.parent)
    folder.mkdir(mode=0o700)
    for name,raw in sorted(payloads.items()):
        op.private_new(folder/name,raw)
    en.sync(folder)
    en.sync(folder.parent)
    return {"status":"GUEST_REVIEW_FILES_ONLY","files":len(payloads),**FLAGS}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    fields={
        "verify-profile":("profile",),"doctor":("preflight",),
        "plan":("profile","prior","inventory","intent","output"),
        "review":("plan",),"record-review":("plan","prior","inventory","ledger","confirm"),
        "record-outcome":("plan","ledger","outcome","confirm"),
        "rebuild":("prior","new-installation-id","commit","output","confirm"),
        "render-guest":("plan","output","type","vmid","confirm"),
        "reconcile-observation":("plan","observation","output"),
        "recheck-observation":("plan","observation","receipt")}
    for action,names in fields.items():
        p=sub.add_parser(action)
        for name in names:
            p.add_argument("--"+name,required=True)
        if action=="doctor":
            p.add_argument("--observation")
        if action=="record-outcome":
            p.add_argument("--evidence-sha256")
        if action in ("reconcile-observation","recheck-observation"):
            p.add_argument("--pbs-profile")
        if action=="plan":
            p.add_argument("--ttl",type=int,default=900)
    a=parser.parse_args(argv)
    try:
        require(getattr(os,"geteuid",lambda:0)()!=0 and not Path("/etc/pve").exists()
                and "SSH_ORIGINAL_COMMAND" not in os.environ)
        os.umask(0o077)
        now=int(time.time())
        if a.action=="verify-profile":
            result=verified_source(read_private(a.profile))
        elif a.action=="doctor":
            result=install_mode(read_private(a.preflight),read_private(a.observation) if a.observation else None)
        elif a.action=="plan":
            profile=read_private(a.profile)
            verified_source(profile)
            plan=make_plan(profile,read_private(a.prior),read_private(a.inventory),
                           read_private(a.intent),issued=now,expires=now+a.ttl)
            require(Path(a.output).parent==Path(profile["workspace"]))
            new_private(a.output,plan)
            result=safe_plan(plan)
        elif a.action=="rebuild":
            prior=read_private(a.prior)
            require(a.confirm=="REBUILD-REVIEW:"+kit.sha(kit.canonical(prior))+":"+a.new_installation_id+":"+a.commit)
            state=rebuild_state(prior,a.new_installation_id,a.commit)
            new_private(a.output,state)
            result={"status":"NEW_REBUILD_STATE_REVIEW_ONLY","state_sha256":kit.sha(kit.canonical(state)),**FLAGS}
        else:
            plan=read_private(a.plan)
            verified_source(plan["profile"])
            if a.action=="review":
                result=safe_plan(plan)
            elif a.action=="render-guest":
                result=stage_guest_review(plan,Path(a.output),a.type,a.vmid,a.confirm)
            elif a.action in ("reconcile-observation","recheck-observation"):
                ob=read_private(a.observation)
                raw=read_private_bytes(a.pbs_profile,4096) if a.pbs_profile else None
                if a.action=="reconcile-observation":
                    require(Path(a.output).parent==Path(plan["profile"]["workspace"]))
                    receipt=reconcile_observation(plan,ob,now=now,pbs_raw=raw)
                    new_private(a.output,receipt)
                else:
                    receipt=recheck_observation(read_private(a.receipt),plan,ob,now=now,pbs_raw=raw)
                result={k:v for k,v in receipt.items() if k not in ("plan_sha256","observation_sha256","recorded_at")}
            else:
                ledger=Path(a.ledger)
                require(ledger==Path(plan["profile"]["workspace"])/"ledger")
                if a.action=="record-review":
                    result=record_attempt(ledger,plan,read_private(a.prior),read_private(a.inventory),a.confirm,now=now)
                else:
                    result=record_outcome(ledger,plan,a.outcome,a.evidence_sha256,a.confirm,now=now)
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","provisioning_authorized":false,"installation_authorized":false,"automatic_deployment_enabled":false}')
        return 2


if __name__=="__main__":
    raise SystemExit(main())
