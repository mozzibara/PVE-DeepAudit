#!/usr/bin/env python3
"""Operator-local deployment preparation. No remote execution or live policy apply.

Independently review this bootstrap and supply exact source and signer pins.
Only the existing Native signing preparation can read local operator signing
keys, with an explicit separate confirmation. The root transaction is a
disposable non-PVE fixture, not an installed execution authority.
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_universal as u
import native_kit as kit
import native_operator as op
import native_enrollment as en

require = en.require
P = u.P
FLAGS = u.FLAGS


def digest(doc):
    return kit.sha(kit.canonical(doc))


def host_route(profile, preflight, observation=None):
    u.validate_profile(profile)
    if observation is not None:
        en.validate_observation(observation)
        require(observation["reviewed_commit"] == profile["source"]["commit"] and
                observation["kit_manifest"] == profile["source"]["manifest_sha256"])
    mode = u.install_mode(preflight, observation)["mode"]
    gate = "BLOCKED"
    if mode == "ABSENT":
        gate = "FIRST_INSTALL_PREPARE"
    elif mode == "INSTALLED_OBSERVATION_REPORTED":
        gate = ("ENROLLMENT_REVIEW" if observation["installed"]["commit"] ==
                profile["source"]["commit"] else "UPDATE_REVIEW")
    return {"schema": P+"host-route-v1", "mode": mode, "gate": gate,
            "profile_sha256": digest(profile), "preflight_sha256": digest(preflight),
            "observation_sha256": None if observation is None else digest(observation),
            "signature_verified": False, **FLAGS}


def host_prepare(profile, preflight_path, observation, update_plan, output, confirmation):
    """Explicit local signing preparation only; reuse Native gates, never install."""
    u.verified_source(profile)
    pre_raw = u.read_private_bytes(str(preflight_path),65536)
    pre = op.load(pre_raw)
    route = host_route(profile, pre, observation)
    gate = route["gate"]
    require(gate in ("FIRST_INSTALL_PREPARE", "UPDATE_REVIEW"))
    source = profile["source"]
    update_digest = None
    guest_tls = False
    if gate == "UPDATE_REVIEW":
        require(update_plan is not None)
        update_digest = en.plan_digest(update_plan)
        en.check_scope(update_plan, observation)
        guest_tls = update_plan["guest_tls"]
    else:
        require(update_plan is None)
    require(confirmation == "PREPARE-HOST:"+digest(route)+":"+(update_digest or "FIRST"))
    output = u.path_value(str(output))
    require(output.parent == Path(profile["workspace"]))
    en.protected_workspace(output.parent)
    signing = {k: Path(v) for k,v in profile["signing"].items()}
    for p in signing.values():
        require(not any(x.is_symlink() for x in (p,*p.parents)))
    if update_digest:
        for name in ("control","release"):
            require(kit.sha(kit.read_file(signing[name+"_signers"],8192)) ==
                    observation["installed"][name+"_signers"])
    args = SimpleNamespace(kit=Path(profile["kit"]), checkout=Path(profile["checkout"]),
        commit=source["commit"], manifest_sha256=source["manifest_sha256"],
        preflight=preflight_path, output=output, guest_tls=guest_tls,
        confirm="PREPARE:"+source["commit"], **signing)
    # The original verified signing implementation checks the exact source,
    # separate anchors/keys and new directory. Actual signer use is operator-only.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        snapshot=Path(tmp)/"preflight.json"
        op.private_new(snapshot,pre_raw)
        args.preflight=snapshot
        return {**op.prepare(args, update_plan=update_digest), **FLAGS}


def policy_documents(plan):
    u.plan_digest(plan)
    rows = plan["candidate_state"]["bindings"]
    docs = {"host.json": {"schema":"pve-deepaudit-host-tls-v1",
             "guests":[{k:r[k] for k in ("type","vmid","address","certificate_sha256")}
                       for r in rows]}}
    if plan["intent"]["pbs_action"] in ("REGISTER","REPLACE"):
        docs["pbs-profile.json"] = plan["intent"]["pbs_profile"]
    return docs


def transaction_intent(plan):
    plan_sha = u.plan_digest(plan)
    return {"schema":P+"deployment-intent-v1", "plan_sha256":plan_sha,
            "installation_id":plan["prior"]["installation_id"],
            "generation":plan["candidate_state"]["generation"],
            "prior_sha256":digest(plan["prior"]),
            "candidate_sha256":digest(plan["candidate_state"]),
            "inventory_sha256":digest(plan["inventory"]),
            "policy_sha256":digest(policy_documents(plan)),
            "pbs_action":plan["intent"]["pbs_action"],
            "expires":plan["expires"], **FLAGS}


def validate_transaction(plan, current, inventory, approved_digest, *, now):
    approved = transaction_intent(plan)
    require(type(now) is int and plan["issued"] <= now <= plan["expires"])
    en.pin(approved_digest)
    require(digest(approved)==approved_digest and
            kit.canonical(current)==kit.canonical(plan["prior"]) and
            kit.canonical(inventory)==kit.canonical(plan["inventory"]))
    return approved


def write_documents(folder, docs):
    folder.mkdir(mode=0o700)
    for name, doc in sorted(docs.items()):
        require(re.fullmatch(r"[a-z][a-z0-9.-]{0,80}\.json",name) is not None)
        op.private_new(folder/name,kit.canonical(doc))
    en.sync(folder)
    en.sync(folder.parent)


def policy_preparation_intent(plan, preflight, observation=None, receipt=None, pbs_raw=None, *, now):
    approved=transaction_intent(plan)
    require(type(now) is int and plan["issued"]<=now<=plan["expires"])
    mode=u.install_mode(preflight,observation)["mode"]
    if mode=="ABSENT":
        require(receipt is None and pbs_raw is None and
                plan["prior"]["generation"]==0 and not plan["prior"]["bindings"] and
                plan["prior"]["pbs_profile_sha256"] is None and
                plan["prior"]["active_commit"]==plan["profile"]["source"]["commit"])
        checks=preflight["checks"]
        rows=plan["inventory"]["guests"]
        require(checks["guest_inventory_counts"]=={k:sum(row["type"]==k for row in rows)
                    for k in ("qemu","lxc")} and
                checks.get("pbs_storage_count") is not None and
                checks["pbs_storage_count"]==plan["inventory"]["pbs_storage_count"])
    elif mode=="INSTALLED_OBSERVATION_REPORTED":
        require(receipt is not None)
        u.recheck_observation(receipt,plan,observation,pbs_raw=pbs_raw,now=now)
    else:
        raise ValueError("Unresolved installation scope")
    return {"schema":P+"policy-preparation-v1","transaction":approved,"mode":mode,
            "preflight_sha256":digest(preflight),
            "observation_sha256":None if observation is None else digest(observation),
            "review_receipt_sha256":None if receipt is None else digest(receipt),
            "signature_verified":False,"live_scope_verified":False,**FLAGS}


def stage_policy(plan, folder, confirmation, *, now, preflight, observation=None, receipt=None, pbs_raw=None):
    u.verified_source(plan["profile"])
    approved=policy_preparation_intent(plan,preflight,observation,receipt,pbs_raw,now=now)
    require(confirmation=="STAGE-POLICY:"+digest(approved))
    folder=u.path_value(str(folder))
    require(folder.parent==Path(plan["profile"]["workspace"]))
    en.protected_workspace(folder.parent)
    write_documents(folder,{**policy_documents(plan),
                            "candidate-state.json":plan["candidate_state"],
                            "deployment-intent.json":approved})
    return {"status":"POLICY_FILES_STAGED_REVIEW_ONLY","files":len(policy_documents(plan))+2,
            "transaction_sha256":digest(approved),**FLAGS}


def guest_package_binding(plan, kind, vmid, verified, signer_sha, *, now):
    require(type(now) is int and plan["issued"]<=now<=plan["expires"])
    review=u.render_guest_review(plan,kind,vmid,plan["intent"]["host_certificate_sha256"])
    require(verified["signature_valid"] is True and
            verified["commit"]==review["review.json"]["collector_commit"]==plan["profile"]["source"]["commit"])
    en.pin(signer_sha)
    en.pin(verified["manifest_sha256"])
    return {"schema":P+"guest-deployment-v1","status":"SIGNED_GUEST_PACKAGE_REVIEW_ONLY",
            "plan_sha256":u.plan_digest(plan),"source":plan["profile"]["source"],
            "release_manifest_sha256":verified["manifest_sha256"],
            "release_signers_sha256":signer_sha,"type":kind,"vmid":vmid,**FLAGS}


def release_payloads(bundle, manifest_sha):
    require(not any(p.is_symlink() for p in (bundle,*bundle.parents)))
    raw=kit.read_file(bundle/"manifest.json",262144)
    require(kit.sha(raw)==manifest_sha)
    doc=op.load(raw)
    payloads={"manifest.json":raw,"manifest.sig":kit.read_file(bundle/"manifest.sig",32768)}
    for row in doc["files"]:
        path=row["path"]
        require(path=="entrypoint.py" or kit.PACKAGE.fullmatch(path) is not None)
        data=kit.read_file(bundle/path)
        require(len(data)==row["size"] and kit.sha(data)==row["sha256"])
        payloads[path]=data
    files,dirs=kit._inventory(bundle)
    require(files==set(payloads) and dirs=={p.as_posix() for name in files
            for p in Path(name).parents if p!=Path(".")})
    return payloads


def package_manifest(binding, payloads):
    return {**binding,"files":[{"path":name,"size":len(data),"sha256":kit.sha(data)}
                               for name,data in sorted(payloads.items())]}


def collection_policy_bytes(plan, kind, vmid, raw):
    row=next(r["next"] for r in plan["intent"]["actions"] if en.identity(r)==(kind,vmid))
    return validated_collection_bytes(row["collection_policy_sha256"],raw)


def validated_collection_bytes(expected, raw):
    if expected is None:
        require(raw is None)
        return {}
    en.pin(expected)
    require(type(raw) is bytes and 0<len(raw)<=16384 and kit.sha(raw)==expected)
    policy=op.load(raw)
    en.exact(policy,"schema python_roots docker_inventory")
    require(policy["schema"]=="pve-deepaudit-guest-collection-policy-v1" and
            type(policy["docker_inventory"]) is bool and type(policy["python_roots"]) is list and
            len(policy["python_roots"])<=8)
    roots=[]
    for value in policy["python_roots"]:
        require(type(value) is str and len(value)<=1024)
        path=u.path_value(value)
        require(not any(u.overlap(path,other) for other in roots))
        roots.append(path)
    # Workstation cannot establish the guest user's home or target symlink
    # safety. The original guest-local policy parser remains mandatory.
    return {"collection.json":raw}


def guest_package(plan, folder, bundle, signer_sha, kind, vmid, confirmation, *, now, verify=False,
                  collection_raw=None):
    u.verified_source(plan["profile"])
    root=Path(plan["profile"]["kit"])
    rm=op.checked_kit(root,plan["profile"]["source"]["commit"],
                      plan["profile"]["source"]["manifest_sha256"])
    folder=u.path_value(str(folder))
    workspace=Path(plan["profile"]["workspace"])
    require(folder.parent==workspace)
    en.protected_workspace(workspace)
    signer=Path(plan["profile"]["signing"]["release_signers"])
    require(not any(p.is_symlink() for p in (signer,*signer.parents)))
    anchor=kit.read_file(signer,8192)
    en.pin(signer_sha)
    require(kit.sha(anchor)==signer_sha)
    op.signer(anchor)
    source=folder/"release" if verify else u.path_value(str(bundle))
    require(not any(p.is_symlink() for p in (source,*source.parents)))
    # Snapshot the independently pinned public anchor in a private temp dir.
    with tempfile.TemporaryDirectory(dir=workspace) as tmp:
        anchor_path=Path(tmp)/"release-allowed-signers"
        op.private_new(anchor_path,anchor)
        verified=rm.verify_bundle(source,anchor_path)
        op.bundle_matches_kit(source,root)
        binding=guest_package_binding(plan,kind,vmid,verified,signer_sha,now=now)
        require(confirmation==("VERIFY-GUEST:" if verify else "STAGE-GUEST:")+
                u.plan_digest(plan)+":"+kind+":"+vmid+":"+verified["manifest_sha256"])
        payloads={"release/"+name:data for name,data in release_payloads(
                   source,verified["manifest_sha256"]).items()}
        payloads.update({"review/"+name:data for name,data in u.guest_review_payloads(plan,kind,vmid).items()})
        if verify:
            policy_path=folder/"review/collection.json"
            collection_raw=u.read_private_bytes(policy_path,16384) if os.path.lexists(policy_path) else None
        payloads.update({"review/"+name:data for name,data in collection_policy_bytes(
                        plan,kind,vmid,collection_raw).items()})
        manifest=package_manifest(binding,payloads)
        expected={**payloads,"deployment-manifest.json":kit.canonical(manifest)}
        if not verify:
            folder.mkdir(mode=0o700)
            dirs={p for name in expected for p in Path(name).parents if p!=Path(".")}
            for p in sorted(dirs,key=lambda p:(len(p.parts),str(p))):
                (folder/p).mkdir(mode=0o700)
            for name,data in sorted(expected.items()):
                op.private_new(folder/name,data)
            for p in sorted(dirs,key=lambda p:-len(p.parts)):
                en.sync(folder/p)
            en.sync(folder)
            en.sync(workspace)
        en.protected_workspace(folder)
        files,dirs=kit._inventory(folder)
        require(files==set(expected) and dirs=={p.as_posix() for name in expected
                for p in Path(name).parents if p!=Path(".")})
        for name,data in expected.items():
            require(u.read_private_bytes(folder/name,kit.MAX_FILE)==data)
        for directory in dirs:
            en.protected_workspace(folder/directory)
        dest=rm.verify_bundle(folder/"release",anchor_path)
        require(dest==verified)
        op.bundle_matches_kit(folder/"release",root)
    return {"status":"SIGNED_GUEST_PACKAGE_VERIFIED_REVIEW_ONLY","files":len(expected),
            "manifest_sha256":digest(manifest),"live_guest_verified":False,**FLAGS}


def verify_transferred_guest(root, commit, manifest_sha, folder, package_sha,
                             signer, signer_sha, kind, vmid):
    """Read-only receiving-side verification, independent of workstation checkout."""
    require(os.geteuid()!=0 and not Path("/etc/pve").exists() and
            "SSH_ORIGINAL_COMMAND" not in os.environ)
    root=u.path_value(str(root))
    folder=u.path_value(str(folder))
    signer=u.path_value(str(signer))
    require(not u.overlap(root,folder) and not signer.is_relative_to(folder) and
            not any(p.is_symlink() for p in (signer,*signer.parents)))
    en.identity({"type":kind,"vmid":vmid})
    en.pin(package_sha)
    en.pin(signer_sha)
    source=kit.verify(root,commit,manifest_sha)
    rm=op.checked_kit(root,commit,manifest_sha)
    en.protected_workspace(folder)
    en.protected_workspace(folder.parent)
    raw=u.read_private_bytes(folder/"deployment-manifest.json",262144)
    require(kit.sha(raw)==package_sha)
    manifest=op.load(raw)
    en.exact(manifest,"schema status plan_sha256 source release_manifest_sha256 release_signers_sha256 type vmid files provisioning_authorized automatic_deployment_enabled installation_authorized")
    require(raw==kit.canonical(manifest) and manifest["schema"]==P+"guest-deployment-v1" and
            manifest["status"]=="SIGNED_GUEST_PACKAGE_REVIEW_ONLY" and
            manifest["type"]==kind and manifest["vmid"]==vmid and
            manifest["source"]=={"commit":commit,"tree":source["tree"],"manifest_sha256":manifest_sha} and
            manifest["release_signers_sha256"]==signer_sha and all(manifest[k] is False for k in FLAGS))
    en.pin(manifest["plan_sha256"])
    en.pin(manifest["release_manifest_sha256"])
    anchor=kit.read_file(signer,8192)
    require(kit.sha(anchor)==signer_sha)
    op.signer(anchor)
    # A copied package has no approval authority; the independent manifest pin
    # protects the private review documents, not just the signed Python source.
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        anchor_path=Path(tmp)/"release-allowed-signers"
        op.private_new(anchor_path,anchor)
        verified=rm.verify_bundle(folder/"release",anchor_path)
        require(verified["commit"]==commit and
                verified["manifest_sha256"]==manifest["release_manifest_sha256"])
        op.bundle_matches_kit(folder/"release",root)
        payloads={"release/"+k:v for k,v in release_payloads(folder/"release",
                   manifest["release_manifest_sha256"]).items()}
    review_root=folder/"review"
    for name in ("guest.json","host-binding.json","review.json"):
        data=u.read_private_bytes(review_root/name,8192)
        value=op.load(data)
        require(data==kit.canonical(value))
        payloads["review/"+name]=data
    guest=op.load(payloads["review/guest.json"])
    host=op.load(payloads["review/host-binding.json"])
    review=op.load(payloads["review/review.json"])
    en.exact(guest,"schema type vmid host_certificate_sha256")
    en.exact(host,"type vmid address certificate_sha256")
    en.exact(review,"schema plan_sha256 collector_commit collection_policy_sha256 status provisioning_authorized automatic_deployment_enabled installation_authorized")
    require(guest["schema"]=="pve-deepaudit-guest-tls-v1" and
            en.identity(guest)==en.identity(host)==(kind,vmid))
    en.pin(guest["host_certificate_sha256"])
    en.pin(host["certificate_sha256"])
    u.private_ip(host["address"])
    require(review["schema"]==P+"guest-review-v1" and
            review["plan_sha256"]==manifest["plan_sha256"] and
            review["collector_commit"]==commit and
            review["status"]=="REVIEW_ONLY_NO_KEYS_OR_SERVICE" and
            all(review[k] is False for k in FLAGS))
    policy_path=review_root/"collection.json"
    policy_raw=u.read_private_bytes(policy_path,16384) if os.path.lexists(policy_path) else None
    payloads.update({"review/"+k:v for k,v in validated_collection_bytes(
                    review["collection_policy_sha256"],policy_raw).items()})
    service="pve-deepaudit-guest-template.service.example"
    socket="pve-deepaudit-guest.socket.example"
    service_raw=u.read_private_bytes(review_root/service,8192)
    user=re.findall(r"(?m)^User=([a-z_][a-z0-9_-]{0,30})$",service_raw.decode("ascii"))
    require(len(user)==1 and user[0]!="root")
    for name,placeholder,value in ((service,"OPERATOR_GUEST_USER",user[0]),
            (socket,"OPERATOR_GUEST_IPV4",host["address"])):
        template=kit.read_file(root/"ops/native"/name,8192).decode("ascii")
        require(template.count(placeholder)==1)
        data=u.read_private_bytes(review_root/name,8192)
        require(data==template.replace(placeholder,value).encode("ascii"))
        payloads["review/"+name]=data
    binding={k:v for k,v in manifest.items() if k!="files"}
    require(manifest==package_manifest(binding,payloads))
    expected={**payloads,"deployment-manifest.json":raw}
    files,dirs=kit._inventory(folder)
    require(files==set(expected) and dirs=={p.as_posix() for name in files
            for p in Path(name).parents if p!=Path(".")})
    for directory in dirs:
        en.protected_workspace(folder/directory)
    require(all(u.read_private_bytes(folder/name,kit.MAX_FILE)==data
                for name,data in expected.items()))
    return {"status":"TRANSFERRED_GUEST_PACKAGE_VERIFIED_REVIEW_ONLY","files":len(expected),
            "manifest_sha256":package_sha,"checkout_required":False,
            "approval_current_verified":False,"live_guest_verified":False,**FLAGS}


def fixture_root(folder):
    """Root-only disposable staging area; never the installed state directory."""
    require(os.geteuid()==os.getegid()==0 and not Path("/etc/pve").exists() and
            "SSH_ORIGINAL_COMMAND" not in os.environ)
    require(type(folder) is type(Path("/run")) and folder.parent==Path("/run") and
            re.fullmatch(r"pve-deepaudit-universal-fixture-[a-z0-9]{1,48}",folder.name) is not None)
    en.protected_workspace(folder)
    for p in (folder,*folder.parents):
        m=p.lstat()
        require(stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)
    return folder


def fixture_documents(plan, approved):
    return {**policy_documents(plan),"candidate-state.json":plan["candidate_state"],
            "prior-state.json":plan["prior"],"inventory.json":plan["inventory"],
            "deployment-intent.json":approved}


def fixture_stage_matches(stage, plan, approved):
    en.protected_workspace(stage)
    docs=fixture_documents(plan,approved)
    require(kit._inventory(stage)==(set(docs),set()))
    require(all(u.read_private_bytes(stage/name)==kit.canonical(doc) for name,doc in docs.items()))


def fixture_status(folder, plan, approval_digest):
    """Read-only status of the exact isolated generation. Never recover automatically."""
    folder=fixture_root(folder)
    approved=transaction_intent(plan)
    require(digest(approved)==approval_digest)
    stem="generation-"+str(approved["generation"])
    status="RECOVERY_REQUIRED"
    try:
        reserve=folder/(stem+".reserved.json")
        started=folder/(stem+".commit-started.json")
        committed=folder/(stem+".committed.json")
        if not os.path.lexists(reserve):
            require(not any(os.path.lexists(folder/(stem+suffix)) for suffix in
                (".commit-started.json",".committed.json",".staged",".next.json")))
            status="NOT_RESERVED"
        else:
            require(u.read_private(reserve)==approved)
            if os.path.lexists(started):
                require(u.read_private(started)==approved)
                if os.path.lexists(committed):
                    require(u.read_private(committed)==approved and
                            u.read_private(folder/"state.json")==plan["candidate_state"] and
                            not os.path.lexists(folder/(stem+".next.json")))
                    fixture_stage_matches(folder/(stem+".staged"),plan,approved)
                    status="COMMITTED"
                # Started without committed is intentionally RECOVERY_REQUIRED.
            elif not os.path.lexists(committed):
                require(not os.path.lexists(folder/(stem+".next.json")))
                fixture_stage_matches(folder/(stem+".staged"),plan,approved)
                require(u.read_private(folder/"state.json")==plan["prior"] and
                        u.read_private(folder/"inventory.json")==plan["inventory"])
                status="STAGED"
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        status="RECOVERY_REQUIRED"
    return {"status":status,"production_policy_applied":False,**FLAGS}


def fixture_stage(folder, plan, approval_digest, *, now):
    folder=fixture_root(folder)
    current=u.read_private(folder/"state.json")
    inventory=u.read_private(folder/"inventory.json")
    approved=validate_transaction(plan,current,inventory,approval_digest,now=now)
    stem="generation-"+str(approved["generation"])
    # Exclusive generation reservation survives every failure. A local review
    # receipt cannot act as this root-owned fixture reservation.
    op.private_new(folder/(stem+".reserved.json"),kit.canonical(approved))
    en.sync(folder)
    stage=folder/(stem+".staged")
    write_documents(stage,fixture_documents(plan,approved))
    return {"status":"FIXTURE_STAGED_NOT_APPLIED","production_policy_applied":False,**FLAGS}


def fixture_commit(folder, plan, approval_digest, confirmation, *, now):
    folder=fixture_root(folder)
    approved=transaction_intent(plan)
    require(type(now) is int and plan["issued"]<=now<=plan["expires"] and
            digest(approved)==approval_digest and confirmation=="COMMIT-FIXTURE:"+approval_digest)
    stem="generation-"+str(approved["generation"])
    require(u.read_private(folder/(stem+".reserved.json"))==approved)
    # Consume the explicit commit attempt before checking fresh scope or staged
    # bytes. Drift/tamper cannot be corrected and silently retried.
    op.private_new(folder/(stem+".commit-started.json"),kit.canonical(approved))
    en.sync(folder)
    validate_transaction(plan,u.read_private(folder/"state.json"),
                         u.read_private(folder/"inventory.json"),approval_digest,now=now)
    stage=folder/(stem+".staged")
    fixture_stage_matches(stage,plan,approved)
    # Interrupted transition cannot be replayed. Keep the reservation,
    # commit-start marker and staged candidate for manual inspection.
    require(u.read_private(folder/"state.json")==plan["prior"] and
            u.read_private(folder/"inventory.json")==plan["inventory"])
    next_state=folder/(stem+".next.json")
    op.private_new(next_state,kit.canonical(plan["candidate_state"]))
    os.replace(next_state,folder/"state.json")
    en.sync(folder)
    op.private_new(folder/(stem+".committed.json"),kit.canonical(approved))
    en.sync(folder)
    return {"status":"FIXTURE_COMMITTED","production_policy_applied":False,**FLAGS}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    fields={
        "host-route":("profile","preflight"),
        "prepare-host":("profile","preflight","output","confirm"),
        "review-transaction":("plan","preflight"),
        "stage-policy":("plan","preflight","output","confirm"),
        "stage-guest":("plan","output","bundle","signer-sha256","type","vmid","confirm"),
        "verify-guest":("plan","output","signer-sha256","type","vmid","confirm"),
        "verify-transferred-guest":("kit","commit","manifest-sha256","package","package-manifest-sha256",
                                    "release-signers","signer-sha256","type","vmid"),
        "fixture-status":("plan","fixture","approval-sha256"),
        "fixture-stage":("plan","fixture","approval-sha256"),
        "fixture-commit":("plan","fixture","approval-sha256","confirm")}
    for action, names in fields.items():
        p=sub.add_parser(action)
        for name in names:
            p.add_argument("--"+name,required=True)
        if action in ("host-route","prepare-host"):
            p.add_argument("--observation")
        if action=="prepare-host":
            p.add_argument("--update-plan")
        if action in ("review-transaction","stage-policy"):
            for name in ("observation","receipt","pbs-profile"):
                p.add_argument("--"+name)
        if action=="stage-guest":
            p.add_argument("--collection-policy")
    a=parser.parse_args(argv)
    try:
        os.umask(0o077)
        now=int(time.time())
        if a.action.startswith("fixture-"):
            folder=fixture_root(Path(a.fixture))
            plan=u.read_private(a.plan)
            # Only an independently reviewed root-protected Kit can be the
            # fixture CLI bootstrap. Never import from the plan's workstation path.
            bootstrap=Path(__file__).resolve().parents[2]
            op.checked_kit(bootstrap,plan["profile"]["source"]["commit"],
                          plan["profile"]["source"]["manifest_sha256"])
            if a.action=="fixture-stage":
                result=fixture_stage(folder,plan,a.approval_sha256,now=now)
            elif a.action=="fixture-status":
                result=fixture_status(folder,plan,a.approval_sha256)
            else:
                result=fixture_commit(folder,plan,a.approval_sha256,a.confirm,now=now)
        else:
            require(os.geteuid()!=0 and not Path("/etc/pve").exists() and
                    "SSH_ORIGINAL_COMMAND" not in os.environ)
            if a.action in ("host-route","prepare-host"):
                profile=u.read_private(a.profile)
                ob=u.read_private(a.observation) if a.observation else None
                if a.action=="host-route":
                    u.verified_source(profile)
                    route=host_route(profile,u.read_private(a.preflight),ob)
                    result={"gate":route["gate"],"mode":route["mode"],"route_sha256":digest(route),**FLAGS}
                else:
                    result=host_prepare(profile,Path(a.preflight),ob,
                        u.read_private(a.update_plan) if a.update_plan else None,Path(a.output),a.confirm)
            elif a.action=="verify-transferred-guest":
                result=verify_transferred_guest(Path(a.kit),a.commit,a.manifest_sha256,
                    Path(a.package),a.package_manifest_sha256,Path(a.release_signers),
                    a.signer_sha256,a.type,a.vmid)
            else:
                plan=u.read_private(a.plan)
                if a.action in ("review-transaction","stage-policy"):
                    scope={"preflight":u.read_private(a.preflight),
                           "observation":u.read_private(a.observation) if a.observation else None,
                           "receipt":u.read_private(a.receipt) if a.receipt else None,
                           "pbs_raw":u.read_private_bytes(a.pbs_profile,4096) if a.pbs_profile else None}
                    if a.action=="review-transaction":
                        u.verified_source(plan["profile"])
                        approved=policy_preparation_intent(plan,now=now,**scope)
                        result={"status":"DEPLOYMENT_INTENT_REVIEW_ONLY","transaction_sha256":digest(approved),**FLAGS}
                    else:
                        result=stage_policy(plan,Path(a.output),a.confirm,now=now,**scope)
                else:
                    policy=getattr(a,"collection_policy",None)
                    result=guest_package(plan,Path(a.output),getattr(a,"bundle",None),
                        a.signer_sha256,a.type,a.vmid,a.confirm,now=now,verify=a.action=="verify-guest",
                        collection_raw=u.read_private_bytes(policy,16384) if policy else None)
        print(kit.canonical(result).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","installation_authorized":false,"provisioning_authorized":false,"automatic_deployment_enabled":false}')
        return 2


if __name__=="__main__":
    raise SystemExit(main())
