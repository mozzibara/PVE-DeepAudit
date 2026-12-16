#!/usr/bin/env python3
"""Private installed-update plan and attempt ledger, no automatic provisioning."""
from __future__ import annotations
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import subprocess

sys.path.insert(0,str(Path(__file__).resolve().parent))
import native_operator as op
import native_kit as kit
import native_preflight as preflight

OBS="pve-deepaudit-native-update-observation-v1"
PLAN="pve-deepaudit-native-update-plan-v1"
ATTEMPT="pve-deepaudit-native-update-attempt-v1"
DEEP_PLAN="pve-deepaudit-native-deep-update-plan-v1"
DEEP_ATTEMPT="pve-deepaudit-native-deep-update-attempt-v1"
STATUS={"CONFIGURED_UNVERIFIED","MISSING","BLOCKED"}
STATES={"running","stopped","paused","suspended","unknown"}
RELEASE=re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{12}\Z")


def require(ok):
    if not ok:
        raise ValueError("Native integration contract rejected")


def exact(value, fields):
    require(type(value) is dict and set(value)==set(fields.split()))


def pin(value, pattern=kit.SHA64):
    require(type(value) is str and pattern.fullmatch(value) is not None)


def identity(row):
    require(row["type"] in ("qemu","lxc") and type(row["vmid"]) is str
            and re.fullmatch(r"[1-9][0-9]{2,8}",row["vmid"]))
    return row["type"],row["vmid"]


def validate_observation(ob, *, allow_stale=False):
    exact(ob,"schema reviewed_commit kit_manifest installed preflight guests guest_transport pbs")
    require(ob["schema"]==OBS)
    pin(ob["reviewed_commit"],kit.SHA40)
    pin(ob["kit_manifest"])
    installed=ob["installed"]
    exact(installed,"commit release_id control_manifest release_manifest control_signers release_signers")
    pin(installed["commit"],kit.SHA40)
    pin(installed["release_id"],RELEASE)
    require(installed["release_id"].endswith(installed["commit"][:12]))
    for name in ("control_manifest","release_manifest","control_signers","release_signers"):
        pin(installed[name])
    require(installed["control_signers"]!=installed["release_signers"])
    report=ob["preflight"]
    exact(report,"schema mode checks trust_verified live_pve_acceptance_complete installation_authorized automatic_deployment_enabled status")
    require(report["live_pve_acceptance_complete"] is False and report["status"]=="OPERATOR_REVIEW_REQUIRED")
    op.preflight_ok(report)
    checks=report["checks"]
    required={"pve_marker_present","fixed_binaries_present","python_supported","root_observation",
              "project_services_inactive","audit_space_at_least_1gib","protected_install_parents",
              "pve_major","guest_inventory_counts"}
    optional={"optional_tools","pbs_storage_count"}|{"directory_"+str(i) for i in range(6)}|{"trust_metadata_"+str(i) for i in range(3)}
    require(required<=set(checks)<=required|optional)
    for name in set(checks)&optional:
        if name=="pbs_storage_count":
            count=checks[name]
            require(count is None or (type(count) is int and 0<=count<=4096))
        elif name=="optional_tools":
            exact(checks[name],"smartctl nvme qm pct mdadm")
            require(all(type(v) is bool for v in checks[name].values()))
        else:
            require(checks[name] in ("PASS","MISSING","BLOCKED","UNKNOWN"))
    rows=ob["guests"]
    require(type(rows) is list and len(rows)<=4096)
    ids=set()
    vmids=set()
    for row in rows:
        exact(row,"type vmid state")
        ident=identity(row)
        require(ident not in ids and ident[1] not in vmids and row["state"] in STATES)
        ids.add(ident)
        vmids.add(ident[1])
    require(checks["guest_inventory_counts"]=={kind:sum(i[0]==kind for i in ids) for kind in ("qemu","lxc")})
    gt=ob["guest_transport"]
    exact(gt,"status profile_sha256 local_binding_sha256 bindings")
    require(gt["status"] in STATUS and type(gt["bindings"]) is list and len(gt["bindings"])<=32)
    if gt["status"]=="CONFIGURED_UNVERIFIED":
        pin(gt["profile_sha256"])
        pin(gt["local_binding_sha256"])
    else:
        require(gt["profile_sha256"] is None and gt["local_binding_sha256"] is None and not gt["bindings"])
    enrolled=set()
    addresses=set()
    pins=set()
    for row in gt["bindings"]:
        exact(row,"type vmid address certificate_sha256")
        ident=identity(row)
        require(type(row["address"]) is str)
        addr=ipaddress.IPv4Address(row["address"])
        require(str(addr)==row["address"] and any(addr in ipaddress.IPv4Network(n) for n in
                    ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
        cert=row["certificate_sha256"]
        pin(cert)
        require((allow_stale or ident in ids) and ident not in enrolled and addr not in addresses and cert not in pins)
        enrolled.add(ident)
        addresses.add(addr)
        pins.add(cert)
    pbs=ob["pbs"]
    exact(pbs,"status profile_sha256 local_binding_sha256 scope_count namespace_children")
    require(pbs["status"] in STATUS and type(pbs["scope_count"]) is int and
            0<=pbs["scope_count"]<=8 and type(pbs["namespace_children"]) is bool)
    if pbs["status"]=="CONFIGURED_UNVERIFIED":
        pin(pbs["profile_sha256"])
        pin(pbs["local_binding_sha256"])
    else:
        require(pbs["profile_sha256"] is None and pbs["local_binding_sha256"] is None and pbs["scope_count"]==0 and not pbs["namespace_children"])
    require(not pbs["namespace_children"] or pbs["scope_count"]>0)
    return enrolled


def safe_observation(ob):
    enrolled=validate_observation(ob)
    rows=ob["guests"]
    pbs_count=ob["preflight"]["checks"].get("pbs_storage_count")
    return {"schema":"pve-deepaudit-native-update-preflight-safe-v1",
            "pve_pbs_storage_count":pbs_count,
            "guest_applicability":("NOT_APPLICABLE" if not rows else
                 "UNKNOWN" if any(row["state"]=="unknown" for row in rows) else
                 "APPLICABLE" if any(row["state"]=="running" for row in rows) else "NOT_ASSESSED"),
            "pbs_applicability":("APPLICABLE" if ob["pbs"]["status"]!="MISSING" or (pbs_count is not None and pbs_count>0) else
                 "NOT_APPLICABLE_TO_DISCOVERED_PVE_SCOPE" if pbs_count==0 else "UNKNOWN"),
            "reviewed_commit":ob["reviewed_commit"],"installed_commit":ob["installed"]["commit"],
            "discovered":len(rows),"registered":len(enrolled),
            "running_registered":sum(row["state"]=="running" and identity(row) in enrolled for row in rows),
            "running_unregistered":sum(row["state"]=="running" and identity(row) not in enrolled for row in rows),
            "not_running":sum(row["state"]!="running" for row in rows),
            "guest_policy_status":ob["guest_transport"]["status"],
            "pbs_policy_status":ob["pbs"]["status"],"pbs_scope_count":ob["pbs"]["scope_count"],
            "installed_signature_observation_reported":True,
            "live_guest_verified":False,"live_pbs_verified":False,
            "restore_verified":False,"installation_authorized":False,
            "automatic_deployment_enabled":False}


def validate_admin_baseline(value):
    exact(value,"run_id report_sha256 register_sha256")
    require(type(value["run_id"]) is str and re.fullmatch(r"native-[0-9a-f]{32}",value["run_id"]))
    pin(value["report_sha256"])
    pin(value["register_sha256"])
    return dict(value)


def make_plan(ob, *, allow_limited=False, admin_mode=False, admin_baseline=None, personal_local=False, deep_local=False):
    enrolled=validate_observation(ob)
    require(type(allow_limited) is bool and type(admin_mode) is bool and ob["reviewed_commit"]!=ob["installed"]["commit"])
    require(not admin_mode or len(ob["guests"])<=256)
    require(admin_mode==(admin_baseline is not None))
    require(type(personal_local) is bool and not (personal_local and admin_mode))
    require(type(deep_local) is bool and not (deep_local and (personal_local or admin_mode)))
    if personal_local or deep_local:
        # The signed update still binds the observed installation and plan.
        # Local QGA/LXC/PBS eligibility is determined by the fixed Local engine;
        # do not demand Legacy TLS/PBS registration or claim live access here.
        require(allow_limited)
        return {"schema": DEEP_PLAN if deep_local else PLAN, "observation": ob, "allow_limited": allow_limited,
                "guest_tls": False, "pbs_enabled": False,
                "targets": [{**row, "action": "PERSONAL_LOCAL_ELIGIBILITY"}
                            for row in sorted(ob["guests"], key=identity)],
                "audit_profile": "personal-local-v3" if deep_local else "personal-local-v2",
                "provisioning_authorized": False, "automatic_deployment_enabled": False}
    if admin_mode:
        admin_baseline=validate_admin_baseline(admin_baseline)
    require(ob["guest_transport"]["status"]!="BLOCKED" and ob["pbs"]["status"]!="BLOCKED")
    guest_tls=ob["guest_transport"]["status"]=="CONFIGURED_UNVERIFIED" and bool(enrolled)
    pbs_enabled=ob["pbs"]["status"]=="CONFIGURED_UNVERIFIED"
    limited=(not guest_tls or not pbs_enabled or not any(
        row["state"]=="running" and identity(row) in enrolled for row in ob["guests"]) or any(
        row["state"]=="running" and identity(row) not in enrolled for row in ob["guests"]))
    # New observations bind an explicit bounded PVE storage inventory count.
    # Legacy v1 observations retain their conservative plan/digest semantics.
    checks=ob["preflight"]["checks"]
    if "pbs_storage_count" in checks:
        guest_limited=any(row["state"]=="unknown" or
            (row["state"]=="running" and identity(row) not in enrolled)
            for row in ob["guests"])
        pbs_limited=not pbs_enabled and checks["pbs_storage_count"]!=0
        limited=guest_limited or pbs_limited
    require(not limited or allow_limited)
    targets=[]
    for row in sorted(ob["guests"],key=identity):
        action=("NOT_RUNNING" if row["state"]!="running" else
                "VERIFY_EXISTING" if identity(row) in enrolled else "OPERATOR_ENROLL_OR_UNKNOWN")
        targets.append({**row,"action":action})
    plan={"schema":PLAN,"observation":ob,"allow_limited":allow_limited,
            "guest_tls":guest_tls,"pbs_enabled":pbs_enabled,"targets":targets,
            "provisioning_authorized":False,"automatic_deployment_enabled":False}
    if admin_mode:
        plan["admin_mode"]="fixed-admin-v1"
        plan["admin_baseline"]=admin_baseline
    return plan


def plan_digest(plan):
    fields="schema observation allow_limited guest_tls pbs_enabled targets provisioning_authorized automatic_deployment_enabled"
    admin="admin_mode" in plan
    personal="audit_profile" in plan
    deep=plan.get("schema")==DEEP_PLAN
    exact(plan,fields+(" admin_mode admin_baseline" if admin else "")+(" audit_profile" if personal else ""))
    require(plan==make_plan(plan["observation"],allow_limited=plan["allow_limited"],admin_mode=admin,admin_baseline=plan.get("admin_baseline"),personal_local=personal and not deep,deep_local=deep))
    return kit.sha(kit.canonical(plan))


def check_scope(plan,ob,*,after=False):
    plan_digest(plan)
    validate_observation(ob)
    expected=plan["observation"]
    if not after:
        require(ob==expected)
        return
    require(ob["installed"]["commit"]==expected["reviewed_commit"])
    for name in ("control_signers","release_signers"):
        require(ob["installed"][name]==expected["installed"][name])
    require({k:v for k,v in ob.items() if k!="installed"}==
            {k:v for k,v in expected.items() if k!="installed"})


def enrollment_proposal(ob,intent):
    """Plan exact manual enrollment of known guests only. No authority to apply."""
    enrolled=validate_observation(ob)
    require(ob["reviewed_commit"]!=ob["installed"]["commit"])
    require(ob["guest_transport"]["status"]!="BLOCKED" and ob["pbs"]["status"]!="BLOCKED")
    exact(intent,"schema guests pbs_profile_sha256")
    require(intent["schema"]=="pve-deepaudit-native-enrollment-intent-v1" and
            type(intent["guests"]) is list and len(intent["guests"])<=32)
    ids={identity(row) for row in ob["guests"]}
    existing={identity(row):row for row in ob["guest_transport"]["bindings"]}
    targets=[]
    used=set()
    addresses=set()
    pins=set()
    for row in intent["guests"]:
        exact(row,"type vmid address certificate_sha256 collection_policy_sha256")
        ident=identity(row)
        require(ident in ids and ident not in used and type(row["address"]) is str)
        address=ipaddress.IPv4Address(row["address"])
        require(str(address)==row["address"] and address not in addresses and any(
            address in ipaddress.IPv4Network(n) for n in
            ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))
        cert=row["certificate_sha256"]
        pin(cert)
        require(cert not in pins)
        if row["collection_policy_sha256"] is not None:
            pin(row["collection_policy_sha256"])
        if ident in enrolled:
            require(all(row[k]==existing[ident][k] for k in ("address","certificate_sha256")))
        targets.append({**row,"action":"REUSE_EXISTING" if ident in enrolled else "MANUAL_ENROLL"})
        used.add(ident)
        addresses.add(address)
        pins.add(cert)
    # No silent removal or rotation of an already approved endpoint.
    require(enrolled<=used)
    pbs=intent["pbs_profile_sha256"]
    if pbs is not None:
        pin(pbs)
    if ob["pbs"]["status"]=="CONFIGURED_UNVERIFIED":
        require(pbs==ob["pbs"]["profile_sha256"])
    return {"schema":"pve-deepaudit-native-enrollment-proposal-v1",
            "observation":ob,"intent":intent,"targets":sorted(targets,key=identity),
            "manual_identity_and_acl_review_required":True,
            "provisioning_authorized":False,"automatic_deployment_enabled":False}


def proposal_digest(proposal):
    require(type(proposal) is dict and proposal==enrollment_proposal(
        proposal["observation"],proposal["intent"]))
    return kit.sha(kit.canonical(proposal))


def review_proposal(proposal,confirmation):
    digest=proposal_digest(proposal)
    require(confirmation=="PROVISION:"+proposal["observation"]["reviewed_commit"]+":"+digest)
    return {"status":"ENROLLMENT_PROPOSAL_REVIEWED_ONLY","proposal_sha256":digest,
            "provisioning_authorized":False,"automatic_deployment_enabled":False}


def protected_workspace(folder):
    require(folder.is_absolute() and not any(p.is_symlink() for p in (folder,*folder.parents)))
    meta=folder.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==os.geteuid() and
            stat.S_IMODE(meta.st_mode)==0o700)


def attempt_record(plan,bundle_digest,*,approval=None):
    digest=plan_digest(plan)
    pin(bundle_digest)
    ob=plan["observation"]
    deep=plan["schema"]==DEEP_PLAN
    record={"schema":DEEP_ATTEMPT if deep else ATTEMPT,"old_commit":ob["installed"]["commit"],
            "new_commit":ob["reviewed_commit"],"plan_sha256":digest,
            "bundle_approval_sha256":bundle_digest}
    if deep:
        require(type(approval) is dict and approval.get("commit")==record["new_commit"]
                and approval.get("plan_sha256")==digest)
        for name in ("control_manifest_sha256","release_manifest_sha256"):
            pin(approval.get(name))
            record[name]=approval[name]
    else:
        require(approval is None)
    return record


def sync(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def reserve_attempt(folder,plan,bundle_digest,confirmation,*,approval=None):
    record=attempt_record(plan,bundle_digest,approval=approval)
    require(confirmation=="UPDATE_AND_AUDIT:"+record["old_commit"]+":"+record["new_commit"]+":"+record["plan_sha256"])
    protected_workspace(folder)
    marker=folder/("integration-update-"+record["new_commit"]+".reserved")
    op.private_new(marker,kit.canonical(record))
    sync(folder)
    return marker


def consume_audit(folder,plan,bundle_digest):
    record=attempt_record(plan,bundle_digest)
    # v3 consumption occurs only inside installed Control after separate
    # execution signature validation. Never pre-consume or downgrade it.
    require(record["schema"]==ATTEMPT)
    protected_workspace(folder)
    stem="integration-update-"+record["new_commit"]
    require(kit.read_file(folder/(stem+".reserved"),8192)==kit.canonical(record))
    marker=folder/(stem+".audit-consumed")
    op.private_new(marker,kit.canonical(record))
    sync(folder)
    return marker


def binding_metadata(directory,names):
    """Private change detector, never a digest of secret credential content.

    Root-owned fixed inputs are still separately validated by the existing
    TLS/PBS loaders. This is not proof of remote trust or token authority.
    """
    values=[]
    for name in sorted(names):
        meta=(directory/name).lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and
                stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1)
        values.append([name,meta.st_dev,meta.st_ino,meta.st_size,
                       meta.st_mtime_ns,meta.st_ctime_ns])
    return kit.sha(kit.canonical(values))


def observe(rm,commit,manifest,*,allow_stale=False):
    """Read only: no challenge issue, secret output or remote guest/PBS request."""
    rm._require_root()
    report=preflight.inspect()
    op.preflight_ok(report)
    trust,approved=rm._control_anchor()
    rm._host_trust_anchor(rm.TRUST)
    current=rm._current(rm.BASE)
    require(current is not None and rm.native_services_inactive())
    control=rm.verify_bundle(rm.CONTROL,trust,require_root_owned=True)
    release=rm.verify_bundle(rm.BASE/"releases"/current,rm.TRUST,require_root_owned=True)
    require(control["commit"]==release["commit"]==approved and release["release_id"]==current)
    require(op.signer(kit.read_file(trust,8192))!=op.signer(kit.read_file(rm.TRUST,8192)))
    installed={"commit":approved,"release_id":current,
               "control_manifest":control["manifest_sha256"],"release_manifest":release["manifest_sha256"],
               "control_signers":kit.sha(kit.read_file(trust,8192)),
               "release_signers":kit.sha(kit.read_file(rm.TRUST,8192))}
    guests,pbs_count=preflight.read_inventory()
    require(report["checks"]["guest_inventory_counts"]=={
        kind:sum(row["type"]==kind for row in guests) for kind in ("qemu","lxc")} and
        report["checks"]["pbs_storage_count"]==pbs_count)
    from pve_deepaudit import predeploy_integration as bridge
    from pve_deepaudit import autonomous_runtime as runtime
    from pve_deepaudit.policy_generation import resolve_roots
    gt={"status":"MISSING","profile_sha256":None,"local_binding_sha256":None,"bindings":[]}
    policy_blocked=False
    try:
        host_root,pbs_root=resolve_roots(bridge.HOST_TLS_ROOT,runtime.NATIVE_PBS_ROOT)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        host_root=pbs_root=None
        gt["status"]="BLOCKED"
        policy_blocked=True
    if host_root is not None and os.path.lexists(host_root):
        try:
            bridge._protected_transport_dir(host_root,0)
            before=bridge._private_transport_file(host_root/"host.json",0,32768)
            profile=op.load(before)
            names=["host.json","ledger.key","guest-ca.crt","client.crt","client.key"]
            require(type(profile.get("guests")) is list and len(profile["guests"])<=32)
            for row in profile["guests"]:
                ident=bridge._identity(row["type"],row["vmid"])
                names.append("-".join(ident)+".key")
            binding=binding_metadata(host_root,names)
            endpoints,_,_=bridge._host_tls_policy()
            require(binding==binding_metadata(host_root,names) and
                    before==bridge._private_transport_file(host_root/"host.json",0,32768))
            gt={"status":"CONFIGURED_UNVERIFIED","profile_sha256":kit.sha(before),"local_binding_sha256":binding,
                "bindings":[{"type":k,"vmid":v,"address":endpoint["address"],
                             "certificate_sha256":endpoint["pin"]}
                            for (k,v),endpoint in sorted(endpoints.items())]}
        except (OSError,ValueError,TypeError,KeyError,RuntimeError):
            gt["status"]="BLOCKED"
    pbs={"status":"MISSING","profile_sha256":None,"local_binding_sha256":None,"scope_count":0,"namespace_children":False}
    if policy_blocked:
        pbs["status"]="BLOCKED"
    if pbs_root is not None and os.path.lexists(pbs_root):
        try:
            bridge._protected_transport_dir(pbs_root,0)
            before=bridge._private_transport_file(pbs_root/"profile.json",0,4096)
            names=["profile.json","token","ca.crt"]
            binding=binding_metadata(pbs_root,names)
            config=runtime.load_native_pbs_config()
            require(binding==binding_metadata(pbs_root,names) and
                    before==bridge._private_transport_file(pbs_root/"profile.json",0,4096))
            pbs={"status":"CONFIGURED_UNVERIFIED","profile_sha256":kit.sha(before),"local_binding_sha256":binding,
                 "scope_count":len(config.get("snapshot_targets",())),
                 "namespace_children":config.get("namespace_children",False)}
        except (OSError,ValueError,TypeError,KeyError,RuntimeError):
            pbs["status"]="BLOCKED"
    ob={"schema":OBS,"reviewed_commit":commit,"kit_manifest":manifest,"installed":installed,
        "preflight":report,"guests":guests,"guest_transport":gt,"pbs":pbs}
    validate_observation(ob,allow_stale=allow_stale)
    return ob


def observe_guest():
    """Run only via an existing trusted nonroot guest path; private result.

    No remote request, guest package command, key creation, Docker daemon
    access, or enrollment. Local claims still need host-side mTLS verification.
    """
    import hashlib
    import ssl
    from pve_deepaudit import predeploy_integration as bridge
    uid=os.geteuid()
    require(uid!=0 and "SSH_ORIGINAL_COMMAND" not in os.environ)
    report={"schema":"pve-deepaudit-native-guest-preflight-private-v1",
            "transport_status":"MISSING","identity":None,"certificate_sha256":None,
            "host_certificate_sha256":None,"collection_policy_status":"UNKNOWN",
            "collection_policy_sha256":None,"python_roots":None,"docker_inventory":None,
            "python_supported":sys.version_info[:2]>=(3,11),
            "systemd_tool_present":Path("/usr/bin/systemctl").is_file(),
            "docker_proxy_socket_present":False,"live_identity_verified":False,
            "live_proxy_verified":False,"provisioning_authorized":False}
    try:
        roots,docker=bridge._guest_collection_policy()
        report["collection_policy_status"]="CONFIGURED_UNVERIFIED" if os.path.lexists(
            bridge.GUEST_COLLECTION_POLICY) else "MISSING"
        if report["collection_policy_status"]=="CONFIGURED_UNVERIFIED":
            report["collection_policy_sha256"]=kit.sha(kit.read_file(bridge.GUEST_COLLECTION_POLICY,16384))
        report["python_roots"]=[str(p) for p in roots]
        report["docker_inventory"]=docker
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        report["collection_policy_status"]="BLOCKED"
    try:
        m=Path("/run/pve-deepaudit/docker-readonly.sock").lstat()
        report["docker_proxy_socket_present"]=stat.S_ISSOCK(m.st_mode)
    except OSError:
        pass
    root=bridge.GUEST_TLS_ROOT
    if not os.path.lexists(root):
        return report
    try:
        bridge._protected_transport_dir(root,uid)
        profile=op.load(bridge._private_transport_file(root/"guest.json",uid,4096))
        exact(profile,"schema type vmid host_certificate_sha256")
        require(profile["schema"]=="pve-deepaudit-guest-tls-v1")
        ident=bridge._identity(profile["type"],profile["vmid"])
        pin(profile["host_certificate_sha256"])
        require(len(bridge._private_transport_file(root/"guest.key",uid,32))==32)
        for name in ("host-ca.crt","server.crt","server.key"):
            bridge._private_transport_file(root/name,uid)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.verify_mode=ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(root/"host-ca.crt"))
        context.load_cert_chain(root/"server.crt",root/"server.key")
        cert=bridge._private_transport_file(root/"server.crt",uid).decode("ascii")
        digest=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
        report.update(transport_status="CONFIGURED_UNVERIFIED",identity={"type":ident[0],"vmid":ident[1]},
                      certificate_sha256=digest,host_certificate_sha256=profile["host_certificate_sha256"])
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        report["transport_status"]="BLOCKED"
    return report


def verify_update_bundles(rm,a,plan):
    ob=plan["observation"]
    op.protected_input(a.bundles)
    raw=kit.read_file(a.bundles/"approval.json",65536)
    require(kit.sha(raw)==a.bundle_approval_sha256)
    approval=op.load(raw)
    exact(approval,"schema commit kit_manifest control_signers_sha256 release_signers_sha256 control_manifest_sha256 release_manifest_sha256 preflight_sha256 pve_major release_id guest_tls plan_sha256")
    require(approval["schema"]=="pve-deepaudit-native-update-bundles-v1" and
            approval["commit"]==ob["reviewed_commit"] and approval["kit_manifest"]==ob["kit_manifest"]
            and approval["plan_sha256"]==plan_digest(plan) and type(approval["guest_tls"]) is bool
            and approval["guest_tls"]==plan["guest_tls"] and approval["pve_major"]==op.preflight_ok(ob["preflight"]))
    pre=kit.read_file(a.bundles/"preflight.json",65536)
    require(approval["preflight_sha256"]==kit.sha(pre) and op.load(pre)==ob["preflight"])
    for name,trust in (("control",rm.CONTROL_TRUST),("release",rm.TRUST)):
        anchor=kit.read_file(trust,8192)
        require(kit.sha(anchor)==ob["installed"][name+"_signers"]==approval[name+"_signers_sha256"]
                and anchor==kit.read_file(a.bundles/(name+"-allowed-signers"),8192))
        checked=rm.verify_bundle(a.bundles/name,trust,require_root_owned=True)
        require(checked["commit"]==approval["commit"] and checked["release_id"]==approval["release_id"]
                and checked["manifest_sha256"]==approval[name+"_manifest_sha256"])
        op.bundle_matches_kit(a.bundles/name,a.kit)
    return approval



def _admin_plan_inventory(plan):
    plan_digest(plan)
    require(plan.get("admin_mode")=="fixed-admin-v1")
    return [{"type":row["type"],"vmid":row["vmid"],"status":row["state"]}
            for row in plan["observation"]["guests"]]


def prepare_admin_approval(rm,a,plan,bundle_digest):
    """Existing offline keys only; bind the separate signature to exact plan/bundles."""
    import time
    import secrets
    from pve_deepaudit.admin_readonly_runtime import build_admin_approval, ADMIN_APPROVAL_NAMESPACE
    from pve_deepaudit.policy_generation import canonical,digest
    bundle=op.load(kit.read_file(a.output/"approval.json",65536))
    require(kit.sha(kit.read_file(a.output/"approval.json",65536))==bundle_digest)
    now=int(time.time())
    doc=build_admin_approval(_admin_plan_inventory(plan),commit=a.commit,
        control_manifest=bundle["control_manifest_sha256"],release_manifest=bundle["release_manifest_sha256"],
        prior_plan_sha256=plan_digest(plan),approval_id=secrets.token_hex(16),
        issued=now,expires=now+3600,old_commit=plan["observation"]["installed"]["commit"],
        bundle_approval_sha256=bundle_digest)
    raw=canonical(doc)
    dest=a.output/"admin-approval"
    dest.mkdir(mode=0o700)
    op.private_new(dest/"approval.json",raw)
    for name,key in (("control",a.control_key),("release",a.release_key)):
        signature=rm._command(["/usr/bin/ssh-keygen","-Y","sign","-f",str(key),
                                "-n",ADMIN_APPROVAL_NAMESPACE],data=raw)
        require(signature.startswith(b"-----BEGIN SSH SIGNATURE-----") and len(signature)<=32768)
        op.private_new(dest/(name+".sig"),signature)
        rm._command(["/usr/bin/ssh-keygen","-Y","verify","-f",str(a.output/(name+"-allowed-signers")),
                     "-I","pve-deepaudit-release","-n",ADMIN_APPROVAL_NAMESPACE,
                     "-s",str(dest/(name+".sig"))],data=raw)
    sync(dest)
    sync(a.output)
    return digest(doc)


def stage_admin_approval(rm,a,plan,bundle,folder,*,stage):
    """Validate the same signed document before reserve and before consume.
    No alternate signer, unsigned admin mode, overwrite, or implicit fallback.
    """
    import time
    from pve_deepaudit.admin_readonly_runtime import validate_admin_approval,verify_admin_review_signatures,read_admin_inventory
    from pve_deepaudit.policy_generation import root_dir,root_json,canonical,digest
    incoming=a.bundles/"admin-approval"
    requested=getattr(a,"admin_approval_sha256",None)
    if plan.get("admin_mode") is None:
        require(requested is None and not os.path.lexists(incoming))
        return None
    pin(requested)
    root_dir(incoming)
    doc=root_json(incoming/"approval.json",131072)
    require(digest(doc)==requested and doc.get("production_execution_enabled") is True and
            doc.get("old_commit")==plan["observation"]["installed"]["commit"] and
            doc.get("bundle_approval_sha256")==a.bundle_approval_sha256)
    kw=dict(commit=a.commit,control_manifest=bundle["control_manifest_sha256"],
            release_manifest=bundle["release_manifest_sha256"],prior_plan_sha256=plan_digest(plan),now=int(time.time()))
    checked=validate_admin_approval(doc,_admin_plan_inventory(plan),**kw)
    fresh,_=read_admin_inventory()
    validate_admin_approval(doc,fresh,**kw)
    require(verify_admin_review_signatures(checked,incoming,control_signers=rm.CONTROL_TRUST,release_signers=rm.TRUST)==requested)
    parent=folder/"admin-approvals"
    dest=parent/requested
    if stage:
        op.protected_dir(rm,parent,0o700)
        require(not os.path.lexists(dest))
        dest.mkdir(mode=0o700)
        for name,cap in (("approval.json",131072),("control.sig",32768),("release.sig",32768)):
            op.private_new(dest/name,kit.read_file(incoming/name,cap))
        sync(dest)
        sync(parent)
    root_dir(dest)
    require(canonical(root_json(dest/"approval.json",131072))==canonical(checked))
    require(verify_admin_review_signatures(checked,dest,control_signers=rm.CONTROL_TRUST,release_signers=rm.TRUST)==requested)
    return requested


def checked_comparison_report(root,run_id,sha256):
    """Local, exact report bytes; no latest lookup or new observations."""
    from pve_deepaudit.policy_generation import root_dir,root_bytes
    from pve_deepaudit.verify import verify_run
    pin(sha256)
    require(type(run_id) is str and re.fullmatch(r"native-[0-9a-f]{32}",run_id))
    root_dir(root)
    run=root/run_id
    root_dir(run)
    payload=root_bytes(run/"report.json",8_000_000)
    require(kit.sha(payload)==sha256)
    require(verify_run(run,require_native=True,expected_report=payload)["ok"])
    return op.load(payload)


def prepare_admin_crosscheck(rm,a,plan):
    """Validate private historic register before the update or audit slot is consumed."""
    from pve_deepaudit.policy_generation import root_dir,root_bytes
    from pve_deepaudit.admin_readonly_projection import compare_finding_instances
    pins=(a.baseline_run_id,a.baseline_report_sha256,a.baseline_register,a.baseline_register_sha256)
    if plan.get("admin_mode") is None:
        require(all(x is None for x in pins))
        return None
    require(all(x is not None for x in pins))
    baseline=validate_admin_baseline(plan.get("admin_baseline"))
    require(baseline=={"run_id":a.baseline_run_id,"report_sha256":a.baseline_report_sha256,
                       "register_sha256":a.baseline_register_sha256})
    pin(a.baseline_register_sha256)
    path=a.baseline_register
    require(path.is_absolute())
    root_dir(path.parent)
    raw=root_bytes(path,262144)
    require(kit.sha(raw)==a.baseline_register_sha256)
    register=op.load(raw)
    # The canonical normalized instance list is mandatory; never guess a
    # historical register format or silently drop an unsupported row.
    require(type(register) is list)
    report=checked_comparison_report(rm.native_audit_root(),a.baseline_run_id,a.baseline_report_sha256)
    compare_finding_instances(register,report,report)
    return register,report


def finalize_admin_crosscheck(rm,a,prepared,result,folder):
    """Single local post-audit step; persist private comparison, return counters only."""
    from pve_deepaudit.admin_readonly_projection import compare_finding_instances
    run_id=result.pop("_private_run_id")
    sha256=result.pop("_private_report_sha256")
    require(run_id!=a.baseline_run_id)
    current=checked_comparison_report(rm.native_audit_root(),run_id,sha256)
    register,baseline=prepared
    comparison=compare_finding_instances(register,baseline,current)
    comparison["baseline_report_sha256"]=a.baseline_report_sha256
    comparison["baseline_register_sha256"]=a.baseline_register_sha256
    comparison["current_report_sha256"]=sha256
    comparison["current_run_id"]=run_id
    protected_workspace(folder)
    out=folder/("integration-update-"+a.commit+".crosscheck.private.json")
    op.private_new(out,kit.canonical(comparison))
    sync(folder)
    return {"status":"REVIEWED_IDENTITY_UNVERIFIED","instances":len(comparison["instances"]),
            "unknown_retained":sum(x["verdict"]=="UNKNOWN_RETAINED" for x in comparison["instances"]),
            "shared_evidence_groups":len(comparison["shared_evidence_groups"]),
            "same_instance_verification_complete":False,"cross_run_identity_verified":False,
            "comparison_sha256":kit.sha(kit.canonical(comparison)),
            "automatic_retry":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    for action in ("observe","observe-reconcile","observe-guest","plan","propose","review-proposal","prepare-update","reserve-update","audit-update"):
        p=sub.add_parser(action)
        if action not in ("plan","propose","review-proposal"):
            p.add_argument("--kit",type=Path,required=True)
            p.add_argument("--commit",required=True)
            p.add_argument("--manifest-sha256",required=True)
        if action in ("observe","observe-reconcile","observe-guest"):
            p.add_argument("--confirm",required=True)
        elif action=="propose":
            p.add_argument("--observation",type=Path,required=True)
            p.add_argument("--intent",type=Path,required=True)
            p.add_argument("--output",type=Path,required=True)
        elif action=="review-proposal":
            p.add_argument("--proposal",type=Path,required=True)
            p.add_argument("--confirm",required=True)
        elif action=="plan":
            p.add_argument("--observation",type=Path,required=True)
            p.add_argument("--output",type=Path,required=True)
            p.add_argument("--allow-limited",action="store_true")
            p.add_argument("--admin-mode",action="store_true")
            profiles=p.add_mutually_exclusive_group()
            profiles.add_argument("--personal-local",action="store_true",help="Bind the Personal Local v2 profile into the signed update plan")
            profiles.add_argument("--deep-local",action="store_true",help="Bind the distinct v3 deep update plan; separate execution signature required")
            p.add_argument("--baseline-run-id")
            p.add_argument("--baseline-report-sha256")
            p.add_argument("--baseline-register-sha256")
        else:
            p.add_argument("--plan",type=Path,required=True)
            p.add_argument("--plan-sha256",required=True)
            p.add_argument("--confirm",required=True)
            if action=="prepare-update":
                for name in ("checkout","output","control-key","release-key","control-signers","release-signers","preflight"):
                    p.add_argument("--"+name,type=Path,required=True)
            else:
                p.add_argument("--bundles",type=Path,required=True)
                p.add_argument("--bundle-approval-sha256",required=True)
                p.add_argument("--admin-approval-sha256")
                p.add_argument("--baseline-run-id")
                p.add_argument("--baseline-report-sha256")
                p.add_argument("--baseline-register",type=Path)
                p.add_argument("--baseline-register-sha256")
                if action=="audit-update":
                    p.add_argument("--execution-mode",choices=op.EXECUTION_MODES,default="DIRECT_ADMIN")
                    p.add_argument("--deep-plan",type=Path)
                    p.add_argument("--deep-signature",type=Path)
                    p.add_argument("--deep-plan-sha256")
    a=parser.parse_args(argv)
    try:
        os.umask(0o077)
        deep_inputs = tuple(getattr(a,name,None) for name in ("deep_plan","deep_signature","deep_plan_sha256"))
        deep_start = None
        if any(v is not None for v in deep_inputs):
            require(all(v is not None for v in deep_inputs))
            deep_start = op.deep_clock()
        if a.action=="propose":
            ob=op.load(kit.read_file(a.observation,2_000_000))
            intent=op.load(kit.read_file(a.intent,65536))
            proposal=enrollment_proposal(ob,intent)
            require(a.output.is_absolute())
            protected_workspace(a.output.parent)
            op.private_new(a.output,kit.canonical(proposal))
            result={"status":"PRIVATE_ENROLLMENT_PROPOSAL_REVIEW_REQUIRED",
                    "proposal_sha256":proposal_digest(proposal),"provisioning_authorized":False}
        elif a.action=="review-proposal":
            proposal=op.load(kit.read_file(a.proposal,2_000_000))
            result=review_proposal(proposal,a.confirm)
        elif a.action=="plan":
            ob=op.load(kit.read_file(a.observation,2_000_000))
            fields=(a.baseline_run_id,a.baseline_report_sha256,a.baseline_register_sha256)
            require(all(v is not None for v in fields) if a.admin_mode else all(v is None for v in fields))
            baseline=dict(zip(("run_id","report_sha256","register_sha256"),fields)) if a.admin_mode else None
            plan=make_plan(ob,allow_limited=a.allow_limited,admin_mode=a.admin_mode,admin_baseline=baseline,personal_local=a.personal_local,deep_local=a.deep_local)
            require(a.output.is_absolute() and not os.path.lexists(a.output)
                    and not any(p.is_symlink() for p in a.output.parents))
            a.output.mkdir(mode=0o700)
            op.private_new(a.output/"enrollment-plan.private.json",kit.canonical(plan))
            op.private_new(a.output/"enrollment-preflight.safe.json",kit.canonical(safe_observation(ob)))
            op.private_new(a.output/"preflight.json",kit.canonical(ob["preflight"]))
            result={"status":"PRIVATE_PLAN_REVIEW_REQUIRED","plan_sha256":plan_digest(plan),
                    "automatic_deployment_enabled":False}
        else:
            pin(a.commit,kit.SHA40)
            pin(a.manifest_sha256)
            if a.action in ("observe","observe-reconcile","observe-guest"):
                prefix={"observe":"OBSERVE:","observe-reconcile":"OBSERVE-RECONCILE:","observe-guest":"OBSERVE-GUEST:"}[a.action]
                require(a.confirm==prefix+a.commit)
                rm=op.checked_kit(a.kit,a.commit,a.manifest_sha256)
                result=observe_guest() if a.action=="observe-guest" else observe(
                    rm,a.commit,a.manifest_sha256,allow_stale=a.action=="observe-reconcile")
            else:
                plan=op.load(kit.read_file(a.plan,2_000_000))
                require(plan_digest(plan)==a.plan_sha256)
                ob=plan["observation"]
                require(a.commit==ob["reviewed_commit"] and a.manifest_sha256==ob["kit_manifest"])
                if a.action=="prepare-update":
                    require(a.confirm=="SIGN:"+a.commit+":"+a.plan_sha256)
                    require(op.load(kit.read_file(a.preflight,65536))==ob["preflight"])
                    for name,path in (("control",a.control_signers),("release",a.release_signers)):
                        require(kit.sha(kit.read_file(path,8192))==ob["installed"][name+"_signers"])
                    a.guest_tls=plan["guest_tls"]
                    a.confirm="PREPARE:"+a.commit
                    result=op.prepare(a,update_plan=a.plan_sha256)
                    if plan.get("admin_mode") is not None:
                        rm=op.checked_kit(a.kit,a.commit,a.manifest_sha256)
                        result["admin_approval_sha256"]=prepare_admin_approval(rm,a,plan,result["approval_sha256"])
                else:
                    require(os.geteuid()==0 and os.getegid()==0 and "SSH_ORIGINAL_COMMAND" not in os.environ)
                    op.protected_input(Path(__file__).resolve().parent)
                    rm=op.checked_kit(a.kit,a.commit,a.manifest_sha256)
                    fresh=observe(rm,a.commit,a.manifest_sha256)
                    approval=verify_update_bundles(rm,a,plan)
                    folder=rm.native_audit_root().parent
                    rm._protected_parent(folder)
                    comparison=prepare_admin_crosscheck(rm,a,plan)
                    if comparison is not None:
                        require(not os.path.lexists(folder/("integration-update-"+a.commit+".crosscheck.private.json")))
                    if a.action=="reserve-update":
                        check_scope(plan,fresh)
                        require(rm._version_tuple(approval["release_id"])>rm._version_tuple(ob["installed"]["release_id"]))
                        require(a.confirm=="UPDATE_AND_AUDIT:"+ob["installed"]["commit"]+":"+a.commit+":"+a.plan_sha256)
                        stage_admin_approval(rm,a,plan,approval,folder,stage=True)
                        reserve_attempt(folder,plan,a.bundle_approval_sha256,a.confirm,
                                        approval=approval if plan["schema"]==DEEP_PLAN else None)
                        result={"status":"RESERVED_NOT_APPLIED","commit":a.commit,"automatic_deployment_enabled":False}
                    else:
                        personal=plan.get("audit_profile")=="personal-local-v2"
                        deep=plan.get("audit_profile")=="personal-local-v3"
                        require(deep==(deep_start is not None))
                        require(a.confirm==("DEEP-AUDIT:" if deep else "PERSONAL-AUDIT:" if personal else "AUDIT:")+a.commit+":"+a.plan_sha256)
                        if personal or deep:
                            require(a.execution_mode=="DIRECT_ADMIN")
                        check_scope(plan,fresh,after=True)
                        require(fresh["installed"]["release_id"]==approval["release_id"])
                        for name in ("control","release"):
                            require(fresh["installed"][name+"_manifest"]==approval[name+"_manifest_sha256"])
                        admin_digest=stage_admin_approval(rm,a,plan,approval,folder,stage=False)
                        if deep:
                            require(admin_digest is None)
                            attempt=attempt_record(plan,a.bundle_approval_sha256,approval=approval)
                            result=op.accept_deep(rm,a.commit,attempt,approval,a.deep_plan,a.deep_signature,
                                                  a.deep_plan_sha256,deep_start,folder)
                            print(json.dumps(result,sort_keys=True,allow_nan=False))
                            return result["exit_code"]
                        consume_audit(folder,plan,a.bundle_approval_sha256)
                        if personal:
                            require(admin_digest is None)
                            # The consumed record must survive every outcome. Never retry
                            # or infer teardown from a timeout or invalid child result.
                            verified={"commit":a.commit,"release_id":approval["release_id"],
                                      "manifest_sha256":approval["release_manifest_sha256"]}
                            try:
                                result=op.accept_personal(rm,a.commit)
                                require(result["release_id"]==approval["release_id"] and
                                        result["manifest_sha256"]==approval["release_manifest_sha256"])
                            except KeyboardInterrupt:
                                result=rm._personal_result(verified,130)
                            except (OSError,subprocess.SubprocessError):
                                result=rm._personal_result(verified,3)
                            except (ValueError,TypeError,KeyError,RuntimeError):
                                result=rm._personal_result(verified,4)
                            result["update"]={"previous_commit":ob["installed"]["commit"],
                                "previous_release_id":ob["installed"]["release_id"],
                                "previous_control_manifest":ob["installed"]["control_manifest"],
                                "previous_release_manifest":ob["installed"]["release_manifest"],
                                "active_control_manifest":fresh["installed"]["control_manifest"],
                                "active_release_manifest":fresh["installed"]["release_manifest"],
                                "active_pair_verified_before_audit":True,
                                "plan_sha256":a.plan_sha256,"bundle_approval_sha256":a.bundle_approval_sha256,
                                "attempt_consumed":True,"rollback_performed_by_audit_update":False,
                                "operator_reconciliation_required":result["exit_code"] not in (0,1)}
                            print(json.dumps(result,sort_keys=True,allow_nan=False))
                            return result["exit_code"]
                        if admin_digest is None:
                            result=op.accept(rm,a.commit,plan["guest_tls"],execution_mode=a.execution_mode)
                        else:
                            result=op.accept(rm,a.commit,plan["guest_tls"],admin_approval_sha256=admin_digest,
                                             execution_mode=a.execution_mode)
                            result["crosscheck"]=finalize_admin_crosscheck(rm,a,comparison,result,folder)
                        result["status"]="LOCAL_INTEGRATED_AUDIT_VERIFIED"
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except KeyboardInterrupt:
        if a.action!="audit-update" or getattr(a,"deep_plan",None) is None:
            raise
        print('{"profile":"personal-local-v3","exit_code":130,"integrity_verified":false,"automatic_deployment_enabled":false}')
        return 130
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","automatic_deployment_enabled":false}')
        return 2


if __name__=="__main__":
    raise SystemExit(main())
