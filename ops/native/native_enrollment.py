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


def validate_observation(ob):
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
    optional={"optional_tools"}|{"directory_"+str(i) for i in range(6)}|{"trust_metadata_"+str(i) for i in range(3)}
    require(required<=set(checks)<=required|optional)
    for name in set(checks)&optional:
        if name=="optional_tools":
            exact(checks[name],"smartctl nvme qm pct mdadm")
            require(all(type(v) is bool for v in checks[name].values()))
        else:
            require(checks[name] in ("PASS","MISSING","BLOCKED","UNKNOWN"))
    rows=ob["guests"]
    require(type(rows) is list and len(rows)<=4096)
    ids=set()
    for row in rows:
        exact(row,"type vmid state")
        ident=identity(row)
        require(ident not in ids and row["state"] in STATES)
        ids.add(ident)
    require(checks["guest_inventory_counts"]=={kind:sum(i[0]==kind for i in ids) for kind in ("qemu","lxc")})
    gt=ob["guest_transport"]
    exact(gt,"status profile_sha256 bindings")
    require(gt["status"] in STATUS and type(gt["bindings"]) is list and len(gt["bindings"])<=32)
    if gt["status"]=="CONFIGURED_UNVERIFIED":
        pin(gt["profile_sha256"])
    else:
        require(gt["profile_sha256"] is None and not gt["bindings"])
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
        require(ident in ids and ident not in enrolled and addr not in addresses and cert not in pins)
        enrolled.add(ident)
        addresses.add(addr)
        pins.add(cert)
    pbs=ob["pbs"]
    exact(pbs,"status profile_sha256 scope_count namespace_children")
    require(pbs["status"] in STATUS and type(pbs["scope_count"]) is int and
            0<=pbs["scope_count"]<=8 and type(pbs["namespace_children"]) is bool)
    if pbs["status"]=="CONFIGURED_UNVERIFIED":
        pin(pbs["profile_sha256"])
    else:
        require(pbs["profile_sha256"] is None and pbs["scope_count"]==0 and not pbs["namespace_children"])
    require(not pbs["namespace_children"] or pbs["scope_count"]>0)
    return enrolled


def safe_observation(ob):
    enrolled=validate_observation(ob)
    rows=ob["guests"]
    return {"schema":"pve-deepaudit-native-update-preflight-safe-v1",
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


def make_plan(ob, *, allow_limited=False):
    enrolled=validate_observation(ob)
    require(type(allow_limited) is bool and ob["reviewed_commit"]!=ob["installed"]["commit"])
    require(ob["guest_transport"]["status"]!="BLOCKED" and ob["pbs"]["status"]!="BLOCKED")
    guest_tls=ob["guest_transport"]["status"]=="CONFIGURED_UNVERIFIED" and bool(enrolled)
    pbs_enabled=ob["pbs"]["status"]=="CONFIGURED_UNVERIFIED"
    limited=(not guest_tls or not pbs_enabled or any(
        row["state"]=="running" and identity(row) not in enrolled for row in ob["guests"]))
    require(not limited or allow_limited)
    targets=[]
    for row in sorted(ob["guests"],key=identity):
        action=("NOT_RUNNING" if row["state"]!="running" else
                "VERIFY_EXISTING" if identity(row) in enrolled else "OPERATOR_ENROLL_OR_UNKNOWN")
        targets.append({**row,"action":action})
    return {"schema":PLAN,"observation":ob,"allow_limited":allow_limited,
            "guest_tls":guest_tls,"pbs_enabled":pbs_enabled,"targets":targets,
            "provisioning_authorized":False,"automatic_deployment_enabled":False}


def plan_digest(plan):
    exact(plan,"schema observation allow_limited guest_tls pbs_enabled targets provisioning_authorized automatic_deployment_enabled")
    require(plan==make_plan(plan["observation"],allow_limited=plan["allow_limited"]))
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


def protected_workspace(folder):
    require(folder.is_absolute() and not any(p.is_symlink() for p in (folder,*folder.parents)))
    meta=folder.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==os.geteuid() and
            stat.S_IMODE(meta.st_mode)==0o700)


def attempt_record(plan,bundle_digest):
    digest=plan_digest(plan)
    pin(bundle_digest)
    ob=plan["observation"]
    return {"schema":ATTEMPT,"old_commit":ob["installed"]["commit"],
            "new_commit":ob["reviewed_commit"],"plan_sha256":digest,
            "bundle_approval_sha256":bundle_digest}


def sync(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def reserve_attempt(folder,plan,bundle_digest,confirmation):
    record=attempt_record(plan,bundle_digest)
    require(confirmation=="UPDATE_AND_AUDIT:"+record["old_commit"]+":"+record["new_commit"]+":"+record["plan_sha256"])
    protected_workspace(folder)
    marker=folder/("integration-update-"+record["new_commit"]+".reserved")
    op.private_new(marker,kit.canonical(record))
    sync(folder)
    return marker


def consume_audit(folder,plan,bundle_digest):
    record=attempt_record(plan,bundle_digest)
    protected_workspace(folder)
    stem="integration-update-"+record["new_commit"]
    require(kit.read_file(folder/(stem+".reserved"),8192)==kit.canonical(record))
    marker=folder/(stem+".audit-consumed")
    op.private_new(marker,kit.canonical(record))
    sync(folder)
    return marker
