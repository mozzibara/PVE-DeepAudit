#!/usr/bin/env python3
"""Operator-local credential and PBS preparation checks; no install or issuance."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import pwd
import grp
import ssl
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote

sys.path.insert(0,str(Path(__file__).absolute().parent))
import native_deployment as d
u=d.u
kit=d.kit
en=d.en
op=d.op
require=en.require
P=u.P
FLAGS=u.FLAGS


def selected_binding(plan,kind,vmid):
    u.plan_digest(plan)
    ident=en.identity({"type":kind,"vmid":vmid})
    rows=[r["next"] for r in plan["intent"]["actions"] if en.identity(r)==ident and r["next"] is not None]
    require(len(rows)==1)
    return rows[0]


def selected_pbs(plan):
    u.plan_digest(plan)
    require(plan["intent"]["pbs_action"] in ("REGISTER","REPLACE") and
            type(plan["inventory"]["pbs_storage_count"]) is int and plan["inventory"]["pbs_storage_count"]>0)
    profile=plan["intent"]["pbs_profile"]
    require(profile["schema"]=="pve-deepaudit-native-pbs-v2")
    require(u.pbs_digest(profile)==plan["candidate_state"]["pbs_profile_sha256"])
    return profile


def protected_credential_folder(folder,names):
    en.protected_workspace(folder)
    require(kit._inventory(folder)==(set(names),set()))
    for name in names:
        u.read_private_bytes(folder/name,131072)


def cert_pin(path):
    raw=u.read_private_bytes(path,131072).decode("ascii")
    require(raw.count("-----BEGIN CERTIFICATE-----")==1 and raw.count("-----END CERTIFICATE-----")==1)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(raw)).hexdigest()


def verify_cert(cert,ca,purpose,ip=None):
    args=["/usr/bin/openssl","verify","-no-CApath","-no-CAstore","-CAfile",str(ca),"-purpose",purpose]
    if ip is not None:
        args+=["-verify_ip",ip]
    result=subprocess.run(args+[str(cert)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,timeout=10,check=False,
                          env={"PATH":"/usr/bin:/bin","LANG":"C"})
    require(result.returncode==0)


def guest_account(row):
    require(os.geteuid()!=0 and "SSH_ORIGINAL_COMMAND" not in os.environ)
    account=pwd.getpwuid(os.geteuid())
    require(account.pw_name==row["user"] and account.pw_gid==os.getegid())
    gids=set(os.getgroups())|{os.getegid()}
    require(0 not in gids and not any(grp.getgrgid(g).gr_name in
                ("sudo","wheel","docker","lxd","incus","disk","root","adm","systemd-journal") for g in gids))
    require(sys.version_info[:2]>=(3,11) and Path("/usr/bin/systemctl").is_file())


def guest_material(plan,kind,vmid,folder,*,now):
    row=selected_binding(plan,kind,vmid)
    require(type(now) is int and plan["issued"]<=now<=plan["expires"])
    guest_account(row)
    from pve_deepaudit import predeploy_integration as bridge
    bridge._protected_transport_dir(folder,os.geteuid())
    protected_credential_folder(folder,("guest.json","guest.key","host-ca.crt","server.crt","server.key",
                                         "guest-ca.crt","host-client.crt"))
    profile=op.load(u.read_private_bytes(folder/"guest.json",4096))
    require(profile==u.render_guest_review(plan,kind,vmid,plan["intent"]["host_certificate_sha256"])["guest.json"])
    require(len(u.read_private_bytes(folder/"guest.key",32))==32)
    require(cert_pin(folder/"server.crt")==row["certificate_sha256"] and
            cert_pin(folder/"host-client.crt")==profile["host_certificate_sha256"] and
            row["certificate_sha256"]!=profile["host_certificate_sha256"])
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.verify_mode=ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(folder/"host-ca.crt"))
    context.load_cert_chain(folder/"server.crt",folder/"server.key",password=lambda:b"")
    verify_cert(folder/"server.crt",folder/"guest-ca.crt","sslserver",row["address"])
    verify_cert(folder/"host-client.crt",folder/"host-ca.crt","sslclient")
    return {"schema":P+"guest-material-review-v1","binding_sha256":d.digest(row),
            "plan_sha256":u.plan_digest(plan),"local_certificate_chain_verified":True,
            "local_key_pair_verified":True,"guest_account_checked":True,
            "hmac_pair_verified":False,"actual_guest_identity_verified":False,
            "service_installed":False,**FLAGS}


def credential_id(index,key):
    import hmac
    require(type(index) is bytes and len(index)==32 and type(key) is bytes and len(key)==32 and index!=key)
    return hmac.new(index,b"pve-deepaudit-universal-credential-v1\\0"+key,hashlib.sha256).hexdigest()


def host_material(plan,folder,*,now,index=None):
    """Validate candidate host transport files without copying or emitting keys."""
    u.plan_digest(plan)
    require(type(now) is int and plan["issued"]<=now<=plan["expires"])
    rows=plan["candidate_state"]["bindings"]
    names={"host.json","ledger.key","guest-ca.crt","client.crt","client.key"}|{
            "-".join(en.identity(row))+".key" for row in rows}
    protected_credential_folder(folder,names)
    require(op.load(u.read_private_bytes(folder/"host.json",32768))==d.policy_documents(plan)["host.json"])
    ledger=u.read_private_bytes(folder/"ledger.key",32)
    require(len(ledger)==32)
    seen={ledger}
    if index is not None:
        require(type(index) is bytes and len(index)==32 and index!=ledger)
        seen.add(index)
    for row in rows:
        key=u.read_private_bytes(folder/("-".join(en.identity(row))+".key"),32)
        require(len(key)==32 and key not in seen)
        if index is not None:
            require(row["credential_id"]==credential_id(index,key))
        seen.add(key)
    require(cert_pin(folder/"client.crt")==plan["intent"]["host_certificate_sha256"])
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(folder/"guest-ca.crt"))
    context.load_cert_chain(folder/"client.crt",folder/"client.key",password=lambda:b"")
    return {"schema":P+"host-material-review-v1","plan_sha256":u.plan_digest(plan),
            "candidate_binding_count":len(rows),"distinct_current_hmac_keys":True,
            "client_key_pair_verified":True,"credential_ids_key_bound":index is not None,
            "historical_key_reuse_verified":False,
            "remote_hmac_pair_verified":False,"runtime_policy_applied":False,**FLAGS}


def guest_ready(plan,kind,vmid,folder,package,root,source,package_sha,signer,signer_sha,*,now):
    row=selected_binding(plan,kind,vmid)
    material=guest_material(plan,kind,vmid,folder,now=now)
    received=d.verify_transferred_guest(root,source["commit"],source["manifest_sha256"],
                                        package,package_sha,signer,signer_sha,kind,vmid)
    manifest=op.load(u.read_private_bytes(package/"deployment-manifest.json",262144))
    require(manifest["plan_sha256"]==u.plan_digest(plan))
    require(op.load(u.read_private_bytes(package/"review/guest.json",4096))==
            op.load(u.read_private_bytes(folder/"guest.json",4096)))
    binding=op.load(u.read_private_bytes(package/"review/host-binding.json",4096))
    require(binding=={k:row[k] for k in ("type","vmid","address","certificate_sha256")})
    service=u.read_private_bytes(package/"review/pve-deepaudit-guest-template.service.example",8192)
    require(("User="+row["user"]+"\\n").encode("ascii") in service)
    from pve_deepaudit import predeploy_integration as bridge
    policy=package/"review/collection.json"
    raw=u.read_private_bytes(policy,16384) if os.path.lexists(policy) else None
    d.validated_collection_bytes(row["collection_policy_sha256"],raw)
    if raw is not None:
        bridge._parse_guest_collection_policy(op.load(raw))
    # Fixed paths only; do not inspect secret contents or mutate services.
    paths=(Path("/opt/pve-deepaudit-guest"),Path("/var/lib/pve-deepaudit-guest/transport"),
           Path("/etc/pve-deepaudit-guest/collection.json"),
           Path("/etc/systemd/system/pve-deepaudit-guest.socket"),
           Path("/etc/systemd/system/pve-deepaudit-guest@.service"))
    layout="ABSENT" if not any(os.path.lexists(p) for p in paths) else "EXISTING_REVIEW_REQUIRED"
    return {**material,"schema":P+"guest-local-preparation-v1","package_sha256":received["manifest_sha256"],
            "local_collection_policy_checked":True,"fixed_layout":layout,
            "effective_privileges_proven":False,"service_installed":False}


def pbs_material(plan,folder,*,now,probe=False):
    profile=selected_pbs(plan)
    require(type(now) is int and plan["issued"]<=now<=plan["expires"])
    from pve_deepaudit import pbs_readonly as pbs
    protected_credential_folder(folder,("profile.json","token","ca.crt"))
    require(op.load(u.read_private_bytes(folder/"profile.json",4096))==profile)
    auth=pbs._token(folder/"token")
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(folder/"ca.crt"))
    result={"schema":P+"pbs-material-review-v1","plan_sha256":u.plan_digest(plan),
            "profile_sha256":u.pbs_digest(profile),"local_token_format_valid":True,
            "local_ca_loaded":True,"tls_endpoint":"NOT_TESTED","token_scope":"NOT_TESTED",
            "version_family":"UNKNOWN","requested_scope_count":len(profile["snapshot_targets"]),
            "scope_gets_ok":0,"scope_gets_failed":0,"all_datastores_visible_proven":False,
            "restore_proven":False,**FLAGS}
    if not probe:
        return result
    origin=pbs._origin(profile["url"])
    try:
        data,_=pbs._get_json(origin,"version",auth,context,5)
        result["tls_endpoint"]="VERIFIED"
    except HTTPError as exc:
        result["tls_endpoint"]="VERIFIED"
        result["token_scope"]="DENIED" if exc.code in (401,403) else "UNKNOWN"
        return result
    except (OSError,ValueError,RuntimeError):
        result["tls_endpoint"]="UNKNOWN"
        return result
    import re
    ver=data.get("version") if isinstance(data,dict) else None
    match=re.fullmatch(r"4\.([0-9]{1,2})(?:\.[0-9]{1,3})?.*",ver) if isinstance(ver,str) and len(ver)<64 else None
    if not match:
        result["token_scope"]="UNKNOWN"
        return result
    result["version_family"]="4."+match.group(1)
    # Only baseline fixed job lists and explicitly requested snapshots.
    paths=list(pbs.PATHS)
    for target in profile["snapshot_targets"]:
        store,sep,ns=target.partition("/")
        paths.append("admin/datastore/"+store+"/snapshots"+("?ns="+quote(ns,safe="") if sep else ""))
    for path in paths:
        try:
            rows,_=pbs._get_json(origin,path,auth,context,5)
            require(isinstance(rows,list) and len(rows)<=2000 and all(isinstance(row,dict) for row in rows))
            if path in pbs.PATHS:
                pbs._projection(rows)
            else:
                require(pbs.project_snapshot_metadata(rows,os.urandom(32),scope=profile["snapshot_targets"][paths.index(path)-len(pbs.PATHS)]) is not None)
            result["scope_gets_ok"]+=1
        except (OSError,ValueError,RuntimeError):
            result["scope_gets_failed"]+=1
    result["token_scope"]="REQUESTED_BASELINE_GETS_OK" if not result["scope_gets_failed"] else "PARTIAL_OR_DENIED"
    # Extended version-gated inventory/namespace privileges are not certified.
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("guest-material","guest-ready","host-material","pbs-material"))
    p.add_argument("--plan",required=True)
    p.add_argument("--material",required=True)
    p.add_argument("--kit",required=True)
    p.add_argument("--commit",required=True)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--type")
    p.add_argument("--vmid")
    p.add_argument("--probe-confirm")
    p.add_argument("--package")
    p.add_argument("--package-manifest-sha256")
    p.add_argument("--release-signers")
    p.add_argument("--signer-sha256")
    p.add_argument("--credential-index")
    a=p.parse_args(argv)
    try:
        os.umask(0o077)
        root=u.path_value(a.kit)
        source=kit.verify(root,a.commit,a.manifest_sha256)
        sys.path.insert(0,str(root/"src"))
        from pve_deepaudit import autonomous_runtime as runtime
        require(Path(runtime.__file__).resolve()==(root/"src/pve_deepaudit/autonomous_runtime.py").resolve())
        plan=u.read_private(a.plan)
        require(plan["profile"]["source"]=={k:source[k] for k in ("commit","tree","manifest_sha256")})
        folder=u.path_value(a.material)
        require(not u.overlap(folder,root))
        now=int(time.time())
        package_args=(a.package,a.package_manifest_sha256,a.release_signers,a.signer_sha256)
        require(a.command=="guest-ready" or not any(x is not None for x in package_args))
        require(a.command=="host-material" or a.credential_index is None)
        if a.command in ("guest-material","guest-ready"):
            require(a.type is not None and a.vmid is not None and a.probe_confirm is None)
            if a.command=="guest-ready":
                require(all(x is not None for x in package_args))
                result=guest_ready(plan,a.type,a.vmid,folder,Path(a.package),root,source,
                       a.package_manifest_sha256,Path(a.release_signers),a.signer_sha256,now=now)
            else:
                result=guest_material(plan,a.type,a.vmid,folder,now=now)
        elif a.command=="host-material":
            require(a.type is None and a.vmid is None and a.probe_confirm is None)
            index=None
            if a.credential_index is not None:
                from native_authority import private_root_file
                require(os.geteuid()==0)
                index_path=u.path_value(a.credential_index)
                require(not u.overlap(index_path,folder) and not u.overlap(index_path,root))
                # Root owner/private index file, separately held from material.
                for pth in index_path.parents:
                    m=pth.lstat()
                    import stat
                    require(stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)
                index=private_root_file(index_path,32)
            result=host_material(plan,folder,now=now,index=index)
        else:
            require(a.type is None and a.vmid is None)
            require(a.probe_confirm is None or a.probe_confirm=="PROBE-PBS:"+u.plan_digest(plan))
            result=pbs_material(plan,folder,now=now,probe=a.probe_confirm is not None)
        print(kit.canonical(result).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","installation_authorized":false,"provisioning_authorized":false,"automatic_deployment_enabled":false}')
        return 2

if __name__=="__main__":
    raise SystemExit(main())
