"""Read-only resolver for separately approved Native policy generations.

No writer, network, credential issuance or automatic rollback. Root-protected
configuration opts in; an invalid or orphaned generation never falls back.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import ssl
import stat

from .safeio import read_regular_bounded

P="pve-deepaudit-universal-"
RUNTIME_CONFIG=Path("/etc/pve-deepaudit/universal-runtime.json")
AUTHORITY_ROOT=Path("/var/lib/pve-deepaudit/universal-policy")
NAMESPACE="pve-deepaudit-universal-activation"
IDENTITY="pve-deepaudit-policy-operator"
MAX_GENERATION=1000000


def require(ok):
    if not ok:
        raise ValueError("Protected universal policy validation failed")


def exact(doc,keys):
    require(type(doc) is dict and set(doc)==set(keys.split()))


def pin(value,n=64):
    require(type(value) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",value) is not None)


def canonical(doc):
    return (json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                       allow_nan=False)+"\n").encode("ascii")


def digest(doc):
    return hashlib.sha256(canonical(doc)).hexdigest()


def unique(pairs):
    result={}
    for k,v in pairs:
        require(k not in result)
        result[k]=v
    return result


def root_dir(path,*,private=True):
    require(os.geteuid()==0 and path.is_absolute())
    for p in (path,*path.parents):
        m=p.lstat()
        require(stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)
    if private:
        require(stat.S_IMODE(path.lstat().st_mode)==0o700)


def root_bytes(path,cap=2000000):
    root_dir(path.parent,private=False)
    meta=path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid==meta.st_gid==0 and
            stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1)
    return read_regular_bounded(path,cap,min_bytes=1,require_private=True,require_single_link=True)


def root_json(path,cap=2000000):
    raw=root_bytes(path,cap)
    value=json.loads(raw.decode("ascii"),object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    require(canonical(value)==raw)
    return value


def index_tag(index):
    require(type(index) is bytes and len(index)==32)
    return hmac.new(index,b"pve-deepaudit-universal-index-v1",hashlib.sha256).hexdigest()


def credential_id(index,key):
    require(type(index) is bytes and len(index)==32 and type(key) is bytes and len(key)==32 and index!=key)
    return hmac.new(index,b"pve-deepaudit-universal-credential-v1\0"+key,hashlib.sha256).hexdigest()


def config_context(folder,config_path):
    root_dir(folder)
    config=root_json(config_path,8192)
    exact(config,"schema installation_id trust_sha256 approval_signer_sha256 index_tag")
    require(config["schema"]==P+"runtime-config-v1")
    for k in ("installation_id","trust_sha256","approval_signer_sha256","index_tag"):pin(config[k])
    trust=root_json(folder/"trust.json",8192)
    exact(trust,"schema enabled installation_id source approval_signer_sha256 control_signer_sha256 release_signer_sha256")
    require(trust["schema"]==P+"authority-trust-v1" and trust["enabled"] is True and
            digest(trust)==config["trust_sha256"] and trust["installation_id"]==config["installation_id"] and
            trust["approval_signer_sha256"]==config["approval_signer_sha256"])
    exact(trust["source"],"commit tree manifest_sha256")
    pin(trust["source"]["commit"],40);pin(trust["source"]["tree"],40);pin(trust["source"]["manifest_sha256"])
    keys=[]
    for name,identity in (("approval",IDENTITY),("control","pve-deepaudit-release"),("release","pve-deepaudit-release")):
        raw=root_bytes(folder/(name+"-allowed-signers"),8192)
        require(hashlib.sha256(raw).hexdigest()==trust[name+"_signer_sha256"])
        parts=raw.decode("ascii").split()
        require(len(parts)==3 and len(raw.splitlines())==1 and parts[0]==identity and parts[1]=="ssh-ed25519")
        keys.append(parts[2])
    require(len(set(keys))==3)
    index=root_bytes(folder/"credential-index.key",32)
    require(index_tag(index)==config["index_tag"])
    return config,trust,index


def verify_signature(folder,doc,sigpath,namespace):
    root_bytes(sigpath,32768)
    from .release_management import _command
    _command(["/usr/bin/ssh-keygen","-Y","verify","-f",str(folder/"approval-allowed-signers"),
              "-I",IDENTITY,"-n",namespace,"-s",str(sigpath)],data=canonical(doc))


def snapshot_check(snap,trust,generation):
    exact(snap,"schema state host_policy pbs_profile")
    state=snap["state"]
    exact(state,"schema installation_id generation active_commit bindings retired_certificates retired_credentials pbs_profile_sha256")
    require(snap["schema"]==P+"authority-snapshot-v1" and state["schema"]==P+"state-v1" and
            state["installation_id"]==trust["installation_id"] and type(state["generation"]) is int and
            state["generation"]==generation and state["active_commit"]==trust["source"]["commit"])
    rows=state["bindings"]
    require(type(rows) is list and len(rows)<=32)
    certs=set();creds=set();ids=set();addresses=set()
    from .predeploy_integration import _identity,_private_endpoint
    for row in rows:
        exact(row,"type vmid incarnation address certificate_sha256 credential_id collector_commit collection_policy_sha256 user")
        ident=_identity(row["type"],row["vmid"])
        _private_endpoint(row["address"])
        for k in ("incarnation","certificate_sha256","credential_id"):pin(row[k])
        require(row["collector_commit"]==state["active_commit"] and ident not in ids and
                row["certificate_sha256"] not in certs and row["credential_id"] not in creds and
                row["address"] not in addresses)
        if row["collection_policy_sha256"] is not None:pin(row["collection_policy_sha256"])
        require(type(row["user"]) is str and re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}",row["user"]) and row["user"]!="root")
        ids.add(ident);certs.add(row["certificate_sha256"]);creds.add(row["credential_id"]);addresses.add(row["address"])
    for field,active in (("retired_certificates",certs),("retired_credentials",creds)):
        values=state[field]
        require(type(values) is list and len(values)<=4096)
        for val in values:pin(val)
        require(len(set(values))==len(values) and not set(values)&active)
    require(snap["host_policy"]=={"schema":"pve-deepaudit-host-tls-v1","guests":[
        {k:row[k] for k in ("type","vmid","address","certificate_sha256")} for row in rows]})
    pbs=snap["pbs_profile"]
    if pbs is None:require(state["pbs_profile_sha256"] is None)
    else:
        from .autonomous_runtime import parse_native_pbs_profile
        parse_native_pbs_profile(pbs)
        require(digest(pbs)==state["pbs_profile_sha256"])
    return snap


def desired(folder,trust,generation):
    return _desired(folder,trust,generation,completion_pending=False)


def _desired(folder,trust,generation,*,completion_pending):
    """Read-only proof; recovery alone may inspect the missing-marker case."""
    require(type(generation) is int and 1<=generation<=MAX_GENERATION)
    stem="generation-"+str(generation)
    stage=folder/(stem+".staged")
    root_dir(stage)
    require(set(os.listdir(stage))=={"plan.json","evidence.json","prior.json","candidate.json","approval.json","approval.sig"})
    approval=root_json(stage/"approval.json",8192)
    exact(approval,"schema operation installation_id generation source plan_sha256 prior_snapshot_sha256 candidate_snapshot_sha256 evidence_sha256 trust_sha256 signer_sha256 issued expires")
    require(approval["schema"]==P+"signed-policy-approval-v1" and approval["operation"]=="COMMIT_DESIRED_POLICY" and
            approval["generation"]==generation and approval["installation_id"]==trust["installation_id"] and
            approval["source"]==trust["source"] and approval["trust_sha256"]==digest(trust) and
            approval["signer_sha256"]==trust["approval_signer_sha256"])
    for suffix in (".reserved.json",".started.json"):
        require(root_json(folder/(stem+suffix),8192)==approval)
    marker=folder/(stem+".committed.json")
    if completion_pending:
        require(not os.path.lexists(marker))
    else:
        require(root_json(marker,8192)==approval)
    verify_signature(folder,approval,stage/"approval.sig","pve-deepaudit-universal-policy")
    plan=root_json(stage/"plan.json")
    evidence=root_json(stage/"evidence.json")
    prior=root_json(stage/"prior.json")
    snap=snapshot_check(root_json(stage/"candidate.json"),trust,generation)
    require(digest(plan)==approval["plan_sha256"] and digest(evidence)==approval["evidence_sha256"] and
            digest(prior)==approval["prior_snapshot_sha256"] and digest(snap)==approval["candidate_snapshot_sha256"] and
            plan["candidate_state"]==snap["state"] and plan["prior"]==prior["state"] and
            plan["profile"]["source"]==trust["source"])
    host_pin=plan["intent"]["host_certificate_sha256"]
    pin(host_pin)
    return snap,prior,plan,evidence,approval


def material(folder,generation,snap,host_pin,index):
    base=folder/("material-generation-"+str(generation))
    root_dir(base)
    state=snap["state"]
    names=set(os.listdir(base))
    require(names<={"guest-transport","pbs-readonly"} and
            (("pbs-readonly" in names)==(snap["pbs_profile"] is not None)) and
            (not state["bindings"] or "guest-transport" in names))
    files=[]
    def read(path,cap):
        raw=root_bytes(path,cap)
        rel=path.relative_to(base).as_posix()
        tag=hmac.new(index,b"pve-deepaudit-policy-material-v1\0"+rel.encode("ascii")+b"\0"+raw,
                     hashlib.sha256).hexdigest()
        files.append({"path":rel,"tag":tag})
        return raw
    host=None;pbs=None;ledger_tag=None
    if "guest-transport" in names:
        host=base/"guest-transport"
        root_dir(host)
        expected={"host.json","ledger.key","guest-ca.crt","client.crt","client.key"}|{
            row["type"]+"-"+row["vmid"]+".key" for row in state["bindings"]}
        require(set(os.listdir(host))==expected)
        require(read(host/"host.json",32768)==canonical(snap["host_policy"]))
        ledger=read(host/"ledger.key",32)
        require(len(ledger)==32 and ledger!=index)
        ledger_tag=hmac.new(index,b"pve-deepaudit-policy-ledger-v1\0"+ledger,hashlib.sha256).hexdigest()
        seen={index,ledger}
        for row in state["bindings"]:
            key=read(host/(row["type"]+"-"+row["vmid"]+".key"),32)
            require(len(key)==32 and key not in seen and credential_id(index,key)==row["credential_id"])
            seen.add(key)
        for name in ("guest-ca.crt","client.crt","client.key"):
            raw=read(host/name,131072)
            if name=="client.crt":
                text=raw.decode("ascii")
                require(text.count("-----BEGIN CERTIFICATE-----")==1 and
                        hashlib.sha256(ssl.PEM_cert_to_DER_cert(text)).hexdigest()==host_pin)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=str(host/"guest-ca.crt"))
        context.load_cert_chain(host/"client.crt",host/"client.key",password=lambda:b"")
    if "pbs-readonly" in names:
        pbs=base/"pbs-readonly"
        root_dir(pbs)
        require(set(os.listdir(pbs))=={"profile.json","token","ca.crt"})
        require(read(pbs/"profile.json",4096)==canonical(snap["pbs_profile"]))
        read(pbs/"token",1024);read(pbs/"ca.crt",128000)
        from .pbs_readonly import _token
        _token(pbs/"token")
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=str(pbs/"ca.crt"))
    return {"sha256":digest({"index_tag":index_tag(index),"files":sorted(files,key=lambda x:x["path"])}),
            "host":host,"pbs":pbs,"ledger_tag":ledger_tag}


def validate_activation(doc,config,trust):
    exact(doc,"schema operation installation_id generation source config_sha256 desired_snapshot_sha256 desired_approval_sha256 material_sha256 prior_runtime_sha256 issued expires")
    require(doc["schema"]==P+"runtime-activation-v1" and doc["operation"]=="ACTIVATE_RUNTIME_POLICY" and
            doc["installation_id"]==trust["installation_id"] and doc["source"]==trust["source"] and
            doc["config_sha256"]==digest(config) and type(doc["generation"]) is int and
            1<=doc["generation"]<=MAX_GENERATION and type(doc["issued"]) is int and type(doc["expires"]) is int and
            doc["issued"]<doc["expires"]<=doc["issued"]+900)
    for k in ("desired_snapshot_sha256","desired_approval_sha256","material_sha256"):pin(doc[k])
    if doc["prior_runtime_sha256"] is not None:pin(doc["prior_runtime_sha256"])


def active(folder,config_path):
    return _active(folder,config_path,completion_pending=False)


def _active(folder,config_path,*,completion_pending):
    config,trust,index=config_context(folder,config_path)
    doc=root_json(folder/"runtime-active.json",8192)
    validate_activation(doc,config,trust)
    generation=doc["generation"]
    stem="activation-"+str(generation)
    stage=folder/(stem+".staged")
    root_dir(stage)
    require(set(os.listdir(stage))=={"approval.json","approval.sig","prior-runtime.json"})
    require(root_json(stage/"approval.json",8192)==doc)
    for suffix in (".reserved.json",".started.json"):
        require(root_json(folder/(stem+suffix),8192)==doc)
    marker=folder/(stem+".committed.json")
    if completion_pending:
        require(not os.path.lexists(marker))
    else:
        require(root_json(marker,8192)==doc)
    verify_signature(folder,doc,stage/"approval.sig",NAMESPACE)
    previous=root_json(stage/"prior-runtime.json",8192)
    require((None if previous is None else digest(previous))==doc["prior_runtime_sha256"])
    if generation==1:
        require(previous is None)
    else:
        validate_activation(previous,config,trust)
        require(previous["generation"]==generation-1 and
                root_json(folder/("activation-"+str(generation-1)+".committed.json"),8192)==previous)
    # Prevent accidental restoration of an earlier pointer after a later commit.
    require(not os.path.lexists(folder/("activation-"+str(generation+1)+".committed.json")))
    snap,prior,plan,evidence,approval=desired(folder,trust,generation)
    require(digest(snap)==doc["desired_snapshot_sha256"] and digest(approval)==doc["desired_approval_sha256"])
    checked=material(folder,generation,snap,plan["intent"]["host_certificate_sha256"],index)
    require(checked["sha256"]==doc["material_sha256"])
    return doc,snap,checked


def resolve_roots(legacy_host,legacy_pbs):
    if not os.path.lexists(RUNTIME_CONFIG):
        require(not os.path.lexists(AUTHORITY_ROOT/"runtime-active.json"))
        return legacy_host,legacy_pbs
    try:
        doc,_,checked=active(AUTHORITY_ROOT,RUNTIME_CONFIG)
        # The actual independently approved installed control must match.
        # Nonproduction tests may explicitly patch the fixed module constants.
        if AUTHORITY_ROOT==Path("/var/lib/pve-deepaudit/universal-policy"):
            from .release_management import _control_anchor
            _,approved=_control_anchor()
            require(doc["source"]["commit"]==approved)
        return checked["host"],checked["pbs"]
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError) as exc:
        raise ValueError("Universal runtime policy blocked; legacy fallback denied") from None
