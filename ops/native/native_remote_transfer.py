#!/usr/bin/env python3
"""Pinned Native Kit retrieval and separately approved private v3 audit retrieval.

Legacy review/pull remains nonroot SFTP only. Deep actions use the existing
explicit personal root operator and exact Control/receipt pins; no install,
key discovery, arbitrary remote command or automatic audit retry.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import selectors
import shlex
import shutil
import time
import signal
import stat
import subprocess
import sys
import zipfile
sys.path.insert(0,str(Path(__file__).absolute().parent))
import native_transfer as local
import native_kit as kit
require=local.require
MAX_ARCHIVE=40_000_000


def host_key(raw,fingerprint):
    require(type(raw) is bytes and len(raw)<=4096 and len(raw.splitlines())==1)
    parts=raw.decode("ascii").split()
    require(len(parts)>=2 and parts[0]=="ssh-ed25519")
    blob=base64.b64decode(parts[1],validate=True)
    require(blob[:19]==b"\0\0\0\x0bssh-ed25519\0\0\0 " and len(blob)==51 and
            base64.b64encode(blob).decode()==parts[1])
    actual="SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    require(actual==fingerprint)
    return (" ".join(parts[:2])).encode("ascii")


def remote_path(value):
    require(type(value) is str and len(value)<=240 and
            re.fullmatch(r"(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,100})+",value))
    return value


def target_parts(value,*,allow_root=False):
    require(type(value) is str and len(value)<=253 and
            re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}@[A-Za-z0-9][A-Za-z0-9.-]{0,187}",value))
    user,host=value.split("@")
    require((allow_root or user!="root") and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",x)
                                 for x in host.split(".")))
    return user,host


def private_path(path,*,directory=False):
    require(path.is_absolute() and ".." not in path.parts and
            re.fullmatch(r"/[A-Za-z0-9_./-]+",str(path)) and
            not path.is_relative_to(Path("/mnt")))
    for parent in (path.parents if not directory else (path,*path.parents)):
        m=parent.lstat()
        require(stat.S_ISDIR(m.st_mode) and m.st_uid in (0,os.geteuid()) and not m.st_mode&0o022)
    m=path.lstat()
    require(m.st_uid==os.geteuid() and stat.S_IMODE(m.st_mode)==(0o700 if directory else 0o600))
    require(stat.S_ISDIR(m.st_mode) if directory else stat.S_ISREG(m.st_mode) and m.st_nlink==1)


def request(args):
    require(os.geteuid()!=0 and not Path("/etc/pve").exists() and "SSH_ORIGINAL_COMMAND" not in os.environ)
    target_parts(args.target)
    require(type(args.port) is int and 1<=args.port<=65535)
    remote_path(args.remote)
    for value,pattern in ((args.commit,kit.SHA40),(args.tree,kit.SHA40),
                          (args.manifest_sha256,kit.SHA64),(args.archive_sha256,kit.SHA64)):
        require(pattern.fullmatch(value))
    output=Path(args.output)
    require(output.is_absolute() and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",output.name))
    private_path(output.parent,directory=True)
    stage=output.with_name(output.name+".transfer")
    require(not os.path.lexists(output) and not os.path.lexists(stage))
    identity=Path(args.identity)
    pub=Path(args.host_key)
    private_path(identity);private_path(pub)
    require(identity!=pub and not os.path.lexists(Path(str(identity)+"-cert.pub")))
    raw=host_key(kit.read_file(pub,4096),args.host_fingerprint)
    document={"schema":"pve-deepaudit-keyless-sftp-request-v1","target":args.target,"port":args.port,
              "remote":args.remote,"output":str(output),"identity":str(identity),
              "host_fingerprint":args.host_fingerprint,"host_key_sha256":kit.sha(raw),
              "commit":args.commit,"tree":args.tree,"manifest_sha256":args.manifest_sha256,
              "archive_sha256":args.archive_sha256}
    return document,raw,stage


def write(path,data):
    with path.open("xb") as f:
        os.fchmod(f.fileno(),0o600)
        f.write(data);f.flush();os.fsync(f.fileno())


def sync(folder):
    fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def _pinned_options(stage):
    return [
        "StrictHostKeyChecking=yes","UserKnownHostsFile="+str(stage/"known_hosts"),
        "GlobalKnownHostsFile=/dev/null","HostKeyAlgorithms=ssh-ed25519",
        "VerifyHostKeyDNS=no","UpdateHostKeys=no","CanonicalizeHostname=no","CheckHostIP=no",
        "ProxyCommand=none","ProxyJump=none","ControlMaster=no","ControlPath=none","ControlPersist=no",
        "ForwardAgent=no","ForwardX11=no","ClearAllForwardings=yes","PermitLocalCommand=no",
        "RequestTTY=no","BatchMode=yes","NumberOfPasswordPrompts=0","PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no","PreferredAuthentications=publickey",
        "IdentityAgent=none","IdentitiesOnly=yes","ConnectionAttempts=1","ConnectTimeout=10",
        "ServerAliveInterval=10","ServerAliveCountMax=1","LogLevel=ERROR"]


def sftp_download(doc,stage):
    target_parts(doc["target"])
    options=_pinned_options(stage)
    args=["/usr/bin/sftp","-S","/usr/bin/ssh","-F","/dev/null","-q","-b","-",
          "-P",str(doc["port"]),"-i",doc["identity"]]
    for option in options:args.extend(["-o",option])
    args.extend(["--",doc["target"]])
    batch=("get "+remote_path(doc["remote"])+" received.zip\n").encode("ascii")
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_ARCHIVE,MAX_ARCHIVE))
    with subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                          cwd=stage,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"},
                          start_new_session=True,preexec_fn=limit) as child:
        try:
            child.communicate(batch,timeout=90)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid,signal.SIGKILL)
            child.communicate()
            raise ValueError("SFTP time limit")
        require(child.returncode==0)


def extract(archive,output,doc):
    require(kit.sha(archive)==doc["archive_sha256"] and len(archive)<=MAX_ARCHIVE)
    import io
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        entries=z.infolist()
        require(0<len(entries)<=kit.MAX_FILES*2)
        files={};dirs=set();seen=set();total=0
        for info in entries:
            name=info.filename
            require(info.orig_filename==name and name not in seen and not info.flag_bits&1 and
                    name.startswith("native-kit/") and "\\" not in name and "\0" not in name)
            seen.add(name)
            rel=name[len("native-kit/"):]
            mode=(info.external_attr>>16)&0o170000
            if info.is_dir():
                require(mode in (0,stat.S_IFDIR) and info.file_size==0)
                dirs.add(rel.rstrip("/"))
                continue
            require(mode in (0,stat.S_IFREG) and
                    (rel==kit.MANIFEST or kit.allowed_path(rel)) and
                    0<=info.file_size<=kit.MAX_FILE and total+info.file_size<=kit.MAX_TOTAL+kit.MAX_FILE)
            total+=info.file_size
            files[rel]=info
        require(kit.MANIFEST in files and len({n.casefold() for n in files})==len(files))
        raw=z.read(files[kit.MANIFEST])
        require(kit.sha(raw)==doc["manifest_sha256"])
        manifest=json.loads(raw,object_pairs_hook=kit.unique)
        require(kit.canonical(manifest)==raw and manifest["commit"]==doc["commit"] and
                manifest["tree"]==doc["tree"] and type(manifest["files"]) is list)
        rows=manifest["files"]
        require(len(rows)<=kit.MAX_FILES and len({r["path"] for r in rows})==len(rows))
        require(set(files)=={kit.MANIFEST}|{r["path"] for r in rows})
        expected_dirs={""}|{p.as_posix() for n in files for p in Path(n).parents if p!=Path(".")}
        require(dirs<=expected_dirs)
        payload={kit.MANIFEST:raw}
        for row in rows:
            name=row["path"];data=z.read(files[name])
            require(len(data)==row["size"] and kit.sha(data)==row["sha256"] and kit.blob_id(data)==row["blob"])
            payload[name]=data
        output.mkdir(mode=0o700)
        for name,data in sorted(payload.items()):
            dest=output/name
            dest.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            write(dest,data)
        return kit.verify(output,doc["commit"],doc["manifest_sha256"])


def pull(args):
    doc,key,stage=request(args)
    digest=kit.sha(kit.canonical(doc))
    require(args.confirm=="PULL:"+digest)
    stage.mkdir(mode=0o700)
    sync(stage.parent)
    write(stage/"request.json",kit.canonical(doc))
    _,host=target_parts(doc["target"])
    label=host if doc["port"]==22 else "["+host+"]:"+str(doc["port"])
    write(stage/"known_hosts",label.encode("ascii")+b" "+key+b"\n")
    sync(stage)
    try:
        sftp_download(doc,stage)
        archive=kit.read_file(stage/"received.zip",MAX_ARCHIVE)
        require(kit.sha(archive)==doc["archive_sha256"])
        extract(archive,stage/"native-kit",doc)
        result=local.transfer(stage/"native-kit",Path(doc["output"]),doc["commit"],doc["manifest_sha256"],doc["tree"])
        result.update(status="PINNED_SFTP_TRANSFER_VERIFIED_REVIEW_ONLY",remote_transport_verified=True,
                      request_sha256=digest,installation_authorized=False,automatic_deployment_enabled=False)
        write(stage/"result.json",kit.canonical(result));sync(stage)
        return result
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError,zipfile.BadZipFile):
        # Reservation, partial transfer and failure evidence retained. No retry.
        write(stage/"result.json",kit.canonical({"status":"TRANSFER_FAILED_CONSUMED_NO_RETRY",
                                                "request_sha256":digest,"installation_authorized":False}))
        sync(stage)
        raise ValueError("Pinned transfer blocked") from None


# R07 separate audit archive transport. Existing review/pull Kit commands are
# unchanged. This path uses the already approved local operator root SSH
# identity, not a new account, new credential or review-only installation.
DEEP_SCHEMA="pve-deepaudit-native-deep-archive-v1"
DEEP_CAP=6*1024**3+64*1024**2
DEEP_MANIFEST_CAP=32*1024**2
DEEP_FILE_CAP=100_000
DEEP_ROOT="/var/lib/pve-deepaudit/audits/"
CONTROL_ENTRY="/opt/pve-deepaudit-control/entrypoint.py"
RECEIPT_KEYS={"schema","profile","session","admission_sha256","plan_sha256","commit",
              "manifest_sha256","registry_sha256","actual_options","actual_options_verified","actual_pve",
              "observation_scope","full_inventory_verified","audit_status","exit_code","report_sha256","integrity_verified","replay"}


def _deep_clock():
    require(hasattr(time,"CLOCK_BOOTTIME"))
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _exact_receipt(value,*,commit=None,plan=None):
    require(type(value) is dict and set(value)==RECEIPT_KEYS and value["schema"]=="pve-deepaudit-native-deep-receipt-v1"
            and value["profile"]=="personal-local-v3" and re.fullmatch(r"run-[0-9a-f]{32}",value["session"])
            and kit.SHA40.fullmatch(value["commit"]) and (commit is None or commit==value["commit"])
            and (plan is None or plan==value["plan_sha256"])
            and all(type(value[k]) is str and kit.SHA64.fullmatch(value[k]) for k in
                    ("admission_sha256","plan_sha256","manifest_sha256","registry_sha256","report_sha256"))
            and type(value["exit_code"]) is int and value["exit_code"] in (0,1,3)
            and value["audit_status"]=={0:"BOUNDED_SUCCESS",1:"PARTIAL",3:"REQUIRED_COLLECTION_FAILED"}[value["exit_code"]]
            and value["actual_options"]=={"usb_smart":True,"mounted_backup_metadata":True,"safe_export":False}
            and value["actual_options_verified"] is True and value["integrity_verified"] is True
            and type(value["actual_pve"]) is bool and (value["exit_code"]==3 or value["actual_pve"])
            and value["full_inventory_verified"] is False and value["observation_scope"]=="recorded-native-discovery-not-live-replay"
            and value["replay"]=={"state":"REPLAY_VERIFIED","integrity_verified":True,
                 "result_sha256":kit.sha(kit.canonical({k:v for k,v in value.items() if k!="replay"}))})
    return value


def _exact_descriptor(value,receipt):
    require(type(value) is dict and set(value)=={"schema","session","commit","admission_sha256","receipt_sha256",
        "manifest_sha256","archive_sha256","archive_bytes","archive_name","audit_exit_code","private_only","audit_reexecuted"}
        and value["schema"]==DEEP_SCHEMA and all(value[k]==receipt[k] for k in ("session","commit","admission_sha256"))
        and value["receipt_sha256"]==kit.sha(kit.canonical(receipt)) and value["audit_exit_code"]==receipt["exit_code"]
        and value["archive_name"]==receipt["session"]+"-native-audit.zip"
        and value["private_only"] is True and value["audit_reexecuted"] is False
        and all(type(value[k]) is str and kit.SHA64.fullmatch(value[k]) for k in ("manifest_sha256","archive_sha256"))
        and type(value["archive_bytes"]) is int and 0<value["archive_bytes"]<=DEEP_CAP)
    return value


def _deep_stamp(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def _deep_file(path,cap,end):
    private_path(path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC),"rb") as src:
        before=os.fstat(src.fileno()); h=hashlib.sha256(); size=0
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.geteuid() and stat.S_IMODE(before.st_mode)==0o600)
        require(before.st_size<=cap)
        while True:
            require(_deep_clock()<end)
            block=src.read(65536)
            if not block:break
            size+=len(block);require(size<=cap);h.update(block)
        after=os.fstat(src.fileno())
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) and size==before.st_size
                and _deep_stamp(path.lstat())==_deep_stamp(after))
    return size,h.hexdigest()


def verify_deep_archive(path,descriptor,receipt,end):
    """Streaming CRC + SHA + exact manifest/receipt verification; no extraction."""
    _exact_descriptor(descriptor,_exact_receipt(receipt))
    require(_deep_file(path,DEEP_CAP,end)==(descriptor["archive_bytes"],descriptor["archive_sha256"]))
    before=path.lstat()
    with zipfile.ZipFile(path) as archive:
        infos=archive.infolist(); names=[i.filename for i in infos]
        require(2<len(infos)<=DEEP_FILE_CAP+2 and len({n.casefold() for n in names})==len(names))
        by_name=dict(zip(names,infos)); total=0
        for info in infos:
            name=info.filename
            require(info.orig_filename==name and not info.flag_bits&1 and not info.is_dir()
                    and info.compress_type==zipfile.ZIP_STORED and info.compress_size==info.file_size
                    and (info.external_attr>>16)&0o170000 in (0,stat.S_IFREG)
                    and (name in ("manifest.json","receipt.json") or re.fullmatch(r"session/[A-Za-z0-9][A-Za-z0-9_.-]{0,159}",name))
                    and not name.endswith((".",".pending")))
            total+=info.file_size;require(total<=DEEP_CAP)
        require(by_name["manifest.json"].file_size<=DEEP_MANIFEST_CAP and by_name["receipt.json"].file_size<=8192)
        raw=archive.read("manifest.json"); require(kit.sha(raw)==descriptor["manifest_sha256"])
        manifest=json.loads(raw,object_pairs_hook=kit.unique)
        require(type(manifest) is dict and kit.canonical(manifest)==raw and set(manifest)=={"schema","session","commit","admission_sha256","receipt_sha256","files"}
                and all(manifest[k]==descriptor[k] for k in ("schema","session","commit","admission_sha256","receipt_sha256"))
                and archive.read("receipt.json")==kit.canonical(receipt))
        rows=manifest["files"]
        require(type(rows) is list and 0<len(rows)<=DEEP_FILE_CAP and len({r["path"] for r in rows})==len(rows)
                and set(by_name)=={"manifest.json","receipt.json"}|{r["path"] for r in rows})
        for row in rows:
            require(type(row) is dict and set(row)=={"path","bytes","sha256"} and row["path"].startswith("session/")
                    and type(row["bytes"]) is int and row["bytes"]==by_name[row["path"]].file_size and kit.SHA64.fullmatch(row["sha256"]))
            h=hashlib.sha256(); size=0
            with archive.open(row["path"]) as src:
                while True:
                    require(_deep_clock()<end)
                    block=src.read(65536)
                    if not block:break
                    size+=len(block);require(size<=row["bytes"]);h.update(block)
            # Reading to EOF checks the ZIP CRC as well as the sealed hash.
            require(size==row["bytes"] and h.hexdigest()==row["sha256"])
    require(_deep_stamp(path.lstat())==_deep_stamp(before) and _deep_clock()<end)
    return True


def _stop_owned(child):
    if child.poll() is None:
        try:os.killpg(child.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:child.wait(timeout=5)
        except subprocess.TimeoutExpired:pass


def _deep_ssh(doc,stage,vector,end):
    # Only fixed vectors assembled by deep_audit/deep_export. Never forward
    # arbitrary caller commands, agent credentials or SSH configuration.
    args=["/usr/bin/ssh","-F","/dev/null","-p",str(doc["port"]),"-i",doc["identity"]]
    for option in _pinned_options(stage):args.extend(["-o",option])
    args.extend(["--",doc["target"],shlex.join(vector)])
    child=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                           cwd=stage,start_new_session=True,env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"})
    try:
        data=bytearray()
        with selectors.DefaultSelector() as poll:
            poll.register(child.stdout,selectors.EVENT_READ)
            while True:
                remaining=end-_deep_clock();require(remaining>0)
                if not poll.select(min(remaining,.25)):continue
                part=os.read(child.stdout.fileno(),8193-len(data))
                if not part:break
                data.extend(part);require(len(data)<=8192)
        remaining=end-_deep_clock();require(remaining>0)
        code=child.wait(timeout=remaining)
        require(_deep_clock()<end)
        return code,bytes(data)
    finally:
        _stop_owned(child);child.stdout.close()


def _deep_sftp(doc,stage,name,local_name,cap,end,*,exact=None):
    """One SFTP fetch. Idle means no additional bytes, not heartbeat."""
    remote=remote_path(DEEP_ROOT+name)
    require(local_name in ("received.zip","received-descriptor.json") and type(cap) is int and 0<cap<=DEEP_CAP)
    require(shutil.disk_usage(stage).free>=cap+64*1024**2)
    args=["/usr/bin/sftp","-S","/usr/bin/ssh","-F","/dev/null","-q","-b","-","-P",str(doc["port"]),"-i",doc["identity"]]
    for option in _pinned_options(stage):args.extend(["-o",option])
    args.extend(["--",doc["target"]])
    path=stage/local_name
    require(not os.path.lexists(path))
    def limit():resource.setrlimit(resource.RLIMIT_FSIZE,(cap,cap))
    child=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           cwd=stage,start_new_session=True,preexec_fn=limit,
                           env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"})
    try:
        child.stdin.write(("get "+remote+" "+local_name+"\n").encode("ascii"));child.stdin.close()
        progress=_deep_clock();last=0
        while True:
            now=_deep_clock();require(now<end and now-progress<120)
            # Sample bytes after observing termination, not the other way
            # around: the final write can race the prior stat and poll.
            finished=child.poll() is not None
            if os.path.lexists(path):
                info=path.lstat();require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid()
                                         and not info.st_mode&0o077 and last<=info.st_size<=cap)
                if info.st_size>last:last=info.st_size;progress=now
            if finished:break
            time.sleep(min(.25,max(0,end-now)))
        require(child.returncode==0 and 0<last<=cap and (exact is None or last==exact) and _deep_clock()<end)
    finally:_stop_owned(child)
    return path


def deep_download(doc,stage,descriptor,end):
    return _deep_sftp(doc,stage,descriptor["archive_name"],"received.zip",descriptor["archive_bytes"],end,exact=descriptor["archive_bytes"])


def _deep_stage(args):
    require(os.geteuid()!=0 and not Path("/etc/pve").exists() and "SSH_ORIGINAL_COMMAND" not in os.environ)
    # The existing personal operator route is explicit. No new root access
    # is created by this client; legacy Kit pull still requires nonroot.
    user,host=target_parts(args.target,allow_root=True);require(user=="root")
    require(type(args.port) is int and 1<=args.port<=65535)
    stage=Path(args.output);require(stage.is_absolute() and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}",stage.name))
    private_path(stage.parent,directory=True)
    identity,pub=Path(args.identity),Path(args.host_key)
    private_path(identity);private_path(pub)
    require(identity!=pub and not os.path.lexists(Path(str(identity)+"-cert.pub")))
    key=host_key(kit.read_file(pub,4096),args.host_fingerprint)
    stage.mkdir(mode=0o700);sync(stage.parent)
    label=host if args.port==22 else "["+host+"]:"+str(args.port)
    write(stage/"known_hosts",label.encode("ascii")+b" "+key+b"\n");sync(stage)
    return {"target":args.target,"port":args.port,"identity":str(identity)},stage


def _deep_export(doc,stage,receipt,end):
    digest=kit.sha(kit.canonical(receipt))
    vector=["/usr/bin/python3","-I","-B",CONTROL_ENTRY,"native-deep-export","--expected-commit",receipt["commit"],
            "--session",receipt["session"],"--admission-sha256",receipt["admission_sha256"],"--receipt-sha256",digest,
            "--confirm","EXPORT:"+receipt["commit"]+":"+receipt["session"]+":"+digest]
    code,output=_deep_ssh(doc,stage,vector,end)
    require(code==0)
    return _exact_descriptor(json.loads(output,object_pairs_hook=kit.unique),receipt)


def copy_windows_downloads(path, descriptor, end):
    """WSL only: use Windows' redirected Known Folder, not a guessed C: path.

    Keep the verified Linux spool even if Windows publication fails. The new
    Windows directory has a protected owner/SYSTEM DACL; no overwrite.
    """
    require(_deep_file(path,DEEP_CAP,end)==(descriptor["archive_bytes"],descriptor["archive_sha256"]))
    require("microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower())
    wslpath="/usr/bin/wslpath"
    ps="/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    require(Path(wslpath).is_file() and Path(ps).is_file())
    src=subprocess.run([wslpath,"-w",str(path)],check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                       timeout=min(10,end-_deep_clock())).stdout.decode("utf-8","strict").strip()
    require(src and len(src)<=2048 and not any(c in src for c in "\r\n\x00"))
    request=base64.b64encode(kit.canonical({"source":src,"name":descriptor["archive_name"],
              "bytes":descriptor["archive_bytes"],"sha256":descriptor["archive_sha256"]})).decode("ascii")
    # Fixed program; the path and pins are data, not interpolated commands.
    script=r'''$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';
$d=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('REQUEST'))|ConvertFrom-Json;
$ns=(New-Object -ComObject Shell.Application).NameSpace('shell:Downloads');
if ($null -eq $ns) {throw 'Known folder unavailable'};
$root=Get-Item -LiteralPath $ns.Self.Path -Force;
if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Unsafe Downloads'};
$dir=Join-Path $root.FullName ('PVE-DeepAudit-'+$d.name.Replace('-native-audit.zip',''));
if (Test-Path -LiteralPath $dir) {throw 'Destination exists'};
$user=[Security.Principal.WindowsIdentity]::GetCurrent().User;
$system=New-Object Security.Principal.SecurityIdentifier('S-1-5-18');
$acl=New-Object Security.AccessControl.DirectorySecurity;
$acl.SetAccessRuleProtection($true,$false); $acl.SetOwner($user);
foreach($sid in @($user,$system)) {$rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); $acl.AddAccessRule($rule)};
[IO.Directory]::CreateDirectory($dir,$acl)|Out-Null;
$di=Get-Item -LiteralPath $dir -Force;
$actual=Get-Acl -LiteralPath $dir;
if (($di.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$actual.AreAccessRulesProtected -or $actual.Access.Count -ne 2) {throw 'Unsafe private destination'};
foreach($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {if ($rule.IdentityReference -ne $user -and $rule.IdentityReference -ne $system) {throw 'Unexpected ACL'}};
$out=Join-Path $dir $d.name;
$reader=[IO.File]::Open($d.source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);
try {$writer=[IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);try {$reader.CopyTo($writer);$writer.Flush($true)}finally {$writer.Dispose()}}finally {$reader.Dispose()};
if ((Get-Item -LiteralPath $out).Length -ne [Int64]$d.bytes -or (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() -ne $d.sha256) {throw 'Copy integrity failed'};
[Console]::WriteLine('VERIFIED');'''.replace("REQUEST",request)
    encoded=base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result=subprocess.run([ps,"-NoProfile","-NonInteractive","-EncodedCommand",encoded],check=True,
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=max(.001,end-_deep_clock()))
    require(result.stdout.strip()==b"VERIFIED" and _deep_clock()<end)
    return True


def deep_run(args):
    doc,stage=_deep_stage(args)
    receipt=None
    try:
        if args.command=="deep-audit":
            require(kit.SHA40.fullmatch(args.commit) and kit.SHA64.fullmatch(args.plan_sha256)
                    and args.confirm=="DEEP:"+args.commit+":"+args.plan_sha256)
            vector=["/usr/bin/python3","-I","-B",CONTROL_ENTRY,"native-deep-exec","--expected-commit",args.commit,
                    "--plan",remote_path(args.plan),"--signature",remote_path(args.signature),
                    "--plan-sha256",args.plan_sha256,"--confirm",args.confirm]
            code,output=_deep_ssh(doc,stage,vector,_deep_clock()+86400)
            value=json.loads(output,object_pairs_hook=kit.unique)
            require(type(value) is dict and value.get("exit_code")==code)
            if code in (2,4,130):
                require(value=={"profile":"personal-local-v3","exit_code":code,"integrity_verified":False})
                write(stage/"result.json",kit.canonical(value));sync(stage);return value,code
            receipt=_exact_receipt(value,commit=args.commit,plan=args.plan_sha256)
        else:
            # Explicit exact receipt, not newest-run discovery. For update
            # operator output, retain only its already verified native receipt.
            path=Path(args.receipt);private_path(path)
            value=json.loads(kit.read_file(path,16384),object_pairs_hook=kit.unique)
            if type(value) is dict and set(value)==RECEIPT_KEYS|{"automatic_deployment_enabled","update"}:
                require(value["automatic_deployment_enabled"] is False and value["update"].get("attempt_consumed") is True)
                value={k:value[k] for k in RECEIPT_KEYS}
            receipt=_exact_receipt(value)
        write(stage/"receipt.json",kit.canonical(receipt));sync(stage)
        # Separate retrieval budget, including export/validation. A failed
        # transfer never launches another audit. Deep-fetch runs no SSH exec.
        end=_deep_clock()+3600
        if args.command in ("deep-fetch","fetch-only"):
            if args.descriptor is not None:
                path=Path(args.descriptor)
            else:
                # Recover a lost export reply from the exact named descriptor,
                # never execute the audit or regenerate a ZIP in fetch-only.
                path=_deep_sftp(doc,stage,receipt["session"]+"-native-archive.json","received-descriptor.json",8192,end)
            private_path(path)
            descriptor=_exact_descriptor(json.loads(kit.read_file(path,8192),object_pairs_hook=kit.unique),receipt)
        else:descriptor=_deep_export(doc,stage,receipt,end)
        write(stage/"descriptor.json",kit.canonical(descriptor));sync(stage)
        path=deep_download(doc,stage,descriptor,end)
        verify_deep_archive(path,descriptor,receipt,end)
        final=stage/descriptor["archive_name"]
        # Atomic no-overwrite publication on this private local filesystem.
        os.link(path,final,follow_symlinks=False);path.unlink();sync(stage)
        result={"status":"VERIFIED_PRIVATE_AUDIT_DOWNLOAD","session":receipt["session"],"audit_exit_code":receipt["exit_code"],
                "archive_sha256":descriptor["archive_sha256"],"archive_bytes":descriptor["archive_bytes"],
                "automatic_audit_retry":False,"server_original_retained":True}
        if getattr(args,"windows_downloads",False):
            result["windows_downloads_verified"]=copy_windows_downloads(final,descriptor,end)
        write(stage/"result.json",kit.canonical(result));sync(stage)
        return result,receipt["exit_code"]
    except KeyboardInterrupt:
        # Never rerun the audit if remote completion is uncertain.
        result={"status":"INTERRUPTED_NO_AUDIT_RETRY","audit_exit_code":receipt["exit_code"] if receipt else None,"automatic_audit_retry":False}
        write(stage/"result.json",kit.canonical(result));sync(stage);return result,130
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError,zipfile.BadZipFile):
        result={"status":"AUDIT_OR_RETRIEVAL_BLOCKED_NO_AUDIT_RETRY","audit_exit_code":receipt["exit_code"] if receipt else None,"automatic_audit_retry":False}
        write(stage/"result.json",kit.canonical(result));sync(stage);return result,5


def deep_main(argv):
    p=argparse.ArgumentParser(description="One approved Native v3 audit and exact private ZIP retrieval; no retry")
    sub=p.add_subparsers(dest="command",required=True)
    for action in ("deep-audit","deep-export","deep-fetch","fetch-only"):
        a=sub.add_parser(action)
        for name in ("target","output","identity","host-key","host-fingerprint"):
            a.add_argument("--"+name,required=True)
        a.add_argument("--port",required=True,type=int)
        a.add_argument("--windows-downloads",action="store_true",help="Copy the verified archive into Windows redirected Downloads (WSL)")
        if action=="deep-audit":
            for name in ("commit","plan","signature","plan-sha256","confirm"):
                a.add_argument("--"+name,required=True)
        else:
            a.add_argument("--receipt",required=True)
            if action in ("deep-fetch","fetch-only"):a.add_argument("--descriptor",help="Existing exact local descriptor; if absent fetch the named descriptor via SFTP")
    args=p.parse_args(argv)
    try:
        os.umask(0o077)
        result,code=deep_run(args)
        print(kit.canonical(result).decode("ascii"),end="");return code
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError,zipfile.BadZipFile):
        print('{"status":"BLOCKED_NO_AUDIT_RETRY","automatic_audit_retry":false}')
        return 2


def main(argv=None):
    argv=sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("deep-audit","deep-export","deep-fetch","fetch-only"):
        return deep_main(argv)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("review","pull"))
    for name in ("target","remote","output","identity","host-key","host-fingerprint","commit","tree","manifest-sha256","archive-sha256"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--port",required=True,type=int)
    p.add_argument("--confirm")
    args=p.parse_args(argv)
    try:
        os.umask(0o077)
        if args.command=="review":
            require(args.confirm is None)
            doc,_,_=request(args)
            result={"status":"PINNED_SFTP_REVIEW_ONLY","request_sha256":kit.sha(kit.canonical(doc)),
                    "installation_authorized":False,"automatic_deployment_enabled":False}
        else:
            result=pull(args)
        print(kit.canonical(result).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError,RecursionError,subprocess.SubprocessError,zipfile.BadZipFile):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","installation_authorized":false,"automatic_deployment_enabled":false}')
        return 2

if __name__=="__main__":raise SystemExit(main())
