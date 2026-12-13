#!/usr/bin/env python3
"""Receiver-initiated pinned SFTP of a keyless reviewed Native Kit.

Never sends files, executes remote commands, discovers keys or installs code.
Requires a separately provisioned nonroot SFTP account and independent pins.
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


def target_parts(value):
    require(type(value) is str and len(value)<=253 and
            re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}@[A-Za-z0-9][A-Za-z0-9.-]{0,187}",value))
    user,host=value.split("@")
    require(user!="root" and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",x)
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


def sftp_download(doc,stage):
    _,host=target_parts(doc["target"])
    options=[
        "StrictHostKeyChecking=yes","UserKnownHostsFile="+str(stage/"known_hosts"),
        "GlobalKnownHostsFile=/dev/null","HostKeyAlgorithms=ssh-ed25519",
        "VerifyHostKeyDNS=no","UpdateHostKeys=no","CanonicalizeHostname=no","CheckHostIP=no",
        "ProxyCommand=none","ProxyJump=none","ControlMaster=no","ControlPath=none","ControlPersist=no",
        "ForwardAgent=no","ForwardX11=no","ClearAllForwardings=yes","PermitLocalCommand=no",
        "RequestTTY=no","BatchMode=yes","NumberOfPasswordPrompts=0","PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no","PreferredAuthentications=publickey",
        "IdentityAgent=none","IdentitiesOnly=yes","ConnectionAttempts=1","ConnectTimeout=10",
        "ServerAliveInterval=10","ServerAliveCountMax=1","LogLevel=ERROR"]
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


def main(argv=None):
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
