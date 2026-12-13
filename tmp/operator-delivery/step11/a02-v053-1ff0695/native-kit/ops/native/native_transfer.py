#!/usr/bin/env python3
"""Exact keyless Native Kit copy from a shared mount into private Linux storage.

No network, archive extraction, SSH, private keys, remote commands or apply.
The receiving bootstrap must be independently reviewed before invocation.
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import stat
import sys
import json
sys.path.insert(0,str(Path(__file__).absolute().parent))
import native_kit as kit


def require(ok):
    if not ok:raise ValueError("Exact local transfer blocked")


def transfer(source,output,commit,manifest_sha,tree):
    require(type(commit) is str and kit.SHA40.fullmatch(commit) and
            type(tree) is str and kit.SHA40.fullmatch(tree) and
            type(manifest_sha) is str and kit.SHA64.fullmatch(manifest_sha))
    require(os.name=="posix" and os.geteuid()!=0 and not Path("/etc/pve").exists())
    require(source.is_absolute() and output.is_absolute() and
            not any(p.is_symlink() for p in (source,*source.parents,*output.parents)) and
            not os.path.lexists(output) and not output.is_relative_to(source) and not source.is_relative_to(output))
    require(not output.is_relative_to(Path("/mnt")))
    m=output.parent.lstat()
    require(stat.S_ISDIR(m.st_mode) and m.st_uid==os.geteuid() and stat.S_IMODE(m.st_mode)==0o700)
    for p in output.parent.parents:
        m=p.lstat()
        require(stat.S_ISDIR(m.st_mode) and m.st_uid in (0,os.geteuid()) and not m.st_mode&0o022)
    result=kit.verify(source,commit,manifest_sha)
    require(result["tree"]==tree)
    raw=kit.read_file(source/kit.MANIFEST)
    require(kit.sha(raw)==manifest_sha)
    manifest=json.loads(raw,object_pairs_hook=kit.unique)
    # Read into bounded memory, validate every byte against independent
    # manifest before writing. Never execute content from a shared mount.
    payload={}
    for row in manifest["files"]:
        data=kit.read_file(source/row["path"])
        require(len(data)==row["size"] and kit.sha(data)==row["sha256"] and kit.blob_id(data)==row["blob"])
        payload[row["path"]]=data
    require(kit.verify(source,commit,manifest_sha)==result)
    payload[kit.MANIFEST]=raw
    output.mkdir(mode=0o700)
    for name,data in sorted(payload.items()):
        target=output/name
        target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with target.open("xb") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(data);f.flush();os.fsync(f.fileno())
    for current,dirs,files in os.walk(output,topdown=False,followlinks=False):
        p=Path(current)
        m=p.lstat()
        require(m.st_uid==os.geteuid() and stat.S_IMODE(m.st_mode)==0o700)
        for name in files:
            m=(p/name).lstat()
            require(stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and stat.S_IMODE(m.st_mode)==0o600)
        fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    fd=os.open(output.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    require(kit.verify(output,commit,manifest_sha)==result)
    return {**result,"status":"PRIVATE_LOCAL_TRANSFER_VERIFIED_REVIEW_ONLY","transfer_verified":True,
            "remote_transport_verified":False,"provisioning_authorized":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source","output","commit","manifest-sha256","tree"):
        p.add_argument("--"+name,required=True)
    a=p.parse_args(argv)
    try:
        os.umask(0o077)
        result=transfer(Path(a.source),Path(a.output),a.commit,a.manifest_sha256,a.tree)
        print(kit.canonical(result).decode("ascii"),end="")
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,AttributeError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","installation_authorized":false,"automatic_deployment_enabled":false}')
        return 2

if __name__=="__main__":raise SystemExit(main())
