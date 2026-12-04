#!/usr/bin/env python3
"""Native Install Kit: keyless exact-Git review, no installation or host writes.

Only build in a new external directory. Verify with an independently obtained
commit and manifest SHA-256. This tool never signs or activates root code.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

SCHEMA="pve-deepaudit-native-install-kit-v1"
MANIFEST="native-manifest.json"
SHA40=re.compile(r"[0-9a-f]{40}\Z")
SHA64=re.compile(r"[0-9a-f]{64}\Z")
MAX_FILE=3_000_000
MAX_TOTAL=32_000_000
MAX_FILES=300
EXPLICIT=frozenset({
    "README.md","AGENTS.md","pyproject.toml","docs/PROJECT_CHARTER.md",
    "docs/governance/NATIVE_ROOT_ARCHITECTURE.md",
    "docs/governance/NATIVE_RUNTIME_CONTRACT_V1.md",
    "docs/governance/NATIVE_AI_PROTOCOL.md",
    "docs/governance/NATIVE_INSTALL_KIT.md",
    "ops/preflight/readonly_preflight.py",
    "ops/native/native_kit.py","ops/native/native_preflight.py",
    "ops/native/Invoke-NativePreflight.ps1","ops/native/native_operator.py",
    "ops/native/native_enrollment.py","ops/native/native_universal.py",
    "ops/native/native_deployment.py","ops/native/Invoke-UniversalRoute.ps1",
    "ops/native/native_authority.py","ops/native/native_provisioning.py","ops/native/native_activation.py",
    "ops/native/native_transition.py","ops/native/native_transfer.py","ops/native/Import-UniversalKit.ps1",
    "ops/native/native_remote_transfer.py","ops/native/Invoke-UniversalSftp.ps1",
    "docs/governance/NATIVE_FINAL_GATES.md",
    "docs/governance/UNIVERSAL_OPERATOR_CONTRACT.md",
    "docs/governance/UNIVERSAL_OFFLINE_WORKFLOW.md",
    "ops/native/pve-deepaudit-native.service.example",
    "ops/native/pve-deepaudit-native.socket.example",
    "ops/native/pve-deepaudit-native-session-template.service.example",
    "ops/native/pve-deepaudit-guest.socket.example",
    "ops/native/pve-deepaudit-guest-template.service.example",
    "tools/native_github_review.py",
})
PACKAGE=re.compile(r"src/pve_deepaudit/(?:[A-Za-z_][A-Za-z0-9_]*\.py|data/[A-Za-z0-9_]+\.json)\Z")


def allowed_path(path):
    return type(path) is str and (path in EXPLICIT or PACKAGE.fullmatch(path) is not None)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob_id(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode("ascii")+b"\0"+data).hexdigest()


def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                       allow_nan=False)+"\n").encode("ascii")


def unique(rows):
    out={}
    for k,v in rows:
        if k in out:
            raise ValueError("Duplicate manifest key")
        out[k]=v
    return out


def read_file(path, cap=MAX_FILE):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>cap:
        raise ValueError("Unsafe kit file")
    flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0)
    fd=os.open(path,flags)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or
                (before.st_dev,before.st_ino,before.st_size)!=(info.st_dev,info.st_ino,info.st_size)):
            raise ValueError("Kit file changed")
        with os.fdopen(os.dup(fd),"rb") as stream:
            data=stream.read(cap+1)
        after=os.fstat(fd)
        if len(data)!=before.st_size or len(data)>cap or (
            before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(
            after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("Kit file changed")
        return data
    finally:
        os.close(fd)


def _git(repo,*args,cap=MAX_FILE):
    env={k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0",GIT_OPTIONAL_LOCKS="0")
    git=shutil.which("git")
    if not git:
        raise ValueError("Git required")
    proc=subprocess.run([git,"--no-replace-objects","-C",str(repo),*args],
        env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        timeout=20,check=False)
    if proc.returncode or len(proc.stdout)>cap:
        raise ValueError("Exact Git object unavailable")
    return proc.stdout


def git_entries(repo,commit):
    if not SHA40.fullmatch(commit) or _git(repo,"cat-file","-t",commit,cap=32)!=b"commit\n":
        raise ValueError("Exact commit required")
    tree=_git(repo,"rev-parse",commit+"^{tree}",cap=80).decode("ascii").strip()
    raw=_git(repo,"ls-tree","-r","-z","--full-tree",commit,cap=1_000_000)
    if not raw.endswith(b"\0"):
        raise ValueError("Incomplete Git tree")
    files={}
    total=0
    for row in raw[:-1].split(b"\0"):
        meta,name=row.split(b"\t",1)
        path=name.decode("ascii")
        # Every file in the package is required; do not silently omit unknown
        # package content. Other repository subtrees are explicitly excluded.
        if not allowed_path(path):
            if path.startswith("src/pve_deepaudit/"):
                raise ValueError("Unexpected package payload")
            continue
        mode,kind,oid=meta.decode("ascii").split()
        if mode not in {"100644","100755"} or kind!="blob" or not SHA40.fullmatch(oid) or path in files:
            raise ValueError("Untrusted Git entry")
        size=int(_git(repo,"cat-file","-s",oid,cap=32))
        if not 0<=size<=MAX_FILE or total+size>MAX_TOTAL:
            raise ValueError("Kit size limit")
        data=_git(repo,"cat-file","blob",oid)
        if len(data)!=size or blob_id(data)!=oid:
            raise ValueError("Git blob mismatch")
        files[path]=(oid,data)
        total+=size
    if not EXPLICIT<=set(files) or not 0<len(files)<=MAX_FILES or not SHA40.fullmatch(tree):
        raise ValueError("Incomplete Native kit source inventory")
    if len({path.casefold() for path in files})!=len(files):
        raise ValueError("Case collision")
    return tree,files


def _inventory(root):
    if not root.is_dir() or root.is_symlink() or any(p.is_symlink() for p in root.parents):
        raise ValueError("Untrusted kit directory")
    paths=set()
    dirs=set()
    for current,folders,files in os.walk(root,followlinks=False):
        base=Path(current)
        for name in folders:
            child=base/name
            if child.is_symlink() or not stat.S_ISDIR(child.lstat().st_mode):
                raise ValueError("Linked kit directory")
            dirs.add(child.relative_to(root).as_posix())
        for name in files:
            paths.add((base/name).relative_to(root).as_posix())
        if len(paths)+len(dirs)>MAX_FILES*2:
            raise ValueError("Kit inventory limit")
    return paths,dirs


def verify(root,commit,digest):
    return _verify(root,commit,digest,explicit=EXPLICIT)


def verify_previous_universal(root,commit,digest):
    # Historical #147 format: same file schema and independently pinned
    # exact bytes, but the three later transfer/recovery files are absent.
    # This function is never used by normal installation/Kit verification.
    prior=EXPLICIT-{"ops/native/native_remote_transfer.py","ops/native/Invoke-UniversalSftp.ps1"}
    try:return _verify(root,commit,digest,explicit=prior)
    except ValueError:
        previous=prior-{"ops/native/native_transition.py","ops/native/native_transfer.py","ops/native/Import-UniversalKit.ps1"}
        return _verify(root,commit,digest,explicit=previous)


def _verify(root,commit,digest,*,explicit):
    root=Path(root).absolute()
    if not SHA40.fullmatch(commit) or not SHA64.fullmatch(digest):
        raise ValueError("Independent exact pins required")
    paths,dirs=_inventory(root)
    raw=read_file(root/MANIFEST)
    if sha(raw)!=digest:
        raise ValueError("Manifest digest mismatch")
    doc=json.loads(raw.decode("ascii"),object_pairs_hook=unique,
                   parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    if (type(doc) is not dict or set(doc)!={"schema","commit","tree","files",
            "installation_authorized","automatic_deployment_enabled"} or
            doc["schema"]!=SCHEMA or doc["commit"]!=commit or
            type(doc["tree"]) is not str or not SHA40.fullmatch(doc["tree"]) or
            doc["installation_authorized"] is not False or doc["automatic_deployment_enabled"] is not False or
            type(doc["files"]) is not list or not 0<len(doc["files"])<=MAX_FILES or canonical(doc)!=raw):
        raise ValueError("Invalid kit manifest")
    seen=set()
    total=0
    for row in doc["files"]:
        if (type(row) is not dict or set(row)!={"path","blob","sha256","size"} or
                not (type(row["path"]) is str and (row["path"] in explicit or PACKAGE.fullmatch(row["path"]))) or row["path"] in seen or
                type(row["size"]) is not int or not 0<=row["size"]<=MAX_FILE or
                type(row["blob"]) is not str or not SHA40.fullmatch(row["blob"]) or
                type(row["sha256"]) is not str or not SHA64.fullmatch(row["sha256"])):
            raise ValueError("Invalid kit inventory row")
        seen.add(row["path"])
        total+=row["size"]
        if total>MAX_TOTAL:
            raise ValueError("Kit size limit")
        data=read_file(root/row["path"])
        if len(data)!=row["size"] or sha(data)!=row["sha256"] or blob_id(data)!=row["blob"]:
            raise ValueError("Kit payload mismatch")
    expected_dirs={p.as_posix() for name in seen for p in Path(name).parents if p!=Path(".")}
    if (not explicit<=seen or len({p.casefold() for p in seen})!=len(seen) or
            paths!=seen|{MANIFEST} or dirs!=expected_dirs):
        raise ValueError("Kit inventory mismatch")
    return {"status":"VERIFIED_REVIEW_ONLY","commit":commit,"tree":doc["tree"],
            "manifest_sha256":digest,"files":len(seen),"keys_generated":False,
            "installation_authorized":False,"automatic_deployment_enabled":False}


def build(repo,commit,output):
    repo,output=Path(repo).resolve(),Path(output).absolute()
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(repo):
        raise ValueError("New external review directory required")
    if any(p.is_symlink() for p in output.parents):
        raise ValueError("Linked output ancestor")
    tree,files=git_entries(repo,commit)
    doc={"schema":SCHEMA,"commit":commit,"tree":tree,"installation_authorized":False,
         "automatic_deployment_enabled":False,"files":[]}
    output.mkdir(mode=0o700)
    for name,(oid,data) in sorted(files.items()):
        target=output/name
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as handle:
            handle.write(data)
        doc["files"].append({"path":name,"blob":oid,"size":len(data),"sha256":sha(data)})
    raw=canonical(doc)
    with (output/MANIFEST).open("xb") as handle:
        handle.write(raw)
    return verify(output,commit,sha(raw))


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    b=sub.add_parser("build")
    b.add_argument("--repo",type=Path,required=True)
    b.add_argument("--commit",required=True)
    b.add_argument("--output",type=Path,required=True)
    v=sub.add_parser("verify")
    v.add_argument("--kit",type=Path,required=True)
    v.add_argument("--commit",required=True)
    v.add_argument("--manifest-sha256",required=True)
    a=parser.parse_args(argv)
    try:
        result=build(a.repo,a.commit,a.output) if a.command=="build" else verify(a.kit,a.commit,a.manifest_sha256)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,RecursionError,subprocess.SubprocessError):
        print('{"status":"BLOCKED","installation_authorized":false}')
        return 2


if __name__=="__main__":
    raise SystemExit(main())
