"""Build a dedicated test rootfs from operator-reviewed local runtime files.

No download, package installation, host mounts, candidate execution or
copying of host /etc, homes, device nodes, caches or site packages.
The operator must independently trust the input interpreter installation.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

from ops.worker import coordinator as co, autodeploy as gate, isolated_runner as sandbox
from ops.worker import approval_issuer as issuer

ENV = {"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/nonexistent"}
EXCLUDED = {"site-packages","dist-packages","__pycache__"}
TOOLS = ("/usr/bin/git","/usr/bin/ssh-keygen","/bin/sh","/usr/bin/env",
         "/usr/bin/true","/usr/bin/false","/usr/bin/cat","/usr/bin/bash",
         "/usr/bin/timeout","/usr/bin/chmod","/usr/bin/readlink",
         "/usr/bin/mkdir","/usr/bin/rm","/usr/bin/id","/usr/bin/dpkg",
         "/usr/bin/uname")
MAX_TOTAL = 3_000_000_000
MAX_FILE = 256_000_000
MAX_ENTRIES = 200_000


def trusted_file(path: Path, *, scopes: tuple[Path, ...]) -> Path:
    if not path.is_absolute():
        raise gate.DeploymentDenied("Absolute reviewed runtime path required")
    path = path.resolve(strict=True)
    if not any(path.is_relative_to(scope) for scope in scopes):
        raise gate.DeploymentDenied("Runtime file outside reviewed scope")
    gate._trusted_root_file(path)
    s = path.lstat()
    if s.st_gid != 0 or s.st_mode & (stat.S_ISUID | stat.S_ISGID) or s.st_size > MAX_FILE:
        raise gate.DeploymentDenied("Unsafe reviewed runtime file")
    # copyfile does not preserve capabilities; refuse such source files too.
    if "security.capability" in os.listxattr(path):
        raise gate.DeploymentDenied("Runtime file capabilities denied")
    return path


def _run(args: list[str]) -> bytes:
    result = subprocess.run(args,env=ENV,cwd="/",stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=False)
    if result.returncode or len(result.stdout)>1_000_000:
        raise gate.DeploymentDenied("Reviewed runtime inspection failed")
    return result.stdout


def _sha(path: Path) -> str:
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):
            h.update(block)
    return h.hexdigest()


class Builder:
    def __init__(self, root: Path):
        self.root=root
        self.count=0
        self.total=0

    def directory(self,path: Path) -> Path:
        if not path.is_absolute() or ".." in path.parts:
            raise gate.DeploymentDenied("Invalid rootfs path")
        dest=self.root/path.relative_to("/")
        for p in reversed((dest,*dest.parents)):
            if p==self.root or not p.is_relative_to(self.root):
                continue
            if not p.exists():
                p.mkdir(mode=0o755)
                p.chmod(0o755)
                self.count+=1
            elif p.is_symlink() or not p.is_dir():
                raise gate.DeploymentDenied("Rootfs path collision")
        if self.count>MAX_ENTRIES:
            raise gate.DeploymentDenied("Rootfs entry budget exceeded")
        return dest

    def copy(self, source: Path, target: Path, scopes: tuple[Path,...]) -> None:
        source=trusted_file(source,scopes=scopes)
        s=source.lstat()
        dest=self.directory(target.parent)/target.name
        mode=0o755 if s.st_mode&0o111 else 0o644
        if dest.exists() or dest.is_symlink():
            if dest.is_symlink() or not dest.is_file() or _sha(dest)!=_sha(source):
                raise gate.DeploymentDenied("Rootfs file collision")
            return
        self.count+=1
        self.total+=s.st_size
        if self.count>MAX_ENTRIES or self.total>MAX_TOTAL:
            raise gate.DeploymentDenied("Rootfs copy budget exceeded")
        with source.open("rb") as f,dest.open("xb") as out:
            shutil.copyfileobj(f,out,1024*1024)
        dest.chmod(mode)
        if dest.stat().st_size!=s.st_size or (source.stat().st_ino,source.stat().st_size,source.stat().st_mtime_ns)!=(s.st_ino,s.st_size,s.st_mtime_ns):
            raise gate.DeploymentDenied("Runtime input changed")

    def stdlib(self, source: Path, prefix: Path) -> list[Path]:
        elfs=[]
        for current,dirs,files in os.walk(source,followlinks=False):
            folder=Path(current)
            issuer._protected_dir(folder)
            if folder.stat().st_gid!=0:
                raise gate.DeploymentDenied("Runtime directory not root-owned")
            dirs[:]=sorted(name for name in dirs if name not in EXCLUDED)
            if any((folder/name).is_symlink() for name in dirs):
                raise gate.DeploymentDenied("Linked standard library directory")
            self.directory(folder)
            for name in sorted(files):
                if name in EXCLUDED or name.endswith((".pyc",".pyo")):
                    continue
                path=folder/name
                self.copy(path,path,(prefix,))
                if name.endswith(".so"):
                    elfs.append(path)
        return elfs

    def libraries(self, elf: Path, scopes: tuple[Path,...]) -> None:
        elf=trusted_file(elf,scopes=scopes)
        with elf.open("rb") as f:
            if f.read(4)!=b"\x7fELF":
                raise gate.DeploymentDenied("Reviewed ELF dependency required")
        output=_run(["/usr/bin/ldd",str(elf)]).decode("utf-8","strict")
        if "not found" in output:
            raise gate.DeploymentDenied("Unresolved runtime dependency")
        for line in output.splitlines():
            match=re.search(r"(?:=>\s+|^\s*)(/[^\s]+)\s+\(",line)
            if match:
                path=Path(match.group(1))
                self.copy(path,path,scopes)

    def link(self,target: Path,destination: Path) -> None:
        dst=self.directory(destination.parent)/destination.name
        if target==destination:
            if not dst.is_file():
                raise gate.DeploymentDenied("Missing interpreter")
            return
        if dst.exists() or dst.is_symlink():
            raise gate.DeploymentDenied("Interpreter alias collision")
        if not (self.root/target.relative_to("/")).is_file():
            raise gate.DeploymentDenied("Missing interpreter target")
        dst.symlink_to(str(target))


def build(pythons: dict[str,Path]) -> str:
    if (os.geteuid()!=0 or os.environ.get("SSH_ORIGINAL_COMMAND") is not None
            or Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists()
            or set(pythons)!=set(sandbox.PYTHON)):
        raise gate.DeploymentDenied("Local non-PVE operator required")
    root=sandbox.ROOTFS
    issuer._protected_dir(root.parent)
    if root.exists() or root.is_symlink():
        raise gate.DeploymentDenied("Existing or incomplete rootfs requires review")
    local=(Path("/usr"),Path("/opt"))
    trusted_file(Path("/usr/bin/ldd"),scopes=local)
    specs={}
    for key,path in pythons.items():
        binary=trusted_file(path,scopes=local)
        version="3."+key[-2:]
        if binary.name!="python"+version or not binary.stat().st_mode&0o111:
            raise gate.DeploymentDenied("Exact reviewed interpreter required")
        with binary.open("rb") as f:
            if f.read(4)!=b"\x7fELF":
                raise gate.DeploymentDenied("Reviewed interpreter must be ELF")
        details=json.loads(_run([str(binary),"-I","-B","-c",
            "import sys,sysconfig,json;print(json.dumps([sys.base_prefix,sysconfig.get_path('stdlib'),sys.version_info[:2]]))"]))
        prefix,stdlib=Path(details[0]).resolve(strict=True),Path(details[1]).resolve(strict=True)
        if ("python"+"".join(map(str,details[2]))!=key or
                not any(prefix.is_relative_to(p) for p in local) or
                not binary.is_relative_to(prefix) or
                not stdlib.is_relative_to(prefix) or stdlib.name!="python"+version):
            raise gate.DeploymentDenied("Unexpected interpreter layout")
        issuer._protected_dir(prefix)
        issuer._protected_dir(stdlib)
        specs[key]=(binary,prefix,stdlib,version)
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    b=Builder(root)
    for name in ("proc","dev","tmp","run","fixed","input","usr/bin"):
        b.directory(Path("/"+name))
    # Library paths resolve to /usr/lib on merged-usr systems.
    scopes=(Path("/usr/lib"),Path("/usr/lib64"),Path("/usr/bin"),*(x[1] for x in specs.values()))
    for key,(binary,prefix,stdlib,version) in specs.items():
        b.copy(binary,binary,(prefix,))
        for lib in sorted((prefix/"lib").glob("libpython"+version+"*.so*")):
            b.copy(lib,lib,(prefix,))
        for elf in [binary,*b.stdlib(stdlib,prefix)]:
            b.libraries(elf,scopes)
        b.link(binary,Path(sandbox.PYTHON[key]))
    for tool in TOOLS:
        path=Path(tool)
        b.copy(path,path,(Path("/usr/bin"),))
        b.libraries(path,scopes)
    b.link(Path(sandbox.PYTHON["python311"]),Path("/usr/bin/python3"))
    etc=b.directory(Path("/etc"))
    co.write_new(etc/"passwd",b"root:x:0:0:root:/nonexistent:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n",0o644)
    co.write_new(etc/"group",b"root:x:0:\nnogroup:x:65534:\n",0o644)
    return co.rootfs_digest(root)
