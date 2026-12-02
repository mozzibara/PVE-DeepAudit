#!/usr/bin/env python3
"""Non-production attempt of the entire pinned fixed suite; fail closed."""
import os
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO/"src"),str(REPO)]
from ops.worker import ci_runtime_acceptance as ci, coordinator as co
from ops.worker import isolated_runner as sandbox, pipeline, approval_issuer as issuer

UID = 39101

def main():
    if (os.geteuid()!=0 or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted"
            or os.environ.get("GITHUB_ACTIONS")!="true" or len(sys.argv)!=4
            or Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists()
            or co.TRUSTED.exists() or co.ROOT.exists()):
        raise RuntimeError("Clean disposable hosted Linux only")
    opt=Path("/opt")
    meta=opt.lstat()
    if not stat.S_ISDIR(meta.st_mode):
        raise RuntimeError("Invalid /opt")
    if meta.st_uid!=0 or meta.st_mode&0o022:
        os.chown(opt,0,0)
        opt.chmod(stat.S_IMODE(meta.st_mode)&~0o022)
    issuer._protected_dir(opt)
    ci.mkdir(co.TRUSTED)
    ci.mkdir(co.ROOT)
    ci.execute(["/usr/sbin/groupadd","--gid",UID,"pve-ci-test"])
    ci.execute(["/usr/sbin/useradd","--uid",UID,"--gid",UID,"--no-create-home",
                "--no-log-init","--shell","/usr/sbin/nologin","--home-dir","/nonexistent","pve-ci-test"])
    kit=Path(sys.argv[3])
    shutil.copytree(kit/"fixed-suite",sandbox.FIXED)
    source=co.ROOT/"source"
    ci.mkdir(source)
    shutil.copytree(kit/"trusted/src",source/"src")
    ci.protected_tree(co.TRUSTED)
    ci.protected_tree(source)
    ci.build_rootfs({"python311":sys.argv[1],"python313":sys.argv[2]})
    root=sandbox.ROOTFS
    # Only the real binaries needed by the synthetic Git/OpenSSH test fixtures,
    # plus minimal shell utilities. No host /etc, home, sockets or network mount.
    tools=["/usr/bin/git","/usr/bin/ssh-keygen","/bin/sh","/usr/bin/env",
           "/usr/bin/true","/usr/bin/false","/usr/bin/cat","/usr/bin/bash",
           "/usr/bin/timeout","/usr/bin/chmod","/usr/bin/readlink",
           "/usr/bin/mkdir","/usr/bin/rm","/usr/bin/id","/usr/bin/dpkg"]
    for elf in tools:
        p=Path(elf)
        ci.copy_file(p,root/p.relative_to("/"))
        result=ci.execute(["/usr/bin/ldd",p],capture_output=True,text=True).stdout
        if "not found" in result:
            raise RuntimeError("Unresolved fixture dependency")
        for line in result.splitlines():
            match=re.search(r"(?:=>\s+|^\s*)(/[^\s]+)\s+\(",line)
            if match:
                lib=Path(match.group(1))
                ci.copy_file(lib,root/lib.relative_to("/"))
    (root/"usr/bin/python3").symlink_to(sandbox.PYTHON["python311"])
    ci.mkdir(root/"etc")
    ci.write(root/"etc/passwd",b"root:x:0:0:root:/nonexistent:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n")
    ci.write(root/"etc/group",b"root:x:0:\nnogroup:x:65534:\n")
    ci.protected_tree(root)
    ci.require(bool(co.rootfs_digest(root)),"closed full-suite rootfs digest")
    ci.require(pipeline.fixed_suite_digest(sandbox.FIXED) == json.loads((kit/"pins.json").read_bytes())["fixed_suite_sha256"],"complete exact pinned fixed-suite digest")
    for interp in sandbox.PYTHON:
        ci.run_probe(source,interp,"test","probe")
        for action in ("security","tests"):
            ok=sandbox.run_fixed(source,interp,action,uid=UID,gid=UID)
            if not ok:
                # Only synthetic, credential-free CI; bounded diagnostic,
                # no alternative execution outside containment.
                argv=sandbox.sandbox_command(root,source,sandbox.FIXED,interp,action)
                if action=="tests":
                    argv[-1]="/fixed/ops/worker/ci-full-suite-diagnostic.py"
                result=subprocess.run(argv,user=UID,group=UID,extra_groups=[],cwd="/",
                    env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
                print("FIXTURE DIAGNOSTIC",interp,action,result.returncode,
                      result.stdout[-16000:].decode("utf-8","replace"),flush=True)
            ci.require(ok,interp+" actual full "+action)
    print("ACTUAL_FULL_FIXED_SUITE_VERIFIED",flush=True)

if __name__=="__main__":
    main()
