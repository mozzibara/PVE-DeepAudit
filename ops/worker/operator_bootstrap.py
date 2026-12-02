#!/usr/bin/env python3
"""Keyless operator staging; no host installation or enablement."""
import argparse
import base64
import subprocess
import sys
import hashlib
import json
import os
from pathlib import Path
import re
import stat

MANIFEST = "kit-manifest.json"
SCHEMA = "pve-deepaudit-operator-kit-manifest-v2"
MAX_FILE = 3_000_000
MAX_FILES = 10000
MAX_TOTAL = 128_000_000
ROLES = ("test", "runtime", "release", "approval", "updater")
RESERVED = {"CON", "PRN", "AUX", "NUL", *("COM"+str(i) for i in range(1,10)),
            *("LPT"+str(i) for i in range(1,10))}


def portable_paths(paths):
    seen, files = {}, set()
    for path in paths:
        if type(path) is not str or not 0 < len(path) <= 240 or path in files:
            raise ValueError("Invalid or duplicate path")
        files.add(path)
        parts = path.split("/")
        for part in parts:
            if (not re.fullmatch(r"[A-Za-z0-9_.-]+", part) or part in {".", ".."}
                    or part.endswith(".") or part.split(".")[0].upper() in RESERVED):
                raise ValueError("Nonportable path")
        for i in range(1, len(parts)+1):
            prefix = "/".join(parts[:i])
            if seen.setdefault(prefix.casefold(), prefix) != prefix:
                raise ValueError("Case-folded path alias")
    if any("/".join(p.split("/")[:i]) in files
           for p in files for i in range(1, len(p.split("/")))):
        raise ValueError("File/directory alias")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)+"\n").encode("ascii")


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate JSON key")
        result[k] = v
    return result


def decode(raw):
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))


def read_file(path, cap):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 <= info.st_size <= cap:
        raise ValueError("Untrusted kit file")
    fd = os.open(path, os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_BINARY",0))
    with os.fdopen(fd, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (opened.st_dev,opened.st_ino,opened.st_size,opened.st_mode) != (info.st_dev,info.st_ino,info.st_size,info.st_mode):
            raise ValueError("Kit file changed")
        raw = handle.read(cap+1)
    if len(raw) != info.st_size:
        raise ValueError("Kit length changed")
    return raw


def inventory(root):
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("Kit root must be a real directory")
    files, dirs = set(), set()
    for current, subdirs, names in os.walk(root, followlinks=False):
        for name in subdirs + names:
            p = Path(current) / name
            mode = p.lstat().st_mode
            rel = p.relative_to(root).as_posix()
            if stat.S_ISDIR(mode):
                dirs.add(rel)
            elif stat.S_ISREG(mode):
                files.add(rel)
            else:
                raise ValueError("Special or linked kit entry")
            if len(files)+len(dirs) > MAX_FILES*3:
                raise ValueError("Kit inventory budget exceeded")
    return files, dirs


def directories(paths):
    result = {"fixed-suite/src"}
    for path in paths:
        parts = path.split("/")
        result.update("/".join(parts[:i]) for i in range(1,len(parts)))
    return sorted(result)


def verify(kit, commit, digest):
    kit = Path(kit).absolute()
    if not re.fullmatch(r"[a-f0-9]{40}",commit) or not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("Exact reviewed commit and manifest SHA256 required")
    raw = read_file(kit/MANIFEST, MAX_FILE)
    if sha(raw) != digest:
        raise ValueError("Manifest digest mismatch")
    m = decode(raw)
    if (type(m) is not dict or set(m) != {"schema","commit","files","directories","installation_authorized"}
            or m["schema"] != SCHEMA or m["commit"] != commit or m["installation_authorized"] is not False
            or type(m["files"]) is not list or not 0 < len(m["files"]) <= MAX_FILES):
        raise ValueError("Untrusted manifest")
    records, total = {}, 0
    for item in m["files"]:
        if (type(item) is not dict or set(item) != {"path","mode","size","sha256"}
                or type(item["path"]) is not str or item["path"] in records or item["path"] == MANIFEST
                or item["mode"] not in {"100644","100755"} or type(item["size"]) is not int
                or not 0 <= item["size"] <= MAX_FILE or type(item["sha256"]) is not str
                or not re.fullmatch(r"[a-f0-9]{64}",item["sha256"])):
            raise ValueError("Invalid manifest entry")
        records[item["path"]] = item
        total += item["size"]
        if total > MAX_TOTAL:
            raise ValueError("Kit payload budget exceeded")
    portable_paths([*records, MANIFEST])
    dirs = directories(records)
    if m["directories"] != dirs or inventory(kit) != (set(records)|{MANIFEST},set(dirs)):
        raise ValueError("Unexpected or missing kit entry")
    payload = {}
    for name,item in records.items():
        data = read_file(kit/name,item["size"])
        if len(data) != item["size"] or sha(data) != item["sha256"]:
            raise ValueError("Kit payload mismatch")
        payload[name] = data
    if inventory(kit) != (set(records)|{MANIFEST},set(dirs)):
        raise ValueError("Kit inventory changed")
    pins = decode(payload["pins.json"])
    if (pins["commit"] != commit or pins["installation_authorized"] is not False
            or pins["predeploy_p0_complete"] is not False or pins["independent_approval"] is not False):
        raise ValueError("Kit not review-only")
    for name in ("pipeline-policy.disabled.json","attestor-policy.disabled.json","worker-autodeploy-policy.disabled.json"):
        policy = decode(payload[name])
        if policy.get("enabled") is not False or policy.get("auto_activate",False) is not False:
            raise ValueError("Enabled policy denied")
    return m,raw,payload


def report(m, digest, mode):
    return {"schema":"pve-deepaudit-operator-bootstrap-plan-v2",
            "status":"VERIFIED_REVIEW_ONLY" if mode=="PLAN" else "REVIEW_STAGE_VERIFIED",
            "mode":mode,"commit":m["commit"],"manifest_sha256":digest,"files_verified":len(m["files"]),
            "roles":list(ROLES),"target_paths":["/opt/pve-deepaudit-trusted","/etc/pve-deepaudit",
            "/var/lib/pve-deepaudit-attestor","/var/lib/pve-deepaudit/worker"],
            "next_operator_gates":["protected_linux_independence","reviewed_rootfs_and_fixed_suite",
            "actual_role_and_key_separation","offline_root_and_worker_baseline_signatures",
            "protected_report_handoff","actual_full_pipeline_and_recovery","separate_installation_approval"],
            "host_modified":False,"keys_generated":False,"predeploy_p0_complete":False,
            "installation_authorized":False,"automatic_deployment_enabled":False}


def plan(kit, commit, digest):
    m,_,_ = verify(kit,commit,digest)
    return report(m,digest,"PLAN")


def prepare(kit, commit, digest, output):
    kit, output = Path(kit).absolute(),Path(output).absolute()
    if (output.exists() or output.is_symlink() or output.resolve().is_relative_to(kit.resolve())
            or not output.parent.is_dir()):
        raise ValueError("New external staging directory required")
    if os.name == "posix" and any(output.resolve().is_relative_to(Path(p)) for p in
            ("/opt","/etc","/var/lib","/usr","/root","/run","/sys","/proc","/dev")):
        raise ValueError("System path denied in PREPARE")
    m,raw,payload = verify(kit,commit,digest)
    output.mkdir(mode=0o700,exist_ok=False)
    for d in sorted(m["directories"],key=lambda p:(p.count("/"),p)):
        (output/d).mkdir(mode=0o700)
    for item in m["files"]:
        target = output/item["path"]
        with target.open("xb") as handle:
            handle.write(payload[item["path"]])
        if os.name == "posix":
            target.chmod(0o700 if item["mode"]=="100755" else 0o600)
    with (output/MANIFEST).open("xb") as handle:
        handle.write(raw)
    verify(output,commit,digest)
    return report(m,digest,"PREPARE")


def protected_dir(path):
    """Require every ancestor outside untrusted writable paths."""
    path=Path(path)
    if not path.is_absolute():
        raise ValueError("Absolute protected path required")
    for p in (path,*path.parents):
        s=p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_gid!=0 or s.st_mode&0o022:
            raise ValueError("Unprotected directory")


def new_dir(path, mode=0o755):
    path.mkdir(mode=mode,exist_ok=False)
    path.chmod(mode)


def write_new(path, data, mode=0o644):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def public_key(raw):
    fields=raw.decode("ascii").strip().split()
    if len(raw)>4096 or len(raw.splitlines())!=1 or len(fields)<2 or fields[0]!="ssh-ed25519":
        raise ValueError("One offline Ed25519 public key required")
    wire=base64.b64decode(fields[1],validate=True)
    if (len(wire)!=51 or not wire.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
            or base64.b64encode(wire).decode("ascii")!=fields[1]):
        raise ValueError("Invalid Ed25519 public key")
    return ("ssh-ed25519 "+fields[1]+"\n").encode("ascii")


def role_process(argv, **kwargs):
    result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LC_ALL":"C"},
        cwd="/",timeout=60,check=False,**kwargs)
    if result.returncode:
        raise ValueError("Disabled-stage role operation failed")


def apply_disabled(kit, commit, digest, root_public_key, *, confirmation):
    """One explicitly authorized local protected stage, never install PVE.

    No network, external commands other than fixed role/key provisioning,
    service activation, real Root private key, or enabled policy. A partial
    or existing stage is retained and refused on retry for operator review.
    """
    if confirmation!="STAGE-DISABLED:"+commit+":"+digest:
        raise ValueError("Separate exact operator confirmation required")
    if (sys.platform!="linux" or os.geteuid()!=0 or
            os.environ.get("SSH_ORIGINAL_COMMAND") is not None or
            Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists()):
        raise ValueError("Protected non-PVE Linux root required")
    import pwd
    import grp
    trusted=Path("/opt/pve-deepaudit-trusted")
    state=Path("/var/lib/pve-deepaudit-attestor")
    etc=Path("/etc/pve-deepaudit")
    work=Path("/var/lib/pve-deepaudit")
    kit=Path(kit).absolute()
    root_public_key=Path(root_public_key).absolute()
    protected_dir(kit)
    protected_dir(root_public_key.parent)
    for path in (trusted,state,etc,work):
        protected_dir(path.parent)
        if path.exists() or path.is_symlink():
            raise ValueError("Existing or incomplete stage requires operator review")
    for path in (Path("/usr/sbin/groupadd"),Path("/usr/sbin/useradd"),Path("/usr/bin/ssh-keygen"),Path("/usr/bin/git")):
        protected_dir(path.parent)
        s=path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise ValueError("Unprotected system tool")
    m,raw,payload=verify(kit,commit,digest)
    for path in m["directories"]+list(payload)+[MANIFEST]:
        s=(kit/path).lstat()
        if s.st_uid!=0 or s.st_gid!=0 or s.st_mode&0o022:
            raise ValueError("Kit entry not operator protected")
    key_info=root_public_key.lstat()
    if key_info.st_uid!=0 or key_info.st_gid!=0 or key_info.st_mode&0o022:
        raise ValueError("Offline public key not operator protected")
    root_pub=public_key(read_file(root_public_key,4096))
    names={role:"pve-da-"+role for role in ROLES}
    for name in names.values():
        for lookup in (pwd.getpwnam,grp.getgrnam):
            try:
                lookup(name)
            except KeyError:
                continue
            raise ValueError("Existing role identity denied")
    # Stage all trust/configuration while every policy is disabled.
    # Never call candidate code, chown existing system paths or start services.
    for path in (trusted,state,etc,work):
        new_dir(path)
    for item in m["files"]:
        rel=item["path"]
        if not rel.startswith(("trusted/","fixed-suite/")):
            continue
        target=trusted/(rel[8:] if rel.startswith("trusted/") else rel)
        target.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
        # Normalize only newly created directories inside the new stage.
        for parent in target.parents:
            if parent==trusted:
                break
            parent.chmod(0o755)
        write_new(target,payload[rel],0o755 if item["mode"]=="100755" else 0o644)
    overlay=trusted/"fixed-suite/src"
    overlay.mkdir(parents=True,exist_ok=False,mode=0o755)
    overlay.chmod(0o755)
    write_new(trusted/"review-manifest.json",raw)
    write_new(trusted/"review-pins.json",payload["pins.json"])
    for name in ("pipeline-policy","attestor-policy","worker-autodeploy-policy"):
        write_new(etc/(name+".json"),payload[name+".disabled.json"])
    write_new(state/"test-policy.json",payload["test-policy.disabled.json"])
    # Only fresh, credential-free Git object storage. No checkout, fetch,
    # local config includes, or token. Signer roles must be able to traverse
    # and read public/source objects despite the root launcher's umask.
    bare=state/"repository.git"
    new_dir(bare)
    role_process(["/usr/bin/git","-c","init.templateDir=","init","--bare","--initial-branch=main",str(bare)],
                 umask=0o022)
    protected_dir(bare)
    for current,dirs,files in os.walk(bare,followlinks=False):
        for name in dirs+files:
            child=Path(current)/name
            s=child.lstat()
            if s.st_uid!=0 or s.st_gid!=0 or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
                raise ValueError("Unexpected Git stage entry")
            child.chmod(0o755 if stat.S_ISDIR(s.st_mode) else 0o644)
    roles={}
    for role,name in names.items():
        role_process(["/usr/sbin/groupadd","--system",name])
        role_process(["/usr/sbin/useradd","--system","--gid",name,"--no-create-home",
            "--no-log-init","--home-dir","/nonexistent","--shell","/usr/sbin/nologin",name])
        account=pwd.getpwnam(name)
        gid=grp.getgrnam(name).gr_gid
        if (account.pw_uid<=0 or gid<=0 or account.pw_gid!=gid or
                account.pw_shell!="/usr/sbin/nologin" or
                os.getgrouplist(name,gid)!=[gid]):
            raise ValueError("Role not exclusive and non-login")
        roles[role]=(account.pw_uid,gid)
    if len({v[0] for v in roles.values()})!=5 or len({v[1] for v in roles.values()})!=5:
        raise ValueError("Role identities overlap")
    public={"root":root_pub}
    for role,name,outbox in (("release","worker-release-key","worker-outbox"),
                             ("approval","approval-key","approval-outbox")):
        uid,gid=roles[role]
        folder=state/outbox
        new_dir(folder,0o700)
        os.chown(folder,uid,gid)
        path=folder/"new-key"
        role_process(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(path)],
                     user=uid,group=gid,extra_groups=[],umask=0o077)
        s=path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=uid or s.st_gid!=gid or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o600:
            raise ValueError("Private key ownership invalid")
        public[role]=public_key(read_file(path.with_suffix(".pub"),4096))
        path.rename(state/name)
        path.with_suffix(".pub").unlink()
    if len(set(public.values()))!=3:
        raise ValueError("Signer trust sets overlap")
    for role,name,principal in (("root","release-allowed-signers","pve-deepaudit-release"),
        ("release","worker-release-signers","pve-deepaudit-release"),
        ("approval","worker-approval-signers","pve-deepaudit-worker-approval")):
        write_new(etc/name,principal.encode("ascii")+b" "+public[role])
    worker=work/"worker"
    new_dir(worker,0o700)
    new_dir(worker/"versions",0o700)
    for path in (worker,worker/"versions"):
        os.chown(path,*roles["updater"])
    new_dir(state/"private-run",0o700)
    result=report(m,digest,"APPLY_DISABLED")
    result.update(status="PROTECTED_DISABLED_STAGE_CREATED",host_modified=True,
        keys_generated=True,root_private_key_generated=False,
        role_ids={r:{"uid":v[0],"gid":v[1]} for r,v in roles.items()},
        operator_setup_verified=False,rootfs_verified=False,baseline_verified=False,
        bare_repository_initialized=True,remote_fetched=False,
        next_operator_gates=["protected_linux_independence","reviewed_rootfs_and_fixed_suite",
            "exact_signed_baselines","real_remote_CI_and_containment","protected_report_producer",
            "separate_installation_approval"])
    write_new(state/"disabled-stage.json",canonical(result),0o600)
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("plan","prepare","apply","install"))
    p.add_argument("--kit",type=Path,default=Path(__file__).resolve().parent)
    p.add_argument("--commit",required=True)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--output",type=Path)
    p.add_argument("--root-public-key",type=Path)
    p.add_argument("--confirm-disabled-stage")
    a=p.parse_args(argv)
    try:
        if a.action=="plan" and a.output is None:
            result=plan(a.kit,a.commit,a.manifest_sha256)
        elif a.action=="prepare" and a.output is not None:
            result=prepare(a.kit,a.commit,a.manifest_sha256,a.output)
        elif a.action=="apply" and a.output is None and a.root_public_key is not None:
            result=apply_disabled(a.kit,a.commit,a.manifest_sha256,a.root_public_key,
                                  confirmation=a.confirm_disabled_stage)
        else:
            raise ValueError("INSTALL or unapproved APPLY denied")
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError):
        print('{"status":"BLOCKED","installation_authorized":false,"automatic_deployment_enabled":false}')
        return 2


if __name__=="__main__":
    raise SystemExit(main())
