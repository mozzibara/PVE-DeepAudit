#!/usr/bin/env python3
"""Keyless operator staging; no host installation or enablement."""
import argparse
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


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("plan","prepare","apply","install"))
    p.add_argument("--kit",type=Path,default=Path(__file__).resolve().parent)
    p.add_argument("--commit",required=True)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--output",type=Path)
    a=p.parse_args(argv)
    try:
        if a.action=="plan" and a.output is None:
            result=plan(a.kit,a.commit,a.manifest_sha256)
        elif a.action=="prepare" and a.output is not None:
            result=prepare(a.kit,a.commit,a.manifest_sha256,a.output)
        else:
            raise ValueError("APPLY/INSTALL not authorized by review kit")
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError):
        print('{"status":"BLOCKED","installation_authorized":false,"automatic_deployment_enabled":false}')
        return 2


if __name__=="__main__":
    raise SystemExit(main())
