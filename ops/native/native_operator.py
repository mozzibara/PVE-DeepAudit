#!/usr/bin/env python3
"""Operator-only Native preparation and first-install acceptance.

Run independently reviewed copies from an operator-protected location, never
from a model-controlled root shell. No key generation or automatic approval.
Only existing fixed audit primitives; no guest/SSH/PBS provisioning.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import re
# -I removes the script directory. Only the independently reviewed bootstrap
# directory is added here; candidate package imports follow verification.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import native_kit as kit
import native_preflight as preflight

SCHEMA="pve-deepaudit-native-operator-approval-v1"
EXECUTION_MODES=("DIRECT_ADMIN","SANDBOXED")


def require(condition):
    if not condition:
        raise ValueError("Operator contract rejected")


def load(raw):
    return json.loads(raw,object_pairs_hook=kit.unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))


def private_new(path,data):
    with path.open("xb") as handle:
        os.fchmod(handle.fileno(),0o600)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def protected_input(folder):
    require(folder.is_absolute())
    for p in (folder,*folder.parents):
        m=p.lstat()
        require(stat.S_ISDIR(m.st_mode) and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)
    for current,dirs,files in os.walk(folder,followlinks=False):
        for name in dirs+files:
            m=(Path(current)/name).lstat()
            require((stat.S_ISDIR(m.st_mode) or (stat.S_ISREG(m.st_mode) and m.st_nlink==1))
                    and m.st_uid==m.st_gid==0 and not m.st_mode&0o022)


def checked_kit(folder,commit,manifest):
    if getattr(os,"geteuid",lambda:-1)()==0:
        protected_input(folder)
    require(kit.verify(folder,commit,manifest)["status"]=="VERIFIED_REVIEW_ONLY")
    sys.path.insert(0,str(folder/"src"))
    from pve_deepaudit import release_management as rm
    require(Path(rm.__file__).resolve()==(folder/"src/pve_deepaudit/release_management.py").resolve())
    return rm


def signer(raw):
    parts=raw.decode("ascii").strip().split()
    require(len(raw.splitlines())==1 and len(parts)>=3 and
            parts[0]=="pve-deepaudit-release" and parts[1]=="ssh-ed25519")
    return parts[2]


def preflight_ok(report):
    require(type(report) is dict and report["schema"]=="pve-deepaudit-native-preflight-v1"
            and report["mode"]=="READ_ONLY_NO_INSTALL" and report["installation_authorized"] is False
            and report["trust_verified"] is False and report["automatic_deployment_enabled"] is False)
    checks=report["checks"]
    require(all(checks.get(k) is True for k in ("pve_marker_present","fixed_binaries_present",
        "python_supported","root_observation","project_services_inactive","audit_space_at_least_1gib","protected_install_parents"))
        and checks.get("pve_major") in (8,9)
        and type(checks.get("guest_inventory_counts")) is dict
        and not any(v in ("BLOCKED","UNKNOWN") for v in checks.values() if type(v) is str))
    pbs_count=checks.get("pbs_storage_count")
    require(pbs_count is None or (type(pbs_count) is int and 0<=pbs_count<=4096))
    counts=checks["guest_inventory_counts"]
    require(set(counts)=={"qemu","lxc"} and all(type(v) is int and 0<=v<=4096 for v in counts.values())
            and sum(counts.values())<=4096 and type(checks["pve_major"]) is int)
    return checks["pve_major"]


def prepare(a, *, update_plan=None):
    require(getattr(os,"geteuid",lambda:0)()!=0 and not Path("/etc/pve").exists()
            and a.confirm=="PREPARE:"+a.commit)
    rm=checked_kit(a.kit,a.commit,a.manifest_sha256)
    tree,files=kit.git_entries(a.checkout,a.commit)
    manifest=load(kit.read_file(a.kit/kit.MANIFEST))
    require(tree==manifest["tree"] and set(files)=={x["path"] for x in manifest["files"]}
            and all(kit.sha(files[x["path"]][1])==x["sha256"] for x in manifest["files"]))
    for row in manifest["files"]:
        if row["path"].startswith("src/pve_deepaudit/"):
            require(kit.sha(kit.read_file(a.checkout/row["path"]))==row["sha256"])
    control,release=(kit.read_file(p,8192) for p in (a.control_signers,a.release_signers))
    require(signer(control)!=signer(release) and a.control_key.resolve()!=a.release_key.resolve())
    for key in (a.control_key,a.release_key):
        m=key.lstat()
        require(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_uid==os.geteuid()
                and not m.st_mode&0o077 and not key.resolve().is_relative_to(a.checkout.resolve())
                and not key.resolve().is_relative_to(a.kit.resolve()))
    pre=kit.read_file(a.preflight,65536)
    major=preflight_ok(load(pre))
    out=a.output
    require(out.is_absolute() and not out.exists() and not out.is_symlink()
            and not out.resolve().is_relative_to(a.checkout.resolve())
            and not out.resolve().is_relative_to(a.kit.resolve())
            and all(not key.resolve().is_relative_to(out.resolve()) for key in (a.control_key,a.release_key)))
    require(not any(p.is_symlink() for p in out.parents))
    out.mkdir(mode=0o700)
    private_new(out/"control-allowed-signers",control)
    private_new(out/"release-allowed-signers",release)
    private_new(out/"preflight.json",pre)
    from pve_deepaudit import __version__
    for name,key in (("control",a.control_key),("release",a.release_key)):
        rm.build_bundle(a.checkout,out/name,a.commit,__version__,key)
    cv=rm.verify_bundle(out/"control",out/"control-allowed-signers")
    rv=rm.verify_bundle(out/"release",out/"release-allowed-signers")
    require(cv["commit"]==rv["commit"]==a.commit and cv["release_id"]==rv["release_id"])
    bundle_matches_kit(out/"control",a.kit)
    bundle_matches_kit(out/"release",a.kit)
    approval={"schema":SCHEMA,"commit":a.commit,"kit_manifest":a.manifest_sha256,
              "control_signers_sha256":kit.sha(control),"release_signers_sha256":kit.sha(release),
              "control_manifest_sha256":cv["manifest_sha256"],"release_manifest_sha256":rv["manifest_sha256"],
              "preflight_sha256":kit.sha(pre),"pve_major":major,"release_id":rv["release_id"],
              "guest_tls":a.guest_tls}
    if update_plan is not None:
        approval["schema"]="pve-deepaudit-native-update-bundles-v1"
        approval["plan_sha256"]=update_plan
    raw=kit.canonical(approval)
    private_new(out/"approval.json",raw)
    return {"status":"SIGNED_REVIEW_BUNDLES_PREPARED","commit":a.commit,
            "approval_sha256":kit.sha(raw),"installation_authorized":False,
            "automatic_deployment_enabled":False}


def protected_dir(rm,path,mode):
    if not os.path.lexists(path):
        rm._protected_parent(path.parent)
        path.mkdir(mode=mode)
    rm._protected_parent(path)
    require(stat.S_IMODE(path.lstat().st_mode)==mode and path.lstat().st_gid==0)


def provision_exact(rm,path,data):
    if os.path.lexists(path):
        rm._protected_parent(path.parent)
        m=path.lstat()
        require(m.st_uid==m.st_gid==0 and stat.S_IMODE(m.st_mode)==0o600
                and kit.read_file(path,8192)==data)
    else:
        private_new(path,data)


def bundle_matches_kit(bundle,folder):
    signed=load(kit.read_file(bundle/"manifest.json",262144))
    reviewed=load(kit.read_file(folder/kit.MANIFEST))
    expected={r["path"]:(r["sha256"],r["size"]) for r in reviewed["files"] if r["path"].startswith("src/pve_deepaudit/")}
    actual={r["path"]:(r["sha256"],r["size"]) for r in signed["files"] if r["path"]!="entrypoint.py"}
    require(actual==expected and len(signed["files"])==len(expected)+1)


def apply(a, resume=False):
    mode=getattr(a,"execution_mode","DIRECT_ADMIN")
    require(mode in EXECUTION_MODES)
    require(getattr(os,"geteuid",lambda:-1)()==0 and os.getegid()==0 and
            "SSH_ORIGINAL_COMMAND" not in os.environ)
    action="RESUME" if resume else "INSTALL"
    require(a.confirm==action+":"+a.commit+":"+a.approval_sha256)
    protected_input(Path(__file__).resolve().parent)
    protected_input(a.bundles)
    rm=checked_kit(a.kit,a.commit,a.manifest_sha256)
    rm._require_root()
    rm._root_tree(a.kit)
    rm._root_tree(a.bundles)
    raw=kit.read_file(a.bundles/"approval.json",65536)
    require(kit.sha(raw)==a.approval_sha256)
    approval=load(raw)
    require(set(approval)=={"schema","commit","kit_manifest","control_signers_sha256",
        "release_signers_sha256","control_manifest_sha256","release_manifest_sha256",
        "preflight_sha256","pve_major","release_id","guest_tls"} and approval["schema"]==SCHEMA
        and approval["commit"]==a.commit and approval["kit_manifest"]==a.manifest_sha256
        and type(approval["guest_tls"]) is bool)
    control,release=(kit.read_file(a.bundles/(name+"-allowed-signers"),8192) for name in ("control","release"))
    require(signer(control)!=signer(release) and kit.sha(control)==approval["control_signers_sha256"]
            and kit.sha(release)==approval["release_signers_sha256"])
    pre=kit.read_file(a.bundles/"preflight.json",65536)
    require(kit.sha(pre)==approval["preflight_sha256"]
            and preflight_ok(load(pre))==approval["pve_major"]
            and preflight_ok(preflight.inspect())==approval["pve_major"])
    cv=rm.verify_bundle(a.bundles/"control",a.bundles/"control-allowed-signers")
    rv=rm.verify_bundle(a.bundles/"release",a.bundles/"release-allowed-signers")
    require(cv["commit"]==rv["commit"]==a.commit and cv["release_id"]==rv["release_id"]==approval["release_id"]
            and cv["manifest_sha256"]==approval["control_manifest_sha256"]
            and rv["manifest_sha256"]==approval["release_manifest_sha256"]
            and rm.native_services_inactive())
    bundle_matches_kit(a.bundles/"control",a.kit)
    bundle_matches_kit(a.bundles/"release",a.kit)
    rid=rv["release_id"]
    marker=rm.NATIVE_AUDIT_ROOT.parent/("first-acceptance-"+a.commit)
    require(not os.path.lexists(marker))
    if not resume:
        require(not os.path.lexists(rm.BASE) and not os.path.lexists(rm.CONTROL))
    # All trust writes are exact, exclusive or byte-identical; no replacement.
    protected_dir(rm,rm.TRUST.parent,0o700)
    protected_dir(rm,rm.NATIVE_AUDIT_ROOT.parent,0o700)
    for path in (rm.NATIVE_AUDIT_ROOT,rm.NATIVE_SESSION_LEDGER,rm.NATIVE_AUDIT_ROOT.parent/"challenges"):
        protected_dir(rm,path,0o700)
    provision_exact(rm,rm.CONTROL_TRUST,control)
    provision_exact(rm,rm.TRUST,release)
    provision_exact(rm,rm.CONTROL_APPROVAL,(a.commit+"\n").encode("ascii"))
    rm._sync_directory(rm.TRUST.parent)
    if not os.path.lexists(rm.CONTROL):
        rm.native_control_stage(a.bundles/"control",a.commit,"STAGE-CONTROL:"+a.commit)
    require(rm.verify_bundle(rm.CONTROL,rm.CONTROL_TRUST,require_root_owned=True)["manifest_sha256"]==cv["manifest_sha256"])
    if not os.path.lexists(rm.BASE):
        rm.native_initial_stage(a.bundles/"release",a.commit,"STAGE-NATIVE:"+a.commit)
    require(rm.verify_bundle(rm.BASE/"releases"/rid,rm.TRUST,require_root_owned=True)["manifest_sha256"]==rv["manifest_sha256"])
    current=rm._current(rm.BASE)
    require(current in (None,rid))
    if current is None:
        rm.native_switch(rid,expected_current="none",confirmation="SWITCH:"+rid,action="activate")
    # One first-acceptance attempt; no silent retry/refund after failure.
    private_new(marker,(a.approval_sha256+"\n").encode("ascii"))
    rm._sync_directory(marker.parent)
    return accept(rm,a.commit,approval["guest_tls"],execution_mode=mode)


def _lxc_runtime_lock_write_path():
    """Allow only an existing protected liblxc lock directory, never all /run.

    lxc-info can open runtime synchronization locks even for status reads.
    No path creation, mode change, caller path or fallback is permitted.
    A missing or unsafe directory retains the original read-only boundary.
    """
    path=Path("/run/lxc/lock/var/lib/lxc")
    for parent in reversed((path,*path.parents)):
        try:
            info=parent.lstat()
        except OSError:
            return ""
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_gid!=0
                or info.st_mode&0o022):
            return ""
    return " "+str(path)


def accept(rm,commit,guest_tls,*,admin_approval_sha256=None,execution_mode="DIRECT_ADMIN"):
    """Operator-only fixed command with resource supervision, optional OS isolation.

    DIRECT_ADMIN is not an OS-enforced read-only environment. No automatic
    fallback, retry or change to the signed Control/Release/approval contract.
    """
    require(execution_mode in EXECUTION_MODES)
    from pve_deepaudit.verify import verify_run
    from pve_deepaudit.ai_audit_tools import _bundle
    from pve_deepaudit.native_protocol import validate_safe_result
    from pve_deepaudit.safeio import read_regular_bounded
    # Retain finite service/child resource supervision in both modes. The
    # cgroup is not proof of termination of a process moved by LXC attach.
    properties=("Type=oneshot","User=root","Group=root","UMask=0077",
                "TimeoutStartSec=620","TimeoutStopSec=15","KillMode=control-group",
                "MemoryMax=2G","TasksMax=128","CPUQuota=200%")
    if execution_mode=="SANDBOXED":
        properties+=("NoNewPrivileges=yes","ProtectSystem=strict","ReadOnlyPaths=/run",
                "SystemCallFilter=~@mount","ProtectHome=yes","PrivateTmp=yes",
                "ProtectKernelTunables=yes","ProtectKernelModules=yes","ProtectControlGroups=yes",
                "ReadWritePaths="+str(rm.NATIVE_AUDIT_ROOT)+" "+str(rm.BASE/".release-switch.lock")+
                (" "+str(rm.NATIVE_AUDIT_ROOT.parent/"challenges") if guest_tls else "")+
                (" "+str(rm.NATIVE_SESSION_LEDGER)+_lxc_runtime_lock_write_path()
                 if admin_approval_sha256 is not None else ""))
    args=["/usr/bin/systemd-run","--unit=pve-deepaudit-native","--wait","--pipe","--collect","--quiet"]
    args+=["--property="+p for p in properties]
    args+=["/usr/bin/python3","-I","-B",str(rm.CONTROL/"entrypoint.py"),"native-exec","--expected-commit",commit]
    if guest_tls:
        args.append("--guest-tls")
    if admin_approval_sha256 is not None:
        require(type(admin_approval_sha256) is str and re.fullmatch(r"[0-9a-f]{64}",admin_approval_sha256))
        args.extend(["--admin-approval-sha256",admin_approval_sha256])
    proc=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                        timeout=650,check=False,shell=False,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    require(proc.returncode==0 and len(proc.stdout)<=4096)
    result=load(proc.stdout)
    require(result["status"]=="SCAN_EXITED_ZERO" and result["commit"]==commit
            and re.fullmatch(r"native-[0-9a-f]{32}",result["run_id"]))
    run=rm.native_audit_root()/result["run_id"]
    rm._root_tree(run)
    payload=read_regular_bounded(run/"report.json",8_000_000,require_private=True,require_single_link=True)
    require(kit.sha(payload)==result["report_sha256"])
    verdict=verify_run(run,require_native=True,expected_report=payload)
    require(verdict["ok"])
    safe=_bundle(load(payload),payload,verdict)
    validate_safe_result(safe,result["report_sha256"])
    accepted={"status":"LOCAL_FIRST_AUDIT_VERIFIED","commit":commit,"safe_result":safe,
            "execution_mode":execution_mode,
            "complete_host_audit_proven":False,"automatic_deployment_enabled":False}
    if admin_approval_sha256 is not None:
        # Local enrollment consumes these fields before printing any result.
        accepted.update(_private_run_id=result["run_id"],_private_report_sha256=result["report_sha256"])
    return accepted


def accept_personal(rm, commit):
    """Operator update acceptance through installed Control; no Legacy audit."""
    require(kit.SHA40.fullmatch(commit) and rm.native_services_inactive())
    proc = subprocess.run(
        ["/usr/bin/python3", "-I", "-B", str(rm.CONTROL / "entrypoint.py"),
         "native-personal-exec", "--expected-commit", commit, "--confirm", "PERSONAL:" + commit],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=rm.PERSONAL_OPERATOR_TIMEOUT, check=False, shell=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    require(proc.returncode in (0, 1, 2, 3, 4, 130) and len(proc.stdout) <= 8192)
    result = load(proc.stdout)
    require(result["schema"] == "pve-deepaudit-native-personal-result-v1"
            and result["commit"] == commit and result["profile"] == "personal-local-v2"
            and type(result["exit_code"]) is int and result["exit_code"] == proc.returncode
            and result["full_inventory_verified"] is False
            and result["automatic_deployment_enabled"] is False)
    return result


def deep_clock():
    """Suspend-aware, local boot identity; no monotonic fallback."""
    import time
    import uuid
    require(hasattr(time,"CLOCK_BOOTTIME"))
    start = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    boot = str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    return start, boot


def _deep_remaining(start):
    now, boot = deep_clock()
    require(boot == start[1] and type(start[0]) is int and 0 <= start[0] <= now)
    return max(0, (start[0] + 86_400_000_000_000 - now) / 1_000_000_000)


def _deep_child(argv, start):
    """One fixed child, bounded receipt and original absolute boot deadline."""
    import selectors
    import signal
    require(_deep_remaining(start) > 3600)
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, shell=False,
                             env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    try:
        data = bytearray()
        with selectors.DefaultSelector() as poll:
            poll.register(child.stdout, selectors.EVENT_READ)
            while True:
                remaining = _deep_remaining(start)
                if remaining <= 0:
                    raise TimeoutError("Native operator absolute deadline")
                if not poll.select(min(remaining, .25)):
                    continue
                part = os.read(child.stdout.fileno(), 8193-len(data))
                if not part:
                    break
                data.extend(part)
                require(len(data) <= 8192)
        while True:
            remaining = _deep_remaining(start)
            if remaining <= 0:
                raise TimeoutError("Native operator absolute deadline")
            try:
                code = child.wait(timeout=min(remaining, .25))
                break
            except subprocess.TimeoutExpired:
                continue
        require(_deep_remaining(start) > 0)
        return code, bytes(data)
    finally:
        try:
            # Only our direct Control child, never a guest or host service.
            # No verified result is returned on lost containment or deadline.
            if child.poll() is None:
                child.send_signal(signal.SIGINT)
                try:
                    child.wait(timeout=min(5, _deep_remaining(start)))
                except (subprocess.TimeoutExpired, ValueError):
                    child.kill()
                    try:
                        child.wait(timeout=min(10, _deep_remaining(start)))
                    except (subprocess.TimeoutExpired, ValueError):
                        pass
        finally:
            child.stdout.close()


def _deep_consumption(rm, folder, attempt):
    from pve_deepaudit.mvp02_admission import _private_approval_input
    name = "integration-update-" + attempt["new_commit"] + ".audit-consumed"
    path = folder / name
    try:
        if any(os.path.lexists(folder / (name + suffix)) for suffix in (".pending", ".checkpoint.pending")):
            return None
        if not os.path.lexists(path):
            return False
        return True if _private_approval_input(path,8192) == kit.canonical(attempt) else None
    except (OSError, ValueError, RuntimeError):
        return None


def accept_deep(rm, commit, attempt, approval, plan, signature, digest, start, folder):
    """Separate v3 signed execution following the exact reserved update.

    The installed Control (not the reviewed Kit or this operator) verifies
    the execution signature and durably consumes both approval records.
    """
    from pve_deepaudit import mvp02_admission as deep
    require(kit.SHA40.fullmatch(commit) and kit.SHA64.fullmatch(digest)
            and rm.native_services_inactive() and _deep_remaining(start) > 3600)
    require(attempt["new_commit"] == commit and attempt["schema"] == deep.UPDATE_ATTEMPT
            and attempt["control_manifest_sha256"] == approval["control_manifest_sha256"]
            and attempt["release_manifest_sha256"] == approval["release_manifest_sha256"])
    marker = folder / ("integration-update-" + commit + ".reserved")
    require(deep._private_approval_input(marker,8192) == kit.canonical(attempt)
            and _deep_consumption(rm,folder,attempt) is False)
    data = deep._private_approval_input(plan,deep.MAX_PLAN)
    deep._private_approval_input(signature,8192)
    document = load(data)
    require(data == kit.canonical(document) and kit.sha(data) == digest
            and document.get("schema") == deep.PLAN_SCHEMA and document.get("profile") == rm.DEEP_PROFILE
            and document.get("update") == attempt and document.get("commit") == commit
            and document.get("release_id") == approval["release_id"]
            and document.get("manifest_sha256") == approval["release_manifest_sha256"]
            and document.get("control_manifest_sha256") == approval["control_manifest_sha256"])
    argv = ["/usr/bin/python3", "-I", "-B", str(rm.CONTROL / "entrypoint.py"),
            "native-deep-exec", "--expected-commit", commit, "--plan", str(plan),
            "--signature", str(signature), "--plan-sha256", digest, "--confirm", "DEEP:"+commit+":"+digest,
            "--update-start-boottime-ns", str(start[0]), "--update-boot", start[1]]
    def failed(code):
        return {"profile": rm.DEEP_PROFILE, "exit_code": code, "integrity_verified": False}
    try:
        code, output = _deep_child(argv,start)
        result = load(output)
        require(type(result) is dict and type(result.get("exit_code")) is int and result["exit_code"] == code
                and result.get("profile") == rm.DEEP_PROFILE)
        if code in (0,1,3):
            require(set(result) == {"schema","profile","session","admission_sha256","plan_sha256","commit",
                    "manifest_sha256","registry_sha256","actual_options","actual_options_verified","actual_pve",
                    "observation_scope","full_inventory_verified","audit_status","exit_code","report_sha256","integrity_verified","replay"}
                    and result.get("schema") == "pve-deepaudit-native-deep-receipt-v1"
                    and result.get("commit") == commit and result.get("plan_sha256") == digest
                    and result.get("manifest_sha256") == approval["release_manifest_sha256"]
                    and result.get("registry_sha256") == document["registry_sha256"]
                    and result.get("actual_options") == document["options"] and result.get("actual_options_verified") is True
                    and result.get("full_inventory_verified") is False and result.get("integrity_verified") is True
                    and result.get("observation_scope") == "recorded-native-discovery-not-live-replay"
                    and type(result.get("actual_pve")) is bool and (code == 3 or result["actual_pve"])
                    and result.get("audit_status") == {0:"BOUNDED_SUCCESS",1:"PARTIAL",3:"REQUIRED_COLLECTION_FAILED"}[code]
                    and type(result.get("session")) is str and re.fullmatch(r"run-[0-9a-f]{32}",result["session"])
                    and all(type(result.get(k)) is str and kit.SHA64.fullmatch(result[k]) for k in ("admission_sha256","report_sha256"))
                    and result.get("replay") == {"state":"REPLAY_VERIFIED","integrity_verified":True,
                        "result_sha256":kit.sha(kit.canonical({k:v for k,v in result.items() if k != "replay"}))}
                    and _deep_consumption(rm,folder,attempt) is True)
        else:
            require(code in (2,4,130) and result == failed(code))
    except KeyboardInterrupt:
        result = failed(130)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        result = failed(4)
    consumed = _deep_consumption(rm,folder,attempt)
    if result.get("integrity_verified") is True:
        try:
            require(consumed is True and _deep_remaining(start) > 0)
        except (OSError, ValueError, RuntimeError):
            result = failed(4)
    return {**result, "automatic_deployment_enabled":False,
            "update":{"attempt":attempt,"attempt_consumed":consumed,
                      "active_pair_verified_before_audit":True,
                      "rollback_performed_by_audit_update":False,
                      "operator_reconciliation_required":result["exit_code"] not in (0,1)}}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    for action in ("prepare","install","resume"):
        p=sub.add_parser(action)
        p.add_argument("--kit",type=Path,required=True)
        p.add_argument("--commit",required=True)
        p.add_argument("--manifest-sha256",required=True)
        p.add_argument("--confirm",required=True)
        if action=="prepare":
            for name in ("checkout","output","control-key","release-key","control-signers","release-signers","preflight"):
                p.add_argument("--"+name,type=Path,required=True)
            p.add_argument("--guest-tls",action="store_true")
        else:
            p.add_argument("--bundles",type=Path,required=True)
            p.add_argument("--approval-sha256",required=True)
            p.add_argument("--execution-mode",choices=EXECUTION_MODES,default="DIRECT_ADMIN")
    a=parser.parse_args(argv)
    try:
        os.umask(0o077)
        require(kit.SHA40.fullmatch(a.commit) and kit.SHA64.fullmatch(a.manifest_sha256))
        result=prepare(a) if a.action=="prepare" else apply(a,resume=a.action=="resume")
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError):
        print('{"status":"BLOCKED_OPERATOR_REVIEW_REQUIRED","automatic_deployment_enabled":false}')
        return 2

if __name__=="__main__":
    raise SystemExit(main())
