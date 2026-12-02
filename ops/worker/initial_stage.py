"""Operator-only initial staging; never enable or install anything.

Build local rootfs, then bind an independently reviewed digest and offline
Root-signed exact release. Only the dedicated release UID signs the Worker
baseline. Neither an approval receipt nor an active pointer is created.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import subprocess

from ops.worker import coordinator as co, approval_issuer as issuer
from ops.worker import autodeploy as gate, pipeline, isolated_runner as sandbox
from ops.worker import attestation_plan as plan, recovery, rootfs_builder
from ops.worker import operator_bootstrap as bootstrap
from pve_deepaudit import release_management as releases

REQUEST="initial-sign-request.json"
READY="initial-baseline-ready.json"


def _confirm(prefix, commit, digest, confirmation, rootfs=None):
    if (type(commit) is not str or not gate.SHA40.fullmatch(commit)
            or type(digest) is not str or not gate.SHA64.fullmatch(digest)
            or (rootfs is not None and (type(rootfs) is not str or not gate.SHA64.fullmatch(rootfs)))):
        raise gate.DeploymentDenied("Exact initial review identities required")
    expected=prefix+":"+commit+":"+digest
    if rootfs is not None:
        expected+=":"+rootfs
    if confirmation!=expected:
        raise gate.DeploymentDenied("Explicit initial-stage confirmation required")


def _disabled():
    for path in (co.POLICY,issuer.POLICY,gate.POLICY_PATH):
        value=gate._strict_json(issuer._root_bytes(path,65536),65536)
        if value.get("enabled") is not False or value.get("auto_activate",False) is not False:
            raise gate.DeploymentDenied("Initial preparation requires disabled policies")


def _stage(commit,digest):
    if (os.geteuid()!=0 or os.getegid()!=0 or os.environ.get("SSH_ORIGINAL_COMMAND") is not None
            or Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists()):
        raise gate.DeploymentDenied("Protected local non-PVE operator required")
    _disabled()
    for p in (co.TRUSTED,co.ROOT):
        bootstrap.protected_dir(p)
    stage=gate._strict_json(issuer._root_bytes(co.ROOT/"disabled-stage.json",65536),65536)
    if (stage.get("status")!="PROTECTED_DISABLED_STAGE_CREATED" or
            stage.get("commit")!=commit or stage.get("manifest_sha256")!=digest or
            stage.get("installation_authorized") is not False or
            stage.get("automatic_deployment_enabled") is not False):
        raise gate.DeploymentDenied("Disabled stage identity mismatch")
    raw=issuer._root_bytes(co.TRUSTED/"review-manifest.json",3_000_000)
    if hashlib.sha256(raw).hexdigest()!=digest:
        raise gate.DeploymentDenied("Installed review manifest changed")
    manifest=bootstrap.decode(raw)
    if manifest.get("commit")!=commit or manifest.get("installation_authorized") is not False:
        raise gate.DeploymentDenied("Installed review manifest not disabled")
    expected={}
    for item in manifest["files"]:
        name=item["path"]
        if name.startswith("trusted/"):
            expected[name[8:]]=item
        elif name=="pins.json":
            expected["review-pins.json"]=item
    # The source and every trusted entry are immutable and match the
    # independently reviewed Kit, not the current writable checkout.
    actual=set()
    for folder in ("src","ops"):
        issuer._protected_dir(co.TRUSTED/folder,recursive=True)
        actual.update(p.relative_to(co.TRUSTED).as_posix() for p in (co.TRUSTED/folder).rglob("*") if p.is_file())
    actual.update(("operator_entry.py","role_entry.py","git-askpass","review-pins.json"))
    if set(expected)!=actual:
        raise gate.DeploymentDenied("Trusted stage inventory changed")
    for name,item in expected.items():
        raw=bootstrap.read_file(co.TRUSTED/name,item["size"])
        gate._trusted_root_file(co.TRUSTED/name)
        if len(raw)!=item["size"] or hashlib.sha256(raw).hexdigest()!=item["sha256"]:
            raise gate.DeploymentDenied("Trusted stage bytes changed")
    pins=bootstrap.decode(issuer._root_bytes(co.TRUSTED/"review-pins.json",65536))
    if (pins["commit"]!=commit or pins["installation_authorized"] is not False or
            pipeline.fixed_suite_digest(sandbox.FIXED)!=pins["fixed_suite_sha256"]):
        raise gate.DeploymentDenied("Fixed suite changed")
    import pwd,grp
    ids=stage["role_ids"]
    if set(ids)!=set(co.ROLES):
        raise gate.DeploymentDenied("Role inventory changed")
    for role in co.ROLES:
        account=pwd.getpwnam("pve-da-"+role)
        gid=grp.getgrnam("pve-da-"+role).gr_gid
        if (ids[role]!={"uid":account.pw_uid,"gid":gid} or account.pw_gid!=gid or
                account.pw_uid<=0 or gid<=0 or account.pw_shell!="/usr/sbin/nologin" or
                os.getgrouplist(account.pw_name,gid)!=[gid]):
            raise gate.DeploymentDenied("Initial role boundary changed")
    for field in ("uid","gid"):
        if len({ids[r][field] for r in co.ROLES})!=5:
            raise gate.DeploymentDenied("Initial role identities overlap")
    gate._check_signer_sets()
    if ((gate.WORKER_ROOT/"active").exists() or (gate.WORKER_ROOT/"active").is_symlink()
            or any((gate.WORKER_ROOT/"versions").iterdir())):
        raise gate.DeploymentDenied("Existing active or staged Worker denied")
    return pins,ids


def build(commit,digest,python311,python313,*,confirmation):
    _confirm("BUILD-ROOTFS",commit,digest,confirmation)
    with co.coordinator_lock():
        pins,_=_stage(commit,digest)
        rootfs=rootfs_builder.build({"python311":python311,"python313":python313})
        return {"status":"ROOTFS_BUILT_REVIEW_REQUIRED","commit":commit,
            "manifest_sha256":digest,"rootfs_sha256":rootfs,
            "fixed_suite_sha256":pins["fixed_suite_sha256"],"installation_authorized":False,
            "automatic_deployment_enabled":False,"operator_setup_verified":False}


def _exact(repo,bundle,signers,head):
    tree=plan._tree(repo,head)
    manifest,sha=plan._bundle(repo,bundle,signers,tree,head)
    return manifest["release_id"],sha


def sign_initial():
    """Fixed release-role-only signing entrypoint; no caller paths or CI claims."""
    _disabled()
    req=gate._strict_json(issuer._root_bytes(co.ROOT/REQUEST,65536),65536)
    if (set(req)!={"schema","commit","version","package_sha256","root_manifest_sha256","uid","gid"}
            or req["schema"]!="pve-deepaudit-initial-sign-v1" or
            os.geteuid()!=req["uid"] or os.getegid()!=req["gid"] or os.geteuid()==0):
        raise gate.DeploymentDenied("Wrong initial signing identity")
    gate._check_signer_sets()
    repo,source,root=(co.ROOT/n for n in ("repository.git","initial-source","root-baseline"))
    for path in (repo,source,root):
        issuer._protected_dir(path,recursive=True)
    head=req["commit"]
    if plan._git(repo,"rev-parse","--verify","refs/heads/main",limit=64).strip()!=head.encode("ascii"):
        raise gate.DeploymentDenied("Initial main changed")
    if (_exact(repo,root,gate.ROOT_RELEASE_SIGNERS,head)[1]!=req["root_manifest_sha256"]
            or pipeline.verify_snapshot(repo,head,source)!=req["version"]
            or pipeline.package_digest(source)!=req["package_sha256"]):
        raise gate.DeploymentDenied("Initial signed inputs changed")
    out=co._private_outbox("worker-outbox",req["uid"],req["gid"])
    key=co._private_key("worker-release-key",req["uid"])
    releases.build_bundle(source,out/"initial-bundle",head,req["version"],key,verify_git=False)


def finalize(commit,digest,rootfs,root_bundle,*,confirmation):
    _confirm("PIN-INITIAL",commit,digest,confirmation,rootfs)
    with co.coordinator_lock():
        pins,ids=_stage(commit,digest)
        if co.rootfs_digest(sandbox.ROOTFS)!=rootfs:
            raise gate.DeploymentDenied("Reviewed rootfs digest changed")
        root_bundle=Path(root_bundle)
        bootstrap.protected_dir(root_bundle)
        issuer._protected_dir(root_bundle,recursive=True)
        repo=co.ROOT/"repository.git"
        issuer._protected_dir(repo,recursive=True)
        for name in ("initial-source","root-baseline","previous",REQUEST,READY,"initial-test-policy.json"):
            p=co.ROOT/name
            if p.exists() or p.is_symlink():
                raise gate.DeploymentDenied("Partial initial stage requires operator review")
        token=co.read_token()
        if co.fetch_main(repo,token)!=commit:
            raise gate.DeploymentDenied("Remote main does not match reviewed Kit")
        ci=pipeline.observe_ci(commit,token=token)
        source=co.ROOT/"initial-source"
        info=pipeline.materialize_package(repo,commit,source)
        if pipeline.verify_snapshot(repo,commit,co.TRUSTED)!=info["version"]:
            raise gate.DeploymentDenied("Installed package differs from exact main")
        tree=plan._tree(repo,commit)
        if hashlib.sha256(plan._blob(repo,tree["docs/PROJECT_CHARTER.md"][1])).hexdigest()!=pins["charter_sha256"]:
            raise gate.DeploymentDenied("Charter differs from reviewed pin")
        root=co.ROOT/"root-baseline"
        before=_exact(repo,root_bundle,gate.ROOT_RELEASE_SIGNERS,commit)
        pipeline.seal_bundle(root_bundle,root,gate.ROOT_RELEASE_SIGNERS)
        if _exact(repo,root,gate.ROOT_RELEASE_SIGNERS,commit)!=before:
            raise gate.DeploymentDenied("Offline Root bundle changed")
        package=pipeline.package_digest(source)
        for interpreter in sandbox.PYTHON:
            for action in ("probe","security","tests"):
                if not sandbox.run_fixed(source,interpreter,action,uid=ids["test"]["uid"],gid=ids["test"]["gid"]):
                    raise gate.DeploymentDenied("Initial fixed suite failed")
        for action in ("probe","health"):
            if not sandbox.run_fixed(source,"python311",action,uid=ids["runtime"]["uid"],gid=ids["runtime"]["gid"]):
                raise gate.DeploymentDenied("Initial runtime check failed")
        if (co.rootfs_digest(sandbox.ROOTFS)!=rootfs or
                pipeline.fixed_suite_digest(sandbox.FIXED)!=pins["fixed_suite_sha256"] or
                pipeline.package_digest(source)!=package or pipeline.observe_ci(commit,token=token)!=ci):
            raise gate.DeploymentDenied("Initial inputs changed during tests")
        req={"schema":"pve-deepaudit-initial-sign-v1","commit":commit,
             "version":info["version"],"package_sha256":package,
             "root_manifest_sha256":before[1],**ids["release"]}
        co.write_new(co.ROOT/REQUEST,co._json_bytes(req))
        subprocess.run(["/usr/bin/python3","-I","-B",str(co.ROLE_ENTRY),"initial-worker-sign"],
            user=ids["release"]["uid"],group=ids["release"]["gid"],extra_groups=[],
            umask=0o077,cwd="/",env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/nonexistent"},
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            timeout=180,check=True)
        out=co.ROOT/"worker-outbox/initial-bundle"
        previous=co.ROOT/"previous"
        pipeline.seal_bundle(out,previous,gate.RELEASE_SIGNERS)
        if (_exact(repo,previous,gate.RELEASE_SIGNERS,commit)!=before or
                pipeline.observe_ci(commit,token=token)!=ci or co.rootfs_digest(sandbox.ROOTFS)!=rootfs):
            raise gate.DeploymentDenied("Initial Worker or reviewed inputs changed")
        _disabled()
        fixed={"schema":co.TEST_SCHEMA,"fixed_suite_sha256":pins["fixed_suite_sha256"],"rootfs_sha256":rootfs}
        fixed_raw=co._json_bytes(fixed)
        # A proposed test-policy pin only; installed disabled policy is not
        # edited or enabled. The separate install gate must adopt it.
        co.write_new(co.ROOT/"initial-test-policy.json",fixed_raw)
        result={"schema":"pve-deepaudit-initial-baseline-ready-v1",
            "status":"INITIAL_BASELINES_STAGED_DISABLED","commit":commit,
            "manifest_sha256":digest,"rootfs_sha256":rootfs,"fixed_suite_sha256":pins["fixed_suite_sha256"],
            "test_policy_sha256":hashlib.sha256(fixed_raw).hexdigest(),"release_id":before[0],
            "release_manifest_sha256":before[1],"github_ci":ci,"actual_local_fixed_tests":True,
            "root_private_key_imported":False,"approval_issued":False,"active_pointer_created":False,
            "installation_authorized":False,"automatic_deployment_enabled":False,
            "operator_setup_verified":False,"predeploy_p0_complete":False}
        co.write_new(co.ROOT/READY,co._json_bytes(result),0o600)
        return result
