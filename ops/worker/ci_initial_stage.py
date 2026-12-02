"""Actual initial-stage acceptance in disposable GitHub-hosted Linux only.

Remote Git/CI responses are explicit fixtures here; all local rootfs, test,
role signing, bundle verification, trust separation and disabled state are real.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

sys.path[:0]=["/opt/pve-deepaudit-trusted/src","/opt/pve-deepaudit-trusted"]
from ops.worker import initial_stage as initial, coordinator as co, pipeline, autodeploy as gate
from pve_deepaudit import release_management as releases


def require(condition,label):
    if not condition:
        raise RuntimeError(label)
    print("PASS",label,flush=True)


def main():
    if (os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true"
            or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or len(sys.argv)!=4
            or Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists()):
        raise RuntimeError("Disposable clean hosted Linux only")
    stage=json.loads((co.ROOT/"disabled-stage.json").read_bytes())
    commit,digest=stage["commit"],stage["manifest_sha256"]
    built=initial.build(commit,digest,Path(sys.argv[1]),Path(sys.argv[2]),
                        confirmation="BUILD-ROOTFS:"+commit+":"+digest)
    require(built["status"]=="ROOTFS_BUILT_REVIEW_REQUIRED","actual dedicated reviewed-input rootfs built")
    rootfs=built["rootfs_sha256"]
    require(rootfs==co.rootfs_digest(co.isolated_runner.ROOTFS),"actual rootfs digest")
    repo=co.ROOT/"repository.git"
    checkout=Path(sys.argv[3])
    # Existing reviewed CI checkout, no network/credentials. Production
    # finalize uses co.fetch_main and real API, not a caller-provided PASS.
    # Fetch the exact object, then explicitly publish the fixture main ref.
    # Do not rely on implicit ref updates or auto-maintenance/packed refs.
    # This is a fresh CI-only repository; production fetch_main is unchanged.
    git_env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LC_ALL":"C",
             "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
             "GIT_TERMINAL_PROMPT":"0"}
    def fixture_git(*args):
        return subprocess.run(["/usr/bin/git","--no-replace-objects",
            "-c","safe.directory="+str(checkout),"-C",str(repo),*args],
            env=git_env,stdin=subprocess.DEVNULL,capture_output=True,
            check=True,timeout=120,umask=0o022).stdout
    fixture_git("fetch","--no-tags","--no-auto-maintenance","--no-write-fetch-head",
                str(checkout),commit)
    require(fixture_git("cat-file","-t",commit).strip()==b"commit",
            "exact fixture Git commit object fetched")
    fixture_git("update-ref","refs/heads/main",commit,"0"*40)
    require(fixture_git("rev-parse","--verify","refs/heads/main").strip()==commit.encode("ascii"),
            "actual root fixture Git preflight")
    # Inspect actual fixture role access before the expensive fixed tests.
    # The output contains only credential-free synthetic source paths.
    role=stage["role_ids"]["release"]
    def git_role_probe():
        return subprocess.run(["/usr/bin/git","--no-replace-objects","-c",
            "safe.directory="+str(repo),"-C",str(repo),"rev-parse","--verify","refs/heads/main"],
            user=role["uid"],group=role["gid"],extra_groups=[],cwd="/",
            env={"PATH":"/usr/bin:/bin","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1",
                 "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_OPTIONAL_LOCKS":"0"},
            stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
    probe=git_role_probe()
    print("FIXTURE INITIAL GIT ROLE",probe.returncode,probe.stderr[:2000].decode("utf-8","replace"),flush=True)
    if probe.returncode:
        for path in (repo,*repo.parents,repo/"config",repo/"HEAD",repo/"refs",repo/"refs/heads",repo/"refs/heads/main",repo/"packed-refs",repo/"objects",repo/"objects/pack"):
            if path.exists():
                s=path.lstat()
                print("FIXTURE GIT MODE",str(path),s.st_uid,oct(s.st_mode&0o777),flush=True)
    require(probe.returncode==0 and probe.stdout.strip().decode("ascii")==commit,"actual initial signer Git preflight")
    version=pipeline.verify_snapshot(repo,commit,co.TRUSTED)
    offline=Path("/root/ci-operator-stage/offline-root-bundle")
    releases.build_bundle(co.TRUSTED,offline,commit,version,
        Path("/root/ci-operator-stage/ephemeral-offline-fixture"),verify_git=False)
    # Wrong reviewed rootfs fails before any initial candidate is staged.
    wrong="0"*64 if rootfs!="0"*64 else "1"*64
    try:
        initial.finalize(commit,digest,wrong,offline,
            confirmation="PIN-INITIAL:"+commit+":"+digest+":"+wrong)
    except gate.DeploymentDenied:
        require(not (co.ROOT/"initial-source").exists(),"wrong rootfs digest denied before staging")
    else:
        raise RuntimeError("Wrong digest accepted")
    identity={**gate.CI_STATUS,"head_sha":commit,"run_id":1,"run_attempt":1,
        "job_ids":dict(zip(gate.CI_JOB_NAMES,(10,11)))}
    with patch.object(co,"fetch_main",return_value=commit),patch.object(pipeline,"observe_ci",return_value=identity) as observed:
        try:
            ready=initial.finalize(commit,digest,rootfs,offline,
                confirmation="PIN-INITIAL:"+commit+":"+digest+":"+rootfs)
        except subprocess.CalledProcessError:
            # Only diagnostic on a failed disposable synthetic role; never
            # accept the retry as a successful initial stage.
            role=stage["role_ids"]["release"]
            diag=subprocess.run(["/usr/bin/python3","-I","-B","-c",
                "import sys,traceback;sys.path[:0]=['/opt/pve-deepaudit-trusted/src','/opt/pve-deepaudit-trusted'];from ops.worker import initial_stage;exec('try:\\n initial_stage.sign_initial()\\nexcept Exception:\\n traceback.print_exc()')"],
                user=role["uid"],group=role["gid"],extra_groups=[],cwd="/",
                env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LC_ALL":"C"},
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                timeout=120,check=False)
            print("FIXTURE INITIAL ROLE DIAGNOSTIC",diag.stderr[-3000:].decode("utf-8","replace"),flush=True)
            raise
    require(observed.call_count==3,"exact fixture CI identity checked before and after tests and signing")
    require(ready["actual_local_fixed_tests"] is True and ready["status"]=="INITIAL_BASELINES_STAGED_DISABLED",
            "actual local fixed suite and release UID signing")
    require(ready["approval_issued"] is False and ready["active_pointer_created"] is False,
            "no approval or active pointer created")
    require(releases.verify_bundle(co.ROOT/"root-baseline",gate.ROOT_RELEASE_SIGNERS)["commit"]==commit,
            "offline Root bundle verified")
    require(releases.verify_bundle(co.ROOT/"previous",gate.RELEASE_SIGNERS)["commit"]==commit,
            "separate Worker baseline verified")
    for bundle,signers in ((co.ROOT/"previous",gate.ROOT_RELEASE_SIGNERS),(co.ROOT/"root-baseline",gate.RELEASE_SIGNERS)):
        try:
            releases.verify_bundle(bundle,signers)
        except ValueError:
            pass
        else:
            raise RuntimeError("Cross-trust signature accepted")
    require(True,"actual initial cross-trust signatures denied")
    initial._disabled()
    require(not (gate.WORKER_ROOT/"active").exists() and not any((gate.WORKER_ROOT/"versions").iterdir()),
            "Worker installation remains empty and disabled")
    try:
        initial.finalize(commit,digest,rootfs,offline,
            confirmation="PIN-INITIAL:"+commit+":"+digest+":"+rootfs)
    except gate.DeploymentDenied:
        require(True,"repeat or partial initial stage denied")
    else:
        raise RuntimeError("Repeated stage accepted")
    print(json.dumps({"status":"ACTUAL_INITIAL_BASELINES_STAGED_DISABLED","actual_rootfs":True,
        "actual_local_fixed_tests":True,"actual_release_role_signing":True,"remote_ci_fixture_only":True,
        "installation_authorized":False,"operator_setup_verified":False,"automatic_deployment_enabled":False},sort_keys=True))

if __name__=="__main__":
    main()
