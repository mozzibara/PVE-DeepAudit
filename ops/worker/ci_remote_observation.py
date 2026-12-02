"""Actual public GitHub observation only; no signing, no installation.

Run on a fresh disposable hosted VM after a completed main Tests workflow.
The real fixed coordinator Git fetch and API observer must agree twice.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

REPO=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(REPO/"src"),str(REPO)]
from ops.worker import coordinator as co, pipeline, autodeploy as gate


def main():
    if (os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true"
            or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted"
            or len(sys.argv)!=3 or Path("/etc/pve").exists()
            or Path("/usr/sbin/pveversion").exists() or co.ROOT.exists()):
        raise RuntimeError("Disposable clean hosted Linux only")
    sha,run=sys.argv[1:]
    if not gate.SHA40.fullmatch(sha) or not run.isdecimal():
        raise RuntimeError("Exact completed main run required")
    co.ROOT.mkdir(mode=0o755)
    co.ROOT.chmod(0o755)
    repo=co.ROOT/"repository.git"
    repo.mkdir(mode=0o755)
    repo.chmod(0o755)
    subprocess.run(["/usr/bin/git","-c","init.templateDir=","init","--bare",
        "--initial-branch=main",str(repo)],check=True,timeout=15,umask=0o022,
        env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LC_ALL":"C"},
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    # The temporary Actions credential has only contents/actions read.
    # It arrives through stdin, never argv or a persistent credential file.
    raw=sys.stdin.buffer.read(1025)
    try:
        token=raw.decode("ascii").strip()
    except UnicodeError:
        raise gate.DeploymentDenied("Invalid CI read credential") from None
    import re
    if len(raw)>1024 or not re.fullmatch(r"[A-Za-z0-9_]{20,300}",token):
        raise gate.DeploymentDenied("Invalid CI read credential")
    # Public Git fetch is intentionally credential-free in this CI fixture.
    head=co.fetch_main(repo,None)
    if head!=sha:
        raise RuntimeError("Main moved before actual remote acceptance")
    first=pipeline.observe_ci(head,token=token)
    second=pipeline.observe_ci(head,token=token)
    if first!=second or first["run_id"]!=int(run):
        raise RuntimeError("Actual remote run identity differs")
    print(json.dumps({"status":"ACTUAL_REMOTE_GIT_CI_OBSERVED",
        "identity":first,"api_authenticated":True,"signing_performed":False,"operator_setup_verified":False,
        "installation_authorized":False},sort_keys=True),flush=True)


if __name__=="__main__":
    main()
