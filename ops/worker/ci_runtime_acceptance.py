#!/usr/bin/env python3
"""Disposable GitHub-hosted VM acceptance; never run on a PVE/production host.

Real bwrap, separate non-root UIDs, ephemeral Ed25519 keys, signed artifacts,
supervisor IPC, activation, rollback and rotation. Git and CI claims in the
test receipt are fixture-only; this is not an independent production attestor.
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
import sys
from datetime import datetime, timezone

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "src"), str(REPO)]
from ops.worker import approval_issuer as issuer, autodeploy as gate
from ops.worker import coordinator as co, isolated_runner as sandbox
from ops.worker import pipeline, supervisor, recovery, attestation_plan
from pve_deepaudit import release_management as releases

TRUSTED = co.TRUSTED
ROOT = co.ROOT
ETC = gate.POLICY_PATH.parent
WORKER = gate.WORKER_ROOT
ROLES = dict(zip(co.ROLES, range(39101, 39106)))


def require(condition, label):
    if not condition:
        raise RuntimeError(label)
    print("PASS", label, flush=True)


def execute(args, **kw):
    return subprocess.run([str(a) for a in args], check=True, timeout=120,
                          **kw)


def mkdir(path, mode=0o755):
    path.mkdir(parents=True, exist_ok=False, mode=mode)
    path.chmod(mode)


def write(path, data, mode=0o444):
    path.write_bytes(data)
    path.chmod(mode)


def jwrite(path, value):
    write(path, co._json_bytes(value))


def protected_tree(path):
    for current, dirs, files in os.walk(path, followlinks=False):
        for name in dirs + files:
            p = Path(current) / name
            if not p.is_symlink():
                p.chmod(0o755 if p.is_dir() or p.stat().st_mode & 0o111 else 0o644)
            os.chown(p, 0, 0, follow_symlinks=False)


def copy_file(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)


def build_rootfs(pythons):
    root = sandbox.ROOTFS
    mkdir(root)
    for name in ("proc", "dev", "tmp", "run", "fixed", "input", "usr/bin"):
        mkdir(root / name)
    libraries = set()
    for key, binary in pythons.items():
        binary = Path(binary).resolve(strict=True)
        details = json.loads(execute([binary, "-I", "-c",
            "import sys,sysconfig,json;print(json.dumps([sys.base_prefix,sysconfig.get_path('stdlib'),sys.version_info[:2]]))"],
            capture_output=True, text=True).stdout)
        prefix, stdlib, version = Path(details[0]), Path(details[1]), details[2]
        require(key == "python" + "".join(map(str, version)), "interpreter identity " + key)
        if not prefix.is_absolute() or not stdlib.is_relative_to(prefix):
            raise RuntimeError("unexpected hosted Python layout")
        target = root / binary.relative_to("/")
        copy_file(binary, target)
        destination = root / stdlib.relative_to("/")
        shutil.copytree(stdlib, destination, symlinks=False,
                        ignore=shutil.ignore_patterns("site-packages", "__pycache__"))
        for lib in (prefix / "lib").glob("libpython*.so*"):
            copy_file(lib, root / lib.relative_to("/"))
        link = root / sandbox.PYTHON[key].lstrip("/")
        link.symlink_to(str(binary))
        for elf in [binary, *stdlib.rglob("*.so")]:
            if "site-packages" in elf.parts:
                continue
            result = execute(["/usr/bin/ldd", elf], capture_output=True, text=True).stdout
            if "not found" in result:
                raise RuntimeError("unresolved Python library dependency")
            for line in result.splitlines():
                match = re.search(r"(?:=>\s+|^\s*)(/[^\s]+)\s+\(", line)
                if match:
                    libraries.add(Path(match.group(1)))
    for lib in sorted(libraries):
        copy_file(lib, root / lib.relative_to("/"))
    protected_tree(root)
    require(bool(co.rootfs_digest(root)), "rootfs reviewed inventory and digest")


def add_fixture_tools(root):
    # Only the real binaries needed by the synthetic Git/OpenSSH test fixtures,
    # plus minimal shell utilities. No host /etc, home, sockets or network mount.
    tools=["/usr/bin/git","/usr/bin/ssh-keygen","/bin/sh","/usr/bin/env",
           "/usr/bin/true","/usr/bin/false","/usr/bin/cat","/usr/bin/bash",
           "/usr/bin/timeout","/usr/bin/chmod","/usr/bin/readlink",
           "/usr/bin/mkdir","/usr/bin/rm","/usr/bin/id","/usr/bin/dpkg"]
    for elf in tools:
        p=Path(elf)
        copy_file(p,root/p.relative_to("/"))
        result=execute(["/usr/bin/ldd",p],capture_output=True,text=True).stdout
        if "not found" in result:
            raise RuntimeError("Unresolved fixture dependency")
        for line in result.splitlines():
            match=re.search(r"(?:=>\s+|^\s*)(/[^\s]+)\s+\(",line)
            if match:
                lib=Path(match.group(1))
                copy_file(lib,root/lib.relative_to("/"))
    (root/"usr/bin/python3").symlink_to(sandbox.PYTHON["python311"])
    mkdir(root/"etc")
    write(root/"etc/passwd",b"root:x:0:0:root:/nonexistent:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n")
    write(root/"etc/group",b"root:x:0:\nnogroup:x:65534:\n")
    protected_tree(root)


def role_command(role, code, *args):
    uid = ROLES[role]
    prefix = "import sys;sys.path[:0]=[" + repr(str(TRUSTED / "src")) + "," + repr(str(TRUSTED)) + "];"
    return execute([sys.executable, "-I", "-B", "-c", prefix + code, *args],
        user=uid, group=uid, extra_groups=[], umask=0o077,
        cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"},
        stdin=subprocess.DEVNULL, capture_output=True)


def fixture_key(role, name, principal):
    uid = ROLES[role]
    directory = ROOT / name
    mkdir(directory, 0o700)
    os.chown(directory, uid, uid)
    key = directory / "key"
    execute(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
            user=uid, group=uid, extra_groups=[], umask=0o077,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    return key, (principal + " ").encode() + key.with_suffix(".pub").read_bytes()


def git(repo, *args):
    return execute(["/usr/bin/git", "-C", repo, *args],
                   capture_output=True, text=True).stdout.strip()


def commit(repo):
    git(repo, "add", ".")
    git(repo, "commit", "-m", "CI-only fixture")
    return git(repo, "rev-parse", "HEAD")


def sign_bundle(source, outbox, commit_sha, version, key):
    role_command("release", "from pathlib import Path;from pve_deepaudit.release_management import build_bundle;build_bundle(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3],sys.argv[4],Path(sys.argv[5]),verify_git=False)",
                 str(source), str(outbox), commit_sha, version, str(key))
    return releases.verify_bundle(outbox, gate.RELEASE_SIGNERS)


def run_probe(candidate, interpreter, role, action):
    uid = ROLES[role]
    ok = sandbox.run_fixed(candidate, interpreter, action, uid=uid, gid=uid)
    if not ok:
        # Diagnostic retry in this disposable, synthetic-only environment.
        argv = sandbox.sandbox_command(sandbox.ROOTFS, candidate, sandbox.FIXED,
                                      interpreter, action)
        result = subprocess.run(argv, user=uid, group=uid, extra_groups=[],
            cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=30,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        print("CI fixture diagnostic", action, result.returncode,
              result.stderr[:512].decode("utf-8", "replace"), flush=True)
    require(ok, interpreter + " " + role + " " + action)


def prepare_candidate(repo, previous, head, key, approval_key, anchor, charter):
    source = ROOT / "source"
    info = pipeline.materialize_package(repo, head, source)
    out = ROOT / "worker-outbox" / "bundle"
    sign_bundle(source, out, head, info["version"], key)
    candidate = ROOT / "candidate"
    pipeline.seal_bundle(out, candidate, gate.RELEASE_SIGNERS)
    plan = attestation_plan.plan_candidate(repo, previous, candidate, gate.RELEASE_SIGNERS,
        anchor=anchor, charter_sha256=charter, expected_head=head)
    # Explicitly synthetic CI receipt. No remote observation or production
    # evidence is claimed. Real signature verification/activation follows.
    now = datetime.now(timezone.utc)
    evidence = {"schema": issuer.EVIDENCE_SCHEMA,
                "base_commit": plan["base_commit"], "candidate_commit": head,
                "manifest_sha256": plan["manifest_sha256"],
                "test_policy_sha256": "d" * 64, "github_ci": {**issuer.CI, "head_sha": head, "run_id": 1, "run_attempt": 1,
                     "job_ids": dict(zip(gate.CI_JOB_NAMES, (10, 11)))},
                "fixed_tests": issuer.CI, "sandbox": issuer.SANDBOX,
                "tested_at": now.strftime(co.FMT)}
    raw = issuer.compose_receipt(plan, evidence, "d" * 64, now=now)
    mkdir(ROOT / "ready")
    write(ROOT / "ready" / "receipt.json", raw)
    sig = role_command("approval", "from pathlib import Path;from ops.worker.approval_issuer import _sign_receipt;sys.stdout.buffer.write(_sign_receipt(Path(sys.argv[1]).read_bytes(),Path(sys.argv[2])))",
                       str(ROOT / "ready" / "receipt.json"), str(approval_key)).stdout
    write(ROOT / "ready" / "receipt.sig", sig)
    jwrite(ROOT / "ready" / "complete.json", {
        "schema": "pve-deepaudit-ready-candidate-v1", "candidate_commit": head,
        "manifest_sha256": plan["manifest_sha256"], "release_id": plan["to_release"]})
    jwrite(ROOT / "pretest.json", {"fixture_only": True})
    jwrite(ROOT / "test-evidence.json", {"fixture_only": True})
    return plan


def main():
    if (os.geteuid() != 0 or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.environ.get("GITHUB_ACTIONS") != "true" or len(sys.argv) != 4
            or Path("/etc/pve").exists() or Path("/usr/sbin/pveversion").exists()
            or any(p.exists() or p.is_symlink() for p in (TRUSTED, ROOT, ETC, WORKER.parent))):
        raise RuntimeError("disposable clean GitHub-hosted VM required")
    # Hosted toolcache images can grant runner write ownership on /opt.
    # Tighten this ancestor only on the explicitly disposable VM, never
    # relax the protected runtime verifier or modify production paths.
    for parent in (Path("/"), Path("/opt"), Path("/var"), Path("/var/lib"), Path("/etc")):
        meta = parent.lstat()
        print("CI ancestor", str(parent), "uid", meta.st_uid,
              "mode", oct(stat.S_IMODE(meta.st_mode)), flush=True)
        if not stat.S_ISDIR(meta.st_mode):
            raise RuntimeError("CI protected ancestor not a directory")
        if parent == Path("/opt") and (meta.st_uid != 0 or meta.st_mode & 0o022):
            os.chown(parent, 0, 0)
            parent.chmod(stat.S_IMODE(meta.st_mode) & ~0o022)
        issuer._protected_dir(parent)
    for uid in ROLES.values():
        import pwd, grp
        for lookup in (pwd.getpwuid, grp.getgrgid):
            try:
                lookup(uid)
            except KeyError:
                continue
            raise RuntimeError("fixture UID/GID already in use")
    # OpenSSH resolves getpwuid() when generating/signing keys. Numeric
    # credential switching alone does not provide an NSS account.
    for role, uid in ROLES.items():
        name = "pve-ci-" + role
        execute(["/usr/sbin/groupadd", "--gid", uid, name])
        execute(["/usr/sbin/useradd", "--uid", uid, "--gid", uid,
                 "--no-create-home", "--no-log-init", "--shell", "/usr/sbin/nologin",
                 "--home-dir", "/nonexistent", name])
    require(True, "five disposable non-login accounts provisioned")
    mkdir(TRUSTED)
    mkdir(ROOT)
    mkdir(ETC)
    mkdir(WORKER.parent)
    mkdir(WORKER, 0o700)
    mkdir(WORKER / "versions", 0o700)
    for path in (WORKER, WORKER / "versions"):
        os.chown(path, ROLES["updater"], ROLES["updater"])
    shutil.copytree(REPO / "src", TRUSTED / "src", ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    shutil.copytree(REPO / "ops/worker", TRUSTED / "ops/worker", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("role_entry.py", "operator_entry.py"):
        copy_file(REPO / "ops/worker" / name, TRUSTED / name)
    kit = Path(sys.argv[3])
    shutil.copytree(kit / "fixed-suite", sandbox.FIXED)
    protected_tree(TRUSTED)
    build_rootfs({"python311": sys.argv[1], "python313": sys.argv[2]})
    add_fixture_tools(sandbox.ROOTFS)
    require(pipeline.fixed_suite_digest(sandbox.FIXED) ==
            json.loads((kit/"pins.json").read_bytes())["fixed_suite_sha256"],
            "actual exact full fixed suite for coordinator")
    release_key, release_pub = fixture_key("release", "release-fixture", "pve-deepaudit-release")
    approval_key, approval_pub = fixture_key("approval", "approval-fixture", gate.APPROVAL_ID)
    root_key = ROOT / "root-fixture-key"
    execute(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", root_key],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    write(gate.ROOT_RELEASE_SIGNERS, b"pve-deepaudit-release " + root_key.with_suffix(".pub").read_bytes())
    write(gate.RELEASE_SIGNERS, release_pub)
    write(gate.APPROVAL_SIGNERS, approval_pub)
    gate._check_signer_sets()
    # Use actual production role paths for the coordinator test. Ephemeral
    # keys are created only on the disposable runner and never exported.
    release_key.rename(ROOT/"worker-release-key")
    approval_key.rename(ROOT/"approval-key")
    release_key, approval_key = ROOT/"worker-release-key", ROOT/"approval-key"
    for role in ROLES:
        role_command(role, "import os;from pathlib import Path;assert all(not os.access(p,os.R_OK) for p in sys.argv[1:])",
            *(str(p) for owner,p in (("release",release_key),("approval",approval_key),("root",root_key)) if owner != role))
    require(True, "actual distinct role key access denied")
    for role, name in (("release","worker-outbox"),("approval","approval-outbox")):
        path = ROOT / name
        mkdir(path, 0o700)
        os.chown(path, ROLES[role], ROLES[role])
    repo = ROOT / "ci-worktree"
    mkdir(repo)
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.name", "CI fixture")
    git(repo, "config", "user.email", "ci@example.invalid")
    shutil.copytree(TRUSTED / "src", repo / "src")
    mkdir(repo / "docs")
    charter_bytes = (REPO / "docs/PROJECT_CHARTER.md").read_bytes()
    write(repo / "docs/PROJECT_CHARTER.md", charter_bytes)
    charter = hashlib.sha256(charter_bytes).hexdigest()
    anchor = commit(repo)
    base_source = ROOT / "baseline-source"
    info = pipeline.materialize_package(repo, anchor, base_source)
    from ops.worker import ci_service_acceptance
    ci_service_acceptance.run()
    baseline_out = ROOT / "worker-outbox" / "baseline"
    meta = sign_bundle(base_source, baseline_out, anchor, info["version"], release_key)
    previous = ROOT / "previous"
    pipeline.seal_bundle(baseline_out, previous, gate.RELEASE_SIGNERS)
    initial = WORKER / "versions" / meta["release_id"]
    shutil.copytree(previous, initial)
    for current, dirs, files in os.walk(initial):
        for p in [Path(current), *(Path(current) / n for n in files)]:
            os.chown(p, ROLES["updater"], ROLES["updater"])
    (WORKER / "active").symlink_to("versions/" + meta["release_id"])
    os.chown(WORKER / "active", ROLES["updater"], ROLES["updater"], follow_symlinks=False)
    fixed_policy = {"schema": co.TEST_SCHEMA, "fixed_suite_sha256": pipeline.fixed_suite_digest(sandbox.FIXED),
                    "rootfs_sha256": co.rootfs_digest(sandbox.ROOTFS)}
    jwrite(ROOT / "test-policy.json", fixed_policy)
    policy = {"schema": co.SCHEMA, "enabled": True, "anchor": anchor, "charter_sha256": charter,
              "test_policy_sha256": hashlib.sha256((ROOT / "test-policy.json").read_bytes()).hexdigest()}
    for role, uid in ROLES.items():
        policy[role + "_uid"] = policy[role + "_gid"] = uid
    jwrite(co.POLICY, policy)
    jwrite(issuer.POLICY, {"schema":issuer.POLICY_SCHEMA,"enabled":True,
        "signer_uid":ROLES["approval"],"anchor":anchor,"charter_sha256":charter,
        "test_policy_sha256":policy["test_policy_sha256"]})
    jwrite(gate.POLICY_PATH, {"schema": gate.POLICY_SCHEMA, "enabled": True,
         "worker_root": str(WORKER), "release_signers": str(gate.RELEASE_SIGNERS),
         "approval_signers": str(gate.APPROVAL_SIGNERS), "max_level": "L2", "auto_activate": True})
    for interp in sandbox.PYTHON:
        run_probe(base_source, interp, "test", "probe")
        run_probe(base_source, interp, "test", "health")
    run_probe(base_source, "python311", "runtime", "probe")
    # Explicit projected runtime with real sandbox and external result check.
    mkdir(ROOT / "fixture-input")
    from ops.worker.fixed_suite.health_fixed import BASE
    jwrite(ROOT / "fixture-input" / "projected.json", {**BASE, "unknown_observed": 1})
    from ops.worker import projection_bridge
    raw = sandbox.run_projected(base_source, ROOT / "fixture-input", uid=ROLES["runtime"], gid=ROLES["runtime"])
    require(projection_bridge.validate_advice(json.loads(raw), {**BASE, "unknown_observed": 1})["status"] == "UNKNOWN",
            "real projected runtime preserves UNKNOWN")
    # Actual trusted synthetic report producer -> private local handoff ->
    # pinned projection -> real updater IPC -> isolated advisory.
    from pve_deepaudit.evidence import EvidenceStore
    from pve_deepaudit.reports import write_reports
    store = EvidenceStore(ROOT / "ci-fixture-runs")
    e = store.record("host", "hostname", ["hostname"], "ok",
                     "ci-private-synthetic", "", 0, 0.1, 1000)
    report = {"schema_version":"1","read_only_policy":True,
        "summary":{"node":"ci-private-synthetic","guests":[]},
        "findings":[], "coverage":{"synthetic_secret_domain":{
            "status":"unknown","successful":0,"attempted":1,"evidence_ids":[e["id"]]}},
        "metrics":{},"topology":{},"network_topology":{},"adapters":[],
        "evidence_manifest":store.manifest()}
    write_reports(store.path, report, secret=b"M"*32, trusted_manifest=store.manifest())
    private = ROOT / "private-run"
    store.path.rename(private)
    private.chmod(0o700)
    for current, dirs, files in os.walk(private, followlinks=False):
        for name in dirs + files:
            p = Path(current) / name
            p.chmod(0o700 if p.is_dir() else 0o600)
    for role in ROLES:
        role_command(role,"import os;assert not os.access(sys.argv[1],os.R_OK)",str(private/"report.json"))
    require(True,"actual private report inaccessible to all five roles")
    audit = supervisor.supervise("audit")
    require(audit["status"]=="ADVISORY_COMPLETE" and audit["advice"]["status"]=="UNKNOWN"
            and audit["advice"]["host_health_established"] is False,
            "actual verified report handoff through Supervisor preserves UNKNOWN")
    private.chmod(0o755)
    try:
        supervisor.project_private_run(private)
    except gate.DeploymentDenied:
        require(True,"role-readable handoff rejected")
    else:
        raise RuntimeError("unsafe report accepted")
    private.chmod(0o700)
    evidence_file = private/"evidence"/(e["id"]+".json")
    evidence_file.write_bytes(b"{}")
    try:
        supervisor.project_private_run(private)
    except ValueError:
        require(True,"tampered report handoff rejected")
    else:
        raise RuntimeError("tampered report accepted")
    version = [int(x) for x in info["version"].split(".")]
    # Preserve metadata docstring and only replace literal.
    def advance():
        old = (repo / gate.METADATA_FILE).read_text()
        version[2] += 1
        value = ".".join(map(str, version))
        write(repo / gate.METADATA_FILE, re.sub(r'(?m)^__version__ = "[^"]+"$', '__version__ = "' + value + '"', old).encode(), 0o644)
    advance()
    head = commit(repo)
    worktree = repo
    repo = ROOT / "repository.git"
    execute(["/usr/bin/git","clone","--bare","--no-local",str(worktree),str(repo)],capture_output=True)
    # git clone inherits the root launcher's restrictive umask; normalize
    # only the newly created, credential-free fixture repository root.
    # The repository contains source, not keys, tokens or private reports.
    repo.chmod(0o755)
    protected_tree(repo)
    require(git(repo,"rev-parse","--is-bare-repository")=="true","actual protected bare Git fixture")
    for role in ("release","approval"):
        # Credential-free synthetic path diagnostics; only the actual pinned
        # helper's success counts. No alternate authority or acceptance.
        uid=ROLES[role]
        cmd=["/usr/bin/git","--no-replace-objects","-c","safe.directory="+str(repo),
             "-C",str(repo),"rev-parse","--verify","refs/heads/main"]
        result=subprocess.run(cmd,user=uid,group=uid,extra_groups=[],cwd="/",
            env={"PATH":"/usr/bin:/bin","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1",
                 "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_OPTIONAL_LOCKS":"0"},
            stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
        print("FIXTURE GIT ROLE",role,result.returncode,result.stderr[:2000].decode("utf-8","replace"),flush=True)
        require(result.returncode==0,"actual role Git preflight")
        observed_head = role_command(role,"from pathlib import Path;from ops.worker import attestation_plan as p;sys.stdout.buffer.write(p._git(Path(sys.argv[1]),\"rev-parse\",\"--verify\",\"refs/heads/main\",limit=64))",str(repo)).stdout.decode("ascii").strip()
        require(observed_head==head,"actual "+role+" read-only Git object access")
    # Mock only the external network observations of this synthetic Git repo.
    # All local package provenance, fixed tests, real role processes, receipt
    # creation, signatures and ready-marker publication are production paths.
    from unittest.mock import patch
    identity = {**issuer.CI,"head_sha":head,"run_id":1,"run_attempt":1,
                "job_ids":dict(zip(gate.CI_JOB_NAMES,(10,11)))}
    with patch.object(co,"fetch_main",return_value=head), \
            patch.object(pipeline,"observe_ci",return_value=identity) as observed:
        try:
            prepared = co.prepare_release()
        except gate.DeploymentDenied:
            # Synthetic disposable fixture only: diagnose the real failed role
            # under its actual UID, never accept a diagnostic retry as success.
            if (ROOT/"pretest.json").is_file() and not (ROOT/"worker-outbox/bundle").exists():
                role = "release"
                fn = "sign_worker_role"
            elif (ROOT/"test-evidence.json").is_file() and not (ROOT/"approval-outbox/receipt.json").exists():
                role = "approval"
                fn = "sign_approval_role"
            else:
                raise
            diagnostic = role_command(role,
                "import traceback;from ops.worker import coordinator as co;"
                "exec('try:\\n co."+fn+"(co.load_policy())\\nexcept Exception:\\n traceback.print_exc()')")
            print("FIXTURE ROLE DIAGNOSTIC",role,diagnostic.stderr[-4000:].decode("utf-8","replace"),flush=True)
            raise
    require(prepared["status"]=="SIGNED_CANDIDATE_READY" and observed.call_count==4,
            "actual coordinator local pretest role signing and ready marker")
    receipt = json.loads((ROOT/"ready/receipt.json").read_bytes())
    require(receipt["ci"]==identity,"actual approval signer bound exact fixture CI identity")
    plan = attestation_plan.plan_candidate(repo,previous,ROOT/"candidate",gate.RELEASE_SIGNERS,
        anchor=anchor,charter_sha256=charter,expected_head=head)
    result = supervisor.supervise("deploy")
    require(result["status"] == "ACTIVATED" and result["baseline_advanced"], "real signed activation and rotation")
    require(releases.verify_bundle(previous, gate.RELEASE_SIGNERS)["commit"] == head, "new baseline verified")
    bare = repo
    repo = worktree
    advance()
    write(repo / "src/pve_deepaudit/analysis_projected.py", b"def advise(data): return None\n", 0o644)
    bad_head = commit(repo)
    git(bare,"fetch","--no-tags",str(repo),"refs/heads/main:refs/heads/main")
    protected_tree(bare)
    repo = bare
    bad = prepare_candidate(repo, previous, bad_head, release_key, approval_key, anchor, charter)
    result = supervisor.supervise("deploy")
    require(result["status"] == "RECOVERED" and result["resume_allowed"], "broken advisory rejected; signed baseline recovered")
    require(os.readlink(WORKER / "active") == "versions/" + plan["to_release"], "previous active pointer preserved")
    require(not (WORKER / recovery.JOURNAL).exists(), "durable journal cleared after verified recovery")
    # Simulate an interrupted transition using real signed staged files,
    # the real updater UID, durable journal, and atomic pointer replacement.
    # This is not a power-cut experiment or a claim of physical disk durability.
    role_command("updater",
        "import os;from pathlib import Path;from ops.worker import recovery,autodeploy as gate;"
        "root=gate.WORKER_ROOT;old,new,od,nd=sys.argv[1:];"
        "recovery.write_pending(root,recovery.transition(old,new,od,nd));"
        "link=root/'.ci-interrupted-pointer';link.symlink_to('versions/'+new);"
        "os.replace(link,root/'active');recovery.sync_dir(root)",
        plan["to_release"], bad["to_release"], plan["manifest_sha256"], bad["manifest_sha256"])
    require(os.readlink(WORKER / "active") == "versions/" + bad["to_release"]
            and (WORKER / recovery.JOURNAL).is_file(), "real interrupted transition fixture staged")
    result = supervisor.supervise("recover")
    require(result["status"] == "RECOVERED" and result["resume_allowed"]
            and os.readlink(WORKER / "active") == "versions/" + plan["to_release"]
            and not (WORKER / recovery.JOURNAL).exists(), "actual signed pointer rollback and journal recovery")
    try:
        releases.verify_bundle(previous, gate.ROOT_RELEASE_SIGNERS)
    except ValueError:
        require(True, "actual cross-trust signature rejected")
    else:
        raise RuntimeError("Worker signature accepted by root trust")
    print(json.dumps({"status":"NON_PRODUCTION_RUNTIME_VERIFIED_BOUNDED",
        "actual_bwrap":True,"actual_ephemeral_signatures":True,"actual_supervisor":True,
        "actual_activation":True,"actual_rollback":True,"actual_baseline_rotation":True,
        "actual_pre_activation_rejection":True,"actual_interrupted_pointer_recovery":True,
        "actual_power_loss_test":False,"actual_private_report_handoff":True,
        "actual_local_coordinator_signing":True,"remote_ci_fixture_only":True,
        "fixture_ci_claims":True,"operator_setup_verified":False,"live_host_verified":False,
        "installation_authorized":False,"predeploy_p0_complete":False}), flush=True)


if __name__ == "__main__":
    main()
