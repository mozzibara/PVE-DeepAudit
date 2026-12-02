"""Operator-pinned, disabled-by-default independent release coordinator.

Only a reviewed, root-protected installation may run this code. It creates
a candidate and signed approval, NOT a privileged release or host change.
The independent test/runtime/signing processes run as separate host UIDs.
No untrusted command/path input or network-facing service is provided.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from ops.worker import approval_issuer as issuer, attestation_plan as plan
from ops.worker import autodeploy as gate, isolated_runner, pipeline, recovery, credentials

ROOT = issuer.ROOT
POLICY = Path("/etc/pve-deepaudit/pipeline-policy.json")
TRUSTED = Path("/opt/pve-deepaudit-trusted")
ROLE_ENTRY = TRUSTED / "role_entry.py"
TOKEN = Path("/etc/pve-deepaudit/github-read-token")
ASKPASS = TRUSTED / "git-askpass"
SCHEMA = "pve-deepaudit-pipeline-policy-v1"
TEST_SCHEMA = "pve-deepaudit-fixed-test-policy-v1"
PRETEST_SCHEMA = "pve-deepaudit-pre-sign-test-v2"
ROLES = ("test", "runtime", "release", "approval", "updater")
FMT = "%Y-%m-%dT%H:%M:%SZ"
URL = "https://github.com/mozzibara/PVE-DeepAudit.git"


def validate_policy(policy: dict) -> dict:
    required = {"schema", "enabled", "anchor", "charter_sha256", "test_policy_sha256",
                *(r + "_" + x for r in ROLES for x in ("uid", "gid"))}
    if (type(policy) is not dict or set(policy) != required or
            policy["schema"] != SCHEMA or policy["enabled"] is not True):
        raise gate.DeploymentDenied("Independent pipeline disabled")
    for field, regex in (("anchor", gate.SHA40), ("charter_sha256", gate.SHA64),
                         ("test_policy_sha256", gate.SHA64)):
        if type(policy[field]) is not str or not regex.fullmatch(policy[field]):
            raise gate.DeploymentDenied("Unpinned pipeline policy")
    for kind in ("uid", "gid"):
        ids = [policy[role + "_" + kind] for role in ROLES]
        if any(type(x) is not int or x <= 0 for x in ids) or len(set(ids)) != len(ids):
            raise gate.DeploymentDenied("Role identities must be distinct non-root IDs")
    return dict(policy)


def load_policy() -> dict:
    gate._trusted_root_file(ROLE_ENTRY)
    issuer._protected_dir(TRUSTED / "ops", recursive=True)
    issuer._protected_dir(TRUSTED / "src", recursive=True)
    issuer._protected_dir(ROOT)
    if os.environ.get("SSH_ORIGINAL_COMMAND") is not None:
        raise gate.DeploymentDenied("Local protected role required")
    return validate_policy(gate._strict_json(issuer._root_bytes(POLICY, 65536), 65536))


def rootfs_digest(rootfs: Path) -> str:
    """Hash reviewed dedicated filesystem without following its symlinks."""
    isolated_runner._check_rootfs(rootfs)
    digest = hashlib.sha256()
    count, total = 0, 0
    for current, directories, files in os.walk(rootfs, followlinks=False):
        for name in sorted(directories + files):
            child = Path(current) / name
            info = child.lstat()
            count += 1
            if (count > 200_000 or info.st_uid != 0 or info.st_gid != 0 or
                    (not stat.S_ISLNK(info.st_mode) and
                     info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID))):
                raise gate.DeploymentDenied("Untrusted rootfs inventory")
            if stat.S_ISLNK(info.st_mode):
                payload = os.readlink(child).encode("utf-8", "strict")
            elif stat.S_ISDIR(info.st_mode):
                payload = b""
            elif stat.S_ISREG(info.st_mode):
                total += info.st_size
                if total > 3_000_000_000 or info.st_size > 256_000_000:
                    raise gate.DeploymentDenied("Rootfs size limit")
                h = hashlib.sha256()
                with child.open("rb") as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        h.update(block)
                payload = h.digest()
            else:
                raise gate.DeploymentDenied("Special rootfs file denied")
            entry = [child.relative_to(rootfs).as_posix(), info.st_mode,
                     hashlib.sha256(payload).hexdigest()]
            digest.update(json.dumps(entry, separators=(",", ":")).encode("utf-8") + b"\n")
        directories.sort()
    return digest.hexdigest()


def verify_test_policy(policy: dict) -> dict:
    raw = issuer._root_bytes(ROOT / "test-policy.json", 65536)
    if hashlib.sha256(raw).hexdigest() != policy["test_policy_sha256"]:
        raise gate.DeploymentDenied("Independent test policy drift")
    fixed = gate._strict_json(raw, 65536)
    if (set(fixed) != {"schema", "fixed_suite_sha256", "rootfs_sha256"} or
            fixed["schema"] != TEST_SCHEMA or
            fixed["fixed_suite_sha256"] != pipeline.fixed_suite_digest(isolated_runner.FIXED) or
            fixed["rootfs_sha256"] != rootfs_digest(isolated_runner.ROOTFS)):
        raise gate.DeploymentDenied("Pinned suite or rootfs drift")
    return fixed


def read_token() -> str | None:
    if not TOKEN.exists() and not TOKEN.is_symlink():
        return None
    info = TOKEN.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or
            info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise gate.DeploymentDenied("Read token not root-private")
    try:
        return credentials.parse(issuer._root_bytes(TOKEN, credentials.MAX_FILE_BYTES))
    except ValueError:
        raise gate.DeploymentDenied("Read token invalid") from None


@contextmanager
def coordinator_lock():
    if os.geteuid() != 0:
        raise gate.DeploymentDenied("Root-owned coordinator required")
    fd = os.open(ROOT / ".coordinator.lock",
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or
                stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise gate.DeploymentDenied("Untrusted coordinator lease")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise gate.DeploymentDenied("Coordinator busy") from None
        yield
    finally:
        os.close(fd)


def fetch_main(repo: Path, token: str | None) -> str:
    issuer._protected_dir(repo, recursive=True)
    if plan._git(repo, "rev-parse", "--is-bare-repository", limit=32) != b"true\n":
        raise gate.DeploymentDenied("Protected bare Git repository required")
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_TERMINAL_PROMPT": "0"}
    if token is not None:
        gate._trusted_root_file(ASKPASS)
        env["GIT_ASKPASS"] = str(ASKPASS)
    args = ["/usr/bin/git", "--no-replace-objects", "-C", str(repo),
            "-c", "credential.helper=", "-c", "http.followRedirects=false",
            "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
            "-c", "core.hooksPath=/dev/null", "fetch", "--no-tags",
            "--no-recurse-submodules", "--no-write-fetch-head",
            URL, "refs/heads/main:refs/heads/main"]
    try:
        proc = subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=120, umask=0o022, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise gate.DeploymentDenied("Protected main fetch unavailable") from None
    if proc.returncode:
        raise gate.DeploymentDenied("Protected main fetch failed")
    head = plan._git(repo, "rev-parse", "--verify", "refs/heads/main", limit=64).decode("ascii").strip()
    if not gate.SHA40.fullmatch(head):
        raise gate.DeploymentDenied("Main identity invalid")
    return head


def _json_bytes(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def write_new(path: Path, data: bytes, mode: int = 0o444) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as handle:
        os.fchmod(handle.fileno(), mode)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    recovery.sync_dir(path.parent)


def _private_outbox(name: str, uid: int, gid: int) -> Path:
    path = ROOT / name
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid or
            stat.S_IMODE(info.st_mode) != 0o700):
        raise gate.DeploymentDenied("Role outbox not private")
    return path


def _private_key(name: str, uid: int) -> Path:
    path = ROOT / name
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or
            stat.S_IMODE(info.st_mode) not in {0o400, 0o600}):
        raise gate.DeploymentDenied("Role key not private")
    return path


def run_pretest(policy: dict, repo: Path, previous: Path, source: Path,
                head: str, token: str | None) -> dict:
    if os.geteuid() != 0:
        raise gate.DeploymentDenied("Protected test coordinator required")
    pinned = verify_test_policy(policy)
    for path in (repo, previous, source):
        issuer._protected_dir(path, recursive=True)
    pre = pipeline.preclassify(repo, previous, source, gate.RELEASE_SIGNERS,
                               anchor=policy["anchor"], charter_sha256=policy["charter_sha256"],
                               head=head)
    digest = pipeline.package_digest(source)
    ci = pipeline.observe_ci(head, token=token)
    for python in isolated_runner.PYTHON:
        for action in ("probe", "security", "tests"):
            if not isolated_runner.run_fixed(source, python, action,
                    uid=policy["test_uid"], gid=policy["test_gid"]):
                raise gate.DeploymentDenied("Independent candidate test failed")
    for action in ("probe", "health"):
        if not isolated_runner.run_fixed(source, "python311", action,
                uid=policy["runtime_uid"], gid=policy["runtime_gid"]):
            raise gate.DeploymentDenied("Independent runtime probe failed")
    if (verify_test_policy(policy) != pinned or pipeline.package_digest(source) != digest or
            pipeline.preclassify(repo, previous, source, gate.RELEASE_SIGNERS,
                anchor=policy["anchor"], charter_sha256=policy["charter_sha256"],
                head=head) != pre or pipeline.observe_ci(head, token=token) != ci):
        raise gate.DeploymentDenied("Inputs changed during independent tests")
    return {"schema": PRETEST_SCHEMA, "base_commit": pre["base_commit"],
            "candidate_commit": head, "package_sha256": digest,
            "test_policy_sha256": policy["test_policy_sha256"],
            "github_ci": ci, "fixed_tests": dict(issuer.CI),
            "sandbox": dict(issuer.SANDBOX),
            "tested_at": datetime.now(timezone.utc).strftime(FMT)}


def validate_pretest(pre: dict, *, base: str, head: str, package: str,
                     policy_digest: str, now: datetime) -> None:
    if (type(pre) is not dict or set(pre) != {
            "schema", "base_commit", "candidate_commit", "package_sha256",
            "test_policy_sha256", "github_ci", "fixed_tests", "sandbox", "tested_at"} or
            pre["schema"] != PRETEST_SCHEMA or
            pre["base_commit"] != base or pre["candidate_commit"] != head or
            pre["package_sha256"] != package or pre["test_policy_sha256"] != policy_digest or
            pre["fixed_tests"] != issuer.CI or
            type(pre["sandbox"]) is not dict or set(pre["sandbox"]) != set(issuer.SANDBOX) or
            any(v is not True for v in pre["sandbox"].values())):
        raise gate.DeploymentDenied("Pre-sign evidence mismatch")
    gate.validate_ci_identity(pre["github_ci"], head)
    tested = gate._utc(pre["tested_at"])
    if not now - timedelta(hours=1) <= tested <= now:
        raise gate.DeploymentDenied("Pre-sign evidence expired")


def bind_evidence(pre: dict, signed_plan: dict, signed_package_digest: str,
                  policy_digest: str, *, now: datetime) -> dict:
    validate_pretest(pre, base=signed_plan["base_commit"], head=signed_plan["candidate_commit"],
                     package=signed_package_digest, policy_digest=policy_digest, now=now)
    value = {k: v for k, v in pre.items() if k != "package_sha256"}
    value["schema"] = issuer.EVIDENCE_SCHEMA
    value["manifest_sha256"] = signed_plan["manifest_sha256"]
    # Validate the exact approval schema before publishing any evidence.
    issuer.compose_receipt(signed_plan, value, policy_digest, now=now)
    return value


def sign_worker_role(policy: dict) -> None:
    if os.geteuid() != policy["release_uid"] or os.getegid() != policy["release_gid"]:
        raise gate.DeploymentDenied("Wrong Worker release signer identity")
    gate._check_signer_sets()
    repo, previous, source = ROOT / "repository.git", ROOT / "previous", ROOT / "source"
    for path in (repo, previous, source):
        issuer._protected_dir(path, recursive=True)
    pre = gate._strict_json(issuer._root_bytes(ROOT / "pretest.json", 65536), 65536)
    head = plan._git(repo, "rev-parse", "--verify", "refs/heads/main", limit=64).decode("ascii").strip()
    expected = pipeline.preclassify(repo, previous, source, gate.RELEASE_SIGNERS,
        anchor=policy["anchor"], charter_sha256=policy["charter_sha256"], head=head)
    validate_pretest(pre, base=expected["base_commit"], head=head,
                     package=pipeline.package_digest(source),
                     policy_digest=policy["test_policy_sha256"], now=datetime.now(timezone.utc))
    outbox = _private_outbox("worker-outbox", policy["release_uid"], policy["release_gid"])
    key = _private_key("worker-release-key", policy["release_uid"])
    pipeline.build_worker_bundle(repo, previous, source, outbox / "bundle", key,
        gate.RELEASE_SIGNERS, anchor=policy["anchor"], charter_sha256=policy["charter_sha256"], head=head)


def sign_approval_role(policy: dict) -> None:
    if os.geteuid() != policy["approval_uid"] or os.getegid() != policy["approval_gid"]:
        raise gate.DeploymentDenied("Wrong approval signer identity")
    outbox = _private_outbox("approval-outbox", policy["approval_uid"], policy["approval_gid"])
    raw, sig = issuer.issue_from_protected_snapshot()
    write_new(outbox / "receipt.json", raw, 0o400)
    write_new(outbox / "receipt.sig", sig, 0o400)


def run_role(policy: dict, role: str) -> None:
    name = {"release": "worker-sign", "approval": "approval-sign"}.get(role)
    if os.geteuid() != 0 or name is None:
        raise gate.DeploymentDenied("Protected role launch denied")
    try:
        result = subprocess.run(["/usr/bin/python3", "-I", "-B", str(ROLE_ENTRY), name],
            user=policy[role + "_uid"], group=policy[role + "_gid"], extra_groups=[],
            umask=0o077, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"},
            cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise gate.DeploymentDenied("Protected signing role unavailable") from None
    if result.returncode:
        raise gate.DeploymentDenied("Protected signing role failed")


def prepare_release() -> dict:
    """Prepare a single exact signed candidate. Never activates or changes PVE."""
    if os.geteuid() != 0:
        raise gate.DeploymentDenied("Protected root coordinator required")
    policy = load_policy()
    with coordinator_lock():
        gate._check_signer_sets()
        verify_test_policy(policy)
        # Reconcile only a co-located Worker that has durably activated.
        # Separate-host transport requires an independently verified handoff.
        from ops.worker import rotation
        rotation.reconcile_success(policy)
        repo, previous = ROOT / "repository.git", ROOT / "previous"
        issuer._protected_dir(repo, recursive=True)
        issuer._protected_dir(previous, recursive=True)
        source, candidate = ROOT / "source", ROOT / "candidate"
        worker_out = _private_outbox("worker-outbox", policy["release_uid"], policy["release_gid"])
        approval_out = _private_outbox("approval-outbox", policy["approval_uid"], policy["approval_gid"])
        for path in (source, candidate, ROOT / "pretest.json", ROOT / "test-evidence.json",
                     ROOT / "ready", worker_out / "bundle",
                     approval_out / "receipt.json", approval_out / "receipt.sig"):
            if path.exists() or path.is_symlink():
                raise gate.DeploymentDenied("Pending candidate requires reconciliation")
        token = read_token()
        head = fetch_main(repo, token)
        prior = gate.verify_bundle(previous, gate.RELEASE_SIGNERS)
        if not pipeline.package_changed(repo, prior["commit"], head):
            return {"status": "NO_WORKER_PACKAGE_CHANGE", "candidate_commit": head,
                    "deployment_performed": False, "host_modified": False}
        pipeline.materialize_package(repo, head, source)
        pre = run_pretest(policy, repo, previous, source, head, token)
        write_new(ROOT / "pretest.json", _json_bytes(pre))
        run_role(policy, "release")
        pipeline.seal_bundle(worker_out / "bundle", candidate, gate.RELEASE_SIGNERS)
        exact = plan.plan_candidate(repo, previous, candidate, gate.RELEASE_SIGNERS,
            anchor=policy["anchor"], charter_sha256=policy["charter_sha256"], expected_head=head)
        if pipeline.observe_ci(head, token=token) != pre["github_ci"]:
            raise gate.DeploymentDenied("CI moved before approval")
        evidence = bind_evidence(pre, exact, pipeline.package_digest(candidate),
            policy["test_policy_sha256"], now=datetime.now(timezone.utc))
        write_new(ROOT / "test-evidence.json", _json_bytes(evidence))
        run_role(policy, "approval")
        raw = gate._regular_bytes(approval_out / "receipt.json", gate.MAX_RECEIPT)
        sig = gate._regular_bytes(approval_out / "receipt.sig", 8192)
        ready = ROOT / "ready"
        ready.mkdir(mode=0o755)
        ready.chmod(0o755)
        write_new(ready / "receipt.json", raw)
        write_new(ready / "receipt.sig", sig)
        gate._verify_approval(raw, ready / "receipt.sig")
        receipt = gate._strict_json(raw, gate.MAX_RECEIPT)
        if (receipt["manifest_sha256"] != exact["manifest_sha256"] or
                receipt["from_release"] != exact["from_release"] or
                receipt["to_release"] != exact["to_release"] or
                receipt["changes"] != exact["changes"] or
                receipt["ci"] != pre["github_ci"] or receipt["schema"] != gate.SCHEMA or
                pipeline.observe_ci(head, token=token) != pre["github_ci"]):
            raise gate.DeploymentDenied("Approval not bound to prepared candidate")
        write_new(ready / "complete.json", _json_bytes({
            "schema": "pve-deepaudit-ready-candidate-v1",
            "candidate_commit": head, "manifest_sha256": exact["manifest_sha256"],
            "release_id": exact["to_release"]}))
        return {"status": "SIGNED_CANDIDATE_READY", "release_id": exact["to_release"],
                "candidate_commit": head, "host_modified": False,
                "deployment_performed": False}
