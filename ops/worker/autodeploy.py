#!/usr/bin/env python3
"""v0.5.41 policy-enforced non-root worker release gate.

Not a host updater. This controller must be installed separately in an
operator-protected location and run by a dedicated non-root worker account.
It never invokes an audit, systemctl, a privileged broker, or a shell.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from pve_deepaudit.release_management import verify_bundle

POLICY_PATH = Path("/etc/pve-deepaudit/worker-autodeploy-policy.json")
ROOT_RELEASE_SIGNERS = Path("/etc/pve-deepaudit/release-allowed-signers")
RELEASE_SIGNERS = Path("/etc/pve-deepaudit/worker-release-signers")
APPROVAL_SIGNERS = Path("/etc/pve-deepaudit/worker-approval-signers")
WORKER_ROOT = Path("/var/lib/pve-deepaudit/worker")
APPROVAL_ID = "pve-deepaudit-worker-approval"
SCHEMA = "pve-deepaudit-worker-autodeploy-approval-v2"
POLICY_SCHEMA = "pve-deepaudit-worker-autodeploy-policy-v1"
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA64 = re.compile(r"[0-9a-f]{64}\Z")
RELEASE_ID = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{12}\Z")
LEVELS = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}
MAX_RECEIPT = 65536
MAX_CHANGED = 500
# Never auto-promote changes to the authority/control plane, even if CI passes.
FORBIDDEN_PREFIXES = (
    "ops/host/", "ops/broker/", "ops/ssh/", "ops/worker/",
    "deploy/host/", "proxmox/host/",
)
METADATA_FILE = "src/pve_deepaudit/__init__.py"


class DeploymentDenied(ValueError):
    """Fail-closed policy decision without exposing paths or raw evidence."""


def _object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DeploymentDenied("Duplicate JSON member")
        result[key] = value
    return result


def _strict_json(data: bytes, limit: int) -> dict:
    if not 0 < len(data) <= limit:
        raise DeploymentDenied("JSON exceeds size policy")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_object_pairs)
    except (ValueError, UnicodeError) as exc:
        raise DeploymentDenied("Invalid JSON") from None
    if type(value) is not dict:
        raise DeploymentDenied("JSON object required")
    return value


def _regular_bytes(path: Path, cap: int) -> bytes:
    if path.is_symlink():
        raise DeploymentDenied("Linked input denied")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= cap:
            raise DeploymentDenied("Invalid input file")
        data = os.read(fd, cap + 1)
        if len(data) != meta.st_size:
            raise DeploymentDenied("Changed input file")
        return data
    finally:
        os.close(fd)


def _trusted_root_file(path: Path) -> None:
    """File and all parent directories must be root-owned and non-writable."""
    if not path.is_absolute():
        raise DeploymentDenied("Trust file must be absolute")
    for parent in (path, *path.parents):
        meta = parent.lstat()
        expected = stat.S_ISREG if parent == path else stat.S_ISDIR
        if (not expected(meta.st_mode) or meta.st_uid != 0 or
                stat.S_IMODE(meta.st_mode) & 0o022):
            raise DeploymentDenied("Untrusted policy or signer ownership")


def _worker_dirs(root: Path) -> None:
    if root != WORKER_ROOT:
        raise DeploymentDenied("Worker destination is not pinned")
    uid = os.geteuid()
    if uid == 0 or os.environ.get("SSH_ORIGINAL_COMMAND") is not None:
        raise DeploymentDenied("Automatic worker deploy requires unprivileged local runner")
    for parent in (root, *root.parents):
        meta = parent.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or
                (parent != root and meta.st_uid != 0) or
                stat.S_IMODE(meta.st_mode) & 0o022):
            raise DeploymentDenied("Unsafe worker directory ancestor")
    for directory in (root, root / "versions"):
        meta = directory.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != uid or
                stat.S_IMODE(meta.st_mode) != 0o700):
            raise DeploymentDenied("Worker directory must be owner-only")
    if (root / "versions").is_symlink():
        raise DeploymentDenied("Linked worker directory")


def load_policy() -> dict:
    _trusted_root_file(POLICY_PATH)
    policy = _strict_json(_regular_bytes(POLICY_PATH, MAX_RECEIPT), MAX_RECEIPT)
    if (set(policy) != {"schema", "enabled", "worker_root", "release_signers",
                        "approval_signers", "max_level", "auto_activate"} or
            policy["schema"] != POLICY_SCHEMA or policy["enabled"] is not True or
            policy["auto_activate"] is not True or policy["max_level"] != "L2" or
            policy["worker_root"] != str(WORKER_ROOT) or
            policy["release_signers"] != str(RELEASE_SIGNERS) or
            policy["approval_signers"] != str(APPROVAL_SIGNERS)):
        raise DeploymentDenied("Worker policy not approved")
    _check_signer_sets()
    return policy



def _check_signer_sets() -> None:
    _trusted_root_file(ROOT_RELEASE_SIGNERS)
    _trusted_root_file(RELEASE_SIGNERS)
    _trusted_root_file(APPROVAL_SIGNERS)
    def public_keys(data: bytes, principal: str) -> set[bytes]:
        try:
            source = data.decode("ascii")
            result = set()
            for line in source.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                fields = line.split(maxsplit=3)
                if (len(fields) < 3 or fields[0] != principal or
                        fields[1] != "ssh-ed25519"):
                    raise DeploymentDenied("Unexpected allowed-signers entry")
                key = base64.b64decode(fields[2], validate=True)
                if not key or base64.b64encode(key).decode("ascii") != fields[2]:
                    raise DeploymentDenied("Noncanonical signer key")
                result.add(key)
            return result
        except (UnicodeError, ValueError):
            raise DeploymentDenied("Invalid signer encoding") from None
    release_keys = public_keys(_regular_bytes(RELEASE_SIGNERS, 32768),
                               "pve-deepaudit-release")
    approval_keys = public_keys(_regular_bytes(APPROVAL_SIGNERS, 32768),
                                APPROVAL_ID)
    root_keys = public_keys(_regular_bytes(ROOT_RELEASE_SIGNERS, 32768),
                            "pve-deepaudit-release")
    if (not root_keys or not release_keys or not approval_keys or
            root_keys & release_keys or root_keys & approval_keys or
            release_keys & approval_keys):
        raise DeploymentDenied("Root, worker release and approval keys must differ")


def _valid_path(path: str) -> bool:
    return (
        type(path) is str and 1 <= len(path) <= 200 and
        "\\" not in path and "\x00" not in path and
        not path.startswith("/") and
        all(re.fullmatch(r"[A-Za-z0-9_.-]+", part) and
            part not in {".", ".."} for part in path.split("/"))
    )


def path_level(path: str) -> int:
    if any(path.startswith(prefix) for prefix in FORBIDDEN_PREFIXES):
        return 4
    if (path in {"AGENTS.md", "pyproject.toml",
                 "docs/PROJECT_CHARTER.md",
                 "docs/audits/STANDING_AUTHORIZATION_AUTODEPLOY_V0541.md"} or
            path.startswith("docs/governance/") or path.startswith(".github/") or
            path.startswith("src/pve_deepaudit/data/") or
            path in {"src/pve_deepaudit/privileged_broker.py",
                     "src/pve_deepaudit/ssh_gateway.py",
                     "src/pve_deepaudit/command.py",
                     "src/pve_deepaudit/safeio.py",
                     "src/pve_deepaudit/release_management.py",
                     "src/pve_deepaudit/cli.py"}):
        return 3
    if path == METADATA_FILE:
        return 3  # Version-only exception is checked against both signed bundles.
    if re.fullmatch(r"src/pve_deepaudit/worker_(?:probe|collector)_[A-Za-z0-9_]+\.py", path):
        return 2
    if re.fullmatch(r"src/pve_deepaudit/(?:analysis|report)_[A-Za-z0-9_]+\.py", path):
        return 1
    if (path.startswith("docs/reports/") or
            path.startswith("docs/audits/") or
            re.fullmatch(r"tests/test_[A-Za-z0-9_]+\.py", path) or
            path == "README.md"):
        return 0
    return 3  # New/unknown executable or policy path is not automatically safe.


def classify_changes(changes: list[dict], *, version_only: bool = False) -> dict:
    if type(changes) is not list or not 1 <= len(changes) <= MAX_CHANGED:
        raise DeploymentDenied("Invalid changed-file inventory")
    seen = set()
    highest = 0
    counts = {label: 0 for label in LEVELS}
    for change in changes:
        if (type(change) is not dict or
                set(change) != {"path", "status"} or
                change["status"] not in {"A", "M", "D"} or
                not _valid_path(change["path"]) or change["path"] in seen):
            raise DeploymentDenied("Untrusted changed-file entry")
        path = change["path"]
        seen.add(path)
        grade = (0 if path == METADATA_FILE and version_only and
                 change["status"] == "M" else path_level(path))
        highest = max(highest, grade)
        counts["L" + str(grade)] += 1
    return {"level": "L" + str(highest), "automatic": highest <= 2,
            "counts": counts, "changed_count": len(changes)}


def _manifest(bundle: Path) -> tuple[dict, bytes]:
    raw = _regular_bytes(bundle / "manifest.json", 262144)
    value = _strict_json(raw, 262144)
    return value, raw


def _release_diff(previous: Path, candidate: Path) -> tuple[list[dict], bool]:
    old, _ = _manifest(previous)
    new, _ = _manifest(candidate)
    def hashes(data):
        return {entry["path"]: entry["sha256"] for entry in data["files"]}
    before, after = hashes(old), hashes(new)
    changed = [{"path": name, "status": "A" if name not in before else
                "D" if name not in after else "M"}
               for name in sorted(before.keys() | after.keys())
               if before.get(name) != after.get(name)]
    # entrypoint.py is exact and constant in release_management. It may not change.
    if any(item["path"] == "entrypoint.py" for item in changed):
        raise DeploymentDenied("Pinned launcher changed")
    old_init = _regular_bytes(previous / METADATA_FILE, 3_000_000)
    new_init = _regular_bytes(candidate / METADATA_FILE, 3_000_000)
    old_version, new_version = old["version"], new["version"]
    version_only = (
        old_init.replace(('__version__ = "' + old_version + '"').encode(),
                         b'__version__ = "<PINNED>"') ==
        new_init.replace(('__version__ = "' + new_version + '"').encode(),
                         b'__version__ = "<PINNED>"')
    )
    if not version_only and not any(x["path"] == METADATA_FILE for x in changed):
        raise DeploymentDenied("Package version mismatch")
    return changed, version_only


def _verify_approval(raw: bytes, signature: Path) -> None:
    try:
        result = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(APPROVAL_SIGNERS),
             "-I", APPROVAL_ID, "-n", APPROVAL_ID, "-s", str(signature)],
            input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise DeploymentDenied("Independent approval signature unavailable") from None
    if result.returncode:
        raise DeploymentDenied("Independent approval signature invalid")


def _utc(value: str) -> datetime:
    if type(value) is not str or not re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value):
        raise DeploymentDenied("Invalid approval timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except ValueError:
        raise DeploymentDenied("Invalid approval timestamp") from None


def _current(root: Path) -> str:
    pointer = root / "active"
    if not pointer.is_symlink():
        raise DeploymentDenied("Operator-bootstrapped active release required")
    info = pointer.lstat()
    if info.st_uid != os.geteuid():
        raise DeploymentDenied("Untrusted active pointer owner")
    target = os.readlink(pointer)
    if not target.startswith("versions/") or not RELEASE_ID.fullmatch(target[9:]):
        raise DeploymentDenied("Untrusted active pointer")
    return target[9:]


def _version_tuple(release_id: str) -> tuple[int, int, int]:
    if type(release_id) is not str or not RELEASE_ID.fullmatch(release_id):
        raise DeploymentDenied("Invalid release identity")
    return tuple(int(x) for x in release_id[1:].split("-")[0].split("."))


CI_STATUS = {"python311": "success", "python313": "success", "security": "success"}
CI_JOB_NAMES = ("Python unittest (3.11)", "Python unittest (3.13)")


def validate_ci_identity(value: dict, candidate_sha: str) -> None:
    """Closed signed CI evidence contract; status-only v1 is not accepted."""
    if (type(value) is not dict or
            set(value) != set(CI_STATUS) | {"head_sha", "run_id", "run_attempt", "job_ids"} or
            type(candidate_sha) is not str or not SHA40.fullmatch(candidate_sha) or
            value["head_sha"] != candidate_sha or
            any(value[k] != v for k, v in CI_STATUS.items()) or
            any(type(value[k]) is not int or value[k] <= 0
                for k in ("run_id", "run_attempt")) or
            type(value["job_ids"]) is not dict or set(value["job_ids"]) != set(CI_JOB_NAMES) or
            any(type(v) is not int or v <= 0 for v in value["job_ids"].values()) or
            len(set(value["job_ids"].values())) != len(CI_JOB_NAMES)):
        raise DeploymentDenied("Exact CI identity missing or mismatched")


def _check_approval_window(issued_at: str, expires_at: str) -> None:
    start, end = _utc(issued_at), _utc(expires_at)
    now = datetime.now(timezone.utc)
    if not (start <= now < end and
            start < end <= start + timedelta(minutes=15)):
        raise DeploymentDenied("Approval expired or outside bounded validity")


def check_candidate(bundle: Path, receipt: Path, signature: Path,
                    *, root: Path = WORKER_ROOT) -> dict:
    load_policy()
    _worker_dirs(root)
    current = _current(root)
    prior = root / "versions" / current
    base = verify_bundle(prior, RELEASE_SIGNERS)
    future = verify_bundle(bundle, RELEASE_SIGNERS)
    if base["release_id"] != current or future["version"] == base["version"]:
        raise DeploymentDenied("Invalid baseline version")
    if _version_tuple(future["release_id"]) <= _version_tuple(current):
        raise DeploymentDenied("Worker release must advance monotonically")
    if (root / "versions" / future["release_id"]).exists():
        raise DeploymentDenied("Release already staged")
    approval_bytes = _regular_bytes(receipt, MAX_RECEIPT)
    _verify_approval(approval_bytes, signature)
    approval = _strict_json(approval_bytes, MAX_RECEIPT)
    expected_keys = {"schema", "from_release", "to_release", "manifest_sha256",
                     "changes", "ci", "issued_at", "expires_at"}
    if (set(approval) != expected_keys or approval["schema"] != SCHEMA or
            approval["from_release"] != current or
            approval["to_release"] != future["release_id"]):
        raise DeploymentDenied("Approval not bound to selected transition")
    _, manifest_bytes = _manifest(bundle)
    if (type(approval["manifest_sha256"]) is not str or
            not SHA64.fullmatch(approval["manifest_sha256"]) or
            hashlib.sha256(manifest_bytes).hexdigest() != approval["manifest_sha256"]):
        raise DeploymentDenied("Approval not bound to artifact manifest")
    validate_ci_identity(approval["ci"], future["commit"])
    _check_approval_window(approval["issued_at"], approval["expires_at"])
    true_diff, version_only = _release_diff(prior, bundle)
    decision = classify_changes(approval["changes"], version_only=version_only)
    approved_entries = {x["path"]: x["status"] for x in approval["changes"]}
    if not true_diff or any(approved_entries.get(x["path"]) != x["status"]
                            for x in true_diff):
        raise DeploymentDenied("Signed approval omits actual release changes")
    if not decision["automatic"]:
        raise DeploymentDenied("Change requires operator review")
    return {"approved": True, "level": decision["level"],
            "to": future["release_id"], "from": current,
            "changed_count": decision["changed_count"], "signed": True,
            "manifest_sha256": approval["manifest_sha256"],
            "approval_issued_at": approval["issued_at"],
            "approval_expires_at": approval["expires_at"],
            "from_manifest_sha256": hashlib.sha256(
                _regular_bytes(prior / "manifest.json", 262144)).hexdigest(),
            "host_or_broker_modified": False}


@contextmanager
def _deployment_lock(root: Path):
    lock = root / ".worker-deploy.lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o600):
            raise DeploymentDenied("Untrusted deployment lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeploymentDenied("Another worker deploy is active") from None
        yield
    finally:
        os.close(fd)


def _verified_digest(bundle: Path, release_id: str) -> str:
    raw = _regular_bytes(bundle / "manifest.json", 262144)
    verified = verify_bundle(bundle, RELEASE_SIGNERS)
    if (verified["release_id"] != release_id or
            _regular_bytes(bundle / "manifest.json", 262144) != raw):
        raise DeploymentDenied("Release identity changed")
    return hashlib.sha256(raw).hexdigest()


def _stage_switch(bundle: Path, check: dict, root: Path, before_switch=None) -> dict:
    """Internal primitive; caller holds the exclusive deployment lock."""
    release_id = check["to"]
    dest = root / "versions" / release_id
    stage = Path(tempfile.mkdtemp(prefix=".worker-stage-", dir=root / "versions"))
    temp_link = root / (".worker-active-" + release_id)
    try:
        source = Path(bundle)
        # Candidate inventory and signatures are checked again after copying.
        for current_dir, dirs, files in os.walk(source, followlinks=False):
            current_rel = Path(current_dir).relative_to(source)
            for dirname in dirs:
                (stage / current_rel / dirname).mkdir(mode=0o700)
            for filename in files:
                rel = current_rel / filename
                data = _regular_bytes(source / rel, 3_000_000)
                target = stage / rel
                with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT |
                                      os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                                      0o600), "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
        verified = verify_bundle(stage, RELEASE_SIGNERS)
        if (verified["release_id"] != release_id or
                hashlib.sha256(_regular_bytes(stage / "manifest.json", 262144)).hexdigest() !=
                check["manifest_sha256"]):
            raise DeploymentDenied("Staged release identity or approval digest changed")
        for directory, dirs, files in os.walk(stage, topdown=False):
            for file in files:
                (Path(directory) / file).chmod(0o444)
            for folder in dirs:
                (Path(directory) / folder).chmod(0o555)
        stage.chmod(0o555)
        stage.rename(dest)
        if before_switch is not None:
            before_switch(release_id, check["manifest_sha256"])
            if _verified_digest(dest, release_id) != check["manifest_sha256"]:
                raise DeploymentDenied("Staged release changed after health check")
        # Recheck active lease before atomic pointer replacement.
        if _current(root) != check["from"]:
            raise DeploymentDenied("Active release changed during deployment")
        os.symlink("versions/" + release_id, temp_link)
        # The signed window must still be current after staging and health.
        _check_approval_window(check["approval_issued_at"], check["approval_expires_at"])
        os.replace(temp_link, root / "active")
        return {**check, "activated": True, "service_restarted": False,
                "host_configuration_changed": False}
    finally:
        if temp_link.is_symlink():
            temp_link.unlink()
        if stage.exists():
            for directory, dirs, files in os.walk(stage, topdown=False):
                for file in files:
                    (Path(directory) / file).chmod(0o600)
                for folder in dirs:
                    (Path(directory) / folder).chmod(0o700)
            stage.chmod(0o700)
            shutil.rmtree(stage)


def deploy_candidate(bundle: Path, receipt: Path, signature: Path,
                     *, root: Path = WORKER_ROOT) -> dict:
    """Legacy source primitive: no runtime supervision. Not production activation."""
    with _deployment_lock(root):
        check = check_candidate(bundle, receipt, signature, root=root)
        return _stage_switch(bundle, check, root)


def _healthy(health_check, release: str, digest: str, phase: str) -> bool:
    # The callable must be supplied by a separately installed trusted supervisor.
    # Candidate Python, stdout and caller-supplied PASS JSON are not that supervisor.
    try:
        result = health_check(release, digest, phase)
    except Exception:
        return False
    return (type(result) is dict and
            set(result) == {"release_id", "manifest_sha256", "phase", "healthy"} and
            result["release_id"] == release and
            result["manifest_sha256"] == digest and
            result["phase"] == phase and result["healthy"] is True)


def deploy_candidate_checked(bundle: Path, receipt: Path, signature: Path,
                             *, health_check, root: Path = WORKER_ROOT) -> dict:
    """Health-gated source contract for a pinned, isolated runtime supervisor.

    The supervisor MUST drain concurrent audits, bound/contain all health
    execution and deny untrusted runtime access to updater state. This helper
    never executes candidate code or starts services; crash/power-loss recovery
    requires a separate durable supervisor contract before production use.
    """
    with _deployment_lock(root):
        check = check_candidate(bundle, receipt, signature, root=root)
        old, new = check["from"], check["to"]
        old_digest, new_digest = check["from_manifest_sha256"], check["manifest_sha256"]
        previous = root / "versions" / old
        if _verified_digest(previous, old) != old_digest:
            raise DeploymentDenied("Prior signed release changed")
        if not _healthy(health_check, old, old_digest, "baseline"):
            raise DeploymentDenied("Previous release health is unverified")

        def preactivate(release, digest):
            if not _healthy(health_check, release, digest, "pre_activate"):
                raise DeploymentDenied("Candidate health is unverified")

        result = _stage_switch(bundle, check, root, preactivate)
        try:
            healthy = (_current(root) == new and
                       _verified_digest(root / "versions" / new, new) == new_digest and
                       _healthy(health_check, new, new_digest, "post_activate") and
                       _current(root) == new and
                       _verified_digest(root / "versions" / new, new) == new_digest)
        except (OSError, ValueError):
            healthy = False
        if healthy:
            return {**result, "status": "ACTIVATED", "resume_allowed": True}
        if (_current(root) != new or
                _verified_digest(previous, old) != old_digest):
            raise DeploymentDenied("Recovery state untrusted; operator intervention required")
        rollback = root / (".worker-rollback-" + old)
        os.symlink("versions/" + old, rollback)
        try:
            os.replace(rollback, root / "active")
        finally:
            if rollback.is_symlink():
                rollback.unlink()
        recovered = (_healthy(health_check, old, old_digest, "rollback") and
                     _current(root) == old and
                     _verified_digest(previous, old) == old_digest)
        return {**result, "activated": False,
                "status": "ROLLED_BACK" if recovered else "ROLLBACK_UNHEALTHY",
                "resume_allowed": recovered}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Non-root signed worker deploy gate")
    parser.add_argument("action", choices=("classify", "check", "deploy"))
    parser.add_argument("--changes", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--signature", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "classify":
            if args.changes is None or any(
                    x is not None for x in (args.bundle, args.receipt, args.signature)):
                raise DeploymentDenied("Classify requires only change inventory")
            changes = _strict_json(_regular_bytes(args.changes, MAX_RECEIPT),
                                   MAX_RECEIPT)
            if set(changes) != {"changes"}:
                raise DeploymentDenied("Unexpected change inventory schema")
            result = classify_changes(changes["changes"])
        else:
            if (args.changes is not None or
                    any(x is None for x in (args.bundle, args.receipt, args.signature))):
                raise DeploymentDenied("Signed candidate inputs required")
            if args.action == "deploy":
                raise DeploymentDenied("Protected health supervisor required; direct activation disabled")
            result = check_candidate(args.bundle, args.receipt, args.signature)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (DeploymentDenied, OSError, ValueError) as exc:
        # No raw exception detail or sensitive paths in model-facing response.
        print(json.dumps({"approved": False, "status": "DENIED",
                          "reason": "verification_or_policy_failure"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
