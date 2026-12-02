"""Durable worker transition journal; no host service or arbitrary execution."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from ops.worker import autodeploy as gate

SCHEMA = "pve-deepaudit-worker-transition-v1"
JOURNAL = "transition.json"


def transition(old: str, new: str, old_digest: str, new_digest: str) -> dict:
    if (any(type(x) is not str or not gate.RELEASE_ID.fullmatch(x) for x in (old, new)) or
            any(type(x) is not str or not gate.SHA64.fullmatch(x) for x in
                (old_digest, new_digest)) or
            gate._version_tuple(new) <= gate._version_tuple(old)):
        raise gate.DeploymentDenied("Invalid transition identity")
    return {"schema": SCHEMA, "old": old, "new": new,
            "old_digest": old_digest, "new_digest": new_digest}


def _validate(record: dict) -> dict:
    if (type(record) is not dict or set(record) !=
            {"schema", "old", "new", "old_digest", "new_digest"} or
            record["schema"] != SCHEMA):
        raise gate.DeploymentDenied("Invalid transition journal")
    return transition(record["old"], record["new"], record["old_digest"],
                      record["new_digest"])


def sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_pending(root: Path) -> dict | None:
    path = root / JOURNAL
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise gate.DeploymentDenied("Untrusted transition journal")
    return _validate(gate._strict_json(gate._regular_bytes(path, 4096), 4096))


def require_idle(root: Path) -> None:
    if read_pending(root) is not None:
        raise gate.DeploymentDenied("Incomplete transition; recovery required")


def write_pending(root: Path, record: dict) -> None:
    """Caller holds the exclusive deployment/audit lock. Durable before switch."""
    record = _validate(record)
    require_idle(root)
    raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    path = root / JOURNAL
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    sync_dir(root)


def finish(root: Path, record: dict) -> None:
    if read_pending(root) != _validate(record):
        raise gate.DeploymentDenied("Transition changed; refusing resume")
    (root / JOURNAL).unlink()
    sync_dir(root)


def recover_locked(root: Path, health_check) -> dict:
    """Restore the old signed pointer if a transition did not durably finish.

    Caller holds the fixed deployment/audit lease. Unknown/tampered state
    remains blocked; no service is started or stopped.
    """
    record = read_pending(root)
    if record is None:
        active = gate._current(root)
        digest = gate._verified_digest(root / "versions" / active, active)
        healthy = gate._healthy(health_check, active, digest, "rollback")
        return {"status": "IDLE" if healthy else "RECOVERY_BLOCKED",
                "resume_allowed": healthy}
    old, new = record["old"], record["new"]
    prior = root / "versions" / old
    active = gate._current(root)
    if (active not in {old, new} or
            gate._verified_digest(prior, old) != record["old_digest"]):
        raise gate.DeploymentDenied("Recovery baseline not trusted")
    if active == new:
        pointer = root / (".recover-" + new)
        # A stale temporary pointer is not trusted or followed.
        if pointer.exists() or pointer.is_symlink():
            info = pointer.lstat()
            if (not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or
                    os.readlink(pointer) != "versions/" + old):
                raise gate.DeploymentDenied("Recovery pointer collision")
            pointer.unlink()
            sync_dir(root)
        os.symlink("versions/" + old, pointer)
        try:
            os.replace(pointer, root / "active")
            sync_dir(root)
        finally:
            if pointer.is_symlink():
                pointer.unlink()
    if (gate._current(root) != old or
            not gate._healthy(health_check, old, record["old_digest"], "rollback") or
            gate._current(root) != old or
            gate._verified_digest(prior, old) != record["old_digest"]):
        return {"status": "RECOVERY_BLOCKED", "resume_allowed": False}
    finish(root, record)
    return {"status": "RECOVERED", "resume_allowed": True, "active": old}


def deploy_durable(bundle: Path, receipt: Path, signature: Path, *,
                   health_check, root: Path = gate.WORKER_ROOT) -> dict:
    """Source contract for the protected updater, not a public deployment CLI."""
    with gate._deployment_lock(root):
        require_idle(root)
        check = gate.check_candidate(bundle, receipt, signature, root=root)
        old, new = check["from"], check["to"]
        od, nd = check["from_manifest_sha256"], check["manifest_sha256"]
        if (gate._verified_digest(root / "versions" / old, old) != od or
                not gate._healthy(health_check, old, od, "baseline")):
            raise gate.DeploymentDenied("Previous release unhealthy")
        record = transition(old, new, od, nd)
        write_pending(root, record)

        def preactivate(release, digest):
            if not gate._healthy(health_check, release, digest, "pre_activate"):
                raise gate.DeploymentDenied("Candidate health failed")
            # Persist staged files/directories before pointer activation.
            for current, dirs, files in os.walk(root / "versions" / new, topdown=False):
                for name in files:
                    fd = os.open(Path(current) / name, os.O_RDONLY | os.O_NOFOLLOW)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                sync_dir(Path(current))
            sync_dir(root / "versions")

        try:
            result = gate._stage_switch(bundle, check, root, preactivate)
            sync_dir(root)
            if (gate._current(root) == new and
                    gate._verified_digest(root / "versions" / new, new) == nd and
                    gate._healthy(health_check, new, nd, "post_activate") and
                    gate._current(root) == new and
                    gate._verified_digest(root / "versions" / new, new) == nd):
                finish(root, record)
                return {**result, "status": "ACTIVATED", "resume_allowed": True}
        except (OSError, ValueError):
            pass
        return recover_locked(root, health_check)


def recover(root: Path = gate.WORKER_ROOT, *, health_check) -> dict:
    with gate._deployment_lock(root):
        return recover_locked(root, health_check)
