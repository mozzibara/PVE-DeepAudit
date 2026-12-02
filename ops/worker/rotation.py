"""Durable coordinator workspace advancement after a successful Worker switch.

The updater journal/active pointer remain authoritative; never auto-advance
the signing baseline while a transition is pending or ambiguous. No deletion
of old releases, and no touching PVE settings or services.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat

from ops.worker import approval_issuer as issuer, autodeploy as gate
from ops.worker import coordinator as co, recovery

JOURNAL = "rotation.json"
SCHEMA = "pve-deepaudit-coordinator-rotation-v1"
ARTIFACTS = ("source", "pretest.json", "test-evidence.json", "ready",
             "worker-outbox", "approval-outbox")


def _identity(bundle: Path) -> tuple[str, str]:
    verified = gate.verify_bundle(bundle, gate.RELEASE_SIGNERS)
    digest = hashlib.sha256(gate._regular_bytes(bundle / "manifest.json", 262144)).hexdigest()
    return verified["release_id"], digest


def _active(policy: dict) -> tuple[str, str]:
    root = gate.WORKER_ROOT
    if (root / recovery.JOURNAL).exists() or (root / recovery.JOURNAL).is_symlink():
        raise gate.DeploymentDenied("Updater transition still pending")
    pointer = root / "active"
    info = pointer.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != policy["updater_uid"]:
        raise gate.DeploymentDenied("Untrusted worker pointer")
    target = os.readlink(pointer)
    if not target.startswith("versions/") or not gate.RELEASE_ID.fullmatch(target[9:]):
        raise gate.DeploymentDenied("Invalid worker pointer")
    actual = _identity(root / target)
    if actual[0] != target[9:]:
        raise gate.DeploymentDenied("Worker identity mismatch")
    return actual


def _move(src: Path, dst: Path) -> None:
    if src.is_symlink() or dst.is_symlink():
        raise gate.DeploymentDenied("Linked rotation artifact")
    if src.exists() and not dst.exists():
        src.rename(dst)
        recovery.sync_dir(src.parent)
        recovery.sync_dir(dst.parent)
    elif src.exists() or not dst.exists():
        raise gate.DeploymentDenied("Ambiguous rotation artifact")


def _record(root: Path) -> dict | None:
    p = root / JOURNAL
    if not p.exists() and not p.is_symlink():
        return None
    value = gate._strict_json(issuer._root_bytes(p, 4096), 4096)
    if (set(value) != {"schema", "old", "new", "old_digest", "new_digest"} or
            value["schema"] != SCHEMA):
        raise gate.DeploymentDenied("Rotation journal invalid")
    recovery.transition(value["old"], value["new"], value["old_digest"], value["new_digest"])
    return value


def reconcile_success(policy: dict) -> bool:
    """Caller holds coordinator lease; resume idempotently after process loss."""
    root = co.ROOT
    if os.geteuid() != 0:
        raise gate.DeploymentDenied("Protected coordinator required")
    issuer._protected_dir(root)
    record = _record(root)
    if record is None:
        candidate = root / "candidate"
        marker = root / "ready" / "complete.json"
        if not candidate.exists() or not marker.exists():
            return False
        current = _active(policy)
        old, od = _identity(root / "previous")
        new, nd = _identity(candidate)
        if current != (new, nd):
            return False  # failed or not yet deployed; preserve all evidence.
        complete = gate._strict_json(issuer._root_bytes(marker, 4096), 4096)
        if (complete.get("schema") != "pve-deepaudit-ready-candidate-v1" or
                complete.get("manifest_sha256") != nd or complete.get("release_id") != new):
            raise gate.DeploymentDenied("Ready marker not bound to active Worker")
        verified = gate.verify_bundle(candidate, gate.RELEASE_SIGNERS)
        if complete.get("candidate_commit") != verified["commit"]:
            raise gate.DeploymentDenied("Ready commit mismatch")
        receipt = root / "ready" / "receipt.json"
        raw = issuer._root_bytes(receipt, gate.MAX_RECEIPT)
        gate._verify_approval(raw, root / "ready" / "receipt.sig")
        signed = gate._strict_json(raw, gate.MAX_RECEIPT)
        if (signed.get("from_release") != old or signed.get("to_release") != new or
                signed.get("manifest_sha256") != nd):
            raise gate.DeploymentDenied("Activation not bound to signed transition")
        record = {**recovery.transition(old, new, od, nd), "schema": SCHEMA}
        co.write_new(root / JOURNAL, co._json_bytes(record), 0o600)
    old, new = record["old"], record["new"]
    if _active(policy) != (new, record["new_digest"]):
        raise gate.DeploymentDenied("Worker changed during rotation")
    history = root / "history"
    history.mkdir(mode=0o700, exist_ok=True)
    issuer._protected_dir(history)
    archive = history / new
    archive.mkdir(mode=0o700, exist_ok=True)
    issuer._protected_dir(archive)
    previous, candidate = root / "previous", root / "candidate"
    archived_old = archive / "previous"
    if previous.exists() and _identity(previous) == (old, record["old_digest"]):
        _move(previous, archived_old)
    if _identity(archived_old) != (old, record["old_digest"]):
        raise gate.DeploymentDenied("Archived baseline not trusted")
    if not previous.exists():
        if _identity(candidate) != (new, record["new_digest"]):
            raise gate.DeploymentDenied("Candidate changed during rotation")
        _move(candidate, previous)
    if candidate.exists() or candidate.is_symlink() or _identity(previous) != (new, record["new_digest"]):
        raise gate.DeploymentDenied("New signing baseline not trusted")
    for name in ARTIFACTS:
        src, dst = root / name, archive / name
        if name.endswith("-outbox") and dst.exists():
            # On recovery the new, empty role outbox may already exist.
            if src.exists() and (src.is_symlink() or any(src.iterdir())):
                raise gate.DeploymentDenied("Unexpected replacement outbox")
        else:
            _move(src, dst)
    for role in ("release", "approval"):
        name = "worker-outbox" if role == "release" else "approval-outbox"
        out = root / name
        if not out.exists():
            out.mkdir(mode=0o700)
            os.chown(out, policy[role + "_uid"], policy[role + "_gid"])
            out.chmod(0o700)
            recovery.sync_dir(root)
        co._private_outbox(name, policy[role + "_uid"], policy[role + "_gid"])
    if _active(policy) != (new, record["new_digest"]):
        raise gate.DeploymentDenied("Worker changed before rotation completion")
    (root / JOURNAL).unlink()
    recovery.sync_dir(root)
    return True
