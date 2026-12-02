"""Read-only, exact-object planning for a separately protected attestor.

No candidate code execution, key access, signature creation, CI attestation,
release activation, host operation or approval issuance.  The operator must
independently pin the repository, main ref, policy and verified artifacts.
An advisory result cannot be used as a deployment approval.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import subprocess

from ops.worker import autodeploy as gate
from pve_deepaudit.release_management import (
    MAX_FILE, MAX_TOTAL, verify_bundle,
)

_TREE_CAP = 1_000_000
_MAX_TREE = 5000
_BLOB = re.compile(rb"[0-9a-f]{40}")
_CHARTER = "docs/PROJECT_CHARTER.md"
_PREFIX = "src/pve_deepaudit/"


class PlanDenied(ValueError):
    """Insufficient exact-object evidence; no approval is issued."""


def _git(repo: Path, *args: str, limit: int = _TREE_CAP) -> bytes:
    try:
        p = subprocess.run(
            ["/usr/bin/git", "--no-replace-objects", "-c",
             "safe.directory=" + str(repo), "-C", str(repo), *args],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=15, check=False,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                 "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise PlanDenied("Git object inspection unavailable") from None
    if p.returncode or len(p.stdout) > limit:
        raise PlanDenied("Git object inspection denied")
    return p.stdout


def _tree(repo: Path, commit: str) -> dict[str, tuple[str, str]]:
    if not gate.SHA40.fullmatch(commit):
        raise PlanDenied("Exact commit required")
    if _git(repo, "cat-file", "-t", commit, limit=32) != b"commit\n":
        raise PlanDenied("Not a commit object")
    raw = _git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    if not raw.endswith(b"\0"):
        raise PlanDenied("Incomplete tree")
    entries = raw[:-1].split(b"\0")
    if not 0 < len(entries) <= _MAX_TREE:
        raise PlanDenied("Tree exceeds scope")
    result = {}
    for entry in entries:
        try:
            header, path_bytes = entry.split(b"\t", 1)
            mode, kind, blob = header.split(b" ")
            path = path_bytes.decode("ascii")
        except (ValueError, UnicodeError):
            raise PlanDenied("Invalid tree entry") from None
        if (mode not in {b"100644", b"100755"} or kind != b"blob" or
                not _BLOB.fullmatch(blob) or not gate._valid_path(path) or
                path in result):
            raise PlanDenied("Unsupported or unsafe tree entry")
        result[path] = (mode.decode("ascii"), blob.decode("ascii"))
    return result


def _blob(repo: Path, oid: str) -> bytes:
    if not gate.SHA40.fullmatch(oid):
        raise PlanDenied("Invalid blob identity")
    size_raw = _git(repo, "cat-file", "-s", oid, limit=32).strip()
    if not size_raw.isdigit() or int(size_raw) > MAX_FILE:
        raise PlanDenied("Blob exceeds scope")
    size = int(size_raw)
    raw = _git(repo, "cat-file", "blob", oid, limit=MAX_FILE)
    if len(raw) != size:
        raise PlanDenied("Incomplete blob")
    return raw


def _bundle(repo: Path, bundle: Path, signers: Path,
            tree: dict[str, tuple[str, str]], commit: str) -> tuple[dict, str]:
    manifest, raw = gate._manifest(bundle)
    checked = verify_bundle(bundle, signers)
    if (checked["commit"] != commit or manifest["commit"] != commit or
            checked["release_id"] != manifest["release_id"] or
            checked["version"] != manifest["version"]):
        raise PlanDenied("Signed bundle not bound to selected commit")
    expected = {path for path in tree if path.startswith(_PREFIX)}
    signed = {entry["path"]: entry for entry in manifest["files"]
              if entry["path"] != "entrypoint.py"}
    if set(signed) != expected:
        raise PlanDenied("Git and signed package inventory differ")
    total = 0
    for path in sorted(expected):
        payload = _blob(repo, tree[path][1])
        total += len(payload)
        if (total > MAX_TOTAL or len(payload) != signed[path]["size"] or
                hashlib.sha256(payload).hexdigest() != signed[path]["sha256"]):
            raise PlanDenied("Git blob and signed content differ")
    # Detect manifest replacement during inspection.  The operator still must
    # provide a protected immutable snapshot; a plan is not an approval.
    if gate._regular_bytes(bundle / "manifest.json", 262144) != raw:
        raise PlanDenied("Manifest changed during inspection")
    return manifest, hashlib.sha256(raw).hexdigest()


def plan_candidate(repo: Path, previous: Path, candidate: Path, signers: Path,
                   *, anchor: str, charter_sha256: str,
                   expected_head: str) -> dict:
    """Check the complete tree and exact signed package; return advisory only.

    expected_head, anchor and charter hash are obtained from the protected
    operator environment, not from AI-supplied PR metadata.  This function
    does not establish the independence of that environment.
    """
    if (not isinstance(repo, Path) or not repo.is_absolute() or
            not repo.is_dir() or type(anchor) is not str or
            not gate.SHA40.fullmatch(anchor) or
            type(expected_head) is not str or not gate.SHA40.fullmatch(expected_head) or
            type(charter_sha256) is not str or not gate.SHA64.fullmatch(charter_sha256)):
        raise PlanDenied("Pinned repository and policy required")
    old_meta = verify_bundle(previous, signers)
    new_meta = verify_bundle(candidate, signers)
    base, head = old_meta["commit"], new_meta["commit"]
    if (head != expected_head or base == head or
            _git(repo, "rev-parse", "--verify", "refs/heads/main", limit=64).strip()
            != head.encode("ascii") or
            gate._version_tuple(new_meta["release_id"]) <=
            gate._version_tuple(old_meta["release_id"])):
        raise PlanDenied("Stale or non-monotonic candidate")
    _git(repo, "merge-base", "--is-ancestor", anchor, base)
    _git(repo, "merge-base", "--is-ancestor", base, head)
    before, after = _tree(repo, base), _tree(repo, head)
    for tree in (before, after):
        if (_CHARTER not in tree or
                hashlib.sha256(_blob(repo, tree[_CHARTER][1])).hexdigest()
                != charter_sha256):
            raise PlanDenied("Protected charter drift")
    old_manifest, _ = _bundle(repo, previous, signers, before, base)
    new_manifest, digest = _bundle(repo, candidate, signers, after, head)
    changes = []
    for path in sorted(before.keys() | after.keys()):
        left, right = before.get(path), after.get(path)
        if left == right:
            continue
        if left and right and left[0] != right[0]:
            raise PlanDenied("File mode transition needs operator review")
        changes.append({"path": path, "status": "A" if left is None else
                        "D" if right is None else "M"})
    init = gate.METADATA_FILE
    old_init = _blob(repo, before[init][1])
    new_init = _blob(repo, after[init][1])
    version_only = (
        old_init.replace(('__version__ = "' + old_manifest["version"] + '"').encode(),
                         b'__version__ = "<PINNED>"') ==
        new_init.replace(('__version__ = "' + new_manifest["version"] + '"').encode(),
                         b'__version__ = "<PINNED>"')
    )
    graded = gate.classify_changes(changes, version_only=version_only)
    if not graded["automatic"]:
        raise PlanDenied("Protected or unknown changes require operator review")
    if _git(repo, "rev-parse", "--verify", "refs/heads/main", limit=64).strip() != head.encode("ascii"):
        raise PlanDenied("Main changed during inspection")
    return {"schema": "pve-deepaudit-attestation-plan-v1",
            "base_commit": base, "candidate_commit": head,
            "from_release": old_manifest["release_id"],
            "to_release": new_manifest["release_id"],
            "manifest_sha256": digest, "level": graded["level"],
            "changes": changes, "approval_issued": False,
            "deployment_authorized": False,
            "independent_tests": "REQUIRED_NOT_ASSESSED"}
