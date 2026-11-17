#!/usr/bin/env python3
"""Independent (operator-pinned) PVE DeepAudit governance verifier.

The file in this Git repository is source *for inspection and unit tests*,
NOT a trustworthy control while run from an AI-writable checkout.
The operator must pin its bytes in a separate immutable installation, load a
root-owned external policy, and require its independent check result on GitHub.
No network, file writes, shell, or imported repository code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any

SCHEMA = "pve-deepaudit-independent-governance-v1"
REPOSITORY = "mozzibara/PVE-DeepAudit"
CHARTER = "docs/PROJECT_CHARTER.md"
TRUSTED_POLICY = Path("/etc/pve-deepaudit/governance-policy.json")
HEX_SHA = re.compile(r"[0-9a-f]{40}\Z")
HEX_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
PROTECTED_FILES = frozenset({
    CHARTER, "AGENTS.md", "tools/verify_project_governance.py",
    "docs/audits/STANDING_AUTHORIZATION_AUTODEPLOY_V0541.md",
})
PROTECTED_PREFIXES = (
    ".github/", "ops/worker/", "ops/ssh/", "ops/broker/",
)


class GovernanceDenied(ValueError):
    """Policy failed without revealing raw repository/guest data."""


def _json_object_pairs(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise GovernanceDenied("duplicate policy member")
        result[key] = value
    return result


def load_operator_policy(path: Path = TRUSTED_POLICY) -> dict:
    """Root ownership and non-writable trust anchors, including all ancestors."""
    if not path.is_absolute():
        raise GovernanceDenied("trust policy must be absolute")
    for component in (path, *path.parents):
        try:
            st = component.lstat()
        except OSError:
            raise GovernanceDenied("trust policy unavailable") from None
        if component == path:
            valid_type = stat.S_ISREG(st.st_mode)
        else:
            valid_type = stat.S_ISDIR(st.st_mode)
        if (not valid_type or st.st_uid != 0 or
                stat.S_IMODE(st.st_mode) & 0o022):
            raise GovernanceDenied("untrusted policy ownership")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 4096:
            raise GovernanceDenied("unexpected policy size")
        raw = os.read(fd, 4097)
        if len(raw) != st.st_size:
            raise GovernanceDenied("unstable trust policy")
    finally:
        os.close(fd)
    try:
        policy = json.loads(raw, object_pairs_hook=_json_object_pairs)
    except (ValueError, UnicodeError):
        raise GovernanceDenied("invalid trust policy") from None
    if not isinstance(policy, dict) or set(policy) != {
            "schema", "repository", "charter_sha256", "anchor_commit"}:
        raise GovernanceDenied("unexpected policy schema")
    if (policy["schema"] != SCHEMA or policy["repository"] != REPOSITORY or
            type(policy["charter_sha256"]) is not str or
            HEX_DIGEST.fullmatch(policy["charter_sha256"]) is None or
            type(policy["anchor_commit"]) is not str or
            HEX_SHA.fullmatch(policy["anchor_commit"]) is None):
        raise GovernanceDenied("untrusted policy values")
    return policy


def _git(repo: Path, *arguments: str, expect_status: int = 0) -> bytes:
    try:
        result = subprocess.run(
            ["/usr/bin/git", "-C", str(repo), *arguments],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=15, check=False,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
                 "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise GovernanceDenied("git verification unavailable") from None
    if result.returncode != expect_status or len(result.stdout) > 1_000_000:
        raise GovernanceDenied("untrusted git history")
    return result.stdout


def _protected(path: str) -> bool:
    return path in PROTECTED_FILES or any(path.startswith(p) for p in PROTECTED_PREFIXES)


def verify_diff(repo: Path, base: str, head: str, policy: dict) -> dict:
    """Reject any effective protected path change and charter digest drift.

    base MUST be obtained by an independent GitHub App from the actual PR
    target branch, not from the proposed PR or mutable PR metadata.
    """
    if not repo.is_absolute() or not repo.is_dir():
        raise GovernanceDenied("repository directory required")
    if (type(base) is not str or type(head) is not str or
            HEX_SHA.fullmatch(base) is None or HEX_SHA.fullmatch(head) is None):
        raise GovernanceDenied("exact commit SHAs required")
    if (type(policy) is not dict or policy.get("schema") != SCHEMA or
            policy.get("repository") != REPOSITORY or
            type(policy.get("charter_sha256")) is not str or
            HEX_DIGEST.fullmatch(policy["charter_sha256"]) is None or
            type(policy.get("anchor_commit")) is not str or
            HEX_SHA.fullmatch(policy["anchor_commit"]) is None):
        raise GovernanceDenied("independent policy required")
    # A PR may not substitute an unrelated history or change its merge-base.
    _git(repo, "merge-base", "--is-ancestor", policy["anchor_commit"], base)
    _git(repo, "merge-base", "--is-ancestor", base, head)
    # HEAD contents are resolved from git objects, never the working tree.
    raw = _git(repo, "show", f"{head}:{CHARTER}")
    if hashlib.sha256(raw).hexdigest() != policy["charter_sha256"]:
        raise GovernanceDenied("protected mission drift")
    diff = _git(repo, "diff", "--name-only", "--no-renames", "-z", base, head)
    entries = diff.split(b"\0")
    if entries[-1:] == [b""]:
        entries.pop()
    if len(entries) > 5000:
        raise GovernanceDenied("unbounded diff")
    for raw_path in entries:
        try:
            name = raw_path.decode("utf-8", "strict")
        except UnicodeError:
            raise GovernanceDenied("invalid source path") from None
        if (not name or name.startswith("/") or "\n" in name or
                "\\" in name or ".." in name.split("/")):
            raise GovernanceDenied("untrusted file name")
        if _protected(name):
            raise GovernanceDenied("operator-owned path changed")
    return {
        "schema": "pve-deepaudit-independent-governance-result-v1",
        "decision": "ALLOW_UNPROTECTED_DIFF",
        "changed_file_count": len(entries),
        "operator_owned_paths_changed": False,
        "mission_digest_verified": True,
        "host_mutation": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent protected-mission gate")
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--trusted-policy", type=Path, default=TRUSTED_POLICY)
    args = parser.parse_args(argv)
    try:
        policy = load_operator_policy(args.trusted_policy)
        result = verify_diff(args.repo, args.base, args.head, policy)
    except (GovernanceDenied, OSError, ValueError):
        print(json.dumps({"decision": "DENY", "reason": "trusted_governance_verification_failed"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
