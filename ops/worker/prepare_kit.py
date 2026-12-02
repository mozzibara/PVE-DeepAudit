#!/usr/bin/env python3
"""Portable review-only Operator Kit v2 extractor. No host actions, no keys."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import operator_bootstrap as bootstrap

SHA = re.compile(r"[a-f0-9]{40}\Z")
SAFE = re.compile(r"[A-Za-z0-9_.-]+\Z")
MAX_FILE = 3_000_000
MAX_TOTAL = 64_000_000
MAX_FILES = 5000
ROLES = ("test", "runtime", "release", "approval", "updater")
ENTRYPOINTS = ("operator_entry.py", "role_entry.py", "git-askpass")
FIXED_SCRIPTS = ("run_fixed.py", "security_fixed.py", "probe_fixed.py",
                 "health_fixed.py", "runtime_fixed.py")


WINDOWS_PLAN = r"""param(
    [ValidateSet('PLAN','PREPARE')][string]$Mode = 'PLAN',
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{40}    git = shutil.which("git")
    if not git:
        raise ValueError("Git required")
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GIT_"):
            env.pop(key)
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
    result = subprocess.run([git, "--no-replace-objects", "-C", str(repo), *args],
                            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode or len(result.stdout) > cap:
        raise ValueError("Exact Git object unavailable")
    return result.stdout


def _entries(repo: Path, commit: str) -> dict[str, tuple[str, bytes]]:
    if not SHA.fullmatch(commit) or _git(repo, "cat-file", "-t", commit, cap=32) != b"commit\n":
        raise ValueError("Exact commit required")
    raw = _git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    if not raw.endswith(b"\0"):
        raise ValueError("Incomplete Git inventory")
    entries = raw[:-1].split(b"\0")
    if not 0 < len(entries) <= MAX_FILES:
        raise ValueError("Git inventory exceeds budget")
    found = {}
    total = 0
    for entry in entries:
        header, name = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split(" ")
        path = name.decode("ascii")
        if (mode not in {"100644", "100755"} or kind != "blob" or
                not SHA.fullmatch(oid) or path in found or
                len(path) > 200 or any(not SAFE.fullmatch(p) or p in {".", ".."}
                                       for p in path.split("/"))):
            raise ValueError("Unsupported Git entry")
        size = int(_git(repo, "cat-file", "-s", oid, cap=32))
        if not 0 <= size <= MAX_FILE or total + size > MAX_TOTAL:
            raise ValueError("Source exceeds review budget")
        data = _git(repo, "cat-file", "blob", oid, cap=MAX_FILE)
        if (len(data) != size or hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0" + data).hexdigest() != oid):
            raise ValueError("Incomplete or mismatched Git blob")
        total += size
        found[path] = (mode, data)
    bootstrap.portable_paths(found)
    return found


def _write(path: Path, data: bytes, mode: str = "100644") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)
    if os.name == "posix":
        path.chmod(0o755 if mode == "100755" else 0o644)


def _json(path: Path, value: dict) -> None:
    _write(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii"))


def _digest(records: dict[str, tuple[str, bytes]]) -> str:
    entries = [(path, hashlib.sha256(data).hexdigest())
               for path, (_, data) in sorted(records.items())]
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def prepare(repo: Path, commit: str, output: Path) -> dict:
    repo, output = repo.resolve(), output.absolute()
    if (output.exists() or output.is_symlink() or
            output.resolve().is_relative_to(repo)):
        raise ValueError("New external review directory required")
    records = _entries(repo, commit)
    charter = hashlib.sha256(records["docs/PROJECT_CHARTER.md"][1]).hexdigest()
    trusted = {p: v for p, v in records.items()
               if p.startswith("src/") or p.startswith("ops/worker/")}
    suite = {p: v for p, v in records.items() if not p.startswith("src/")}
    for name in ENTRYPOINTS:
        trusted[name] = records["ops/worker/" + name]
    for name in FIXED_SCRIPTS:
        suite[name] = records["ops/worker/fixed_suite/" + name]
    output.mkdir(parents=False, exist_ok=False)
    for name, inventory in (("trusted", trusted), ("fixed-suite", suite)):
        for path, (mode, data) in inventory.items():
            _write(output / name / path, data, mode)
    (output / "fixed-suite" / "src").mkdir()
    pins = {"schema": "pve-deepaudit-operator-kit-review-v2", "commit": commit,
            "charter_sha256": charter, "fixed_suite_sha256": _digest(suite),
            "trusted_review_sha256": _digest(trusted),
            "source_files": len(records), "independent_approval": False,
            "installation_authorized": False, "predeploy_p0_complete": False,
            "github_ci_verified": False}
    _json(output / "pins.json", pins)
    test = {"schema": "pve-deepaudit-fixed-test-policy-v1",
            "fixed_suite_sha256": pins["fixed_suite_sha256"],
            "rootfs_sha256": "OPERATOR_REVIEW_REQUIRED"}
    _json(output / "test-policy.disabled.json", test)
    policy = {"schema": "pve-deepaudit-pipeline-policy-v1", "enabled": False,
              "anchor": commit, "charter_sha256": charter,
              "test_policy_sha256": "OPERATOR_REVIEW_REQUIRED"}
    for role in ROLES:
        policy[role + "_uid"] = policy[role + "_gid"] = 0
    _json(output / "pipeline-policy.disabled.json", policy)
    _json(output / "attestor-policy.disabled.json", {
        "schema": "pve-deepaudit-attestor-policy-v1", "enabled": False,
        "signer_uid": 0, "anchor": commit, "charter_sha256": charter,
        "test_policy_sha256": "OPERATOR_REVIEW_REQUIRED"})
    _json(output / "worker-autodeploy-policy.disabled.json", {
        "schema": "pve-deepaudit-worker-autodeploy-policy-v1", "enabled": False,
        "worker_root": "/var/lib/pve-deepaudit/worker",
        "release_signers": "/etc/pve-deepaudit/worker-release-signers",
        "approval_signers": "/etc/pve-deepaudit/worker-approval-signers",
        "max_level": "L2", "auto_activate": False})
    _write(output / "operator-bootstrap.py", records["ops/worker/operator_bootstrap.py"][1], "100755")
    _write(output / "operator-plan.ps1", WINDOWS_PLAN.encode("utf-8"))
    _write(output / "operator-setup.sh", LINUX_SETUP.encode("utf-8"), "100755")
    _write(output / "OPERATOR-README.md", (
        "# Operator Kit v2 — REVIEW ONLY\n\n"
        "No installation or automatic deployment is authorized. No real keys are included.\n"
        "Independently review the exact commit and manifest digest before executing any script.\n"
        "PLAN verifies every file; PREPARE makes a new external keyless review copy.\n"
        "APPLY requires a separate explicit local root confirmation and protected non-PVE stage; it does not authorize installation. INSTALL is blocked. Never execute as root from an AI-writable checkout.\n"
        "Windows: operator-plan.ps1 supports PLAN/PREPARE only. Linux: operator-setup.sh supports plan/prepare/apply-disabled; no automatic sudo.\n"
        "Use Python 3.11+ and independently supplied exact commit/manifest digest; never trust a digest obtained only from the unreviewed kit.\n"
        "See fixed-suite/docs/governance/OPERATOR_TWO_SESSION_ACCEPTANCE.md and OPERATOR_KIT_V2_PROCEDURE.md.\n"
    ).encode("utf-8"))
    files, dirs = bootstrap.inventory(output)
    bootstrap.portable_paths([*files, bootstrap.MANIFEST])
    modes = {"trusted/" + path: mode for path,(mode,_) in trusted.items()}
    modes.update({"fixed-suite/" + path: mode for path,(mode,_) in suite.items()})
    modes["operator-bootstrap.py"] = "100755"
    modes["operator-setup.sh"] = "100755"
    manifest = {"schema": bootstrap.SCHEMA, "commit": commit,
                "installation_authorized": False, "directories": sorted(dirs), "files": []}
    for path in sorted(files):
        data = bootstrap.read_file(output/path, MAX_FILE)
        manifest["files"].append({"path": path, "mode": modes.get(path, "100644"),
                                  "size": len(data), "sha256": bootstrap.sha(data)})
    raw = bootstrap.canonical(manifest)
    _write(output / bootstrap.MANIFEST, raw)
    digest = bootstrap.sha(raw)
    bootstrap.verify(output, commit, digest)
    return {**pins, "manifest_sha256": digest}


def main(argv=None):
    p = argparse.ArgumentParser(description="Read-only single-account Operator Kit v2")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        print(json.dumps(prepare(a.repo, a.commit, a.output), sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print('{"status":"BLOCKED","installation_authorized":false}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
)][string]$Commit,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}    git = shutil.which("git")
    if not git:
        raise ValueError("Git required")
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GIT_"):
            env.pop(key)
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
    result = subprocess.run([git, "--no-replace-objects", "-C", str(repo), *args],
                            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode or len(result.stdout) > cap:
        raise ValueError("Exact Git object unavailable")
    return result.stdout


def _entries(repo: Path, commit: str) -> dict[str, tuple[str, bytes]]:
    if not SHA.fullmatch(commit) or _git(repo, "cat-file", "-t", commit, cap=32) != b"commit\n":
        raise ValueError("Exact commit required")
    raw = _git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    if not raw.endswith(b"\0"):
        raise ValueError("Incomplete Git inventory")
    entries = raw[:-1].split(b"\0")
    if not 0 < len(entries) <= MAX_FILES:
        raise ValueError("Git inventory exceeds budget")
    found = {}
    total = 0
    for entry in entries:
        header, name = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split(" ")
        path = name.decode("ascii")
        if (mode not in {"100644", "100755"} or kind != "blob" or
                not SHA.fullmatch(oid) or path in found or
                len(path) > 200 or any(not SAFE.fullmatch(p) or p in {".", ".."}
                                       for p in path.split("/"))):
            raise ValueError("Unsupported Git entry")
        size = int(_git(repo, "cat-file", "-s", oid, cap=32))
        if not 0 <= size <= MAX_FILE or total + size > MAX_TOTAL:
            raise ValueError("Source exceeds review budget")
        data = _git(repo, "cat-file", "blob", oid, cap=MAX_FILE)
        if (len(data) != size or hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0" + data).hexdigest() != oid):
            raise ValueError("Incomplete or mismatched Git blob")
        total += size
        found[path] = (mode, data)
    bootstrap.portable_paths(found)
    return found


def _write(path: Path, data: bytes, mode: str = "100644") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)
    if os.name == "posix":
        path.chmod(0o755 if mode == "100755" else 0o644)


def _json(path: Path, value: dict) -> None:
    _write(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii"))


def _digest(records: dict[str, tuple[str, bytes]]) -> str:
    entries = [(path, hashlib.sha256(data).hexdigest())
               for path, (_, data) in sorted(records.items())]
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def prepare(repo: Path, commit: str, output: Path) -> dict:
    repo, output = repo.resolve(), output.absolute()
    if (output.exists() or output.is_symlink() or
            output.resolve().is_relative_to(repo)):
        raise ValueError("New external review directory required")
    records = _entries(repo, commit)
    charter = hashlib.sha256(records["docs/PROJECT_CHARTER.md"][1]).hexdigest()
    trusted = {p: v for p, v in records.items()
               if p.startswith("src/") or p.startswith("ops/worker/")}
    suite = {p: v for p, v in records.items() if not p.startswith("src/")}
    for name in ENTRYPOINTS:
        trusted[name] = records["ops/worker/" + name]
    for name in FIXED_SCRIPTS:
        suite[name] = records["ops/worker/fixed_suite/" + name]
    output.mkdir(parents=False, exist_ok=False)
    for name, inventory in (("trusted", trusted), ("fixed-suite", suite)):
        for path, (mode, data) in inventory.items():
            _write(output / name / path, data, mode)
    (output / "fixed-suite" / "src").mkdir()
    pins = {"schema": "pve-deepaudit-operator-kit-review-v2", "commit": commit,
            "charter_sha256": charter, "fixed_suite_sha256": _digest(suite),
            "trusted_review_sha256": _digest(trusted),
            "source_files": len(records), "independent_approval": False,
            "installation_authorized": False, "predeploy_p0_complete": False,
            "github_ci_verified": False}
    _json(output / "pins.json", pins)
    test = {"schema": "pve-deepaudit-fixed-test-policy-v1",
            "fixed_suite_sha256": pins["fixed_suite_sha256"],
            "rootfs_sha256": "OPERATOR_REVIEW_REQUIRED"}
    _json(output / "test-policy.disabled.json", test)
    policy = {"schema": "pve-deepaudit-pipeline-policy-v1", "enabled": False,
              "anchor": commit, "charter_sha256": charter,
              "test_policy_sha256": "OPERATOR_REVIEW_REQUIRED"}
    for role in ROLES:
        policy[role + "_uid"] = policy[role + "_gid"] = 0
    _json(output / "pipeline-policy.disabled.json", policy)
    _json(output / "attestor-policy.disabled.json", {
        "schema": "pve-deepaudit-attestor-policy-v1", "enabled": False,
        "signer_uid": 0, "anchor": commit, "charter_sha256": charter,
        "test_policy_sha256": "OPERATOR_REVIEW_REQUIRED"})
    _json(output / "worker-autodeploy-policy.disabled.json", {
        "schema": "pve-deepaudit-worker-autodeploy-policy-v1", "enabled": False,
        "worker_root": "/var/lib/pve-deepaudit/worker",
        "release_signers": "/etc/pve-deepaudit/worker-release-signers",
        "approval_signers": "/etc/pve-deepaudit/worker-approval-signers",
        "max_level": "L2", "auto_activate": False})
    _write(output / "operator-bootstrap.py", records["ops/worker/operator_bootstrap.py"][1], "100755")
    _write(output / "OPERATOR-README.md", (
        "# Operator Kit v2 — REVIEW ONLY\n\n"
        "No installation or automatic deployment is authorized. No real keys are included.\n"
        "Independently review the exact commit and manifest digest before executing any script.\n"
        "PLAN verifies every file; PREPARE makes a new external keyless review copy.\n"
        "APPLY requires a separate explicit local root confirmation and protected non-PVE stage; it does not authorize installation. INSTALL is blocked. Never execute as root from an AI-writable checkout.\n"
        "See fixed-suite/docs/governance/SINGLE_ACCOUNT_RUNTIME_ACCEPTANCE_2026-12-02.md.\n"
    ).encode("utf-8"))
    files, dirs = bootstrap.inventory(output)
    bootstrap.portable_paths([*files, bootstrap.MANIFEST])
    modes = {"trusted/" + path: mode for path,(mode,_) in trusted.items()}
    modes.update({"fixed-suite/" + path: mode for path,(mode,_) in suite.items()})
    modes["operator-bootstrap.py"] = "100755"
    manifest = {"schema": bootstrap.SCHEMA, "commit": commit,
                "installation_authorized": False, "directories": sorted(dirs), "files": []}
    for path in sorted(files):
        data = bootstrap.read_file(output/path, MAX_FILE)
        manifest["files"].append({"path": path, "mode": modes.get(path, "100644"),
                                  "size": len(data), "sha256": bootstrap.sha(data)})
    raw = bootstrap.canonical(manifest)
    _write(output / bootstrap.MANIFEST, raw)
    digest = bootstrap.sha(raw)
    bootstrap.verify(output, commit, digest)
    return {**pins, "manifest_sha256": digest}


def main(argv=None):
    p = argparse.ArgumentParser(description="Read-only single-account Operator Kit v2")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        print(json.dumps(prepare(a.repo, a.commit, a.output), sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print('{"status":"BLOCKED","installation_authorized":false}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
)][string]$ManifestSha256,
    [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$arguments = @($Mode.ToLowerInvariant(), '--kit', $PSScriptRoot, '--commit', $Commit,
               '--manifest-sha256', $ManifestSha256)
if ($Mode -eq 'PREPARE') {
    if (-not $OutputDirectory) { throw 'New external output directory required' }
    $arguments += @('--output', $OutputDirectory)
} elseif ($OutputDirectory) {
    throw 'PLAN does not accept an output directory'
}
& python -I -B (Join-Path $PSScriptRoot 'operator-bootstrap.py') @arguments
exit $LASTEXITCODE
"""

LINUX_SETUP = r"""#!/bin/sh
set -eu
if [ "$#" -lt 3 ]; then
    printf '%s\n' 'Usage: operator-setup.sh plan|prepare|apply-disabled COMMIT MANIFEST_SHA256 [OUTPUT or ROOT_PUBLIC_KEY CONFIRMATION]' >&2
    exit 2
fi
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
action=$1
commit=$2
digest=$3
shift 3
case "$action" in
    plan)
        [ "$#" -eq 0 ] || exit 2
        exec python3 -I -B "$base/operator-bootstrap.py" plan --kit "$base" --commit "$commit" --manifest-sha256 "$digest"
        ;;
    prepare)
        [ "$#" -eq 1 ] || exit 2
        exec python3 -I -B "$base/operator-bootstrap.py" prepare --kit "$base" --commit "$commit" --manifest-sha256 "$digest" --output "$1"
        ;;
    apply-disabled)
        [ "$#" -eq 2 ] || exit 2
        [ "$(id -u)" -eq 0 ] || exit 2
        exec /usr/bin/python3 -I -B "$base/operator-bootstrap.py" apply --kit "$base" --commit "$commit" --manifest-sha256 "$digest" --root-public-key "$1" --confirm-disabled-stage "$2"
        ;;
    *) exit 2 ;;
esac
"""


def _git(repo: Path, *args: str, cap: int = 1_000_000) -> bytes:
    git = shutil.which("git")
    if not git:
        raise ValueError("Git required")
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GIT_"):
            env.pop(key)
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"})
    result = subprocess.run([git, "--no-replace-objects", "-C", str(repo), *args],
                            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=20, check=False)
    if result.returncode or len(result.stdout) > cap:
        raise ValueError("Exact Git object unavailable")
    return result.stdout


def _entries(repo: Path, commit: str) -> dict[str, tuple[str, bytes]]:
    if not SHA.fullmatch(commit) or _git(repo, "cat-file", "-t", commit, cap=32) != b"commit\n":
        raise ValueError("Exact commit required")
    raw = _git(repo, "ls-tree", "-r", "-z", "--full-tree", commit)
    if not raw.endswith(b"\0"):
        raise ValueError("Incomplete Git inventory")
    entries = raw[:-1].split(b"\0")
    if not 0 < len(entries) <= MAX_FILES:
        raise ValueError("Git inventory exceeds budget")
    found = {}
    total = 0
    for entry in entries:
        header, name = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split(" ")
        path = name.decode("ascii")
        if (mode not in {"100644", "100755"} or kind != "blob" or
                not SHA.fullmatch(oid) or path in found or
                len(path) > 200 or any(not SAFE.fullmatch(p) or p in {".", ".."}
                                       for p in path.split("/"))):
            raise ValueError("Unsupported Git entry")
        size = int(_git(repo, "cat-file", "-s", oid, cap=32))
        if not 0 <= size <= MAX_FILE or total + size > MAX_TOTAL:
            raise ValueError("Source exceeds review budget")
        data = _git(repo, "cat-file", "blob", oid, cap=MAX_FILE)
        if (len(data) != size or hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0" + data).hexdigest() != oid):
            raise ValueError("Incomplete or mismatched Git blob")
        total += size
        found[path] = (mode, data)
    bootstrap.portable_paths(found)
    return found


def _write(path: Path, data: bytes, mode: str = "100644") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)
    if os.name == "posix":
        path.chmod(0o755 if mode == "100755" else 0o644)


def _json(path: Path, value: dict) -> None:
    _write(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii"))


def _digest(records: dict[str, tuple[str, bytes]]) -> str:
    entries = [(path, hashlib.sha256(data).hexdigest())
               for path, (_, data) in sorted(records.items())]
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def prepare(repo: Path, commit: str, output: Path) -> dict:
    repo, output = repo.resolve(), output.absolute()
    if (output.exists() or output.is_symlink() or
            output.resolve().is_relative_to(repo)):
        raise ValueError("New external review directory required")
    records = _entries(repo, commit)
    charter = hashlib.sha256(records["docs/PROJECT_CHARTER.md"][1]).hexdigest()
    trusted = {p: v for p, v in records.items()
               if p.startswith("src/") or p.startswith("ops/worker/")}
    suite = {p: v for p, v in records.items() if not p.startswith("src/")}
    for name in ENTRYPOINTS:
        trusted[name] = records["ops/worker/" + name]
    for name in FIXED_SCRIPTS:
        suite[name] = records["ops/worker/fixed_suite/" + name]
    output.mkdir(parents=False, exist_ok=False)
    for name, inventory in (("trusted", trusted), ("fixed-suite", suite)):
        for path, (mode, data) in inventory.items():
            _write(output / name / path, data, mode)
    (output / "fixed-suite" / "src").mkdir()
    pins = {"schema": "pve-deepaudit-operator-kit-review-v2", "commit": commit,
            "charter_sha256": charter, "fixed_suite_sha256": _digest(suite),
            "trusted_review_sha256": _digest(trusted),
            "source_files": len(records), "independent_approval": False,
            "installation_authorized": False, "predeploy_p0_complete": False,
            "github_ci_verified": False}
    _json(output / "pins.json", pins)
    test = {"schema": "pve-deepaudit-fixed-test-policy-v1",
            "fixed_suite_sha256": pins["fixed_suite_sha256"],
            "rootfs_sha256": "OPERATOR_REVIEW_REQUIRED"}
    _json(output / "test-policy.disabled.json", test)
    policy = {"schema": "pve-deepaudit-pipeline-policy-v1", "enabled": False,
              "anchor": commit, "charter_sha256": charter,
              "test_policy_sha256": "OPERATOR_REVIEW_REQUIRED"}
    for role in ROLES:
        policy[role + "_uid"] = policy[role + "_gid"] = 0
    _json(output / "pipeline-policy.disabled.json", policy)
    _json(output / "attestor-policy.disabled.json", {
        "schema": "pve-deepaudit-attestor-policy-v1", "enabled": False,
        "signer_uid": 0, "anchor": commit, "charter_sha256": charter,
        "test_policy_sha256": "OPERATOR_REVIEW_REQUIRED"})
    _json(output / "worker-autodeploy-policy.disabled.json", {
        "schema": "pve-deepaudit-worker-autodeploy-policy-v1", "enabled": False,
        "worker_root": "/var/lib/pve-deepaudit/worker",
        "release_signers": "/etc/pve-deepaudit/worker-release-signers",
        "approval_signers": "/etc/pve-deepaudit/worker-approval-signers",
        "max_level": "L2", "auto_activate": False})
    _write(output / "operator-bootstrap.py", records["ops/worker/operator_bootstrap.py"][1], "100755")
    _write(output / "OPERATOR-README.md", (
        "# Operator Kit v2 — REVIEW ONLY\n\n"
        "No installation or automatic deployment is authorized. No real keys are included.\n"
        "Independently review the exact commit and manifest digest before executing any script.\n"
        "PLAN verifies every file; PREPARE makes a new external keyless review copy.\n"
        "APPLY requires a separate explicit local root confirmation and protected non-PVE stage; it does not authorize installation. INSTALL is blocked. Never execute as root from an AI-writable checkout.\n"
        "See fixed-suite/docs/governance/SINGLE_ACCOUNT_RUNTIME_ACCEPTANCE_2026-12-02.md.\n"
    ).encode("utf-8"))
    files, dirs = bootstrap.inventory(output)
    bootstrap.portable_paths([*files, bootstrap.MANIFEST])
    modes = {"trusted/" + path: mode for path,(mode,_) in trusted.items()}
    modes.update({"fixed-suite/" + path: mode for path,(mode,_) in suite.items()})
    modes["operator-bootstrap.py"] = "100755"
    manifest = {"schema": bootstrap.SCHEMA, "commit": commit,
                "installation_authorized": False, "directories": sorted(dirs), "files": []}
    for path in sorted(files):
        data = bootstrap.read_file(output/path, MAX_FILE)
        manifest["files"].append({"path": path, "mode": modes.get(path, "100644"),
                                  "size": len(data), "sha256": bootstrap.sha(data)})
    raw = bootstrap.canonical(manifest)
    _write(output / bootstrap.MANIFEST, raw)
    digest = bootstrap.sha(raw)
    bootstrap.verify(output, commit, digest)
    return {**pins, "manifest_sha256": digest}


def main(argv=None):
    p = argparse.ArgumentParser(description="Read-only single-account Operator Kit v2")
    p.add_argument("--repo", type=Path, required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        print(json.dumps(prepare(a.repo, a.commit, a.output), sort_keys=True, indent=2))
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print('{"status":"BLOCKED","installation_authorized":false}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
