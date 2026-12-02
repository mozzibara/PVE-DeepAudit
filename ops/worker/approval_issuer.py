"""Operator-pinned receipt issuer. No caller-supplied signing paths or CI claims.

This is a source contract, not an installed service. The independently
protected runner MUST generate the root-owned evidence from actual exact
candidate tests and containment checks. This module does not run candidates,
fetch GitHub, bootstrap trust, or attest that a runner is independent.
No CLI or request endpoint is provided. Synthetic tests use ephemeral keys.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

from ops.worker import attestation_plan, autodeploy as gate

ROOT = Path("/var/lib/pve-deepaudit-attestor")
POLICY = Path("/etc/pve-deepaudit/attestor-policy.json")
POLICY_SCHEMA = "pve-deepaudit-attestor-policy-v1"
EVIDENCE_SCHEMA = "pve-deepaudit-protected-test-evidence-v2"
CI = dict(gate.CI_STATUS)
EVIDENCE_CAP = 65536
SANDBOX = {
    "separate_runtime_uid": True, "separate_test_uid": True,
    "candidate_no_signing_keys": True, "candidate_no_privileged_socket": True,
    "candidate_no_raw_private_evidence": True, "candidate_network_denied": True,
    "candidate_no_updater_state_write": True,
}


def _protected_dir(path: Path, *, recursive: bool = False) -> None:
    if not path.is_absolute():
        raise gate.DeploymentDenied("Absolute protected directory required")
    for part in (path, *path.parents):
        info = part.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                stat.S_IMODE(info.st_mode) & 0o022):
            raise gate.DeploymentDenied("Untrusted snapshot directory")
    if recursive:
        count = 0
        for current, directories, files in os.walk(path, followlinks=False):
            for name in directories + files:
                child = Path(current) / name
                info = child.lstat()
                count += 1
                if (count > 100000 or info.st_uid != 0 or
                        stat.S_IMODE(info.st_mode) & 0o022 or
                        not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
                    raise gate.DeploymentDenied("Untrusted snapshot contents")


def _root_bytes(path: Path, cap: int) -> bytes:
    gate._trusted_root_file(path)
    return gate._regular_bytes(path, cap)


def compose_receipt(plan: dict, evidence: dict, policy_digest: str,
                    *, now: datetime) -> bytes:
    """Pure unsigned contract; only the protected issuer may sign its result."""
    if (type(plan) is not dict or plan.get("schema") != "pve-deepaudit-attestation-plan-v1" or
            plan.get("approval_issued") is not False or
            plan.get("deployment_authorized") is not False or
            plan.get("level") not in {"L0", "L1", "L2"} or
            type(policy_digest) is not str or not gate.SHA64.fullmatch(policy_digest) or
            type(evidence) is not dict or set(evidence) != {
                "schema", "base_commit", "candidate_commit", "manifest_sha256",
                "test_policy_sha256", "github_ci", "fixed_tests", "sandbox", "tested_at"}):
        raise gate.DeploymentDenied("Untrusted issuance inputs")
    for field, pattern in (("base_commit", gate.SHA40), ("candidate_commit", gate.SHA40),
                           ("manifest_sha256", gate.SHA64)):
        val = plan.get(field)
        if type(val) is not str or not pattern.fullmatch(val) or evidence[field] != val:
            raise gate.DeploymentDenied("Independent evidence identity mismatch")
    if (evidence["schema"] != EVIDENCE_SCHEMA or
            evidence["test_policy_sha256"] != policy_digest or
            evidence["fixed_tests"] != CI or
            type(evidence["sandbox"]) is not dict or set(evidence["sandbox"]) != set(SANDBOX) or
            any(value is not True for value in evidence["sandbox"].values())):
        raise gate.DeploymentDenied("Required independent evidence missing")
    gate.validate_ci_identity(evidence["github_ci"], plan["candidate_commit"])
    tested = gate._utc(evidence["tested_at"])
    if now.tzinfo is None or not now - timedelta(hours=1) <= tested <= now:
        raise gate.DeploymentDenied("Independent evidence stale or future-dated")
    old, new = plan.get("from_release"), plan.get("to_release")
    if (type(old) is not str or type(new) is not str or
            not gate.RELEASE_ID.fullmatch(old) or not gate.RELEASE_ID.fullmatch(new) or
            not old.endswith("-" + plan["base_commit"][:12]) or
            not new.endswith("-" + plan["candidate_commit"][:12]) or
            gate._version_tuple(new) <= gate._version_tuple(old)):
        raise gate.DeploymentDenied("Invalid release transition")
    grade = gate.classify_changes(plan.get("changes"), version_only=True)
    if not grade["automatic"] or grade["level"] != plan["level"]:
        raise gate.DeploymentDenied("Protected change not approvable")
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    now = now.astimezone(timezone.utc)
    return (json.dumps({
        "schema": gate.SCHEMA, "from_release": old, "to_release": new,
        "manifest_sha256": plan["manifest_sha256"], "changes": plan["changes"],
        "ci": evidence["github_ci"], "issued_at": now.strftime(fmt),
        "expires_at": (now + timedelta(minutes=15)).strftime(fmt),
    }, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _sign_receipt(raw: bytes, key: Path) -> bytes:
    try:
        p = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(key),
             "-n", gate.APPROVAL_ID],
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=15, check=False, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise gate.DeploymentDenied("Approval signer unavailable") from None
    if (p.returncode or not p.stdout.startswith(b"-----BEGIN SSH SIGNATURE-----") or
            len(p.stdout) > 8192):
        raise gate.DeploymentDenied("Approval signature failed")
    # Check the signature against the pinned approval trust before releasing it.
    with tempfile.TemporaryDirectory(prefix="pve-approval-") as temp:
        signature = Path(temp) / "receipt.sig"
        signature.write_bytes(p.stdout)
        gate._verify_approval(raw, signature)
    return p.stdout


def issue_from_protected_snapshot() -> tuple[bytes, bytes]:
    """Fixed-path issuer for a separate signer UID; NEVER run from a candidate."""
    policy = gate._strict_json(_root_bytes(POLICY, EVIDENCE_CAP), EVIDENCE_CAP)
    if (set(policy) != {"schema", "enabled", "signer_uid", "anchor",
                        "charter_sha256", "test_policy_sha256"} or
            policy["schema"] != POLICY_SCHEMA or policy["enabled"] is not True or
            type(policy["signer_uid"]) is not int or policy["signer_uid"] <= 0 or
            policy["signer_uid"] != os.geteuid() or
            os.environ.get("SSH_ORIGINAL_COMMAND") is not None):
        raise gate.DeploymentDenied("Protected signer not enabled")
    gate._check_signer_sets()
    _protected_dir(ROOT)
    repo, old, candidate = ROOT / "repository.git", ROOT / "previous", ROOT / "candidate"
    for directory in (repo, old, candidate):
        _protected_dir(directory, recursive=True)
    test_policy = _root_bytes(ROOT / "test-policy.json", EVIDENCE_CAP)
    digest = hashlib.sha256(test_policy).hexdigest()
    if digest != policy["test_policy_sha256"]:
        raise gate.DeploymentDenied("Fixed test policy changed")
    evidence = gate._strict_json(_root_bytes(ROOT / "test-evidence.json", EVIDENCE_CAP),
                                 EVIDENCE_CAP)
    head = attestation_plan._git(repo, "rev-parse", "--verify", "refs/heads/main",
                                limit=64).decode("ascii").strip()
    plan = attestation_plan.plan_candidate(repo, old, candidate, gate.RELEASE_SIGNERS,
                                          anchor=policy["anchor"],
                                          charter_sha256=policy["charter_sha256"],
                                          expected_head=head)
    raw = compose_receipt(plan, evidence, digest, now=datetime.now(timezone.utc))
    key = ROOT / "approval-key"
    info = key.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
            info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}):
        raise gate.DeploymentDenied("Approval key not signer-private")
    if attestation_plan._git(repo, "rev-parse", "--verify", "refs/heads/main",
                             limit=64).decode("ascii").strip() != head:
        raise gate.DeploymentDenied("Main moved before issuance")
    return raw, _sign_receipt(raw, key)
