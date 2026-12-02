"""Fixed-source pipeline contracts: exact Git objects and independent CI status.

The HTTPS query is only an observation of GitHub; an independently pinned
local test runner must also pass. No arbitrary command, URL, or caller
provided PASS JSON is accepted by the production evidence producer.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import urllib.request
import urllib.error

from ops.worker import approval_issuer as issuer, attestation_plan as plan, credentials
from ops.worker import autodeploy as gate, isolated_runner
from pve_deepaudit import release_management as releases

REPO = "mozzibara/PVE-DeepAudit"
API = "https://api.github.com/repos/" + REPO
JOBS = gate.CI_JOB_NAMES
STEPS = (
    "Install local package", "Compile source and check installed dependencies",
    "Static source function and branch inventory",
    "Exhaustive allowed-command evidence route inventory",
    "All direct EvidenceStore callsites and projector gates",
    "Complete persistent-write AST classification",
    "Check all production analyzer report schemas and semantic field registry",
    "Audit all five top-level report schema contracts",
    "Signed worker deployment gate tests", "Guest-local collector scoped security tests",
    "Run tests", "Signed immutable bundle provenance and tamper smoke (CI only)",
    "Standalone read-only host preflight (CI is NOT Proxmox)", "CLI smoke test",
    "Unprivileged mock-environment collection smoke",
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _api(path: str, token: str | None = None) -> dict:
    if not re.fullmatch(r"/(?:branches/main|actions/runs(?:\?[a-zA-Z0-9_=&]+|/[0-9]+/attempts/[0-9]+/jobs\?per_page=100))", path):
        raise gate.DeploymentDenied("Unexpected GitHub query")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "PVE-DeepAudit-protected-gate",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token is not None:
        try:
            headers["Authorization"] = "Bearer " + credentials.validate(token)
        except ValueError:
            raise gate.DeploymentDenied("Invalid read credential") from None
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(urllib.request.Request(API + path, headers=headers), timeout=20) as response:
            raw = response.read(2_000_001)
    except urllib.error.HTTPError as exc:
        # Never disclose URLs, credentials, response body or server text.
        remaining = exc.headers.get("X-RateLimit-Remaining") if exc.headers else None
        if exc.code == 429 or (exc.code == 403 and remaining == "0"):
            reason = "RATE_LIMIT"
        elif exc.code in (401, 403):
            reason = "AUTH_DENIED"
        elif exc.code == 404:
            reason = "NOT_FOUND_OR_DENIED"
        elif 300 <= exc.code < 400:
            reason = "REDIRECT_DENIED"
        elif 500 <= exc.code < 600:
            reason = "REMOTE_UNAVAILABLE"
        else:
            reason = "HTTP_DENIED"
        exc.close()
        raise gate.DeploymentDenied("GitHub verification unavailable: " + reason) from None
    except (OSError, urllib.error.URLError):
        raise gate.DeploymentDenied("GitHub verification unavailable: TRANSPORT") from None
    return gate._strict_json(raw, 2_000_000)


def validate_ci(run: dict, jobs: list, sha: str) -> dict:
    if (type(sha) is not str or not gate.SHA40.fullmatch(sha) or
            type(run) is not dict or type(run.get("id")) is not int or
            run.get("head_sha") != sha or run.get("head_branch") != "main" or
            run.get("event") != "push" or run.get("status") != "completed" or
            run.get("conclusion") != "success" or
            run.get("path") != ".github/workflows/tests.yml" or
            type(jobs) is not list or len(jobs) != len(JOBS)):
        raise gate.DeploymentDenied("Exact main CI not successful")
    seen = set()
    for job in jobs:
        if (type(job) is not dict or job.get("name") not in JOBS or
                job["name"] in seen or job.get("head_sha") != sha or
                job.get("status") != "completed" or job.get("conclusion") != "success" or
                type(job.get("steps")) is not list):
            raise gate.DeploymentDenied("CI job missing or failed")
        seen.add(job["name"])
        steps = job["steps"]
        for name in STEPS:
            found = [s for s in steps if type(s) is dict and s.get("name") == name]
            if (len(found) != 1 or found[0].get("status") != "completed" or
                    found[0].get("conclusion") != "success"):
                raise gate.DeploymentDenied("Required CI step missing or failed")
    return dict(issuer.CI)


def observe_ci(sha: str, *, token: str | None = None) -> dict:
    if type(sha) is not str or not gate.SHA40.fullmatch(sha):
        raise gate.DeploymentDenied("Exact candidate SHA required")
    def main_sha():
        return _api("/branches/main", token)["commit"]["sha"]
    if main_sha() != sha:
        raise gate.DeploymentDenied("Remote main differs")
    def read_run():
        response = _api("/actions/runs?head_sha=" + sha + "&event=push&per_page=100", token)
        runs = response.get("workflow_runs")
        if type(runs) is not list or response.get("total_count") != len(runs):
            raise gate.DeploymentDenied("Incomplete run inventory")
        matches = [r for r in runs if type(r) is dict and r.get("head_branch") == "main"
                   and r.get("path") == ".github/workflows/tests.yml"]
        if len(matches) != 1:
            raise gate.DeploymentDenied("Ambiguous main workflow")
        run = matches[0]
        if any(type(run.get(field)) is not int or run[field] <= 0
               for field in ("id", "run_attempt")):
            raise gate.DeploymentDenied("Invalid run or attempt identity")
        return run

    run = read_run()
    response = _api("/actions/runs/" + str(run["id"]) + "/attempts/" +
                    str(run["run_attempt"]) + "/jobs?per_page=100", token)
    jobs = response.get("jobs")
    if type(jobs) is not list or response.get("total_count") != len(jobs):
        raise gate.DeploymentDenied("Incomplete job inventory")
    if (any(type(job) is not dict or type(job.get("run_id")) is not int or
            job["run_id"] != run["id"] or type(job.get("id")) is not int or
            job["id"] <= 0 for job in jobs) or
            len({job["id"] for job in jobs}) != len(jobs)):
        raise gate.DeploymentDenied("Job identities do not match selected workflow run")
    ci = validate_ci(run, jobs, sha)
    # The attempt endpoint is immutable to a retry selection, but the latest
    # run may move while we read it. Refuse ambiguous or changed observations.
    if read_run() != run or main_sha() != sha:
        raise gate.DeploymentDenied("Remote main or workflow attempt moved during verification")
    identity = {**ci, "head_sha": sha, "run_id": run["id"],
                "run_attempt": run["run_attempt"],
                "job_ids": {job["name"]: job["id"] for job in jobs}}
    gate.validate_ci_identity(identity, sha)
    return identity


def materialize_package(repo: Path, commit: str, destination: Path) -> dict:
    """Build a package snapshot from exact Git blob bytes; never checkout hooks."""
    if (not destination.is_absolute() or destination.exists() or
            destination.is_symlink() or destination.resolve().is_relative_to(repo.resolve())):
        raise gate.DeploymentDenied("New external snapshot required")
    tree = plan._tree(repo, commit)
    payloads = {}
    total = 0
    for path, (mode, oid) in sorted(tree.items()):
        if not path.startswith("src/pve_deepaudit/"):
            continue
        if mode != "100644" or not releases._valid_source(path):
            raise gate.DeploymentDenied("Unsupported candidate package entry")
        data = plan._blob(repo, oid)
        total += len(data)
        if total > releases.MAX_TOTAL or len(payloads) >= releases.MAX_FILES:
            raise gate.DeploymentDenied("Package budget exceeded")
        payloads[path] = data
    init = payloads.get(gate.METADATA_FILE, b"")
    matches = re.findall(rb'(?m)^__version__ = "([0-9]+\.[0-9]+\.[0-9]+)"$', init)
    if len(matches) != 1 or not releases.SEMVER.fullmatch(matches[0].decode("ascii")):
        raise gate.DeploymentDenied("Version literal not unique")
    version = matches[0].decode("ascii")
    destination.mkdir(mode=0o755)
    destination.chmod(0o755)
    for folder in ("src", "src/pve_deepaudit", "src/pve_deepaudit/data"):
        (destination / folder).mkdir(mode=0o755)
        (destination / folder).chmod(0o755)
    for path, data in payloads.items():
        fd = os.open(destination / path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW, 0o444)
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), 0o444)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    return {"commit": commit, "version": version, "files": len(payloads)}


def verify_snapshot(repo: Path, commit: str, source: Path) -> str:
    tree = plan._tree(repo, commit)
    expected = {p for p in tree if p.startswith("src/pve_deepaudit/")}
    found = releases._files(source, bundle=False)
    if set(found) != expected:
        raise gate.DeploymentDenied("Snapshot inventory differs from Git")
    for path in sorted(expected):
        raw = releases.read_regular_bounded(found[path], releases.MAX_FILE)
        if tree[path][0] != "100644" or raw != plan._blob(repo, tree[path][1]):
            raise gate.DeploymentDenied("Snapshot bytes differ from Git")
    init = releases.read_regular_bounded(found[gate.METADATA_FILE], releases.MAX_FILE)
    matches = re.findall(rb'(?m)^__version__ = "([0-9]+\.[0-9]+\.[0-9]+)"$', init)
    if len(matches) != 1 or not releases.SEMVER.fullmatch(matches[0].decode("ascii")):
        raise gate.DeploymentDenied("Version literal not unique")
    return matches[0].decode("ascii")


def preclassify(repo: Path, previous: Path, source: Path, signers: Path, *,
                anchor: str, charter_sha256: str, head: str) -> dict:
    """Prove full delta before worker key use; old release must be signed."""
    prior = releases.verify_bundle(previous, signers)
    base = prior["commit"]
    if (not gate.SHA40.fullmatch(anchor) or not gate.SHA40.fullmatch(head) or
            not gate.SHA64.fullmatch(charter_sha256) or
            plan._git(repo, "rev-parse", "--verify", "refs/heads/main", limit=64).strip()
            != head.encode("ascii")):
        raise gate.DeploymentDenied("Pinned main required")
    plan._git(repo, "merge-base", "--is-ancestor", anchor, base)
    plan._git(repo, "merge-base", "--is-ancestor", base, head)
    before, after = plan._tree(repo, base), plan._tree(repo, head)
    old_manifest, _ = plan._bundle(repo, previous, signers, before, base)
    for tree in (before, after):
        if ("docs/PROJECT_CHARTER.md" not in tree or
                hashlib.sha256(plan._blob(repo, tree["docs/PROJECT_CHARTER.md"][1])).hexdigest()
                != charter_sha256):
            raise gate.DeploymentDenied("Charter changed")
    version = verify_snapshot(repo, head, source)
    if tuple(map(int, version.split("."))) <= tuple(map(int, prior["version"].split("."))):
        raise gate.DeploymentDenied("Worker version must advance")
    changes = []
    for path in sorted(before.keys() | after.keys()):
        left, right = before.get(path), after.get(path)
        if left == right:
            continue
        if left and right and left[0] != right[0]:
            raise gate.DeploymentDenied("Mode transition denied")
        changes.append({"path": path, "status": "A" if left is None else
                        "D" if right is None else "M"})
    old_init = plan._blob(repo, before[gate.METADATA_FILE][1])
    new_init = plan._blob(repo, after[gate.METADATA_FILE][1])
    version_only = old_init.replace(
        ('__version__ = "' + old_manifest["version"] + '"').encode(), b"__PIN__") == new_init.replace(
        ('__version__ = "' + version + '"').encode(), b"__PIN__")
    decision = gate.classify_changes(changes, version_only=version_only)
    if not decision["automatic"]:
        raise gate.DeploymentDenied("Protected candidate changes")
    return {"base_commit": base, "candidate_commit": head, "version": version,
            "changes": changes, "level": decision["level"]}


def build_worker_bundle(repo: Path, previous: Path, source: Path,
                        output: Path, worker_key: Path, signers: Path, *,
                        anchor: str, charter_sha256: str, head: str) -> dict:
    """Signer-side contract. Worker key only, not an approval or activation.

    Caller must be a protected signer service with fixed paths; this library
    function is also used in synthetic tests with ephemeral keys.
    """
    pre = preclassify(repo, previous, source, signers, anchor=anchor,
                      charter_sha256=charter_sha256, head=head)
    releases.build_bundle(source, output, head, pre["version"], worker_key,
                          verify_git=False)
    result = plan.plan_candidate(repo, previous, output, signers, anchor=anchor,
                                 charter_sha256=charter_sha256, expected_head=head)
    if result["changes"] != pre["changes"] or result["level"] != pre["level"]:
        raise gate.DeploymentDenied("Signed candidate classification drift")
    return result


def fixed_suite_digest(fixed: Path) -> str:
    issuer._protected_dir(fixed, recursive=True)
    entries = []
    total = 0
    for current, dirs, files in os.walk(fixed, followlinks=False):
        for name in sorted(files):
            p = Path(current) / name
            raw = gate._regular_bytes(p, releases.MAX_FILE) if p.stat().st_size else b""
            total += len(raw)
            if len(entries) >= 5000 or total > 64_000_000:
                raise gate.DeploymentDenied("Fixed suite exceeds budget")
            entries.append((p.relative_to(fixed).as_posix(), hashlib.sha256(raw).hexdigest()))
    return hashlib.sha256(json.dumps(sorted(entries), separators=(",", ":")).encode()).hexdigest()


def produce_evidence(repo: Path, previous: Path, candidate: Path, *,
                     anchor: str, charter_sha256: str, head: str,
                     test_policy_digest: str, fixed_digest: str,
                     test_uid: int, test_gid: int, runtime_uid: int, runtime_gid: int,
                     signer_uids: tuple[int, int], updater_uid: int,
                     token: str | None = None) -> dict:
    """Root coordinator only; exact observations, no caller-provided CI results.

    The coordinator must use protected configuration and reviewed rootfs.
    Sandbox probes are necessary, not a proof of kernel security.
    """
    identities = (test_uid, runtime_uid, *signer_uids, updater_uid)
    if (os.geteuid() != 0 or len(identities) != 5 or
            any(type(x) is not int or x <= 0 for x in identities) or
            len(set(identities)) != len(identities) or
            not gate.SHA64.fullmatch(test_policy_digest) or
            fixed_suite_digest(isolated_runner.FIXED) != fixed_digest):
        raise gate.DeploymentDenied("Independent runner identities/policy required")
    for directory in (repo, previous, candidate):
        issuer._protected_dir(directory, recursive=True)
    gate._check_signer_sets()
    verified = plan.plan_candidate(repo, previous, candidate, gate.RELEASE_SIGNERS,
                                   anchor=anchor, charter_sha256=charter_sha256,
                                   expected_head=head)
    ci = observe_ci(head, token=token)
    for interpreter in isolated_runner.PYTHON:
        for action in ("probe", "security", "tests"):
            if not isolated_runner.run_fixed(candidate, interpreter, action,
                                             uid=test_uid, gid=test_gid):
                raise gate.DeploymentDenied("Independent fixed test failed")
    if not isolated_runner.run_fixed(candidate, "python311", "probe",
                                     uid=runtime_uid, gid=runtime_gid):
        raise gate.DeploymentDenied("Runtime containment probe failed")
    if not isolated_runner.run_fixed(candidate, "python311", "health",
                                     uid=runtime_uid, gid=runtime_gid):
        raise gate.DeploymentDenied("Runtime health probe failed")
    again = plan.plan_candidate(repo, previous, candidate, gate.RELEASE_SIGNERS,
                                anchor=anchor, charter_sha256=charter_sha256,
                                expected_head=head)
    if again != verified or fixed_suite_digest(isolated_runner.FIXED) != fixed_digest:
        raise gate.DeploymentDenied("Protected inputs changed during tests")
    if observe_ci(head, token=token) != ci:
        raise gate.DeploymentDenied("CI changed during tests")
    return {"schema": issuer.EVIDENCE_SCHEMA, "base_commit": verified["base_commit"],
            "candidate_commit": head, "manifest_sha256": verified["manifest_sha256"],
            "test_policy_sha256": test_policy_digest,
            "github_ci": ci, "fixed_tests": dict(issuer.CI),
            "sandbox": dict(issuer.SANDBOX),
            "tested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def seal_bundle(source: Path, destination: Path, signers: Path) -> dict:
    """Copy a signed bundle to a new root-owned, read-only snapshot.

    The input may be signer-owned. Every byte in the copy is verified again;
    source changes do not authorize a different candidate.
    """
    if (os.geteuid() != 0 or destination.exists() or destination.is_symlink() or
            not destination.is_absolute()):
        raise gate.DeploymentDenied("Protected new snapshot required")
    issuer._protected_dir(destination.parent)
    first = releases.verify_bundle(source, signers)
    found = releases._files(source, bundle=True)
    destination.mkdir(mode=0o755)
    destination.chmod(0o755)
    for folder in ("src", "src/pve_deepaudit", "src/pve_deepaudit/data"):
        child = destination / folder
        child.mkdir(mode=0o755)
        child.chmod(0o755)
    for path, file in sorted(found.items()):
        data = releases.read_regular_bounded(file, releases.MAX_FILE)
        fd = os.open(destination / path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW, 0o444)
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), 0o444)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    second = releases.verify_bundle(destination, signers)
    if first != second:
        raise gate.DeploymentDenied("Snapshot release changed")
    issuer._protected_dir(destination, recursive=True)
    return second


def package_digest(source: Path) -> str:
    found = releases._files(source, bundle=False)
    records = [(path, hashlib.sha256(releases.read_regular_bounded(
        found[path], releases.MAX_FILE)).hexdigest()) for path in sorted(found)]
    return hashlib.sha256(json.dumps(records, separators=(",", ":")).encode("ascii")).hexdigest()


def package_changed(repo: Path, base: str, head: str) -> bool:
    """Avoid creating a pending workspace for unchanged/doc-only main."""
    plan._git(repo, "merge-base", "--is-ancestor", base, head)
    before, after = plan._tree(repo, base), plan._tree(repo, head)
    prefix = "src/pve_deepaudit/"
    return ({p: v for p, v in before.items() if p.startswith(prefix)} !=
            {p: v for p, v in after.items() if p.startswith(prefix)})
