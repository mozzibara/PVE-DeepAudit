"""Fixed local supervisor; updater and candidate run under different host UIDs.

A private inherited socket carries only release identities and health/advice
requests from a pinned updater. No network listener, arbitrary path, shell,
or host service control. Root only supervises the protected worker workspace.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile

from ops.worker import approval_issuer as issuer, autodeploy as gate
from ops.worker import coordinator as co, isolated_runner, pipeline
from ops.worker import projection_bridge as bridge, recovery

ROOT = issuer.ROOT
MAX_MESSAGE = 4096
PHASES = {"baseline", "pre_activate", "post_activate", "rollback"}


def _send(sock: socket.socket, value: dict) -> None:
    raw = co._json_bytes(value)
    if len(raw) > MAX_MESSAGE:
        raise gate.DeploymentDenied("Supervisor message too large")
    sock.sendall(raw)


def _receive(reader) -> dict:
    raw = reader.readline(MAX_MESSAGE + 1)
    if not raw or len(raw) > MAX_MESSAGE or not raw.endswith(b"\n"):
        raise gate.DeploymentDenied("Supervisor message missing or oversized")
    return gate._strict_json(raw, MAX_MESSAGE)


def validate_request(value: dict, operation: str) -> dict:
    if (type(value) is not dict or set(value) != {"kind", "release_id", "manifest_sha256", "phase"} or
            type(value["kind"]) is not str or value["kind"] not in {"health", "advice"} or
            type(value["release_id"]) is not str or not gate.RELEASE_ID.fullmatch(value["release_id"]) or
            type(value["manifest_sha256"]) is not str or not gate.SHA64.fullmatch(value["manifest_sha256"]) or
            type(value["phase"]) is not str):
        raise gate.DeploymentDenied("Malformed supervisor request")
    if value["kind"] == "health":
        if (value["phase"] not in PHASES or operation not in {"deploy", "recover"} or
                (operation == "recover" and value["phase"] != "rollback")):
            raise gate.DeploymentDenied("Health request outside fixed operation")
    elif operation != "audit" or value["phase"] != "advisory":
        raise gate.DeploymentDenied("Runtime request outside fixed operation")
    return dict(value)


def _ready() -> tuple[Path, Path, Path]:
    ready = ROOT / "ready"
    issuer._protected_dir(ready, recursive=True)
    complete = gate._strict_json(issuer._root_bytes(ready / "complete.json", 4096), 4096)
    candidate = ROOT / "candidate"
    issuer._protected_dir(candidate, recursive=True)
    verified = gate.verify_bundle(candidate, gate.RELEASE_SIGNERS)
    digest = hashlib.sha256(gate._regular_bytes(candidate / "manifest.json", 262144)).hexdigest()
    if complete != {"schema": "pve-deepaudit-ready-candidate-v1",
                    "candidate_commit": verified["commit"], "manifest_sha256": digest,
                    "release_id": verified["release_id"]}:
        raise gate.DeploymentDenied("Prepared candidate incomplete")
    receipt, signature = ready / "receipt.json", ready / "receipt.sig"
    gate._verify_approval(issuer._root_bytes(receipt, gate.MAX_RECEIPT), signature)
    return candidate, receipt, signature


def _remote_health(sock, reader, release, digest, phase):
    _send(sock, {"kind": "health", "release_id": release,
                 "manifest_sha256": digest, "phase": phase})
    return _receive(reader)


def updater_role(policy: dict, operation: str, fd: int) -> None:
    if (os.geteuid() != policy["updater_uid"] or os.getegid() != policy["updater_gid"]
            or operation not in {"deploy", "recover", "audit"} or fd < 3):
        raise gate.DeploymentDenied("Wrong local updater identity")
    gate.load_policy()
    gate._worker_dirs(gate.WORKER_ROOT)
    with socket.socket(fileno=fd) as sock, sock.makefile("rb") as reader:
        sock.settimeout(120)

        def health(release, digest, phase):
            return _remote_health(sock, reader, release, digest, phase)

        if operation == "deploy":
            bundle, receipt, signature = _ready()
            result = recovery.deploy_durable(bundle, receipt, signature, health_check=health)
        elif operation == "recover":
            result = recovery.recover(health_check=health)
        else:
            with gate._deployment_lock(gate.WORKER_ROOT):
                recovery.require_idle(gate.WORKER_ROOT)
                current = gate._current(gate.WORKER_ROOT)
                digest = gate._verified_digest(gate.WORKER_ROOT / "versions" / current, current)
                _send(sock, {"kind": "advice", "release_id": current,
                             "manifest_sha256": digest, "phase": "advisory"})
                response = _receive(reader)
                if response != {"accepted": True}:
                    raise gate.DeploymentDenied("Isolated advisory not accepted")
                result = {"status": "ADVISORY_COMPLETE", "resume_allowed": True}
        _send(sock, {"kind": "result", "status": result["status"],
                     "resume_allowed": result["resume_allowed"]})


def project_private_run(private: Path) -> dict:
    """A trusted local producer hands off a finalized root-private run.

    No transport or collector privilege is granted here. Local integrity
    checks are not authentication of a report from an untrusted producer.
    """
    if os.geteuid() != 0:
        raise gate.DeploymentDenied("Root-private report reader required")
    issuer._protected_dir(private, recursive=True)
    info = private.lstat()
    if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise gate.DeploymentDenied("Private report directory must be root-only")
    for current, directories, files in os.walk(private, followlinks=False):
        for name in directories + files:
            item = (Path(current) / name).lstat()
            if (item.st_uid != 0 or item.st_gid != 0 or
                    stat.S_IMODE(item.st_mode) & 0o077 or
                    not (stat.S_ISDIR(item.st_mode) or
                         (stat.S_ISREG(item.st_mode) and item.st_nlink == 1))):
                raise gate.DeploymentDenied("Report handoff not root-private")
    return bridge.project_for_worker(private)


def _handle(policy: dict, request: dict, *, operation: str) -> tuple[dict, dict | None]:
    value = validate_request(request, operation)
    rid, digest = value["release_id"], value["manifest_sha256"]
    original = gate.WORKER_ROOT / "versions" / rid
    # Copy only a verified signed version, not an arbitrary updater path.
    with tempfile.TemporaryDirectory(prefix="isolated-", dir=ROOT) as name:
        scratch = Path(name)
        scratch.chmod(0o755)
        bundle = scratch / "bundle"
        pipeline.seal_bundle(original, bundle, gate.RELEASE_SIGNERS)
        if gate._verified_digest(bundle, rid) != digest:
            raise gate.DeploymentDenied("Supervisor artifact identity mismatch")
        uid, gid = policy["runtime_uid"], policy["runtime_gid"]
        if value["kind"] == "health":
            healthy = all(isolated_runner.run_fixed(bundle, "python311", action,
                         uid=uid, gid=gid) for action in ("probe", "health"))
            return {"release_id": rid, "manifest_sha256": digest,
                    "phase": value["phase"], "healthy": healthy}, None
        # Only a root-protected private run may feed the pinned projector.
        private = ROOT / "private-run"
        projected = project_private_run(private)
        input_dir = scratch / "projected"
        input_dir.mkdir(mode=0o755)
        input_dir.chmod(0o755)
        co.write_new(input_dir / "projected.json", co._json_bytes(projected))
        if not isolated_runner.run_fixed(bundle, "python311", "probe", uid=uid, gid=gid):
            raise gate.DeploymentDenied("Runtime isolation probe failed")
        raw = isolated_runner.run_projected(bundle, input_dir, uid=uid, gid=gid)
        result = bridge.validate_advice(gate._strict_json(raw, MAX_MESSAGE), projected)
        return {"accepted": True}, result


def supervise(operation: str) -> dict:
    if os.geteuid() != 0 or operation not in {"deploy", "recover", "audit"}:
        raise gate.DeploymentDenied("Protected supervisor operation required")
    policy = co.load_policy()
    with co.coordinator_lock():
        co.verify_test_policy(policy)
        gate._check_signer_sets()
        if operation == "deploy":
            _ready()
        parent, child = socket.socketpair()
        try:
            parent.settimeout(120)
            with subprocess.Popen(
                ["/usr/bin/python3", "-I", "-B", str(co.ROLE_ENTRY),
                 "updater-" + operation, str(child.fileno())],
                user=policy["updater_uid"], group=policy["updater_gid"], extra_groups=[],
                umask=0o077, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"},
                cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, pass_fds=(child.fileno(),),
                start_new_session=True) as proc:
                child.close()
                advice = None
                final = None
                try:
                    with parent.makefile("rb") as reader:
                        for _ in range(6):
                            req = _receive(reader)
                            if req.get("kind") == "result":
                                final = req
                                break
                            response, result = _handle(policy, req, operation=operation)
                            if result is not None:
                                if advice is not None:
                                    raise gate.DeploymentDenied("Duplicate advisory")
                                advice = result
                            _send(parent, response)
                    if proc.wait(timeout=10) != 0:
                        raise gate.DeploymentDenied("Updater failed")
                except BaseException:
                    proc.kill()
                    proc.wait()
                    raise
                if (type(final) is not dict or set(final) != {"kind", "status", "resume_allowed"}
                        or final["status"] not in {"ACTIVATED", "RECOVERED", "RECOVERY_BLOCKED",
                                                    "IDLE", "ADVISORY_COMPLETE"}
                        or type(final["resume_allowed"]) is not bool or
                        (operation == "audit" and (advice is None or
                         final["status"] != "ADVISORY_COMPLETE"))):
                    raise gate.DeploymentDenied("Incomplete supervisor operation")
                allowed = {"deploy": {"ACTIVATED", "RECOVERED", "RECOVERY_BLOCKED"},
                           "recover": {"IDLE", "RECOVERED", "RECOVERY_BLOCKED"},
                           "audit": {"ADVISORY_COMPLETE"}}[operation]
                if (final["status"] not in allowed or
                        final["resume_allowed"] != (final["status"] != "RECOVERY_BLOCKED")):
                    raise gate.DeploymentDenied("Unexpected operation result")
                rotated = False
                if final["status"] == "ACTIVATED":
                    from ops.worker import rotation
                    rotated = rotation.reconcile_success(policy)
                    if not rotated:
                        raise gate.DeploymentDenied("Activated baseline reconciliation pending")
                return {"status": final["status"], "resume_allowed": final["resume_allowed"],
                        "baseline_advanced": rotated, "advice": advice,
                        "host_configuration_changed": False}
        finally:
            parent.close()
            child.close()
