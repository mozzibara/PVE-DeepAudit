"""Forced-command SSH gateway to verified, bounded DeepAudit read-only tools.

No command interpolation, subprocess launcher, filesystem path selector,
arbitrary host probe, raw evidence read, code update or SSH credential handling.
The SSH service must independently disable shell, TTY and all forwarding.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Callable

from .ai_audit_tools import _bundle, _verified_report, invoke_read_tool
from .autonomous_probes import validate_audit_output_root
from .autonomous_runtime import (
    load_operator_pbs_config, read_model_json_line,
    run_autonomous_audit, work_safe_completion,
)
from .safeio import read_regular_bounded
from .privileged_broker import SOCKET_PATH

SCHEMA = "pve-deepaudit-ssh-gateway-config-v1"
COMMANDS = frozenset({
    "capabilities", "audit-stdio", "audit-deterministic",
    "latest-findings", "latest-coverage", "latest-verify", "latest-bundle",
})
RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}\Z")
LOG_FILE = "ssh-gateway-events.jsonl"
MAX_RUN_ENTRIES = 2048
MAX_LOG_BYTES = 1_048_576
CONFIG_FIELDS = frozenset({
    "schema", "audit_root", "enabled_commands", "max_rounds",
    "allow_root", "allow_lxc_processes", "include_volume_metadata",
    "pbs_profile", "broker_socket",
})
CONFIG_REQUIRED = CONFIG_FIELDS - {"pbs_profile", "broker_socket"}


class GatewayPolicyError(ValueError):
    """A closed command, root/permission or input policy was not satisfied."""


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise GatewayPolicyError("Duplicate operator gateway configuration key")
        result[key] = value
    return result


def load_gateway_config(file: Path) -> dict[str, Any]:
    """Read an owner-only pinned operator policy; never trust SSH environment."""
    path = Path(file)
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise GatewayPolicyError("Gateway policy must be an absolute non-symlink file")
    try:
        raw = read_regular_bounded(path, 8192)
        meta = path.stat()
    except (OSError, ValueError) as exc:
        raise GatewayPolicyError("Gateway policy is inaccessible or not private") from None
    file_mode = stat.S_IMODE(meta.st_mode)
    # A restricted SSH account must not need write permission to its own
    # policy. Accept root-owned, group-readable 0640, if the account belongs
    # to precisely that group. The operator provisions a root-owned parent.
    own_private = (meta.st_uid == os.geteuid() and file_mode in (0o400, 0o600))
    root_group_read = (
        os.geteuid() != 0 and meta.st_uid == 0 and
        meta.st_gid in (os.getegid(), *os.getgroups()) and
        file_mode in (0o440, 0o640)
    )
    if not stat.S_ISREG(meta.st_mode) or not (own_private or root_group_read):
        raise GatewayPolicyError("Gateway policy ownership/mode not trusted")
    try:
        policy = json.loads(raw.decode("utf-8"), object_pairs_hook=_object_pairs,
                            parse_constant=lambda _: (_ for _ in ()).throw(
                                GatewayPolicyError("Nonfinite policy number")))
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise GatewayPolicyError("Invalid gateway policy JSON") from None
    if (not isinstance(policy, dict) or set(policy) - CONFIG_FIELDS or
            not CONFIG_REQUIRED <= set(policy) or policy["schema"] != SCHEMA):
        raise GatewayPolicyError("Gateway policy schema mismatch")
    if (type(policy["allow_root"]) is not bool or
            type(policy["allow_lxc_processes"]) is not bool or
            type(policy["include_volume_metadata"]) is not bool):
        raise GatewayPolicyError("Gateway policy Boolean fields must be explicit")
    if os.geteuid() == 0 and policy["allow_root"] is not True:
        raise GatewayPolicyError("Root-mode gateway requires explicit private authorization")
    commands = policy["enabled_commands"]
    if (type(commands) is not list or not commands or
            len(commands) > len(COMMANDS) or
            any(type(v) is not str or v not in COMMANDS for v in commands) or
            len(commands) != len(set(commands))):
        raise GatewayPolicyError("Unregistered or duplicate SSH gateway command")
    rounds = policy["max_rounds"]
    if type(rounds) is not int or not 1 <= rounds <= 8:
        raise GatewayPolicyError("Gateway audit round budget must be 1..8")
    if type(policy["audit_root"]) is not str:
        raise GatewayPolicyError("Gateway audit output is not a literal path")
    try:
        root = validate_audit_output_root(Path(policy["audit_root"]))
    except (OSError, ValueError):
        raise GatewayPolicyError("Gateway evidence root is not pre-provisioned privately") from None
    if "broker_socket" in policy:
        if type(policy["broker_socket"]) is not str or policy["broker_socket"] != SOCKET_PATH:
            raise GatewayPolicyError("Untrusted or non-pinned privileged broker socket")
    if "pbs_profile" in policy:
        if type(policy["pbs_profile"]) is not str or not Path(
                policy["pbs_profile"]).is_absolute():
            raise GatewayPolicyError("Pinned PBS profile must be an absolute private file")
        try:
            load_operator_pbs_config(Path(policy["pbs_profile"]))
        except (ValueError, OSError, TypeError):
            raise GatewayPolicyError("Pinned operator PBS configuration rejected") from None
    return {
        "audit_root": root,
        "enabled_commands": frozenset(commands),
        "max_rounds": rounds,
        "allow_root": policy["allow_root"],
        "allow_lxc_processes": policy["allow_lxc_processes"],
        "include_volume_metadata": policy["include_volume_metadata"],
        "pbs_profile": (Path(policy["pbs_profile"]) if "pbs_profile" in policy else None),
        "broker_socket": (Path(policy["broker_socket"]) if "broker_socket" in policy else None),
    }


def select_latest_run(root: Path) -> Path:
    """Choose exactly the latest private local run; never follow a run symlink.

    Verification is intentionally performed separately by the v0.5.35
    source-aware read tools. No silent fallback to an earlier healthy run.
    """
    parent = validate_audit_output_root(root)
    eligible: list[Path] = []
    count = 0
    for path in parent.iterdir():
        count += 1
        if count > MAX_RUN_ENTRIES:
            raise GatewayPolicyError("Audit run list exceeds fixed safety budget")
        if not RUN_ID.fullmatch(path.name):
            continue
        if path.is_symlink():
            raise GatewayPolicyError("Symlinked audit result prohibited")
        meta = path.stat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid()
                or stat.S_IMODE(meta.st_mode) != 0o700):
            raise GatewayPolicyError("Untrusted audit result directory")
        eligible.append(path)
    if not eligible:
        raise GatewayPolicyError("No private audit run available")
    return max(eligible, key=lambda p: p.name)


def append_event(root: Path, action: str, outcome: str) -> None:
    """Persist bounded enum-only SSH invocation metadata without credentials."""
    parent = validate_audit_output_root(root)
    safe_action = action if type(action) is str and action in COMMANDS else "rejected"
    if outcome not in {"started", "ok", "denied", "error"}:
        raise GatewayPolicyError("Invalid SSH event status")
    record = {
        "schema": "pve-deepaudit-ssh-invocation-v1",
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "action": safe_action, "outcome": outcome,
    }
    line = (json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n").encode()
    if len(line) > 512:
        raise GatewayPolicyError("SSH event exceeds source bound")
    directory = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(LOG_FILE, flags, 0o600, dir_fd=directory)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or
                    st.st_size + len(line) > MAX_LOG_BYTES):
                raise GatewayPolicyError("SSH gateway event ledger not private or full")
            if os.write(fd, line) != len(line):
                raise GatewayPolicyError("Incomplete SSH gateway event record")
        finally:
            os.close(fd)
    finally:
        os.close(directory)


@contextmanager
def exclusive_audit_session(root: Path):
    """One bounded audit process at a time across independent SSH sessions.

    An owner-only, no-follow Linux flock is held until all model turns finish.
    Failed locking never runs a host command or silently joins another scan.
    """
    parent = validate_audit_output_root(root)
    directory = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_CLOEXEC", 0))
    try:
        fd = os.open("ssh-gateway-audit.lock",
                     os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=directory)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or
                    meta.st_uid != os.geteuid() or
                    stat.S_IMODE(meta.st_mode) != 0o600):
                raise GatewayPolicyError("SSH gateway audit lock is not private")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise GatewayPolicyError("Another bounded read-only audit is active") from None
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _safe_capabilities(config: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "pve-deepaudit-ssh-gateway-v1",
        "commands": sorted(config["enabled_commands"]),
        "arbitrary_shell": False, "host_write_allowed": False,
        "sshd_forwarding_policy_verified": False,
        "requires_sshd_disableforwarding": True,
        "raw_evidence_exposed": False,
        "privileged_broker_configured": config.get("broker_socket") is not None,
        "privileged_broker_runtime_verified": False,
        "run_path_disclosed": False, "pvesh_is_root_only": True,
        "authenticity": "local-integrity-not-remote-attestation",
        "note": "OpenSSH key/Match restrictions are external prerequisites",
    }


def dispatch_gateway(
    config: dict[str, Any], original: str | None,
    *, decide: Callable[[dict[str, Any]], str] | None = None,
) -> dict[str, Any]:
    """Map exact SSH_ORIGINAL_COMMAND to one safe, closed operation."""
    if (type(original) is not str or original not in COMMANDS or
            original not in config["enabled_commands"]):
        raise GatewayPolicyError("SSH requested an unregistered command")
    if original == "capabilities":
        return _safe_capabilities(config)
    if original in {"audit-stdio", "audit-deterministic"}:
        if original == "audit-stdio" and decide is None:
            raise GatewayPolicyError("Model stdio decision adapter required")
        if original == "audit-deterministic" and decide is not None:
            raise GatewayPolicyError("Deterministic audit cannot accept client code")
        # A second SSH session cannot initiate concurrent root/PVE/USB
        # observation while an earlier Work model is awaiting a decision.
        with exclusive_audit_session(config["audit_root"]):
            pbs_profile = config["pbs_profile"]
            pbs = load_operator_pbs_config(pbs_profile) if pbs_profile else None
            result = run_autonomous_audit(
                config["audit_root"],
                decide=decide, max_rounds=config["max_rounds"],
                allow_lxc_processes=config["allow_lxc_processes"],
                include_volume_metadata=config["include_volume_metadata"],
                pbs_config=pbs,
                privileged_broker=config.get("broker_socket"),
            )
        return work_safe_completion(result)
    run = select_latest_run(config["audit_root"])
    if original == "latest-findings":
        return invoke_read_tool("get_findings", run_dir=run, limit=100)
    if original == "latest-coverage":
        return invoke_read_tool("get_coverage", run_dir=run, limit=100)
    if original == "latest-verify":
        return invoke_read_tool("verify_run", run_dir=run, limit=100)
    if original == "latest-bundle":
        report, payload, verdict = _verified_report(run)
        body = _bundle(report, payload, verdict, limit=100)
        if len(json.dumps(body, ensure_ascii=True).encode()) > 2_000_000:
            raise GatewayPolicyError("Minimized verified bundle exceeds fixed budget")
        return body
    raise GatewayPolicyError("Unsupported SSH operation")


def ssh_gateway_main(config_path: Path) -> int:
    """Entrypoint for an SSH forced-command key; fail closed on log failure."""
    policy = None
    action = os.environ.get("SSH_ORIGINAL_COMMAND")
    started = False
    try:
        policy = load_gateway_config(config_path)
        if type(action) is not str or action not in policy["enabled_commands"]:
            raise GatewayPolicyError("Unregistered SSH forced command")
        # This log must succeed BEFORE any privileged/observational probe.
        # It contains no raw SSH_ORIGINAL_COMMAND, address or user identity.
        append_event(policy["audit_root"], action, "started")
        started = True

        def work_decision(state: dict[str, Any]) -> str:
            request = {
                "schema": "pve-deepaudit-work-stdio-decision-v1",
                "type": "decision-request", "permitted_fields_only": True,
                "state": state,
            }
            print(json.dumps(request, separators=(",", ":")), flush=True)
            return read_model_json_line(sys.stdin.buffer, timeout=60)

        result = dispatch_gateway(
            policy, action,
            decide=(work_decision if action == "audit-stdio" else None),
        )
        # The operation is not acknowledged unless an enum-only terminal
        # event was durably appended to the owner-private audit directory.
        append_event(policy["audit_root"], action, "ok")
        print(json.dumps(result, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False), flush=True)
        return 0
    except (GatewayPolicyError, ValueError, OSError, RuntimeError,
            TypeError, TimeoutError, EOFError):
        if policy is not None:
            try:
                append_event(policy["audit_root"], action or "", "error" if started
                             else "denied")
            except (GatewayPolicyError, OSError, ValueError):
                print("SSH audit invocation ledger unavailable", file=sys.stderr)
        # Never print the exception or raw original command/token/path.
        print("SSH audit gateway denied or unable to complete request",
              file=sys.stderr)
        return 2
