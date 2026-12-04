"""Bounded administrative route rehearsal, not a production Native entrypoint.

Trusted in-process discovery and capture adapters must be provided by a
future independently reviewed signed controller. No default executor, CLI,
remote transport, raw output persistence, retries, or live authorization.
"""
from __future__ import annotations

from enum import Enum
from types import MappingProxyType
import re
import hashlib
import time
from typing import Any, Callable

from .admin_readonly_projection import plan_admin_routes
from .guest_readonly_collector import (
    NAME, VERSION, project_os_packages, project_systemd_services,
)
from .privacy_projection import token

MAX_CALLS = 96
MAX_SECONDS = 120
MAX_OUTPUT = 120_000
COMMAND_SECONDS = 8


class Operation(Enum):
    OS = "linux-os"
    KERNEL = "linux-kernel"
    DEB = "linux-deb"
    RPM = "linux-rpm"
    APK = "linux-apk"
    SERVICE_FILES = "linux-service-files"
    SERVICE_UNITS = "linux-service-units"
    TIMER_FILES = "linux-timer-files"
    TIMER_UNITS = "linux-timer-units"


_FIXED = MappingProxyType({
    Operation.OS: ("/bin/cat", "/etc/os-release"),
    Operation.KERNEL: ("/usr/bin/uname", "-srm"),
    Operation.DEB: ("/usr/bin/dpkg-query", "-W",
        "-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\t${Depends}\n"),
    Operation.RPM: ("/usr/bin/rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n"),
    Operation.APK: ("/sbin/apk", "info", "-v"),
    Operation.SERVICE_FILES: ("/usr/bin/systemctl", "list-unit-files", "--type=service",
        "--all", "--no-legend", "--no-pager", "--plain"),
    Operation.SERVICE_UNITS: ("/usr/bin/systemctl", "list-units", "--type=service",
        "--all", "--no-legend", "--no-pager", "--plain"),
    Operation.TIMER_FILES: ("/usr/bin/systemctl", "list-unit-files", "--type=timer",
        "--all", "--no-legend", "--no-pager", "--plain"),
    Operation.TIMER_UNITS: ("/usr/bin/systemctl", "list-units", "--type=timer",
        "--all", "--no-legend", "--no-pager", "--plain"),
})


def fixed_lxc_argv(target: dict[str, str], operation: Operation) -> tuple[str, ...]:
    if (type(operation) is not Operation or operation not in _FIXED or
            type(target) is not dict or target.get("route") != "pct" or
            target.get("type") != "lxc" or target.get("state") != "running" or
            target.get("reason") != "candidate-only" or type(target.get("vmid")) is not str or
            not re.fullmatch(r"[1-9][0-9]{1,9}", target["vmid"])):
        raise ValueError("Invalid fixed LXC candidate or operation")
    return ("/usr/sbin/pct", "exec", target["vmid"], "--", *_FIXED[operation])


def _platform(os_text: str | None, kernel_text: str | None) -> dict[str, Any]:
    fields = {}
    if type(os_text) is str and len(os_text) <= 16384:
        for line in os_text.splitlines():
            key, sep, value = line.partition("=")
            if not sep or key not in ("ID", "VERSION_ID"):
                continue
            if key in fields:
                return {"status": "partial", "distribution_id": None,
                        "distribution_version": None, "kernel_release": None, "architecture": None}
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            fields[key] = value if NAME.fullmatch(value) else None
    parts = kernel_text.strip().split() if type(kernel_text) is str and len(kernel_text) <= 512 else []
    linux = len(parts) == 3 and parts[0] == "Linux"
    result = {"status": "partial", "distribution_id": fields.get("ID") if linux else None,
              "distribution_version": fields.get("VERSION_ID") if linux else None,
              "kernel_release": parts[1] if linux and VERSION.fullmatch(parts[1]) else None,
              "architecture": parts[2] if linux and NAME.fullmatch(parts[2]) else None}
    if all(v is not None for k, v in result.items() if k != "status"):
        result["status"] = "observed"
    return result


def _snapshot(inventory: list[dict[str, Any]]) -> list[dict[str, str]]:
    return sorted(plan_admin_routes(inventory), key=lambda r: (r["type"], int(r["vmid"])))


def _rehearse(inventory: list[dict[str, Any]], discover: Callable,
              capture: Callable, *, secret: bytes) -> dict[str, Any]:
    """Run the fixed route through trusted adapters; currently synthetic only.

    Discovery callback must itself be independently bounded and authoritative.
    Capture callback follows bounded_capture's return convention. No production
    caller exists yet. Snapshot equality cannot prove VMID incarnation.
    """
    if type(secret) is not bytes or len(secret) < 32:
        raise ValueError("Independent run key required")
    initial = _snapshot(inventory)
    deadline = time.monotonic() + MAX_SECONDS
    calls = 0
    stopped = False
    uncertain = False
    drift = False
    rows = []

    def unchanged() -> bool:
        if time.monotonic() >= deadline:
            return False
        try:
            return _snapshot(discover()) == initial and time.monotonic() < deadline
        except (OSError, ValueError, TypeError):
            return False

    def read(target: dict[str, str], op: Operation) -> tuple[str | None, str]:
        nonlocal calls, stopped, uncertain
        remaining = int(deadline - time.monotonic())
        if stopped or calls >= MAX_CALLS or remaining <= 0:
            stopped = True
            return None, "unavailable"
        argv = fixed_lxc_argv(target, op)
        calls += 1
        try:
            result = capture(argv, min(remaining, COMMAND_SECONDS), MAX_OUTPUT)
        except (OSError, ValueError, TimeoutError):
            stopped = uncertain = True
            return None, "unavailable"
        if type(result) is not tuple or len(result) != 5:
            stopped = uncertain = True
            return None, "unavailable"
        raw, stderr, code, truncated, timed_out = result
        if (type(truncated) is not bool or type(timed_out) is not bool or
                type(raw) is not str or type(stderr) is not str or type(code) is not int):
            stopped = uncertain = True
            return None, "unavailable"
        if (timed_out or truncated or len(raw) > MAX_OUTPUT or len(stderr) > MAX_OUTPUT or
                code != 0 or time.monotonic() >= deadline):
            # Wrapper failure cannot prove remote process termination.
            stopped = uncertain = True
            return None, "timeout" if timed_out else "truncated" if truncated else "unavailable"
        return raw, "observed"

    for target in initial:
        row: dict[str, Any] = {"type": target["type"], "vmid": target["vmid"],
            "source": "synthetic-admin-pct-rehearsal" if target["route"] == "pct" else "none",
            "status": "unknown", "reason": target["reason"], "observations": {},
            "native_authenticated_guest_evidence": False, "independent_incarnation_verified": False}
        rows.append(row)
        if stopped:
            row["reason"] = "route-stopped"
            continue
        if target["route"] != "pct":
            row["reason"] = "qga-capability-unverified" if target["route"] == "qga-probe" else target["reason"]
            continue
        if not unchanged():
            drift = stopped = True
            row["reason"] = "inventory-unverified"
            continue
        os_text, _ = read(target, Operation.OS)
        kernel_text, _ = read(target, Operation.KERNEL)
        platform = _platform(os_text, kernel_text)
        observations: dict[str, Any] = {"platform": platform}
        manager = None
        distribution = platform["distribution_id"]
        if distribution in ("debian", "ubuntu"):
            manager, operation = "deb", Operation.DEB
        elif distribution in ("fedora", "rhel", "centos", "rocky", "almalinux", "opensuse-leap", "sles"):
            manager, operation = "rpm", Operation.RPM
        elif distribution == "alpine":
            manager, operation = "apk", Operation.APK
        if manager is not None and not stopped:
            raw, state = read(target, operation)
            observations["packages"] = project_os_packages(manager, raw, state)
        if manager in ("deb", "rpm") and not stopped:
            outputs = {
                "service": (read(target, Operation.SERVICE_FILES), read(target, Operation.SERVICE_UNITS)),
                "timer": (read(target, Operation.TIMER_FILES), read(target, Operation.TIMER_UNITS)),
            }
            observations["systemd"] = project_systemd_services(outputs)
        if not unchanged():
            drift = stopped = True
            row["reason"] = "inventory-drift-or-budget"
            continue
        row["observations"] = observations
        row["status"] = "partial" if platform["distribution_id"] else "unknown"
        row["reason"] = "execution-uncertain" if uncertain else "bounded-linux-observation-only"
        # Missing Docker, Python, service use and independent identity stay unknown.
        row["docker"] = "not-collected"
        row["python"] = "not-collected"
    return {
        "schema": "pve-deepaudit-admin-rehearsal-v1",
        "proof_level": "SYNTHETIC_ONLY",
        "private_rows": rows,
        "safe": {
            "status": "partial" if any(r["status"] == "partial" for r in rows) else "unknown",
            "rows": [{"type": r["type"], "guest_ref": token(secret, "admin-rehearsal-guest", r["type"]+":"+r["vmid"]),
                      "status": r["status"], "source": r["source"], "reason": r["reason"]} for r in rows],
            "calls": calls, "inventory_drift_or_unverified": drift,
            "execution_uncertain": uncertain, "native_authenticated_guest_evidence": False,
            "production_execution_enabled": False, "restore_verified": False,
        },
    }


def rehearse_admin_inventory(inventory: list[dict[str, Any]], discover: Callable,
                             capture: Callable, *, secret: bytes) -> dict[str, Any]:
    """Exercise fixed route with supplied synthetic adapters; no default transport."""
    if not callable(discover) or not callable(capture):
        raise ValueError("Explicit rehearsal adapters required")
    return _rehearse(inventory, discover, capture, secret=secret)


ADMIN_APPROVAL_SCHEMA = "pve-deepaudit-admin-approval-v1"
ADMIN_APPROVAL_NAMESPACE = "pve-deepaudit-admin-audit-v1"


def _pin(value, n):
    if type(value) is not str or not re.fullmatch("[0-9a-f]{"+str(n)+"}", value):
        raise ValueError("Invalid administrative approval pin")


def build_admin_approval(inventory, *, commit, control_manifest, release_manifest,
                         prior_plan_sha256, approval_id, issued, expires):
    """Canonical review document; generating it does NOT authorize execution."""
    for value,n in ((commit,40),(control_manifest,64),(release_manifest,64),
                    (prior_plan_sha256,64),(approval_id,32)):
        _pin(value,n)
    if (type(issued) is not int or type(expires) is not int or
            issued < 0 or not 0 < expires-issued <= 3600):
        raise ValueError("Invalid administrative approval window")
    from .policy_generation import digest
    registry = {op.value:list(argv) for op,argv in _FIXED.items()}
    return {"schema":ADMIN_APPROVAL_SCHEMA, "approval_id":approval_id,
            "commit":commit,"control_manifest":control_manifest,
            "release_manifest":release_manifest,"prior_plan_sha256":prior_plan_sha256,
            "issued":issued,"expires":expires,"routes":_snapshot(inventory),
            "registry_sha256":digest(registry),
            "max_calls":MAX_CALLS,"max_seconds":MAX_SECONDS,
            "max_output":MAX_OUTPUT,"command_seconds":COMMAND_SECONDS,
            "profile":"fixed-linux-admin-v1",
            "automatic_retry":False,"automatic_deployment_enabled":False,
            "provisioning_authorized":False,"production_execution_enabled":False}


def validate_admin_approval(doc, inventory, *, commit, control_manifest,
                            release_manifest, prior_plan_sha256, now):
    """Bind exact candidate source, review plan, inventory, registry and bounds."""
    from .policy_generation import canonical
    if type(doc) is not dict or type(now) is not int:
        raise ValueError("Malformed administrative approval")
    try:
        expected = build_admin_approval(inventory,commit=commit,
            control_manifest=control_manifest,release_manifest=release_manifest,
            prior_plan_sha256=prior_plan_sha256,approval_id=doc["approval_id"],
            issued=doc["issued"],expires=doc["expires"])
        if canonical(doc)!=canonical(expected) or not doc["issued"]<=now<doc["expires"]:
            raise ValueError("Administrative approval differs or expired")
    except (KeyError,TypeError,OverflowError,RecursionError):
        raise ValueError("Malformed administrative approval") from None
    return expected


def verify_admin_review_signatures(doc, directory, *, control_signers, release_signers):
    """Verify exact detached review signatures using existing independent anchors.

    Root-owned paths only; this review helper is not a live executor, does not
    consume any existing approval and cannot activate a collection route.
    The eventual installed caller must additionally bind these anchors to the
    active Control/Release and reserve the one-use attempt before launch.
    """
    from pathlib import Path
    from .policy_generation import root_dir, root_bytes, canonical
    from .release_management import _command
    directory,control_signers,release_signers = map(Path,(directory,control_signers,release_signers))
    root_dir(directory)
    identities=[]
    for path in (control_signers,release_signers):
        raw=root_bytes(path,8192)
        fields=raw.decode("ascii").split()
        if len(raw.splitlines())!=1 or len(fields)!=3 or fields[:2]!=["pve-deepaudit-release","ssh-ed25519"]:
            raise ValueError("Invalid independent review signer")
        identities.append(fields[2])
    if identities[0]==identities[1]:
        raise ValueError("Independent review keys required")
    payload=canonical(doc)
    if len(payload)>131072:
        raise ValueError("Unbounded administrative approval")
    if root_bytes(directory/"approval.json",131072)!=payload:
        raise ValueError("Administrative approval bytes differ")
    for name,anchor in (("control",control_signers),("release",release_signers)):
        signature=directory/(name+".sig")
        root_bytes(signature,32768)
        _command(["/usr/bin/ssh-keygen","-Y","verify","-f",str(anchor),
                  "-I","pve-deepaudit-release","-n",ADMIN_APPROVAL_NAMESPACE,
                  "-s",str(signature)],data=payload)
    return hashlib.sha256(payload).hexdigest()


def fixed_qga_argv(target: dict[str, str], operation: Operation,
                   capabilities: frozenset[str]) -> tuple[str, ...]:
    """Build a fixed synchronous PVE CLI candidate, never submit a command."""
    if (type(capabilities) is not frozenset or
            not {"guest-exec", "guest-exec-status"} <= capabilities or
            type(target) is not dict or target.get("type") != "qemu" or
            target.get("route") != "qga-probe" or
            target.get("state") != "running" or target.get("reason") != "candidate-only"):
        raise ValueError("QGA candidate or capability unverified")
    # Reuse the exact Linux fixed registry and selector validation.
    argv = fixed_lxc_argv({**target,"type":"lxc","route":"pct"},operation)
    if not 100<=int(target["vmid"])<=999999999:
        raise ValueError("Invalid PVE VMID")
    return ("/usr/sbin/qm","guest","exec",target["vmid"],"--synchronous","1",
            "--timeout",str(COMMAND_SECONDS),"--",*argv[4:])


def project_qga_capabilities(data: Any) -> frozenset[str]:
    """Only explicitly enabled capabilities from a fixed agent info response."""
    if type(data) is not dict or type(data.get("supported_commands")) is not list:
        return frozenset()
    rows=data["supported_commands"]
    if len(rows)>512:
        return frozenset()
    seen=set()
    enabled=set()
    for row in rows:
        if type(row) is not dict or type(row.get("name")) is not str:
            return frozenset()
        name=row["name"]
        flag=row.get("enabled")
        if name in seen or type(flag) not in (bool,int) or flag not in (0,1):
            return frozenset()
        seen.add(name)
        if flag and name in {"guest-get-osinfo","guest-exec","guest-exec-status"}:
            enabled.add(name)
    return frozenset(enabled)
