"""Bounded administrative rehearsal and signed Native Linux observation.

The actual Linux dispatcher is restricted to the consumed, run-bound approval
verified by Control and the installed release. Other families remain blocked.
No arbitrary argv, remote transport, raw output persistence or retries.
"""
from __future__ import annotations

from enum import Enum
from subprocess import TimeoutExpired
from types import MappingProxyType
import re
import hashlib
import time
from typing import Any, Callable

from .admin_readonly_projection import (plan_admin_routes, project_freebsd_packages,
                                        project_process_labels, project_pf_info, project_pbs_local,
                                        project_system_python_packages, project_pbs_relation,
                                        QGA_METADATA_COMMANDS, project_admin_qga_metadata,
                                        LINUX_METADATA_PACKAGES, project_admin_linux_metadata,
                                        project_haos_runtime, project_freebsd_listeners, HAOS_RUNTIME_UNITS)
from .guest_readonly_collector import (
    NAME, VERSION, project_os_packages, project_systemd_services,
)
from .privacy_projection import token

MAX_CALLS = 96
MAX_SECONDS = 120
MAX_OUTPUT = 120_000
COMMAND_SECONDS = 8
# Historical rehearsal/receipt limits above stay unchanged. New signed plans
# have a finite, independently recomputable capacity; no operator argv input.
DYNAMIC_MAX_CALLS = 512
DYNAMIC_MAX_SECONDS = 360
TARGET_CALLS = MappingProxyType({"pct": 32, "qga-probe": 20, "none": 0})
CAPACITY_SCHEMA = "pve-deepaudit-admin-capacity-v1"
LINUX_DISTRIBUTION_MANAGERS = MappingProxyType({
    "debian":"deb", "ubuntu":"deb", "alpine":"apk",
    **{name:"rpm" for name in ("fedora","rhel","centos","rocky","almalinux","opensuse-leap","sles")},
})

QGA_OS_IDENTITIES = frozenset(LINUX_DISTRIBUTION_MANAGERS) | {"haos", "freebsd", "opnsense", "other"}


def admin_operation_rules():
    """Signed conditional operation catalogue, with no blocked HA/Docker CLI."""
    return {
        "linux_core":["linux-kernel","linux-os"],
        "linux_packages":{"deb":"linux-deb","rpm":"linux-rpm","apk":"linux-apk"},
        "linux_systemd":["linux-service-files","linux-service-units","linux-timer-files","linux-timer-units"],
        "linux_metadata_packages":dict(LINUX_METADATA_PACKAGES),
        "qga_capability_operations":{"guest-get-osinfo":"qga-osinfo",**{"guest-"+cmd:"qga-"+cmd for cmd in QGA_METADATA_COMMANDS}},
        "opnsense":["linux-kernel","freebsd-packages","freebsd-processes","freebsd-pf","freebsd-listeners"],
        "pbs_core":sorted(op.value for op in ApplianceOperation if op.value.startswith("pbs-") and op.value not in PBS_RELATION_OPERATIONS),
        "pbs_relation":sorted(PBS_RELATION_OPERATIONS),
        "haos_qga_exec":["linux-service-units"],
    }


def admin_capacity_plan(routes):
    """Worst-case call ceilings; time slices are bounded, not success promises."""
    if type(routes) is not list or len(routes)>256:
        raise ValueError("Unbounded administrative routes")
    rules=admin_operation_rules()
    linux=set(rules["linux_core"]+list(rules["linux_packages"].values())+rules["linux_systemd"]+list(rules["linux_metadata_packages"]))
    allowed={"none":[],"pct":sorted(linux|set(rules["pbs_core"]+rules["pbs_relation"])),
             "qga-probe":sorted(linux|set(rules["opnsense"]+rules["haos_qga_exec"]+list(rules["qga_capability_operations"].values())))}
    targets={}
    for row in routes:
        kind,vmid,route=row["type"],row["vmid"],row["route"]
        if (kind not in ("lxc","qemu") or type(vmid) is not str or
                not re.fullmatch(r"[1-9][0-9]{2,8}",vmid) or
                route not in ("none","pct" if kind=="lxc" else "qga-probe") or
                any(key.endswith(":"+vmid) for key in targets)):
            raise ValueError("Invalid capacity target")
        targets[kind+":"+vmid]={"route":route,"calls":TARGET_CALLS[route],"seconds":0,"operations":list(allowed[route])}
    n=sum(v["calls"]>0 for v in targets.values())
    calls=4+sum(v["calls"] for v in targets.values())
    seconds=min(DYNAMIC_MAX_SECONDS,max(MAX_SECONDS,4*COMMAND_SECONDS+48*n))
    share=(seconds-4*COMMAND_SECONDS)//n if n else 0
    if calls>DYNAMIC_MAX_CALLS or (n and share<3*COMMAND_SECONDS):
        raise ValueError("Administrative capacity exceeds finite review limits")
    for value in targets.values():
        if value["calls"]:value["seconds"]=share
    return {"schema":CAPACITY_SCHEMA,"max_calls":calls,"max_seconds":seconds,
            "inventory_calls":4,"inventory_seconds":4*COMMAND_SECONDS,"rules":rules,"targets":targets}


def validate_admin_capacity(plan, guest_keys):
    from .policy_generation import canonical
    if type(plan) is not dict or type(plan.get("targets")) is not dict or set(plan["targets"])!=set(guest_keys):
        raise ValueError("Administrative capacity target mismatch")
    try:
        routes=[{"type":key.split(":")[0],"vmid":key.split(":")[1],"route":value["route"]}
                for key,value in plan["targets"].items()]
        expected=admin_capacity_plan(routes)
        if canonical(plan)!=canonical(expected):raise ValueError("Administrative capacity differs")
    except (TypeError,KeyError,IndexError,AttributeError,RecursionError):
        raise ValueError("Malformed administrative capacity") from None
    return expected


def _admin_output_limit(argv):
    # Preserve the existing parser/capture ceiling. Small fixed metadata
    # commands have a tighter ceiling; no increase to package/JSON limits.
    if (argv[-2:]==("/bin/cat","/etc/os-release") or
            argv[-2:]==("/usr/bin/uname","-srm") or
            argv[:3]==("/usr/sbin/qm","guest","cmd") and argv[-1]=="get-osinfo"):
        return 16384
    return MAX_OUTPUT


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
    PROCESS_NAMES = "linux-process-names"
    INTERFACES = "linux-interfaces"
    LISTENERS = "linux-listeners"
    MOUNTINFO = "linux-mountinfo"


_FIXED = MappingProxyType({
    Operation.OS: ("/bin/cat", "/etc/os-release"),
    Operation.PROCESS_NAMES: ("/usr/bin/ps", "-e", "-o", "comm="),
    Operation.INTERFACES: ("/usr/sbin/ip", "-j", "link", "show"),
    Operation.LISTENERS: ("/usr/bin/ss", "-H", "-lntu"),
    Operation.MOUNTINFO: ("/bin/cat", "/proc/self/mountinfo"),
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
            not re.fullmatch(r"[1-9][0-9]{2,8}", target["vmid"])):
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


class _AdminRehearsal(dict):
    """Internal synthetic result; never a live or authenticated receipt."""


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
    return _AdminRehearsal({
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
    })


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
                         prior_plan_sha256, approval_id, issued, expires,
                         old_commit=None, bundle_approval_sha256=None):
    """Canonical review document; generating it does NOT authorize execution."""
    for value,n in ((commit,40),(control_manifest,64),(release_manifest,64),
                    (prior_plan_sha256,64),(approval_id,32)):
        _pin(value,n)
    if (type(issued) is not int or type(expires) is not int or
            issued < 0 or not 0 < expires-issued <= 3600):
        raise ValueError("Invalid administrative approval window")
    from .policy_generation import digest
    execution = old_commit is not None or bundle_approval_sha256 is not None
    if execution:
        _pin(old_commit,40)
        _pin(bundle_approval_sha256,64)
        if old_commit==commit:
            raise ValueError("Administrative update must have a distinct prior release")
    registry = admin_registry()
    routes=_snapshot(inventory)
    capacity=admin_capacity_plan(routes)
    return {"schema":ADMIN_APPROVAL_SCHEMA, "approval_id":approval_id,
            "commit":commit,"control_manifest":control_manifest,
            "release_manifest":release_manifest,"prior_plan_sha256":prior_plan_sha256,
            "old_commit":old_commit,"bundle_approval_sha256":bundle_approval_sha256,
            "issued":issued,"expires":expires,"routes":routes,"capacity":capacity,
            "registry_sha256":digest(registry),
            "max_calls":capacity["max_calls"],"max_seconds":capacity["max_seconds"],
            "max_output":MAX_OUTPUT,"command_seconds":COMMAND_SECONDS,
            "profile":"fixed-admin-v1",
            "automatic_retry":False,"automatic_deployment_enabled":False,
            "provisioning_authorized":False,"production_execution_enabled":execution}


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
            issued=doc["issued"],expires=doc["expires"],
            old_commit=doc["old_commit"],bundle_approval_sha256=doc["bundle_approval_sha256"])
        if canonical(doc)!=canonical(expected) or not doc["issued"]<=now<doc["expires"]:
            raise ValueError("Administrative approval differs or expired")
    except (KeyError,TypeError,OverflowError,RecursionError):
        raise ValueError("Malformed administrative approval") from None
    return expected


def verify_admin_review_signatures(doc, directory, *, control_signers, release_signers):
    """Verify exact detached review signatures using existing independent anchors.

    Root-owned paths only; this helper verifies signatures but does not consume
    authority. The Native control gate binds anchors and consumes the exact
    update slot before any approved privileged operation.
    """
    from pathlib import Path
    from .policy_generation import root_dir, root_bytes, canonical
    from .release_management import _command
    directory,control_signers,release_signers = map(Path,(directory,control_signers,release_signers))
    root_dir(directory)
    identities=[]
    for path in (control_signers,release_signers):
        raw=_read_review_signer(path)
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
        if flag and name in ({"guest-get-osinfo","guest-exec","guest-exec-status"} |
                             {"guest-"+cmd for cmd in QGA_METADATA_COMMANDS}):
            enabled.add(name)
    return frozenset(enabled)


class ApplianceOperation(Enum):
    FREEBSD_KERNEL = "freebsd-kernel"
    FREEBSD_PACKAGES = "freebsd-packages"
    FREEBSD_PROCESSES = "freebsd-processes"
    FREEBSD_PF = "freebsd-pf"
    FREEBSD_LISTENERS = "freebsd-listeners"
    HA_OS = "ha-os"
    HA_CORE = "ha-core"
    HA_SUPERVISOR = "ha-supervisor"
    HA_ADDONS = "ha-addons"
    PBS_INSTALLED = "pbs-installed"
    PBS_INSTALLED_FINAL = "pbs-installed-final"
    PBS_CANDIDATE = "pbs-candidate"
    PBS_VERSIONS = "pbs-versions"
    PBS_HISTORY = "pbs-history"
    PBS_DATASTORES = "pbs-datastores"
    PBS_DATASTORES_FINAL = "pbs-datastores-final"
    PBS_ADDRESS = "pbs-address"
    PBS_CERT_INFO = "pbs-cert-info"
    PBS_MOUNTINFO = "pbs-mountinfo"
    PBS_VERIFY = "pbs-verify"
    PBS_PRUNE = "pbs-prune"
    PBS_GC = "pbs-gc"
    PBS_SYNC = "pbs-sync"


_APPLIANCE_FIXED = MappingProxyType({
    ApplianceOperation.FREEBSD_KERNEL: ("opnsense", ("/usr/bin/uname","-sr")),
    ApplianceOperation.FREEBSD_PACKAGES: ("opnsense", ("/usr/local/sbin/pkg-static","query","-a","%n\t%v")),
    ApplianceOperation.FREEBSD_PROCESSES: ("opnsense", ("/bin/ps","-ax","-o","comm=")),
    ApplianceOperation.FREEBSD_PF: ("opnsense", ("/sbin/pfctl","-s","info")),
    ApplianceOperation.FREEBSD_LISTENERS: ("opnsense", ("/usr/bin/sockstat","-46ln","-P","tcp,udp")),
    ApplianceOperation.HA_OS: ("haos", ("/usr/bin/ha","os","info","--raw-json")),
    ApplianceOperation.HA_CORE: ("haos", ("/usr/bin/ha","core","info","--raw-json")),
    ApplianceOperation.HA_SUPERVISOR: ("haos", ("/usr/bin/ha","supervisor","info","--raw-json")),
    ApplianceOperation.HA_ADDONS: ("haos", ("/usr/bin/ha","addons","list","--raw-json")),
    ApplianceOperation.PBS_INSTALLED: ("pbs", ("/usr/bin/dpkg-query","-W","-f=${Version}\n","proxmox-backup-server")),
    ApplianceOperation.PBS_INSTALLED_FINAL: ("pbs", ("/usr/bin/dpkg-query","-W","-f=${Version}\n","proxmox-backup-server")),
    ApplianceOperation.PBS_CANDIDATE: ("pbs", ("/usr/bin/apt-cache","policy","proxmox-backup-server")),
    ApplianceOperation.PBS_VERSIONS: ("pbs", ("/usr/sbin/proxmox-backup-manager","versions")),
    ApplianceOperation.PBS_HISTORY: ("pbs", ("/usr/sbin/proxmox-backup-manager","task","list","--all","true","--limit","64","--output-format","json")),
    ApplianceOperation.PBS_DATASTORES: ("pbs", ("/usr/sbin/proxmox-backup-manager","datastore","list","--output-format","json")),
    ApplianceOperation.PBS_DATASTORES_FINAL: ("pbs", ("/usr/sbin/proxmox-backup-manager","datastore","list","--output-format","json")),
    ApplianceOperation.PBS_ADDRESS: ("pbs", ("/usr/sbin/ip","-j","address","show")),
    ApplianceOperation.PBS_CERT_INFO: ("pbs", ("/usr/sbin/proxmox-backup-manager","cert","info")),
    ApplianceOperation.PBS_MOUNTINFO: ("pbs", ("/usr/bin/cat","/proc/self/mountinfo")),
    ApplianceOperation.PBS_VERIFY: ("pbs", ("/usr/sbin/proxmox-backup-manager","verify-job","list","--output-format","json")),
    ApplianceOperation.PBS_PRUNE: ("pbs", ("/usr/sbin/proxmox-backup-manager","prune-job","list","--output-format","json")),
    ApplianceOperation.PBS_GC: ("pbs", ("/usr/sbin/proxmox-backup-manager","garbage-collection","list","--output-format","json")),
    ApplianceOperation.PBS_SYNC: ("pbs", ("/usr/sbin/proxmox-backup-manager","sync-job","list","--output-format","json")),
})


def fixed_appliance_candidate(target, operation, *, reviewed_platform, capabilities=frozenset()):
    """Review-only argv, not an execution grant or a platform detector.

    The platform must be independently identified and bound to the exact
    signed target before any future caller may use this registry. Fixed paths
    are candidates; absent binaries and version differences stay UNKNOWN.
    """
    if type(operation) is not ApplianceOperation:
        raise ValueError("Unknown appliance operation")
    platform, argv = _APPLIANCE_FIXED[operation]
    if reviewed_platform != platform and not (reviewed_platform=="freebsd" and
            operation is ApplianceOperation.FREEBSD_PACKAGES):
        raise ValueError("Appliance platform mismatch")
    if type(target) is not dict:
        raise ValueError("Invalid appliance candidate")
    if target.get("type")=="qemu":
        prefix=fixed_qga_argv(target,Operation.KERNEL,capabilities)[:-2]
    elif target.get("type")=="lxc" and platform=="pbs":
        prefix=fixed_lxc_argv(target,Operation.KERNEL)[:-2]
    else:
        raise ValueError("Unsupported appliance route")
    return (*prefix,*argv)


_DOCKER_GET_PATHS = MappingProxyType({
    "containers": "/containers/json?all=1",
    "images": "/images/json?all=1",
    "networks": "/networks",
    "volumes": "/volumes",
})


def fixed_docker_get_candidate(resource, *, daemon_active, activation_excluded):
    """Existing reviewed GET routes only; no socket open or activation.

    A sampled boolean is not proof of race-free daemon ownership. The live
    caller is still blocked until its socket/activation guard is verified.
    """
    if daemon_active is not True or activation_excluded is not True:
        raise ValueError("Docker activation guard not established")
    if type(resource) is not str or resource not in _DOCKER_GET_PATHS:
        raise ValueError("Unregistered Docker list operation")
    return ("GET", _DOCKER_GET_PATHS[resource])


def _read_review_signer(path):
    from .policy_generation import root_dir
    from .safeio import read_regular_bounded
    import stat
    root_dir(path.parent,private=False)
    meta=path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid!=0 or meta.st_gid!=0 or
            meta.st_nlink!=1 or stat.S_IMODE(meta.st_mode)&0o022):
        raise ValueError("Untrusted existing review signer")
    return read_regular_bounded(path,8192,min_bytes=1,require_single_link=True)




# Fixed local host reads; no dynamic storage selector, network or mount action.
_PBS_RELATION_HOST = MappingProxyType({
    "pbs-storage-config-before": ("/usr/bin/pvesh","get","/storage","--output-format","json"),
    "pbs-storage-config-after": ("/usr/bin/pvesh","get","/storage","--output-format","json"),
    "pbs-host-mountinfo": ("/usr/bin/cat","/proc/self/mountinfo"),
})
PBS_RELATION_OPERATIONS = frozenset(_PBS_RELATION_HOST) | frozenset(
    op.value for op in (ApplianceOperation.PBS_ADDRESS,ApplianceOperation.PBS_CERT_INFO,
                        ApplianceOperation.PBS_MOUNTINFO,ApplianceOperation.PBS_DATASTORES_FINAL))


def admin_registry():
    """Exact approved protocol surface, including every already-reviewed family.

    A digest binds semantics of the available fixed command candidates. It
    does not assert any guest supports the candidate or authorize a new route.
    """
    return {
        "schema":"pve-deepaudit-admin-registry-v1",
        "linux":{op.value:list(argv) for op,argv in _FIXED.items()},
        "linux_metadata_packages":dict(LINUX_METADATA_PACKAGES),
        "appliance":{op.value:{"platform":platform,"argv":list(argv)}
                     for op,(platform,argv) in _APPLIANCE_FIXED.items()},
        "pct_prefix":["/usr/sbin/pct","exec","VMID","--"],
        "qga_prefix":["/usr/sbin/qm","guest","exec","VMID","--synchronous","1",
                      "--timeout",str(COMMAND_SECONDS),"--"],
        "qga_required_capabilities":["guest-exec","guest-exec-status"],
        "qga_metadata_only_capability":"guest-get-osinfo",
        "host_inventory":[list(_NODES),list(_RESOURCES)],
        "target_recheck":["/nodes/NODE/TYPE/VMID/config","/nodes/NODE/TYPE/VMID/status/current"],
        "qga_info":["/usr/sbin/qm","guest","cmd","VMID","info"],
        "qga_osinfo":["/usr/sbin/qm","guest","cmd","VMID","get-osinfo"],
        "qga_os_identity_projection":sorted(QGA_OS_IDENTITIES),
        "qga_metadata":[["/usr/sbin/qm","guest","cmd","VMID",cmd] for cmd in QGA_METADATA_COMMANDS],
        "qga_output_encoding":"pve-text",
        "live_dispatch_families":["linux-pct","linux-qga","opnsense-qga","pbs-local-pct","haos-systemd-qga"],
        "haos_runtime_gate":"guest-get-osinfo-haos-and-exec-status; existing list-units only; no ha CLI",
        "haos_runtime_units":list(HAOS_RUNTIME_UNITS),
        "pbs_local_gate":"installed-debian-server-package-and-two-active-services",
        "pbs_local_relation_host":{op:list(argv) for op,argv in _PBS_RELATION_HOST.items()},
        "pbs_local_relation_scope":"local-config-address-cert-datastore-bind-mount-corroboration-only",
        "freebsd_platform_probe":"kernel-and-installed-opnsense-package",
        "docker":{"method":"GET","paths":dict(_DOCKER_GET_PATHS),
                  "daemon_active_required":True,"activation_exclusion_required":True},
        "max_calls":MAX_CALLS,"max_seconds":MAX_SECONDS,"max_output":MAX_OUTPUT,
        "command_seconds":COMMAND_SECONDS,"final_inventory_reserved_calls":2,
        "final_inventory_reserved_seconds":2*COMMAND_SECONDS,
        "settlement_contract":"signed-capacity-v3",
        "capacity_policy":{"schema":CAPACITY_SCHEMA,"max_calls":DYNAMIC_MAX_CALLS,
            "max_seconds":DYNAMIC_MAX_SECONDS,"target_calls":dict(TARGET_CALLS),
            "target_seconds_rule":"equal nonborrowable slices; 32s total inventory reserve; minimum 24s per eligible target",
            "target_post_guard_calls":2,"target_post_guard_seconds":2*COMMAND_SECONDS,
            "small_metadata_output":16384},
    }


# AC-03/04: only these fixed host reads and typed guest operations reach the
# existing bounded capture. No generic transport or caller-selected argv.
_NODES = ("/usr/bin/pvesh","get","/nodes","--output-format","json")
_RESOURCES = ("/usr/bin/pvesh","get","/cluster/resources","--type","vm","--output-format","json")


def _strict_json(raw):
    import json
    from .admin_readonly_projection import _unique_pairs
    if type(raw) is not str or len(raw.encode("utf-8"))>MAX_OUTPUT or "\x00" in raw:
        raise ValueError("Invalid administrative JSON boundary")
    try:
        return json.loads(raw,object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (TypeError,RecursionError):
        raise ValueError("Malformed administrative JSON") from None


def project_authoritative_inventory(nodes, resources, *, local_node):
    """Single-node PVE inventory; no best-effort qm/pct table fallback."""
    if (type(nodes) is not list or len(nodes)!=1 or type(nodes[0]) is not dict or
            type(local_node) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",local_node) or
            nodes[0].get("node")!=local_node or nodes[0].get("status")!="online" or
            type(resources) is not list or len(resources)>256):
        raise ValueError("Authoritative single-node inventory unverified")
    out=[]
    for row in resources:
        if (type(row) is not dict or row.get("node")!=local_node or
                type(row.get("vmid")) not in (int,str)):
            raise ValueError("Invalid administrative inventory row")
        kind,vmid=row.get("type"),str(row["vmid"])
        if row.get("id") not in (None,kind+"/"+vmid if type(kind) is str else None):
            raise ValueError("Conflicting administrative guest identity")
        out.append({"type":kind,"vmid":vmid,"status":row.get("status"),
                    "lock":"locked" if row.get("lock") not in (None,"") else None})
    plan_admin_routes(out)  # strict selectors and duplicate detection
    return out


def _target_path(node,target,endpoint):
    if (type(node) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",node) or
            target.get("type") not in ("lxc","qemu") or
            type(target.get("vmid")) is not str or not re.fullmatch(r"[1-9][0-9]{2,8}",target["vmid"]) or
            endpoint not in ("config","status/current")):
        raise ValueError("Invalid authoritative target selector")
    return ("/usr/bin/pvesh","get","/nodes/"+node+"/"+target["type"]+"/"+target["vmid"]+"/"+endpoint,
            "--output-format","json")


def _registered_admin_argv(argv):
    """Explicit second check of the final argv, not the general SafeRunner allowlist."""
    if type(argv) is not tuple:
        return False
    if argv in (_NODES,_RESOURCES) or argv in _PBS_RELATION_HOST.values():
        return True
    if (len(argv)==5 and argv[:2]==("/usr/bin/pvesh","get") and
            argv[3:]==("--output-format","json") and
            re.fullmatch(r"/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}/(?:lxc|qemu)/[1-9][0-9]{2,8}/(?:config|status/current)",argv[2])):
        return True
    if len(argv)==5 and argv[:3]==("/usr/sbin/qm","guest","cmd") and argv[4] in (("info","get-osinfo") + QGA_METADATA_COMMANDS):
        return re.fullmatch(r"[1-9][0-9]{2,8}",argv[3]) is not None
    linux=set(_FIXED.values())
    if (len(argv)>4 and argv[:2]==("/usr/sbin/pct","exec") and argv[3]=="--" and
            re.fullmatch(r"[1-9][0-9]{2,8}",argv[2])):
        pbs={v[1] for v in _APPLIANCE_FIXED.values() if v[0]=="pbs"}
        return argv[4:] in linux|pbs
    if (len(argv)>9 and argv[:3]==("/usr/sbin/qm","guest","exec") and
            re.fullmatch(r"[1-9][0-9]{2,8}",argv[3]) and
            argv[4:9]==("--synchronous","1","--timeout",str(COMMAND_SECONDS),"--")):
        freebsd={_APPLIANCE_FIXED[op][1] for op in (ApplianceOperation.FREEBSD_PACKAGES,
                    ApplianceOperation.FREEBSD_PROCESSES,ApplianceOperation.FREEBSD_PF,ApplianceOperation.FREEBSD_LISTENERS)}
        return argv[9:] in linux|freebsd
    # Other appliance/Docker/PBS candidates remain unavailable until their
    # exact platform and transport contracts pass.
    return False


TARGET_FAILURE_REASONS = frozenset({
    "target-executable-unavailable", "target-permission-denied", "target-read-only-filesystem",
    "target-runtime-lock", "target-api-unavailable", "target-nonzero-exit", "target-json-invalid",
    "target-json-duplicate-key", "target-response-type", "target-locked", "target-state-mismatch",
    "target-digest-missing", "target-digest-invalid", "target-pid-missing", "target-pid-invalid",
    "target-pid-missing-read-only-filesystem", "target-uptime-missing", "target-uptime-invalid",
    "target-metadata-unavailable", "target-budget-exhausted",
})


class _TargetReadFailure(ValueError):
    def __init__(self, reason):
        if reason not in TARGET_FAILURE_REASONS:
            raise ValueError("Unregistered target metadata failure")
        self.reason = reason
        super().__init__(reason)


def _target_stderr_category(stderr):
    """Only fixed categories leave the in-memory command boundary."""
    value = stderr.lower()
    if "read-only file system" in value or "read-only filesystem" in value:
        return "target-read-only-filesystem"
    if "permission denied" in value or "operation not permitted" in value:
        return "target-permission-denied"
    if "lock" in value and ("failed" in value or "unable" in value or "timeout" in value):
        return "target-runtime-lock"
    if "no such file or directory" in value or "not implemented" in value or "no such endpoint" in value:
        return "target-api-unavailable"
    return None


def admin_target_outcome(row):
    """Bounded route completion is not full audit coverage or authentication."""
    if (row.get("state") in ("stopped", "paused", "suspended") and
            row.get("reason") == "not-running-or-unverified" and not row.get("attempted")):
        return "not-applicable"
    if (row.get("state") != "running" or row.get("status") != "partial" or
            not row.get("attempted") or not row.get("operations") or
            any(v != "observed" for v in row["operations"].values())):
        return "incomplete"
    obs = row.get("observations", {})
    if row.get("reason") == "bounded-linux-observation-only":
        if (obs.get("platform", {}).get("status") == "observed" and
                obs.get("packages", {}).get("status") == "observed" and
                (obs["packages"].get("manager") == "apk" or
                 obs.get("systemd", {}).get("status") == "observed")):
            if _pbs_local_eligible(row.get("type"), obs.get("packages"), obs.get("systemd")):
                pbs=obs.get("pbs_local")
                if (pbs is None or pbs["datastores"]["status"]=="unknown" or
                        pbs["history"]["status"]=="unknown" or
                        any(job["status"]=="unknown" for job in pbs["jobs"].values())):
                    return "incomplete"
            return "bounded-complete"
    if row.get("reason") == "bounded-opnsense-observation-only":
        opnsense = obs.get("opnsense", {})
        if (opnsense.get("packages", {}).get("status") == "observed" and
                opnsense.get("processes", {}).get("status") == "observed" and
                opnsense.get("pf", {}).get("status") == "observed"):
            return "bounded-complete"
    return "incomplete"


def admin_required_operations(row, capabilities):
    """Reconstruct mandatory applicable fixed operations from projected evidence.

    Unknown platform/capability is never sufficient for bounded completion.
    Conditional fields are activated only by the existing reviewed dispatcher.
    """
    ops=set()
    rules=admin_operation_rules()
    obs=row.get("observations",{})
    if row.get("source")=="pve-admin-qga":
        ops.update(op for cap,op in rules["qga_capability_operations"].items() if cap in capabilities)
    if row.get("source")=="pve-admin-pct":
        ops.update(rules["linux_core"])
    elif (row.get("source")=="pve-admin-qga" and {"guest-exec","guest-exec-status"}<=set(capabilities) and
            not ("qga-osinfo" in row["operations"] and obs.get("platform",{}).get("distribution_id")=="haos")):
        ops.add("linux-kernel")
    if row.get("reason")=="bounded-linux-observation-only":
        ops.update(rules["linux_core"])
        packages=obs.get("packages",{})
        manager=LINUX_DISTRIBUTION_MANAGERS.get(obs.get("platform",{}).get("distribution_id"))
        if manager in rules["linux_packages"]:ops.add(rules["linux_packages"][manager])
        if manager in ("deb","rpm"):
            ops.update(rules["linux_systemd"])
        if manager=="deb" and packages.get("status")=="observed":
            installed={p["name"].split(":",1)[0] for p in packages["packages"]}
            ops.update(name for name,package in LINUX_METADATA_PACKAGES.items() if package in installed)
        if _pbs_local_eligible(row.get("type"),packages,obs.get("systemd")):
            ops.update(rules["pbs_core"])
            if obs.get("pbs_local",{}).get("datastores",{}).get("visible_count",0):
                ops.update(rules["pbs_relation"])
    elif row.get("reason")=="bounded-opnsense-observation-only":
        ops.update(rules["opnsense"])
    elif row.get("reason")=="haos-cli-activation-unverified" and "guest-get-osinfo" in capabilities:
        if {"guest-exec","guest-exec-status"}<=set(capabilities):ops.update(rules["haos_qga_exec"])
    return sorted(ops)


def admin_execution_detail(row, capabilities, calls, guarded, exhausted=False):
    required=admin_required_operations(row,capabilities)
    identity=(row.get("execution",{}).get("qga_os_identity") if guarded and
              row.get("reason")!="inventory-drift-or-unverified" and
              row["operations"].get("qga-osinfo")=="observed" else None)
    return {"capabilities":sorted(capabilities),"calls":calls,"guard_verified":guarded,"budget_exhausted":exhausted,
            "qga_os_identity":identity,"required":required,"missing":[op for op in required if row["operations"].get(op)!="observed"]}


def validate_admin_execution(row, allocation):
    detail=row.get("execution")
    if type(detail) is not dict or set(detail)!={"capabilities","calls","guard_verified","budget_exhausted","qga_os_identity","required","missing"}:
        raise ValueError("Missing administrative execution accounting")
    caps=detail["capabilities"]
    permitted={"guest-exec","guest-exec-status","guest-get-osinfo"}|{"guest-"+cmd for cmd in QGA_METADATA_COMMANDS}
    if (type(caps) is not list or any(type(v) is not str or v not in permitted for v in caps) or
            caps!=sorted(set(caps)) or (row.get("type")!="qemu" and caps) or
            type(detail["calls"]) is not int or not len(row["operations"])<=detail["calls"]<=allocation["calls"] or
            type(detail["guard_verified"]) is not bool or type(detail["budget_exhausted"]) is not bool or
            (detail["guard_verified"] and detail["calls"]<len(row["operations"])+4+(row.get("type")=="qemu")) or
            set(row["operations"])-set(allocation["operations"]) or
            (allocation["route"]!="none" and row.get("state")!="running") or
            (row.get("source")!="none" and allocation["route"]=="none") or
            (detail["guard_verified"] and row.get("source")=="none")):
        raise ValueError("Administrative execution accounting differs")
    if any(op in row["operations"] and cap not in caps for cap,op in admin_operation_rules()["qga_capability_operations"].items()):
        raise ValueError("QGA metadata lacks advertised capability")
    if row.get("type")=="qemu" and any(op.startswith(("linux-","freebsd-")) for op in row["operations"]) and not {"guest-exec","guest-exec-status"}<=set(caps):
        raise ValueError("QGA execution lacks advertised capability")
    identity=detail["qga_os_identity"]
    identity_required=(detail["guard_verified"] and row.get("reason")!="inventory-drift-or-unverified" and
                       row["operations"].get("qga-osinfo")=="observed")
    if ((identity_required and (type(identity) is not str or identity not in QGA_OS_IDENTITIES)) or
            (not identity_required and identity is not None)):
        raise ValueError("Administrative QGA OS identity differs from guarded source")
    from .policy_generation import canonical
    if canonical(detail)!=canonical(admin_execution_detail(row,caps,detail["calls"],detail["guard_verified"],detail["budget_exhausted"])):
        raise ValueError("Administrative required operation list differs")
    return detail


def admin_accounted_outcome(row, allocation):
    detail=validate_admin_execution(row,allocation)
    outcome=admin_target_outcome(row)
    if outcome=="bounded-complete" and (not detail["guard_verified"] or detail["budget_exhausted"] or detail["missing"] or
            set(detail["required"])!=set(row["operations"]) or
            detail["calls"]!=len(row["operations"])+4+(row.get("type")=="qemu") or
            (row.get("reason")=="bounded-linux-observation-only" and "python_system" not in row["observations"])):
        return "incomplete"
    if outcome=="bounded-complete" and row.get("reason")=="bounded-linux-observation-only":
        obs=row["observations"]
        platform,packages=obs["platform"],obs["packages"]
        manager=LINUX_DISTRIBUTION_MANAGERS.get(platform.get("distribution_id"))
        if (packages["manager"]!=manager or
                any(type(platform.get(key)) is not str or not grammar.fullmatch(platform[key])
                    for key,grammar in (("distribution_id",NAME),("distribution_version",NAME),
                                        ("kernel_release",VERSION),("architecture",NAME))) or
                type(packages.get("malformed")) is not int or packages["malformed"]!=0 or
                (detail["qga_os_identity"] is not None and detail["qga_os_identity"]!=platform["distribution_id"])):
            return "incomplete"
        if manager in ("deb","rpm"):
            systemd=obs["systemd"]
            if (type(systemd.get("malformed")) is not int or systemd["malformed"]!=0 or
                    any(systemd.get(key)!="observed" for key in ("unit_files_status","runtime_status",
                                                                "timer_files_status","timer_runtime_status"))):
                return "incomplete"
    if (outcome=="bounded-complete" and row.get("reason")=="bounded-opnsense-observation-only" and
            detail["qga_os_identity"] not in (None,"freebsd","opnsense")):
        return "incomplete"
    if outcome=="bounded-complete" and "pbs_local" in row["observations"]:
        pbs=row["observations"]["pbs_local"]
        if pbs["versions"]["status"]!="observed":return "incomplete"
    return outcome


def admin_collection_completion(outcomes, *, inventory_stable, execution_uncertain, collection_stopped):
    if not inventory_stable or execution_uncertain or collection_stopped:
        return "STOPPED"
    if any(outcome == "incomplete" for outcome in outcomes):
        return "PARTIAL"
    return "COMPLETED_BOUNDED_ROUTES"


class _AdminBudget:
    def __init__(self, expires=None, capacity=None, *, outer_deadline=None):
        self.capacity=capacity
        self.max_calls=capacity["max_calls"] if capacity else MAX_CALLS
        self.deadline=time.monotonic()+(capacity["max_seconds"] if capacity else MAX_SECONDS)
        if outer_deadline is not None:
            self.deadline=min(self.deadline,outer_deadline)
        self.target=None
        self.target_counts={}
        self.exhausted_targets=set()
        self.target_exhausted=False
        self.post_guard=False
        self.expires=expires
        self.calls=0
        self.stopped=False
        self.uncertain=False
        self.finalizing=False
        self.settlement_failed=False
        self.target_failure=None
        self.target_warning=None

    def begin_target(self,target):
        self.target=target["type"]+":"+target["vmid"] if self.capacity else None
        self.target_exhausted=False
        self.target_no_start=None
        self.post_guard=False
        if self.target is not None:
            self.target_counts[self.target]=0
            self.target_deadline=time.monotonic()+self.capacity["targets"][self.target]["seconds"]

    def capture(self,argv,*,guest=False,qga=False):
        from .command import bounded_capture, CaptureNotStarted
        from .admin_readonly_projection import decode_qga_completion
        if not _registered_admin_argv(argv):
            raise ValueError("Administrative command not registered for live use")
        self.target_failure=None
        self.target_warning=None
        # Only fixed per-target metadata reads may fail locally without stopping
        # independent targets. Host authority and guest-exec remain fail closed.
        target_metadata=(not guest and not qga and not self.finalizing and
            ((argv[:2]==("/usr/bin/pvesh","get") and argv[2].startswith("/nodes/")) or
             argv[:3]==("/usr/sbin/qm","guest","cmd") or argv in _PBS_RELATION_HOST.values()))
        # After a guest failure only the reserved, fixed host inventory
        # settlement reads may continue. No new guest action or retry.
        if self.finalizing and (guest or qga or argv not in (_NODES,_RESOURCES)):
            raise ValueError("Only final authoritative host inventory reads allowed")
        remaining=int(self.deadline-time.monotonic())-(0 if self.finalizing else 2*COMMAND_SECONDS)
        if self.expires is not None:
            remaining=min(remaining,int(self.expires-time.time()))
        ceiling=self.max_calls if self.finalizing else self.max_calls-2
        if ((self.stopped and not self.finalizing) or self.settlement_failed or
                self.calls>=ceiling or remaining<=0 or
                (self.expires is not None and time.time()>=self.expires)):
            self.stopped=True
            return None,"unavailable"
        if self.capacity is not None and not self.finalizing and self.target is None and argv not in (_NODES,_RESOURCES):
            raise ValueError("Target required for administrative command")
        if self.target is not None and not self.finalizing:
            allocation=self.capacity["targets"][self.target]
            kind,vmid=self.target.split(":")
            if argv[:2]==("/usr/sbin/pct","exec"):
                bound=kind=="lxc" and argv[2]==vmid
            elif argv[:2]==("/usr/sbin/qm","guest"):
                bound=kind=="qemu" and argv[3]==vmid
            elif argv[:2]==("/usr/bin/pvesh","get") and argv[2].startswith("/nodes/"):
                bound=argv[2].split("/")[3:5]==[kind,vmid]
            else:
                bound=kind=="lxc" and argv in _PBS_RELATION_HOST.values()
            if not bound or allocation["route"]=="none":
                raise ValueError("Administrative command differs from allocated target")
            reserve=0 if self.post_guard else 2
            local_remaining=int(self.target_deadline-time.monotonic())-reserve*COMMAND_SECONDS
            if (self.target_counts[self.target]>=allocation["calls"]-reserve or local_remaining<=0 or
                    (self.target_exhausted and not self.post_guard)):
                self.target_exhausted=True
                self.exhausted_targets.add(self.target)
                self.target_failure="target-budget-exhausted"
                return None,"unavailable"
            remaining=min(remaining,local_remaining)
            self.target_counts[self.target]+=1
        cap=_admin_output_limit(argv)
        self.calls+=1
        try:
            result=bounded_capture(list(argv),min(COMMAND_SECONDS,remaining),cap)
        except (OSError,ValueError,TimeoutError,TimeoutExpired) as exc:
            if isinstance(exc,CaptureNotStarted):
                if target_metadata:
                    self.target_failure=exc.reason
                    return None,"unavailable"
                if guest and self.target is not None and not self.finalizing:
                    # The fixed host wrapper never executed. Preserve the
                    # failed operation, do not retry this target, and allow
                    # the next independently guarded target within budget.
                    self.target_no_start=exc.reason
                    return None,"unavailable"
            if target_metadata and isinstance(exc,(FileNotFoundError,PermissionError)):
                self.target_failure=("target-executable-unavailable" if isinstance(exc,FileNotFoundError)
                                     else "target-permission-denied")
                return None,"unavailable"
            self.stopped=True
            self.settlement_failed|=self.finalizing
            self.uncertain|=guest
            return None,"timeout" if isinstance(exc,TimeoutExpired) else "unavailable"
        if type(result) is not tuple or len(result)!=5:
            self.stopped=True
            self.settlement_failed|=self.finalizing
            self.uncertain|=guest
            return None,"unavailable"
        raw,err,code,truncated,timed_out=result
        if (type(raw) is not str or type(err) is not str or type(code) is not int or
                type(truncated) is not bool or type(timed_out) is not bool or
                len(raw.encode("utf-8"))>cap or len(err.encode("utf-8"))>cap or
                truncated or timed_out or time.monotonic()>=self.deadline or
                (self.expires is not None and time.time()>=self.expires)):
            # A failed host wrapper is not proof a guest command terminated.
            self.stopped=True
            self.settlement_failed|=self.finalizing
            self.uncertain|=guest
            return None,"timeout" if timed_out is True else "truncated" if truncated is True else "unavailable"
        # Even a wrapper that returns normally must not certify a target
        # after its signed time slice. A late guest wrapper is fail closed.
        if self.target is not None and not self.finalizing and time.monotonic()>=self.target_deadline:
            self.target_exhausted=True
            self.exhausted_targets.add(self.target)
            self.target_failure="target-budget-exhausted"
            if guest:
                self.stopped=self.uncertain=True
                return None,"timeout"
            return None,"unavailable"
        self.target_warning=_target_stderr_category(err) if target_metadata else None
        if code!=0:
            if target_metadata and code>0:
                self.target_failure=self.target_warning or "target-nonzero-exit"
                return None,"unavailable"
            self.stopped=True
            self.settlement_failed|=self.finalizing
            self.uncertain|=guest
            return None,"unavailable"
        if qga:
            decoded=decode_qga_completion(raw)
            if decoded["execution_uncertain"]:
                self.stopped=self.uncertain=True
            return decoded["output"],decoded["status"]
        return raw,"observed"

    def json(self,argv):
        raw,state=self.capture(argv)
        if state!="observed":
            if self.target_failure is not None:
                raise _TargetReadFailure(self.target_failure)
            raise ValueError("Administrative metadata unavailable")
        try:
            return _strict_json(raw)
        except (ValueError,TypeError) as exc:
            if argv not in (_NODES,_RESOURCES):
                raise _TargetReadFailure("target-json-duplicate-key" if str(exc)=="Duplicate QGA field"
                                         else "target-json-invalid") from None
            raise


def read_admin_inventory(budget=None):
    """Read only authoritative PVE inventory, with the fixed native budget."""
    import os
    from .release_management import _require_root
    _require_root()
    b=budget if budget is not None else _AdminBudget()
    node=os.uname().nodename.split(".")[0]
    return project_authoritative_inventory(b.json(_NODES),b.json(_RESOURCES),local_node=node),node


def _target_guard(budget,node,target):
    config=budget.json(_target_path(node,target,"config"))
    status=budget.json(_target_path(node,target,"status/current"))
    if type(config) is not dict or type(status) is not dict:
        raise _TargetReadFailure("target-response-type")
    if config.get("lock") not in (None,"") or status.get("lock") not in (None,""):
        raise _TargetReadFailure("target-locked")
    if status.get("status")!="running" or status.get("qmpstatus") not in (None,"running"):
        raise _TargetReadFailure("target-state-mismatch")
    if "digest" not in config:
        raise _TargetReadFailure("target-digest-missing")
    if type(config["digest"]) is not str or not re.fullmatch(r"[0-9a-f]{40}",config["digest"]):
        raise _TargetReadFailure("target-digest-invalid")
    if "pid" not in status:
        raise _TargetReadFailure("target-pid-missing-read-only-filesystem"
                                 if budget.target_warning=="target-read-only-filesystem" else "target-pid-missing")
    if type(status["pid"]) is not int or status["pid"]<=0:
        raise _TargetReadFailure("target-pid-invalid")
    if "uptime" not in status:
        raise _TargetReadFailure("target-uptime-missing")
    if type(status["uptime"]) is not int or status["uptime"]<0:
        raise _TargetReadFailure("target-uptime-invalid")
    # In-memory only; even matching PID/digest/uptime is not independent
    # cross-run incarnation evidence.
    return config["digest"],status["pid"],status["uptime"],config


class _AdminLiveObservation(dict):
    """A local administrative source, distinct from synthetic or authenticated guest evidence."""


def _haos_agent_platform(data):
    """Use fixed QGA metadata, not the HAOS Docker-wrapped host CLI."""
    if type(data) is not dict or data.get("id")!="haos":
        return None
    result={"distribution_id":"haos","distribution_version":None,"kernel_release":None,
            "architecture":None,"status":"partial"}
    for field,source,grammar in (("distribution_version","version-id",NAME),
                                 ("kernel_release","kernel-release",VERSION),
                                 ("architecture","machine",NAME)):
        value=data.get(source)
        result[field]=value if type(value) is str and grammar.fullmatch(value) else None
    if all(v is not None for k,v in result.items() if k!="status"):
        result["status"]="observed"
    return result


def _pbs_local_eligible(kind,packages,services):
    """No candidate from VM name, port probing or a merely installed client."""
    if (kind!="lxc" or type(packages) is not dict or packages.get("manager")!="deb" or
            packages.get("status")!="observed" or type(services) is not dict or
            services.get("runtime_status")!="observed" or type(services.get("runtime")) is not list):
        return False
    installed=[p for p in packages.get("packages",[]) if p.get("name")=="proxmox-backup-server"]
    if len(installed)!=1:
        return False
    for unit in ("proxmox-backup.service","proxmox-backup-proxy.service"):
        matches=[x for x in services["runtime"] if x.get("unit")==unit]
        if len(matches)!=1 or any(matches[0].get(k)!=v for k,v in
                                  (("load","loaded"),("active","active"),("sub","running"))):
            return False
    return True


def _collect_local_pbs(appliance,secret,expected_version,*,relation_reader=None):
    def read(op):
        raw,state=appliance(op,"pbs")
        return raw if state=="observed" else None
    def data(op):
        raw=read(op)
        if raw is None:return None
        try:return _strict_json(raw)
        except (ValueError,TypeError):return None
    installed=read(ApplianceOperation.PBS_INSTALLED)
    if type(installed) is not str or installed.strip()!=expected_version:
        return None
    apt=read(ApplianceOperation.PBS_CANDIDATE)
    versions=read(ApplianceOperation.PBS_VERSIONS)
    datastores=data(ApplianceOperation.PBS_DATASTORES)
    projected=project_pbs_local(installed,apt,versions,datastores,
        data(ApplianceOperation.PBS_VERIFY),data(ApplianceOperation.PBS_PRUNE),
        data(ApplianceOperation.PBS_GC),data(ApplianceOperation.PBS_SYNC),
        data(ApplianceOperation.PBS_HISTORY),secret=secret,detailed_jobs=True)
    if (relation_reader is not None and projected["datastores"]["status"]=="partial" and
            datastores and any(type(x.get("path")) is str for x in datastores)):
        projected["local_relation"]=relation_reader(datastores)
    # Recheck the installed package after the bounded reads. The distinct
    # signed registry operation binds both observed reads to the receipt.
    final=read(ApplianceOperation.PBS_INSTALLED_FINAL)
    if type(final) is not str or final.strip()!=expected_version:
        return None
    return projected



def _collect_pbs_relation(datastores,config,node,secret,appliance,host):
    """The outer claimed dispatcher owns all budget and target rechecks."""
    def raw(op):
        value,state=appliance(op,"pbs")
        return value if state=="observed" else None
    def json_value(value):
        try:
            return _strict_json(value)
        except (ValueError,TypeError):
            return None
    def host_raw(op):
        value,state=host(op)
        return value if state=="observed" else None
    before=json_value(host_raw("pbs-storage-config-before"))
    addresses=json_value(raw(ApplianceOperation.PBS_ADDRESS))
    certificate=raw(ApplianceOperation.PBS_CERT_INFO)
    guest_mountinfo=raw(ApplianceOperation.PBS_MOUNTINFO)
    host_mountinfo=host_raw("pbs-host-mountinfo")
    ds_after=json_value(raw(ApplianceOperation.PBS_DATASTORES_FINAL))
    after=json_value(host_raw("pbs-storage-config-after"))
    return project_pbs_relation(storage_before=before,storage_after=after,
        datastores=datastores,datastores_after=ds_after,config=config,
        addresses=addresses,certificate=certificate,host_mountinfo=host_mountinfo,
        guest_mountinfo=guest_mountinfo,node=node,secret=secret)


def _discard_ambiguous_pbs_links(rows):
    # A duplicated storage reference across two observed guests is not a
    # unique association, even if both guests have copied IPs/certificates.
    from collections import Counter
    relations=[r["observations"]["pbs_local"]["local_relation"] for r in rows
               if "pbs_local" in r["observations"]]
    counts=Counter(link["storage_ref"] for relation in relations for link in relation["links"])
    for relation in relations:
        relation["links"]=[link for link in relation["links"] if counts[link["storage_ref"]]==1]
        if not relation["links"]:
            relation["status"]="UNKNOWN"


def _collect_claimed_linux(doc, inventory, *, secret, read_inventory=read_admin_inventory, outer_deadline=None):
    """Actual fixed pct/QGA dispatcher for the reviewed Linux and appliance scope.

    Internal caller must have verified the run-bound durable Control claim.
    Tests replace only host capture/discovery. No public arbitrary argv API.
    HAOS CLI and Docker socket activation remain blocked; local PBS does not
    establish configured PVE storage, remote TLS/ACL or restore identity.
    """
    import os
    from datetime import datetime,timezone
    if doc.get("production_execution_enabled") is not True or _snapshot(inventory)!=doc.get("routes"):
        raise ValueError("Exact consumed administrative scope required")
    if type(secret) is not bytes or len(secret)<32:
        raise ValueError("Independent run key required")
    capacity=admin_capacity_plan(doc["routes"])
    from .policy_generation import canonical
    if (canonical(doc.get("capacity"))!=canonical(capacity) or doc.get("max_calls")!=capacity["max_calls"] or
            doc.get("max_seconds")!=capacity["max_seconds"]):
        raise ValueError("Signed administrative capacity differs")
    if outer_deadline is not None and time.monotonic()+capacity["max_seconds"]>outer_deadline:
        raise ValueError("Insufficient remaining Native scan time for signed administrative capacity")
    b=_AdminBudget(doc["expires"],capacity,outer_deadline=outer_deadline)
    fresh,node=read_inventory(b)
    if _snapshot(fresh)!=doc["routes"]:
        raise ValueError("Administrative inventory drift before dispatch")
    rows=[]
    for target in doc["routes"]:
        row={"type":target["type"],"vmid":target["vmid"],"state":target["state"],
             "source":"none","status":"unknown","reason":target["reason"],
             "attempted":False,"operations":{},"observations":{},
             "native_authenticated_guest_evidence":False,"independent_incarnation_verified":False}
        rows.append(row)
        b.begin_target(target)
        row["execution"]=admin_execution_detail(row,[],0,False)
        if b.stopped or target["route"]=="none":
            if b.stopped:row["reason"]="route-stopped"
            continue
        try:
            before=_target_guard(b,node,target)
        except _TargetReadFailure as exc:
            row["reason"]=exc.reason
            continue
        except (OSError,ValueError,TypeError):
            row["reason"]="target-unverified"
            b.stopped=True
            continue
        caps=frozenset()
        if target["route"]=="qga-probe":
            try:
                caps=project_qga_capabilities(b.json(("/usr/sbin/qm","guest","cmd",target["vmid"],"info")))
            except _TargetReadFailure as exc:
                row["reason"]=exc.reason
                continue
            except (OSError,ValueError,TypeError):
                caps=frozenset()
            if (not {"guest-exec","guest-exec-status"}<=caps and "guest-get-osinfo" not in caps
                    and not any("guest-"+cmd in caps for cmd in QGA_METADATA_COMMANDS)):
                row["reason"]="qga-capability-unverified"
                continue
        row["execution"]["capabilities"]=sorted(caps)
        row["source"]="pve-admin-pct" if target["route"]=="pct" else "pve-admin-qga"
        def capture_operation(op,argv,*,guest=True):
            if b.stopped or b.target_exhausted or b.target_no_start:return None,"unavailable"
            name=op.value if isinstance(op,Enum) else op
            if name not in capacity["targets"][b.target]["operations"] or name in row["operations"]:
                raise ValueError("Administrative operation outside signed capacity or repeated")
            old=b.calls
            raw,state=b.capture(argv,guest=guest,qga=guest and target["route"]=="qga-probe")
            if b.calls>old:
                row["attempted"]=True
                row["operations"][op.value if isinstance(op,Enum) else op]=state
            return raw,state
        def read(op):
            argv=(fixed_lxc_argv(target,op) if target["route"]=="pct" else fixed_qga_argv(target,op,caps))
            return capture_operation(op,argv)
        def appliance(op,platform):
            return capture_operation(op,fixed_appliance_candidate(target,op,
                reviewed_platform=platform,capabilities=caps))
        # Prefer already supported agent OS metadata for HAOS, whose host
        # uname executable path differs and whose ha CLI may launch Docker.
        haos=None
        if target["route"]=="qga-probe" and "guest-get-osinfo" in caps:
            raw,state=capture_operation("qga-osinfo",("/usr/sbin/qm","guest","cmd",target["vmid"],"get-osinfo"),guest=False)
            if state=="observed":
                try:data=_strict_json(raw)
                except (ValueError,TypeError):data=None
                # An advertised but empty/malformed OS identity is not an observation.
                if type(data) is not dict or type(data.get("id")) is not str or not NAME.fullmatch(data["id"]):
                    row["operations"]["qga-osinfo"]="unknown"
                else:
                    identity=data["id"]
                    row["execution"]["qga_os_identity"]=identity if identity in QGA_OS_IDENTITIES else "other"
                    haos=_haos_agent_platform(data)
        # Kernel first for other guests; no fallback after uncertain execution.
        exec_allowed=target["route"]=="pct" or {"guest-exec","guest-exec-status"}<=caps
        kernel=None
        if haos is None and exec_allowed and not b.stopped:
            kernel,_=read(Operation.KERNEL)
        freebsd=(re.fullmatch(r"FreeBSD ([A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}) ([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\s*",kernel)
                 if type(kernel) is str and len(kernel)<=512 else None)
        if haos is not None and not b.stopped:
            row["observations"]={"platform":haos}
            row["status"]="partial"
            row["reason"]="haos-cli-activation-unverified"
            if exec_allowed:
                raw,state=read(Operation.SERVICE_UNITS)
                if Operation.SERVICE_UNITS.value in row["operations"]:
                    item=project_haos_runtime(raw if state=="observed" else None)
                    row["observations"]["haos_runtime"]=item
                    if state=="observed" and item["status"]=="unknown":
                        row["operations"][Operation.SERVICE_UNITS.value]="unknown"
        elif not exec_allowed:
            row["reason"]="qga-capability-unverified"
        elif freebsd and target["route"]=="qga-probe" and not b.stopped:
            raw,_=appliance(ApplianceOperation.FREEBSD_PACKAGES,"freebsd")
            packages=project_freebsd_packages(raw)
            matches=[x for x in packages["packages"] if x["name"] in ("opnsense","opnsense-business")]
            if len(matches)==1 and not b.stopped:
                processes,_=appliance(ApplianceOperation.FREEBSD_PROCESSES,"opnsense")
                pf,_=appliance(ApplianceOperation.FREEBSD_PF,"opnsense")
                row["observations"]={"opnsense":{"kernel_release":freebsd[1],"architecture":freebsd[2],
                    "packages":packages,"processes":project_process_labels(processes,secret=secret),
                    "pf":project_pf_info(pf)}}
                if not b.stopped:
                    raw,state=appliance(ApplianceOperation.FREEBSD_LISTENERS,"opnsense")
                    if ApplianceOperation.FREEBSD_LISTENERS.value in row["operations"]:
                        item=project_freebsd_listeners(raw if state=="observed" else None)
                        row["observations"]["opnsense"]["listeners"]=item
                        if state=="observed" and item["status"]=="unknown":
                            row["operations"][ApplianceOperation.FREEBSD_LISTENERS.value]="unknown"
                row["status"]="partial"
                row["reason"]="bounded-opnsense-observation-only"
            else:
                row["reason"]="freebsd-appliance-unverified"
        elif type(kernel) is not str or not kernel.startswith("Linux "):
            row["reason"]="non-linux-or-platform-unverified"
            # No speculative platform fallback.
        else:
            os_text,_=read(Operation.OS)
            platform=_platform(os_text,kernel)
            observations={"platform":platform}
            distribution=platform["distribution_id"]
            manager=LINUX_DISTRIBUTION_MANAGERS.get(distribution)
            if manager is not None and not b.stopped:
                raw,state=read(Operation("linux-"+manager))
                if not b.stopped:
                    observations["packages"]=project_os_packages(manager,raw,state)
                    observations["python_system"]=project_system_python_packages(observations["packages"])
            if manager in ("deb","rpm") and not b.stopped:
                outputs={"service":(read(Operation.SERVICE_FILES),read(Operation.SERVICE_UNITS)),
                         "timer":(read(Operation.TIMER_FILES),read(Operation.TIMER_UNITS))}
                if not b.stopped:
                    observations["systemd"]=project_systemd_services(outputs)
            if _pbs_local_eligible(target["type"],observations.get("packages"),observations.get("systemd")) and not b.stopped:
                version=next(p["version"] for p in observations["packages"]["packages"] if p["name"]=="proxmox-backup-server")
                def host_relation(op):
                    return capture_operation(op,_PBS_RELATION_HOST[op],guest=False)
                pbs=_collect_local_pbs(appliance,secret,version,relation_reader=lambda ds:
                    _collect_pbs_relation(ds,before[3],node,secret,appliance,host_relation))
                if pbs is not None:
                    observations["pbs_local"]=pbs
            # Restrict new fixed tools to a proven supported Debian package inventory.
            # Absence of an installed package is not evidence of zero runtime objects.
            packages=observations.get("packages", {})
            if manager=="deb" and packages.get("status")=="observed" and not b.stopped:
                installed={p["name"].split(":",1)[0] for p in packages["packages"]}
                metadata={}
                for name,package in LINUX_METADATA_PACKAGES.items():
                    if package not in installed or b.stopped:
                        continue
                    raw,state=read(Operation(name))
                    if name in row["operations"]:
                        item=project_admin_linux_metadata(name,raw if state=="observed" else None)
                        metadata[name]=item
                        if state=="observed" and item["status"]=="unknown":
                            row["operations"][name]="unknown"
                if metadata:
                    observations["linux_metadata"]=metadata
            row["observations"]=observations
            row["status"]="partial" if platform["status"]=="observed" else "unknown"
            row["reason"]="bounded-linux-observation-only" if manager else "unsupported-linux-distribution"
            if distribution=="haos":
                row["reason"]="haos-cli-activation-unverified"
        if target["route"]=="qga-probe" and not b.stopped:
            metadata={}
            for cmd in QGA_METADATA_COMMANDS:
                if "guest-"+cmd not in caps or b.stopped:
                    continue
                raw,state=capture_operation("qga-"+cmd,("/usr/sbin/qm","guest","cmd",target["vmid"],cmd),guest=False)
                data=None
                if state=="observed":
                    try:data=_strict_json(raw)
                    except (ValueError,TypeError):pass
                result=project_admin_qga_metadata(cmd,data)
                if "qga-"+cmd in row["operations"]:
                    metadata[cmd]=result
                    if state=="observed" and result["status"]=="unknown":
                        row["operations"]["qga-"+cmd]="unknown"
            if metadata:
                row["observations"]["qga_metadata"]=metadata
                if row["status"]=="unknown" and any(x["status"]=="observed" for x in metadata.values()):
                    row["status"]="partial"
        if b.stopped:
            row["observations"]={}
            row["status"]="unknown"
            row["reason"]="execution-uncertain" if b.uncertain else "budget-or-wrapper-stop"
            continue
        if b.target_no_start:
            row["observations"]={}
            row["status"]="unknown"
            row["reason"]=b.target_no_start
        b.post_guard=True
        if b.target_exhausted and not row["observations"]:
            row["reason"]="target-budget-exhausted"
        try:
            after=_target_guard(b,node,target)
            if after[:2]!=before[:2] or after[2]<before[2]:
                row["observations"]={}
                row["status"]="unknown"
                row["reason"]="target-drift-or-unverified"
            else:
                row["execution"]["guard_verified"]=True
        except _TargetReadFailure as exc:
            row["observations"]={}
            row["status"]="unknown"
            row["reason"]=exc.reason
        except (OSError,ValueError,TypeError):
            row["observations"]={}
            row["status"]="unknown"
            row["reason"]="target-drift-or-unverified"
            b.stopped=True
    # Whole-inventory drift invalidates the batch; never reuse partial rows
    # after the last identity check becomes impossible.
    b.finalizing=True
    try:
        final,final_node=read_inventory(b)
        stable=not b.settlement_failed and final_node==node and _snapshot(final)==doc["routes"]
    except (OSError,ValueError,TypeError):
        stable=False
    if not stable:
        for row in rows:
            row["observations"]={}
            row["status"]="unknown"
            row["reason"]="inventory-drift-or-unverified"
    _discard_ambiguous_pbs_links(rows)
    for row in rows:
        key=row["type"]+":"+row["vmid"]
        old=row["execution"]
        row["execution"]=admin_execution_detail(row,old["capabilities"],b.target_counts[key],old["guard_verified"],key in b.exhausted_targets)
    return _AdminLiveObservation({
        "schema":"pve-deepaudit-admin-observation-v3","commit":doc["commit"],
        "capacity":capacity,"inventory_calls":b.calls-sum(b.target_counts.values()),
        "completion":admin_collection_completion((admin_accounted_outcome(row,capacity["targets"][row["type"]+":"+row["vmid"]]) for row in rows),
            inventory_stable=stable,execution_uncertain=b.uncertain,collection_stopped=b.stopped or not stable),
        "observed_at":datetime.now(timezone.utc).isoformat(),
        "rows":rows,"calls":b.calls,"inventory_stable":stable,
        "execution_uncertain":b.uncertain,"collection_stopped":b.stopped or not stable,
        "native_authenticated_guest_evidence":False,
        "remote_pbs_tls_acl_verified":False,"restore_verified":False,
    })


def collect_native_admin(inventory, *, approval_sha256, run_id, secret, outer_deadline=None):
    """Only the verified signed child may dispatch the claimed live routes."""
    from .release_management import _verify_admin_launch
    doc=_verify_admin_launch(approval_sha256,run_id,inventory)
    observation=_collect_claimed_linux(doc,inventory,secret=secret,outer_deadline=outer_deadline)
    observation["approval_sha256"]=approval_sha256
    observation["run_id"]=run_id
    return observation
