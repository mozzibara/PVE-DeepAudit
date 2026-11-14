"""Operator-delegated model-selected read-only probes.

The AI may choose and sequence any source-bound *static* read-only probes
without an individual approval dialog. It may not supply a shell command,
change the target operating system or extend its own runtime capabilities.
Repository source changes are a separate Git/CI workflow, never host probes.
"""
from __future__ import annotations

from pathlib import Path
import os
import stat
from typing import Any

from . import __version__
from .command import STATIC, SafeRunner, allowed
from .evidence import EvidenceStore
from .evidence_routes import STATIC_ROUTES, projection_route
from .reports import write_reports


MAX_PROBES = 16
MAX_TIMEOUT = 120
RISK_CLASSES = frozenset({
    "host_metadata_read",
    "storage_backend_or_device_io_possible",
    "guest_or_daemon_read",
    "security_or_local_connection_read",
})


def _risk_class(argv: tuple[str, ...]) -> str:
    if argv[0] in {
        "pvesm", "zpool", "zfs", "pvs", "vgs", "lvs", "mdadm",
        "lsblk", "df", "ls", "nvme", "smartctl", "udevadm",
    }:
        return "storage_backend_or_device_io_possible"
    if argv[0] in {"docker", "pct", "qm"}:
        return "guest_or_daemon_read"
    if argv[0] in {
        "sshd", "nft", "journalctl", "openssl", "tls-local", "ss",
        "pve-firewall",
    }:
        return "security_or_local_connection_read"
    return "host_metadata_read"


def _registry() -> dict[str, tuple[str, ...]]:
    if set(STATIC_ROUTES) != STATIC:
        raise ValueError("Read-only command evidence routes and allowlist differ")
    result = {}
    for argv in STATIC:
        if not allowed(argv):
            raise ValueError("Unsafe static command in autonomous catalog")
        identity, route = STATIC_ROUTES[argv]
        if not identity or identity in result or projection_route(argv, identity) != route:
            raise ValueError("Ambiguous or unsafe autonomous probe identity")
        result[identity] = argv
    return result


def get_probe_catalog() -> dict[str, Any]:
    registry = _registry()
    return {
        "schema": "pve-deepaudit-autonomous-catalog-v1",
        "proxmox_write_operations_allowed": False,
        "arbitrary_shell": False,
        "operator_per_probe_approval_required": False,
        "max_probes_per_batch": MAX_PROBES,
        "max_timeout_seconds_per_probe": MAX_TIMEOUT,
        "source": "SafeRunner.STATIC + evidence_routes.STATIC_ROUTES",
        "probes": [{
            "id": key, "argv": list(argv),
            "risk_class": _risk_class(argv),
            "projector": STATIC_ROUTES[argv][1],
            "read_only": True,
            "storage_io_possible": _risk_class(argv) ==
                "storage_backend_or_device_io_possible",
        } for key, argv in sorted(registry.items())],
        "limitations": [
            "Fixed static source commands only; dynamic PVE GET and PBS opt-ins not delegated",
            "Read-only API calls can still cause I/O, disk spinup, daemon logs or guest activity",
            "AI software source edits are allowed only in a separate Git review/CI workflow",
        ],
    }


def select_probes(probes: list[str], *, timeout: int = 20) -> list[tuple[str, tuple[str, ...]]]:
    if type(probes) is not list or not 1 <= len(probes) <= MAX_PROBES:
        raise ValueError("Select between 1 and 16 named read-only probes")
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT:
        raise ValueError("Invalid probe timeout budget")
    catalog = _registry()
    if any(type(probe) is not str or probe not in catalog for probe in probes):
        raise ValueError("Unknown or unsafe autonomous probe name")
    if len(probes) != len(set(probes)):
        raise ValueError("Duplicate autonomous probe request")
    return [(name, catalog[name]) for name in probes]


def run_probe_batch(probes: list[str], output: Path, *, timeout: int = 20
                    ) -> dict[str, Any]:
    """Run only explicitly registered read-only probes, producing a verified run.

    This function has no AI model loop or live code self-modification. A
    separately configured autonomous agent chooses the probe names and can
    repeat a batch after inspecting minimized evidence. All execution goes
    through the source-bound SafeRunner and pre-persistence projection.
    """
    selected = select_probes(probes, timeout=timeout)  # Must validate BEFORE IO.
    # The AI is allowed to create *audit evidence*, not arbitrary files on the
    # hypervisor. Require a pre-provisioned private directory with fixed layout.
    root = Path(output).expanduser()
    if (not root.is_absolute() or root.is_symlink() or
            root.name != "audits" or root.parent.name != "pve-deepaudit"):
        raise ValueError("AI output must be a dedicated absolute pve-deepaudit/audits directory")
    # Check every ancestor to prevent symbolic-link redirection into system
    # directories. No new directory is ever created from an AI-chosen path.
    if any(part.is_symlink() for part in (root, *root.parents)):
        raise ValueError("Symlinked AI output parent rejected")
    try:
        metadata = root.stat()
    except OSError:
        raise ValueError("AI audit output directory must be pre-created") from None
    if (not stat.S_ISDIR(metadata.st_mode) or
            stat.S_IMODE(metadata.st_mode) != 0o700 or
            metadata.st_uid != os.geteuid()):
        raise ValueError("AI audit output directory must be owned and mode 0700")
    if root.resolve().parts[1:2] in (
            ("etc",), ("boot",), ("dev",), ("proc",), ("sys",),
            ("run",), ("usr",), ("bin",), ("sbin",), ("lib",), ("lib64",)):
        raise ValueError("AI audit output may not be under system configuration")
    store = EvidenceStore(root)
    runner = SafeRunner(store, guest_enabled=False, timeout=timeout)
    attempts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for name, argv in selected:
        # Intentionally no alternate arbitrary command channel, root shell,
        # interactive guest exec, operation modifiers or command templating.
        rec = runner.run("host", name, argv)
        attempts.append(rec)
        if rec["status"] != "ok":
            findings.append({
                "rule_id": "AUTONOMOUS_PROBE_UNAVAILABLE",
                "severity": "unknown",
                "title": "An approved read-only probe did not complete",
                "detail": "A failed, limited or unavailable probe cannot establish healthy state",
                "evidence_ids": [rec["id"]],
                "source": "native:autonomous-readonly",
            })
    count = sum(r["status"] == "ok" for r in attempts)
    status = "complete" if count == len(attempts) else (
        "partial" if count else "unavailable")
    report = {
        "schema_version": "1",
        "tool_version": __version__,
        "read_only_policy": True,
        "summary": {"guests": []},
        "findings": findings,
        "coverage": {
            "autonomous-readonly": {
                "status": status,
                "attempted": len(attempts),
                "successful": count,
                "evidence_ids": [r["id"] for r in attempts],
                "scope": "bounded static read-only probe subset, not a complete audit",
            },
        },
        "metrics": {}, "topology": {}, "network_topology": {},
        "adapters": [], "evidence_manifest": store.manifest(),
    }
    write_reports(
        store.path, report, secret=runner._volume_join_key,
        trusted_manifest=store.manifest(),
    )
    return {
        "schema": "pve-deepaudit-autonomous-probe-result-v1",
        "read_only_policy": True, "report_dir": str(store.path),
        "attempted": len(attempts), "success": count,
        "status": status,
        "requires_further_validation": count != len(attempts),
        "raw_command_output_exposed": False,
        "evidence_ids": [r["id"] for r in attempts],
        "limitation": "Run verified locally only; not an independently attested audit",
    }
