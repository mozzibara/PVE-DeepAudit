"""Offline acceptance gate for evidence captured on *actual* PVE 8/9 hosts.

This cannot remotely verify the hardware, live TLS session or privileges.
It rejects internally inconsistent runs and identifies items needing a
human operator's confirmation without making state-changing API calls.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .command import allowed
from .backup import _permission_at
from .verify import verify_run

MANDATORY = (
    "pveversion", "nodes-list", "node-status", "resources", "qm-list",
    "pct-list", "node-storage", "backup-jobs", "backup-tasks",
    "pve-effective-permissions", "time-sync", "pve-tfa-metadata",
    "pve-default-cert", "pve-custom-cert", "pve-custom-cert-key-present",
    "legacy-firewall-unit", "nft-firewall-unit",
    "legacy-firewall-active", "nft-firewall-active", "nft-tables",
    "pve-certificates-info", "pve-live-tls", "nft-ruleset",
)


def evaluate_run(run_dir: Path, *, expected_major: int,
                 require_mixed_guests: bool = False,
                 require_usb: bool = False,
                 require_usb_smart: bool = False,
                 require_sys_audit: bool = False,
                 require_live_tls: bool = False,
                 require_tls_san_match: bool = False) -> dict[str, Any]:
    """Hash-verify a saved run, then check evidence presence and commands.

    Exit-0-worthy output is still "needs-operator-review", not a claim
    of PVE integration completion. For two versions run on two actual hosts.
    """
    if expected_major not in (8, 9):
        raise ValueError("Only Proxmox VE major versions 8 and 9 are in scope")
    verified = verify_run(run_dir)
    result: dict[str, Any] = {
        "schema": "pve-realhost-review-v1",
        "expected_major": expected_major, "observed_major": None,
        "integrity_ok": bool(verified["ok"]),
        "state": "rejected" if not verified["ok"] else "needs-operator-review",
        "blockers": list(verified.get("problems", [])),
        "unverified": [], "checks": {},
        "note": "Offline report-consistency check only. An operator must verify PVE host provenance, actual API privileges, live TLS and device effects.",
    }
    if not verified["ok"]:
        return result
    root = run_dir.expanduser().resolve(strict=True)
    report = json.loads((root / "report.json").read_text(encoding="utf-8"))
    evidence: dict[str, dict[str, Any]] = {}
    unexpected: list[str] = []
    for item in report["evidence_manifest"]:
        if not isinstance(item, dict):
            continue
        name, eid = item.get("name"), item.get("id")
        # verify_run checked paths, hashes and report references first.
        body = json.loads((root / "evidence" / f"{eid}.json").read_text(encoding="utf-8"))
        if isinstance(name, str):
            evidence[name] = body
        argv = body.get("argv")
        if body.get("category") not in ("host", "guest", "security"):
            continue
        if not (isinstance(argv, list) and all(isinstance(x, str) for x in argv)
                and allowed(tuple(argv),
                            guest_enabled=report.get("guest_probes_enabled") is True)):
            unexpected.append(str(eid))
    if unexpected:
        result["blockers"].append(
            f"Evidence command arguments not recognized by current read-only allowlist: {', '.join(unexpected[:20])}"
        )
    version = evidence.get("pveversion", {})
    version_text = version.get("stdout", "") if version.get("status") == "ok" else ""
    match = re.search(r"\bpve-manager/([0-9]+)\.[0-9]+(?:\.[0-9]+)?\b", version_text)
    if match:
        result["observed_major"] = int(match.group(1))
    if result["observed_major"] != expected_major:
        result["blockers"].append("Observed pve-manager version does not match requested PVE major")
    missing = [name for name in MANDATORY if name not in evidence]
    failed = [name for name in MANDATORY
              if name in evidence and (
                  evidence[name].get("status") != "ok" or evidence[name].get("truncated"))]
    result["checks"]["mandatory_probes"] = {
        "expected": len(MANDATORY), "observed": len(MANDATORY) - len(missing),
        "missing": missing, "unsuccessful": failed,
    }
    if missing:
        result["blockers"].append("Mandatory read-only probes were not attempted")
    if failed:
        result["unverified"].append("Some mandatory API, management or certificate probes failed; inspect per-probe reasons")
    inventory = report.get("coverage", {}).get("guest-inventory", {})
    result["checks"]["guest_inventory"] = inventory.get("status", "unknown")
    if inventory.get("status") != "complete":
        result["unverified"].append("PVE cluster and qm/pct inventory not reconciled")
    guests = report.get("summary", {}).get("guests", [])
    kinds = {g.get("type") for g in guests if isinstance(g, dict)}
    if require_mixed_guests and not {"qemu", "lxc"} <= kinds:
        result["blockers"].append("Requested mixed QEMU/LXC test fixture was not observed")
    disks = report.get("metrics", {}).get("disks", [])
    usb_count = sum(str(d.get("transport", "")).lower() == "usb"
                    for d in disks if isinstance(d, dict))
    result["checks"]["usb_disk_count"] = usb_count
    if require_usb and usb_count == 0:
        result["blockers"].append("Requested USB bridge test fixture was not observed")
    if require_usb_smart:
        usb = [d for d in disks if isinstance(d, dict) and
               str(d.get("transport", "")).lower() == "usb"]
        if not usb or any(d.get("smart_status") != "passed" or
                          d.get("identity_confidence") not in ("wwn", "serial")
                          for d in usb):
            result["blockers"].append(
                "USB SMART success and non-colliding hardware identities are not proven for every observed USB disk")
    if require_sys_audit:
        node = report.get("summary", {}).get("node")
        perm = evidence.get("pve-effective-permissions", {})
        try:
            permissions = (json.loads(perm.get("stdout", ""))
                           if perm.get("status") == "ok" and not perm.get("truncated")
                           else None)
            if isinstance(permissions, dict) and set(permissions) == {"data"}:
                permissions = permissions["data"]
        except (TypeError, ValueError):
            permissions = None
        if (not isinstance(node, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", node) or
                not _permission_at(permissions, f"/nodes/{node}", "Sys.Audit")):
            result["blockers"].append(
                "Effective node Sys.Audit was not established; task history may be caller-filtered")
    if require_live_tls or require_tls_san_match:
        try:
            live_rec = evidence.get("pve-live-tls", {})
            cert_rec = evidence.get("pve-certificates-info", {})
            local_tls = (json.loads(live_rec.get("stdout", ""))
                         if live_rec.get("status") == "ok" and
                         not live_rec.get("truncated") else None)
            certs = (json.loads(cert_rec.get("stdout", ""))
                     if cert_rec.get("status") == "ok" and
                     not cert_rec.get("truncated") else None)
        except (TypeError, ValueError):
            local_tls, certs = None, None
        fingerprint = local_tls.get("sha256") if isinstance(local_tls, dict) else None
        matches = ([x for x in certs if isinstance(x, dict) and x.get("sha256") == fingerprint
                    and x.get("file") != "pve-root-ca.pem"]
                   if isinstance(certs, list) and isinstance(fingerprint, str) and
                   re.fullmatch(r"[a-f0-9]{64}", fingerprint) else [])
        result["checks"]["loopback_tls_candidate_matched"] = bool(matches)
        if not matches:
            result["blockers"].append(
                "Observed localhost TLS fingerprint did not match safely projected PVE candidate certificate metadata")
        elif require_tls_san_match and not any(
                x.get("san_matches_requested_host") is True for x in matches):
            result["blockers"].append(
                "Expected management hostname SAN was not confirmed for the localhost-served TLS certificate")
    findings = report.get("findings", [])
    rules = {f.get("rule_id") for f in findings if isinstance(f, dict)}
    if rules & {"BACKUP_HISTORY_VISIBILITY_UNKNOWN", "BACKUP_HISTORY_WINDOW_LIMIT",
                "BACKUP_HISTORY_TIME_WINDOW", "BACKUP_HISTORY_PAGE_INCOMPLETE",
                "BACKUP_HISTORY_ORDER_UNKNOWN", "BACKUP_HISTORY_PAGE_DRIFT"}:
        result["unverified"].append("Backup history remains permission-scoped or bounded")
    result["unverified"].extend([
        "Remote-client TLS trust and WAN reachability not independently measured; localhost TLS is only a local observation",
        "No restore test, SMART self-test, guest lifecycle or host configuration changes performed",
        "Real PVE version/hardware must be confirmed outside this self-reported evidence",
    ])
    if result["blockers"]:
        result["state"] = "rejected"
    return result
