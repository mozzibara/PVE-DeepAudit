"""Evidence-backed rules. Unknown/unsupported is never silently marked healthy."""
from __future__ import annotations

import json
import re
from typing import Any

DOMAINS = {
    "compute": ["pveversion", "node-status", "resources"],
    "memory": ["free"],
    "storage": ["df", "lsblk", "pvesm"],
    "smart": ["smart-"],
    "zfs": ["zpool-status", "zpool-list", "zfs-list"],
    "lvm": ["pvs", "vgs", "lvs"],
    "network": ["ip-address", "ip-route", "sockets"],
    "security": ["firewall"],
    "services": ["failed-services"],
    "logs": ["journal"],
    "docker": ["host-docker", "lxc-"],
    "backup": ["backup-jobs", "backup-tasks"],
    "guests": ["resources", "qm-list", "pct-list"],
}


def findings_for(collector: Any) -> dict[str, Any]:
    records = collector.collected
    findings: list[dict[str, Any]] = []

    def add(severity: str, title: str, detail: str, ids: list[str]) -> None:
        findings.append({"severity": severity, "title": title,
                         "detail": detail[:1000], "evidence_ids": ids})

    def get(key: str) -> dict[str, Any] | None:
        return records.get(key)

    df = get("df")
    if df and df["status"] == "ok" and not df["truncated"]:
        for line in df["_stdout"].splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 6 and re.fullmatch(r"[0-9]+%", parts[4]):
                used = int(parts[4][:-1])
                if used >= 95:
                    add("critical", "Filesystem almost full",
                        f"{parts[5]}: {used}% used", [df["id"]])
                elif used >= 85:
                    add("warning", "Filesystem capacity pressure",
                        f"{parts[5]}: {used}% used", [df["id"]])
    for key, rec in records.items():
        if key.startswith("smart-") and rec["status"] == "ok":
            text = rec["_stdout"]
            if re.search(r"SMART overall-health self-assessment test result:\s*FAILED",
                         text, re.I) or re.search(
                    r"SMART Health Status:\s*(?:FAILED|BAD)", text, re.I):
                add("critical", "Disk SMART reports failure",
                    f"{key}: explicit failure indicator", [rec["id"]])
        if key == "zpool-list" and rec["status"] == "ok":
            for line in rec["_stdout"].splitlines():
                cols = line.split()
                if len(cols) >= 5 and cols[-1] not in ("ONLINE", "HEALTH", "-"):
                    if cols[-1] in ("DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL"):
                        add("critical", "ZFS pool unhealthy",
                            f"{cols[0]}: {cols[-1]}", [rec["id"]])
    service = get("failed-services")
    if service and service["status"] == "ok":
        match = re.search(r"([1-9][0-9]*) loaded units listed", service["_stdout"])
        if match:
            add("warning", "Failed systemd units reported",
                f"{match.group(1)} failed unit(s); inspect evidence", [service["id"]])
    tasks = get("backup-tasks")
    if tasks and tasks["status"] == "ok" and not tasks["truncated"]:
        try:
            value = json.loads(tasks["_stdout"])
            if isinstance(value, dict):
                value = value.get("data", [])
            if isinstance(value, list):
                failed = [str(v.get("upid", ""))[:150] for v in value
                          if isinstance(v, dict)
                          and str(v.get("status", "")).upper().startswith(
                              ("ERROR", "FAIL", "ABORT"))]
                if failed:
                    add("critical", "Failed backup task reported",
                        f"{len(failed)} failed task(s) in task query window",
                        [tasks["id"]])
        except ValueError:
            pass
    if not collector.guests:
        res = get("resources")
        qm = get("qm-list")
        pct = get("pct-list")
        if not any(x and x["status"] == "ok" for x in (res, qm, pct)):
            add("unknown", "Guest inventory incomplete",
                "Proxmox API and fallback listings did not provide a verified inventory",
                [x["id"] for x in (res, qm, pct) if x])
    for guest in collector.guests:
        if guest.get("config_status") != "ok":
            add("unknown", "Guest configuration not verified",
                f"{guest['type']}/{guest['vmid']}: configuration collection failed",
                [guest.get("config_evidence", "")])
    coverage: dict[str, dict[str, Any]] = {}
    for domain, prefixes in DOMAINS.items():
        matched = [v for key, v in records.items()
                   if any(key == p or key.startswith(p) for p in prefixes)]
        count_ok = sum(v["status"] == "ok" and not v.get("truncated", False)
                       for v in matched)
        coverage[domain] = {
            "status": ("not-collected" if not matched
                       else "complete" if count_ok == len(matched)
                       else "partial" if count_ok else "unavailable"),
            "successful": count_ok, "attempted": len(matched),
            "evidence_ids": [v["id"] for v in matched],
        }
    internal = sum(
        g.get("internal_probe", "").startswith(("attempted:", "agent-os-info:ok"))
        for g in collector.guests if g.get("status") == "running"
    )
    running = sum(g.get("status") == "running" for g in collector.guests)
    coverage["guest-internal"] = {
        "status": "complete" if running == internal else "partial" if internal else "not-collected",
        "successful": internal, "attempted": running,
        "note": "Agent OS info is not equivalent to full internal audit; individual guest fields specify depth"
    }
    return {"findings": findings, "coverage": coverage}
