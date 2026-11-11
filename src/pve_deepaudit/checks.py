"""Evidence-backed rules. Unknown/unsupported is never silently marked healthy."""
from __future__ import annotations

import json
import re
from typing import Any

DOMAINS = {
    "compute": ["pveversion", "node-status", "resources", "cpu"],
    "hardware": ["sensors", "lsusb", "mdstat", "mdadm-"],
    "memory": ["free"],
    "storage": ["df", "lsblk", "pvesm"],
    "smart": ["smart-"],
    "zfs": ["zpool-status", "zpool-list", "zfs-list"],
    "lvm": ["pvs", "vgs", "lvs"],
    "network": ["ip-address", "ip-route", "sockets"],
    "security": ["firewall", "pve-firewall-status"],
    "services": ["failed-services", "services"],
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
    mdstat = get("mdstat")
    if mdstat and mdstat["status"] == "ok":
        for unit in re.findall(r"\\[[U_]+\\]", mdstat["_stdout"]):
            if "_" in unit:
                add("critical", "Degraded md RAID member reported",
                    f"/proc/mdstat reports member state {unit}", [mdstat["id"]])
    for key, rec in records.items():
        if key.startswith("smart-") and rec["status"] in ("ok", "error") and not rec.get("truncated", False):
            # smartctl EXIT BIT 3 means SMART reports disk failure; exit code may
            # be nonzero precisely when the disk is unhealthy.
            text = rec.get("_stdout", "")
            rc = rec.get("returncode")
            failing_text = bool(re.search(
                r"SMART overall-health self-assessment test result:\s*FAILED",
                text, re.I) or re.search(
                r"SMART Health Status:\s*(?:FAILED|BAD)", text, re.I))
            if failing_text or (isinstance(rc, int) and rc >= 0 and (rc & 0x08)):
                add("critical", "Disk SMART reports failure",
                    f"{key}: SMART failure text or smartctl exit bit 3", [rec["id"]])
            elif isinstance(rc, int) and rc >= 0 and (rc & 0x10):
                add("warning", "Disk SMART prefail threshold reported",
                    f"{key}: smartctl exit bit 4", [rec["id"]])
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
    running_guests = [g for g in collector.guests if g.get("status") == "running"]
    full = 0
    partial = 0
    for guest in running_guests:
        probe = guest.get("internal_probe", "")
        ids = guest.get("internal_evidence", [])
        statuses = {v["id"]: v["status"] for v in records.values() if "id" in v}
        good = sum(statuses.get(eid) == "ok" for eid in ids)
        if guest.get("type") == "lxc" and ids and good == len(ids):
            full += 1
        elif good:
            partial += 1
    internal_status = ("not-applicable" if not running_guests
                       else "complete" if full == len(running_guests)
                       else "partial" if full or partial else "not-collected")
    coverage["guest-internal"] = {
        "status": internal_status,
        "successful": full,
        "partially_inspected": partial,
        "attempted": len(running_guests),
        "note": "Full means the limited fixed LXC probes succeeded; QEMU Agent metadata is partial only"
    }
    return {"findings": findings, "coverage": coverage}
