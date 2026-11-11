"""Evidence-backed rules. Unknown/unsupported is never silently marked healthy."""
from __future__ import annotations

import json
import re
from typing import Any
from .health import assess

DOMAINS = {
    "compute": ["pveversion", "node-status", "resources", "cpu"],
    "hardware": ["sensors", "lsusb", "mdstat", "mdadm-", "node-disks"],
    "memory": ["free"],
    "storage": ["df", "lsblk", "pvesm"],
    "smart": ["smart-"],
    "zfs": ["zpool-status", "zpool-list", "zfs-list"],
    "lvm": ["pvs", "vgs", "lvs"],
    "network": ["ip-address", "ip-route", "sockets", "node-network"],
    "security": ["firewall", "pve-firewall-status", "node-firewall", "cluster-firewall", "pve-users", "pve-acls", "sshd-effective", "legacy-firewall-unit", "nft-firewall-unit"],
    "services": ["failed-services", "services"],
    "logs": ["journal", "kernel-warnings"],
    "docker": ["host-docker", "lxc-"],
    "backup": ["backup-jobs", "backup-tasks"],
    "guests": ["resources", "qm-list", "pct-list", "qemu-", "lxc-"],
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
    # Separate deterministic modules use stable rule IDs and evidence references.
    findings.extend(assess(collector))
    service = get("failed-services")
    if service and service["status"] == "ok":
        match = re.search(r"([1-9][0-9]*) loaded units listed", service["_stdout"])
        if match:
            add("warning", "Failed systemd units reported",
                f"{match.group(1)} failed unit(s); inspect evidence", [service["id"]])
    res, qm, pct = (get("resources"), get("qm-list"), get("pct-list"))
    inventory_successes = sum(bool(x and x["status"] == "ok") for x in (res, qm, pct))
    if inventory_successes < 3:
        add("unknown", "Guest inventory incomplete",
            f"Only {inventory_successes}/3 guest inventory sources succeeded; zero guests is not verified",
            [x["id"] for x in (res, qm, pct) if x])
    if res and res["status"] == "ok" and qm and pct:
        try:
            from .collect import as_json, list_table
            resources = as_json(res)
            if isinstance(resources, list) and qm["status"] == pct["status"] == "ok":
                api_ids = {(str(x.get("type")), str(x.get("vmid")))
                           for x in resources if isinstance(x, dict)
                           and x.get("type") in ("qemu", "lxc")}
                cli_ids = {("qemu", x["vmid"]) for x in list_table(qm["_stdout"])}
                cli_ids |= {("lxc", x["vmid"]) for x in list_table(pct["_stdout"])}
                if api_ids != cli_ids:
                    add("unknown", "Guest inventory source mismatch",
                        f"API={len(api_ids)}, qm/pct={len(cli_ids)}; reconcile before claiming complete inventory",
                        [res["id"], qm["id"], pct["id"]])
        except (TypeError, ValueError, KeyError):
            pass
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
            "scope": "attempted-probes-only",
            "unverified": [v.get("name", "unknown") for v in matched
                           if v["status"] != "ok" or v.get("truncated", False)],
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
    coverage["guest-inventory"] = {
        "status": "complete" if inventory_successes == 3 else "partial" if inventory_successes else "unavailable",
        "successful": inventory_successes, "attempted": 3,
        "source": "cluster/resources, qm list, pct list; cross-source disagreements create findings"
    }
    coverage["guest-internal"] = {
        "status": internal_status,
        "successful": full,
        "partially_inspected": partial,
        "attempted": len(running_guests),
        "note": "Full means the limited fixed LXC probes succeeded; QEMU Agent metadata is partial only"
    }
    return {"findings": findings, "coverage": coverage}
