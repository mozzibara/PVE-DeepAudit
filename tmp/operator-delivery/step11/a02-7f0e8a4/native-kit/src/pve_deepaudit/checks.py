"""Evidence-backed rules. Unknown/unsupported is never silently marked healthy."""
from __future__ import annotations

import json
import re
from typing import Any
from .health import assess

DOMAINS = {
    "compute": ["pveversion", "node-status", "resources", "cluster-status", "cpu"],
    "pressure": ["pressure-"],
    "hardware": ["sensors", "lsusb", "mdstat", "mdadm-", "node-disks", "udev-", "host-diskstats"],
    "memory": ["free"],
    "storage": ["df", "lsblk", "pvesm", "node-storage"],
    "smart": ["smart-"],
    "zfs": ["zpool-status", "zpool-list", "zfs-list"],
    "lvm": ["pvs", "vgs", "lvs"],
    "network": ["ip-address", "ip-route", "sockets", "node-network", "host-netdev"],
    "security": ["pveproxy-defaults", "pve-effective-permissions", "firewall", "pve-firewall-status", "node-firewall", "cluster-firewall", "pve-users", "pve-acls", "sshd-effective", "legacy-firewall-unit", "nft-firewall-unit", "time-sync", "pve-custom-cert", "pve-default-cert", "pve-custom-cert-key-present", "pve-tfa-metadata", "token-metadata-", "pve-service-", "pve-certificates-info", "pve-live-tls", "nft-tables", "nft-ruleset", "legacy-firewall-active", "nft-firewall-active"],
    "services": ["failed-services", "services"],
    "logs": ["journal", "kernel-warnings"],
    "docker": ["host-docker"],
    "backup": ["backup-policy-not-backed-up", "cluster-storage-config", "backup-jobs", "backup-tasks", "backup-content-",
               "backup-task-status-", "backup-task-log-", "backup-task-page-", "node-storage"],
    "guests": ["resources", "qm-list", "pct-list"],
    "guest-snapshots": [],
}


def findings_for(collector: Any) -> dict[str, Any]:
    records = collector.collected
    findings: list[dict[str, Any]] = []

    def add(rule: str, severity: str, title: str, detail: str, ids: list[str]) -> None:
        findings.append({"rule_id": rule, "severity": severity, "title": title,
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
                    add("FILESYSTEM_CAPACITY_CRITICAL", "critical", "Filesystem almost full",
                        f"{parts[5]}: {used}% used", [df["id"]])
                elif used >= 85:
                    add("FILESYSTEM_CAPACITY_HIGH", "warning", "Filesystem capacity pressure",
                        f"{parts[5]}: {used}% used", [df["id"]])
    # Separate deterministic modules use stable rule IDs and evidence references.
    findings.extend(assess(collector))
    service = get("failed-services")
    if service and service["status"] == "ok":
        match = re.search(r"([1-9][0-9]*) loaded units listed", service["_stdout"])
        if match:
            add("SYSTEMD_FAILED_UNITS", "warning", "Failed systemd units reported",
                f"{match.group(1)} failed unit(s); inspect evidence", [service["id"]])
    res, qm, pct = (get("resources"), get("qm-list"), get("pct-list"))
    sources = (res, qm, pct)
    inventory_successes = sum(bool(x and x.get("status") == "ok" and
                                    not x.get("truncated")) for x in sources)
    inventory_reconciled = False
    if inventory_successes == 3:
        from .collect import as_json, list_table
        data = as_json(res)
        if isinstance(data, list):
            api_ids = {(str(x.get("type")), str(x.get("vmid"))) for x in data
                       if isinstance(x, dict) and x.get("type") in ("qemu", "lxc")}
            cli_ids = {("qemu", x["vmid"]) for x in list_table(qm["_stdout"])}
            cli_ids |= {("lxc", x["vmid"]) for x in list_table(pct["_stdout"])}
            inventory_reconciled = api_ids == cli_ids
            if not inventory_reconciled:
                add("GUEST_INVENTORY_SOURCE_MISMATCH", "unknown", "Guest inventory source mismatch",
                    f"API={len(api_ids)}, qm/pct={len(cli_ids)}; reconcile actual VM IDs",
                    [res["id"], qm["id"], pct["id"]])
    if not inventory_reconciled:
        add("GUEST_INVENTORY_INCOMPLETE", "unknown", "Guest inventory incomplete",
            f"{inventory_successes}/3 inventory probes succeeded; parsed lists must agree",
            [x["id"] for x in sources if x])
    coverage: dict[str, dict[str, Any]] = {}
    for domain, prefixes in DOMAINS.items():
        matched = [v for key, v in records.items()
                   if any(key == p or (p.endswith("-") and key.startswith(p)) for p in prefixes)]
        if domain == "docker":
            matched += [v for key, v in records.items()
                        if re.fullmatch(r"lxc-[0-9]+-docker", key)]
        if domain == "guest-snapshots":
            matched += [v for key, v in records.items()
                        if re.fullmatch(r"(?:qemu|lxc)-[0-9]+-snapshots", key)]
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
    # A successful pvesh GET says the endpoint worked, not that it showed
    # other principals' tasks or all storage objects. Reflect semantic
    # uncertainty in coverage instead of describing backup as complete.
    # The raw API may succeed while semantic backup analysis remains UNKNOWN.
    # No backup-related UNKNOWN finding may coexist with a "complete" backup
    # domain. These are bounded, ACL-filtered read-only observations, not proof
    # that every expected backup exists or can be restored.
    observed_unknowns = sorted({
        rule for f in findings
        if isinstance(f, dict) and f.get("severity") == "unknown"
        if isinstance((rule := f.get("rule_id")), str)
        and rule.startswith(("BACKUP_", "PBS_"))
    })
    if observed_unknowns:
        entry = coverage["backup"]
        if entry["status"] == "complete":
            entry["status"] = "partial"
        entry["semantic_scope"] = "permission-scoped-or-bounded"
        entry["note"] = "Backup API may be caller-filtered or bounded; " + ", ".join(observed_unknowns)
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
                       else "partial" if full or partial else "not-collected")
    if collector.guests and not all(isinstance(g.get("snapshots"), list)
                                    and g.get("snapshot_status") == "ok"
                                    for g in collector.guests):
        coverage["guest-snapshots"]["status"] = "partial"
        coverage["guest-snapshots"]["note"] = "One or more guest snapshot results are unavailable or invalid"
    if not inventory_reconciled and coverage["guests"]["status"] == "complete":
        # A command-level GET success cannot override inconsistent inventories.
        coverage["guests"]["status"] = "partial"
        coverage["guests"]["semantic_scope"] = "inventory-sources-unreconciled"
        coverage["guests"]["note"] = "PVE API and qm/pct guest ID sets did not reconcile"
    coverage["guest-inventory"] = {
        "status": "complete" if inventory_reconciled else "partial" if inventory_successes else "unavailable",
        "successful": inventory_successes, "attempted": 3,
        "reconciled": inventory_reconciled,
        "source": "cluster/resources, qm list, pct list; all parsed ID sets must match"
    }
    coverage["guest-internal"] = {
        "status": internal_status,
        "successful": full,
        "partially_inspected": partial,
        "attempted": len(running_guests),
        "note": "Fixed LXC and QGA metadata probes are limited; full OS audit never claimed"
    }
    return {"findings": findings, "coverage": coverage}
