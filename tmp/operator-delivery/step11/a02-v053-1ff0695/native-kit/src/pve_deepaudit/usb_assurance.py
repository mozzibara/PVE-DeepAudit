"""USB-attached disk/RAID safety observations from existing read-only evidence.

Only graph-confirmed md member ancestry triggers the USB/RAID risk finding.
Neither similar model names nor shared bus labels prove common enclosure power.
"""
from __future__ import annotations
from typing import Any

from .metrics import disk_metrics
from .topology import build_topology


def usb_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    disks = disk_metrics(records)
    attached = [x for x in disks if str(x.get("transport", "")).lower() == "usb"]
    if not attached:
        return []
    graph = build_topology(records, disks)
    usb_nodes = {d["device"] for d in attached}
    children: dict[str, set[str]] = {}
    for edge in graph.get("edges", []):
        if edge.get("relationship") in ("lsblk-child", "md-member"):
            children.setdefault(edge["from"], set()).add(edge["to"])
    member_raid: set[str] = set()
    for origin in usb_nodes:
        queue = [(origin, 0)]
        visited = set()
        while queue:
            current, depth = queue.pop(0)
            if current in visited or depth > 12:
                continue
            visited.add(current)
            for dst in children.get(current, set()):
                if dst.startswith("/dev/md") and dst[7:].isdigit():
                    member_raid.add(dst)
                queue.append((dst, depth + 1))
    found = []
    def add(code: str, level: str, detail: str, ids: list[str], target: str) -> None:
        found.append({"rule_id": code, "severity": level,
                      "title": code.replace("_", " ").title(),
                      "detail": detail[:600], "evidence_ids": list(dict.fromkeys(ids)),
                      "target": target, "source": "native:deterministic"})
    for raid in sorted(member_raid):
        add("USB_MD_RAID_TRANSPORT_RISK", "warning",
            f"{raid}: md RAID member is downstream of observed USB disk; a bridge reset may affect redundancy",
            graph.get("evidence_ids", []), raid)
    for disk in attached:
        target = disk["device"]
        refs = [disk.get("evidence_id"), records.get("lsblk", {}).get("id")]
        refs = [x for x in refs if x]
        if disk.get("identity_confidence") in ("collision", "path-only"):
            add("USB_STABLE_IDENTITY_UNVERIFIED", "unknown",
                f"{target}: WWN/serial is missing or collides; cross-replug health history is not reliable",
                refs, target)
        status = disk.get("smart_status")
        if status in ("unknown", "unavailable", "standby"):
            add("USB_DISK_HEALTH_UNVERIFIED", "unknown",
                f"{target}: SMART state is {status}; host must not infer health from the USB bridge",
                refs, target)
    drivers = {n["device"]: n.get("udev_driver") for n in graph.get("nodes", [])
               if n.get("type") == "disk" and n.get("transport") == "usb"}
    if attached and not any(drivers.get(x["device"]) == "uas" for x in attached):
        add("USB_UASP_DRIVER_UNVERIFIED", "unknown",
            "No per-disk UAS driver evidence confirmed; lsusb -t may show a controller without mapping a disk",
            graph.get("evidence_ids", []), "usb")
    return found
