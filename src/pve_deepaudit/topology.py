"""Read-only block-device, md RAID and USB transport graph for NAS diagnosis."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any


def _json(rec: dict[str, Any] | None) -> Any:
    if not rec or rec.get("status") != "ok" or rec.get("truncated"):
        return None
    try:
        return json.loads(rec.get("_stdout", ""))
    except (ValueError, TypeError):
        return None


def build_topology(records: dict[str, dict[str, Any]],
                   disk_metrics: list[dict[str, Any]]) -> dict[str, Any]:
    lsblk = records.get("lsblk")
    raw = _json(lsblk)
    if not isinstance(raw, dict) or not isinstance(raw.get("blockdevices"), list):
        return {
            "status": "unavailable", "nodes": [], "edges": [],
            "arrays": [], "missing": ["lsblk parsed block-device tree"],
            "evidence_ids": [lsblk["id"]] if lsblk else [],
        }
    nodes: dict[str, dict[str, Any]] = {}
    links: set[tuple[str, str, str]] = set()
    evidence = [lsblk["id"]]
    problems = []
    metrics = {str(d.get("device", "")): d for d in disk_metrics}
    def walk(device: dict[str, Any], parent: str | None = None, depth: int = 0) -> None:
        if depth > 20 or len(nodes) > 1000:
            problems.append("block device graph exceeds safe depth/count limit")
            return
        name = device.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name):
            return
        full = "/dev/" + name
        node = nodes.setdefault(full, {
            "device": full, "type": str(device.get("type") or "unknown")[:40],
            "mountpoint": str(device.get("mountpoint") or "")[:240],
            "size_bytes": device.get("size") if type(device.get("size")) is int else None,
        })
        if node["type"] == "disk":
            stat = metrics.get(full, {})
            node["model"] = str(stat.get("model", device.get("model") or ""))[:120]
            node["identity"] = stat.get("identity", "device:" + name)
            node["identity_confidence"] = stat.get("identity_confidence", "path-only")
            node["smart_status"] = stat.get("smart_status", "unknown")
            node["transport"] = str(device.get("tran") or "unknown")
            udev = records.get("udev-" + name)
            if udev:
                evidence.append(udev["id"])
                if udev.get("status") == "ok" and not udev.get("truncated"):
                    properties = dict(line.split("=", 1) for line in udev.get("_stdout", "").splitlines()
                                      if "=" in line and not line.startswith("#"))
                    path = properties.get("ID_PATH")
                    if path:
                        node["physical_path_hash"] = hashlib.sha256(path.encode()).hexdigest()[:16]
                    node["udev_bus"] = str(properties.get("ID_BUS") or "")[:24]
                    node["udev_driver"] = str(properties.get("ID_USB_DRIVER") or
                                              properties.get("ID_USB_INTERFACES") or "")[:40]
                else:
                    problems.append(f"{name}: udev properties unavailable")
        if parent:
            links.add((parent, full, "lsblk-child"))
        for child in device.get("children", []) or []:
            if isinstance(child, dict):
                walk(child, full, depth + 1)
    for disk in raw["blockdevices"]:
        if isinstance(disk, dict):
            walk(disk)
    arrays = []
    mdstat = records.get("mdstat")
    if mdstat and mdstat.get("status") == "ok":
        evidence.append(mdstat["id"])
        for line in mdstat.get("_stdout", "").splitlines():
            match = re.match(r"^(md[0-9]+)\s*:\s*(active|inactive)\s+(\w+)\s+(.*)$", line)
            if not match:
                continue
            array, state, level, remainder = match.groups()
            members = sorted(set(re.findall(
                r"\b((?:sd[a-z]+\d*|nvme[0-9]+n[0-9]+p[0-9]+))\[[0-9]+\]", remainder)))
            full = "/dev/" + array
            nodes.setdefault(full, {"device": full, "type": level,
                                    "mountpoint": "", "size_bytes": None})
            for member in members:
                links.add(("/dev/" + member, full, "md-member"))
            arrays.append({"device": full, "state": state, "level": level,
                           "members": members})
    if len(links) > 3000:
        problems.append("block device graph has too many relationships")
        links = set(sorted(links)[:3000])
    if not mdstat or mdstat.get("status") != "ok":
        problems.append("mdstat missing; software RAID membership may be incomplete")
    if len(nodes) > 1000:
        nodes = dict(list(sorted(nodes.items()))[:1000])
    return {
        "status": "partial" if problems else "observed",
        "scope": "lsblk parent-child tree, optional udev transport and mdstat relationships; not exhaustive physical topology",
        "nodes": list(sorted(nodes.values(), key=lambda d: d["device"])),
        "edges": [{"from": src, "to": dst, "relationship": relation}
                  for src, dst, relation in sorted(links)],
        "arrays": arrays,
        "missing": sorted(set(problems)),
        "evidence_ids": list(dict.fromkeys(evidence)),
    }


def topology_checks(graph: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    disks = [n for n in graph.get("nodes", []) if n.get("type") == "disk"]
    collision = [n for n in disks if n.get("identity_confidence") == "collision"]
    if collision:
        findings.append({
            "rule_id": "DISK_IDENTITY_COLLISION", "severity": "warning",
            "title": "Disk WWN/serial identity collision",
            "detail": f"{len(collision)} disks share a synthetic hardware ID; historical comparison falls back to path-only and is disabled",
            "target": "storage-topology",
            "evidence_ids": graph.get("evidence_ids", []),
            "source": "native:deterministic",
        })
    for array in graph.get("arrays", []):
        if array.get("state") == "inactive":
            findings.append({
                "rule_id": "MD_RAID_INACTIVE", "severity": "critical",
                "title": "md RAID listed as inactive",
                "detail": f"{array.get('device')}: observed inactive array",
                "target": array.get("device"),
                "evidence_ids": graph.get("evidence_ids", []),
                "source": "native:deterministic",
            })
    return findings
