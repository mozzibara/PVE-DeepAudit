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
                    node["udev_bus"] = str(properties.get("ID_BUS") or "unknown")[:24]
                    # ID_USB_INTERFACES describes descriptors, not the active driver.
                    node["udev_driver"] = str(properties.get("ID_USB_DRIVER") or "unknown")[:40]
                    node["usb_interfaces"] = str(properties.get("ID_USB_INTERFACES") or "")[:100]
                    node["uasp_status"] = ("observed-uas" if node["udev_driver"] == "uas"
                                            else "unverified")
                    if node["transport"] == "usb" and not path and node["udev_bus"] == "unknown":
                        problems.append(f"{name}: USB udev bus/path metadata unavailable")
                else:
                    problems.append(f"{name}: udev properties unavailable")
            elif node["transport"] == "usb":
                problems.append(f"{name}: USB udev probe not collected")
        if parent:
            links.add((parent, full, "lsblk-child"))
        for child in device.get("children", []) or []:
            if isinstance(child, dict):
                walk(child, full, depth + 1)
    for disk in raw["blockdevices"]:
        if isinstance(disk, dict):
            walk(disk)
    arrays: list[dict[str, Any]] = []
    mdstat = records.get("mdstat")
    if mdstat and mdstat.get("status") == "ok" and not mdstat.get("truncated"):
        evidence.append(mdstat["id"])
        current_array: dict[str, Any] | None = None
        for line in mdstat.get("_stdout", "").splitlines():
            match = re.match(r"^\s*(md[0-9]+)\s*:\s*(active|inactive)\s*(.*)$", line)
            if match:
                if len(arrays) >= 1000:
                    problems.append("mdstat array count exceeds safe limit")
                    break
                array, state, remainder = match.groups()
                pieces = remainder.split(maxsplit=1)
                # Inactive arrays normally omit their RAID level entirely.
                level = pieces[0] if state == "active" and pieces and re.fullmatch(
                    r"(?:raid[0-9]+|linear|multipath|faulty)", pieces[0]) else "unknown"
                member_text = pieces[1] if level != "unknown" and len(pieces) > 1 else remainder
                # mdstat can nest md members (e.g. inactive md0 with md6[5]).
                # Parenthesized suffixes identify faulty/spare members.
                member_pattern = (
                    r"\b((?:sd[a-z]+[0-9]*|nvme[0-9]+n[0-9]+(?:p[0-9]+)?|md[0-9]+))"
                    r"\[[0-9]+\](?:\(([A-Z])\))?"
                )
                detected = re.findall(member_pattern, member_text)
                members = sorted({name for name, _ in detected})
                flags = {name: ("faulty" if flag == "F" else
                                "spare" if flag == "S" else "active")
                         for name, flag in detected}
                full = "/dev/" + array
                nodes.setdefault(full, {
                    "device": full, "type": level if level != "unknown" else "md",
                    "mountpoint": "", "size_bytes": None,
                })
                # A nested member might have been inserted as a placeholder
                # before its own mdstat section was encountered.
                if level != "unknown" and nodes[full].get("type") in ("md", "unknown"):
                    nodes[full]["type"] = level
                for member in members:
                    member_dev = "/dev/" + member
                    if member_dev == full:
                        problems.append(f"{array}: invalid self-referential md member")
                        continue
                    if len(nodes) >= 1000 and member_dev not in nodes:
                        problems.append("mdstat references exceed graph node limit")
                        continue
                    nodes.setdefault(member_dev, {
                        "device": member_dev,
                        "type": "md" if member.startswith("md") else "unknown",
                        "mountpoint": "", "size_bytes": None,
                    })
                    links.add((member_dev, full, "md-member"))
                current_array = {
                    "device": full, "state": state, "level": level,
                    "members": members, "member_flags": flags,
                    "member_health": "unknown",
                }
                arrays.append(current_array)
                continue
            if current_array and not line.strip():
                current_array = None
                continue
            if current_array:
                indicators = re.search(r"\[([U_]+)\]", line)
                if indicators:
                    current_array["member_health"] = (
                        "degraded" if "_" in indicators.group(1) else "all-present"
                    )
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
        for member, flag in array.get("member_flags", {}).items():
            if flag == "faulty":
                findings.append({
                    "rule_id": "MD_RAID_FAULTY_MEMBER", "severity": "critical",
                    "title": "md RAID member explicitly flagged faulty",
                    "detail": f"{array.get('device')}: {member} has (F) fault marker",
                    "target": f"{array.get('device')}/member/{member}",
                    "evidence_ids": graph.get("evidence_ids", []),
                    "source": "native:deterministic",
                })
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
