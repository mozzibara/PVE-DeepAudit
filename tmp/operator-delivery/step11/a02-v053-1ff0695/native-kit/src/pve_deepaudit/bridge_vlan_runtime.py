"""Minimized Linux bridge VLAN state from a fixed read-only command.

A Linux bridge port's reported VLAN membership is not proof of packet delivery,
guest tap attachment, VLAN propagation, firewall behavior or WAN exposure.
Unrecognized kernel/iproute2 JSON is rejected BEFORE evidence persistence.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .command import BRIDGE_VLAN_CAPTURE_LIMIT

_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}\Z")


def project_bridge_vlans(stdout: str) -> str | None:
    if not isinstance(stdout, str) or len(stdout) > BRIDGE_VLAN_CAPTURE_LIMIT:
        return None
    try:
        parsed = json.loads(stdout)
    except (TypeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, list) or len(parsed) > 512:
        return None
    mapped: dict[str, set[tuple[int, int]]] = {}
    for row in parsed:
        if not isinstance(row, dict):
            return None
        name = row.get("ifname")
        data = row.get("vlans")
        if not isinstance(name, str) or not _NAME.fullmatch(name) or not isinstance(data, list):
            return None
        if len(data) > 256:
            return None
        bucket = mapped.setdefault(name, set())
        for item in data:
            if not isinstance(item, dict):
                return None
            low, high = item.get("vlan"), item.get("vlanEnd", item.get("vlan"))
            if type(low) is not int or type(high) is not int or not 1 <= low <= high <= 4094:
                return None
            bucket.add((low, high))
            if len(bucket) > 256:
                return None
    result = {
        "status": "kernel-observed",
        "interface_count": len(mapped),
        "interfaces": [{"name": name,
                        "vlan_ranges": [[lo, hi] for lo, hi in sorted(mapped[name])]}
                       for name in sorted(mapped)],
        "scope": "bridge-port-VLAN-configuration-observed-not-packet-reachability",
    }
    return json.dumps(result, separators=(",", ":"), ensure_ascii=True)


def runtime_bridge_vlans(records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    rec = records.get("bridge-vlan-runtime")
    out: dict[str, Any] = {
        "status": "unavailable", "interfaces": [], "interface_count": 0,
        "evidence_ids": [rec["id"]] if isinstance(rec, dict) and isinstance(
            rec.get("id"), str) else [],
        "scope": "bridge-port-VLAN-configuration-observed-not-packet-reachability",
    }
    if (not isinstance(rec, dict) or rec.get("status") != "ok" or
            rec.get("truncated") or not isinstance(rec.get("_stdout"), str)):
        return out
    # Revalidate projected data: synthetic legacy evidence is untrusted.
    projected = project_bridge_vlans(rec["_stdout"])
    if projected is not None:
        # If a synthetic fixture provided raw bridge output, permit it here;
        # SafeRunner must have projected it BEFORE persisting real evidence.
        return {**out, **json.loads(projected), "evidence_ids": out["evidence_ids"]}
    try:
        data = json.loads(rec["_stdout"])
    except (ValueError, TypeError):
        return out
    if not isinstance(data, dict) or data.get("status") != "kernel-observed":
        return out
    source = data.get("interfaces")
    if not isinstance(source, list) or len(source) > 512:
        return out
    safe: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in source:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not (
                _NAME.fullmatch(row["name"])):
            return out
        if row["name"] in seen:
            return out
        seen.add(row["name"])
        ranges = row.get("vlan_ranges")
        if not isinstance(ranges, list) or len(ranges) > 256:
            return out
        projected_ranges = []
        for pair in ranges:
            if (not isinstance(pair, list) or len(pair) != 2 or
                    any(type(n) is not int for n in pair) or
                    not 1 <= pair[0] <= pair[1] <= 4094):
                return out
            projected_ranges.append(pair)
        safe.append({"name": row["name"], "vlan_ranges": projected_ranges})
    return {
        **out, "status": "kernel-observed", "interfaces": safe,
        "interface_count": len(safe),
    }
