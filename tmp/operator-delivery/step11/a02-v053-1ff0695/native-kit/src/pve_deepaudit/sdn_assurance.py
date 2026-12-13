"""Hashed, permission-scoped PVE SDN VNet-to-zone configuration evidence.

PVE API access failure is UNKNOWN. Configuration is never evidence of VLAN
packet forwarding, guest reachability, NAT, or firewall enforcement.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")


def _hash_name(value: Any) -> str | None:
    return (hashlib.sha256(value.encode("utf-8")).hexdigest()
            if isinstance(value, str) and _NAME.fullmatch(value) else None)


def project_sdn_response(name: str, stdout: str) -> str | None:
    if name not in ("sdn-zones", "sdn-vnets") or len(stdout) > 120000:
        return None
    try:
        raw = json.loads(stdout)
        if isinstance(raw, dict) and set(raw) == {"data"}:
            raw = raw["data"]
    except (ValueError, TypeError):
        return None
    if not isinstance(raw, list) or len(raw) > 512:
        return None
    projected = []
    keys = set()
    for row in raw:
        if not isinstance(row, dict):
            return None
        if name == "sdn-zones":
            zone = _hash_name(row.get("zone"))
            if zone is None or zone in keys:
                return None
            keys.add(zone)
            projected.append({"zone_hash": zone})
        else:
            vnet = _hash_name(row.get("vnet"))
            zone = _hash_name(row.get("zone"))
            if vnet is None or zone is None or vnet in keys:
                return None
            keys.add(vnet)
            projected.append({"vnet_hash": vnet, "zone_hash": zone})
    return json.dumps({"status": "caller-visible-config", "items": projected,
                       "scope": "PVE caller-filtered SDN configuration-only"},
                      separators=(",", ":"))


def sdn_relationships(records: dict[str, dict[str, Any]],
                      bridges: list[str]) -> dict[str, Any]:
    def read(key: str) -> tuple[list[dict[str, Any]] | None, list[str]]:
        record = records.get(key)
        refs = [record["id"]] if isinstance(record, dict) and isinstance(record.get("id"), str) else []
        if not isinstance(record, dict) or record.get("status") != "ok" or record.get("truncated"):
            return None, refs
        try:
            data = json.loads(record["_stdout"])
        except (TypeError, ValueError, KeyError):
            return None, refs
        if not isinstance(data, dict) or data.get("status") != "caller-visible-config" or not isinstance(data.get("items"), list):
            return None, refs
        items = data["items"]
        if len(items) > 512 or any(not isinstance(x, dict) for x in items):
            return None, refs
        return items, refs

    vnets, vr = read("sdn-vnets")
    zones, zr = read("sdn-zones")
    result = {"status": "unknown", "observed_vnets": None, "observed_zones": None,
              "orphaned_vnet_hashes": [], "guest_vnet_links": [],
              "global_sdn_coverage_proven": False,
              "reachability_proven": False, "evidence_ids": vr + zr}
    if vnets is None or zones is None:
        return result
    zone_set = {x.get("zone_hash") for x in zones}
    if any(not isinstance(z, str) or not re.fullmatch(r"[0-9a-f]{64}", z) for z in zone_set):
        return result
    vnet_set: dict[str, str] = {}
    for entry in vnets:
        vnet, zone = entry.get("vnet_hash"), entry.get("zone_hash")
        if any(not isinstance(x, str) or not re.fullmatch(r"[0-9a-f]{64}", x) for x in (vnet, zone)) or vnet in vnet_set:
            return result
        vnet_set[vnet] = zone
    matched = sorted({
        _hash_name(b) for b in bridges if _hash_name(b) in vnet_set
    })
    result.update(status="observed-partial", observed_vnets=len(vnets),
                  observed_zones=len(zones),
                  orphaned_vnet_hashes=sorted([v[:16] for v, z in vnet_set.items()
                                               if z not in zone_set]),
                  guest_vnet_links=[h[:16] for h in matched])
    return result
