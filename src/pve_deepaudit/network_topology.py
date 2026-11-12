"""PVE native read-only network adjacency from existing projected GET evidence.

Modeled after cv4pve-report's node/guest network links, but intentionally
excludes IP/MAC/gateway, packet probes, configuration changes, and SDN claims.
"""
from __future__ import annotations

import json
import re
from typing import Any

_IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}\Z")
_VLAN = re.compile(r"[0-9]{1,4}\Z")


def _record_json(record: dict[str, Any] | None) -> Any:
    if not record or record.get("status") != "ok" or record.get("truncated"):
        return None
    try:
        value = json.loads(record.get("_stdout", ""))
    except (ValueError, TypeError):
        return None
    if isinstance(value, dict) and set(value) == {"data"}:
        value = value["data"]
    return value


def _name(value: Any) -> str | None:
    return value if isinstance(value, str) and _IFACE.fullmatch(value) else None


def _int_vlan(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    text = str(value)
    if _VLAN.fullmatch(text) and 1 <= int(text) <= 4094:
        return int(text)
    return None


def _members(value: Any) -> list[str]:
    if not isinstance(value, str):
        return []
    return sorted({x for x in re.split(r"[\s,]+", value)
                   if _name(x) is not None})[:128]


def _field(raw: str, name: str) -> str | None:
    for part in raw.split(","):
        key, sep, value = part.partition("=")
        if sep and key.strip() == name:
            return value.strip()
    return None


def build_network_topology(records: dict[str, dict[str, Any]],
                           guests: list[dict[str, Any]]) -> dict[str, Any]:
    """Project topology only from observed GET and already minimized guest config."""
    source = records.get("node-network")
    raw = _record_json(source)
    evidence = [source["id"]] if source and source.get("id") else []
    if not isinstance(raw, list):
        return {"status": "unavailable", "interfaces": [], "guest_links": [],
                "edges": [], "evidence_ids": evidence,
                "missing": ["node-network not observed"],
                "scope": "PVE local network GET and guest config only"}
    if len(raw) > 512 or len(guests) > 1000:
        return {"status": "partial", "interfaces": [], "guest_links": [],
                "edges": [], "evidence_ids": evidence,
                "missing": ["input exceeds bounded inventory"],
                "scope": "PVE local network GET and guest config only"}
    interfaces: dict[str, dict[str, Any]] = {}
    edges: set[tuple[str, str, str]] = set()
    missing: list[str] = []
    for item in raw:
        if not isinstance(item, dict):
            missing.append("invalid PVE interface item")
            continue
        iface = _name(item.get("iface"))
        if not iface:
            missing.append("invalid PVE interface name")
            continue
        if iface in interfaces:
            missing.append("duplicate PVE interface")
            continue
        kind = str(item.get("type") or "unknown").lower()
        if kind not in {"bridge", "bond", "eth", "vlan", "ovsbridge",
                        "ovsbond", "ovsport", "unknown"}:
            kind = "other"
        aware = item.get("bridge_vlan_aware")
        vlan_aware = aware in (1, "1", True) if aware is not None else None
        interfaces[iface] = {
            "name": iface, "type": kind,
            "vlan_aware": vlan_aware,
            "vlan_tag": _int_vlan(item.get("vlan-id")),
            "active": item.get("active") in (1, "1", True)
                      if item.get("active") is not None else None,
        }
        for key in ("bridge_ports", "bond_slaves", "ovs_ports", "ovs_bonds"):
            relation = ("bridge-member" if key == "bridge_ports"
                        else "bond-member" if key == "bond_slaves"
                        else "ovs-member")
            for member in _members(item.get(key)):
                if member != iface:
                    edges.add((member, iface, relation))
        parent = _name(item.get("vlan-raw-device"))
        if parent and parent != iface:
            edges.add((parent, iface, "vlan-parent"))

    guest_links: list[dict[str, Any]] = []
    for guest in guests:
        if not isinstance(guest, dict):
            missing.append("invalid guest entry")
            continue
        vmid = str(guest.get("vmid") or "")
        kind = guest.get("type")
        if kind not in ("qemu", "lxc") or not re.fullmatch(r"[1-9][0-9]{1,9}", vmid):
            continue
        config = guest.get("config")
        if not isinstance(config, dict):
            missing.append(f"{kind}/{vmid} config not observed")
            continue
        if isinstance(guest.get("config_evidence"), str):
            evidence.append(guest["config_evidence"])
        for key, raw_net in sorted(config.items()):
            if not re.fullmatch(r"net[0-9]{1,3}", key):
                continue
            if not isinstance(raw_net, str):
                missing.append(f"{kind}/{vmid}/{key} invalid network config")
                continue
            bridge = _name(_field(raw_net, "bridge"))
            tag_txt = _field(raw_net, "tag")
            tag = _int_vlan(tag_txt) if tag_txt is not None else None
            if tag_txt is not None and tag is None:
                missing.append(f"{kind}/{vmid}/{key} VLAN tag unparseable")
            if not bridge:
                missing.append(f"{kind}/{vmid}/{key} bridge unconfirmed")
            guest_id = f"{kind}/{vmid}/{key}"
            guest_links.append({
                "guest": f"{kind}/{vmid}", "nic": key,
                "bridge": bridge, "vlan_tag": tag,
                "firewall_enabled": _field(raw_net, "firewall") == "1"
                                    if _field(raw_net, "firewall") in ("0", "1") else None,
                "bridge_observed": bridge in interfaces if bridge else None,
            })
            if bridge:
                edges.add((bridge, guest_id, "guest-nic"))
                if bridge not in interfaces:
                    missing.append(f"{guest_id} bridge not in node-network response")
    if len(edges) > 3000:
        missing.append("topology exceeds safe relationship limit")
        edges = set(sorted(edges)[:3000])
    for src, dst, relation in edges:
        if relation != "guest-nic" and src not in interfaces:
            missing.append(f"unresolved interface edge source {src}")
    return {
        "status": "partial" if missing else "observed",
        "scope": "single PVE node, PVE node-network and projected guest config; no IP/MAC or SDN proof",
        "interfaces": [interfaces[k] for k in sorted(interfaces)],
        "guest_links": guest_links,
        "edges": [{"from": s, "to": d, "relationship": k}
                  for s, d, k in sorted(edges)],
        "evidence_ids": list(dict.fromkeys(evidence)),
        "missing": sorted(set(missing))[:100],
    }


def network_topology_checks(network: dict[str, Any]) -> list[dict[str, Any]]:
    """Unknown, never critical, when PVE's effective forwarding is not probed."""
    if network.get("status") == "observed":
        return []
    return [{
        "rule_id": "NETWORK_TOPOLOGY_INCOMPLETE", "severity": "unknown",
        "title": "PVE node/guest network topology only partially observed",
        "detail": (", ".join(network.get("missing", [])[:5]) or
                   "Network topology missing; VLAN forwarding not verified")[:1000],
        "target": "network-topology",
        "evidence_ids": network.get("evidence_ids", []),
        "source": "native:deterministic",
    }]
