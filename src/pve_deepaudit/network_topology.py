"""PVE native read-only network adjacency from existing projected GET evidence.

Modeled after cv4pve-report's node/guest network links, but intentionally
excludes IP/MAC/gateway, packet probes, configuration changes, and SDN claims.
"""
from __future__ import annotations

import json
import re
from typing import Any
from .bridge_vlan_runtime import runtime_bridge_vlans
from .sdn_assurance import sdn_relationships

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


def _flag(value: Any) -> bool | None:
    """PVE 0/1 are explicit; unexpected settings must not become False."""
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    if type(value) is str and value in ("0", "1"):
        return value == "1"
    return None


def _vlan_ranges(value: Any) -> tuple[list[list[int]] | None, bool]:
    """Bounded, data-only projection of bridge_vids (not effective VLAN proof)."""
    if value is None:
        return None, False
    if not isinstance(value, str) or len(value) > 1024:
        return None, True
    words = re.split(r"[\s,;]+", value.strip())
    if not words or len(words) > 64 or any(not w for w in words):
        return None, True
    result: list[list[int]] = []
    for word in words:
        match = re.fullmatch(r"([0-9]{1,4})(?:-([0-9]{1,4}))?", word)
        if not match:
            return None, True
        low = int(match[1])
        high = int(match[2]) if match[2] else low
        if not (1 <= low <= high <= 4094):
            return None, True
        result.append([low, high])
    return sorted(result), False



def _trunks(value: Any) -> tuple[list[int] | None, bool]:
    if value is None:
        return None, False
    if not isinstance(value, str) or len(value) > 1024:
        return None, True
    items = re.split(r"[;\s]+", value.strip())
    if not items or len(items) > 128 or any(not x for x in items):
        return None, True
    result: set[int] = set()
    for item in items:
        vlan = _int_vlan(item)
        if vlan is None:
            return None, True
        result.add(vlan)
    return sorted(result), False

def _uplink_candidates(bridge: str, interfaces: dict[str, dict[str, Any]],
                       edges: set[tuple[str, str, str]]) -> tuple[list[str], bool]:
    """Trace only static membership toward physical NICs; no packet reachability."""
    dependencies: dict[str, set[str]] = {}
    for source, target, relation in edges:
        if relation in {"bridge-member", "bond-member", "ovs-member", "vlan-parent"}:
            if source in interfaces and target in interfaces:
                dependencies.setdefault(target, set()).add(source)
    stack = [(bridge, frozenset())]
    candidates: set[str] = set()
    cycle = False
    examined = 0
    while stack and examined < 1024:
        current, ancestors = stack.pop()
        examined += 1
        if current in ancestors:
            cycle = True
            continue
        if interfaces.get(current, {}).get("type") == "eth":
            candidates.add(current)
            continue
        for member in sorted(dependencies.get(current, set())):
            stack.append((member, ancestors | {current}))
    if stack:
        cycle = True  # traversal bound reached: cannot claim a complete graph
    return sorted(candidates)[:64], cycle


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
        # The bounded input was rejected before any trustworthy topology
        # relationship could be built; there is no partial observation.
        return {"status": "unavailable", "interfaces": [], "guest_links": [],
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
        vlan_aware = _flag(item.get("bridge_vlan_aware"))
        declared_vids, bad_vids = _vlan_ranges(item.get("bridge_vids"))
        if bad_vids:
            missing.append(f"{iface} bridge VLAN declaration unparseable")
        interfaces[iface] = {
            "name": iface, "type": kind,
            "vlan_aware": vlan_aware,
            "vlan_tag": _int_vlan(item.get("vlan-id")),
            "declared_vlan_ranges": declared_vids,
            "active": _flag(item.get("active")),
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

    kernel = runtime_bridge_vlans(records)
    kernel_ranges = {
        item["name"]: item["vlan_ranges"] for item in kernel["interfaces"]
    } if kernel["status"] == "kernel-observed" else {}
    if kernel["evidence_ids"]:
        evidence.extend(kernel["evidence_ids"])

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
            trunks, invalid_trunks = _trunks(_field(raw_net, "trunks"))
            if invalid_trunks:
                missing.append(f"{guest_id} trunk VLAN declaration malformed")
            declared = None
            missing_trunk_vlans: list[int] | None = None
            if bridge in interfaces and tag is not None:
                node_interface = interfaces[bridge]
                ranges = node_interface.get("declared_vlan_ranges")
                if node_interface["vlan_aware"] is True and ranges is not None:
                    declared = any(low <= tag <= high for low, high in ranges)
                    if not declared:
                        missing.append(f"{kind}/{vmid}/{key} VLAN not in bridge declaration; forwarding unverified")
            if bridge in interfaces and trunks is not None:
                bridge_ranges = interfaces[bridge].get("declared_vlan_ranges")
                if bridge_ranges is not None:
                    missing_trunk_vlans = [v for v in trunks if not any(
                        lo <= v <= hi for lo, hi in bridge_ranges)]
                    if missing_trunk_vlans:
                        missing.append(f"{guest_id} trunk VLAN not in bridge declaration; forwarding unverified")
            runtime_member = None
            if tag is not None and bridge in kernel_ranges:
                runtime_member = any(lo <= tag <= hi
                                     for lo, hi in kernel_ranges[bridge])
            interface_port = ("tap" if kind == "qemu" else "veth") + vmid + "i" + key[3:]
            tap_ranges = kernel_ranges.get(interface_port)
            tap_membership = (
                any(lo <= tag <= hi for lo, hi in tap_ranges)
                if tag is not None and tap_ranges is not None else None)
            guest_links.append({
                "guest": f"{kind}/{vmid}", "nic": key,
                "vlan_trunks": trunks,
                "trunks_missing_in_declared_bridge": missing_trunk_vlans,
                "vlan_in_kernel_guest_port_membership": tap_membership,
                "guest_port_kernel_observed": tap_ranges is not None,
                "bridge": bridge, "vlan_tag": tag,
                "vlan_declared_on_bridge": declared,
                "vlan_in_kernel_bridge_self_membership": runtime_member,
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
    for link in guest_links:
        bridge = link.get("bridge")
        if bridge in interfaces:
            candidates, cycle = _uplink_candidates(bridge, interfaces, edges)
            link["physical_uplink_candidates"] = candidates
            link["uplink_scope"] = "configured-links-only-not-connectivity"
            if cycle:
                missing.append(f"{link['guest']}/{link['nic']} upstream dependency cycle or traversal cap")
        else:
            link["physical_uplink_candidates"] = []
            link["uplink_scope"] = "unavailable"
    for src, dst, relation in edges:
        if relation != "guest-nic" and src not in interfaces:
            missing.append(f"unresolved interface edge source {src}")
    return {
        "status": "partial" if missing else "observed",
        "scope": "single PVE node, PVE node-network and projected guest config; no IP/MAC or SDN proof",
        "interfaces": [interfaces[k] for k in sorted(interfaces)],
        "guest_links": guest_links,
        "sdn": sdn_relationships(records, [
            x.get("bridge") for x in guest_links if isinstance(x.get("bridge"), str)]),
        "runtime_vlan": {
            "status": kernel["status"],
            "interface_count": kernel["interface_count"],
            "evidence_ids": kernel["evidence_ids"],
            "scope": "observed-bridge-port-membership-only-not-guest-packet-path",
        },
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
