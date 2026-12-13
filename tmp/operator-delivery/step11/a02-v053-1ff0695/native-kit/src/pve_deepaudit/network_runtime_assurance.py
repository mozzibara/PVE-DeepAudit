"""F05: cross-probe VLAN, SDN and firewall observations without packet claims.

Only read-only kernel bridge VLAN membership and PVE configuration are
correlated. An absent guest port for a stopped guest is not a live failure.
nft structural counts do not establish effective per-packet enforcement.
"""
from __future__ import annotations

import json
from typing import Any


def _json(rec: Any) -> Any:
    if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("truncated"):
        return None
    try:
        obj = json.loads(rec.get("_stdout", ""))
    except (ValueError, TypeError):
        return None
    return obj["data"] if isinstance(obj, dict) and set(obj) == {"data"} else obj


def _flag(obj: Any) -> bool | None:
    if not isinstance(obj, dict):
        return None
    val = obj.get("enable")
    if type(val) is bool:
        return val
    if type(val) is int and val in (0, 1):
        return bool(val)
    if isinstance(val, str) and val in ("0", "1"):
        return val == "1"
    return None


def network_runtime_assurance(network: dict[str, Any],
                              records: dict[str, dict[str, Any]],
                              guests: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    links = network.get("guest_links", []) if isinstance(network, dict) else []
    if not isinstance(links, list) or len(links) > 1024:
        links = []
    live = {f"{g.get('type')}/{g.get('vmid')}" for g in guests if
            isinstance(g, dict) and g.get("status") == "running"}
    global_firewall = _flag(_json(records.get("firewall")))
    node_firewall = _flag(_json(records.get("node-firewall")))
    nft = _json(records.get("nft-ruleset"))
    nft_tables = (nft.get("proxmox_tables") if isinstance(nft, dict)
                  and type(nft.get("proxmox_tables")) is int else None)
    kernel_observed = network.get("runtime_vlan", {}).get("status") == "kernel-observed"
    conflicts: list[str] = []
    firewall_mismatch: list[str] = []
    unknown_ports = 0
    firewall_count = 0
    for link in links:
        if not isinstance(link, dict):
            continue
        target = str(link.get("guest", "")) + "/" + str(link.get("nic", ""))
        if len(target) > 120:
            continue
        if link.get("firewall_enabled") is True:
            firewall_count += 1
            if global_firewall is False or node_firewall is False:
                firewall_mismatch.append(target)
        if link.get("vlan_tag") is None or link.get("guest") not in live:
            continue
        if kernel_observed and link.get("guest_port_kernel_observed") is True:
            if link.get("vlan_in_kernel_guest_port_membership") is False:
                conflicts.append(target)
        else:
            unknown_ports += 1
    refs = list(dict.fromkeys(
        network.get("evidence_ids", []) + [
            rec["id"] for k in ("firewall", "node-firewall", "nft-ruleset")
            if isinstance((rec := records.get(k)), dict) and isinstance(rec.get("id"), str)
        ]))
    # Three independent proof levels: declared PVE config, kernel bridge
    # membership, and observed firewall rule *structure*. None validates a
    # packet path or applies PVE firewall simulation rules.
    sdn = network.get("sdn") if isinstance(network, dict) else None
    sdn = sdn if isinstance(sdn, dict) else {}
    missing_zone_refs = sdn.get("orphaned_vnet_hashes")
    if not isinstance(missing_zone_refs, list) or len(missing_zone_refs) > 512:
        missing_zone_refs = []
    sdn_zone_unresolved = sum(
        isinstance(h, str) and len(h) == 16 and
        all(c in "0123456789abcdef" for c in h)
        for h in missing_zone_refs)
    # A firewall service or nftables table is only structural evidence.
    nft_service = records.get("nft-firewall-active")
    nft_service_active = (
        True if isinstance(nft_service, dict)
        and nft_service.get("status") == "ok"
        and str(nft_service.get("_stdout") or "").strip() == "active"
        else None)
    declared = bool(links or global_firewall is not None or node_firewall is not None)
    result = {
        "status": "partial" if (kernel_observed or declared or sdn.get("status") == "observed-partial")
                  else "unknown",
        "scope": "caller-visible-PVE-config-plus-Linux-bridge-kernel-metadata",
        "live_guest_port_vlan_mismatch_candidates": len(conflicts),
        "live_guest_vlan_port_not_observed": unknown_ports,
        "guest_nics_requesting_firewall": firewall_count,
        "firewall_declared_disabled_with_guest_requests": len(firewall_mismatch),
        "cluster_firewall_enabled": global_firewall,
        "node_firewall_enabled": node_firewall,
        "nft_proxmox_tables_observed": nft_tables,
        "nft_firewall_service_active_observed": nft_service_active,
        "firewall_backend_classification": (
            "nft-structure-observed" if nft_tables is not None
            else "unknown"),
        "sdn_status": sdn.get("status", "unknown"),
        "sdn_vnets_with_unobserved_zone_count": sdn_zone_unresolved,
        "policy_evidence_layers": {
            "pve_config": "observed-scoped" if declared else "unknown",
            "bridge_port_membership": "observed-scoped" if kernel_observed else "unknown",
            "nft_rule_structure": "observed-scoped" if nft_tables is not None else "unknown",
            "effective_firewall_evaluation": "unknown",
            "actual_packet_path": "unknown",
        },
        "ovs_forwarding_proven": False, "network_reachability_proven": False,
        "firewall_effective_enforcement_proven": False,
        "evidence_ids": refs[:128],
    }
    findings = []
    for code, items, message in (
        ("PVE_GUEST_PORT_VLAN_MEMBERSHIP_MISMATCH", conflicts,
         "running guest VLAN is absent from an observed Linux bridge port; bridge forwarding is not independently verified"),
        ("PVE_GUEST_FIREWALL_SCOPE_DISABLED", firewall_mismatch,
         "guest NIC requests firewall but an explicitly observed PVE cluster/node firewall option is disabled; effective filtering unproven"),
    ):
        if items:
            findings.append({
                "rule_id": code, "severity": "warning",
                "title": code.replace("_", " ").title(),
                "detail": f"{len(items)} visible NIC configuration candidates: {message}",
                "target": "network/pve-policy-assurance",
                "evidence_ids": result["evidence_ids"],
                "source": "native:p0-network-assurance",
            })
    if sdn_zone_unresolved:
        findings.append({
            "rule_id": "PVE_SDN_VNET_ZONE_NOT_IN_VISIBLE_CONFIG",
            "severity": "unknown",
            "title": "Visible SDN VNet points to a zone not in caller-visible zones",
            "detail": (
                f"{sdn_zone_unresolved} VNet-to-zone relationships unresolved;"
                " permissions or incomplete SDN scope can hide a valid zone;"
                " packet forwarding and effective firewall policy remain unknown"
            ),
            "target": "network/pve-sdn-visible-config",
            "evidence_ids": result["evidence_ids"],
            "source": "native:p1-network-proof-layers",
        })
    return result, findings
