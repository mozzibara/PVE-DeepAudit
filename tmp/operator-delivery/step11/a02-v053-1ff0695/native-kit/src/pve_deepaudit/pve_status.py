"""Read-only PVE cluster status and known guest lock observations.

Proxmox exporter uses GET /cluster/status and lock labels as observables.
A standalone node with no cluster row is not automatically a quorum error.
"""
from __future__ import annotations

import json
from typing import Any


KNOWN_LOCKS = frozenset({
    "backup", "clone", "create", "migrate", "rollback",
    "snapshot", "snapshot-delete", "suspended", "suspending",
})


def _json(record: dict[str, Any] | None) -> Any:
    if not isinstance(record, dict) or record.get("status") != "ok" or record.get("truncated"):
        return None
    try:
        obj = json.loads(record.get("_stdout", ""))
    except (TypeError, ValueError):
        return None
    return obj["data"] if isinstance(obj, dict) and set(obj) == {"data"} else obj


def cluster_status(records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    rec = records.get("cluster-status")
    data = _json(rec)
    result = {"status": "unknown", "quorate": None, "members": None,
              "evidence_id": rec.get("id") if isinstance(rec, dict) else None}
    if not isinstance(data, list):
        return result
    cluster = [x for x in data if isinstance(x, dict) and x.get("type") == "cluster"]
    if not cluster:
        result["status"] = "no-cluster-record"
        return result
    if len(cluster) != 1:
        return result
    state = cluster[0]
    q = state.get("quorate")
    if q not in (0, 1, "0", "1", False, True):
        return result
    result["status"] = "observed"
    result["quorate"] = str(q).lower() in ("1", "true")
    n = state.get("nodes")
    if type(n) is int and 0 < n < 1000:
        result["members"] = n
    return result


def cluster_checks(meta: dict[str, Any]) -> list[dict[str, Any]]:
    if meta.get("status") != "observed" or meta.get("quorate") is not False:
        return []
    return [{
        "rule_id": "PVE_CLUSTER_QUORUM_LOST", "severity": "critical",
        "title": "Proxmox cluster quorum is not present",
        "detail": "The PVE cluster status endpoint explicitly reports quorate=0; some management operations may be blocked",
        "target": "pve-cluster", "source": "native:deterministic",
        "evidence_ids": [meta["evidence_id"]] if meta.get("evidence_id") else [],
    }]


def guest_lock_checks(guests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for guest in guests:
        kind, vmid = guest.get("type"), guest.get("vmid")
        if kind not in ("qemu", "lxc"):
            continue
        config = guest.get("config")
        config_lock = config.get("lock") if isinstance(config, dict) else None
        resource_lock = guest.get("lock")
        lock = config_lock if config_lock else resource_lock
        if not isinstance(lock, str) or lock not in KNOWN_LOCKS:
            continue
        # Operational locks may be temporary. Being locked isn't a failed VM.
        severity = "warning" if lock in ("suspended", "suspending") else "info"
        refs = [x for x in (guest.get("config_evidence"), guest.get("inventory_source")) if x]
        result.append({
            "rule_id": "PVE_GUEST_SUSPENDED_LOCK" if severity == "warning" else "PVE_GUEST_OPERATION_LOCK",
            "severity": severity,
            "title": "Guest is suspended or suspending" if severity == "warning" else "Guest operation lock observed",
            "detail": f"{kind}/{vmid}: lock={lock}; verify whether this state is expected",
            "target": f"{kind}/{vmid}",
            "source": "native:deterministic",
            "evidence_ids": list(dict.fromkeys(refs)),
        })
    return result
