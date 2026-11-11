"""PVE storage capacity evidence; no unverified capacity forecasts.

Adapted as an independent read-only implementation of inventory/capacity
concepts in cv4pve-report. The source is the PVE node storage GET response.
"""
from __future__ import annotations
import json
import re
from typing import Any


def _int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        result = int(value)
        return result if result >= 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def storage_metrics(records: dict[str, dict[str, Any]], node: str = "") -> list[dict[str, Any]]:
    rec = records.get("node-storage")
    if not rec or rec.get("status") != "ok" or rec.get("truncated"):
        return []
    try:
        payload = json.loads(rec.get("_stdout", ""))
    except (TypeError, ValueError):
        return []
    if isinstance(payload, dict) and set(payload) == {"data"}:
        payload = payload["data"]
    if not isinstance(payload, list):
        return []
    entries = []
    for obj in payload[:1000]:
        if not isinstance(obj, dict):
            continue
        storage = obj.get("storage")
        if not isinstance(storage, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", storage):
            continue
        total = _int(obj.get("total"))
        used = _int(obj.get("used"))
        if total is None and used is None:
            # Some compatibility layers use different field names.
            total, used = _int(obj.get("maxdisk")), _int(obj.get("disk"))
        active = str(obj.get("active", "1")).lower() not in ("0", "false")
        valid = total is not None and used is not None and total > 0 and used <= total
        status = ("inactive" if not active
                  else "observed" if valid else "unknown")
        entries.append({
            "node": node[:100], "storage": storage, "type": str(obj.get("type") or "")[:30],
            "status": status, "used_bytes": used, "total_bytes": total,
            "usage_pct": round(100 * used / total, 2) if valid else None,
            "evidence_id": rec["id"],
        })
    return entries


def storage_capacity_checks(metrics: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for item in metrics:
        target = f"pve-storage/{item['node']}/{item['storage']}"
        evidence = [item["evidence_id"]]
        if item["status"] == "inactive":
            rule, severity, title, detail = (
                "PVE_STORAGE_INACTIVE", "warning", "PVE storage reported inactive",
                "Storage is unavailable or disabled; inspect storage configuration before assuming failure")
        elif item["status"] != "observed":
            rule, severity, title, detail = (
                "PVE_STORAGE_CAPACITY_UNKNOWN", "unknown",
                "PVE storage capacity not verified",
                "Missing/inconsistent total or used capacity; cannot infer free space")
        elif item["usage_pct"] >= 95:
            rule, severity, title, detail = (
                "PVE_STORAGE_CAPACITY_CRITICAL", "critical",
                "PVE storage near full", f"Observed usage {item['usage_pct']:.2f}% (>=95%)")
        elif item["usage_pct"] >= 85:
            rule, severity, title, detail = (
                "PVE_STORAGE_CAPACITY_HIGH", "warning",
                "PVE storage capacity pressure",
                f"Observed usage {item['usage_pct']:.2f}% (>=85%)")
        else:
            continue
        results.append({
            "rule_id": rule, "severity": severity, "title": title,
            "detail": detail, "target": target,
            "evidence_ids": evidence, "source": "native:deterministic",
        })
    return results
