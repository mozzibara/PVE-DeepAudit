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


def _storage_active(value: Any) -> bool | None:
    """Tri-state PVE node-storage activation, without implicit success.

    Only documented 0/1 and normalized boolean representations can establish
    enabled or disabled. Missing/malformed data is indeterminate.
    """
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.lower() in ("0", "1", "true", "false"):
        return value.lower() in ("1", "true")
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
        # Missing or malformed "active" is not positive activation proof.
        # PVE may omit the field under limited/older API projections.
        active = _storage_active(obj.get("active"))
        valid = total is not None and used is not None and total > 0 and used <= total
        status = ("inactive" if active is False
                  else "observed" if active is True and valid else "unknown")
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


def storage_trends(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Offline, conservative three-or-more-sample capacity planning.

    Least-squares slopes are observations, not hard disk failure forecasts.
    Forecasts require >=3 distinct timestamps across >=48h, constant reported
    storage capacity, positive growth and R^2 >= 0.80.
    """
    from datetime import datetime, timezone
    import math
    observations: dict[tuple[str, str], dict[float, dict[str, Any]]] = {}
    for report in reports[:1000]:
        if not isinstance(report, dict):
            continue
        try:
            raw_time = str(report.get("created_at") or "")
            when = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
            if when.tzinfo is None:
                continue
            timestamp = when.astimezone(timezone.utc).timestamp()
        except (ValueError, TypeError, OverflowError):
            continue
        for storage in report.get("metrics", {}).get("storages", [])[:1000]:
            if not isinstance(storage, dict) or storage.get("status") != "observed":
                continue
            name, node = storage.get("storage"), storage.get("node")
            used, total = storage.get("used_bytes"), storage.get("total_bytes")
            if not isinstance(name, str) or not isinstance(node, str):
                continue
            if (type(used) is not int or type(total) is not int or
                    total <= 0 or used < 0 or used > total):
                continue
            key = (node, name)
            observations.setdefault(key, {})[timestamp] = storage
    outcomes = []
    for key, by_time in sorted(observations.items()):
        samples = sorted(by_time.items())
        node, name = key
        entry: dict[str, Any] = {"node": node, "storage": name,
                                 "observations": len(samples),
                                 "status": "insufficient-data",
                                 "growth_bytes_per_day": None,
                                 "days_to_full_estimate": None}
        if len(samples) < 3 or samples[-1][0] - samples[0][0] < 172800:
            outcomes.append(entry)
            continue
        capacities = {item["total_bytes"] for _, item in samples}
        if len(capacities) != 1:
            entry["status"] = "capacity-changed"
            outcomes.append(entry)
            continue
        t_origin = samples[0][0]
        xs = [(time - t_origin) / 86400 for time, _ in samples]
        ys = [item["used_bytes"] for _, item in samples]
        mean_x, mean_y = sum(xs) / len(xs), sum(ys) / len(ys)
        xx = sum((x - mean_x) ** 2 for x in xs)
        yy = sum((y - mean_y) ** 2 for y in ys)
        if xx <= 0:
            outcomes.append(entry)
            continue
        slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / xx
        explained = (slope * slope * xx / yy) if yy else 1.0
        if not math.isfinite(slope) or not math.isfinite(explained):
            outcomes.append(entry)
            continue
        entry["status"] = "observed-trend"
        entry["growth_bytes_per_day"] = round(slope)
        entry["r_squared"] = round(min(1.0, max(0.0, explained)), 4)
        entry["span_days"] = round(xs[-1] - xs[0], 2)
        if slope > 0 and explained >= 0.8:
            free = samples[-1][1]["total_bytes"] - samples[-1][1]["used_bytes"]
            entry["days_to_full_estimate"] = round(free / slope, 2)
        outcomes.append(entry)
    return {
        "status": ("observed" if any(item["status"] == "observed-trend" for item in outcomes)
                   else "insufficient-data" if outcomes else "no-valid-storage-history"),
        "storages": outcomes,
        "warning": "A statistical extrapolation is not proof of future capacity or backup health. Interpret R² and capacity changes.",
    }
