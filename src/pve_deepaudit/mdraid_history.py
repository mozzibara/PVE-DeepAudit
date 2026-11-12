"""Two-point, offline md RAID sync-progress comparison.

The /dev/mdN name can be reused for another array after reboot. Even matching
node/level/member counts cannot establish stable physical member identity.
Never interpret no observed change as an array stall or device failure.
"""
from __future__ import annotations

from datetime import datetime, timezone
import math
import re
from typing import Any


_OPERATIONS = {"recovery", "resync", "reshape", "check", "repair"}
_DEVICE = re.compile(r"/dev/md[0-9]{1,6}\Z")


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 48:
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if t.tzinfo is None:
            return None
        return t.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _arrays(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    metrics = report.get("metrics")
    if not isinstance(metrics, dict):
        return {}
    meta = metrics.get("mdraid")
    if not isinstance(meta, dict) or meta.get("status") != "observed":
        return {}
    entries = meta.get("arrays")
    if not isinstance(entries, list) or len(entries) > 64:
        return {}
    result: dict[str, dict[str, Any]] = {}
    duplicates: set[str] = set()
    for row in entries:
        if not isinstance(row, dict):
            continue
        dev = row.get("device")
        if not isinstance(dev, str) or not _DEVICE.fullmatch(dev):
            continue
        if dev in result:
            duplicates.add(dev)
        result[dev] = row
    return {k: v for k, v in result.items() if k not in duplicates}


def _percent(x: Any) -> float | None:
    if type(x) not in (int, float) or not math.isfinite(x):
        return None
    return float(x) if 0 <= x <= 100 else None


def compare_mdraid_progress(previous: dict[str, Any],
                            current: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "unavailable", "observations": [],
        "confidence": "two-point-unverified-array-identity",
        "note": ("PVE node+md name is not immutable array identity; two points "
                 "cannot prove continuous progress, physical members, completion "
                 "or a stalled/healthy RAID. No recovery action is performed."),
    }
    older = previous.get("summary", {})
    newer = current.get("summary", {})
    old_node = older.get("node") if isinstance(older, dict) else None
    new_node = newer.get("node") if isinstance(newer, dict) else None
    if not (isinstance(old_node, str) and old_node and len(old_node) <= 100 and
            old_node == new_node):
        result["reason"] = "same-node-not-established"
        return result
    t0, t1 = _timestamp(previous.get("created_at")), _timestamp(current.get("created_at"))
    if t0 is None or t1 is None:
        result["reason"] = "timestamp-untrusted"
        return result
    seconds = (t1 - t0).total_seconds()
    if not 60 <= seconds <= 86400:
        result["reason"] = "interval-outside-60s-to-24h"
        return result
    before, after = _arrays(previous), _arrays(current)
    if not before or not after:
        result["reason"] = "mdstat-not-observed-on-both-reports"
        return result
    for dev in sorted(set(before) & set(after)):
        old, now = before[dev], after[dev]
        if old.get("state") != "active" or now.get("state") != "active":
            continue
        action = old.get("action")
        if action not in _OPERATIONS or action != now.get("action"):
            continue
        if old.get("action_state") != "active" or now.get("action_state") != "active":
            continue
        if not (old.get("level") == now.get("level") and
                old.get("level") in ("raid1", "raid4", "raid5", "raid6", "raid10")):
            continue
        required = old.get("required")
        if (type(required) is not int or required < 1 or required > 1024 or
                required != now.get("required")):
            continue
        p0, p1 = _percent(old.get("progress_percent")), _percent(now.get("progress_percent"))
        if p0 is None or p1 is None:
            continue
        delta = round(p1 - p0, 3)
        result["observations"].append({
            "array": dev, "action": action, "level": old["level"],
            "required_members": required,
            "previous_percent": p0, "current_percent": p1,
            "change_percentage_points": delta, "seconds_between": seconds,
            "interpretation": ("progress-observed" if delta > 0 else
                               "no-change-observed-not-stall" if delta == 0 else
                               "counter-decreased-restart-or-identity-unknown"),
            "identity_verified": False,
        })
    if result["observations"]:
        result["status"] = "two-point-observation"
    else:
        result["reason"] = "no-comparable-active-md-operation"
    return result
