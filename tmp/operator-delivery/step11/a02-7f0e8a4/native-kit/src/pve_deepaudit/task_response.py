"""Strict bounded PVE archived/active task-list response decoder (read-only).

An invalid later page is a failed page, never a completed valid prefix.
"""
from __future__ import annotations
import json
import re
from typing import Any

_UPID = re.compile(r"UPID:([A-Za-z0-9][A-Za-z0-9_.-]{0,100}):[A-Za-z0-9_.:@!-]{8,230}\Z")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    seen: set[str] = set()
    for key, value in pairs:
        folded = key.casefold()
        if folded in seen:
            raise ValueError("Duplicate/case-ambiguous response key")
        seen.add(folded)
        obj[key] = value
    return obj


def _epoch(value: Any) -> int | None:
    if type(value) is int:
        stamp = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
        stamp = int(value)
    else:
        return None
    return stamp if 1 <= stamp <= 4102444800 else None


def decode_task_page(stdout: str, *, expected_node: str | None = None) -> list[dict[str, Any]] | None:
    """Reject whole response on duplicated keys, NULL fields, corrupt times/node.

    Optional official total metadata is allowed but never treated as proof of
    snapshot completeness under concurrent task insertion or ACL filtering.
    """
    if not isinstance(stdout, str) or len(stdout) > 120_000:
        return None
    try:
        body = json.loads(stdout, object_pairs_hook=_no_duplicate_keys)
    except (TypeError, ValueError):
        return None
    if isinstance(body, dict):
        if not set(body).issubset({"data", "total"}) or "data" not in body:
            return None
        total = body.get("total")
        if "total" in body and (type(total) is not int or total < 0 or total > 10000000):
            return None
        body = body["data"]
    if not isinstance(body, list) or len(body) > 200:
        return None
    seen: set[str] = set()
    for row in body:
        if not isinstance(row, dict) or row.get("type") not in (None, "vzdump"):
            return None
        upid = row.get("upid")
        match = _UPID.fullmatch(upid) if isinstance(upid, str) else None
        if match is None or (expected_node is not None and match.group(1) != expected_node):
            return None
        if upid in seen:
            return None
        seen.add(upid)
        start = _epoch(row.get("starttime"))
        if start is None:
            return None
        if "endtime" in row and row["endtime"] is not None:
            end = _epoch(row["endtime"])
            if end is None or end < start:
                return None
        for key in ("status", "exitstatus"):
            if key in row and (not isinstance(row[key], str)
                               or not row[key].strip() or len(row[key]) > 1024):
                return None
        if row.get("status", "").upper() == "RUNNING" and row.get("endtime") not in (None, 0):
            return None
    return body


def safe_task_total(stdout: str) -> int | None:
    """Optional response total is a caller-visible hint, not an exhaustive count."""
    try:
        body = json.loads(stdout, object_pairs_hook=_no_duplicate_keys)
    except (TypeError, ValueError):
        return None
    if isinstance(body, dict) and type(body.get("total")) is int:
        return body["total"] if 0 <= body["total"] <= 10000000 else None
    return None
