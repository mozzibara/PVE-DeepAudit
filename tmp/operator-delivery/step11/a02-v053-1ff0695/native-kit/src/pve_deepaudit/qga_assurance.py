"""Strict, pre-persistence QEMU Guest Agent GET metadata projection.

Read-only GET permission is not permission to retain OS usernames, mountpoints,
IP/MAC addresses, domain names, filesystem labels, disk serials or versions.
"""
from __future__ import annotations

import json
from typing import Any

_AREAS = {"os", "filesystems", "interfaces"}


def project_qga_get(area: str, stdout: str) -> str | None:
    if area not in _AREAS or not isinstance(stdout, str) or len(stdout) > 120_000:
        return None
    try:
        data: Any = json.loads(stdout)
    except (TypeError, ValueError):
        return None
    if isinstance(data, dict) and set(data) == {"data"}:
        data = data["data"]
    if isinstance(data, dict) and set(data) == {"result"}:
        data = data["result"]
    if area == "os":
        if not isinstance(data, dict):
            return None
        return json.dumps({"status": "metadata-observed", "area": area,
                           "fields_observed": min(len(data), 64),
                           "scope": "QGA GET metadata projected; no OS identity retained"},
                          separators=(",", ":"))
    if not isinstance(data, list) or len(data) > 1024:
        return None
    if any(not isinstance(x, dict) for x in data):
        return None
    return json.dumps({"status": "metadata-observed", "area": area,
                       "items_observed": len(data),
                       "scope": "QGA GET count only; no filesystem/network identifiers retained"},
                      separators=(",", ":"))
