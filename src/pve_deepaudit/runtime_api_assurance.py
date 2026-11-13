"""Bounded read-only PVE guest runtime and storage consistency evidence.

Raw server JSON is parsed only in process. Every persisted response is a
strictly enumerated projection; unsupported shapes fail closed.
"""
from __future__ import annotations

import json
import re
from typing import Any

_MAX = 120_000
_FIELDS = {
    "status", "qmpstatus", "uptime", "cpu", "cpus", "mem", "maxmem",
    "balloon", "freemem", "maxdisk", "disk", "diskread", "diskwrite",
    "netin", "netout", "swap", "maxswap", "ha", "template",
}
_NUMERIC = _FIELDS - {"status", "qmpstatus", "ha", "template"}
_STATES = {"running", "stopped", "paused", "suspended", "unknown"}
_STORAGE_NUM = {"total", "used", "avail", "active", "enabled", "shared"}
_STORAGE_TEXT = {"type", "content"}
_TYPES = {"dir", "lvm", "lvmthin", "zfspool", "btrfs", "nfs", "cifs",
          "pbs", "rbd", "cephfs", "glusterfs", "iscsi", "iscsidirect",
          "zfs", "snippets"}
_SAFE_KEY = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")


def _data(raw: str) -> Any:
    if not isinstance(raw, str) or len(raw) > _MAX:
        raise ValueError("response exceeds policy limit")
    parsed = json.loads(raw)
    if isinstance(parsed, dict) and set(parsed) == {"data"}:
        parsed = parsed["data"]
    return parsed


def _number(value: Any) -> int | float | None:
    if type(value) in (int, float) and 0 <= value <= 2**64 and value == value:
        return value
    return None


def _field_group(key: str) -> str:
    if re.fullmatch(r"(?:scsi|virtio|sata|ide|mp|unused)\d+|rootfs|efidisk0|tpmstate0", key):
        return "disk-or-mount"
    if re.fullmatch(r"net\d+", key) or key in {"nameserver", "searchdomain"}:
        return "network"
    if key in {"unprivileged", "features", "hookscript", "protection",
               "lxc", "apparmor", "seccomp", "security"}:
        return "security"
    if key in {"cores", "sockets", "cpu", "memory", "balloon", "swap",
               "cpulimit", "cpuunits", "numa"}:
        return "resources"
    return "other-config"


def project_guest_pending(raw: str) -> str | None:
    """Only change categories and counts, never pending values or comments."""
    try:
        data = _data(raw)
        if isinstance(data, dict):
            rows = [{"key": k, **v} for k, v in data.items()
                    if isinstance(v, dict) and k != "digest"]
        elif isinstance(data, list):
            rows = data
        else:
            return None
        if len(rows) > 1024:
            return None
        categories: dict[str, int] = {}
        entries = 0
        for row in rows:
            if not isinstance(row, dict):
                return None
            key = row.get("key")
            if not isinstance(key, str) or not _SAFE_KEY.fullmatch(key):
                return None
            if any(k in row for k in ("pending", "delete")):
                raw_delete = row.get("delete", 0)
                deleted = raw_delete in (1, 2, "1", "2", True)
                changed = deleted or ("pending" in row and row["pending"] != row.get("value"))
            else:
                # Some versions send only changed keys; count but do not
                # infer what is already applied without current comparison.
                changed = False
            if changed:
                group = _field_group(key)
                categories[group] = categories.get(group, 0) + 1
            entries += 1
        return json.dumps({"observed_entries": entries,
                           "pending_changes": sum(categories.values()),
                           "change_categories": categories,
                           "comparison_scope": "API-reported-pending-fields-only"},
                          separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_guest_current(raw: str) -> str | None:
    """Keep numeric runtime gauges and recognized state strings only."""
    try:
        data = _data(raw)
        if not isinstance(data, dict) or len(data) > 256:
            return None
        out: dict[str, Any] = {}
        for key in _NUMERIC:
            if key in data and (value := _number(data[key])) is not None:
                out[key] = value
        for key in ("status", "qmpstatus"):
            if key in data and isinstance(data[key], str):
                state = data[key].lower()
                out[key] = state if state in _STATES else "unknown"
        for key in ("template",):
            if key in data and data[key] in (0, 1, True, False):
                out[key] = bool(data[key])
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_storage_status(raw: str) -> str | None:
    """Never retain datastore selectors, mount paths, or remote endpoints."""
    try:
        data = _data(raw)
        if not isinstance(data, dict) or len(data) > 256:
            return None
        out: dict[str, Any] = {}
        for key in _STORAGE_NUM:
            if key in data and (value := _number(data[key])) is not None:
                out[key] = value
        if data.get("type") in _TYPES:
            out["type"] = data["type"]
        if isinstance(data.get("content"), str):
            kinds = data["content"].split(",")
            safe = {"images", "rootdir", "vztmpl", "iso", "backup",
                    "snippets", "import"}
            out["content"] = ",".join(sorted(set(k.strip() for k in kinds) & safe))
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def evaluate_guest_runtime(guests: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    count = {"attempted": 0, "successful": 0, "pending": 0, "mismatched": 0}
    evidences: list[str] = []
    for guest in guests:
        if "runtime_status" not in guest:
            continue
        count["attempted"] += 2
        for suffix in ("runtime", "pending"):
            if guest.get(suffix + "_status") == "ok":
                count["successful"] += 1
            if guest.get(suffix + "_evidence"):
                evidences.append(guest[suffix + "_evidence"])
        target = f"{guest.get('type', 'guest')}/{guest.get('vmid', 'unknown')}"
        pending = guest.get("pending_info")
        if guest.get("pending_status") == "ok" and isinstance(pending, dict):
            changes = pending.get("pending_changes", 0)
            if type(changes) is int and changes > 0:
                count["pending"] += 1
                findings.append({
                    "rule_id": "GUEST_PENDING_CONFIG_NOT_APPLIED", "severity": "warning",
                    "title": "Guest has unapplied configuration changes",
                    "detail": f"{target}: {changes} pending setting(s); may require guest restart or hotplug",
                    "target": target,
                    "evidence_ids": [guest["pending_evidence"]], "source": "native:pve-pending"})
        runtime = guest.get("runtime_info")
        if guest.get("runtime_status") == "ok" and isinstance(runtime, dict):
            actual = runtime.get("status")
            listed = guest.get("status")
            if actual in _STATES - {"unknown"} and listed in _STATES - {"unknown"} and actual != listed:
                count["mismatched"] += 1
                findings.append({
                    "rule_id": "GUEST_RUNTIME_INVENTORY_MISMATCH", "severity": "warning",
                    "title": "Guest runtime state differs from inventory",
                    "detail": f"{target}: inventory={listed}, runtime={actual}; recheck before acting",
                    "target": target,
                    "evidence_ids": [guest["runtime_evidence"]], "source": "native:pve-runtime"})
    return {"status": "partial" if count["successful"] else "unavailable",
            **count, "evidence_ids": evidences,
            "scope": "PVE caller-visible pending/current; no in-guest inspection"}, findings


def evaluate_storage_status(probes: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    evidences: list[str] = []
    successes = 0
    for probe in probes:
        if probe.get("evidence"):
            evidences.append(probe["evidence"])
        if probe.get("status") != "ok":
            continue
        successes += 1
        listed = probe.get("list_active")
        active = probe.get("detail_active")
        if listed in (0, 1) and active in (0, 1) and listed != active:
            findings.append({
                "rule_id": "PVE_STORAGE_STATUS_MISMATCH", "severity": "warning",
                "title": "Storage detail contradicts node inventory",
                "detail": "Storage active state differs between list and per-storage status",
                "target": "pve/storage", "evidence_ids": [probe["evidence"]],
                "source": "native:pve-storage-status"})
    return {"status": "partial" if successes else "unavailable",
            "attempted": len(probes), "successful": successes,
            "evidence_ids": evidences,
            "scope": "bounded caller-visible per-storage status, no identity GET"}, findings
