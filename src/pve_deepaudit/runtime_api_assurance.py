"""Bounded read-only PVE guest runtime and storage consistency evidence.

Raw server JSON is parsed only in process. Every persisted response is a
strictly enumerated projection; unsupported shapes fail closed.
"""
from __future__ import annotations

import json
import re
from typing import Any
from .capacity import _storage_active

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
            # Do not silently discard malformed entries: that can turn an
            # incomplete API response into an apparent zero-pending result.
            rows = []
            for key, value in data.items():
                if key == "digest":
                    continue
                if not isinstance(value, dict):
                    return None
                if "key" in value and value["key"] != key:
                    return None
                rows.append({**value, "key": key})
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
                if (type(raw_delete) not in (int, str, bool) or
                        raw_delete not in (0, 1, 2, "0", "1", "2", False, True)):
                    return None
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
        # A template bit or UNKNOWN-only status is not a trustworthy
        # runtime observation. A known state OR an observed numeric gauge
        # is required; if only gauges are available the state remains UNKNOWN.
        if not any(
            key in _NUMERIC or
            (key in ("status", "qmpstatus") and value in (_STATES - {"unknown"}))
            for key, value in out.items()
        ):
            return None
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
            if key not in data:
                continue
            if key in {"active", "enabled", "shared"}:
                state = _storage_active(data[key])
                if state is not None:
                    out[key] = int(state)
            elif (value := _number(data[key])) is not None:
                out[key] = value
        if data.get("type") in _TYPES:
            out["type"] = data["type"]
        if isinstance(data.get("content"), str):
            kinds = data["content"].split(",")
            safe = {"images", "rootdir", "vztmpl", "iso", "backup",
                    "snippets", "import"}
            out["content"] = ",".join(sorted(set(k.strip() for k in kinds) & safe))
        # An empty projection is not a successful observation. A malformed
        # activation bit must never be promoted to active or inactive.
        return json.dumps(out, separators=(",", ":")) if out else None
    except (ValueError, TypeError, OverflowError):
        return None


def evaluate_guest_runtime(guests: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Count trustworthy pending/current data, not just successful HTTP GETs.

    Unknown API outcomes, malformed projected summaries and per-guest limit
    skips stay explicit in coverage and in UNKNOWN findings. All findings
    are bounded and omit guest names, pending values and network identifiers.
    """
    findings: list[dict[str, Any]] = []
    count = {"eligible_guests": len(guests), "probed_guests": 0,
             "skipped_due_to_limit": 0, "skipped_other": 0,
             "attempted": 0, "successful": 0, "failed": 0,
             "pending": 0, "mismatched": 0, "runtime_state_unknown": 0}
    evidences: list[str] = []
    inventory_evidence: str | None = None
    for guest in guests:
        if inventory_evidence is None and isinstance(guest.get("inventory_source"), str):
            inventory_evidence = guest["inventory_source"]
        if (guest.get("runtime_status") == "not-collected:limit" and
                guest.get("pending_status") == "not-collected:limit"):
            count["skipped_due_to_limit"] += 1
            continue
        if "runtime_status" not in guest and "pending_status" not in guest:
            count["skipped_other"] += 2
            continue
        count["probed_guests"] += 1
        accepted: dict[str, bool] = {}
        for suffix in ("runtime", "pending"):
            status = guest.get(suffix + "_status")
            if status in (None, "not-collected:limit"):
                count["skipped_other"] += 1
                accepted[suffix] = False
                continue
            count["attempted"] += 1
            info = guest.get(suffix + "_info")
            if suffix == "pending":
                valid = (status == "ok" and isinstance(info, dict)
                         and type(info.get("pending_changes")) is int
                         and info["pending_changes"] >= 0)
            else:
                valid = (status == "ok" and isinstance(info, dict)
                         and any(key in info for key in (
                             "status", "qmpstatus", "mem", "cpu", "uptime",
                             "cpus", "disk", "diskread", "diskwrite", "netin",
                             "netout", "maxmem", "balloon", "freemem",
                             "maxdisk", "swap", "maxswap")))
                if valid and not any(
                        isinstance(info.get(key), str)
                        and info[key] in (_STATES - {"unknown"})
                        for key in ("status", "qmpstatus")):
                    count["runtime_state_unknown"] += 1
            accepted[suffix] = bool(valid)
            if valid:
                count["successful"] += 1
            else:
                count["failed"] += 1
            evidence_id = guest.get(suffix + "_evidence")
            if isinstance(evidence_id, str):
                evidences.append(evidence_id)
        target = f"{guest.get('type', 'guest')}/{guest.get('vmid', 'unknown')}"
        pending = guest.get("pending_info")
        if accepted.get("pending") and isinstance(pending, dict):
            changes = pending["pending_changes"]
            if changes > 0:
                count["pending"] += 1
                findings.append({
                    "rule_id": "GUEST_PENDING_CONFIG_NOT_APPLIED", "severity": "warning",
                    "title": "Guest has unapplied configuration changes",
                    "detail": f"{target}: {changes} pending setting(s); may require guest restart or hotplug",
                    "target": target,
                    "evidence_ids": [guest["pending_evidence"]], "source": "native:pve-pending"})
        runtime = guest.get("runtime_info")
        if accepted.get("runtime") and isinstance(runtime, dict):
            actual = runtime.get("status")
            listed = guest.get("status")
            if (isinstance(actual, str) and isinstance(listed, str)
                    and actual in (_STATES - {"unknown"})
                    and listed in (_STATES - {"unknown"}) and actual != listed):
                count["mismatched"] += 1
                findings.append({
                    "rule_id": "GUEST_RUNTIME_INVENTORY_MISMATCH", "severity": "warning",
                    "title": "Guest runtime state differs from inventory",
                    "detail": f"{target}: inventory={listed}, runtime={actual}; recheck before acting",
                    "target": target,
                    "evidence_ids": [guest["runtime_evidence"]], "source": "native:pve-runtime"})
    if count["skipped_due_to_limit"]:
        findings.append({
            "rule_id": "GUEST_RUNTIME_COVERAGE_LIMIT", "severity": "unknown",
            "title": "Guest runtime diagnostics exceeded bounded collection limit",
            "detail": (f"{count['skipped_due_to_limit']} guest(s) had no pending/current GET "
                       "because of the safe collection cap; no full-guest coverage claim"),
            "target": "pve/guests",
            "evidence_ids": [inventory_evidence] if inventory_evidence else [],
            "source": "native:pve-runtime",
        })
    if count["failed"] or count["skipped_other"]:
        findings.append({
            "rule_id": "GUEST_RUNTIME_PROBE_UNKNOWN", "severity": "unknown",
            "title": "Some guest runtime/pending observations are not trustworthy",
            "detail": (f"{count['failed']} attempted GET result(s) failed semantic validation; "
                       f"{count['skipped_other']} other probe(s) were not collected; "
                       "no zero-pending or healthy-runtime conclusion for these observations"),
            "target": "pve/guests",
            "evidence_ids": list(dict.fromkeys(evidences))[:64],
            "source": "native:pve-runtime",
        })
    if count["runtime_state_unknown"]:
        findings.append({
            "rule_id": "GUEST_RUNTIME_STATE_UNKNOWN", "severity": "unknown",
            "title": "Guest runtime gauges observed without a known state",
            "detail": (f"{count['runtime_state_unknown']} guest(s) have numeric runtime "
                       "metadata but no verified running/stopped state"),
            "target": "pve/guests",
            "evidence_ids": list(dict.fromkeys(evidences))[:64],
            "source": "native:pve-runtime",
        })
    return {"status": "partial" if count["successful"] else "unavailable",
            **count, "evidence_ids": evidences,
            "scope": "PVE caller-visible pending/current; no in-guest inspection"}, findings


def evaluate_storage_status(probes: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    evidences: list[str] = []
    successes = 0
    attempted = 0
    skipped = 0
    for probe in probes:
        if probe.get("evidence"):
            evidences.append(probe["evidence"])
        if probe.get("status") == "not-collected":
            skipped += 1
            continue
        attempted += 1
        if probe.get("status") != "ok":
            continue
        # The individual status GET must contain an interpretable active bit.
        # A syntactically valid JSON object with no activation observation
        # cannot count as successful storage status cross-validation.
        active = _storage_active(probe.get("detail_active"))
        if active is None:
            continue
        successes += 1
        listed = _storage_active(probe.get("list_active"))
        if listed is not None and listed != active:
            findings.append({
                "rule_id": "PVE_STORAGE_STATUS_MISMATCH", "severity": "warning",
                "title": "Storage detail contradicts node inventory",
                "detail": "Storage active state differs between list and per-storage status",
                "target": "pve/storage", "evidence_ids": [probe["evidence"]],
                "source": "native:pve-storage-status"})
    return {"status": "partial" if successes else
            "unavailable" if attempted else "not-collected",
            "attempted": attempted, "successful": successes,
            "skipped": skipped, "evidence_ids": evidences,
            "scope": "bounded caller-visible per-storage status, no identity GET"}, findings
