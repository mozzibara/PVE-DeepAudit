"""Operator-defined, read-only per-guest backup freshness expectations.

An authorized PVE backup volume is an observation, NOT proof of integrity or
restore success. Missing data, incomplete permissions, future timestamps and
invalid policy files always become UNKNOWN, never compliant or definitively
unbacked-up. Private expectation policy is never copied into persisted evidence.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .backup import _latest_artifacts, _backup_visible, _get
from .safeio import read_regular_bounded

SCHEMA = "pve-deepaudit-backup-expectations-v1"
VMID = re.compile(r"[1-9][0-9]{0,9}\Z")


def parse_backup_expectations(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or set(payload) != {"schema", "guests"} or (
            payload.get("schema") != SCHEMA):
        raise ValueError("Backup expectation schema mismatch")
    rows = payload.get("guests")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 64:
        raise ValueError("Backup expectation requires 1..64 guest rows")
    selected = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
                "type", "vmid", "max_age_hours"}:
            raise ValueError("Invalid backup expectation row fields")
        kind, raw_id, hours = row["type"], row["vmid"], row["max_age_hours"]
        vmid = str(raw_id) if type(raw_id) is int or type(raw_id) is str else ""
        if (kind not in ("qemu", "lxc") or not VMID.fullmatch(vmid) or
                type(hours) is not int or not 1 <= hours <= 8760):
            raise ValueError("Invalid backup expectation scope or freshness threshold")
        key = (kind, vmid)
        if key in seen:
            raise ValueError("Duplicate expected guest")
        seen.add(key)
        selected.append({"type": kind, "vmid": vmid, "max_age_hours": hours})
    return sorted(selected, key=lambda x: (x["type"], int(x["vmid"])))


def load_backup_expectations(path: Path) -> tuple[list[dict[str, Any]], str]:
    """Strict descriptor-backed private file, max 32 KiB, no symlink/FIFO."""
    try:
        data = read_regular_bounded(path, 32768, min_bytes=20, require_private=True)
        rows = parse_backup_expectations(json.loads(data.decode("utf-8")))
    except (OSError, ValueError, UnicodeDecodeError, TypeError) as exc:
        # No operator-provided paths, policy details or OS exception strings.
        raise ValueError("Invalid/unavailable private backup expectation file") from None
    return rows, hashlib.sha256(data).hexdigest()


def evaluate_backup_freshness(
    records: dict[str, dict[str, Any]],
    discovered_guests: list[dict[str, Any]],
    policy: list[dict[str, Any]],
    *, at: datetime | None = None,
    policy_evidence_id: str | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    current = at or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("Backup freshness timestamp requires timezone")
    epoch = int(current.astimezone(timezone.utc).timestamp())
    if not isinstance(policy, list) or len(policy) > 64:
        raise ValueError("Backup expectations exceed limit")
    inventory = {(g.get("type"), str(g.get("vmid"))): g
                 for g in discovered_guests[:1024] if isinstance(g, dict)}
    backups, storage_complete, refs, _ = _latest_artifacts(records)
    disk_list = _get(records.get("node-storage"))
    names = []
    if isinstance(disk_list, list):
        for row in disk_list:
            if not isinstance(row, dict):
                continue
            name = row.get("storage")
            if not isinstance(name, str) or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name):
                continue
            contents = str(row.get("content", "")).split(",")
            if "backup" in [v.strip() for v in contents] or row.get("type") == "pbs":
                names.append(name)
    names = sorted(set(names))
    reports: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for expected in policy:
        kind, vmid, threshold = expected["type"], expected["vmid"], expected["max_age_hours"]
        guest_key = (kind, vmid)
        target = f"{kind}/{vmid}"
        guest = inventory.get(guest_key)
        visible = bool(guest is not None and storage_complete and
                       _backup_visible(records, guest, names))
        artifacts = backups.get(guest_key, [])
        times = [a.get("ctime") for a in artifacts
                 if type(a.get("ctime")) is int]
        valid_times = [t for t in times if 0 < t <= epoch]
        # A future timestamp hints at clock drift, not a valid recovery point.
        future = any(t > epoch for t in times)
        newest = max(valid_times) if valid_times else None
        age = round((epoch - newest) / 3600, 2) if newest is not None else None
        status = "unknown"
        reason = "source-permissions-or-inventory-incomplete"
        if guest is None:
            reason = "guest-inventory-not-confirmed"
        elif future:
            reason = "future-backup-timestamp-untrusted"
        elif newest is None:
            if visible:
                status = "no-visible-recovery-point"
                reason = "no-artifact-within-full-visible-scope"
            elif artifacts:
                reason = "timestamp-unparseable"
        elif age <= threshold:
            status = "observed-within-window"
            reason = "recent-artifact-observed-not-restore-proof"
        elif visible:
            status = "visible-recovery-point-overdue"
            reason = "no-more-recent-artifact-within-confirmed-visible-scope"
        else:
            reason = "stale-observed-but-newer-invisible-artifact-possible"
        evidence = list(dict.fromkeys(
            ([policy_evidence_id] if policy_evidence_id else []) + refs +
            [a["evidence_id"] for a in artifacts if isinstance(a.get("evidence_id"), str)]))
        reports.append({
            "guest": target, "max_age_hours": threshold, "age_hours": age,
            "status": status, "reason": reason,
            "permission_scope_confirmed": visible,
            "restorability_proven": False,
            "evidence_ids": evidence[:80],
        })
        rule = ("BACKUP_EXPECTED_OVERDUE" if status == "visible-recovery-point-overdue"
                else "BACKUP_EXPECTED_MISSING" if status == "no-visible-recovery-point"
                else "BACKUP_EXPECTED_UNKNOWN" if status == "unknown" else None)
        if rule:
            findings.append({
                "rule_id": rule, "severity": "warning" if status != "unknown" else "unknown",
                "title": ("Expected backup recovery point overdue or absent"
                          if status != "unknown" else
                          "Expected backup freshness cannot be established"),
                "detail": f"{target}: {reason}; policy max_age_hours={threshold}; this does not prove restore failure",
                "target": target, "evidence_ids": evidence[:80],
                "source": "policy:operator-private-backup-expectations",
            })
    return ({
        "status": ("not-collected" if not reports
                   else "partial" if any(x["status"] == "unknown" for x in reports)
                   else "scoped-observation"),
        "trust": "operator-declared-policy-and-permission-scoped-PVE-backup-list",
        "restorability_proven": False,
        "policies": reports,
        "evidence_ids": list(dict.fromkeys(
            [x for row in reports for x in row["evidence_ids"]]))[:100],
        "scope": "up-to-64-selected-guests; no external/offsite/restore guarantee",
    }, findings)
