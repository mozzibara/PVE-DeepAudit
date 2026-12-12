"""Opt-in, bounded PVE storage volume metadata and prune policy preview.

Both endpoints are backed by PVE storage plugins and may perform backend I/O.
The GET prunebackups route uses dryrun=1 (no archive removal), but
activate_storage() can connect/mount a backend. Never run these by default.
No mutating endpoints, volume raw names, paths or notes reach evidence storage.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .privacy_projection import token
from .volume_assurance import _fingerprint

STORE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
VOLUME = re.compile(r"[A-Za-z0-9_./-]{1,240}\Z")
VMID = re.compile(r"[1-9][0-9]{1,9}\Z")
TYPES = frozenset(("qemu", "lxc"))
FORMATS = frozenset((
    "raw", "qcow2", "vmdk", "vhdx", "subvol", "iso", "tgz", "tar",
    "vma", "vma.gz", "vma.lzo", "vma.zst", "pbs-vm", "pbs-ct",
    "pbs-host", "unknown",
))
MARKS = ("keep", "remove", "protected", "renamed")
MAX_TARGETS = 8
MAX_PREVIEW_ROWS = 256
RAW_LIMIT = 120_000


def volume_target(value: str) -> tuple[str, str] | None:
    """Only a canonical STORAGE:volume selector without traversal/escaping."""
    if not isinstance(value, str) or len(value) > 350:
        return None
    storage, sep, volume = value.partition(":")
    if (not sep or not STORE.fullmatch(storage) or not VOLUME.fullmatch(volume)
            or any(x in ("", ".", "..") for x in volume.split("/"))):
        return None
    return storage, volume


def preview_target(value: str) -> tuple[str, str, str] | None:
    """Fixed storage:qemu|lxc:vmid, no global/all-VM preview."""
    if not isinstance(value, str) or len(value) > 160:
        return None
    parts = value.split(":")
    if (len(parts) != 3 or not STORE.fullmatch(parts[0])
            or parts[1] not in TYPES or not VMID.fullmatch(parts[2])):
        return None
    return (parts[0], parts[1], parts[2])


def volume_evidence_name(secret: bytes, target: str) -> str:
    if volume_target(target) is None:
        raise ValueError("Invalid volume detail target")
    return "volume-detail-" + _fingerprint(secret, target)[:24]


def preview_evidence_name(secret: bytes, target: str) -> str:
    if preview_target(target) is None:
        raise ValueError("Invalid prune preview target")
    return "storage-prune-preview-" + token(
        secret, "storage-prune-preview-target", target, length=24)


def _data(raw: str) -> Any:
    if not isinstance(raw, str) or len(raw) > RAW_LIMIT:
        raise ValueError("Bounded storage metadata response required")
    obj = json.loads(raw)
    if isinstance(obj, dict) and set(obj) == {"data"}:
        return obj["data"]
    return obj


def _uint(value: Any) -> int | None:
    return value if type(value) is int and 0 <= value <= 2**64 - 1 else None


def project_volume_detail(raw: str, secret: bytes, target: str) -> str | None:
    """Only size/used/format/protection survive, never path/notes/free text."""
    try:
        if volume_target(target) is None:
            return None
        data = _data(raw)
        if not isinstance(data, dict) or len(data) > 100:
            return None
        size = _uint(data.get("size"))
        used = _uint(data.get("used"))
        fmt = data.get("format")
        if size is None or not isinstance(fmt, str):
            return None
        out: dict[str, Any] = {
            "volume_hash": _fingerprint(secret, target),
            "size_bytes": size,
            "used_bytes": used,
            "format": fmt if fmt in FORMATS else "unknown",
            "scope": "caller-selected-volume-attributes-no-file-content",
            "integrity_verified": False,
        }
        protection = data.get("protected")
        if type(protection) is bool:
            out["protected"] = protection
        elif type(protection) is int and protection in (0, 1):
            out["protected"] = bool(protection)
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_prune_preview(raw: str, secret: bytes, target: str) -> str | None:
    """Simulated keep/remove/protected/renamed decisions, never execute prune.

    Source is PVE API2 Storage PruneBackups GET /prunebackups returning
    mark decisions; raw names and vmid selectors are discarded.
    """
    try:
        expected = preview_target(target)
        if expected is None:
            return None
        store, kind, vmid = expected
        data = _data(raw)
        if not isinstance(data, list) or len(data) > MAX_PREVIEW_ROWS:
            return None
        counts = {mark: 0 for mark in MARKS}
        snapshots = []
        seen: set[str] = set()
        for item in data:
            if not isinstance(item, dict):
                return None
            volid = item.get("volid")
            mark = item.get("mark")
            if (not isinstance(volid, str) or volume_target(volid) is None
                    or not volid.startswith(store + ":") or mark not in MARKS):
                return None
            reported = item.get("type")
            if reported is not None and reported not in (
                    "qemu", "lxc", "openvz", "unknown", "vm", "ct"):
                return None
            vid = item.get("vmid")
            if vid is not None and (type(vid) not in (int, str)
                                    or str(vid) != vmid):
                # Per-vmid-scoped preview must never include another owner.
                return None
            ctime = item.get("ctime")
            if _uint(ctime) is None or ctime > 4_102_444_800:
                return None
            identity = _fingerprint(secret, volid)
            if identity in seen:
                return None
            seen.add(identity)
            counts[mark] += 1
            snapshots.append({"volume_hash": identity, "mark": mark,
                              "ctime": ctime})
        return json.dumps({
            "target_hmac": token(secret, "storage-prune-preview-target", target,
                                 length=24),
            "selected_guest_type": kind,
            "previewed_backup_count": len(data),
            "mark_counts": counts,
            "items": snapshots,
            "dry_run_only": True,
            "archives_removed": 0,
            "snapshot_contents_read": False,
            "retention_policy_source": "configured-PVE-storage-prune-backups",
            "preview_not_future_prune_guarantee": True,
            "scope": "one-storage-one-guest-PVE-GET-preview-not-restore-validation",
        }, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def evaluate_storage_detail(
    volumes: list[dict[str, Any]], previews: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Coverage and conservative findings; missing data is UNKNOWN, not clean."""
    findings: list[dict[str, Any]] = []
    coverage = {}
    for key, probes in (("pve-volume-detail", volumes),
                        ("pve-prune-preview", previews)):
        observed = sum(v.get("status") == "ok" for v in probes)
        coverage[key] = {
            "status": ("not-collected" if not probes else
                       "partial" if observed else "unavailable"),
            "attempted": len(probes), "successful": observed,
            "evidence_ids": [v["evidence"] for v in probes if v.get("evidence")],
            "scope": ("explicit-target-opt-in-read-only-metadata; "
                      "backend may connect/mount; no archive deletion"),
        }
        for row in probes:
            if row.get("status") != "ok":
                findings.append({
                    "rule_id": ("PVE_VOLUME_DETAIL_UNKNOWN" if key == "pve-volume-detail"
                                else "PVE_PRUNE_PREVIEW_UNKNOWN"),
                    "severity": "unknown",
                    "title": "Selected PVE storage detail unavailable",
                    "detail": "Permission, backend availability or payload schema prevented trustworthy observation",
                    "target": "pve/storage",
                    "evidence_ids": [row["evidence"]] if row.get("evidence") else [],
                    "source": "native:pve-storage-opt-in",
                })
    return coverage, findings
