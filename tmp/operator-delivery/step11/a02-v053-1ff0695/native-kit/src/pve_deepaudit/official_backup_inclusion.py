"""Official PVE backup included_volumes GET projection (read-only).

Source: PVE/API2/Backup.pm get_volume_backup_included. Never persist names,
volume selectors, arbitrary reason text, or raw job IDs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

JOB_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,99}\Z")
SLOT = re.compile(r"(?:scsi|sata|virtio|ide|mp|unused)[0-9]{1,3}|rootfs|efidisk0|tpmstate0\Z")
VMID = re.compile(r"[1-9][0-9]{1,9}\Z")


def job_token(secret: bytes, job_id: str) -> str:
    if not isinstance(secret, bytes) or len(secret) < 32 or not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise ValueError("Invalid backup-job selector or ephemeral key")
    return hmac.new(secret, ("backup-job\0" + job_id).encode(), hashlib.sha256).hexdigest()[:24]


def project_included_volumes(raw: str, secret: bytes) -> str | None:
    """Reduce official tree to per-guest HMAC+slot+inclusion flags.

    A missing/denied/invalid tree proves neither coverage nor absence.
    """
    if not isinstance(raw, str) or len(raw) > 120000 or not isinstance(secret, bytes) or len(secret) < 32:
        return None
    try:
        data: Any = json.loads(raw)
        if isinstance(data, dict) and set(data) == {"data"}:
            data = data["data"]
        if not isinstance(data, dict) or not isinstance(data.get("children"), list):
            return None
        guests = data["children"]
        if len(guests) > 1024:
            return None
        rows: list[dict[str, Any]] = []
        included = excluded = unknown = 0
        seen: set[str] = set()
        for guest in guests:
            if not isinstance(guest, dict) or guest.get("type") not in ("qemu", "lxc", "unknown"):
                return None
            vmid = guest.get("id")
            if isinstance(vmid, int) and not isinstance(vmid, bool):
                vmid = str(vmid)
            if not isinstance(vmid, str) or not VMID.fullmatch(vmid):
                return None
            if vmid in seen:
                return None
            seen.add(vmid)
            guest_id = hmac.new(secret, ("backup-guest-id\0" + vmid).encode(), hashlib.sha256).hexdigest()[:32]
            disks = guest.get("children", [])
            if not isinstance(disks, list) or len(disks) > 128:
                return None
            flags: list[dict[str, Any]] = []
            for disk in disks:
                if not isinstance(disk, dict) or not isinstance(disk.get("id"), str):
                    return None
                marker = disk["id"]
                prefix = vmid + ":"
                if not marker.startswith(prefix) or not SLOT.fullmatch(marker[len(prefix):]):
                    return None
                state = disk.get("included")
                # PVE's Perl get_backup_volumes emits scalar 0/1 as well as
                # JSON booleans. Do not use truthiness or accept strings/floats.
                if type(state) is int and state in (0, 1):
                    state = bool(state)
                if state is True:
                    included += 1
                elif state is False:
                    excluded += 1
                elif state is None:
                    unknown += 1
                else:
                    return None
                flags.append({"slot": marker[len(prefix):],
                              "included": state,
                              "reason_available": isinstance(disk.get("reason"), str)})
            if len({x["slot"] for x in flags}) != len(flags):
                return None
            rows.append({"guest_hmac": guest_id, "kind": guest["type"], "volumes": flags})
        return json.dumps({"scope": "caller-visible-official-backup-job-included-volumes",
                           "guests_observed": len(rows),
                           "volumes_included": included, "volumes_excluded": excluded,
                           "volumes_unknown": unknown, "guests": rows,
                           "all_configured_guests_visible_proven": False,
                           "backup_execution_proven": False},
                          separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def inclusion_findings(records: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Report only permission-scoped official disk-exclusion declarations."""
    successes = 0
    exclusions = 0
    unknown = 0
    findings: list[dict[str, Any]] = []
    evidence_ids = []
    for name, rec in records.items():
        if not name.startswith("backup-included-"):
            continue
        if not isinstance(rec, dict):
            continue
        if isinstance(rec.get("id"), str):
            evidence_ids.append(rec["id"])
        if rec.get("status") != "ok" or rec.get("truncated"):
            unknown += 1
            continue
        try:
            obj = json.loads(rec.get("_stdout", ""))
        except (TypeError, ValueError):
            unknown += 1
            continue
        if not isinstance(obj, dict) or obj.get("scope") != "caller-visible-official-backup-job-included-volumes":
            unknown += 1
            continue
        successes += 1
        count = obj.get("volumes_excluded")
        if type(count) is int and count > 0:
            exclusions += count
            findings.append({"rule_id": "PVE_OFFICIAL_BACKUP_DISK_EXCLUDED",
                "severity": "warning", "title": "Official backup job omits disk volumes",
                "detail": f"{count} caller-visible volume(s) are excluded by PVE's official job evaluation; this does not establish a completed backup",
                "target": name, "evidence_ids": [rec["id"]], "source": "native:official-backup-included-volumes"})
    return ({"status": ("partial" if successes and unknown
                        else "observed-scoped" if successes
                        else "unavailable" if unknown
                        else "not-collected"),
             "jobs_observed": successes, "jobs_unknown": unknown,
             "disks_excluded": exclusions, "job_inventory_complete": False,
             "evidence_ids": evidence_ids[:128]}, findings)
