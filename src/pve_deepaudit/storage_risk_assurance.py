"""F07: ZFS vdev errors, md RAID and disk SMART read-only correlation.

A vdev row, pool state, Linux disk and SMART device are separate observations.
No destructive action, scrub, resync or SMART self-test is attempted. Absence of
evidence never means a healthy pool or a recoverable filesystem.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

from .zfs_disk_aliases import alias_to_disk_candidates

_VDEV = re.compile(
    r"^\s+([^\s]{1,128})\s+(ONLINE|DEGRADED|FAULTED|OFFLINE|UNAVAIL|REMOVED)"
    r"\s+([0-9]{1,18})\s+([0-9]{1,18})\s+([0-9]{1,18})(?:\s|$)")
_POOL = re.compile(r"^\s*pool:\s*([^\s]{1,128})\s*$")
_SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


def project_zpool_status(raw: str, secret: bytes) -> str | None:
    """Drop filesystem paths, pool names and opaque vdev identifiers BEFORE disk.

    OpenZFS zpool status -v can emit affected filenames, by-id serials and
    free-form status/action text. Keep only numerical device-error rows and
    bounded permanent data-error summaries; HMAC pool and opaque vdev names.
    The projected text is intentionally not a complete zpool status.
    """
    if (not isinstance(raw, str) or len(raw) > 300000 or
            not isinstance(secret, bytes) or len(secret) < 16):
        return None
    safe: list[str] = []
    lines = raw.splitlines()
    if len(lines) > 4000:
        return None
    for line in lines:
        pool = _POOL.match(line)
        if pool:
            name = pool.group(1)
            digest = hmac.new(secret, ("pool:" + name).encode(),
                              hashlib.sha256).hexdigest()[:24]
            safe.append("pool: pool-" + digest)
            continue
        vdev = _VDEV.match(line)
        if vdev:
            name, state, read, write, checksum = vdev.groups()
            if any(int(v) > 10 ** 15 for v in (read, write, checksum)):
                continue
            # A bare sdX/nvmeNnM maps directly to a Linux disk path; any
            # other vdev name (including by-id paths) stays confidential.
            if not re.fullmatch(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", name):
                digest = hmac.new(secret, ("vdev:" + name).encode(),
                                  hashlib.sha256).hexdigest()[:24]
                name = "vdev-" + digest
            safe.append(f"  {name} {state} {read} {write} {checksum}")
            continue
        if line.lstrip().startswith("errors:"):
            match = re.match(r"^\s*errors:\s*([0-9]{1,15})\s+data errors?\b", line)
            if match:
                safe.append(f"errors: {int(match.group(1))} data errors")
            elif re.match(r"^\s*errors:\s*No known data errors\b", line, re.I):
                safe.append("errors: No known data errors")
            else:
                safe.append("errors: unrecognized summary")
    return "\n".join(safe)


def _rec(records: dict[str, dict[str, Any]], key: str) -> dict[str, Any] | None:
    row = records.get(key)
    return row if isinstance(row, dict) and row.get("status") == "ok" and not row.get("truncated") else None


def _refs(records: dict[str, dict[str, Any]]) -> list[str]:
    return list(dict.fromkeys(row["id"] for key in (
        "zpool-status-verbose", "zpool-list", "lvs", "mdstat", "lsblk",
        "zfs-device-aliases")
        if isinstance((row := records.get(key)), dict) and isinstance(row.get("id"), str)))


def evaluate_storage_correlations(records: dict[str, dict[str, Any]],
                                  disks: list[dict[str, Any]],
                                  mdraid: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    refs = _refs(records)
    result: dict[str, Any] = {
        "status": "unknown", "zfs_pool_count": None,
        "zfs_vdev_rows": 0, "zfs_vdev_nonzero_error_rows": 0,
        "zfs_vdev_error_counters": {"read": 0, "write": 0, "checksum": 0},
        "zfs_counter_sum_unique_physical_errors_proven": False,
        "zfs_counter_semantics": "reported-row-sums-may-double-count-parent-vdev-and-pool",
        "zfs_direct_disk_matches": 0, "zfs_unmapped_vdev_rows": 0,
        "zfs_byid_unique_alias_matches": 0,
        "zfs_byid_aliases_observed": None,
        "zfs_byid_alias_collisions": None,
        "zfs_byid_mapping_scope": "unknown",
        "zfs_reported_data_errors": None,
        "zfs_data_error_pools": None,
        "zfs_error_summary_complete": False,
        "md_arrays": None, "md_degraded_observed": None,
        "lvm_thin_pools_observed": None,
        "zfs_error_history_not_live_failure": True,
        "filesystem_integrity_proven": False, "device_path_attribution_proven": False,
        "evidence_ids": refs, "scope": "single-node-read-only-source-correlation",
    }
    findings: list[dict[str, Any]] = []
    md = mdraid.get("arrays") if isinstance(mdraid, dict) else None
    if isinstance(md, list) and mdraid.get("status") == "observed":
        result["md_arrays"] = len(md)
        result["md_degraded_observed"] = sum(
            type(a.get("degraded")) is int and a["degraded"] > 0 for a in md if isinstance(a, dict))
    lv = _rec(records, "lvs")
    if lv:
        try:
            obj = json.loads(lv.get("_stdout", ""))
        except (TypeError, ValueError):
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("report"), list):
            rows = [a for group in obj["report"][:20] if isinstance(group, dict)
                    for a in group.get("lv", [])[:500] if isinstance(a, dict)]
            result["lvm_thin_pools_observed"] = sum(
                str(a.get("segtype") or "") == "thin-pool" or
                str(a.get("lv_attr") or "").startswith("t") for a in rows)
    rec = _rec(records, "zpool-status-verbose")
    if rec:
        text = rec.get("_stdout", "")
        if isinstance(text, str) and len(text) <= 300000:
            known_disks = {
                d.get("device", "").rsplit("/", 1)[-1]: d for d in disks[:512]
                if isinstance(d, dict) and d.get("identity_confidence") in ("serial", "wwn")
                and isinstance(d.get("device"), str)}
            aliases = alias_to_disk_candidates(records, known_disks)
            if aliases["status"] != "unknown":
                result["zfs_byid_mapping_scope"] = aliases["status"]
                result["zfs_byid_aliases_observed"] = aliases["aliases_observed"]
                result["zfs_byid_alias_collisions"] = aliases["ambiguous_alias_hashes"]
            alias_targets = aliases["matching_aliases"]
            pool = None
            pools: set[str] = set()
            valid = 0
            bad = 0
            counted = set()
            data_error_by_pool: dict[str, int] = {}
            for line in text.splitlines()[:4000]:
                pm = _POOL.match(line)
                if pm:
                    pool = pm.group(1) if _SAFE.fullmatch(pm.group(1)) else None
                    if pool:
                        pools.add(pool)
                    continue
                if pool is not None and line.lstrip().startswith("errors:"):
                    match_count = re.match(r"^\s*errors:\s*(\d{1,15})\s+data errors?\b", line)
                    if match_count:
                        data_error_by_pool[pool] = int(match_count.group(1))
                    elif re.match(r"^\s*errors:\s*No known data errors\b", line, re.I):
                        data_error_by_pool[pool] = 0
                    else:
                        bad += 1
                    continue
                match = _VDEV.match(line)
                if not match or pool is None:
                    continue
                name, state, *counts = match.groups()
                row_key = (pool, name)
                if row_key in counted:
                    bad += 1
                    continue
                counted.add(row_key)
                values = [int(n) for n in counts]
                if any(n > 10**15 for n in values):
                    bad += 1
                    continue
                valid += 1
                if any(values):
                    result["zfs_vdev_nonzero_error_rows"] += 1
                for key, value in zip(("read", "write", "checksum"), values):
                    result["zfs_vdev_error_counters"][key] += value
                # Kernel /dev paths may not match ZFS by-id vdev paths; this
                # count is only a direct-name match, not full physical mapping.
                name_tail = name.rsplit("/", 1)[-1]
                if name_tail in known_disks and _SAFE.fullmatch(name_tail):
                    result["zfs_direct_disk_matches"] += 1
                elif name.startswith("vdev-") and name[5:] in alias_targets:
                    result["zfs_byid_unique_alias_matches"] += 1
                else:
                    result["zfs_unmapped_vdev_rows"] += 1
            if data_error_by_pool:
                result["zfs_reported_data_errors"] = sum(data_error_by_pool.values())
                result["zfs_data_error_pools"] = sum(
                    n > 0 for n in data_error_by_pool.values())
                result["zfs_error_summary_complete"] = (
                    len(data_error_by_pool) == len(pools) and bad == 0)
                if result["zfs_reported_data_errors"] > 0:
                    findings.append({
                        "rule_id": "ZFS_REPORTED_DATA_ERRORS",
                        "severity": "critical",
                        "title": "ZFS reports unrecovered data errors in pool status",
                        "detail": (f"{result['zfs_data_error_pools']} pools report"
                                   " nonzero data-error counts; failed file names are"
                                   " not included; per-file recoverability must be"
                                   " examined separately by the operator"),
                        "target": "storage/zfs-data-errors",
                        "evidence_ids": refs,
                        "source": "native:p0-storage-correlation",
                    })
            if valid:
                result["zfs_pool_count"] = len(pools)
                result["zfs_vdev_rows"] = valid
                result["status"] = "partial" if bad else "observed-vdev-error-counters"
                if result["zfs_vdev_nonzero_error_rows"]:
                    findings.append({
                        "rule_id": "ZFS_VDEV_HISTORICAL_IO_ERRORS", "severity": "warning",
                        "title": "ZFS vdev error counters observed",
                        "detail": (f"{result['zfs_vdev_nonzero_error_rows']} caller-visible vdev rows have"
                                   " nonzero READ/WRITE/CKSUM counters; history is not a proof of"
                                   " current failure or unrecoverable files"),
                        "target": "storage/zfs-vdev-errors", "evidence_ids": refs,
                        "source": "native:p0-storage-correlation",
                    })
    return result, findings
