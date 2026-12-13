"""F07 P1: HMAC-projected Linux /dev/disk/by-id aliases for ZFS attribution.

Listing directory symlinks does not write or open a drive. The aliases can
be stale, conflict, or represent partitions: these never prove hardware
identity, SMART health, pool health, or deterministic by-id correctness.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

_NAME = re.compile(r"[A-Za-z0-9_.:+-]{1,200}\Z")
_DISK = re.compile(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)\Z")
_TOKEN = re.compile(r"[0-9a-f]{24}\Z")


def _token(secret: bytes, text: str) -> str:
    if not isinstance(secret, bytes) or len(secret) < 16:
        raise ValueError("private per-run HMAC key required")
    return hmac.new(secret, text.encode("utf-8"), hashlib.sha256).hexdigest()[:24]


def project_disk_by_id_aliases(raw: str, secret: bytes) -> str | None:
    """Sanitize raw ls -l symlink lines before the evidence store receives any.

    No raw serial/WWN names survive. Do not follow symlinks: only name ->
    /dev/disk target syntax is accepted. Partition links are excluded.
    """
    if not isinstance(raw, str) or len(raw) > 240000:
        return None
    lines = raw.splitlines()
    if len(lines) > 2500:
        return None
    entries = []
    for line in lines:
        if not line.startswith("l") or " -> " not in line:
            continue
        left, target = line.rsplit(" -> ", 1)
        fields = left.split()
        if len(fields) < 9:
            continue
        alias = fields[-1]
        if not _NAME.fullmatch(alias) or not target.startswith("../../"):
            continue
        dest = target[6:]
        if not _DISK.fullmatch(dest):
            continue
        entries.append({
            "alias_hashes": [
                _token(secret, "vdev:" + alias),
                _token(secret, "vdev:/dev/disk/by-id/" + alias),
            ], "disk": dest,
        })
        if len(entries) > 1200:
            return None
    # An arbitrary successful command string with zero matching symlinks
    # is not proof that the /dev/disk/by-id directory was enumerated.
    # A real GNU ls -l directory header ("total N") or at least one
    # recognized symlink record is required.
    if not entries and not any(
        re.fullmatch(r"total [0-9]{1,12}", line.strip()) for line in lines
    ):
        return None
    return json.dumps({
        "status": "symlink-directory-observed",
        "scope": "local-dev-disk-by-id-symlink-structure-only",
        "aliases": entries,
        "hardware_identity_proven": False,
    }, separators=(",", ":"))


def alias_to_disk_candidates(records: dict[str, dict[str, Any]],
                             stable_disks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "unknown", "aliases_observed": 0,
        "unique_stable_aliases": 0, "ambiguous_alias_hashes": 0,
        "matching_aliases": {},
        "disk_identity_proven": False, "by_id_stability_across_replug_proven": False,
        "evidence_ids": [],
    }
    rec = records.get("zfs-device-aliases")
    if not isinstance(rec, dict):
        return result
    if isinstance(rec.get("id"), str):
        result["evidence_ids"].append(rec["id"])
    if rec.get("status") != "ok" or rec.get("truncated"):
        return result
    try:
        data = json.loads(rec.get("_stdout", ""))
    except (ValueError, TypeError):
        return result
    if not isinstance(data, dict) or data.get("status") != "symlink-directory-observed":
        return result
    links = data.get("aliases")
    if not isinstance(links, list) or len(links) > 1200:
        return result
    seen: dict[str, str] = {}
    ambiguous: set[str] = set()
    for row in links:
        if not isinstance(row, dict) or not isinstance(row.get("alias_hashes"), list):
            return result
        disk = row.get("disk")
        hashes = row["alias_hashes"]
        if not isinstance(disk, str) or not _DISK.fullmatch(disk):
            return result
        if len(hashes) != 2 or any(not isinstance(h, str) or not _TOKEN.fullmatch(h) for h in hashes):
            return result
        for digest in hashes:
            if digest in seen and seen[digest] != disk:
                ambiguous.add(digest)
            seen[digest] = disk
    result["aliases_observed"] = len(links)
    result["ambiguous_alias_hashes"] = len(ambiguous)
    # A symlink exists but stable device identity is unconfirmed if smartctl
    # didn't observe an unambiguous WWN/serial from that /dev target.
    stable_ids: dict[str, int] = {}
    for item in stable_disks.values():
        ident = item.get("identity")
        if isinstance(ident, str):
            stable_ids[ident] = stable_ids.get(ident, 0) + 1
    observed = {key: disk for key, disk in seen.items()
                if key not in ambiguous and disk in stable_disks and
                stable_ids.get(stable_disks[disk].get("identity"), 0) == 1}
    result["status"] = "observed-local-symlink-candidates"
    result["unique_stable_aliases"] = len(observed)
    result["matching_aliases"] = observed
    return result
