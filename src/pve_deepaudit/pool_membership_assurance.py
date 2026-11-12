"""F09 P1: caller-permitted Proxmox pool membership, projected before disk.

Official PVE/API2/Pool.pm GET /pools --poolid <id> requires Pool.Audit.
The response includes unrelated comments, names, stats and storage members.
Only bounded QEMU/LXC member identities and a per-run HMAC pool label persist.
Permission-denied or truncated views remain UNKNOWN, not excluded.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

POOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
VMID = re.compile(r"[1-9][0-9]{1,9}\Z")
HASH = re.compile(r"[0-9a-f]{24}\Z")


def pool_hash(secret: bytes, pool: str) -> str:
    if not isinstance(secret, bytes) or len(secret) < 16:
        raise ValueError("private per-run HMAC required")
    if not isinstance(pool, str) or not POOL.fullmatch(pool):
        raise ValueError("invalid PVE pool selector")
    return hmac.new(secret, ("pool:" + pool).encode(), hashlib.sha256).hexdigest()[:24]


def project_pool_members(raw: str, pool: str, secret: bytes) -> str | None:
    if not isinstance(raw, str) or len(raw) > 120000:
        return None
    try:
        digest = pool_hash(secret, pool)
        obj = json.loads(raw)
        if isinstance(obj, dict) and set(obj) == {"data"}:
            obj = obj["data"]
    except (TypeError, ValueError):
        return None
    if not isinstance(obj, list) or len(obj) != 1:
        return None
    item = obj[0]
    if not isinstance(item, dict) or item.get("poolid") != pool:
        return None
    members = item.get("members")
    if not isinstance(members, list) or len(members) > 1500:
        return None
    ids: set[str] = set()
    for mem in members:
        if not isinstance(mem, dict):
            return None
        kind = mem.get("type")
        if kind not in ("qemu", "lxc"):
            if kind in ("storage", "openvz"):
                continue
            return None
        vmid = mem.get("vmid")
        if type(vmid) is int and 100 <= vmid <= 9999999999:
            vmid = str(vmid)
        elif not isinstance(vmid, str) or not VMID.fullmatch(vmid):
            return None
        ids.add(kind + "/" + vmid)
    return json.dumps({
        "scope": "PVE-Pool.Audit-one-pool-VM-members-only",
        "pool_hash": digest, "members": sorted(ids),
        "full_cluster_pool_visibility_proven": False,
    }, separators=(",", ":"))


def pool_guest_membership(
    records: dict[str, dict[str, Any]], pool: Any, kind: str,
    vmid: str, secret: bytes | None,
) -> str:
    """yes/no/unknown for one permission-scoped visible PVE pool.

    A known 'no' is only absence from an audited *specific pool response*,
    not globally absent ownership or backup eligibility.
    """
    if not isinstance(secret, bytes) or len(secret) < 16:
        return "unknown"
    try:
        digest = pool_hash(secret, pool)
    except (TypeError, ValueError):
        return "unknown"
    rec = records.get("pool-members-" + digest)
    if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("truncated"):
        return "unknown"
    try:
        obj = json.loads(rec.get("_stdout", ""))
    except (TypeError, ValueError):
        return "unknown"
    if not isinstance(obj, dict) or obj.get("pool_hash") != digest:
        return "unknown"
    members = obj.get("members")
    if (not isinstance(members, list) or len(members) > 1500 or
            any(not isinstance(x, str) or not re.fullmatch(
                r"(?:qemu|lxc)/[1-9][0-9]{1,9}", x) for x in members)):
        return "unknown"
    if (len(set(members)) != len(members) or kind not in ("qemu", "lxc")
            or not isinstance(vmid, str) or not VMID.fullmatch(vmid)):
        return "unknown"
    return "yes" if f"{kind}/{vmid}" in members else "no"
