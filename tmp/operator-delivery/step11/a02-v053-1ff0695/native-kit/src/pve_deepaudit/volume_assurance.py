"""F04: privacy-preserving, permission-scoped PVE volume inventory.

Only image/rootdir volume references from a single node are compared. A volume
not referenced by *visible* guest config is a candidate, NEVER safe to delete:
snapshots, replication, disabled storage, other nodes and permissions can hide
references. Raw volids are HMAC-projected before evidence persistence.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

STORAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
VOLID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}:[A-Za-z0-9_./-]{1,240}\Z")
DISK = re.compile(r"(?:scsi|sata|virtio|ide|mp|unused)[0-9]{1,3}|rootfs|efidisk0|tpmstate0\Z")


def _fingerprint(secret: bytes, volid: str) -> str:
    if not isinstance(secret, bytes) or len(secret) < 16:
        raise ValueError("Per-run private HMAC required")
    return hmac.new(secret, volid.encode("utf-8"), hashlib.sha256).hexdigest()


def project_volume_inventory(raw: str, storage: str, secret: bytes, content: str) -> str | None:
    """Reject malformed or oversized metadata, never persist raw volumes."""
    if (not isinstance(raw, str) or len(raw) > 240000 or
            not STORAGE.fullmatch(storage) or content not in ('images', 'rootdir')):
        return None
    try:
        payload = json.loads(raw)
        if isinstance(payload, dict) and set(payload) == {"data"}:
            payload = payload["data"]
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, list) or len(payload) > 1200:
        return None
    seen: set[str] = set()
    projected = []
    for item in payload:
        if not isinstance(item, dict):
            return None
        volid = item.get("volid")
        if not isinstance(volid, str) or not VOLID.fullmatch(volid) or not volid.startswith(storage + ":"):
            return None
        if any(part in ("", ".", "..") for part in volid.split(":", 1)[1].split("/")):
            return None
        digest = _fingerprint(secret, volid)
        if digest in seen:
            return None
        seen.add(digest)
        # Official Content.pm returns volid/format/vmid, not a guaranteed
        # "content" property. The fixed single-type GET filter is authoritative.
        kind = item.get("content")
        if kind is not None and kind != content:
            return None
        vmid = item.get("vmid")
        if type(vmid) is int and 100 <= vmid <= 9999999999:
            vmid = str(vmid)
        elif not isinstance(vmid, str) or not re.fullmatch(r"[1-9][0-9]{1,9}", vmid):
            vmid = None
        parent = item.get("parent")
        parent_hash = None
        if parent is not None:
            if (not isinstance(parent, str) or not VOLID.fullmatch(parent) or
                    any(part in ("", ".", "..") for part in parent.split(":", 1)[1].split("/"))):
                # Never persist an unknown parent selector or silently
                # classify a linked clone as an orphan.
                return None
            parent_hash = _fingerprint(secret, parent)
        projected.append({"volume_hash": digest, "content": content,
                          "owner_vmid": vmid, "parent_hash": parent_hash})
    return json.dumps({"scope": "one-storage-single-content-type-visible-volumes",
                       "storage": storage, "content": content,
                       "items": projected},
                      separators=(",", ":"))


def project_backup_content(raw: str, storage: str) -> str | None:
    """F03: discard raw backup volids, filenames, user descriptions and notes.

    A backup-list item is not verified backup media. Only bounded fields used
    by backup.py and backup_expectations.py are allowed into evidence.
    """
    if not isinstance(raw, str) or len(raw) > 240000 or not STORAGE.fullmatch(storage):
        return None
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and set(parsed) == {"data"}:
            parsed = parsed["data"]
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, list) or len(parsed) > 1200:
        return None
    projected = []
    for item in parsed:
        if not isinstance(item, dict):
            return None
        owner = item.get("vmid")
        if type(owner) is int:
            vmid = owner if 100 <= owner <= 9999999999 else None
        elif isinstance(owner, str) and re.fullmatch(r"[1-9][0-9]{1,9}", owner):
            vmid = int(owner)
        else:
            vmid = None
        subtype = str(item.get("subtype") or item.get("type") or "").lower()
        if subtype in ("qemu", "vm"):
            kind = "qemu"
        elif subtype in ("lxc", "ct"):
            kind = "lxc"
        else:
            volume = item.get("volid")
            if not isinstance(volume, str) or len(volume) > 512:
                kind = "unknown"
            elif re.search(r"(?:/vm/|vzdump-qemu-)", volume):
                kind = "qemu"
            elif re.search(r"(?:/ct/|vzdump-lxc-)", volume):
                kind = "lxc"
            else:
                kind = "unknown"
        safe = {"type": kind, "vmid": vmid}
        for field in ("ctime", "size"):
            val = item.get(field)
            if type(val) is int and 0 <= val <= 2 ** 63 - 1:
                safe[field] = val
        for field in ("protected", "encrypted"):
            val = item.get(field)
            if type(val) is bool:
                safe[field] = val
            elif type(val) is int and val in (0, 1):
                safe[field] = bool(val)
        # PBSPlugin.pm includes per-snapshot verification metadata. Preserve
        # only allowlisted state, never the UPID or arbitrary failure text.
        verification = item.get("verification")
        if isinstance(verification, dict):
            reported = verification.get("state")
            state = reported.strip().lower() if isinstance(reported, str) else ""
            safe["verification_state"] = state if state in ("ok", "failed") else "unknown"
        projected.append(safe)
    return json.dumps(projected, separators=(",", ":"))


def assess_volume_references(records: dict[str, dict[str, Any]],
                             guests: list[dict[str, Any]], *,
                             secret: bytes | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """HMAC the in-memory guest selectors with the same per-run private key."""
    out: dict[str, Any] = {
        "status": "unknown", "volumes_visible": 0, "guest_disk_references": 0,
        "unreferenced_candidates": [], "unreferenced_candidate_total": None,
        "detached_config_references": 0,
        "linked_clone_parent_references": 0,
        "linked_parent_volumes_visible": 0,
        "storage_inventories_observed": 0, "storage_inventories_expected": 0,
        "reference_coverage": "unknown", "deletion_safe": False,
        "cross_node_visibility_proven": False, "snapshot_visibility_proven": False,
        "evidence_ids": [], "scope": "local-storage-permission-scoped-candidates-only",
    }
    if secret is None or not isinstance(secret, bytes) or len(secret) < 16:
        return out, []
    storage_rec = records.get("node-storage")
    if not isinstance(storage_rec, dict) or storage_rec.get("status") != "ok" or storage_rec.get("truncated"):
        return out, []
    try:
        listed = json.loads(storage_rec.get("_stdout", ""))
        if isinstance(listed, dict) and set(listed) == {"data"}:
            listed = listed["data"]
    except (ValueError, TypeError):
        return out, []
    if not isinstance(listed, list) or len(listed) > 128:
        return out, []
    expected: set[tuple[str, str]] = set()
    for item in listed:
        if not isinstance(item, dict) or not isinstance(item.get("storage"), str):
            return out, []
        name = item["storage"]
        if not STORAGE.fullmatch(name):
            return out, []
        contents = {value.strip() for value in str(item.get("content") or "").split(",")}
        for kind in ("images", "rootdir"):
            if (kind in contents and
                    str(item.get("active", "1")).lower() not in ("0", "false")):
                expected.add((name, kind))
    out["storage_inventories_expected"] = len(expected)
    if not expected:
        out["reference_coverage"] = "no-eligible-active-storages-observed"
        return out, []
    out["evidence_ids"].append(storage_rec["id"])
    seen: set[str] = set()
    for guest in guests[:1024]:
        if not isinstance(guest, dict):
            continue
        conf = guest.get("config")
        if not isinstance(conf, dict):
            continue
        for key, val in conf.items():
            if not DISK.fullmatch(str(key)) or not isinstance(val, str):
                continue
            selector = val.split(",", 1)[0].strip()
            if VOLID.fullmatch(selector):
                seen.add(_fingerprint(secret, selector))
                if str(key).startswith("unused"):
                    out["detached_config_references"] += 1
    out["guest_disk_references"] = len(seen)
    observed: dict[str, dict[str, Any]] = {}
    partial = len(guests) > 1024 or any(
        not isinstance(g, dict) or not isinstance(g.get("config"), dict)
        or g.get("config_status") != "ok" for g in guests)
    for name, kind in sorted(expected):
        rec = records.get("volume-content-" + kind + "-" + name)
        if isinstance(rec, dict) and isinstance(rec.get("id"), str):
            out["evidence_ids"].append(rec["id"])
        if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("truncated"):
            partial = True
            continue
        try:
            data = json.loads(rec.get("_stdout", ""))
        except (TypeError, ValueError):
            partial = True
            continue
        if (not isinstance(data, dict) or data.get("storage") != name or
                data.get("content") != kind or not isinstance(data.get("items"), list)
                or len(data["items"]) > 1200):
            partial = True
            continue
        out["storage_inventories_observed"] += 1
        for item in data["items"]:
            if (not isinstance(item, dict) or
                    item.get("content") != kind or
                    not re.fullmatch(r"[0-9a-f]{64}", str(item.get("volume_hash") or ""))):
                partial = True
                continue
            if item["volume_hash"] in observed:
                partial = True
                continue
            observed[item["volume_hash"]] = item
    out["volumes_visible"] = len(observed)
    # PVE API2/Storage/Content.pm exposes an optional parent volume ID for
    # linked clones. A parent volume can be retained without being mounted
    # by any current guest config. No guest snapshot references are proven.
    parents = {str(item.get("parent_hash")) for item in observed.values()
               if isinstance(item.get("parent_hash"), str) and
               re.fullmatch(r"[0-9a-f]{64}", item["parent_hash"])}
    out["linked_clone_parent_references"] = len(parents)
    out["linked_parent_volumes_visible"] = len(parents & set(observed))
    candidates = sorted(
        [{"volume_hash": h[:16], "content": obj.get("content"),
          "reason": "not-listed-in-visible-guest-disk-config"}
         for h, obj in observed.items() if h not in seen and h not in parents],
        key=lambda x: x["volume_hash"])
    out["unreferenced_candidate_total"] = len(candidates)
    out["unreferenced_candidates"] = candidates[:100]
    out["status"] = "partial" if partial else "observed-local-only"
    out["reference_coverage"] = "partial" if partial else "visible-local-configs"
    findings = []
    if out["unreferenced_candidates"]:
        findings.append({
            "rule_id": "PVE_UNREFERENCED_VOLUME_CANDIDATE", "severity": "unknown",
            "title": "Visible storage volumes without matching visible guest disk references",
            "detail": f"{out['unreferenced_candidate_total']} candidates (max 100 shown); may belong to snapshots, replicas, hidden guests or other nodes; NEVER delete from this finding",
            "target": "storage/volume-reference-audit",
            "evidence_ids": out["evidence_ids"][:128], "source": "native:p0-volume-assurance",
        })
    return out, findings
