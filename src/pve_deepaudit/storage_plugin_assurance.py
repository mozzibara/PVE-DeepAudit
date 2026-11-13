"""Official pve-storage plugin-scoped evidence without deletion claims.

PVE/API2/Storage/Status.pm returns only permission-visible stores. Its
'active'/'enabled'/'shared' metadata describes one node, not all cluster
references, filesystem integrity or safe deletion.
"""
from __future__ import annotations
import json
import re
from typing import Any

TYPES = frozenset({
    "dir", "nfs", "cifs", "lvm", "lvmthin", "zfspool", "zfs", "btrfs", "pbs",
    "rbd", "cephfs", "iscsi", "iscsidirect", "esxi", "glusterfs",
})
# Verified against PBSPlugin.pm, LvmThinPlugin.pm, ZFSPoolPlugin.pm,
# and DirPlugin.pm plugindata(). Unknown plugin types are not inferred.
CONTENT_RULES = {
    "pbs": frozenset({"backup", "none"}),
    "lvmthin": frozenset({"images", "rootdir"}),
    "zfspool": frozenset({"images", "rootdir"}),
    "dir": frozenset({"images", "rootdir", "vztmpl", "iso", "backup",
                       "snippets", "none", "import"}),
}
STORAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
SLOT = re.compile(r"(?:scsi|sata|virtio|ide|mp|unused)[0-9]{1,3}|rootfs|efidisk0|tpmstate0\Z")


def _get(records: dict[str, dict[str, Any]], name: str) -> Any:
    rec = records.get(name)
    if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("truncated"):
        return None
    try:
        data = json.loads(rec.get("_stdout", ""))
        return data.get("data") if isinstance(data, dict) and set(data) == {"data"} else data
    except (ValueError, TypeError):
        return None


def plugin_scope_assurance(
    records: dict[str, dict[str, Any]], guests: list[dict[str, Any]]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Detect guest references to *explicitly* inactive node stores.

    Missing entries and absent optional flags are UNKNOWN, not errors.
    The evidence is scoped to caller-visible node API, not global storage.
    """
    summary = {"status": "unknown", "stores_visible": 0, "types": {},
               "guest_storage_references": 0, "inactive_referenced_stores": 0,
               "backup_only_disk_reference_stores": 0,
               "incompatible_declared_content_stores": 0,
               "lvmthin_clone_lineage_proven": False,
               "unrecognized_plugins": 0, "unknown_activation": 0,
               "full_cluster_visibility_proven": False,
               "orphan_deletion_safe": False,
               "plugin_capabilities_proven": False,
               "evidence_ids": [], "scope": "caller-visible-single-node-storage-plugins"}
    node = _get(records, "node-storage")
    if not isinstance(node, list) or len(node) > 256:
        return summary, []
    rec = records["node-storage"]
    if isinstance(rec.get("id"), str):
        summary["evidence_ids"].append(rec["id"])
    cfg = _get(records, "cluster-storage-config")
    if isinstance(cfg, list) and isinstance(records.get("cluster-storage-config", {}).get("id"), str):
        summary["evidence_ids"].append(records["cluster-storage-config"]["id"])
    observed: dict[str, dict[str, Any]] = {}
    incompatible_count = 0
    backup_only: set[str] = set()
    for item in node:
        if not isinstance(item, dict):
            return summary, []
        name, kind = item.get("storage"), item.get("type")
        if not isinstance(name, str) or not STORAGE.fullmatch(name) or name in observed:
            return summary, []
        kind = kind.lower() if isinstance(kind, str) else "unknown"
        if kind not in TYPES:
            kind = "unknown"
            summary["unrecognized_plugins"] += 1
        summary["types"][kind] = summary["types"].get(kind, 0) + 1
        observed[name] = item
        content = item.get("content")
        if kind in CONTENT_RULES and isinstance(content, str):
            advertised = {v.strip() for v in content.split(",")}
            if advertised and not advertised.issubset(CONTENT_RULES[kind]):
                incompatible_count += 1
        if kind == "pbs":
            backup_only.add(name)
    summary["stores_visible"] = len(observed)
    refs: set[str] = set()
    for guest in guests[:1024]:
        if not isinstance(guest, dict) or guest.get("config_status") != "ok":
            continue
        config = guest.get("config")
        if not isinstance(config, dict):
            continue
        for key, value in config.items():
            if not isinstance(key, str) or not SLOT.fullmatch(key) or not isinstance(value, str):
                continue
            selector = value.split(",", 1)[0].strip()
            if ":" not in selector:
                continue
            name = selector.split(":", 1)[0]
            if STORAGE.fullmatch(name):
                refs.add(name)
    summary["guest_storage_references"] = len(refs)
    summary["incompatible_declared_content_stores"] = incompatible_count
    summary["backup_only_disk_reference_stores"] = len(refs & backup_only)
    inactive = sorted(name for name in refs if name in observed
                      and observed[name].get("active") in (0, False, "0"))
    summary["inactive_referenced_stores"] = len(inactive)
    summary["unknown_activation"] = sum(
        1 for name in refs if name not in observed
        or observed[name].get("active") not in (0, 1, True, False, "0", "1"))
    summary["status"] = "observed-node-only"
    findings = []
    if incompatible_count:
        findings.append({"rule_id": "PVE_STORAGE_PLUGIN_CONTENT_UNEXPECTED",
            "severity": "unknown", "title": "Storage content differs from pinned plugin capabilities",
            "detail": f"{incompatible_count} visible store(s) advertise content types outside selected official plugin plugindata; verify installed backend/version before treating this as misconfiguration",
            "target": "storage/plugin-content", "evidence_ids": summary["evidence_ids"],
            "source": "native:official-storage-plugin-status"})
    if refs & backup_only:
        findings.append({"rule_id": "PVE_GUEST_DISK_BACKUP_ONLY_STORAGE_REFERENCE",
            "severity": "warning", "title": "Guest disk references backup-only PBS storage",
            "detail": f"{len(refs & backup_only)} caller-visible guest disk storage references use a PBS backup-only plugin; verify source configuration and visibility",
            "target": "storage/plugin-content", "evidence_ids": summary["evidence_ids"],
            "source": "native:official-storage-plugin-status"})
    if inactive:
        findings.append({"rule_id": "PVE_REFERENCED_STORAGE_EXPLICITLY_INACTIVE",
            "severity": "warning", "title": "Guest references inactive node storage",
            "detail": f"{len(inactive)} referenced storage(s) have active=false in caller-visible node metadata; no volume or deletion inference",
            "target": "storage/plugin-runtime", "evidence_ids": summary["evidence_ids"],
            "source": "native:official-storage-plugin-status"})
    return summary, findings
