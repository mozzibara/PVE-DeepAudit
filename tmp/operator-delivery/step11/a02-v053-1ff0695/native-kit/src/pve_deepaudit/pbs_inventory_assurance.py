"""Strict PBS 4.2 inventory GET paths and bounded non-identifying projections.

The source of truth is the PBS 4.2 router: GET /admin/datastore,
GET /admin/datastore/{store}/status, /groups, /files and /namespace.
Only explicitly enabled HTTPS inventory queries are dispatched.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit

STORE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
NAMESPACE = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,63})(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){0,6}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,160}\Z")
STAMP = re.compile(r"[1-9][0-9]{8,11}\Z")
_TYPES = {"vm", "ct", "host"}
MAX_LIST = 2048


def is_safe_inventory_path(value: str) -> bool:
    """Exact GET grammar; reject arbitrary query options, traversal, downloads."""
    if not isinstance(value, str) or len(value) > 600 or "#" in value:
        return False
    if value == "admin/datastore":
        return True
    match = re.fullmatch(
        r"admin/datastore/([A-Za-z0-9][A-Za-z0-9_.-]{0,100})/(status|groups|files|namespace)(?:\?(.*))?",
        value)
    if not match:
        return False
    store, action, query = match.groups()
    if action == "status":
        return query is None
    if action == "groups":
        if query is None:
            return True
    if action == "namespace":
        if query is None:
            return True
    if query is None:
        return False
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return False
    if len({key for key, _ in pairs}) != len(pairs):
        return False
    opts = dict(pairs)
    if action == "groups":
        return set(opts) == {"ns"} and bool(NAMESPACE.fullmatch(opts["ns"]))
    if action == "namespace":
        return (set(opts) in ({"max-depth"}, {"parent", "max-depth"})
                and opts["max-depth"] == "1"
                and ("parent" not in opts or bool(NAMESPACE.fullmatch(opts["parent"]))))
    if action == "files":
        if set(opts) not in ({"backup-type", "backup-id", "backup-time"},
                             {"backup-type", "backup-id", "backup-time", "ns"}):
            return False
        return (opts["backup-type"] in _TYPES and
                bool(IDENTIFIER.fullmatch(opts["backup-id"])) and
                bool(STAMP.fullmatch(opts["backup-time"])) and
                ("ns" not in opts or bool(NAMESPACE.fullmatch(opts["ns"]))))
    return False


def safe_datastores(data: Any) -> list[str] | None:
    if not isinstance(data, list) or len(data) > 32:
        return None
    stores: list[str] = []
    for row in data:
        if not isinstance(row, dict) or not isinstance(row.get("store"), str):
            return None
        store = row["store"]
        if not STORE.fullmatch(store) or store in stores:
            return None
        stores.append(store)
    return stores


def project_status(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, dict) or len(data) > 100:
        return None
    out: dict[str, Any] = {"scope": "permission-filtered-datastore-GET"}
    for key in ("total", "used", "avail"):
        val = data.get(key)
        if type(val) is int and 0 <= val <= 2**64:
            out[key] = val
    out["capacity_visible"] = any(out.get(k, 0) > 0 for k in ("total", "used", "avail"))
    # Zero size can mean restricted permission, not an empty datastore.
    out["all_acl_paths_visible_proven"] = False
    out["restore_proven"] = False
    return out


def project_groups(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, list) or len(data) > MAX_LIST:
        return None
    kinds = {name: 0 for name in _TYPES}
    known_snapshots = 0
    missing_counts = 0
    for row in data:
        if not isinstance(row, dict) or row.get("backup-type") not in _TYPES:
            return None
        kinds[row["backup-type"]] += 1
        count = row.get("backup-count")
        if type(count) is int and 0 <= count <= 1_000_000:
            known_snapshots += count
        else:
            # Unknown per-group count must not become a false zero. The
            # caller may still use the count of permission-visible groups.
            missing_counts += 1
    return {"visible_groups": len(data), "type_counts": kinds,
            "reported_snapshots": known_snapshots if missing_counts == 0 else None,
            "known_reported_snapshots": known_snapshots,
            "groups_with_unknown_backup_count": missing_counts,
            "snapshot_count_complete": missing_counts == 0,
            "scope": "caller-visible-namespace-only-no-ownership-proof",
            "all_namespaces_visible_proven": False}


def project_files(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, list) or len(data) > 256:
        return None
    categories = {"fidx": 0, "didx": 0, "blob": 0, "log": 0, "other": 0}
    bytes_reported = 0
    manifest_seen = False
    for item in data:
        if not isinstance(item, dict):
            return None
        filename = item.get("filename")
        if not isinstance(filename, str) or len(filename) > 255:
            return None
        category = (filename.rsplit(".", 1)[-1].lower()
                    if "." in filename else "other")
        if category not in categories:
            category = "other"
        categories[category] += 1
        manifest_seen = manifest_seen or filename == "index.json.blob"
        size = item.get("size")
        if size is not None:
            if type(size) is not int or not 0 <= size <= 2**64:
                return None
            bytes_reported += size
    return {"visible_files": len(data), "archive_types": categories,
            "bytes_reported": bytes_reported, "manifest_listed": manifest_seen,
            "content_verified": False, "restore_proven": False,
            "scope": "metadata-only-filenames-discarded"}


def project_namespaces(data: Any) -> dict[str, Any] | None:
    if not isinstance(data, list) or len(data) > MAX_LIST:
        return None
    for row in data:
        if not isinstance(row, dict) or not isinstance(row.get("ns"), str):
            return None
    return {"visible_namespaces": len(data), "depth": 1,
            "recursive_coverage_proven": False,
            "scope": "caller-visible-immediate-namespaces-only"}


def file_query(store: str, namespace: str, row: dict[str, Any]) -> str | None:
    if not STORE.fullmatch(store) or (namespace and not NAMESPACE.fullmatch(namespace)):
        return None
    typ, ident, timestamp = (row.get("backup-type"),
                              row.get("backup-id"), row.get("backup-time"))
    if (typ not in _TYPES or not isinstance(ident, str) or
            not IDENTIFIER.fullmatch(ident) or type(timestamp) is not int or
            not STAMP.fullmatch(str(timestamp))):
        return None
    path = (f"admin/datastore/{store}/files?backup-type={typ}"
            f"&backup-id={quote(ident, safe='')}&backup-time={timestamp}")
    if namespace:
        path += "&ns=" + quote(namespace, safe="/")
    return path if is_safe_inventory_path(path) else None
