"""Data-only VM/LXC package/dependency/runtime correlation, never a guest executor.

All detailed output is operator-private and MUST pass a separate projector
before persistence. Do not send package names, versions, environments, service
names or advisory sources to model-facing summaries.
"""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import date
import re
from typing import Any

INPUT_SCHEMA = "pve-deepaudit-guest-packages-v1"
OUTPUT_SCHEMA = "pve-deepaudit-guest-package-assessment-v1"
MAX_PACKAGES = 10000
MAX_EDGES = 60000
MAX_SERVICES = 5000
MAX_ADVISORIES = 5000
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,199}\Z")
ENV = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z")
ADVISORY = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[A-Za-z0-9-]+|OSV-[A-Za-z0-9-]+)\Z")
ECOSYSTEMS = frozenset({"deb", "rpm", "apk", "pypi", "npm"})
STATES = frozenset({"running", "stopped", "failed", "unknown"})
BASIS = frozenset({"verified-file-owner", "verified-runtime-import", "declared-dependency"})
STATUS = frozenset({"affected", "fixed", "not_affected", "unknown"})


def _text(value: Any, regex: re.Pattern[str]) -> bool:
    return type(value) is str and regex.fullmatch(value) is not None


def _key(item: dict) -> tuple[str, str, str]:
    return item["ecosystem"], item["environment"], item["name"]


def _validate(data: Any) -> dict[tuple[str, str, str], dict]:
    if (type(data) is not dict or
            set(data) != {"schema", "inventory_complete", "packages", "services", "advisories"} or
            data["schema"] != INPUT_SCHEMA or type(data["inventory_complete"]) is not bool):
        raise ValueError("Invalid guest inventory contract")
    for key, cap in (("packages", MAX_PACKAGES), ("services", MAX_SERVICES),
                     ("advisories", MAX_ADVISORIES)):
        if type(data[key]) is not list or len(data[key]) > cap:
            raise ValueError("Unbounded guest inventory")
    index: dict[tuple[str, str, str], dict] = {}
    edges = 0
    for row in data["packages"]:
        if (type(row) is not dict or
                set(row) != {"ecosystem", "environment", "name", "version", "dependencies", "direct"} or
                type(row["ecosystem"]) is not str or row["ecosystem"] not in ECOSYSTEMS or
                not _text(row["environment"], ENV) or
                not _text(row["name"], IDENT) or not _text(row["version"], IDENT) or
                type(row["direct"]) is not bool or type(row["dependencies"]) is not list or
                len(row["dependencies"]) > 250 or
                any(not _text(x, IDENT) for x in row["dependencies"])):
            raise ValueError("Invalid package record")
        edges += len(row["dependencies"])
        if edges > MAX_EDGES:
            raise ValueError("Dependency edge limit exceeded")
        ident = _key(row)
        if ident in index:
            raise ValueError("Duplicate package identity")
        index[ident] = row
    for row in data["services"]:
        if (type(row) is not dict or
                set(row) != {"service", "ecosystem", "environment", "package", "state", "basis"} or
                not _text(row["service"], IDENT) or
                type(row["ecosystem"]) is not str or row["ecosystem"] not in ECOSYSTEMS or
                not _text(row["environment"], ENV) or not _text(row["package"], IDENT) or
                type(row["state"]) is not str or row["state"] not in STATES or
                type(row["basis"]) is not str or row["basis"] not in BASIS):
            raise ValueError("Invalid service observation")
    for row in data["advisories"]:
        if (type(row) is not dict or
                set(row) != {"id", "ecosystem", "environment", "package", "version",
                             "status", "source", "database_as_of"} or
                not _text(row["id"], ADVISORY) or
                type(row["ecosystem"]) is not str or row["ecosystem"] not in ECOSYSTEMS or
                not _text(row["environment"], ENV) or
                not _text(row["package"], IDENT) or not _text(row["version"], IDENT) or
                type(row["status"]) is not str or row["status"] not in STATUS or
                not _text(row["source"], IDENT) or
                type(row["database_as_of"]) is not str or
                re.fullmatch(r"\d{4}-\d\d-\d\d", row["database_as_of"]) is None):
            raise ValueError("Invalid external advisory result")
        try:
            date.fromisoformat(row["database_as_of"])
        except ValueError:
            raise ValueError("Impossible advisory database date") from None
    return index


def assess_guest_packages(data: dict[str, Any]) -> dict[str, Any]:
    """Analyze externally supplied evidence without executing or resolving packages.

    This assessment does NOT independently attest the guest or verify scanner
    database freshness/backported distro security fixes.
    """
    index = _validate(data)
    graph = defaultdict(set)
    reverse = defaultdict(set)
    missing = []
    for identity, item in index.items():
        for dep in item["dependencies"]:
            target = (identity[0], identity[1], dep)
            if target in index:
                graph[identity].add(target)
                reverse[target].add(identity)
            else:
                missing.append({"package": identity[2], "dependency": dep,
                                "state": "missing-in-observed-inventory" if
                                data["inventory_complete"] else "unknown-partial-inventory"})
    service_map = defaultdict(list)
    unmatched_services = 0
    for record in data["services"]:
        key = (record["ecosystem"], record["environment"], record["package"])
        if key not in index:
            unmatched_services += 1
        else:
            service_map[key].append({"name": record["service"], "state": record["state"],
                                     "basis": record["basis"],
                                     "trust": "external-unverified"})
    advisories = defaultdict(list)
    unmatched_advisories = 0
    for record in data["advisories"]:
        key = (record["ecosystem"], record["environment"], record["package"])
        if key not in index or record["version"] != index[key]["version"]:
            unmatched_advisories += 1
        else:
            advisories[key].append({"id": record["id"],
                                    "state": "reported-" + record["status"] + "-unverified",
                                    "source": record["source"],
                                    "database_as_of": record["database_as_of"]})
    roots = {key for key, value in index.items() if value["direct"]}
    reachable = set(roots)
    queue = deque(roots)
    while queue:
        for target in graph[queue.popleft()]:
            if target not in reachable:
                reachable.add(target)
                queue.append(target)
    records = []
    for key in sorted(index):
        row = index[key]
        attached = service_map[key]
        running = any(s["state"] == "running" and
                      s["basis"] in {"verified-file-owner", "verified-runtime-import"}
                      for s in attached)
        records.append({
            "ecosystem": key[0], "environment": key[1], "name": key[2],
            "installed_version": row["version"], "direct_declared": row["direct"],
            "transitively_reachable": key in reachable,
            "dependencies_in_inventory": sorted(x[2] for x in graph[key]),
            "reverse_dependency_count": len(reverse[key]),
            "usage": "reported-runtime-use" if running else
                     "service-linked-unverified" if attached else "unknown",
            "services": attached, "advisories": advisories[key],
        })
    return {
        "schema": OUTPUT_SCHEMA, "scope": "single externally supplied guest",
        "input_trust": "external-unverified",
        "inventory_status": ("claimed-complete-not-verified" if data["inventory_complete"]
                             else "partial"),
        "packages_count": len(records),
        "dependency_edges_observed": sum(len(v) for v in graph.values()),
        "missing_dependencies": missing,
        "unmatched_service_records": unmatched_services,
        "unmatched_advisory_records": unmatched_advisories,
        "packages": records,  # PRIVATE; MUST NOT go directly to AI/export.
        "limitations": [
            "No live guest collection or authenticity attestation",
            "No distro-aware version comparison or backport verification",
            "No service absence interpreted as package unused",
            "Advisory source claims externally supplied and unverified",
            "Unknown package environments and incomplete inventory cannot be ruled out",
        ],
    }


def safe_guest_package_summary(result: dict[str, Any]) -> dict[str, Any]:
    """Return only bounded aggregate counts, excluding all package identities."""
    if type(result) is not dict or result.get("schema") != OUTPUT_SCHEMA:
        raise ValueError("Unexpected guest assessment")
    rows = result["packages"]
    return {
        "schema": "pve-deepaudit-guest-package-safe-summary-v1",
        "packages_observed": result["packages_count"],
        "dependency_edges_observed": result["dependency_edges_observed"],
        "missing_or_unknown_dependencies": len(result["missing_dependencies"]),
        "reported_runtime_use": sum(x["usage"] == "reported-runtime-use" for x in rows),
        "external_affected_claims": sum(a["state"] == "reported-affected-unverified"
                                        for x in rows for a in x["advisories"]),
        "inventory_coverage": result["inventory_status"],
        "vulnerability_verification": "external-unverified",
        "guest_internal_coverage_complete": False,
    }
