"""Optional offline osquery package-only JSON result import (no SQL execution).

The operator must export only SELECT name, version FROM deb_packages,
or an equivalent read-only OS package query. This adapter neither verifies
the SQL run nor treats absent packages as an absence of vulnerabilities.
"""
from __future__ import annotations
from .direct_evidence import record_direct
import hashlib
import json
from pathlib import Path
import re
from typing import Any
from .safeio import read_regular_bounded

LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}\Z")


def import_osquery_packages(spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    if "=" not in spec:
        raise ValueError("OSQuery package spec must be LABEL=/absolute/packages.json")
    label, filename = spec.split("=", 1)
    if not LABEL.fullmatch(label):
        raise ValueError("Invalid osquery package inventory label")
    raw = read_regular_bounded(Path(filename), 1_000_000, min_bytes=2)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("osquery output must be JSON") from exc
    if not isinstance(payload, list) or len(payload) > 10000:
        raise ValueError("osquery packages must be a bounded JSON row array")
    identifiers: list[str] = []
    seen = set()
    for row in payload:
        if not isinstance(row, dict) or set(row) != {"name", "version"}:
            raise ValueError("osquery output must contain only name/version columns")
        name, version = row["name"], row["version"]
        if any(not isinstance(x, str) or not 1 <= len(x) <= 200 for x in (name, version)):
            raise ValueError("Invalid package name/version shape")
        # Avoid persisting operator-defined package strings that may include
        # credentials, private paths or executable command lines.
        digest = hashlib.sha256((name + "\0" + version).encode()).hexdigest()[:20]
        if digest not in seen:
            seen.add(digest)
            identifiers.append(digest)
    projected = {
        "schema": "osquery-package-rows-v1",
        "package_rows": len(payload),
        "distinct_package_version_hashes": sorted(identifiers),
        "status": "external-unverified",
        "scope": "package name/version rows only; no SQL/process/network arguments saved",
    }
    source_digest = hashlib.sha256(raw).hexdigest()
    rec = record_direct(store, "external-security", "osquery-" + label,
        ["import-osquery-package-rows", label], "ok",
        json.dumps({"source_sha256": source_digest,
                    "rows": len(payload), "distinct_rows": len(identifiers),
                    "trust": "external-unverified"}),
        "", 0, 0.0, 1000)
    projected["evidence_id"] = rec["id"]
    findings = [{
        "rule_id": "OSQUERY_PACKAGE_SCOPE_UNVERIFIED",
        "severity": "unknown", "title": "osquery package inventory externally supplied",
        "detail": "Package metadata has no independently verified query/host provenance or CVE assessment; an empty list does not prove no packages or vulnerabilities",
        "target": "osquery/" + label, "evidence_ids": [rec["id"]],
        "source": "external:osquery:unverified",
    }]
    return findings, {
        "kind": "osquery", "name": label, "imported": len(payload),
        "source_sha256": source_digest, "evidence_id": rec["id"],
        "trust": "external-unverified", "raw_data_saved": False}, projected
