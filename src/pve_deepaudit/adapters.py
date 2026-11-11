"""Untrusted external JSON adapter. Imports findings, never executes third-party code."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

MAX_ADAPTER = 1_000_000
SEVERITIES = {"critical", "warning", "info", "unknown"}


def import_findings(spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if "=" not in spec:
        raise ValueError("Adapter must be NAME=/absolute/path.json")
    name, path = spec.split("=", 1)
    if not name.replace("-", "").replace("_", "").isalnum() or not name:
        raise ValueError("Invalid adapter name")
    source = Path(path)
    if not source.is_absolute() or source.is_symlink() or not source.is_file():
        raise ValueError("Adapter input must be a regular, absolute JSON file (not symlink)")
    if source.stat().st_size > MAX_ADAPTER:
        raise ValueError("Adapter file exceeds 1MB limit")
    raw = source.read_bytes()
    value = json.loads(raw)
    if not isinstance(value, dict) or not isinstance(value.get("findings"), list):
        raise ValueError("Adapter JSON must contain a findings array")
    items = value["findings"]
    if len(items) > 1000:
        raise ValueError("Too many adapter findings")
    # Capture provenance without storing arbitrary third-party raw output by default.
    original_hash = hashlib.sha256(raw).hexdigest()
    rec = store.record("adapter", name, ["import-json", name], "ok",
                       f"source_sha256={original_hash}; size={len(raw)}",
                       "", 0, 0.0, 1000)
    results = []
    for item in items:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "unknown")).lower()
        if severity not in SEVERITIES:
            severity = "unknown"
        results.append({
            "severity": severity,
            "title": str(item.get("title", "External finding"))[:160],
            "detail": str(item.get("detail", ""))[:1000],
            "evidence_ids": [rec["id"]],
            "source": f"external:{name}:unverified",
        })
    return results, {"name": name, "source_sha256": original_hash,
                     "evidence_id": rec["id"], "imported": len(results),
                     "trust": "unverified-third-party"}
