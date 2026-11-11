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


def import_lynis_report(spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse an existing Lynis lynis-report.dat, without invoking Lynis.

    Supported repeated entries: warning[]=ID|text|details|solution|
    and suggestion[]=ID|text|details|solution|.
    """
    import re
    from .evidence import redact
    if "=" not in spec:
        raise ValueError("Lynis adapter expects NAME=/absolute/lynis-report.dat")
    name, src = spec.split("=", 1)
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError("Invalid Lynis adapter name")
    path = Path(src)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("Lynis report must be a regular absolute file")
    size = path.stat().st_size
    if size > MAX_ADAPTER:
        raise ValueError("Lynis report exceeds 1MB limit")
    content = path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    entries = content.decode("utf-8", "replace").splitlines()
    if len(entries) > 30_000:
        raise ValueError("Lynis report has too many lines")
    findings = []
    index = None
    version = "unknown"
    for line in entries:
        if line.startswith("hardening_index="):
            value = line.split("=", 1)[1]
            if value.isdigit() and 0 <= int(value) <= 100:
                index = int(value)
        elif line.startswith("lynis_version="):
            version = redact(line.split("=", 1)[1])[:60]
        elif line.startswith(("warning[]=", "suggestion[]=")):
            kind, value = line.split("=", 1)
            bits = value.split("|", 4)
            if len(bits) < 2 or not re.fullmatch(r"[A-Z]{2,12}-[0-9]{2,8}", bits[0]):
                continue
            fid, title = bits[0], redact(bits[1].strip())[:160]
            detail = redact(bits[2].strip())[:400] if len(bits) > 2 else ""
            findings.append({
                "rule_id": f"LYNIS_{kind.split('[')[0].upper()}_{fid}",
                "severity": "warning" if kind.startswith("warning") else "info",
                "title": f"Lynis {fid}: {title}",
                "detail": detail or "See original Lynis audit log for supporting test execution",
                "target": f"lynis:{name}",
                "evidence_ids": [],
                "source": f"external:lynis:{name}:unverified",
            })
            if len(findings) >= 1000:
                break
    if index is None and version == "unknown" and not findings:
        raise ValueError("No supported Lynis metadata or findings detected")
    evidence = store.record("adapter", f"lynis-{name}",
        ["import-lynis-report", name], "ok",
        f"source_sha256={digest}; size={size}; version={version}; hardening_index={index}",
        "", 0, 0.0, 1024)
    for item in findings:
        item["evidence_ids"] = [evidence["id"]]
    return findings, {
        "name": name, "kind": "lynis", "version": version,
        "hardening_index": index, "source_sha256": digest,
        "evidence_id": evidence["id"], "imported": len(findings),
        "trust": "unverified-third-party",
    }
