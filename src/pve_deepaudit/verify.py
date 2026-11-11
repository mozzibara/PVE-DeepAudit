"""Offline evidence integrity verification; no commands or network activity."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from typing import Any


def verify_run(run_dir: Path) -> dict[str, Any]:
    root = run_dir.expanduser().resolve(strict=True)
    report_path = root / "report.json"
    evidence_dir = root / "evidence"
    if report_path.is_symlink() or evidence_dir.is_symlink():
        raise ValueError("Refusing symlinked report or evidence directory")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("evidence_manifest"), list):
        raise ValueError("Invalid audit report manifest")
    problems: list[str] = []
    ids: set[str] = set()
    for index, entry in enumerate(report["evidence_manifest"]):
        if not isinstance(entry, dict):
            problems.append(f"manifest[{index}]: not an object")
            continue
        eid = str(entry.get("id", ""))
        rel = str(entry.get("path", ""))
        if not eid.isdecimal() or eid in ids or rel != f"evidence/{eid}.json":
            problems.append(f"manifest[{index}]: duplicate/invalid ID or path")
            continue
        ids.add(eid)
        file = evidence_dir / f"{eid}.json"
        if file.is_symlink() or not file.is_file():
            problems.append(f"{eid}: evidence missing or symlink")
            continue
        if file.stat().st_size > 1_000_000:
            problems.append(f"{eid}: evidence unexpectedly large")
            continue
        data = file.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
            problems.append(f"{eid}: SHA-256 mismatch")
            continue
        try:
            body = json.loads(data)
            if body.get("id") != eid or body.get("status") != entry.get("status"):
                problems.append(f"{eid}: evidence metadata disagrees with manifest")
        except (ValueError, AttributeError):
            problems.append(f"{eid}: invalid JSON body")
    for index, finding in enumerate(report.get("findings", [])):
        if not isinstance(finding, dict):
            problems.append(f"finding[{index}]: malformed")
            continue
        for eid in finding.get("evidence_ids", []):
            if str(eid) not in ids:
                problems.append(f"finding[{index}]: missing evidence ID {eid}")
    return {"ok": not problems, "verified": len(ids),
            "problems": problems, "note": "Integrity of saved files only; not proof of host health"}
