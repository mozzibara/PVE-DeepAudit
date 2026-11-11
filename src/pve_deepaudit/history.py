"""Conservative longitudinal report comparison.

A disappeared finding is 'not-observed', never automatically 'resolved'.
No Proxmox commands or network traffic are used by this module.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
import json
from typing import Any


ORDER = {"unknown": 0, "info": 1, "warning": 2, "critical": 3}


def _read(path: Path) -> dict[str, Any]:
    source = path.expanduser().resolve(strict=True)
    if source.is_symlink() or source.stat().st_size > 10_000_000:
        raise ValueError("Comparison report is invalid or too large")
    raw = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != "1":
        raise ValueError("Input must be schema_version=1 report.json")
    return raw


def _key(finding: dict[str, Any]) -> tuple[str, str, str]:
    return (str(finding.get("rule_id") or finding.get("title", "")),
            str(finding.get("target", "host")),
            str(finding.get("source", "native:deterministic")))


def diff_reports(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    prior = {_key(x): x for x in previous.get("findings", []) if isinstance(x, dict)}
    recent = {_key(x): x for x in current.get("findings", []) if isinstance(x, dict)}
    new = [f for key, f in recent.items() if key not in prior]
    disappeared = [f for key, f in prior.items() if key not in recent]
    escalated = [{"from": prior[key], "to": f}
                 for key, f in recent.items()
                 if key in prior and ORDER.get(str(f.get("severity")), 0) >
                 ORDER.get(str(prior[key].get("severity")), 0)]
    prev_cov, curr_cov = previous.get("coverage", {}), current.get("coverage", {})
    regressions = []
    for area in sorted(set(prev_cov) | set(curr_cov)):
        old, now = prev_cov.get(area, {}), curr_cov.get(area, {})
        was = str(old.get("status", "not-collected"))
        is_now = str(now.get("status", "not-collected"))
        if was == "complete" and is_now != "complete":
            regressions.append({"area": area, "from": was, "to": is_now})
        elif old and not now:
            regressions.append({"area": area, "from": was, "to": "not-collected"})
    levels = Counter(str(f.get("severity", "unknown")) for f in current.get("findings", [])
                     if isinstance(f, dict))
    # Only compare devices with a stable serial-derived identity; /dev/sdX can reorder.
    def indexed(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
        disks = report.get("metrics", {}).get("disks", [])
        return {d["identity"]: d for d in disks if isinstance(d, dict) and
                str(d.get("identity", "")).startswith("serial-sha256:")}
    old_disks, new_disks = indexed(previous), indexed(current)
    changes = []
    for key in sorted(set(old_disks) & set(new_disks)):
        old, now = old_disks[key], new_disks[key]
        for group in ("ata_attributes", "nvme"):
            before = old.get(group, {})
            after = now.get(group, {})
            if not isinstance(before, dict) or not isinstance(after, dict):
                continue
            monitored = ("5", "187", "197", "198", "199") if group == "ata_attributes" else (
                "media_errors", "unsafe_shutdowns", "percentage_used")
            for field in monitored:
                prev_value, curr_value = before.get(field), after.get(field)
                if type(prev_value) is int and type(curr_value) is int and curr_value > prev_value:
                    changes.append({
                        "device_identity": key, "current_device": now.get("device"),
                        "metric": f"{group}.{field}", "previous": prev_value,
                        "current": curr_value, "increase": curr_value - prev_value,
                        "evidence_id": now.get("evidence_id"),
                    })
    return {
        "disk_metric_increases": changes,
        "previous_created_at": previous.get("created_at"),
        "current_created_at": current.get("created_at"),
        "new_findings": new,
        "no_longer_observed": disappeared,
        "escalated": escalated,
        "coverage_regressions": regressions,
        "current_severity_counts": dict(levels),
        "warning": ("A finding no longer observed may be hidden by incomplete "
                    "collection. It is not evidence that an issue was remediated."),
    }


def compare_files(old_path: Path, new_path: Path) -> dict[str, Any]:
    return diff_reports(_read(old_path), _read(new_path))
