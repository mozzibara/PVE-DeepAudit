"""Read-only /proc/mdstat RAID state and sync-progress observations.

This module does not mutate arrays, run mdadm operations or equate
resync/check activity with a failure. Missing members remain a separate
critical health finding in the existing storage checks.
"""
from __future__ import annotations

import re
from typing import Any


HEADER = re.compile(r"^(md[0-9]+)\s*:\s*(active|inactive)\b(.*)$")
MEMBER = re.compile(r"^[^\s\[\]]+\[\d+\]((?:\([A-Za-z]\))*)$")
SYNC = re.compile(
    r"\b(recovery|resync|reshape|check|repair)\s*=\s*"
    r"(\d+(?:\.\d+)?)%\s*\((\d+)/(\d+)\)",
    re.IGNORECASE,
)
PENDING = re.compile(r"\b(resync|recovery)\s*=\s*(DELAYED|PENDING)\b", re.I)


def mdraid_metrics(records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    rec = records.get("mdstat")
    result = {
        "status": "unknown", "arrays": [],
        "evidence_id": rec.get("id") if isinstance(rec, dict) else None,
        "source": "kernel:/proc/mdstat",
    }
    if (not isinstance(rec, dict) or rec.get("status") != "ok"
            or rec.get("truncated") or not isinstance(rec.get("_stdout"), str)):
        return result
    current: dict[str, Any] | None = None
    for line in rec["_stdout"].splitlines():
        match = HEADER.match(line)
        if match:
            name, status, rest = match.groups()
            level_match = re.search(r"\b(raid[0-9]+|linear|multipath)\b", rest)
            flags = []
            for token in rest.split():
                m = MEMBER.fullmatch(token)
                if m:
                    flags.append(m.group(1))
            current = {
                "device": "/dev/" + name, "state": status,
                "level": level_match.group(1) if level_match else None,
                "members_seen": len(flags),
                "members_failed": sum("(F)" in x for x in flags),
                "members_spare": sum("(S)" in x for x in flags),
                "members_write_mostly": sum("(W)" in x for x in flags),
                "required": None, "in_sync": None, "degraded": None,
                "member_bitmap": None, "action": None, "action_state": None,
                "progress_percent": None, "speed_kib_per_s": None,
                "evidence_id": rec.get("id"),
            }
            result["arrays"].append(current)
            continue
        # Empty or unindented lines end the previous array section.
        if not line.startswith((" ", "\t")):
            current = None
            continue
        if current is None:
            continue
        counts = re.search(r"\[(\d+)/(\d+)\]\s+\[([U_]+)\]", line)
        if counts:
            required, in_sync, bitmap = counts.groups()
            current["required"] = int(required)
            current["in_sync"] = int(in_sync)
            current["member_bitmap"] = bitmap[:128]
            current["degraded"] = (
                max(0, int(required) - int(in_sync))
                if len(bitmap) == int(required) else None
            )
        action = SYNC.search(line)
        if action:
            name, pct, finished, total = action.groups()
            percentage = float(pct)
            if 0 <= percentage <= 100 and int(total) > 0 and int(finished) <= int(total):
                current["action"] = name.lower()
                current["action_state"] = "active"
                current["progress_percent"] = percentage
                speed = re.search(r"\bspeed=(\d+)K/sec\b", line)
                if speed:
                    current["speed_kib_per_s"] = int(speed.group(1))
            continue
        wait = PENDING.search(line)
        if wait:
            current["action"] = wait.group(1).lower()
            current["action_state"] = wait.group(2).lower()
    # A successful cat with arbitrary text is not a valid /proc/mdstat
    # observation. Explicit kernel section markers or an actual parsed md
    # array are needed even when the correct result is an empty array list.
    if result["arrays"] or re.search(
        r"(?m)^\s*(?:Personalities\s*:|unused devices\s*:)",
        rec["_stdout"],
    ):
        result["status"] = "observed"
    return result


def mdraid_checks(metric: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    for array in metric.get("arrays", []):
        name = array["device"]
        ref = [array["evidence_id"]] if array.get("evidence_id") else []
        if array["state"] == "inactive":
            findings.append({
                "rule_id": "MD_ARRAY_INACTIVE", "severity": "warning",
                "title": "An md array is explicitly inactive",
                "detail": f"{name}: mdstat reports inactive; verify whether this is a retired/unused device",
                "target": name, "evidence_ids": ref, "source": "native:deterministic",
            })
        if array.get("action"):
            operation = array["action"]
            progress = array.get("progress_percent")
            info = (f"{progress:.1f}% complete" if progress is not None
                    else f"operation {array.get('action_state') or 'status unknown'}")
            findings.append({
                "rule_id": "MD_ARRAY_MAINTENANCE", "severity": "info",
                "title": "md RAID synchronization or verification observed",
                "detail": f"{name}: {operation}, {info}; an ongoing check or recovery is not itself a disk failure",
                "target": name, "evidence_ids": ref, "source": "native:deterministic",
            })
    return findings
