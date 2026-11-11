"""Read-only recovery-point evidence, per-guest protection, and bounded task proof.

A scheduled job is intent, a completed task is an execution event, and a stored
backup volume is an artifact. None alone proves recoverability.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any


def _get(record: dict[str, Any] | None) -> Any:
    if not record or record.get("status") != "ok" or record.get("truncated"):
        return None
    try:
        obj = json.loads(record.get("_stdout", ""))
    except (ValueError, TypeError):
        return None
    if isinstance(obj, dict) and set(obj) == {"data"}:
        obj = obj["data"]
    return obj


def _int(x: Any) -> int | None:
    if x is None or isinstance(x, bool):
        return None
    try:
        return int(x)
    except (ValueError, TypeError, OverflowError):
        return None


def _emit(rule: str, level: str, title: str, detail: str,
          evidence: list[str], target: str) -> dict[str, Any]:
    return {
        "rule_id": rule, "severity": level, "title": title,
        "detail": detail[:1000], "evidence_ids": list(dict.fromkeys(evidence)),
        "target": target, "source": "native:deterministic",
    }


def _enabled(job: dict[str, Any]) -> bool:
    # Some PVE versions use "enabled", others "disable".
    return (str(job.get("enabled", "1")).lower() not in ("0", "false")
            and str(job.get("disable", "0")).lower() not in ("1", "true"))


def _selection(job: dict[str, Any], vmid: str) -> str:
    """yes, no or unknown: avoid interpreting pool/selection modes as exclusion."""
    if not _enabled(job):
        return "no"
    includes = re.split(r"[\s,;]+", str(job.get("vmid") or "").strip())
    excludes = re.split(r"[\s,;]+", str(job.get("exclude") or "").strip())
    if vmid in excludes:
        return "no"
    if vmid in includes:
        return "yes"
    if str(job.get("all", "0")).lower() in ("1", "true"):
        return "yes"
    if job.get("pool"):
        return "unknown"
    if job.get("selection-mode") in ("pool", "exclude", "all"):
        return "unknown"
    return "no"


def _kind(item: dict[str, Any]) -> str | None:
    subtype = str(item.get("subtype") or item.get("type") or "").lower()
    if subtype in ("qemu", "vm"):
        return "qemu"
    if subtype in ("lxc", "ct"):
        return "lxc"
    volume = str(item.get("volid") or "")
    if re.search(r"(?:/vm/|vzdump-qemu-)", volume):
        return "qemu"
    if re.search(r"(?:/ct/|vzdump-lxc-)", volume):
        return "lxc"
    return None


def _latest_artifacts(records: dict[str, dict[str, Any]]):
    """Return artifact lookup, completeness, and a bounded list of evidence IDs."""
    storage = records.get("node-storage")
    data = _get(storage)
    if not isinstance(data, list):
        return {}, False, [storage["id"]] if storage else [], 0
    expected: list[str] = []
    disabled = 0
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("storage")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name):
            continue
        contents = str(item.get("content", ""))
        if "backup" not in [part.strip() for part in contents.split(",")] and item.get("type") != "pbs":
            continue
        if str(item.get("active", "1")).lower() in ("0", "false"):
            disabled += 1
            continue
        expected.append(name)
    refs = [storage["id"]]
    if not expected:
        return {}, False, refs, disabled
    observed: dict[tuple[str, str], list[dict[str, Any]]] = {}
    complete = disabled == 0
    for name in expected:
        rec = records.get(f"backup-content-{name}")
        content = _get(rec)
        if rec:
            refs.append(rec["id"])
        if not isinstance(content, list):
            complete = False
            continue
        for item in content:
            if not isinstance(item, dict):
                continue
            vmid = _int(item.get("vmid"))
            kind = _kind(item)
            if not vmid or not kind:
                continue
            # Never persist raw volume identifiers, notes, or storage credentials.
            observed.setdefault((kind, str(vmid)), []).append({
                "storage": name,
                "ctime": _int(item.get("ctime")),
                "size": _int(item.get("size")),
                "protected": item.get("protected"),
                "encrypted": item.get("encrypted"),
                "evidence_id": rec["id"],
            })
    return observed, complete, refs, len(expected) + disabled


def _task_results(records: dict[str, dict[str, Any]]):
    task_rec = records.get("backup-tasks")
    data = _get(task_rec)
    if not isinstance(data, list):
        return None, [task_rec["id"]] if task_rec else [], 0, 0, {}
    tasks = sorted((t for t in data if isinstance(t, dict)),
                   key=lambda x: _int(x.get("starttime")) or 0, reverse=True)
    refs = [task_rec["id"]]
    failed = succeeded = 0
    guest_runs: dict[str, str] = {}
    examined = 0
    for task in tasks:
        if task.get("type") not in (None, "vzdump"):
            continue
        upid = task.get("upid")
        if isinstance(upid, str) and re.fullmatch(r"UPID:[A-Za-z0-9_.:@!-]{8,240}", upid) and examined < 8:
            status_rec = records.get(f"backup-task-status-{examined}")
            log_rec = records.get(f"backup-task-log-{examined}")
            examined += 1
        else:
            status_rec = log_rec = None
        status = _get(status_rec)
        if isinstance(status, dict):
            if status_rec:
                refs.append(status_rec["id"])
            exitstatus = status.get("exitstatus", task.get("exitstatus"))
        else:
            exitstatus = task.get("exitstatus")
        exitstr = str(exitstatus).upper() if exitstatus is not None else ""
        if exitstr == "OK":
            succeeded += 1
        elif exitstr.startswith(("ERROR", "FAIL", "ABORT", "TASK ERROR")):
            failed += 1
        # A stopped task with no exit status is unknown, NOT a success.
        log = _get(log_rec)
        if isinstance(log, list):
            if log_rec:
                refs.append(log_rec["id"])
            for entry in log:
                if not isinstance(entry, dict):
                    continue
                line = str(entry.get("t") or "")
                ok = re.search(r"(?i)\bFinished Backup of (?:VM|CT)\s+(\d+)\b", line)
                bad = re.search(r"(?i)\b(?:ERROR:\s*)?Backup of (?:VM|CT)\s+(\d+)\s+failed\b", line)
                if ok:
                    guest_runs[ok.group(1)] = "finished"
                if bad:
                    guest_runs[bad.group(1)] = "failed"
    return tasks, refs, failed, succeeded, guest_runs


def backup_checks(
    records: dict[str, dict[str, Any]],
    guests: list[dict[str, Any]],
    *, max_age_hours: int = 336, now: datetime | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    current = now or datetime.now(timezone.utc)
    current_sec = int(current.timestamp())
    jobs_rec = records.get("backup-jobs")
    jobs = _get(jobs_rec)
    if not isinstance(jobs, list):
        findings.append(_emit("BACKUP_JOBS_UNKNOWN", "unknown",
            "Backup schedules unavailable", "Schedule collection failed or returned an unknown format",
            [jobs_rec["id"]] if jobs_rec else [], "backup"))
    active_jobs = [j for j in jobs if isinstance(j, dict)] if isinstance(jobs, list) else []
    artifacts, complete, artifact_refs, storage_count = _latest_artifacts(records)
    if not complete:
        findings.append(_emit("BACKUP_ARTIFACT_COVERAGE_UNKNOWN", "unknown",
            "Backup storage inventory incomplete",
            f"Enumerated {storage_count} candidate backup storages; unavailable/offline storage or missing metadata may hide recovery points",
            artifact_refs, "backup"))
    tasks, task_refs, failures, successes, guest_runs = _task_results(records)
    if tasks is None:
        findings.append(_emit("BACKUP_HISTORY_UNKNOWN", "unknown",
            "Recent vzdump execution history unavailable",
            "Task query failed; backup success cannot be inferred", task_refs, "backup"))
    else:
        if failures:
            findings.append(_emit("BACKUP_RECENT_FAILURE", "warning",
                "Recent vzdump tasks failed",
                f"{failures} failed task(s) in collected bounded history", task_refs, "backup"))
        if not successes:
            findings.append(_emit("BACKUP_RECENT_SUCCESS_UNVERIFIED", "unknown",
                "Recent successful vzdump task not verified",
                "No explicit exitstatus=OK in bounded history; this does not prove no backup exists",
                task_refs, "backup"))
    for guest in guests:
        vmid = str(guest.get("vmid", ""))
        kind = str(guest.get("type", ""))
        target = f"{kind}/{vmid}"
        if isinstance(jobs, list):
            selection = [_selection(job, vmid) for job in active_jobs]
            if "yes" not in selection:
                if "unknown" in selection:
                    findings.append(_emit("BACKUP_POLICY_AMBIGUOUS", "unknown",
                        "Backup job scope includes pool-based selection",
                        f"{target}: unable to determine eligibility from static job fields",
                        [jobs_rec["id"]], target))
                else:
                    findings.append(_emit("BACKUP_POLICY_GAP", "warning",
                        "No scheduled backup job selected for guest",
                        f"{target}: manual or externally managed backups may still exist",
                        [jobs_rec["id"]], target))
        volumes = artifacts.get((kind, vmid), [])
        if complete and not volumes:
            findings.append(_emit("BACKUP_ARTIFACT_MISSING", "warning",
                "Guest has no observed backup artifact",
                f"{target}: no backup artifact found in all enumerated online backup storages",
                artifact_refs, target))
        elif volumes:
            dated = [v for v in volumes if v.get("ctime") is not None and
                     0 < v["ctime"] <= current_sec]
            if not dated:
                findings.append(_emit("BACKUP_TIMESTAMP_UNKNOWN", "unknown",
                    "Guest backups lack usable timestamp",
                    f"{target}: found {len(volumes)} artifact(s), no reliable age",
                    list(dict.fromkeys(v["evidence_id"] for v in volumes)), target))
            else:
                latest = max(dated, key=lambda v: v["ctime"])
                age_hours = (current_sec - latest["ctime"]) / 3600
                if max_age_hours > 0 and age_hours > max_age_hours:
                    findings.append(_emit("BACKUP_ARTIFACT_STALE", "warning",
                        "Latest guest backup older than configured threshold",
                        f"{target}: latest observed backup is {age_hours:.1f} h old (limit {max_age_hours} h), storage={latest['storage']}",
                        [latest["evidence_id"]], target))
        if guest_runs.get(vmid) == "failed":
            findings.append(_emit("BACKUP_GUEST_LOG_FAILURE", "warning",
                "Guest backup failed in recent task log",
                f"{target}: failure marker in bounded vzdump task log", task_refs, target))
    return findings
