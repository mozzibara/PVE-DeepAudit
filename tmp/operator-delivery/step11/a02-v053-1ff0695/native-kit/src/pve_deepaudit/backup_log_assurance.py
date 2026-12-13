"""F08 P1: evidence-linked, bounded per-guest vzdump log verdicts.

The task's sanitized UPID digest must match its status/log detail record.
A projected "Finished Backup" line is not proof of a retained backup or
restorability. Missing log or task terminal status always stays UNKNOWN.
"""
from __future__ import annotations

import re
from typing import Any
from .backup import _get

_SHA = re.compile(r"[0-9a-f]{64}\Z")
_EVENT = re.compile(r"(Finished Backup of|Backup of) (VM|CT) ([1-9][0-9]{0,9})( failed)?\Z")


def guest_vzdump_log_assurance(
    records: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    result: dict[str, Any] = {
        "status": "unknown", "sampled_tasks": 0, "matched_log_samples": 0,
        "matched_status_samples": 0, "unlinked_samples": 0,
        "per_guest_verdicts": [], "sampled_failed_guests": 0,
        "sampled_finished_with_task_ok": 0,
        "all_guests_and_runs_covered": False,
        "artifacts_proven": False, "restore_proven": False,
        "evidence_ids": [],
        "scope": "sampled-UPID-bound-projected-vzdump-log-lines-only",
    }
    task_index: dict[str, dict[str, Any]] = {}
    for page in range(5):
        row = records.get("backup-tasks" if page == 0 else f"backup-task-page-{page}")
        obj = _get(row)
        if not isinstance(obj, list) or len(obj) > 200:
            break
        for task in obj:
            if not isinstance(task, dict) or task.get("type") != "vzdump":
                continue
            digest = task.get("upid_hmac") or task.get("upid_sha256")
            if not isinstance(digest, str) or not _SHA.fullmatch(digest) or digest in task_index:
                continue
            stamp = task.get("starttime")
            task_index[digest] = {
                "timestamp": stamp if type(stamp) is int and 0 < stamp <= 4102444800 else None,
                "status": task.get("exitstatus") or task.get("status"),
            }
        if len(obj) < 200:
            break
    selected: dict[str, dict[str, Any]] = {}
    for slot in range(8):
        log = records.get(f"backup-task-log-{slot}")
        status = records.get(f"backup-task-status-{slot}")
        # An unlinked log is never attributable to any task.
        log_digest = (log.get("_task_upid_hmac") or log.get("_task_upid_sha256")
                      if isinstance(log, dict) else None)
        status_digest = (status.get("_task_upid_hmac") or status.get("_task_upid_sha256")
                         if isinstance(status, dict) else None)
        if log is None and status is None:
            continue
        if not isinstance(log_digest, str) or not _SHA.fullmatch(log_digest) or log_digest not in task_index:
            result["unlinked_samples"] += 1
            continue
        if log_digest in selected:
            result["unlinked_samples"] += 1
            continue
        projected = _get(log)
        if not isinstance(projected, list) or len(projected) > 128:
            result["unlinked_samples"] += 1
            continue
        selected[log_digest] = task_index[log_digest]
        result["matched_log_samples"] += 1
        result["sampled_tasks"] += 1
        if isinstance(log.get("id"), str):
            result["evidence_ids"].append(log["id"])
        terminal = task_index[log_digest]["status"]
        if (isinstance(status_digest, str) and status_digest == log_digest and
                isinstance(_get(status), dict)):
            result["matched_status_samples"] += 1
            if isinstance(status.get("id"), str):
                result["evidence_ids"].append(status["id"])
            detail = _get(status)
            terminal = detail.get("exitstatus") or terminal
        terminal = str(terminal or "").upper().strip()
        task_ok = terminal == "OK"
        task_failed = terminal.startswith(("ERROR", "FAIL", "ABORT", "TASK ERROR"))
        event_map: dict[str, set[str]] = {}
        for event in projected:
            if not isinstance(event, dict) or not isinstance(event.get("t"), str):
                continue
            match = _EVENT.fullmatch(event["t"])
            if not match:
                continue
            prefix, kind, vmid, fail_suffix = match.groups()
            is_failed = prefix == "Backup of" and fail_suffix == " failed"
            if not is_failed and prefix != "Finished Backup of":
                continue
            guest = ("qemu" if kind == "VM" else "lxc") + "/" + vmid
            event_map.setdefault(guest, set()).add("failed" if is_failed else "finished")
        for guest, statuses in event_map.items():
            if len(statuses) != 1:
                verdict = "conflicting-log-lines"
            elif statuses == {"failed"}:
                verdict = "failure-line-observed"
            elif task_failed:
                verdict = "finished-line-but-task-failed"
            elif task_ok:
                verdict = "finished-line-with-task-ok"
            else:
                verdict = "finished-line-with-unknown-task-outcome"
            item = {"guest": guest, "verdict": verdict,
                    "task_started_epoch": task_index[log_digest]["timestamp"],
                    "artifact_proven": False, "restore_proven": False}
            result["per_guest_verdicts"].append(item)
            # A contradictory "Finished" line must never suppress an
            # explicit failed line from the same sampled guest/task.
            if "failed" in statuses:
                result["sampled_failed_guests"] += 1
            if verdict == "finished-line-with-task-ok":
                result["sampled_finished_with_task_ok"] += 1
    result["per_guest_verdicts"] = sorted(result["per_guest_verdicts"],
                                         key=lambda x: (x["guest"], x["task_started_epoch"] or 0))[:128]
    result["evidence_ids"] = list(dict.fromkeys(result["evidence_ids"]))[:64]
    result["status"] = "sampled-observed" if result["sampled_tasks"] else "unknown"
    findings: list[dict[str, Any]] = []
    if result["sampled_failed_guests"]:
        findings.append({
            "rule_id": "BACKUP_SAMPLED_GUEST_LOG_FAILURE",
            "severity": "warning",
            "title": "A sampled vzdump log explicitly reports guest backup failure",
            "detail": f"{result['sampled_failed_guests']} sampled guests have explicit failure lines (including conflicting completion lines); no claim about unsampled tasks or restored artifacts",
            "target": "backup/sample-guest-logs",
            "evidence_ids": result["evidence_ids"],
            "source": "native:p1-sampled-guest-logs",
        })
    return result, findings
