"""Per-local-node PVE backup history collection quality (Pulse adaptation).

A bounded/filtered task-list can support a *window observation*, never
certify complete lifetime history or actual backup restore correctness.
"""
from __future__ import annotations
from typing import Any
from .backup import _task_results, _task_history_scope


def backup_history_quality(records: dict[str, dict[str, Any]],
                           node: str, since: int | None) -> dict[str, Any]:
    tasks, refs, failed, succeeded, warnings, _, q = _task_results(
        records, with_quality=True)
    permission, reason = _task_history_scope(records, node)
    reasons = []
    if tasks is None:
        reasons.append("task-list-unavailable")
    if not permission:
        reasons.append("sys-audit-unconfirmed")
    if q["bounded"]:
        reasons.append("bounded-page-limit")
    if q["incomplete"]:
        reasons.append("failed-or-truncated-page")
    if q["duplicates"]:
        reasons.append("duplicate-upid-page-drift")
    if q["invalid_timestamps"]:
        reasons.append("invalid-task-timestamp")
    if since is None:
        reasons.append("window-start-not-recorded")
    result = {
        "status": "partial" if reasons else "observed-window",
        "scope": "single-local-PVE-node-90-day-time-window",
        "node": node if isinstance(node, str) and len(node) <= 100 else "unknown",
        "since_epoch": since if type(since) is int and since >= 1420070400 else None,
        "window_source_readable": tasks is not None,
        "node_sys_audit_observed": permission,
        "page_count": q["pages"], "duplicate_upids": q["duplicates"],
        "invalid_timestamps": q["invalid_timestamps"],
        "bounded": q["bounded"], "incomplete": q["incomplete"],
        "visible_vzdump_tasks": len(tasks) if isinstance(tasks, list) else None,
        "succeeded": succeeded, "failed": failed, "warnings": warnings,
        "reasons": reasons, "evidence_ids": refs,
        "lifetime_history_complete": False,
        "restore_proven": False,
        "note": "Even observed-window may suffer nonduplicate offset drift and caller scoping",
    }
    return result
