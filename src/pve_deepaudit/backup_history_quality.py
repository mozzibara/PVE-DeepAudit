"""Per-local-node PVE backup history collection quality (Pulse adaptation).

A bounded/filtered task-list can support a *window observation*, never
certify complete lifetime history or actual backup restore correctness.
"""
from __future__ import annotations
import json
from typing import Any
from .backup import _task_results, _task_history_scope


def page_continuity(records: dict[str, dict[str, Any]],
                    since: int | None, until: int | None) -> dict[str, Any]:
    """Detect observable page drift without claiming its absence proves completeness."""
    result = {"status": "unknown", "checked_pages": 0, "inverted_boundaries": 0,
              "out_of_order_rows": 0, "outside_window_rows": 0,
              "inconsistent_total_hints": False, "timestamp_schema_unknown": False,
              "terminal_total_disagreement": False,
              "reported_total_below_observed_rows": False,
              "unexpected_page_after_short_page": False,
              "observed_rows": 0, "stable_total_hint": None,
              "terminal_page_observed": False}
    if type(since) is not int or type(until) is not int or since > until:
        return result
    previous_last: int | None = None
    hints: set[int] = set()
    for index in range(5):
        rec = records.get("backup-tasks" if index == 0 else f"backup-task-page-{index}")
        if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("truncated"):
            break
        try:
            payload = json.loads(rec.get("_stdout", ""))
            if isinstance(payload, dict) and set(payload) == {"data"}:
                payload = payload["data"]
        except (ValueError, TypeError):
            break
        if not isinstance(payload, list) or len(payload) > 200:
            break
        times: list[int] = []
        for row in payload:
            if not isinstance(row, dict):
                result["timestamp_schema_unknown"] = True
                continue
            raw = row.get("starttime")
            if type(raw) is int:
                stamp = raw
            elif isinstance(raw, str) and raw.isascii() and raw.isdecimal() and len(raw) <= 12:
                stamp = int(raw)
            else:
                result["timestamp_schema_unknown"] = True
                continue
            if not 0 < stamp < 4102444800:
                result["timestamp_schema_unknown"] = True
                continue
            times.append(stamp)
            if not since <= stamp <= until:
                result["outside_window_rows"] += 1
        result["observed_rows"] += len(payload)
        result["out_of_order_rows"] += sum(a < b for a, b in zip(times, times[1:]))
        if times and previous_last is not None and previous_last < times[0]:
            result["inverted_boundaries"] += 1
        if times:
            previous_last = times[-1]
        hint = rec.get("_task_page_total")
        if type(hint) is int and hint >= 0:
            hints.add(hint)
        result["checked_pages"] += 1
        if len(payload) < 200:
            result["terminal_page_observed"] = True
            # Collector stops at a short page. If records claim later pages
            # anyway, page acquisition or artifact alignment is inconsistent.
            result["unexpected_page_after_short_page"] = any(
                f"backup-task-page-{later}" in records
                for later in range(index + 1, 5))
            break
    result["inconsistent_total_hints"] = len(hints) > 1
    if len(hints) == 1:
        reported = next(iter(hints))
        result["stable_total_hint"] = reported
        result["reported_total_below_observed_rows"] = (
            reported < result["observed_rows"])
        result["terminal_total_disagreement"] = (
            result["terminal_page_observed"] and
            reported != result["observed_rows"])
    result["status"] = "observed-order-only" if result["checked_pages"] else "unknown"
    return result


def backup_history_quality(records: dict[str, dict[str, Any]],
                           node: str, since: int | None,
                           until: int | None = None) -> dict[str, Any]:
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
    if until is None or type(until) is not int or (
            type(since) is int and until < since):
        reasons.append("window-end-not-verified")
    continuity = page_continuity(records, since, until)
    if continuity["inverted_boundaries"] or continuity["out_of_order_rows"]:
        reasons.append("pagination-order-inversion")
    if continuity["outside_window_rows"]:
        reasons.append("pagination-row-outside-frozen-window")
    if continuity["inconsistent_total_hints"]:
        reasons.append("pagination-total-changed-during-scan")
    if continuity["terminal_total_disagreement"]:
        reasons.append("pagination-terminal-total-mismatch")
    if continuity["reported_total_below_observed_rows"]:
        reasons.append("pagination-observed-rows-exceed-total")
    if continuity["unexpected_page_after_short_page"]:
        reasons.append("pagination-page-after-terminal")
    if continuity["timestamp_schema_unknown"]:
        reasons.append("pagination-unparseable-row-time")
    if continuity["status"] == "unknown":
        reasons.append("pagination-continuity-unavailable")
    visible_total = [rec.get("_task_page_total") for key, rec in records.items()
                     if key == "backup-tasks" or key.startswith("backup-task-page-")
                     if isinstance(rec, dict) and type(rec.get("_task_page_total")) is int]
    if visible_total and max(visible_total) > (q["pages"] * 200):
        reasons.append("reported-total-exceeds-observed-capacity")
    result = {
        "status": "partial" if reasons else "observed-window",
        "scope": "single-local-PVE-node-90-day-time-window",
        "node": node if isinstance(node, str) and len(node) <= 100 else "unknown",
        "since_epoch": since if type(since) is int and since >= 1420070400 else None,
        "until_epoch": until if type(until) is int and until >= 1420070400 else None,
        "reported_visible_total": max(visible_total) if visible_total else None,
        "gap_free_proven": False, "concurrent_offset_drift_ruled_out": False,
        "window_source_readable": tasks is not None,
        "node_sys_audit_observed": permission,
        "page_count": q["pages"], "duplicate_upids": q["duplicates"],
        "invalid_timestamps": q["invalid_timestamps"],
        "bounded": q["bounded"], "incomplete": q["incomplete"],
        "visible_vzdump_tasks": len(tasks) if isinstance(tasks, list) else None,
        "page_continuity": continuity,
        "succeeded": succeeded, "failed": failed, "warnings": warnings,
        "reasons": reasons, "evidence_ids": refs,
        "lifetime_history_complete": False,
        "restore_proven": False,
        "note": "Fixed until prevents later completions entering scope but cannot prove gap-free offset pagination or global ACL coverage",
    }
    return result
