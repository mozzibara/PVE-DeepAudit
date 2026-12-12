"""F09: schedule intent versus permission-scoped execution/recovery evidence.

Calendar expressions are configuration intent, not proof of scheduled firing.
Only fixed, bounded PVE evidence is consumed; no daemon, notification push or
automatic backup is started.
"""
from __future__ import annotations

import re
from typing import Any
from .backup import _get, _selection, _enabled, _schedule, _task_results, _latest_artifacts
from .pool_membership_assurance import pool_guest_membership


def _selection_on_node(job: dict[str, Any], vmid: str, node: Any) -> str:
    """Follow PVE vzdump_guest_included_test.pl node-limited selection.

    A backup job limited to a different node is not an expected local
    execution. Unknown node identity must stay UNKNOWN, not scheduled=yes.
    Pool selection remains unknown until membership is independently observed.
    """
    state = _enabled(job)
    if state is None:
        return "unknown"
    if state is False:
        return "no"
    only = job.get("node")
    if only is not None and only != "":
        if not isinstance(only, str) or len(only) > 100:
            return "unknown"
        if not isinstance(node, str) or not node:
            return "unknown"
        if only != node:
            return "no"
    return _selection(job, vmid)


def schedule_execution_assurance(
    records: dict[str, dict[str, Any]],
    guests: list[dict[str, Any]],
    expected: dict[str, Any], *,
    pool_secret: bytes | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw_jobs = _get(records.get("backup-jobs"))
    tasks, task_refs, _, _, _, guest_runs, quality = _task_results(records, with_quality=True)
    backups, backups_complete, backup_refs, _ = _latest_artifacts(records)
    selected = (expected.get("policies", []) if isinstance(expected, dict) else [])
    policy = {row.get("guest"): row for row in selected
              if isinstance(row, dict) and isinstance(row.get("guest"), str)}
    result = {
        "status": "unknown", "guests": [], "scheduled_jobs_visible": None,
        "task_sample_coverage": "unknown", "backup_artifacts_scope_complete": backups_complete,
        "missing_schedule_execution_proven": False,
        "notification_delivered_proven": False,
        "evidence_ids": task_refs + backup_refs,
        "scope": "schedule-declaration-versus-sampled-vzdump-task-and-artifact-evidence",
        "pool_membership_audit_scope": "Pool.Audit-specific-read-only-GET-or-unknown",
        "pool_membership_cluster_wide_proven": False,
    }
    if not isinstance(raw_jobs, list) or len(raw_jobs) > 500:
        return result, []
    jobs = [j for j in raw_jobs if isinstance(j, dict)]
    pool_refs = [
        row["id"] for key, row in records.items()
        if key.startswith("pool-members-") and isinstance(row, dict)
        and isinstance(row.get("id"), str)]
    result["evidence_ids"] = list(dict.fromkeys(
        result["evidence_ids"] + pool_refs))[:128]
    result["enablement_unknown_jobs"] = sum(_enabled(job) is None for job in jobs)
    result["schedule_metadata_unknown_jobs"] = sum(
        _enabled(job) is True and _schedule(job) is None for job in jobs)
    result["scheduled_jobs_visible"] = sum(
        _enabled(job) is True and _schedule(job) is True for job in jobs)
    # These are PVE calendar *declarations*, not observed fires. Constrain
    # next-run to an integer epoch to avoid trusting free-form job metadata.
    active_jobs = [j for j in jobs if _enabled(j) is True and
                   _schedule(j) is True]
    next_runs = [j["next-run"] for j in active_jobs
                 if type(j.get("next-run")) is int and
                 946684800 <= j["next-run"] <= 4102444800]
    result["scheduled_jobs_next_run_visible"] = len(next_runs)
    result["scheduled_jobs_next_run_missing_or_invalid"] = (
        len(active_jobs) - len(next_runs))
    result["scheduled_jobs_repeat_missed_enabled"] = sum(
        str(j.get("repeat-missed", "0")).lower() in ("1", "true")
        for j in active_jobs)
    result["schedule_execution_not_proven_by_next_run"] = True
    result["calendar_timezone_dst_validation_proven"] = False
    task_reliable = bool(tasks is not None and
                         not quality.get("incomplete") and not quality.get("bounded") and
                         not quality.get("duplicates"))
    result["task_sample_coverage"] = "bounded-observed" if tasks is not None else "unknown"
    result["status"] = "observed-intent-with-uncertain-execution"
    if not isinstance(guests, list) or len(guests) > 1024:
        return result, []
    for guest in guests:
        if not isinstance(guest, dict) or guest.get("type") not in ("qemu", "lxc"):
            continue
        vmid = str(guest.get("vmid") or "")
        if not re.fullmatch(r"[1-9][0-9]{1,9}", vmid):
            continue
        target = f"{guest['type']}/{vmid}"
        choices = []
        for job in jobs:
            base = _selection_on_node(job, vmid, guest.get("node"))
            pool = job.get("pool")
            if pool and base != "no":
                membership = pool_guest_membership(
                    records, pool, guest["type"], vmid, pool_secret)
                if base == "unknown":
                    # Pool-only mode: membership can resolve yes/no, but
                    # unavailable permission or response stays UNKNOWN.
                    base = membership
                elif membership != "yes":
                    # A pool-constrained job cannot be declared covering a
                    # guest when its membership is denied or contradictory.
                    # Explicit/all plus pool mixing is ambiguous, not yes.
                    base = "unknown"
            choices.append(base)
        scheduled = ("declared" if "yes" in choices else
                     "uncertain" if "unknown" in choices else "not-declared-visible")
        covered_jobs = [job for job, choice in zip(jobs, choices)
                        if choice == "yes"]
        selected_next_runs = [
            j["next-run"] for j in covered_jobs
            if type(j.get("next-run")) is int
            and 946684800 <= j["next-run"] <= 4102444800]
        guest_report = policy.get(target)
        artifact_status = (guest_report.get("status") if isinstance(guest_report, dict)
                           else "not-evaluated-no-private-policy")
        result["guests"].append({
            "guest": target, "job_selection": scheduled,
            "earliest_declared_next_run_epoch": (
                min(selected_next_runs) if selected_next_runs else None),
            "repeat_missed_declared_on_selected_job": any(
                str(j.get("repeat-missed", "0")).lower() in ("1", "true")
                for j in covered_jobs),
            "sampled_backup_log": guest_runs.get(vmid, "not-observed"),
            "recovery_point_freshness": artifact_status,
            "artifact_listed": bool(backups.get((guest["type"], vmid))),
            "execution_schedule_missed_proven": False,
            "task_history_complete": False,
            "task_page_sample_consistent": task_reliable,
            "task_history_gap_free_proven": False,
            "restore_proven": False,
        })
    findings = []
    if result["schedule_metadata_unknown_jobs"]:
        findings.append({
            "rule_id": "BACKUP_JOB_SCHEDULE_UNKNOWN",
            "severity": "unknown",
            "title": "Visible PVE backup calendar declaration cannot be verified",
            "detail": (
                f"{result['schedule_metadata_unknown_jobs']} enabled visible job(s) "
                "have malformed calendar values; none counted as confirmed recurring schedules"
            ),
            "target": "backup/schedule-evidence",
            "evidence_ids": result["evidence_ids"][:128],
            "source": "native:p0-schedule-assurance",
        })
    if result["enablement_unknown_jobs"]:
        findings.append({
            "rule_id": "BACKUP_JOB_ENABLEMENT_UNKNOWN",
            "severity": "unknown",
            "title": "Visible PVE backup job activation cannot be verified",
            "detail": (
                f"{result['enablement_unknown_jobs']} job(s) have malformed or contradictory "
                "enabled/disable fields; omitted from confirmed scheduled counts"
            ),
            "target": "backup/schedule-evidence",
            "evidence_ids": result["evidence_ids"][:128],
            "source": "native:p0-schedule-assurance",
        })
    if any(row["job_selection"] == "declared" and
           row["sampled_backup_log"] == "not-observed" and
           row["recovery_point_freshness"] in (
               "not-evaluated-no-private-policy", "unknown")
           for row in result["guests"]) and not task_reliable:
        findings.append({
            "rule_id": "BACKUP_SCHEDULE_EXECUTION_UNCONFIRMED", "severity": "unknown",
            "title": "Scheduled backup execution not fully corroborated",
            "detail": "At least one visible schedule has neither sampled per-guest task proof nor operator policy freshness confirmation; bounded task history cannot prove a missed run",
            "target": "backup/schedule-evidence", "evidence_ids": result["evidence_ids"][:128],
            "source": "native:p0-schedule-assurance",
        })
    return result, findings
