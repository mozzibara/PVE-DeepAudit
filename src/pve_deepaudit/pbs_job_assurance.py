"""Conservative PBS 4.2 verification/prune configuration projections.

Official endpoints: GET /config/verify and GET /config/prune.
No identifiers, schedules, comments or namespace paths are persisted.
Only job-level aggregate counts leave this module; no job/guest attribution is inferred.
"""
from __future__ import annotations

import re
from typing import Any

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
_NS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){0,6}\Z")
_RETENTION = ("keep-last", "keep-hourly", "keep-daily", "keep-weekly",
              "keep-monthly", "keep-yearly")
_CONFIG_PATHS = frozenset(("config/verify", "config/prune"))


def is_safe_job_config_path(path: str) -> bool:
    """The only additional metadata GETs. No arbitrary job IDs or query strings."""
    return isinstance(path, str) and path in _CONFIG_PATHS


def project_job_config(data: Any, kind: str) -> dict[str, Any] | None:
    """Project an ACL-filtered list. Any invalid row makes the whole view UNKNOWN.

    A successful empty list is only an empty *caller-visible* set. It is never
    proof that a datastore has no verification or retention configuration.
    """
    if kind not in ("verify", "prune") or not isinstance(data, list) or len(data) > 256:
        return None
    counts = {
        "visible_jobs": 0, "scheduled_jobs": 0, "namespace_scoped_jobs": 0,
        "root_namespace_jobs": 0, "zero_depth_jobs": 0,
    }
    if kind == "verify":
        counts.update({
            "ignore_verified_effective_jobs": 0,
            "outdated_after_configured_jobs": 0,
        })
    else:
        counts.update({
            "disabled_jobs": 0, "no_retention_limit_configured_jobs": 0,
            "retention_setting_counts": {key: 0 for key in _RETENTION},
        })
    seen = set()
    for row in data:
        if not isinstance(row, dict):
            return None
        ident, datastore = row.get("id"), row.get("store")
        if (not isinstance(ident, str) or not _ID.fullmatch(ident)
                or not isinstance(datastore, str) or not _ID.fullmatch(datastore)
                or (datastore, ident) in seen):
            return None
        seen.add((datastore, ident))
        schedule = row.get("schedule")
        if schedule is not None and (
                not isinstance(schedule, str) or not 0 < len(schedule) <= 256):
            return None
        if kind == "prune" and schedule is None:
            return None
        ns = row.get("ns")
        if ns is not None and (
                not isinstance(ns, str) or not _NS.fullmatch(ns)):
            return None
        depth = row.get("max-depth")
        if depth is not None and (type(depth) is not int or not 0 <= depth <= 7):
            return None
        counts["visible_jobs"] += 1
        counts["scheduled_jobs"] += int(schedule is not None)
        counts["namespace_scoped_jobs"] += int(ns is not None)
        counts["root_namespace_jobs"] += int(ns is None)
        counts["zero_depth_jobs"] += int(depth == 0)
        if kind == "verify":
            ignore = row.get("ignore-verified", True)
            outdated = row.get("outdated-after")
            if type(ignore) is not bool:
                return None
            if outdated is not None and (
                    type(outdated) is not int or not 0 <= outdated <= 100_000):
                return None
            counts["ignore_verified_effective_jobs"] += int(ignore)
            counts["outdated_after_configured_jobs"] += int(outdated is not None)
        else:
            disabled = row.get("disable", False)
            if type(disabled) is not bool:
                return None
            counts["disabled_jobs"] += int(disabled)
            has_limit = False
            for option in _RETENTION:
                value = row.get(option)
                if value is None:
                    continue
                if type(value) is not int or not 1 <= value <= 1_000_000:
                    return None
                counts["retention_setting_counts"][option] += 1
                has_limit = True
            counts["no_retention_limit_configured_jobs"] += int(not has_limit)
    return {
        **counts, "status": "partial",
        "scope": "caller-visible-job-config-only",
        "all_jobs_visible_proven": False,
        "snapshot_integrity_proven": False, "restore_proven": False,
    }
