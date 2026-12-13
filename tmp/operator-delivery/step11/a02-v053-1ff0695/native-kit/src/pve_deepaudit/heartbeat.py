"""Offline missing-run detection modeled after Healthchecks, without network pings.

An audit folder's timestamp is local file evidence, not a scheduler
attestation. Callers must explicitly supply an expected interval.
"""
from __future__ import annotations
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from .verify import verify_run
from .safeio import read_regular_bounded


def schedule_status(run_dir: Path, expected_hours: int, grace_hours: int = 2,
                    *, now: datetime | None = None) -> dict[str, Any]:
    if type(expected_hours) is not int or not 1 <= expected_hours <= 8760:
        raise ValueError("Expected interval must be 1 to 8760 hours")
    if type(grace_hours) is not int or not 0 <= grace_hours <= 720:
        raise ValueError("Grace period must be 0 to 720 hours")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("Now requires a timezone")
    current = current.astimezone(timezone.utc)
    observed: dict[str, Any] = {
        "state": "unknown", "last_run_at": None,
        "age_hours": None, "expected_hours": expected_hours,
        "grace_hours": grace_hours,
        "trust": "local-hash-integrity-not-scheduler-authenticity",
    }
    try:
        # A report with mismatched evidence must not count as a completed run.
        integrity = verify_run(Path(run_dir))
        if not integrity["ok"]:
            observed["reason"] = "saved-evidence-integrity-failed"
            return observed
        raw = read_regular_bounded(Path(run_dir).resolve() / "report.json", 20_000_000, min_bytes=10)
        payload = json.loads(raw)
        value = payload.get("created_at")
        if not isinstance(value, str):
            observed["reason"] = "missing-run-time"
            return observed
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            observed["reason"] = "time-has-no-zone"
            return observed
        stamp = stamp.astimezone(timezone.utc)
        seconds = (current - stamp).total_seconds()
        if seconds < -300 or stamp.timestamp() < 1420070400:
            observed["reason"] = "invalid-or-future-observation"
            return observed
        hours = round(max(0.0, seconds) / 3600, 3)
        observed.update({
            "last_run_at": stamp.isoformat(), "age_hours": hours,
            "state": ("run-missing" if hours > expected_hours + grace_hours
                      else "on-time"),
        })
        return observed
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        observed["reason"] = "report-unreadable-or-unverified"
        return observed
