"""Pinned private-report -> bounded Worker input boundary.

Run only from the independently installed trusted package, never a candidate.
The worker sees counts and uncertainty flags, not private names, paths,
evidence payloads, command output or privileged sockets.
"""
from __future__ import annotations

from pathlib import Path
from pve_deepaudit import ai_audit_tools as safe

SCHEMA = "pve-deepaudit-worker-projected-input-v1"
ADVICE = "pve-deepaudit-worker-advice-v1"
STATUSES = frozenset({"UNKNOWN", "REVIEW_REQUIRED", "NO_ADDITIONAL_FINDINGS"})
COUNT_KEYS = ("finding_count", "coverage_area_count", "evidence_count",
              "critical_observed", "warning_observed", "unknown_observed")


def project_for_worker(run: Path) -> dict:
    report, payload, verified = safe._verified_report(run)
    body = safe._bundle(report, payload, verified)
    findings, coverage = body["findings"], body["coverage"]
    uncertain = {"unknown", "partial", "unavailable", "not-collected",
                 "permission-denied", "timeout", "timed-out", "skipped",
                 "limited", "incomplete", "insufficient", "no-evidence",
                 "not-established", "unverified", "observed-partial", "missing"}
    projected = {
        "schema": SCHEMA,
        "finding_count": body["overview"]["finding_count"],
        "coverage_area_count": body["overview"]["coverage_area_count"],
        "evidence_count": body["source_integrity"]["evidence_count"],
        "critical_observed": sum(x["severity"] == "critical" for x in findings),
        "warning_observed": sum(x["severity"] == "warning" for x in findings),
        "unknown_observed": (sum(x["severity"] == "unknown" for x in findings) +
                             sum(x["status"] in uncertain for x in coverage)),
        "truncated": any(body["truncated"].values()),
    }
    return validate_input(projected)


def validate_input(value: dict) -> dict:
    if (type(value) is not dict or set(value) != {"schema", "truncated", *COUNT_KEYS}
            or value["schema"] != SCHEMA or type(value["truncated"]) is not bool
            or any(type(value[x]) is not int or not 0 <= value[x] <= 100_000
                   for x in COUNT_KEYS)
            or value["critical_observed"] + value["warning_observed"] > value["finding_count"]
            or value["unknown_observed"] > value["finding_count"] + value["coverage_area_count"]):
        raise ValueError("Invalid projected worker input")
    return dict(value)


def validate_advice(value: dict, projected: dict) -> dict:
    """Untrusted advisory only; never convert absence of evidence to healthy."""
    data = validate_input(projected)
    if (type(value) is not dict or set(value) != {"schema", "status", "advisory"} or
            value["schema"] != ADVICE or type(value["status"]) is not str or
            value["status"] not in STATUSES or value["advisory"] is not True):
        raise ValueError("Invalid worker advisory")
    status = value["status"]
    if data["critical_observed"] or data["warning_observed"]:
        status = "REVIEW_REQUIRED"
    elif data["unknown_observed"] or data["truncated"] or not data["coverage_area_count"]:
        if status != "REVIEW_REQUIRED":
            status = "UNKNOWN"
    return {"schema": ADVICE, "status": status, "advisory": True,
            "host_health_established": False, "raw_worker_output_exposed": False}
