"""First pure L1 worker adapter: advisory summary of already projected data.

This is not a host collector and does not establish audit completeness.
A fixed trusted caller validates inputs and outputs outside this module.
"""
from __future__ import annotations


def advise(projected: dict) -> dict:
    if projected["critical_observed"] or projected["warning_observed"]:
        status = "REVIEW_REQUIRED"
    elif (projected["unknown_observed"] or projected["truncated"] or
          not projected["coverage_area_count"]):
        status = "UNKNOWN"
    else:
        status = "NO_ADDITIONAL_FINDINGS"
    return {"schema": "pve-deepaudit-worker-advice-v1",
            "status": status, "advisory": True}
