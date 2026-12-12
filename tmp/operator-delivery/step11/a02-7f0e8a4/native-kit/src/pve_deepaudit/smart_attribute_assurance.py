"""SMART attribute observations without vendor-independent raw-value scoring.

Scrutiny-inspired value separation. Threshold and comparable semantics are
*not* inferred without model/firmware metadata. No self-test is executed.
"""
from __future__ import annotations
from typing import Any


def _integer(value: Any) -> int | None:
    if type(value) is int and 0 <= value <= (2 ** 64 - 1):
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        out = int(value)
        return out if out <= (2 ** 64 - 1) else None
    return None


def project_ata_attribute_details(table: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(table, list) or len(table) > 256:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for attr in table:
        if not isinstance(attr, dict):
            return {}
        aid = attr.get("id")
        if type(aid) is not int or not 1 <= aid <= 255 or str(aid) in out:
            return {}
        raw = attr.get("raw")
        raw_value = _integer(raw.get("value")) if isinstance(raw, dict) else None
        normalized = _integer(attr.get("value"))
        worst = _integer(attr.get("worst"))
        threshold = _integer(attr.get("thresh"))
        failed = str(attr.get("when_failed") or "").lower().replace("_", "-")
        failed = ("now" if failed in ("now", "failing-now") else
                  "past" if failed in ("past", "in-the-past") else "unknown")
        # Device-reported normalized threshold can be interpreted without
        # interpreting raw count units. Firmware-specific warning limits still
        # require independently verified metadata.
        threshold_crossed = (
            normalized <= threshold if normalized is not None and
            threshold is not None and threshold > 0 else None)
        # No SMART attribute number has a universal vendor-independent raw
        # interpretation. Preserve evidence, but do not invent thresholds.
        comparable_source = "explicit-when-failed-normalized" if failed == "now" and normalized is not None else "vendor-metadata-unavailable"
        out[str(aid)] = {
            "raw_value": raw_value, "normalized_value": normalized,
            "worst_value": worst, "manufacturer_threshold": threshold,
            "when_failed": failed, "device_threshold_crossed": threshold_crossed,
            "transformed_value": None,
            "comparable_value": normalized if comparable_source != "vendor-metadata-unavailable" else None,
            "comparable_source": comparable_source,
            "vendor_interpretation": "unverified",
        }
    return out


def project_selftest_history(raw: dict[str, Any]) -> dict[str, Any]:
    """Import only previous outcome codes; no SMART test command or raw text."""
    logs = raw.get("ata_smart_self_test_log")
    if not isinstance(logs, dict):
        return {"status": "unknown", "previous_failures": None}
    standard = logs.get("standard")
    if not isinstance(standard, dict):
        return {"status": "unknown", "previous_failures": None}
    rows = standard.get("table")
    if not isinstance(rows, list) or len(rows) > 256:
        return {"status": "unknown", "previous_failures": None}
    failed = 0
    for row in rows:
        if not isinstance(row, dict):
            return {"status": "unknown", "previous_failures": None}
        status = row.get("status")
        if not isinstance(status, dict):
            return {"status": "unknown", "previous_failures": None}
        text = status.get("string")
        if not isinstance(text, str) or len(text) > 120:
            return {"status": "unknown", "previous_failures": None}
        if "completed: read failure" in text.lower() or "completed: unknown failure" in text.lower() or "completed: electrical failure" in text.lower():
            failed += 1
    return {"status": "history-observed", "previous_failures": failed}
