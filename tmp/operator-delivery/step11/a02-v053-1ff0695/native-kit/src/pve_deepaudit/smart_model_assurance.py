"""F14: vendor-safe SMART attribute assurance and contradiction detection.

A drive-reported normalized threshold has defined local meaning. Vendor raw
values do not have a universal health scale, and an observed self-test history
is not an instruction to run a new test.
"""
from __future__ import annotations

from typing import Any


def smart_model_assurance(disks: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    summary: dict[str, Any] = {
        "status": "unknown", "disks_seen": 0, "stable_id_count": 0,
        "collision_devices": 0, "firmware_unknown": 0,
        "device_reported_threshold_crossings": 0,
        "smart_passed_threshold_conflicts": 0,
        "vendor_raw_value_interpretation_proven": False,
        "predictive_failure_scoring_enabled": False,
        "sources": "smartctl-JSON-projected-firmware-and-device-reported-ATA-thresholds",
        "scope": "per-device-evidence-not-vendor-model-profile",
    }
    findings: list[dict[str, Any]] = []
    if not isinstance(disks, list) or len(disks) > 512:
        return summary, findings
    summary["disks_seen"] = len(disks)
    summary["status"] = "bounded-observed" if disks else "unknown"
    for disk in disks:
        if not isinstance(disk, dict):
            summary["status"] = "partial"
            continue
        ident = disk.get("identity_confidence")
        if ident in ("wwn", "serial"):
            summary["stable_id_count"] += 1
        if ident == "collision":
            summary["collision_devices"] += 1
        if not disk.get("firmware"):
            summary["firmware_unknown"] += 1
        details = disk.get("ata_attribute_details")
        if not isinstance(details, dict) or len(details) > 256:
            summary["status"] = "partial"
            continue
        for aid, att in details.items():
            if not isinstance(att, dict):
                summary["status"] = "partial"
                continue
            crossed = att.get("device_threshold_crossed")
            if crossed is True:
                summary["device_reported_threshold_crossings"] += 1
                if disk.get("smart_status") == "passed":
                    summary["smart_passed_threshold_conflicts"] += 1
                    findings.append({
                        "rule_id": "SMART_DEVICE_THRESHOLD_STATUS_CONFLICT",
                        "severity": "warning",
                        "title": "Device-reported ATA attribute threshold contradicts overall SMART pass",
                        "detail": (f"{disk.get('device', 'unknown')} attribute {str(aid)[:3]}:"
                                   " normalized value <= device-reported threshold while overall SMART says passed;"
                                   " vendor raw units and predictivity remain unknown"),
                        "target": str(disk.get("identity") or "disk")[:120],
                        "evidence_ids": ([disk["evidence_id"]]
                                         if isinstance(disk.get("evidence_id"), str) else []),
                        "source": "native:p0-smart-model-assurance",
                    })
    if summary["collision_devices"]:
        findings.append({
            "rule_id": "SMART_MULTIBAY_IDENTIFIER_COLLISION",
            "severity": "unknown",
            "title": "Stable SMART disk identity cannot be established for every bay",
            "detail": (f"{summary['collision_devices']} devices have colliding WWN/serial identity;"
                       " trend comparisons and bay-to-drive attributions must remain unknown"),
            "target": "storage/smart-identity",
            "evidence_ids": [], "source": "native:p0-smart-model-assurance",
        })
    return summary, findings
