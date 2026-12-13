"""Linux PSI and visible vCPU allocation diagnostics.

PVE 8 and PVE 9 expose PSI in different REST endpoints. Read-only local
/proc/pressure is kernel-native and avoids assuming a particular PVE API
response shape. Values are a point-in-time observation, not time-series data.
"""
from __future__ import annotations
import json
import math
import re
from typing import Any


def _finding(code: str, severity: str, title: str, detail: str,
             ids: list[str], target: str) -> dict[str, Any]:
    return {"rule_id": code, "severity": severity, "title": title,
            "detail": detail, "target": target, "evidence_ids": ids,
            "source": "native:deterministic"}


def pressure_metrics(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Parse /proc/pressure data without silently accepting malformed values."""
    outcomes: list[dict[str, Any]] = []
    for resource in ("cpu", "memory", "io"):
        rec = records.get(f"pressure-{resource}")
        entry: dict[str, Any] = {
            "resource": resource,
            "status": "unknown",
            "avg10": {},
            "evidence_id": rec.get("id") if isinstance(rec, dict) else None,
        }
        if not rec or rec.get("status") != "ok" or rec.get("truncated"):
            outcomes.append(entry)
            continue
        bad = False
        for line in rec.get("_stdout", "").splitlines():
            parts = line.split()
            if not parts:
                continue
            if parts[0] not in ("some", "full"):
                bad = True
                continue
            fields = {}
            for word in parts[1:]:
                if "=" not in word:
                    bad = True
                    break
                key, val = word.split("=", 1)
                fields[key] = val
            try:
                value = float(fields["avg10"])
            except (KeyError, TypeError, ValueError, OverflowError):
                bad = True
                continue
            if not math.isfinite(value) or value < 0 or value > 100:
                bad = True
                continue
            entry["avg10"][parts[0]] = value
        if "some" in entry["avg10"] and not bad:
            entry["status"] = "observed"
        elif entry["avg10"]:
            entry["status"] = "partial"
        outcomes.append(entry)
    return outcomes


def pressure_checks(metrics: list[dict[str, Any]], *,
                    warn: float = 20.0, critical: float = 50.0) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for item in metrics:
        resource = item["resource"]
        refs = [item["evidence_id"]] if item.get("evidence_id") else []
        if item["status"] != "observed":
            findings.append(_finding("PSI_UNAVAILABLE", "unknown",
                "Kernel pressure stall metric unverified",
                f"{resource}: missing or malformed /proc/pressure average",
                refs, f"pressure/{resource}"))
        # A partial parse may still contain some valid measurements, but not
        # enough to classify the resource as healthy.
        for category in ("some", "full"):
            number = item["avg10"].get(category)
            if number is None:
                continue
            level = "critical" if number >= critical else "warning" if number >= warn else None
            if level:
                findings.append(_finding("PSI_PRESSURE_HIGH", level,
                    "Sustained kernel resource contention detected",
                    f"{resource}/{category}: avg10={number:.2f}% "
                    f"(warn={warn:g}%, critical={critical:g}%)",
                    refs, f"pressure/{resource}/{category}"))
    return findings


def _json(rec: dict[str, Any] | None) -> Any:
    if not rec or rec.get("status") != "ok" or rec.get("truncated"):
        return None
    try:
        value = json.loads(rec.get("_stdout", ""))
    except (ValueError, TypeError):
        return None
    return value["data"] if isinstance(value, dict) and set(value) == {"data"} else value


def vcpu_allocation(records: dict[str, dict[str, Any]], node: str) -> dict[str, Any]:
    """Visible running-QEMU vCPUs / physical logical CPUs, not actual CPU load."""
    status = records.get("node-status")
    resources = records.get("resources")
    refs = [x["id"] for x in (status, resources) if x and x.get("id")]
    result: dict[str, Any] = {
        "node": node, "status": "unknown", "assigned_vcpu": None,
        "logical_host_cpus": None, "ratio": None, "running_qemu": None,
        "evidence_ids": refs,
        "scope": "visible-running-qemu-only",
    }
    node_data = _json(status)
    all_guests = _json(resources)
    if not isinstance(node_data, dict) or not isinstance(all_guests, list):
        return result
    cpuinfo = node_data.get("cpuinfo", {})
    cpus = cpuinfo.get("cpus") if isinstance(cpuinfo, dict) else None
    if type(cpus) is not int or cpus <= 0:
        return result
    vcpu, count = 0, 0
    for guest in all_guests:
        if not isinstance(guest, dict):
            continue
        if guest.get("type") != "qemu" or guest.get("status") != "running" or guest.get("node") != node:
            continue
        maxcpu = guest.get("maxcpu")
        if type(maxcpu) is not int or not (0 < maxcpu < 10000):
            return result
        vcpu += maxcpu
        count += 1
    result.update({
        "status": "observed-visible-only", "logical_host_cpus": cpus,
        "assigned_vcpu": vcpu, "running_qemu": count,
        "ratio": round(vcpu / cpus, 3),
    })
    return result


def vcpu_allocation_checks(metric: dict[str, Any], *,
                           warn: float = 0.0,
                           critical: float = 0.0) -> list[dict[str, Any]]:
    """No default warning: CPU overcommit is intentional in many environments."""
    if not warn and not critical:
        return []
    refs = metric.get("evidence_ids", [])
    node = str(metric.get("node") or "unknown")
    if metric.get("status") != "observed-visible-only":
        return [_finding("VCPU_RATIO_UNKNOWN", "unknown",
            "Visible vCPU:pCPU allocation not verified",
            "PVE guest inventory or node logical CPU count unavailable",
            refs, f"node/{node}")]
    ratio = metric["ratio"]
    if critical and ratio >= critical:
        severity = "critical"
    elif warn and ratio >= warn:
        severity = "warning"
    else:
        return []
    return [_finding("VCPU_OVERCOMMIT", severity,
        "High running-QEMU vCPU allocation ratio",
        f"Observed visible running QEMU: {metric['assigned_vcpu']} vCPUs / "
        f"{metric['logical_host_cpus']} logical host CPUs = {ratio:.2f}; "
        "this is not a measurement of actual CPU pressure or a complete ACL-guaranteed inventory",
        refs, f"node/{node}")]
