"""P1 opt-in-free, bounded PVE GET projections for RRD, LXC, QGA and snapshots.

All payloads are allowlisted before EvidenceStore. No raw guest names,
IP/MAC, paths, volume selectors or backup identities are retained.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .command import RRD_CAPTURE_LIMIT

CAP = 120_000
RRD_FIELDS = ("cpu", "mem", "maxmem", "netin", "netout",
              "diskread", "diskwrite", "io", "loadavg")
DISK_COUNTERS = ("read-bytes", "write-bytes", "read-operations", "write-operations",
                 "read-errors", "write-errors")
DISK_KEY = re.compile(r"(?:scsi|sata|virtio|ide|mp|unused)\d+|rootfs|efidisk0|tpmstate0\Z")
NET_KEY = re.compile(r"net\d+\Z")
SNAPSHOT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}\Z")


def decode(raw: str, *, cap: int = CAP) -> Any:
    if not isinstance(raw, str) or len(raw) > cap:
        raise ValueError("P1 response size limit exceeded")
    data = json.loads(raw)
    if isinstance(data, dict) and set(data) == {"data"}:
        data = data["data"]
    if isinstance(data, dict) and set(data) == {"result"}:
        data = data["result"]
    return data


def number(value: Any) -> int | float | None:
    if type(value) in (int, float) and 0 <= value <= 2**53 and value == value:
        return value
    return None


def project_rrd(raw: str) -> str | None:
    """Aggregate bounded node RRD samples without saving a time series."""
    try:
        data = decode(raw, cap=RRD_CAPTURE_LIMIT)
        if not isinstance(data, list) or len(data) > 2000:
            return None
        samples: dict[str, list[int | float]] = {k: [] for k in RRD_FIELDS}
        for row in data:
            if not isinstance(row, dict):
                return None
            for field in RRD_FIELDS:
                if field in row and (value := number(row[field])) is not None:
                    samples[field].append(value)
        summaries = {k: {"samples": len(values),
                         "peak": max(values),
                         "mean": round(sum(values) / len(values), 6)}
                     for k, values in samples.items() if values}
        return json.dumps({"rows": len(data), "timeframe": "day",
                           "consolidation": "AVERAGE",
                           "gauges": summaries,
                           "scope": "bounded-observed-RRD-aggregates-not-current-state"},
                          separators=(",", ":"))
    except (ValueError, TypeError, OverflowError, RecursionError):
        return None


def project_lxc_interfaces(raw: str) -> str | None:
    """Drop interface names, MAC, IP addresses, and all free text."""
    try:
        data = decode(raw)
        if not isinstance(data, list) or len(data) > 256:
            return None
        ipv4 = ipv6 = 0
        for item in data:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                return None
            ipv4 += int(bool(item.get("inet")))
            ipv6 += int(bool(item.get("inet6")))
            addresses = item.get("ip-addresses", [])
            if not isinstance(addresses, list) or len(addresses) > 64:
                return None
            for entry in addresses:
                if not isinstance(entry, dict):
                    return None
                family = str(entry.get("ip-address-type", "")).lower()
                if family in ("ipv4", "inet"):
                    ipv4 += 1
                elif family in ("ipv6", "inet6"):
                    ipv6 += 1
        return json.dumps({"interfaces_observed": len(data),
                           "ipv4_entries_upper_bound": ipv4,
                           "ipv6_entries_upper_bound": ipv6,
                           "scope": "interface-count-and-family-only-addresses-removed"},
                          separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_qga_disk(raw: str, area: str) -> str | None:
    """QGA disk GET counts and aggregate numeric counters only, no identity."""
    if area not in ("disks", "diskstats"):
        return None
    try:
        data = decode(raw)
        if isinstance(data, dict) and isinstance(data.get("disks"), list):
            data = data["disks"]
        if not isinstance(data, list) or len(data) > 256:
            return None
        totals: dict[str, int | float] = {}
        for row in data:
            if not isinstance(row, dict):
                return None
            stats = row.get("stats", row)
            if not isinstance(stats, dict):
                return None
            for field in DISK_COUNTERS:
                if field in stats and (value := number(stats[field])) is not None:
                    totals[field] = totals.get(field, 0) + value
        return json.dumps({"area": area, "devices_observed": len(data),
                           "counter_totals": totals,
                           "error_counter_present": any(
                               name in totals for name in ("read-errors", "write-errors")),
                           "scope": "single-QGA-sample-not-I/O-error-or-rate-proof"},
                          separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_snapshot_summary(raw: str, secret: bytes) -> str | None:
    """Reuse canonical guest config projector to prevent selector leakage."""
    from .privacy_projection import project_guest_config
    config = project_guest_config(raw, secret)
    if config is None:
        return None
    try:
        data = json.loads(config)
        return json.dumps({"disk_fields": sum(bool(DISK_KEY.fullmatch(k))
                                              for k in data),
                           "net_fields": sum(bool(NET_KEY.fullmatch(k))
                                             for k in data),
                           "scalars_observed": len(data),
                           "scope": "snapshot-config-field-count-only-no-restore-proof"},
                          separators=(",", ":"))
    except (TypeError, ValueError):
        return None


def evaluate_p1_sources(collector: Any) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Aggregate P1 evidence without asserting host/guest health from absence."""
    findings: list[dict[str, Any]] = []
    coverage: dict[str, dict[str, Any]] = {}
    rrd = getattr(collector, "node_rrd_info", None)
    rrd_evidence = getattr(collector, "node_rrd_evidence", None)
    coverage["pve-node-rrd-day"] = {
        "status": "partial" if rrd is not None else "unavailable",
        "attempted": int(rrd_evidence is not None),
        "successful": int(rrd is not None),
        "evidence_ids": [rrd_evidence] if rrd_evidence else [],
        "scope": "one-day RRD averages and peaks; not an instantaneous health proof",
    }
    if isinstance(rrd, dict) and rrd.get("rows", 0) >= 5:
        cpu = rrd.get("gauges", {}).get("cpu", {})
        if cpu.get("samples", 0) >= 5 and cpu.get("mean", 0) >= 0.9:
            findings.append({
                "rule_id": "NODE_RRD_SUSTAINED_CPU_USAGE",
                "severity": "warning",
                "title": "High observed daily average CPU utilization",
                "detail": "Day RRD sampled mean CPU is at least 90%; trend warrants checking workload saturation",
                "target": "pve/node",
                "evidence_ids": [rrd_evidence] if rrd_evidence else [],
                "source": "native:pve-rrd",
            })
    for label, probes in (
        ("pve-snapshot-config", getattr(collector, "snapshot_config_probes", [])),
        ("pve-guest-qga-lxc-runtime", getattr(collector, "p1_guest_probes", [])),
    ):
        successes = sum(p.get("status") == "ok" for p in probes)
        coverage[label] = {
            "status": "partial" if successes else "unavailable",
            "attempted": len(probes), "successful": successes,
            "evidence_ids": [p["evidence"] for p in probes if p.get("evidence")],
            "scope": "bounded selected read-only guest metadata; not disk integrity or network connectivity proof",
        }
    for item in getattr(collector, "p1_guest_probes", []):
        if item.get("area") != "diskstats" or item.get("status") != "ok":
            continue
        totals = (item.get("summary") or {}).get("counter_totals", {})
        if any(number(totals.get(key)) is not None and totals[key] > 0
               for key in ("read-errors", "write-errors")):
            findings.append({
                "rule_id": "QGA_DISK_IO_ERRORS_REPORTED",
                "severity": "warning", "title": "Guest Agent reports disk I/O errors",
                "detail": "A QGA diskstat counter reports nonzero errors; counter semantics depend on guest agent version",
                "target": "pve/guest", "evidence_ids": [item["evidence"]],
                "source": "native:qga-get-diskstats",
            })
    return coverage, findings


def project_backup_job_detail(raw: str, secret: bytes) -> str | None:
    """Reuse the existing PVE vzdump job schema and identifier projector."""
    from .privacy_projection import project_backup_jobs
    try:
        data = decode(raw)
        if not isinstance(data, dict) or len(data) > 256:
            return None
        result = project_backup_jobs(json.dumps([data]), secret)
        if result is None:
            return None
        reduced = json.loads(result)
        if not isinstance(reduced, list) or len(reduced) != 1:
            return None
        return json.dumps(reduced[0], separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def evaluate_backup_job_detail(probes: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Distinguish config-list conflicts from missing/denied detailed GETs."""
    findings: list[dict[str, Any]] = []
    observed = sum(p.get("status") == "ok" for p in probes)
    for probe in probes:
        if probe.get("status") != "ok":
            continue
        diffs = probe.get("divergent_options", [])
        if not diffs:
            continue
        findings.append({
            "rule_id": "PVE_BACKUP_JOB_LIST_DETAIL_MISMATCH",
            "severity": "warning",
            "title": "Backup job detail differs from scheduled-job list",
            "detail": f"{len(diffs)} setting(s) differ between backup list and job detail; concurrent edits or stale state possible",
            "target": "pve/backup-job",
            "evidence_ids": [probe["evidence"]],
            "source": "native:pve-backup-job-get",
        })
    return {"status": "partial" if observed else "unavailable",
            "attempted": len(probes), "successful": observed,
            "evidence_ids": [p["evidence"] for p in probes if p.get("evidence")],
            "scope": "caller-visible-16-selected-vzdump-jobs-list-vs-detail"}, findings
