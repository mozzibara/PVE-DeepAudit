"""AI-facing, non-executing audit tools (v0.5.35).

This module NEVER starts a host process, opens a socket, runs pvesh, or
provides an arbitrary command endpoint. Reports must pass offline manifest
verification. Exported information is a strictly minimized *new* projection:
no raw evidence stdout, stderr, argv, arbitrary prose, private paths or
dynamic field labels. Local SHA integrity is not proof of authenticity.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from .command import STATIC
from .portable_persistence import _source_rule_ids
from .safeio import read_regular_bounded
from .verify import verify_run

TOOL_NAMES = frozenset({
    "get_capabilities", "plan_scan", "get_findings", "get_coverage",
    "read_evidence", "verify_run",
})
SCHEMA = "pve-deepaudit-ai-safe-bundle-v1"
EVIDENCE_ID = re.compile(r"[0-9]{4,8}\Z")
SAFE_SEVERITIES = frozenset({"critical", "warning", "unknown", "info", "informational"})
SAFE_STATUSES = frozenset({
    "ok", "success", "failed", "error", "unknown", "partial", "complete",
    "unavailable", "not-collected", "permission-denied", "timeout", "timed-out",
    "skipped", "not-applicable", "limited", "observed", "observed-node-only",
    "running", "stopped", "healthy", "unhealthy", "pass", "passed", "warning",
    "rejected", "incomplete", "insufficient", "no-evidence", "not-established",
    "unverified", "observed-partial", "missing",
})
# Exact source-verified static diagnostic section identifiers. Unrecognized
# dynamic keys do not earn trust merely by having a plausible spelling.
SAFE_COVERAGE_AREAS = frozenset({
    "pve-guest-pending-runtime", "pve-storage-detail-status",
    "network-vlan-runtime", "network-topology", "resilience",
    "p0-storage-correlation", "p0-volume-references", "p0-network-policy",
    "p0-backup-proof", "p0-backup-schedule", "p0-smart-model",
    "p0-task-continuity", "p1-vzdump-guest-log-samples",
    "pve-backup-job-detail", "official-backup-disk-inclusion",
    "official-storage-plugin-scope", "autonomous-readonly",
    "autonomous-inventory", "autonomous-guests", "autonomous-smart-raid",
    "autonomous-docker", "autonomous-storage", "autonomous-backup",
    "autonomous-network", "autonomous-pbs", "guest-inventory",
})


def _bounded_limit(limit: int) -> int:
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("AI read limit must be an integer from 1 to 200")
    return limit


def _safe_status(value: Any) -> str:
    return value if type(value) is str and value in SAFE_STATUSES else "unknown"


def _strict_json(raw: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, val in items:
            if key in out:
                raise ValueError("Duplicate JSON key in verified report")
            out[key] = val
        return out
    obj = json.loads(
        raw.decode("utf-8"), object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(
            ValueError("Nonfinite report number")),
    )
    if not isinstance(obj, dict):
        raise ValueError("Invalid audit report root")
    return obj


def _verified_report(run_dir: Path, *, require_native: bool = False, require_family: str | None = None) -> tuple[dict[str, Any], bytes, dict[str, Any]]:
    root = Path(run_dir).expanduser()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Audit run directory must be an existing non-symlink directory")
    report_file = root.absolute() / "report.json"
    try:
        before = read_regular_bounded(report_file, 8_000_000)
        verdict = verify_run(root, require_native=require_native, expected_report=before, require_family=require_family)
        after = read_regular_bounded(report_file, 8_000_000)
    except (OSError, UnicodeError) as exc:
        raise ValueError("Audit run could not be verified safely") from None
    if not verdict["ok"]:
        raise ValueError("Unverified report/evidence integrity; AI access refused")
    if hashlib.sha256(before).digest() != hashlib.sha256(after).digest():
        raise ValueError("Report changed during verification")
    report = _strict_json(after)
    if not isinstance(report.get("findings"), list) or not isinstance(
            report.get("coverage"), dict):
        raise ValueError("Malformed report diagnostic envelopes")
    return report, after, verdict


def _ids(value: Any, known: set[str]) -> list[str]:
    if not isinstance(value, list) or len(value) > 200:
        raise ValueError("Invalid/beyond-budget evidence references")
    if any(type(v) is not str or EVIDENCE_ID.fullmatch(v) is None or
           v not in known for v in value):
        raise ValueError("Unverified evidence reference")
    return list(value)


def _manifest(report: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str]]:
    entries = report["evidence_manifest"]
    if not isinstance(entries, list) or len(entries) > 100_000:
        raise ValueError("Invalid evidence manifest")
    ids = {v.get("id") for v in entries if isinstance(v, dict)}
    if len(ids) != len(entries) or any(
            type(v) is not str or EVIDENCE_ID.fullmatch(v) is None for v in ids):
        raise ValueError("Invalid evidence manifest identity")
    return entries, ids


def _safe_findings(report: dict[str, Any], known: set[str],
                   limit: int = 200) -> list[dict[str, Any]]:
    allowed = _source_rule_ids()
    result = []
    for index, finding in enumerate(report["findings"][:limit]):
        if not isinstance(finding, dict):
            raise ValueError("Malformed finding")
        rule = finding.get("rule_id")
        result.append({
            "index": index,
            "severity": (finding.get("severity") if
                         type(finding.get("severity")) is str and
                         finding.get("severity") in SAFE_SEVERITIES else "unknown"),
            "rule_id": rule if type(rule) is str and rule in allowed else "unregistered",
            "rule_provenance": "registered-label-not-origin-attestation",
            "evidence_ids": _ids(finding.get("evidence_ids", []), known),
            "free_text_exposed": False,
        })
    return result


def _safe_coverage(report: dict[str, Any], known: set[str],
                   limit: int = 200) -> list[dict[str, Any]]:
    result = []
    for index, (area, body) in enumerate(list(report["coverage"].items())[:limit]):
        if not isinstance(body, dict):
            raise ValueError("Malformed coverage record")
        item: dict[str, Any] = {
            "index": index,
            "area": area if type(area) is str and area in SAFE_COVERAGE_AREAS
                    else "unregistered-area",
            "status": _safe_status(body.get("status")),
            "evidence_ids": _ids(body.get("evidence_ids", []), known),
        }
        for key in ("attempted", "successful", "observed", "unverified_count"):
            value = body.get(key)
            if key in body:
                if value is not None and (type(value) is not int or value < 0):
                    raise ValueError("Invalid coverage diagnostic count")
                item[key] = value
        for key in ("reconciled", "complete", "deletion_safe"):
            if key in body:
                value = body[key]
                if value is not None and type(value) is not bool:
                    raise ValueError("Invalid coverage diagnostic Boolean")
                item[key] = value
        result.append(item)
    return result


def _safe_manifest(entries: list[dict[str, Any]],
                   limit: int = 200) -> list[dict[str, Any]]:
    result = []
    for rec in entries[:limit]:
        if not isinstance(rec, dict):
            raise ValueError("Malformed evidence entry")
        rc = rec.get("returncode")
        seconds = rec.get("elapsed_seconds")
        if rc is not None and type(rc) is not int:
            raise ValueError("Invalid evidence return code")
        if seconds is not None and (type(seconds) not in (float, int) or
                                    seconds < 0 or seconds > 86400):
            raise ValueError("Invalid evidence elapsed time")
        if type(rec.get("truncated")) is not bool:
            raise ValueError("Evidence truncation flag missing or invalid")
        result.append({
            "id": rec["id"], "status": _safe_status(rec.get("status")),
            "returncode": rc, "truncated": rec["truncated"],
            "sha256": rec["sha256"],
            "raw_payload_exposed": False,
        })
    return result


def get_capabilities() -> dict[str, Any]:
    return {
        "schema": "pve-deepaudit-ai-read-tools-v1",
        "tools": sorted(TOOL_NAMES),
        "run_host_commands": False, "arbitrary_shell": False,
        "network_access": False, "read_unverified_run": False,
        "raw_evidence_exposed": False,
        "authenticity": "local-integrity-only-no-attestation",
        "note": "Tool schemas are immutable; model output cannot grant new permissions.",
    }


def plan_scan(profile: str = "baseline") -> dict[str, Any]:
    """Non-executing preflight, NOT a fabricated exact dynamic command list.

    Conditional guest/backup/storage/SMART branches depend on live responses.
    Even default GET can activate a storage backend; no zero-I/O guarantee.
    """
    if profile not in {"baseline", "expanded"} or type(profile) is not str:
        raise ValueError("Unknown audit preflight profile")
    def impact(argv: tuple[str, ...]) -> str:
        if (argv[0] in {"pvesm", "zpool", "zfs", "smartctl", "nvme", "df"}
                or argv[:2] == ("lsblk", "-b")):
            return "storage_or_device_io_possible"
        if argv[0] in {"docker", "pct", "qm"}:
            return "daemon_or_guest_state_access"
        if argv[0] in {"journalctl", "sshd", "nft"}:
            return "local_security_config_or_logs"
        return "host_metadata_read"
    # Static allowlist includes commands not necessarily executed by scan.
    # Suppress the temptation to present all allowed commands as one real run.
    static_candidates = [
        {"argv": list(argv), "risk": impact(argv),
         "status": "allowed-candidate-not-guaranteed-execution"}
        for argv in sorted(STATIC)
    ]
    return {
        "schema": "pve-deepaudit-scan-plan-v1", "profile": profile,
        "executes_commands": False,
        "ready_to_execute_without_approval": False,
        "complete_exact_command_plan": False,
        "static_allowlisted_command_candidates": len(STATIC),
        "static_candidate_commands": static_candidates,
        "known_dynamic_sources": [
            "node-and-guest-inventory", "node-storage-status",
            "backup-task-pages-and-details", "VM-LXC-current-and-pending",
            "SMART-device-enumeration", "PBS-and-external-opt-ins",
        ],
        "default_opt_in_disabled": [
            "--guest-probes", "--wake-disks", "--volume-inventory",
            "--volume-detail", "--prune-preview", "--pbs-inventory",
            "--pbs-job-config", "--pbs-namespace-children",
        ],
        "risks": [
            "storage_backend_access", "disk_spinup_possible",
            "remote_backend_metadata_io", "host_permissions_unknown",
            "conditional_commands_not_predictable_offline",
        ],
        "operator_steps": [
            "Review default scan commands and current storage mounts/standby state",
            "Approve host identity, permissions and storage/guest opt-ins separately",
            "Do not equate GET or no-wake-disks with zero physical I/O",
            "Only run scan from a separately approved operating session",
        ],
        "notes": "This dry-run never executes scan and cannot certify host safety.",
    }


def _bundle(report: dict[str, Any], payload: bytes, verified: dict[str, Any],
            *, limit: int = 200) -> dict[str, Any]:
    entries, known = _manifest(report)
    return {
        "schema": SCHEMA,
        "source_integrity": {
            "verified": True, "evidence_count": verified["verified"],
            "report_sha256": hashlib.sha256(payload).hexdigest(),
            "authenticity": "local-hash-only-no-external-attestation",
        },
        "overview": {
            "guest_count": (
                len(report.get("summary", {}).get("guests", [])) if
                isinstance(report.get("summary"), dict) and
                isinstance(report["summary"].get("guests"), list) else None),
            "finding_count": len(report["findings"]),
            "coverage_area_count": len(report["coverage"]),
            "report_contains_private_raw_evidence": False,
        },
        "findings": _safe_findings(report, known, limit),
        "coverage": _safe_coverage(report, known, limit),
        "evidence": _safe_manifest(entries, limit),
        "truncated": {
            "findings": len(report["findings"]) > limit,
            "coverage": len(report["coverage"]) > limit,
            "evidence": len(entries) > limit,
        },
        "note": "Free text, dynamic names, and raw command payloads withheld; "
                "diagnostic scope is partial, not proof of system health.",
    }


def export_safe_bundle(run_dir: Path, output_dir: Path) -> Path:
    """Write one minimized report exclusively with a private file descriptor.

    Export requires offline verification and an existing destination outside
    the audit run. No raw evidence file is ever copied.
    """
    report, payload, verified = _verified_report(run_dir)
    body = json.dumps(_bundle(report, payload, verified), ensure_ascii=False,
                      allow_nan=False, sort_keys=True, separators=(",", ":"))
    if len(body.encode("utf-8")) > 2_000_000:
        raise ValueError("AI export exceeds safe size budget")
    target_dir = Path(output_dir).expanduser()
    if not target_dir.is_absolute() or target_dir.is_symlink() or not target_dir.is_dir():
        raise ValueError("Export target must be an existing absolute non-symlink directory")
    if target_dir.resolve().is_relative_to(Path(run_dir).expanduser().resolve()):
        raise ValueError("Export destination must be outside the original audit run")
    dir_fd = os.open(target_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                     getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise ValueError("Export target is not a directory")
        fd = os.open("ai-safe-bundle.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
    finally:
        os.close(dir_fd)
    return target_dir / "ai-safe-bundle.json"


def invoke_read_tool(name: str, *, run_dir: Path | None = None,
                     evidence_id: str = "", profile: str = "baseline",
                     limit: int = 50) -> dict[str, Any]:
    """Closed query router. No arbitrary caller-supplied shell or probe."""
    if type(name) is not str or name not in TOOL_NAMES:
        raise ValueError("Unregistered AI tool")
    if name == "get_capabilities":
        return get_capabilities()
    if name == "plan_scan":
        return plan_scan(profile)
    if run_dir is None:
        raise ValueError("Verified audit run required")
    cap = _bounded_limit(limit)
    report, payload, verdict = _verified_report(run_dir)
    entries, known = _manifest(report)
    common = {
        "schema": "pve-deepaudit-ai-tool-result-v1",
        "source_integrity": "local-hash-verified-not-authenticated",
        "report_sha256": hashlib.sha256(payload).hexdigest(),
    }
    if name == "verify_run":
        return {**common, "verified": True, "evidence_count": verdict["verified"],
                "problems_count": 0}
    if name == "get_findings":
        return {**common, "findings": _safe_findings(report, known, cap),
                "total": len(report["findings"]),
                "truncated": len(report["findings"]) > cap}
    if name == "get_coverage":
        return {**common, "coverage": _safe_coverage(report, known, cap),
                "total": len(report["coverage"]),
                "truncated": len(report["coverage"]) > cap}
    if name == "read_evidence":
        if type(evidence_id) is not str or EVIDENCE_ID.fullmatch(evidence_id) is None:
            raise ValueError("Invalid evidence ID")
        rec = next((v for v in entries if v["id"] == evidence_id), None)
        if rec is None:
            raise ValueError("Evidence ID not found in verified report")
        return {**common, "evidence": _safe_manifest([rec], 1)[0],
                "raw_payload": "withheld",
                "note": "Original command payload is deliberately not exposed to AI."}
    raise ValueError("AI tool denied")
