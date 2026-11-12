"""Data-only recovery assurance imports; no PBS login, host config reads or restores.

Reports supplied by an operator are NOT independent verification. Source bytes
are hashed but never preserved. An allowlisted schema prevents free-text
credentials from reaching evidence, reports or Codex summaries.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

SCHEMA = "pve-recovery-assurance-v1"
MAX_BYTES = 256_000
AGE = {"host": 30, "pbs_verify": 30, "pbs_maintenance": 45, "restore": 180}
_DATE_KEYS = {"latest_archive_at", "second_copy_at", "restore_plan_at",
              "last_verify_at", "last_gc_at", "last_prune_at", "last_success_at"}


def _timestamp(value: Any, now: datetime) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("Invalid timestamp in recovery assurance evidence")
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid recovery assurance timestamp") from exc
    if stamp.tzinfo is None:
        raise ValueError("Recovery evidence timestamps require a timezone")
    stamp = stamp.astimezone(timezone.utc)
    if not 1420070400 <= stamp.timestamp() <= now.timestamp() + 86400:
        raise ValueError("Recovery timestamp is outside supported boundaries")
    return stamp.isoformat()


def _age(when: str | None, now: datetime) -> float | None:
    if when is None:
        return None
    return max(0.0, (now - datetime.fromisoformat(when)).total_seconds() / 86400)


def _fields(obj: Any, allowed: set[str], *, required: set[str] = frozenset()) -> dict:
    if not isinstance(obj, dict) or (set(obj) - allowed) or not required <= set(obj):
        raise ValueError("Unsupported field or structure in recovery assurance evidence")
    return obj


def _finding(code: str, severity: str, detail: str, eid: str, target: str) -> dict:
    return {"rule_id": code, "severity": severity, "title": code.replace("_", " ").title(),
            "detail": detail[:360], "target": target, "evidence_ids": [eid],
            "source": "external:unverified-recovery-metadata"}


def import_recovery_evidence(spec: str, store: Any, *,
                             now: datetime | None = None) -> tuple[list[dict], dict, dict]:
    if "=" not in spec:
        raise ValueError("Specify LABEL=/absolute/path.json")
    name, filename = spec.split("=", 1)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}", name):
        raise ValueError("Invalid recovery evidence label")
    path = Path(filename)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("Recovery evidence must be an existing regular absolute file, not a symlink")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Recovery evidence exceeds 256KB")
    source = path.read_bytes()
    if len(source) > MAX_BYTES:
        raise ValueError("Recovery evidence exceeds 256KB")
    checksum = hashlib.sha256(source).hexdigest()
    try:
        payload = json.loads(source.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Recovery evidence must be UTF-8 JSON") from exc
    document = _fields(payload,
        {"schema", "observed_at", "source", "host_config", "pbs", "restore_tests"},
        required={"schema", "observed_at", "source"})
    if document["schema"] != SCHEMA or document["source"] not in ("operator-attested", "pbs-export"):
        raise ValueError("Unknown recovery evidence schema/source")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    observed = _timestamp(document["observed_at"], current)
    host = document.get("host_config")
    host_safe = None
    if host is not None:
        host = _fields(host, {"latest_archive_at", "second_copy_at",
                              "encrypted", "restore_plan_at"})
        host_safe = {k: _timestamp(host.get(k), current)
                     for k in ("latest_archive_at", "second_copy_at", "restore_plan_at")}
        enc = host.get("encrypted")
        if enc is not None and type(enc) is not bool:
            raise ValueError("Encrypted metadata must be true/false/null")
        host_safe["encrypted"] = enc
    pbs = document.get("pbs", [])
    restore = document.get("restore_tests", [])
    if not isinstance(pbs, list) or len(pbs) > 32:
        raise ValueError("PBS evidence must contain at most 32 datastores")
    if not isinstance(restore, list) or len(restore) > 200:
        raise ValueError("Restore test evidence must contain at most 200 targets")
    datastores = []
    names: set[str] = set()
    for item in pbs:
        obj = _fields(item, {"datastore", "verify_result", "last_verify_at",
                             "last_gc_at", "last_prune_at", "second_copy_at"},
                      required={"datastore"})
        label = obj["datastore"]
        if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", label):
            raise ValueError("Invalid PBS datastore identifier")
        if label in names:
            raise ValueError("Duplicate PBS datastore evidence")
        names.add(label)
        state = obj.get("verify_result", "unknown")
        if state not in ("ok", "failed", "unknown"):
            raise ValueError("Invalid PBS verification result")
        safe = {"datastore": label, "verify_result": state}
        safe.update({key: _timestamp(obj.get(key), current)
                     for key in ("last_verify_at", "last_gc_at",
                                 "last_prune_at", "second_copy_at")})
        datastores.append(safe)
    drills = []
    targets: set[str] = set()
    for item in restore:
        obj = _fields(item, {"target", "last_success_at", "result"},
                      required={"target", "result"})
        target = obj["target"]
        if not isinstance(target, str) or not re.fullmatch(
                r"(?:qemu|lxc)/[1-9][0-9]{1,9}|host", target):
            raise ValueError("Invalid restore drill target")
        if target in targets:
            raise ValueError("Duplicate restore drill target")
        targets.add(target)
        if obj["result"] not in ("pass", "fail", "not-run"):
            raise ValueError("Invalid restore drill result")
        drills.append({"target": target, "result": obj["result"],
                       "last_success_at": _timestamp(obj.get("last_success_at"), current)})
    projected = {
        "schema": SCHEMA, "source": document["source"], "observed_at": observed,
        "source_sha256": checksum, "trust": "external-unverified",
        "host_config": host_safe, "pbs": datastores, "restore_tests": drills,
    }
    evidence = store.record("adapter", "recovery-evidence-" + name,
                            ["import-recovery-evidence", name],
                            "ok", json.dumps(projected), "", 0, 0.0, MAX_BYTES)
    eid = evidence["id"]
    findings = []
    def add(code: str, severity: str, detail: str, target: str = "recovery") -> None:
        findings.append(_finding(code, severity, detail, eid, target))
    if host_safe is None or host_safe["latest_archive_at"] is None:
        add("HOST_CONFIG_BACKUP_UNVERIFIED", "unknown",
            "No independently confirmed Proxmox host configuration backup timestamp")
    else:
        if _age(host_safe["latest_archive_at"], current) > AGE["host"]:
            add("HOST_CONFIG_BACKUP_STALE_REPORTED", "warning",
                "External metadata reports host configuration archive older than 30 days")
        if not host_safe["second_copy_at"]:
            add("HOST_CONFIG_SECOND_COPY_UNKNOWN", "unknown",
                "External metadata does not establish a second host configuration copy")
        elif _age(host_safe["second_copy_at"], current) > AGE["host"]:
            add("HOST_CONFIG_SECOND_COPY_STALE_REPORTED", "warning",
                "Externally reported host backup secondary copy is older than 30 days")
        if host_safe["encrypted"] is False:
            add("HOST_CONFIG_UNENCRYPTED_REPORTED", "warning",
                "External metadata explicitly reports host configuration backup unencrypted")
        if not host_safe["restore_plan_at"]:
            add("HOST_CONFIG_RESTORE_PLAN_UNKNOWN", "unknown",
                "No recent host configuration restore plan date was provided")
    if not datastores:
        add("PBS_VERIFICATION_UNVERIFIED", "unknown",
            "No external PBS datastore verification evidence supplied", "pbs")
    for item in datastores:
        target = "pbs/" + item["datastore"]
        if item["verify_result"] == "failed":
            add("PBS_VERIFY_FAILURE_REPORTED", "warning",
                "External metadata reports an unsuccessful PBS verification", target)
        elif item["verify_result"] != "ok" or item["last_verify_at"] is None:
            add("PBS_VERIFICATION_UNVERIFIED", "unknown",
                "No completed successful PBS verify timestamp in supplied metadata", target)
        elif _age(item["last_verify_at"], current) > AGE["pbs_verify"]:
            add("PBS_VERIFY_STALE_REPORTED", "warning",
                "External metadata reports PBS verify older than 30 days", target)
        if not item["last_gc_at"] or not item["last_prune_at"]:
            add("PBS_MAINTENANCE_UNVERIFIED", "unknown",
                "PBS garbage collection/prune last success dates are incomplete", target)
        elif (max(_age(item["last_gc_at"], current),
                  _age(item["last_prune_at"], current)) > AGE["pbs_maintenance"]):
            add("PBS_MAINTENANCE_STALE_REPORTED", "warning",
                "Externally reported GC or prune job last success is over 45 days old", target)
        if not item["second_copy_at"]:
            add("PBS_SECOND_COPY_UNVERIFIED", "unknown",
                "No evidence of a second PBS backup copy was supplied", target)
    if not drills:
        add("RECOVERY_DRILL_UNVERIFIED", "unknown",
            "No restore-test evidence supplied; a backup file cannot prove recoverability")
    for item in drills:
        if item["result"] == "fail":
            add("RESTORE_DRILL_FAILURE_REPORTED", "warning",
                "Supplied external metadata reports a failed restore drill", item["target"])
        if not item["last_success_at"]:
            add("RESTORE_DRILL_UNVERIFIED", "unknown",
                "No verified successful restore-test timestamp in supplied metadata", item["target"])
        elif _age(item["last_success_at"], current) > AGE["restore"]:
            add("RESTORE_DRILL_STALE_REPORTED", "warning",
                "Externally reported successful restore drill is over 180 days old", item["target"])
    metadata = {"source": "recovery-assurance:" + name,
                "status": "imported-unverified",
                "schema": SCHEMA, "sha256": checksum, "evidence_id": eid}
    return findings, metadata, projected
