"""Bounded in-memory administrative observation projectors.

No transport, OS command execution, disk writes, new privilege, or guest
authentication claim. Raw QGA output may only pass to a reviewed per-source
projector in memory. Private package rows are NOT portable evidence.
"""
from __future__ import annotations

import json
import re
from typing import Any
from .privacy_projection import token
from .guest_evidence_import import _identity

MAX_TEXT = 120_000
MAX_ROWS = 10_000
MAX_GUESTS = 256
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}\Z")
_FREEBSD_VERSION = re.compile(r"[0-9][A-Za-z0-9.+~-]{0,189}(?:_[0-9]{1,9})?(?:,[0-9]{1,9})?\Z")
_DEB_VERSION = re.compile(r"(?:[0-9]{1,9}:)?[0-9][A-Za-z0-9.+~-]{0,199}\Z")
_PROCESS = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}|\[[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\])\Z")
_HA_VERSION = re.compile(r"[0-9][A-Za-z0-9.+~-]{0,79}\Z")


def _bounded_text(raw: Any) -> bool:
    return type(raw) is str and len(raw) <= MAX_TEXT and "\x00" not in raw


def _match(value: Any, pattern: re.Pattern) -> str | None:
    return value if type(value) is str and pattern.fullmatch(value) else None


def project_freebsd_packages(raw: str) -> dict[str, Any]:
    """Fixed pkg query %n TAB %v only; PORTEPOCH comma and PORTREVISION."""
    result: dict[str, Any] = {
        "status": "unknown", "packages": [], "count": 0, "rejected": 0,
        "epoch_grammar_recovered": 0, "rejection_categories": {},
    }
    if not _bounded_text(raw) or not raw.strip():
        return result
    rows = raw.splitlines()
    if len(rows) > MAX_ROWS:
        return {**result, "status": "partial", "rejection_categories": {"ROW_CAP": 1}}
    seen: set[str] = set()
    for line in rows:
        fields = line.split("\t")
        if (len(fields) != 2 or not _match(fields[0], _PACKAGE) or
                not _match(fields[1], _FREEBSD_VERSION)):
            category = "PACKAGE_GRAMMAR"
        elif fields[0] in seen:
            category = "DUPLICATE_PACKAGE"
        else:
            name, version = fields
            seen.add(name)
            result["packages"].append({"name": name, "version": version})
            result["epoch_grammar_recovered"] += int("," in version)
            continue
        result["rejected"] += 1
        categories = result["rejection_categories"]
        categories[category] = categories.get(category, 0) + 1
    result["count"] = len(result["packages"])
    result["status"] = "partial" if result["rejected"] else "observed"
    return result


def project_process_labels(raw: str, *, secret: bytes) -> dict[str, Any]:
    """Fixed comm-only column; HMAC labels, no PID/argv/path or raw rejects."""
    if type(secret) is not bytes or len(secret) < 32:
        raise ValueError("Independent run key required")
    result: dict[str, Any] = {"status": "unknown", "count": 0, "rejected": 0,
                             "rejection_categories": {}, "labels": []}
    if not _bounded_text(raw) or not raw.strip():
        return result
    rows = raw.splitlines()
    if len(rows) > MAX_ROWS:
        return {**result, "status": "partial", "rejection_categories": {"ROW_CAP": 1}}
    for line in rows:
        value = line.strip()
        if _match(value, _PROCESS):
            result["labels"].append(token(secret, "admin-process-label", value))
        else:
            result["rejected"] += 1
    result["count"] = len(result["labels"])
    if result["rejected"]:
        result["rejection_categories"]["PROCESS_LABEL_GRAMMAR"] = result["rejected"]
    result["status"] = "partial" if result["rejected"] else "observed"
    return result


def project_pbs_versions(dpkg: str, apt_policy: str, cli_package: str,
                         cli_running: str) -> dict[str, Any]:
    """Cached policy only. CLI running report is not independent binary proof."""
    def version(value: Any) -> str | None:
        return _match(value.strip(), _DEB_VERSION) if _bounded_text(value) else None

    installed = version(dpkg)
    apt = {"Installed": [], "Candidate": []}
    if _bounded_text(apt_policy):
        for line in apt_policy.splitlines():
            match = re.fullmatch(r"\s*(Installed|Candidate):[ \t]+(\S+)[ \t]*", line)
            if match:
                apt[match[1]].append(version(match[2]))
    apt_installed = apt["Installed"][0] if len(apt["Installed"]) == 1 else None
    candidate = apt["Candidate"][0] if len(apt["Candidate"]) == 1 else None
    cli_pkg = version(cli_package)
    running = version(cli_running)
    agree = installed == apt_installed if installed and apt_installed else None
    complete = bool(agree and candidate and cli_pkg and running)
    return {
        "status": "observed" if complete else "partial",
        "installed": installed, "apt_installed": apt_installed,
        "candidate": candidate, "installed_sources_agree": agree,
        "cli_package_reported": cli_pkg, "cli_running_reported": running,
        "cli_package_matches_candidate": cli_pkg == candidate if cli_pkg and candidate else None,
        "cli_package_matches_installed": cli_pkg == installed if cli_pkg and installed else None,
        "independent_running_binary": None, "remote_tls_acl_verified": False,
        "restore_verified": False,
    }


def _unique_pairs(rows: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in rows:
        if key in result:
            raise ValueError("Duplicate QGA field")
        result[key] = value
    return result


def decode_qga_completion(raw: str) -> dict[str, Any]:
    """Require explicit completion and non-truncation; unknown means stop.

    Returned output is transient raw text, not a persistable record. The
    caller must never forward it to external AI or EvidenceStore.
    """
    failure = {"status": "unknown", "execution_uncertain": True, "output": None}
    if not _bounded_text(raw):
        return failure
    try:
        data = json.loads(raw, object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError, RecursionError):
        return failure
    if type(data) is not dict or set(data) - {
            "exited", "exitcode", "signal", "out-data", "err-data",
            "out-truncated", "err-truncated", "pid"}:
        return failure
    def flag(key: str, expected: int) -> bool:
        return type(data.get(key)) in (bool, int) and data[key] == expected
    if not flag("exited", 1) or not flag("out-truncated", 0):
        return failure
    if "err-truncated" in data and not flag("err-truncated", 0):
        return failure
    code = data.get("exitcode")
    if type(code) is not int or not 0 <= code <= 255 or "signal" in data:
        return failure
    if code != 0:
        return {"status": "unavailable", "execution_uncertain": False, "output": None}
    output = data.get("out-data")
    if not _bounded_text(output):
        return failure
    if "err-data" in data and not _bounded_text(data["err-data"]):
        return failure
    return {"status": "observed", "execution_uncertain": False, "output": output}


def project_ha_component(component: str, data: Any) -> dict[str, Any]:
    """Fixed HA info fields only; device-reported candidate is not official."""
    if component not in ("core", "os", "supervisor"):
        raise ValueError("Unregistered HA component")
    result: dict[str, Any] = {"status": "unknown", "component": component}
    if type(data) is not dict or len(data) > 128:
        return result
    result.update(version=_match(data.get("version"), _HA_VERSION),
                  reported_latest=_match(data.get("version_latest"), _HA_VERSION))
    fields = ["update_available"]
    if component == "supervisor":
        fields += ["healthy", "supported"]
    for field in fields:
        value = data.get(field)
        result[field] = value if type(value) is bool else None
    result["status"] = ("observed" if all(value is not None
                         for key, value in result.items() if key != "status") else "partial")
    return result


def plan_admin_routes(inventory: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Candidate routes only, NOT authorization or independent incarnation.

    Revalidation against live authoritative discovery and independent policy
    is required before any future executor. No caller-provided command.
    """
    if type(inventory) is not list or len(inventory) > MAX_GUESTS:
        raise ValueError("Unbounded inventory")
    seen = set()
    plan = []
    for row in inventory:
        if type(row) is not dict:
            raise ValueError("Invalid discovered target")
        kind, vmid = _identity(row.get("type"), row.get("vmid"))
        if vmid in seen:
            raise ValueError("Duplicate guest identifier")
        seen.add(vmid)
        state = row.get("status")
        if state not in ("running", "stopped", "paused", "suspended"):
            state = "unknown"
        if state != "running":
            route, reason = "none", "not-running-or-unverified"
        elif row.get("lock") not in (None, ""):
            route, reason = "none", "locked"
        else:
            route, reason = ("pct" if kind == "lxc" else "qga-probe"), "candidate-only"
        plan.append({"type": kind, "vmid": vmid, "state": state, "route": route, "reason": reason})
    return plan
