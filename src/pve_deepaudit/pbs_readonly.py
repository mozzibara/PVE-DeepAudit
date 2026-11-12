"""Opt-in, read-only PBS status probes with a strictly limited HTTPS trust boundary.

This is NOT a restore/verify test or proof of full PBS visibility: datastore
permission filtering and individual job success are independent questions.
Never persists raw API documents, Authorization headers, tokens, hostnames,
job IDs, namespace names, or backup snapshots.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import ssl
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from .safeio import read_regular_bounded

MAX_RESPONSE = 256_000
PATHS = ("admin/verify", "admin/gc", "admin/prune")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def _origin(text: str) -> str:
    if not isinstance(text, str) or len(text) > 253:
        raise ValueError("Invalid PBS URL")
    url = urlsplit(text)
    if url.scheme != "https" or url.username or url.password or url.query or url.fragment:
        raise ValueError("PBS endpoint must be an HTTPS origin without credentials/query")
    if url.path not in ("", "/") or not url.hostname:
        raise ValueError("PBS endpoint must not include API paths")
    if not re.fullmatch(r"[A-Za-z0-9.:\-\[\]]{1,253}", url.netloc):
        raise ValueError("Invalid PBS authority")
    try:
        port = url.port
    except ValueError as exc:
        raise ValueError("Invalid PBS port") from exc
    if port is None:
        port = 8007
    if not 1 <= port <= 65535:
        raise ValueError("Invalid PBS port")
    return f"https://{url.hostname if ':' not in url.hostname else '['+url.hostname+']'}:{port}"


def _token(path: Path) -> str:
    content = read_regular_bounded(path, 1024, min_bytes=20, require_private=True)
    try:
        value = content.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid PBS token format") from exc
    # PBS API tokens: PBSAPIToken=USER@REALM!TOKEN:SECRET
    if not re.fullmatch(
            r"PBSAPIToken=[A-Za-z0-9_.-]{1,80}@[A-Za-z0-9_.-]{1,32}!"
            r"[A-Za-z0-9_.-]{1,80}:[A-Za-z0-9._~-]{10,180}", value):
        raise ValueError("PBS token file must contain one PBSAPIToken authorization value")
    return value


def _get_json(origin: str, path: str, authorization: str,
              context: ssl.SSLContext, timeout: int) -> tuple[Any, str]:
    if path not in PATHS:
        raise ValueError("PBS endpoint not in read-only allowlist")
    request = Request(f"{origin}/api2/json/{path}", method="GET",
                      headers={"Authorization": authorization,
                               "Accept": "application/json"})
    opener = build_opener(HTTPSHandler(context=context), _NoRedirect())
    with opener.open(request, timeout=timeout) as response:
        # No response body can be saved before the size/type checks.
        if response.status != 200:
            raise ValueError("PBS read-only GET failed")
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("PBS response exceeds bounded limit")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("PBS response was not UTF-8 JSON") from exc
    if not isinstance(payload, dict) or "data" not in payload:
        raise ValueError("PBS response missing data envelope")
    return payload["data"], hashlib.sha256(raw).hexdigest()


def _projection(data: Any) -> dict[str, Any]:
    if not isinstance(data, list) or len(data) > 2000:
        raise ValueError("PBS job inventory not a bounded list")
    outcomes = {"ok": 0, "failure": 0, "unknown": 0}
    for row in data:
        if not isinstance(row, dict):
            raise ValueError("PBS job inventory contains non-object")
        status = row.get("status")
        if status is not None and not isinstance(status, dict):
            raise ValueError("PBS job status malformed")
        state = status.get("last-run-state") if isinstance(status, dict) else None
        if isinstance(state, str) and state.strip().upper() == "OK":
            outcomes["ok"] += 1
        elif isinstance(state, str) and state.upper().startswith(("ERROR", "FAIL")):
            outcomes["failure"] += 1
        else:
            outcomes["unknown"] += 1
    return {"visible_jobs": len(data), "last_run_state_counts": outcomes,
            "snapshot_verification": "unknown", "snapshot_count_verified": None,
            "datastore_acl_completeness": "unknown", "namespace_coverage": "unknown",
            "restore_proven": False, "all_datastores_visible_proven": False,
            "scope": "caller-visible-job-list-only-not-all-datastores"}


def collect_pbs_readonly(url: str, token_file: Path, store: Any, *,
                         ca_file: Path | None = None,
                         timeout: int = 8) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Only three PBS GETs, no redirects, no backup job execution."""
    origin = _origin(url)
    authorization = _token(token_file)
    context = ssl.create_default_context()
    if ca_file is not None:
        raw_ca = read_regular_bounded(ca_file, 128_000, min_bytes=50)
        try:
            context.load_verify_locations(cadata=raw_ca.decode("ascii"))
        except (UnicodeDecodeError, ssl.SSLError) as exc:
            raise ValueError("PBS CA file invalid") from exc
    timeout = max(1, min(timeout, 20))
    endpoint_sha256 = hashlib.sha256(origin.encode()).hexdigest()
    result: dict[str, Any] = {
        "status": "partial", "trust": "authenticated-pbs-api-permission-scoped",
        "endpoint_hash": endpoint_sha256[:16], "jobs": {},
        "evidence_ids": [], "requested_gets": len(PATHS),
        "restore_proven": False, "snapshot_verification": "unknown",
        "all_datastores_visible_proven": False,
        "scope": "PBS GET /admin/{verify,gc,prune}; no snapshots, credentials, logs or restore operations",
    }
    findings: list[dict[str, Any]] = []
    for name in PATHS:
        label = name.rsplit("/", 1)[-1]
        try:
            data, digest = _get_json(origin, name, authorization, context, timeout)
            projected = _projection(data)
            rec = store.record(
                "pbs-readonly", f"pbs-{label}", ["pbs-get", label], "ok",
                json.dumps({"response_sha256": digest, **projected}),
                "", 0, 0.0, 5000)
            result["jobs"][label] = projected
            result["jobs"][label]["evidence_id"] = rec["id"]
            result["evidence_ids"].append(rec["id"])
            if projected["last_run_state_counts"]["failure"]:
                findings.append({
                    "rule_id": "PBS_LIVE_JOB_LAST_RUN_FAILURE", "severity": "warning",
                    "title": "PBS job list contains a reported failed last run",
                    "detail": f"{label}: {projected['last_run_state_counts']['failure']} visible job(s) have failed last-run status; permission scope and current recoverability unproven",
                    "target": f"pbs/{label}", "evidence_ids": [rec["id"]],
                    "source": "native:pbs-authenticated-get",
                })
            if projected["last_run_state_counts"]["unknown"] or not projected["visible_jobs"]:
                findings.append({
                    "rule_id": "PBS_LIVE_JOB_STATUS_UNKNOWN", "severity": "unknown",
                    "title": "PBS scheduled job execution not fully confirmed",
                    "detail": f"{label}: no successful last-run state for some or all visible jobs; absence is not evidence of all datastores being healthy",
                    "target": f"pbs/{label}", "evidence_ids": [rec["id"]],
                    "source": "native:pbs-authenticated-get",
                })
        except (OSError, ValueError, TimeoutError) as exc:
            # No raw exception string: it can contain the request URL, query,
            # bearer, authorization header, or TLS server details.
            rec = store.record(
                "pbs-readonly", f"pbs-{label}", ["pbs-get", label], "error",
                "", "PBS TLS/ACL/schema/availability verification failed",
                None, 0.0, 200)
            result["jobs"][label] = {"status": "unknown", "evidence_id": rec["id"]}
            result["evidence_ids"].append(rec["id"])
            findings.append({
                "rule_id": "PBS_LIVE_GET_UNKNOWN", "severity": "unknown",
                "title": "PBS job metadata unavailable",
                "detail": f"{label}: bounded HTTPS GET did not provide a trustworthy job list",
                "target": f"pbs/{label}", "evidence_ids": [rec["id"]],
                "source": "native:pbs-authenticated-get",
            })
    return result, findings
