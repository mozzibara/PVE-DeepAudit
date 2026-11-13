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
import os
import hmac
from urllib.parse import quote
import ssl
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler
from .safeio import read_regular_bounded

MAX_RESPONSE = 256_000
PATHS = ("admin/verify", "admin/gc", "admin/prune")
SNAPSHOT_PATH = re.compile(r"admin/datastore/[A-Za-z0-9][A-Za-z0-9_.-]{0,100}/snapshots(?:\\?ns=[A-Za-z0-9_.%/-]{1,240})?\\Z")
TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){0,7}\\Z")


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
    if path not in PATHS and path != "version" and not SNAPSHOT_PATH.fullmatch(path):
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
                         timeout: int = 8,
                         snapshot_targets: tuple[str, ...] = ()) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Only three PBS GETs, no redirects, no backup job execution."""
    if len(snapshot_targets) > 8 or any(
            not isinstance(t, str) or not TARGET.fullmatch(t)
            or any(p in (".", "..") for p in t.split("/"))
            for t in snapshot_targets):
        raise ValueError("PBS snapshots require up to 8 explicit datastore/namespace selectors")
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
        "snapshots": {}, "server_version": "not-queried",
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
    # Snapshot metadata is optional and namespace-specific. A successful list
    # never proves all namespaces, data chunks, or restoration integrity.
    if snapshot_targets:
        private_key = os.urandom(32)
        try:
            version, version_digest = _get_json(origin, "version", authorization, context, timeout)
            ver = version.get("version") if isinstance(version, dict) else None
            match = re.fullmatch(r"([0-9]{1,2})\\.([0-9]{1,2})(?:\\.[0-9]{1,3})?.*", ver) if isinstance(ver, str) and len(ver) <= 64 else None
            safe_version = match.group(1) + "." + match.group(2) if match else "unknown"
            result["server_version"] = safe_version
            rec = store.record("pbs-readonly", "pbs-version", ["pbs-get", "version"],
                "ok" if match else "error",
                json.dumps({"version_family": safe_version, "response_sha256": version_digest}),
                "", 0 if match else 1, 0.0, 5000)
        except (OSError, ValueError, TimeoutError):
            result["server_version"] = "unknown"
            rec = store.record("pbs-readonly", "pbs-version", ["pbs-get", "version"],
                "error", "", "PBS API version unavailable or not recognized",
                None, 0.0, 200)
        result["evidence_ids"].append(rec["id"])
        for target in snapshot_targets:
            store_id, _, namespace = target.partition("/")
            path = "admin/datastore/" + store_id + "/snapshots"
            if namespace:
                path += "?ns=" + quote(namespace, safe="/")
            digest = hmac.new(private_key, target.encode(), hashlib.sha256).hexdigest()[:24]
            label = "pbs-snapshots-" + digest
            try:
                snapshots, response_digest = _get_json(origin, path, authorization, context, timeout)
                projected = project_snapshot_metadata(snapshots, private_key)
                if projected is None:
                    raise ValueError("PBS snapshot list schema rejected")
                rec = store.record("pbs-readonly", label, ["pbs-get", "snapshots"],
                    "ok", json.dumps({"response_sha256": response_digest, **projected}),
                    "", 0, 0.0, 80000)
                result["snapshots"][digest] = {**projected, "evidence_id": rec["id"]}
                if projected["verification"]["failed"]:
                    findings.append({"rule_id": "PBS_VISIBLE_SNAPSHOT_LAST_VERIFY_FAILED",
                        "severity": "warning", "title": "PBS snapshot reported failed last verification",
                        "detail": f"{projected['verification']['failed']} caller-visible snapshot(s) report failed last verification; no independent chunk check or restore was executed",
                        "target": label, "evidence_ids": [rec["id"]],
                        "source": "native:pbs-snapshot-metadata"})
            except (OSError, ValueError, TimeoutError):
                rec = store.record("pbs-readonly", label, ["pbs-get", "snapshots"],
                    "error", "", "PBS snapshot GET denied, unavailable or schema rejected",
                    None, 0.0, 200)
                result["snapshots"][digest] = {"status": "unknown", "evidence_id": rec["id"]}
            result["evidence_ids"].append(rec["id"])
    return result, findings


def project_snapshot_metadata(data: Any, secret: bytes) -> dict[str, Any] | None:
    """Official /admin/datastore/{store}/snapshots last verification metadata.

    Drop backup IDs, namespace names, owners, comments, fingerprints and files.
    Only the caller-provided namespace is checked; no recursive enumeration.
    """
    if not isinstance(data, list) or len(data) > 1000 or not isinstance(secret, bytes) or len(secret) < 32:
        return None
    counts = {"ok": 0, "failed": 0, "unknown": 0, "absent": 0}
    snapshots = []
    seen = set()
    for row in data:
        if not isinstance(row, dict):
            return None
        typ, name, timestamp = row.get("backup-type"), row.get("backup-id"), row.get("backup-time")
        if typ not in ("vm", "ct", "host") or not isinstance(name, str) or not name or len(name) > 200:
            return None
        if type(timestamp) is not int or timestamp < 0 or timestamp > 4102444800:
            return None
        selector = f"{typ}/{name}/{timestamp}"
        digest = hmac.new(secret, selector.encode(), hashlib.sha256).hexdigest()[:24]
        if digest in seen:
            return None
        seen.add(digest)
        raw_state = row.get("verification")
        if raw_state is None:
            state = "absent"
        elif isinstance(raw_state, dict):
            state = raw_state.get("state")
            if state not in ("ok", "failed"):
                state = "unknown"
        else:
            return None
        counts[state] += 1
        snapshots.append({"snapshot_hmac": digest, "type": typ,
                          "backup_time": timestamp, "last_verification_state": state})
    return {"status": "observed-namespace-only", "visible_snapshots": len(snapshots),
            "snapshots": snapshots, "verification": counts,
            "all_namespaces_visible_proven": False, "chunk_verification_performed": False,
            "restore_proven": False,
            "scope": "caller-visible-nonrecursive-namespace-last-reported-verify-state"}
