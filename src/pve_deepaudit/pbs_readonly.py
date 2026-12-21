"""Opt-in, read-only PBS status probes with a strictly limited HTTPS trust boundary.

This is NOT a restore/verify test or proof of full PBS visibility: datastore
permission filtering and individual job success are independent questions.
Never persists raw API documents, Authorization headers, tokens, hostnames,
job IDs, namespace names, or backup snapshots.
"""
from __future__ import annotations

from .direct_evidence import record_direct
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
from urllib.error import HTTPError
from http.client import HTTPException
from .safeio import read_regular_bounded

MAX_RESPONSE = 256_000
PATHS = ("admin/verify", "admin/gc", "admin/prune")
SNAPSHOT_PATH = re.compile(r"admin/datastore/[A-Za-z0-9][A-Za-z0-9_.-]{0,100}/snapshots(?:\?ns=[A-Za-z0-9_.%/-]{1,240})?\Z")
TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){0,7}\Z")


class _PBSGetFailure(ValueError):
    """Fixed phase label only: never retain endpoint, response or exception text."""
    def __init__(self, state):
        if state not in ("ACCESS_UNAVAILABLE", "EXECUTION_FAILED", "TRANSPORT_FAILED", "LIMIT_EXCEEDED", "PARSE_FAILED"):
            raise ValueError("Unqualified PBS GET failure phase")
        self.state = state
        super().__init__(state)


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
              context: ssl.SSLContext, timeout: int, *, classify_failures: bool = False) -> tuple[Any, str]:
    from .pbs_inventory_assurance import is_safe_inventory_path
    from .pbs_job_assurance import is_safe_job_config_path
    if (path not in PATHS and path != "version" and
            not SNAPSHOT_PATH.fullmatch(path) and not is_safe_inventory_path(path)
            and not is_safe_job_config_path(path)):
        raise ValueError("PBS endpoint not in read-only allowlist")
    request = Request(f"{origin}/api2/json/{path}", method="GET",
                      headers={"Authorization": authorization,
                               "Accept": "application/json"})
    opener = build_opener(HTTPSHandler(context=context), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            # No response body can be saved before the size/type checks.
            if response.status != 200:
                if classify_failures:
                    raise _PBSGetFailure("ACCESS_UNAVAILABLE" if response.status in (401, 403) else "EXECUTION_FAILED")
                raise ValueError("PBS read-only GET failed")
            raw = response.read(MAX_RESPONSE + 1)
    except HTTPError as exc:
        if not classify_failures:
            raise
        state = "ACCESS_UNAVAILABLE" if exc.code in (401, 403) else "EXECUTION_FAILED"
        exc.close()
        raise _PBSGetFailure(state) from None
    except (OSError, HTTPException):
        if not classify_failures:
            raise
        raise _PBSGetFailure("TRANSPORT_FAILED") from None
    if len(raw) > MAX_RESPONSE:
        if classify_failures:
            raise _PBSGetFailure("LIMIT_EXCEEDED")
        raise ValueError("PBS response exceeds bounded limit")
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate PBS response JSON key")
            result[key] = value
        return result
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                             parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite PBS JSON")))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        if classify_failures:
            raise _PBSGetFailure("PARSE_FAILED") from None
        raise ValueError("PBS response was not UTF-8 JSON") from exc
    if not isinstance(payload, dict) or "data" not in payload:
        if classify_failures:
            raise _PBSGetFailure("PARSE_FAILED")
        raise ValueError("PBS response missing data envelope")
    return payload["data"], hashlib.sha256(raw).hexdigest()


def _projection(data: Any) -> dict[str, Any]:
    if not isinstance(data, list) or len(data) > 2000:
        raise ValueError("PBS job inventory not a bounded list")
    outcomes = {"ok": 0, "failure": 0, "unknown": 0}
    for row in data:
        if not isinstance(row, dict):
            raise ValueError("PBS job inventory contains non-object")
        # PBS VerificationJobStatus/PruneJobStatus flatten JobScheduleStatus.
        # Retain nested legacy fixture compatibility, but reject conflicting representations.
        status = row.get("status")
        if status is not None and not isinstance(status, dict):
            raise ValueError("PBS job status malformed")
        if status is not None and "last-run-state" in row:
            raise ValueError("PBS job status representations conflict")
        state = (status.get("last-run-state") if isinstance(status, dict)
                 else row.get("last-run-state"))
        if state is not None and not isinstance(state, str):
            raise ValueError("PBS job last-run-state malformed")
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
                         snapshot_targets: tuple[str, ...] = (),
                         datastore_inventory: bool = False,
                         job_config: bool = False,
                         namespace_children: bool = False) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Three baseline PBS GETs, plus explicit version-gated 4.2 metadata GETs."""
    if type(snapshot_targets) not in (list, tuple) or len(snapshot_targets) > 8 or any(
            not isinstance(t, str) or not TARGET.fullmatch(t)
            or any(p in (".", "..") for p in t.split("/"))
            for t in snapshot_targets):
        raise ValueError("PBS snapshots require up to 8 explicit datastore/namespace selectors")
    if len(set(snapshot_targets)) != len(snapshot_targets):
        raise ValueError("Duplicate PBS snapshot selector")
    if namespace_children and (not datastore_inventory or not any("/" in t for t in snapshot_targets)):
        raise ValueError("Parent namespace metadata requires inventory and explicit namespace targets")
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
    # A stable SHA-256 of a hostname is reversible by candidate enumeration.
    # Use an independent execution-local secret for the endpoint pseudonym.
    endpoint_sha256 = hmac.new(os.urandom(32), origin.encode(), hashlib.sha256).hexdigest()
    result: dict[str, Any] = {
        "status": "partial", "trust": "authenticated-pbs-api-permission-scoped",
        "datastores": {}, "groups": {}, "files": {}, "namespaces": {},
        "snapshots": {}, "job_configs": {}, "namespace_children": {}, "server_version": "not-queried",
        "endpoint_hash": endpoint_sha256[:16], "jobs": {},
        "evidence_ids": [], "requested_gets": 0,
        "restore_proven": False, "snapshot_verification": "unknown",
        "all_datastores_visible_proven": False,
        "scope": ("PBS permission-scoped GET metadata; explicitly selected snapshots; no raw credentials, logs or restore operations"
                  if snapshot_targets else "PBS GET /admin/{verify,gc,prune}; no snapshots, credentials, logs or restore operations"),
    }
    findings: list[dict[str, Any]] = []
    for name in PATHS:
        label = name.rsplit("/", 1)[-1]
        try:
            result["requested_gets"] += 1
            data, digest = _get_json(origin, name, authorization, context, timeout)
            projected = _projection(data)
            rec = record_direct(store, 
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
            rec = record_direct(store, 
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
            result["requested_gets"] += 1
            version, version_digest = _get_json(origin, "version", authorization, context, timeout)
            ver = version.get("version") if isinstance(version, dict) else None
            match = re.fullmatch(r"([0-9]{1,2})\.([0-9]{1,2})(?:\.[0-9]{1,3})?.*", ver) if isinstance(ver, str) and len(ver) <= 64 else None
            safe_version = match.group(1) + "." + match.group(2) if match else "unknown"
            result["server_version"] = safe_version
            rec = record_direct(store, "pbs-readonly", "pbs-version", ["pbs-get", "version"],
                "ok" if match else "error",
                json.dumps({"version_family": safe_version, "response_sha256": version_digest}),
                "", 0 if match else 1, 0.0, 5000)
        except (OSError, ValueError, TimeoutError):
            result["server_version"] = "unknown"
            rec = record_direct(store, "pbs-readonly", "pbs-version", ["pbs-get", "version"],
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
                result["requested_gets"] += 1
                snapshots, response_digest = _get_json(origin, path, authorization, context, timeout)
                projected = project_snapshot_metadata(snapshots, private_key, scope=target)
                if projected is None:
                    raise ValueError("PBS snapshot list schema rejected")
                rec = record_direct(store, "pbs-readonly", label, ["pbs-get", "snapshots"],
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
                rec = record_direct(store, "pbs-readonly", label, ["pbs-get", "snapshots"],
                    "error", "", "PBS snapshot GET denied, unavailable or schema rejected",
                    None, 0.0, 200)
                result["snapshots"][digest] = {"status": "unknown", "evidence_id": rec["id"]}
            result["evidence_ids"].append(rec["id"])
    if datastore_inventory:
        from .pbs_inventory_assurance import (
            safe_datastores, project_status, project_groups, project_files,
            project_namespaces, file_query, is_safe_inventory_path,
        )
        private_key = os.urandom(32)
        version_ok = False
        try:
            result["requested_gets"] += 1
            version, _ = _get_json(origin, "version", authorization, context, timeout)
            raw_version = version.get("version") if isinstance(version, dict) else None
            match = re.fullmatch(r"4\.([0-9]{1,2})(?:\.[0-9]{1,3})?.*", raw_version) if isinstance(raw_version, str) and len(raw_version) < 64 else None
            # This collector is intentionally only enabled on the inspected
            # 4.2+ API family; no silent fallback to old method names.
            version_ok = bool(match and int(match.group(1)) >= 2)
            result["server_version"] = "4." + match.group(1) if match else "unknown"
        except (OSError, ValueError, TimeoutError):
            result["server_version"] = "unknown"
        if not version_ok:
            rec = record_direct(store, "pbs-readonly", "pbs-inventory-version",
                ["pbs-get", "version"], "error", "",
                "PBS 4.2+ API family could not be established",
                None, 0.0, 200)
            result["evidence_ids"].append(rec["id"])
            findings.append({
                "rule_id": "PBS_INVENTORY_VERSION_UNKNOWN", "severity": "unknown",
                "title": "PBS inventory version compatibility not confirmed",
                "detail": "Extended PBS inventory skipped; API version 4.2+ must be confirmed",
                "target": "pbs/inventory", "evidence_ids": [rec["id"]],
                "source": "native:pbs-inventory"})
        else:
            # API /admin/datastore is ACL-filtered; never interpret returned
            # list as proof all datastores or namespaces are visible.
            try:
                result["requested_gets"] += 1
                stores, digest = _get_json(
                    origin, "admin/datastore", authorization, context, timeout)
                selected = safe_datastores(stores)
                if selected is None:
                    raise ValueError("PBS datastore selector list rejected")
                rec = record_direct(store, "pbs-readonly", "pbs-visible-datastores",
                    ["pbs-get", "datastores"], "ok",
                    json.dumps({"visible_datastores": len(selected),
                        "all_datastores_visible_proven": False,
                        "response_sha256": digest}), "", 0, 0.0, 5000)
                result["evidence_ids"].append(rec["id"])
                result["visible_datastores"] = len(selected)
            except (OSError, ValueError, TimeoutError):
                selected = []
                rec = record_direct(store, "pbs-readonly", "pbs-visible-datastores",
                    ["pbs-get", "datastores"], "error", "",
                    "PBS datastore list denied, unavailable or schema rejected",
                    None, 0.0, 200)
                result["evidence_ids"].append(rec["id"])
                findings.append({
                    "rule_id": "PBS_DATASTORE_VISIBILITY_UNKNOWN", "severity": "unknown",
                    "title": "PBS datastore visibility unavailable",
                    "detail": "Datastore list could not be inspected under current token permissions",
                    "target": "pbs/datastores", "evidence_ids": [rec["id"]],
                    "source": "native:pbs-inventory"})
            for name in selected:
                digest = hmac.new(private_key, ("datastore\\0" + name).encode(),
                                  hashlib.sha256).hexdigest()[:24]
                label = "pbs-datastore-status-" + digest
                try:
                    result["requested_gets"] += 1
                    response, source_digest = _get_json(
                        origin, f"admin/datastore/{name}/status",
                        authorization, context, timeout)
                    projected = project_status(response)
                    if projected is None:
                        raise ValueError("PBS datastore status schema rejected")
                    rec = record_direct(store, "pbs-readonly", label,
                        ["pbs-get", "datastore-status"], "ok",
                        json.dumps({"response_sha256": source_digest, **projected}),
                        "", 0, 0.0, 5000)
                    result["datastores"][digest] = {**projected,
                                                      "evidence_id": rec["id"]}
                except (OSError, ValueError, TimeoutError):
                    rec = record_direct(store, "pbs-readonly", label,
                        ["pbs-get", "datastore-status"], "error", "",
                        "PBS datastore status denied, unavailable or malformed",
                        None, 0.0, 200)
                    result["datastores"][digest] = {
                        "status": "unknown", "evidence_id": rec["id"]}
                result["evidence_ids"].append(rec["id"])
                # Bounded one-level namespace inventory, no recursive crawling.
                ns_label = "pbs-namespace-" + digest
                try:
                    result["requested_gets"] += 1
                    response, source_digest = _get_json(
                        origin, f"admin/datastore/{name}/namespace?max-depth=1",
                        authorization, context, timeout)
                    projected = project_namespaces(response)
                    if projected is None:
                        raise ValueError("PBS namespace schema rejected")
                    rec = record_direct(store, "pbs-readonly", ns_label,
                        ["pbs-get", "namespace"], "ok",
                        json.dumps({"response_sha256": source_digest, **projected}),
                        "", 0, 0.0, 5000)
                    result["namespaces"][digest] = {**projected,
                                                     "evidence_id": rec["id"]}
                except (OSError, ValueError, TimeoutError):
                    rec = record_direct(store, "pbs-readonly", ns_label,
                        ["pbs-get", "namespace"], "error", "",
                        "PBS namespace list denied, unavailable or malformed",
                        None, 0.0, 200)
                    result["namespaces"][digest] = {
                        "status": "unknown", "evidence_id": rec["id"]}
                result["evidence_ids"].append(rec["id"])
            if namespace_children:
                # One parent-scoped, single-level metadata GET per explicit
                # namespace target; no discovery-led recursive traversal.
                from .pbs_inventory_assurance import NAMESPACE
                for target in snapshot_targets:
                    store_name, _, namespace = target.partition("/")
                    if not namespace:
                        continue
                    target_digest = hmac.new(private_key,
                        ("namespace-parent\\0" + target).encode(),
                        hashlib.sha256).hexdigest()[:24]
                    label = "pbs-namespace-children-" + target_digest
                    if store_name not in selected or not NAMESPACE.fullmatch(namespace):
                        rec = record_direct(store, "pbs-readonly", label,
                            ["pbs-get", "namespace-children"], "error", "",
                            "Selected namespace is outside visible datastore scope",
                            None, 0.0, 200)
                        result["namespace_children"][target_digest] = {
                            "status": "unknown", "evidence_id": rec["id"]}
                        result["evidence_ids"].append(rec["id"])
                        continue
                    path = (f"admin/datastore/{store_name}/namespace?parent="
                            + quote(namespace, safe="/") + "&max-depth=1")
                    if not is_safe_inventory_path(path):
                        raise ValueError("Parent namespace GET not allowlisted")
                    try:
                        result["requested_gets"] += 1
                        response, source_digest = _get_json(
                            origin, path, authorization, context, timeout)
                        projected = project_namespaces(response)
                        if projected is None:
                            raise ValueError("PBS child namespace schema rejected")
                        # The root namespace and unrelated branches are not
                        # evidence for this caller-selected parent.
                        for row in response:
                            candidate = row["ns"]
                            if (candidate != namespace and not (
                                    candidate.startswith(namespace + "/")
                                    and candidate.count("/") == namespace.count("/") + 1)):
                                raise ValueError("PBS child namespace outside selected parent")
                        projected["explicit_parent_scoped"] = True
                        rec = record_direct(store, "pbs-readonly", label,
                            ["pbs-get", "namespace-children"], "ok",
                            json.dumps({"response_sha256": source_digest, **projected}),
                            "", 0, 0.0, 5000)
                        result["namespace_children"][target_digest] = {
                            **projected, "evidence_id": rec["id"]}
                    except (OSError, ValueError, TimeoutError):
                        rec = record_direct(store, "pbs-readonly", label,
                            ["pbs-get", "namespace-children"], "error", "",
                            "PBS child namespace list denied, unavailable or malformed",
                            None, 0.0, 200)
                        result["namespace_children"][target_digest] = {
                            "status": "unknown", "evidence_id": rec["id"]}
                        findings.append({
                            "rule_id": "PBS_NAMESPACE_CHILDREN_UNKNOWN",
                            "severity": "unknown",
                            "title": "PBS selected child namespace visibility unknown",
                            "detail": "A caller-selected namespace could not be enumerated safely",
                            "target": label, "evidence_ids": [rec["id"]],
                            "source": "native:pbs-inventory",
                        })
                    result["evidence_ids"].append(rec["id"])
            # Group/file inventory only for explicitly selected namespaces;
            # never recursively traverse all datasets or read backup contents.
            remaining_files = 8
            for target in snapshot_targets:
                store_name, _, namespace = target.partition("/")
                if store_name not in selected:
                    continue
                target_digest = hmac.new(
                    private_key, ("namespace\\0" + target).encode(),
                    hashlib.sha256).hexdigest()[:24]
                group_path = f"admin/datastore/{store_name}/groups"
                if namespace:
                    group_path += "?ns=" + quote(namespace, safe="/")
                if not is_safe_inventory_path(group_path):
                    continue
                label = "pbs-groups-" + target_digest
                try:
                    result["requested_gets"] += 1
                    rows, source_digest = _get_json(
                        origin, group_path, authorization, context, timeout)
                    projected = project_groups(rows)
                    if projected is None:
                        raise ValueError("PBS group list schema rejected")
                    rec = record_direct(store, "pbs-readonly", label,
                        ["pbs-get", "groups"], "ok",
                        json.dumps({"response_sha256": source_digest, **projected}),
                        "", 0, 0.0, 5000)
                    result["groups"][target_digest] = {**projected,
                                                        "evidence_id": rec["id"]}
                    if not projected["snapshot_count_complete"]:
                        findings.append({
                            "rule_id": "PBS_GROUP_SNAPSHOT_COUNT_UNKNOWN",
                            "severity": "unknown",
                            "title": "PBS caller-visible group snapshot count incomplete",
                            "detail": (
                                f"{projected['groups_with_unknown_backup_count']} visible group(s) "
                                "have missing or malformed backup-count; confirmed zero and "
                                "unknown counts must not be conflated"
                            ),
                            "target": label, "evidence_ids": [rec["id"]],
                            "source": "native:pbs-inventory",
                        })
                except (OSError, ValueError, TimeoutError):
                    rec = record_direct(store, "pbs-readonly", label,
                        ["pbs-get", "groups"], "error", "",
                        "PBS group list denied, unavailable or malformed",
                        None, 0.0, 200)
                    result["groups"][target_digest] = {
                        "status": "unknown", "evidence_id": rec["id"]}
                result["evidence_ids"].append(rec["id"])
                if remaining_files <= 0:
                    continue
                snaps_path = f"admin/datastore/{store_name}/snapshots"
                if namespace:
                    snaps_path += "?ns=" + quote(namespace, safe="/")
                try:
                    result["requested_gets"] += 1
                    snapshots, _ = _get_json(
                        origin, snaps_path, authorization, context, timeout)
                    if not isinstance(snapshots, list) or len(snapshots) > 1000:
                        continue
                except (OSError, ValueError, TimeoutError):
                    continue
                for snapshot in snapshots[:min(2, remaining_files)]:
                    if not isinstance(snapshot, dict):
                        continue
                    path = file_query(store_name, namespace, snapshot)
                    if path is None:
                        continue
                    remaining_files -= 1
                    snap_key = f"{snapshot['backup-type']}/{snapshot['backup-id']}/{snapshot['backup-time']}"
                    file_digest = hmac.new(private_key,
                        ("files\\0" + target + "/" + snap_key).encode(),
                        hashlib.sha256).hexdigest()[:24]
                    label = "pbs-files-" + file_digest
                    try:
                        result["requested_gets"] += 1
                        rows, source_digest = _get_json(
                            origin, path, authorization, context, timeout)
                        projected = project_files(rows)
                        if projected is None:
                            raise ValueError("PBS file inventory schema rejected")
                        rec = record_direct(store, "pbs-readonly", label,
                            ["pbs-get", "files"], "ok",
                            json.dumps({"response_sha256": source_digest, **projected}),
                            "", 0, 0.0, 5000)
                        result["files"][file_digest] = {**projected,
                                                         "evidence_id": rec["id"]}
                        if not projected["manifest_listed"]:
                            findings.append({
                                "rule_id": "PBS_SNAPSHOT_MANIFEST_NOT_LISTED",
                                "severity": "unknown",
                                "title": "PBS snapshot manifest not found in metadata list",
                                "detail": "The visible file list did not include index.json.blob; metadata consistency requires investigation",
                                "target": label, "evidence_ids": [rec["id"]],
                                "source": "native:pbs-inventory"})
                    except (OSError, ValueError, TimeoutError):
                        rec = record_direct(store, "pbs-readonly", label,
                            ["pbs-get", "files"], "error", "",
                            "PBS file list denied, unavailable or schema rejected",
                            None, 0.0, 200)
                        result["files"][file_digest] = {
                            "status": "unknown", "evidence_id": rec["id"]}
                    result["evidence_ids"].append(rec["id"])
    if job_config:
        from .pbs_job_assurance import project_job_config
        try:
            result["requested_gets"] += 1
            version, _ = _get_json(origin, "version", authorization, context, timeout)
            raw_version = version.get("version") if isinstance(version, dict) else None
            match = (re.fullmatch(r"4\.([0-9]{1,2})(?:\.[0-9]{1,3})?.*", raw_version)
                     if isinstance(raw_version, str) and len(raw_version) < 64 else None)
            version_ok = bool(match and int(match.group(1)) >= 2)
            result["server_version"] = "4." + match.group(1) if match else "unknown"
        except (OSError, ValueError, TimeoutError):
            version_ok = False
            result["server_version"] = "unknown"
        if not version_ok:
            rec = record_direct(store, "pbs-readonly", "pbs-job-config-version",
                ["pbs-get", "version"], "error", "",
                "PBS 4.2+ job configuration API compatibility unconfirmed",
                None, 0.0, 200)
            result["evidence_ids"].append(rec["id"])
            result["job_configs"] = {"status": "unknown", "evidence_id": rec["id"]}
            findings.append({
                "rule_id": "PBS_JOB_CONFIG_VERSION_UNKNOWN", "severity": "unknown",
                "title": "PBS job configuration version cannot be confirmed",
                "detail": "Job configuration GETs skipped because PBS 4.2+ was not established",
                "target": "pbs/job-config", "evidence_ids": [rec["id"]],
                "source": "native:pbs-job-config",
            })
        else:
            for kind in ("verify", "prune"):
                try:
                    result["requested_gets"] += 1
                    data, _ = _get_json(
                        origin, f"config/{kind}", authorization, context, timeout)
                    projected = project_job_config(data, kind)
                    if projected is None:
                        raise ValueError("PBS job config schema rejected")
                    rec = record_direct(store, 
                        "pbs-readonly", f"pbs-config-{kind}",
                        ["pbs-get", f"config-{kind}"], "ok",
                        json.dumps(projected), "", 0, 0.0, 12000)
                    result["job_configs"][kind] = {
                        **projected, "evidence_id": rec["id"]}
                    if kind == "prune" and projected["no_retention_limit_configured_jobs"]:
                        findings.append({
                            "rule_id": "PBS_VISIBLE_PRUNE_RETENTION_UNSET",
                            "severity": "unknown",
                            "title": "A visible PBS prune job has no explicit keep limit",
                            "detail": "An ACL-visible prune job reports no explicit retention fields; effective policy requires operator review",
                            "target": "pbs/config/prune", "evidence_ids": [rec["id"]],
                            "source": "native:pbs-job-config",
                        })
                except (OSError, ValueError, TimeoutError):
                    rec = record_direct(store, 
                        "pbs-readonly", f"pbs-config-{kind}",
                        ["pbs-get", f"config-{kind}"], "error",
                        "", "PBS job configuration denied, unavailable or malformed",
                        None, 0.0, 200)
                    result["job_configs"][kind] = {
                        "status": "unknown", "evidence_id": rec["id"]}
                    findings.append({
                        "rule_id": "PBS_JOB_CONFIG_UNKNOWN", "severity": "unknown",
                        "title": "PBS job configuration cannot be confirmed",
                        "detail": f"{kind} configuration metadata unavailable under the current token",
                        "target": f"pbs/config/{kind}", "evidence_ids": [rec["id"]],
                        "source": "native:pbs-job-config",
                    })
                result["evidence_ids"].append(rec["id"])
    # A blanket "partial" must not survive when every metadata GET failed.
    # Derive the PBS summary from independently validated observations, not
    # merely from the presence of attempted request dictionaries.
    from .coverage_assurance import build_pbs_coverage
    scoped_coverage = build_pbs_coverage(
        result, requested=True, inventory=datastore_inventory,
        job_config=job_config, namespace_children=namespace_children,
        snapshot_targets=snapshot_targets,
    )
    result["status"] = (
        "partial" if any(row.get("observed", 0) > 0
                         for row in scoped_coverage.values()) else "unavailable"
    )
    return result, findings


def project_snapshot_metadata(data: Any, secret: bytes, *, scope: str | None = None) -> dict[str, Any] | None:
    """Official /admin/datastore/{store}/snapshots last verification metadata.

    Drop backup IDs, namespace names, owners, comments, fingerprints and files.
    Only the caller-provided namespace is checked; no recursive enumeration.
    """
    if not isinstance(data, list) or len(data) > 1000 or not isinstance(secret, bytes) or len(secret) < 32:
        return None
    if scope is not None and (not isinstance(scope, str) or not TARGET.fullmatch(scope)):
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
        digest = hmac.new(secret, ((scope or "") + "\0" + selector).encode(), hashlib.sha256).hexdigest()[:24]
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
            "snapshot_ids_scope_bound": bool(scope),
            "restore_proven": False,
            "scope": "caller-visible-nonrecursive-namespace-last-reported-verify-state"}
