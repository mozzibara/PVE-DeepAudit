"""Fail-closed pre-persistence boundary for non-SafeRunner evidence producers.

v0.5.30: all direct calls to EvidenceStore.record in production modules
must route through this module. A successful collector may retain an in-memory
view, but durable evidence uses the schema-minimized, HMAC-bound projection.
No fallback to raw text and no network / system calls.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
from typing import Any

# The (category, operation) pair is an immutable and explicit source route.
# Arbitrary caller-defined labels do not authorize new evidence sources.
CATEGORY_OPERATIONS = {
    "adapter": frozenset({"import-json", "import-lynis-report",
                          "import-trivy", "import-recovery-evidence"}),
    "external-security": frozenset({"import-security-report",
                                     "import-osquery-package-rows"}),
    "external-compliance": frozenset({"import-xccdf-policy"}),
    "pbs-readonly": frozenset({"pbs-get", "pbs-config-check"}),
    "host-config-integrity": frozenset({"hash-host-config-archive"}),
    "management-external-tls": frozenset({"tls-ca-verified"}),
    "operator-policy": frozenset({"private-bounded-expectation-json"}),
    "autonomous-decision": frozenset({"audit-decision"}),
    "admin-observation": frozenset({"admin-projected-observation"}),
}
CATEGORIES = frozenset(CATEGORY_OPERATIONS)
OPERATIONS = frozenset().union(*CATEGORY_OPERATIONS.values())
# Explicit known safe literal evidence names. No operator-supplied suffixes.
FIXED_NAMES = frozenset({
    "import-failed", "lynis-import-failed", "trivy-import-failed",
    "scanner-import-rejected", "osquery-import-rejected",
    "compliance-profile-rejected", "recovery-evidence-rejected",
    "pbs-configuration-rejected", "archive-config-rejected",
    "remote-tls-config-error", "remote-tls-target-missing",
    "trusted-management-remote", "backup-expectations",
    "autonomous-decision-trace", "admin-target-receipt",
    "pbs-version", "pbs-inventory-version", "pbs-visible-datastores",
    "pbs-job-config-version", "pbs-verify", "pbs-prune", "pbs-gc",
})
# These are structural field names, not free-form API keys. Unrecognized
# object keys are HMAC-labeled, including keys that look like normal words.
SAFE_FIELDS = frozenset("""
schema source source_sha256 response_sha256 policy_sha256 sha256
turn action attempted successful unverified_scope decision findings_count
vmid ctid guest_id userid owner username nodeid
format trust scope note status state result kind type severity
version version_family tls_version tls_cipher
local_fingerprint_matched fingerprint fingerprint_sha256
visible_jobs last_run_state_counts success failure unknown
visible_datastores all_datastores_visible_proven response_size
visible_groups visible_snapshots total_snapshots verified
not_verified never_verified verified_last failed last_failure
snapshots groups files datastores namespaces entries items
namespace_children nested child_namespaces children observed
verification failed_verification success_verification
total total_bytes used_bytes free_bytes avail_bytes used
capacity bytes size_bytes input_bytes rows distinct_rows
distinct_package_version_hashes expected_guest_count
profile_count total_elements platform_compatibility
evaluation profiles selected requested accessible
host_config pbs restore_tests restore_proven restoration_proven
last_backup_age_seconds last_success_time age_hours
ctime time last_run timestamp starttime endtime
source_count source_status source_version count
accessible_samples excluded protected job_configs
name_hash datastore_hash namespace_hash group_hash
snapshot_hash owner_hash host_hash target_hash
configuration_count visible_count observed_count
pending failed_count success_count unknown_count
files_count groups_count namespaces_count snapshots_count
snapshots_observed groups_observed files_observed
aggregate total_groups total_files total_namespaces
support_available last_run_state trust_state
last_run_failure last_run_success last_run_unknown
status_counts verification_counts
distinct_rows user_count package_count
last_verify_state
schedules slots selected_namespaces
query_scope requested_gets reported_rows
disk_label note
reported_at observed_at date metadata
row_counts policy_rule_count source_checks transport_status transport_attempted
label bytes mtime_utc second_copy_same_bytes separate_file_inode
hardening_index complete malformed_rows version_major version_minor
protocol tls_protocol
server_version authority role
""" .split())
SAFE_STRINGS = frozenset("""
ok error unavailable unknown partial complete observed supported
unsupported not-collected not-evaluated not-run not-requested
unverified external-unverified true false none
success failure failed running stopped stopped-successful
healthy degraded healthyish warning critical informational info
verified not-verified unverified-verification
unknown-status unseen no-data
pbs snapshot-group datastore namespace job
qemu lxc vm ct
osv grype scap xccdf trivy lynis osquery
local remote host
tls1.2 tls1.3 TLSv1.2 TLSv1.3 TLSv1.1
sha256
on off enabled disabled active inactive
empty non-empty valid invalid
passed failed skipped
read-only manual operator external
inventory guests smart-raid docker storage backup network pbs rejected no-command-executed
archived unarchived
not-established
pve-deepaudit-guest-import-coverage-v1
verified-partial connect-unavailable tls-rejected collection-timeout envelope-rejected
response-budget-exceeded not-running not-enrolled host-inventory-unverified budget-exhausted policy-blocked
pve-admin-pct pve-admin-qga
 guest-os guest-python guest-systemd guest-docker
guest-docker-images guest-docker-containers guest-docker-volumes guest-docker-networks
""" .split())
FIXED_SCOPE_STRINGS = frozenset({
    "package name/version rows only; no SQL/process/network arguments saved",
    "local inode distinction is not independent physical media",
    "caller-visible-only",
    "external-unverified",
})


DIRECT_ID_FIELDS = frozenset({
    "vmid", "ctid", "guest_id", "userid", "owner", "username", "nodeid",
})

class ProjectionFailure(ValueError):
    """Projection must never be retried with raw output."""


def _key(store: Any) -> bytes:
    key = getattr(store, "_direct_evidence_key", None)
    if key is None:
        key = os.urandom(32)
        store._direct_evidence_key = key
    if not isinstance(key, bytes) or len(key) != 32:
        raise ProjectionFailure("Direct evidence HMAC key invalid")
    return key


def _digest(key: bytes, domain: str, raw: str) -> str:
    return hmac.new(key, (domain + "\0" + raw).encode("utf-8"),
                    hashlib.sha256).hexdigest()[:32]


def _safe_field(value: str, key: bytes) -> str:
    if value in SAFE_FIELDS:
        return value
    return "field-hmac:" + _digest(key, "direct-json-field", value)


def _safe_string(value: str, field: str, key: bytes) -> str:
    if field in {"sha256", "source_sha256", "response_sha256", "policy_sha256",
                 "fingerprint_sha256"} and re.fullmatch(r"[a-fA-F0-9]{64}", value):
        # Provenance digests intentionally preserve source equality.
        return value.lower()
    if field in {"version", "version_family", "tls_version", "server_version"}:
        if re.fullmatch(r"(?:[0-9]{1,3}\.){1,3}[0-9]{1,4}", value):
            return value
    if value in SAFE_STRINGS or (field == "scope" and value in FIXED_SCOPE_STRINGS):
        return value
    if field in {"schema", "format", "trust", "kind", "type", "status", "state",
                 "result", "evaluation", "platform_compatibility",
                 "source_status", "last_verify_state"} and re.fullmatch(
                     r"[a-z][a-z0-9_-]{0,47}", value) and value in SAFE_STRINGS:
        return value
    # Any other free-text field, including a misleadingly named 'scope',
    # is replaced with a run-private join token. Never echo it in evidence.
    return "value-hmac:" + _digest(key, "direct-json-value:" + field, value)


def _project(value: Any, key: bytes, limit: list[int], depth: int = 0,
             field: str = "") -> Any:
    limit[0] += 1
    if limit[0] > 10000 or depth > 28:
        raise ProjectionFailure("Direct evidence structure exceeds safety bounds")
    if field in DIRECT_ID_FIELDS and value is not None:
        # Numeric guest/principal selectors are identifiers, not counters.
        # Reuse the portable report's field-domain HMAC for in-run joins.
        if type(value) not in (int, str) or len(str(value)) > 512:
            raise ProjectionFailure("Invalid direct evidence identifier")
        if (isinstance(value, str) and
                re.fullmatch(r"id-hmac:[a-f0-9]{32}", value)):
            return value
        return "id-hmac:" + _digest(key, field, str(value))
    if value is None or type(value) is bool or type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ProjectionFailure("Nonfinite evidence numeric field")
        return value
    if isinstance(value, str):
        if len(value) > 120000:
            raise ProjectionFailure("Unbounded direct evidence string")
        return _safe_string(value, field, key)
    if isinstance(value, list):
        if len(value) > 2000:
            raise ProjectionFailure("Unbounded direct evidence array")
        return [_project(item, key, limit, depth + 1, field) for item in value]
    if isinstance(value, dict):
        if len(value) > 1000:
            raise ProjectionFailure("Unbounded direct evidence object")
        out: dict[str, Any] = {}
        for raw_key, sub in value.items():
            if not isinstance(raw_key, str) or len(raw_key) > 512:
                raise ProjectionFailure("Unbounded direct evidence key")
            stored_key = _safe_field(raw_key, key)
            if stored_key in out:
                raise ProjectionFailure("Duplicate projected evidence keys")
            out[stored_key] = _project(sub, key, limit, depth + 1, raw_key)
        return out
    raise ProjectionFailure("Unsupported evidence value")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for k, v in pairs:
        if k in result:
            raise ProjectionFailure("Duplicate JSON keys in direct evidence")
        result[k] = v
    return result


def _project_adapter_key_value_metadata(stdout: str, key: bytes) -> str | None:
    """Strictly parse existing Lynis/Trivy/generic adapter provenance.

    These imports historically wrote short source_sha256=...; size=... text
    instead of JSON. Retain numeric and checksum evidence without echoing
    arbitrary legacy text.
    """
    if not stdout.startswith("source_sha256=") or len(stdout) > 2048:
        return None
    permitted = frozenset({
        "source_sha256", "size", "bytes", "version",
        "hardening_index", "complete", "malformed_rows",
    })
    values: dict[str, Any] = {}
    for part in stdout.split(";"):
        if "=" not in part:
            return None
        label, value = (x.strip() for x in part.split("=", 1))
        if label not in permitted or label in values:
            return None
        if label == "source_sha256":
            if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
                return None
            values[label] = value.lower()
        elif label in {"size", "bytes", "hardening_index", "malformed_rows"}:
            if label == "hardening_index" and value == "None":
                values[label] = None
            elif re.fullmatch(r"[0-9]{1,12}", value):
                values[label] = int(value)
            else:
                return None
        elif label == "complete":
            if value not in {"True", "False"}:
                return None
            values[label] = value == "True"
        elif label == "version":
            values[label] = value
    if "source_sha256" not in values:
        return None
    return json.dumps(_project(values, key, [0]),
                      separators=(",", ":"), sort_keys=True)


def _project_text(stdout: str, key: bytes, cap: int) -> str:
    if not isinstance(stdout, str) or len(stdout) > 150_000:
        raise ProjectionFailure("Direct evidence text exceeds safety bound")
    provenance = _project_adapter_key_value_metadata(stdout, key)
    if provenance is not None:
        return provenance
    try:
        document = json.loads(stdout, object_pairs_hook=_no_duplicate_keys,
                              parse_constant=lambda _: (_ for _ in ()).throw(
                                  ProjectionFailure("Nonfinite JSON constant")))
    except (ValueError, TypeError, RecursionError):
        document = None
    if isinstance(document, (dict, list)):
        return json.dumps(_project(document, key, [0]),
                          separators=(",", ":"), sort_keys=True)
    # Unparsed status text is not evidence of diagnostic health.
    return json.dumps({
        "projection": "direct-opaque-transient-only",
        "interpreted": False,
        "raw_evidence_persisted": False,
    }, separators=(",", ":"))


def record_direct(store: Any, category: str, name: str, argv: list[str],
                  status: str, stdout: str, stderr: str,
                  rc: int | None, elapsed: float, cap: int) -> dict[str, Any]:
    """Require a strict read-only evidence provenance projection before write.

    Source bytes are kept in the return object's in-process `_stdout` only;
    the EvidenceStore file and manifest never receive the raw source values.
    """
    if category not in CATEGORIES:
        raise ProjectionFailure("Unregistered direct evidence category")
    if not isinstance(name, str) or len(name) > 512 or not name:
        raise ProjectionFailure("Invalid direct evidence name")
    if not isinstance(argv, (list, tuple)) or not argv:
        raise ProjectionFailure("Invalid direct evidence command provenance")
    if not isinstance(argv[0], str) or argv[0] not in CATEGORY_OPERATIONS[category]:
        raise ProjectionFailure("Unregistered category/operation evidence route")
    if status not in {"ok", "error", "unavailable", "timeout", "unknown", "observed", "partial"}:
        raise ProjectionFailure("Invalid direct evidence status")
    if not isinstance(stdout, str) or not isinstance(stderr, str):
        raise ProjectionFailure("Direct evidence bytes must be decoded first")
    if not isinstance(cap, int) or cap < 1 or cap > 1_000_000:
        raise ProjectionFailure("Invalid evidence size bound")
    key = _key(store)
    safe_name = (name if name in FIXED_NAMES else
                 "direct-hmac:" + _digest(key, "direct-evidence-name", name))
    safe_argv = [argv[0], "projection=direct-evidence-v1"]
    if status == "ok":
        try:
            safe_stdout = _project_text(stdout, key, cap)
        except ProjectionFailure:
            # Input is untrusted; never write partial evidence as success.
            raise
    else:
        safe_stdout = ""
    # EvidenceStore truncates text byte ranges; never persist a half-JSON
    # object and allow a consumer to mistake it for a valid projection.
    if len(safe_stdout) > cap:
        safe_stdout = json.dumps({
            "projection": "direct-bounded-envelope",
            "interpreted": False,
            "raw_evidence_persisted": False,
            "projected_payload_exceeded_cap": True,
        }, separators=(",", ":"))
    safe_stderr = "Untrusted direct-source diagnostics withheld" if stderr else ""
    from .diagnostic_labels import fallback_failure
    record = store.record(category, safe_name, safe_argv, status,
                          safe_stdout, safe_stderr, rc, elapsed, cap,
                          probe_type="direct-" + argv[0],
                          failure_kind=fallback_failure(status, rc))
    record["_stdout"] = stdout  # process lifetime only; not part of manifest
    record["_stderr"] = stderr
    record["_privacy_projected"] = True
    return record
