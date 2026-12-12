"""Schema-aware, fail-closed boundary for portable reports (v0.5.31).

Only well-defined structural fields and enumerated diagnostic states retain
literal strings. Arbitrary external text and dynamic keys are *never*
classified by pattern-based credential detection. Anonymous labels use a
per-run HMAC, preserving joins without persisting source identifiers.
"""
from __future__ import annotations

import ast
from functools import lru_cache
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
from typing import Any

from .direct_evidence import SAFE_FIELDS, SAFE_STRINGS, ProjectionFailure
from .semantic_registry import source_fields
from .report_contract_v0534 import TOP_LEVEL_NAMES, envelope_fields
from .diagnostic_labels import COVERAGE_AREAS, RULE_EMITTERS, FINITE_RULES, valid_probe_type, valid_failure_kind

MAX_NODES = 50000
MAX_DEPTH = 28
MAX_TEXT = 120000
MAX_BYTES = 8_000_000

# Registered schema keys, not a regex that accepts plausible-looking secrets.
REPORT_FIELDS = frozenset("""
schema_version tool_version created_at read_only_policy guest_probes_enabled
wake_disks_enabled volume_inventory_enabled backup_max_age_hours
snapshot_max_age_days snapshot_warn_count snapshot_critical_count
summary findings metrics topology network_topology coverage adapters
evidence_manifest privacy_projection autonomous-readonly
autonomous-inventory autonomous-guests autonomous-smart-raid autonomous-docker
autonomous-storage autonomous-backup autonomous-network autonomous-pbs
node guests guest_count type vmid name status state internal_probe
internal_evidence snapshot_evidence inventory_source config snapshots
description source target title detail message recommendation finding
findings_count evidence_id evidence_ids id category argv returncode
elapsed_seconds path sha256 truncated stdout stderr
severity rule_id confidence risk coverage_status count total successful
attempted unverified reasons scope note errors error missing
disks storages pressure vcpu_allocation cluster resilience mdraid
storage_correlations volume_references network_policy_assurance
backup_proof_chain guest_backup_log_samples backup_schedule_assurance
smart_model_assurance lxc_mounts root_token_policy docker recovery_assurance
pbs_readonly host_config_integrity backup_history_quality
tfa_principal_coverage backup_expectations osquery_packages
compliance_profiles management_tls_remote system_counters
evidence records nodes edges arrays interfaces guest_links
device model firmware rotation_rpm power_on_hours power_cycle_count
transport smart_status ata_attributes scsi grown_defect_list
storage used_bytes total_bytes usage_pct used total available
physical_path_hash mountpoint identity identity_secondary
cross_run_identity_comparable device_hash
source_sha256 response_sha256 size input_bytes imported trust kind
format evaluation metadata raw_data_saved policy_sha256
mode source_evidence_minimized cross_run_serial_wwn_join_proven
arbitrary_external_evidence_anonymity_proven
last_backup_time timestamp starttime endtime age_hours
guest_type guest_status health exit_code image containers
capacity_bytes reserved_bytes free_bytes
size bytes uptime ctime mtime time timestamp
backup_count failed_count successful_count unknown_count
last_success last_failure last_run
namespaces datastores snapshots groups jobs
reported_snapshots snapshot_count_complete groups_with_unknown_backup_count
guest-inventory pbs-group-metadata pbs-datastore-status pbs-snapshot-files pbs-namespaces
pbs-namespace-children pbs-snapshot-metadata
observed missing_rows failed_rows
limited parser_failed collected inaccessible
source_version version version_family
read_only unknown_reason unknown_status
""" .split()) | SAFE_FIELDS

# Reviewed literal field names from the corresponding production analyzers.
# Scope is limited to that analyzer's metrics subtree: arbitrary imported
# JSON keys do not become public simply because they look like identifiers.
# Values still pass _text() / ID_FIELDS and are never blanket-whitelisted.
SOURCE_METRIC_FIELDS: dict[str, frozenset[str]] = {
    "smart_model_assurance": frozenset("""
        device_reported_threshold_crossings smart_passed_threshold_conflicts
        ata_attribute_details device_threshold_crossed raw_value
        normalized_value worst_value manufacturer_threshold firmware_unknown
        disks_seen stable_id_count collision_devices identity_confidence
        predictive_failure_scoring_enabled vendor_raw_value_interpretation_proven
        transformed_value comparable_value comparable_source vendor_interpretation
        previous_failures source_checks
    """.split()),
    "pbs_readonly": frozenset("""
        snapshot_count_verified snapshot_verification namespace_coverage
        manifest_listed visible_files visible_namespaces
        all_namespaces_visible_proven all_acl_paths_visible_proven
        capacity_visible recursive_coverage_proven archive_types
        bytes_reported content_verified snapshot_count_complete
        scheduled_jobs namespace_scoped_jobs root_namespace_jobs
        zero_depth_jobs disabled_jobs no_retention_limit_configured_jobs
        retention_setting_counts snapshot_integrity_proven
        verify prune all_jobs_visible_proven
        snapshot_count_complete explicit_parent_scoped
    """.split()),
    "backup_proof_chain": frozenset("""
        verification_state artifact_observation listed task_results
        snapshot_verification enabled_scheduled_jobs_visible
        source_complete observed_page_sample_readable artifacts_listed
        storage_inventories_attempted artifact_inventory_complete
        pbs_verify_jobs_last_run_ok pve_pbs_visible_artifact_verification_state_counts
        pbs_snapshot_manifest_verification pbs_chunk_integrity_verified
        independently_verified_restore external_recovery_trust
        external_recovery_reports
    """.split()),
    "runtime_api_assurance": frozenset("""
        probed_guests pending_changes runtime_state_unknown mismatched
        pending_status runtime_status qmpstatus skipped_other
        skipped_due_to_limit runtime cpu balloon swap template
        cpus mem maxmem freemem maxdisk disk diskread diskwrite
        netin netout maxswap shared snippets
    """.split()),
    "network_topology": frozenset("""
        interface_count physical_uplink_candidates vlan_aware vlan_tag
        declared_vlan_ranges bridge_ports bond_slaves ovs_ports ovs_bonds
        bridge_vlan_aware bridge_vids vlan_ranges vlan_aware
        uplink_scope guest-nic guest_links config_evidence
        tag bridge nic
    """.split()),
    "storage_risk_assurance": frozenset("""
        zfs_vdev_nonzero_error_rows zfs_reported_data_errors
        zfs_data_error_pools zfs_pool_count zfs_vdev_rows
        zfs_vdev_error_counters zfs_direct_disk_matches
        zfs_unmapped_vdev_rows zfs_byid_unique_alias_matches
        zfs_byid_aliases_observed zfs_byid_alias_collisions
        zfs_byid_mapping_scope zfs_error_summary_complete
        zfs_counter_sum_unique_physical_errors_proven
        zfs_error_history_not_live_failure filesystem_integrity_proven
        device_path_attribution_proven md_arrays md_degraded_observed
        lvm_thin_pools_observed
    """.split()),
}



# Enumerations are domain values and not a blanket allowance for arbitrary
# alphanumeric strings. Numeric and boolean evidence is retained in full.
STATES = SAFE_STRINGS | frozenset("""
timeout cancelled aborted not-applicable not-available
not-configured not-supported incomplete untrusted unverified
available degraded error warning critical unknown passed failed
present absent configured misconfigured read-only permission-denied
protected not-protected partial complete observed invalid valid
ok no-data unreachable healthy offline online disabled enabled
running pending paused skipped suspended disconnected connected
true false expected unexpected no no-match yes
kernel-observed not-established no-evidence no-snapshot
observed-node-only
genuine uncertainty-suspected unavailable unverified-coverage
auto manual sata usb nvme scsi virtio raid ssd hdd
vm qemu lxc ct host node pbs
""".split())
RISK_FIELDS = frozenset({
    "title", "detail", "message", "recommendation", "description",
    "name", "source", "target", "scope", "note", "error", "errors",
    "mountpoint", "device", "image", "model", "firmware", "path",
    "physical_path_hash", "identity", "identity_secondary",
})
GUEST_EVIDENCE_FIELDS = frozenset({"config_evidence", "snapshot_evidence", "inventory_source"})
ID_FIELDS = frozenset({
    "vmid", "ctid", "guest_id", "nodeid", "owner", "username", "userid",
    "owner_vmid", "principal_id", "uid", "gid", "host_id", "node_id",
    "backup_id", "container_id",
})
CANONICAL_TARGETS = frozenset({
    "host", "node", "guest", "qemu", "lxc", "storage", "backup",
    "pbs", "network", "disk", "cluster", "firewall", "unknown",
})
CANONICAL_SOURCE = frozenset({
    "native", "adapter", "external", "operator", "scanner", "unknown",
})
HMAC_TOKEN = re.compile(
    r"(?:[a-z][a-z0-9_-]{0,48}-hmac|field-hmac|value-hmac|"
    r"path-hmac|direct-hmac|mount-hmac|udev-path-hmac):[a-f0-9]{16,64}\Z"
)
SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")
VERSION = re.compile(r"(?:[0-9]{1,3}\.){1,3}[0-9]{1,4}\Z")
EVIDENCE_ID = re.compile(r"[0-9]{4,8}\Z")
RULE_CODE = re.compile(r"[A-Z][A-Z0-9_]{2,95}\Z")
_SAFE_STATIC = frozenset({
    "1", "sha256", "unknown", "not-collected", "unverified",
    "pre-persistence-allowlist-and-per-run-hmac",
})


@lru_cache(maxsize=1)
def _source_rule_ids() -> frozenset[str]:
    """Only reviewed literal rule codes and finite source-defined alternatives are public labels.

    A regex-shaped identifier supplied by a scanner is *not* evidence that
    it is safe; it must match a constant from this audited source tree.
    Generated/dynamic IDs remain HMAC tokens unless separately registered. Known
    literal arguments of explicitly reviewed rule emitters are included.
    """
    codes: set[str] = set(FINITE_RULES)

    def literals(node):
        if isinstance(node, ast.Constant) and type(node.value) is str and RULE_CODE.fullmatch(node.value):
            return {node.value}
        if isinstance(node, ast.IfExp):
            return literals(node.body) | literals(node.orelse)
        return set()

    root = Path(__file__).resolve().parent
    for path in sorted(root.glob("*.py")):
        if path.is_symlink():
            raise ProjectionFailure("Untrusted source symlink in rule catalog")
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and (
                    node.func.id == RULE_EMITTERS.get(path.stem)) and node.args:
                codes.update(literals(node.args[0]))
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == "rule_id":
                        codes.update(literals(value))
    if not codes:
        raise ProjectionFailure("No source-verified rule identifiers available")
    return frozenset(codes)


@lru_cache(maxsize=1)
def _source_finding_literals() -> dict[str, frozenset[str]]:
    """Reviewed static finding prose from source-backed rule dictionaries.

    A human-readable message is public only when the exact literal appears
    with a source-defined rule_id in a production finding. Runtime formatting
    (paths, users, interfaces, model output) is never implicitly approved.
    """
    labels = {"title": set(), "detail": set(), "target": set(), "source": set()}
    known_rules = _source_rule_ids()
    root = Path(__file__).resolve().parent
    for path in sorted(root.glob("*.py")):
        if path.is_symlink():
            raise ProjectionFailure("Untrusted source symlink in finding catalog")
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            literal: dict[str, str] = {}
            for key, val in zip(node.keys, node.values):
                if (isinstance(key, ast.Constant) and isinstance(key.value, str)
                        and isinstance(val, ast.Constant)
                        and isinstance(val.value, str)):
                    literal[key.value] = val.value
            if literal.get("rule_id") not in known_rules:
                continue
            for name in labels:
                value = literal.get(name)
                if isinstance(value, str) and 0 < len(value) <= 1200:
                    labels[name].add(value)
    return {name: frozenset(values) for name, values in labels.items()}


def _tag(secret: bytes, domain: str, value: str) -> str:
    return hmac.new(secret, (domain + "\0" + value).encode("utf-8"),
                    hashlib.sha256).hexdigest()[:32]


def _strict_json(text: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ProjectionFailure("Duplicate report JSON key")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(
                          ProjectionFailure("Nonfinite JSON constant")))


def _text(value: str, field: str, secret: bytes) -> str:
    if len(value) > MAX_TEXT:
        raise ProjectionFailure("Report string too large")
    if HMAC_TOKEN.fullmatch(value):
        return value  # Already pseudonymized by the source projector.
    if field in {"title", "detail", "target", "source"} and (
            value in _source_finding_literals()[field]):
        return value  # Source-declared constant only; never caller text.
    if field in {"id", "evidence_id", "evidence_ids"} and EVIDENCE_ID.fullmatch(value):
        return value
    if field == "path" and re.fullmatch(r"evidence/[0-9]{4,8}\.json", value):
        return value
    if field in {"sha256", "source_sha256", "response_sha256",
                 "fingerprint_sha256", "policy_sha256"} and SHA256.fullmatch(value):
        return value.lower()  # Explicit evidence/provenance integrity.
    if field in {"schema_version", "tool_version", "version",
                 "version_family"} and VERSION.fullmatch(value):
        return value
    if field == "created_at" and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.+Z-]{8,35})?", value
    ):
        return value
    if field == "rule_id":
        # An unregistered free-text rule identifier is not a safe diagnostic
        # label. Keep code-shaped IDs; HMAC any outside this grammar.
        return value if value in _source_rule_ids() else (
            "rule-hmac:" + _tag(secret, "rule-id", value))
    if field == "severity":
        return value if value in {"critical", "warning", "unknown", "info",
                                   "informational"} else "unknown"
    if field in {"status", "state", "health", "smart_status", "result"}:
        return value if value in STATES else "unknown"
    if field == "type":
        return value if value in STATES else "unknown"
    if field == "target" and value in CANONICAL_TARGETS:
        return value
    if field == "source" and value in CANONICAL_SOURCE:
        return value
    if field == "source" and value.startswith("external:"):
        # Imported source names are not safe even if the scanner kind is.
        pieces = value.split(":")
        if len(pieces) >= 2 and pieces[1] in {
            "osv", "grype", "scap", "trivy", "lynis"
        }:
            return "external:" + pieces[1] + ":unverified"
        return "external:unverified"
    if field == "scope" and value == "authenticated-targeted-guest-inventory":
        return value
    if field in {"schema", "mode", "format"} and value in _SAFE_STATIC:
        return value
    if field in {"transport", "bus"} and value.lower() in STATES:
        return value.lower()
    if field not in RISK_FIELDS and value in STATES:
        return value
    # Exact source data, arbitrary prose and opaque strings are not known
    # safe merely because they lack a credential-shaped substring.
    return "value-hmac:" + _tag(secret, "report-field:" + field, value)


def project_report(report: dict[str, Any], secret: bytes | None = None,
                   *, trusted_manifest: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return a separate portable object; never mutate the analysis view.

    A separate key is generated for direct write_reports callers. CLI callers
    pass SafeRunner's current run key so joins remain stable within the run.
    """
    if not isinstance(report, dict):
        raise ProjectionFailure("Report root must be an object")
    if trusted_manifest is not None and (
            not isinstance(trusted_manifest, list) or
            report.get("evidence_manifest") != trusted_manifest):
        raise ProjectionFailure("Trusted manifest differs before persistence")
    if secret is None:
        secret = os.urandom(32)
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ProjectionFailure("Invalid run HMAC secret")
    budget = [0]
    approved_source_fields = source_fields()
    # A guest's cross-reference is not an opaque personal ID: it is an
    # equality link to an actual record in this report's own manifest.
    manifest = report.get("evidence_manifest")
    manifest_ids = ({entry["id"] for entry in manifest
                     if isinstance(entry, dict) and isinstance(entry.get("id"), str)}
                    if isinstance(manifest, list) else set())

    def visit(value: Any, field: str = "", depth: int = 0,
              source: str = "") -> Any:
        budget[0] += 1
        if budget[0] > MAX_NODES or depth > MAX_DEPTH:
            raise ProjectionFailure("Report structure exceeds bounds")
        # Verified guest internal_evidence is a LIST of manifest IDs, unlike
        # scalar inventory_source/config_evidence/snapshot_evidence. Preserve
        # only the actual summary.guests[*].internal_evidence path, not any
        # identically named untrusted nested field or bogus integer.
        if (source == "summary" and field == "internal_evidence" and
                depth == 5 and type(value) is not str):
            raise ProjectionFailure("Invalid guest internal evidence ID type")
        # Guest/principal IDs are identifiers even when their JSON type is
        # numeric. Bool and float must never bypass the identifier HMAC gate.
        if field in ID_FIELDS and value is not None and type(value) not in (str, int):
            raise ProjectionFailure("Invalid sensitive identifier type")
        if value is None or type(value) in (bool, int):
            if (value is not None and type(value) is not bool and
                    source in {"topology", "network_topology"} and
                    field in ({"device", "from", "to"} if source == "topology"
                              else {"name", "from", "to", "bridge"})):
                return "graph-hmac:" + _tag(secret, "graph-node:" + source,
                                            str(value))
            if field in ID_FIELDS and value is not None:
                return "id-hmac:" + _tag(secret, field, str(value))
            return value
        if type(value) is float:
            if not math.isfinite(value):
                raise ProjectionFailure("Invalid numeric report value")
            return value
        if isinstance(value, str):
            if (source == "summary" and field == "internal_evidence"
                    and depth == 5):
                if not EVIDENCE_ID.fullmatch(value) or value not in manifest_ids:
                    raise ProjectionFailure("Guest internal evidence ID not in manifest")
                return value
            if source == "summary" and field in GUEST_EVIDENCE_FIELDS:
                if not EVIDENCE_ID.fullmatch(value) or value not in manifest_ids:
                    raise ProjectionFailure("Guest evidence reference is not in manifest")
                return value
            if source in {"topology", "network_topology"} and (
                    field in ({"device", "from", "to"} if source == "topology"
                              else {"name", "from", "to", "bridge"})):
                if HMAC_TOKEN.fullmatch(value):
                    return value
                return "graph-hmac:" + _tag(secret, "graph-node:" + source, value)
            if field in ID_FIELDS:
                if HMAC_TOKEN.fullmatch(value):
                    return value
                return "id-hmac:" + _tag(secret, field, value)
            return _text(value, field, secret)
        if isinstance(value, list):
            if len(value) > 4000:
                raise ProjectionFailure("Oversized report list")
            return [visit(item, field, depth + 1, source) for item in value]
        if isinstance(value, dict):
            if len(value) > 2500:
                raise ProjectionFailure("Oversized report object")
            out: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str) or len(key) > 512:
                    raise ProjectionFailure("Invalid or oversized report key")
                # Only a known source subtree can retain its reviewed
                # semantic keys. Unknown source names and dynamic keys
                # continue to get per-run HMAC labels.
                source_root = (depth == 1 and field == "metrics" and (
                               ("metrics." + key) in approved_source_fields or
                               key in SOURCE_METRIC_FIELDS))
                graph_root = field == "" and key in {"topology", "network_topology"}
                envelope_root = field == "" and key in TOP_LEVEL_NAMES
                child_source = ("metrics." + key if source_root else
                                key if graph_root or envelope_root else source)
                envelope_field = (source in TOP_LEVEL_NAMES and
                                  depth == (1 if source == "summary" else 2) and
                                  key in envelope_fields(source))
                guest_ref_field = (source == "summary" and field == "guests"
                                   and depth == 3 and key in GUEST_EVIDENCE_FIELDS)
                source_field = (key in approved_source_fields.get(source, ()) or
                                (source.startswith("metrics.") and
                                 key in SOURCE_METRIC_FIELDS.get(source[8:], ())) or
                                envelope_field or guest_ref_field)
                coverage_label = (source == "coverage" and field == "coverage" and
                                  depth == 1 and key in COVERAGE_AREAS)
                admin_count = (source == "coverage" and field == "admin-observation" and
                               depth == 2 and key == "unverified_count")
                stored_key = key if (coverage_label or admin_count or key in REPORT_FIELDS or source_root or
                    graph_root or envelope_root or source_field or (
                    field == "ata_attributes" and key.isascii() and
                    key.isdecimal() and 1 <= int(key) <= 255) or (
                    field in {"groups", "namespaces", "datastores"} and
                    re.fullmatch(r"[0-9a-f]{24,64}", key) is not None)) else (
                    "field-hmac:" + _tag(secret, "report-key", key))
                if stored_key in out:
                    raise ProjectionFailure("Projected report keys collide")
                out[stored_key] = visit(item, key, depth + 1, child_source)
            return out
        raise ProjectionFailure("Unsupported report data type")

    projected = visit(report)
    # Evidence IDs, category and name form a checked equality link to the
    # evidence body. Preserve only entries supplied by the current store,
    # never arbitrary caller-provided manifest strings. SafeRunner and
    # record_direct authorize these producer-generated names at their source.
    if (trusted_manifest is not None and
            report.get("evidence_manifest") == trusted_manifest and
            isinstance(trusted_manifest, list)):
        entries = projected.get("evidence_manifest")
        if not isinstance(entries, list) or len(entries) != len(trusted_manifest):
            raise ProjectionFailure("Trusted manifest projection mismatch")
        for original, saved in zip(trusted_manifest, entries):
            if not isinstance(original, dict) or not isinstance(saved, dict):
                raise ProjectionFailure("Invalid trusted manifest entry")
            for field in ("category", "name"):
                value = original.get(field)
                if not isinstance(value, str) or len(value) > 512:
                    raise ProjectionFailure("Invalid trusted evidence metadata")
                saved[field] = value
            if "probe_type" in original or "failure_kind" in original:
                if not (valid_probe_type(original.get("probe_type")) and
                        valid_failure_kind(original.get("failure_kind"))):
                    raise ProjectionFailure("Invalid trusted diagnostic metadata")
                saved["probe_type"] = original["probe_type"]
                saved["failure_kind"] = original["failure_kind"]
    # Bound the actual serialized artifact, including generated HMAC labels.
    body = json.dumps(projected, ensure_ascii=False, allow_nan=False)
    if len(body.encode("utf-8")) > MAX_BYTES:
        raise ProjectionFailure("Portable report exceeds output budget")
    return projected


def project_ai_result(text: str, valid_ids: set[str]) -> str:
    """Accept only structured AI observations; never persist model free text.

    Model-generated explanations may repeat credentials, hallucinate names or
    emit prompt-injection content. Unstructured output is an UNKNOWN, not a
    successful interpreted diagnosis.
    """
    if not isinstance(text, str) or len(text) > 200000:
        raise ProjectionFailure("Invalid AI response size")
    try:
        data = _strict_json(text)
    except (TypeError, ValueError, RecursionError):
        data = None
    if not isinstance(data, dict) or set(data) != {"observations"}:
        return "# Codex AI audit\n\nStatus: UNKNOWN (unstructured output withheld)\n"
    rows = data["observations"]
    if not isinstance(rows, list) or len(rows) > 100:
        return "# Codex AI audit\n\nStatus: UNKNOWN (invalid observation envelope)\n"
    allowed = {"critical", "warning", "unknown", "info"}
    lines = ["# Codex AI audit (unverified interpretation)", "",
             "Status: unverified-model-interpretation", ""]
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"evidence_id", "severity", "action"}:
            return "# Codex AI audit\n\nStatus: UNKNOWN (invalid observation schema)\n"
        eid, severity, action = (row["evidence_id"], row["severity"], row["action"])
        if not isinstance(eid, str) or eid not in valid_ids:
            return "# Codex AI audit\n\nStatus: UNKNOWN (unknown evidence reference)\n"
        if severity not in allowed:
            return "# Codex AI audit\n\nStatus: UNKNOWN (invalid severity)\n"
        if action not in {"check-backup", "check-storage", "check-smart",
                          "check-guest-config", "check-network",
                          "check-security", "verify-evidence", "investigate-unknown"}:
            return "# Codex AI audit\n\nStatus: UNKNOWN (invalid action code)\n"
        lines.append("- Evidence " + eid + ": " + severity + "; " + action)
    if not rows:
        lines.append("No model observations; this does not establish system health.")
    return "\n".join(lines) + "\n"
