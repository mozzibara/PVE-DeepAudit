"""Conservative, source-aware coverage projection for portable PVE/PBS reports.

A failed or indeterminate source is never a successful observation.
`partial` means some bounded metadata was actually received; it is NOT
a health verdict, recovery proof or comprehensive ACL coverage.
"""
from __future__ import annotations

from typing import Any

_SOURCE_UNKNOWN = frozenset({
    "unknown", "unavailable", "error", "failed", "invalid",
})


def source_coverage(state: Any, evidence_ids: Any = (), *, scope: str) -> dict[str, Any]:
    """Coverage for one bounded derived P0 evidence source.

    Only enumerated observation states can increment `successful`.
    Unknown, absent, malformed or future unsupported strings fail closed.
    """
    if state == "not-collected":
        status, attempted, successful = "not-collected", 0, 0
    elif (isinstance(state, str) and
          (state == "partial" or state.startswith(("observed-", "bounded-observed", "sampled-observed")))):
        status, attempted, successful = "partial", 1, 1
    else:
        status, attempted, successful = "unavailable", 1, 0
    ids = ([value for value in evidence_ids[:128] if isinstance(value, str)]
           if isinstance(evidence_ids, list) else [])
    return {"status": status, "attempted": attempted,
            "successful": successful, "evidence_ids": ids, "scope": scope}


def _entries(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _evidence_ids(value: dict[str, Any]) -> list[str]:
    return [v["evidence_id"] for v in value.values()
            if isinstance(v, dict) and isinstance(v.get("evidence_id"), str)]


def _valid_entry(area: str, entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    entry_state = entry.get("status")
    if (entry_state is not None and not isinstance(entry_state, str)):
        return False
    if entry_state in _SOURCE_UNKNOWN:
        return False
    if area == "pbs-readonly":
        return (type(entry.get("visible_jobs")) is int
                and entry["visible_jobs"] >= 0
                and isinstance(entry.get("last_run_state_counts"), dict))
    if area == "pbs-datastore-status":
        return entry.get("scope") == "permission-filtered-datastore-GET"
    if area == "pbs-group-metadata":
        return (type(entry.get("visible_groups")) is int
                and entry.get("snapshot_count_complete") is True
                and type(entry.get("reported_snapshots")) is int)
    if area == "pbs-snapshot-files":
        return (type(entry.get("visible_files")) is int
                and type(entry.get("manifest_listed")) is bool)
    if area == "pbs-namespaces":
        return type(entry.get("visible_namespaces")) is int
    if area == "pbs-namespace-children":
        return (entry.get("explicit_parent_scoped") is True
                and type(entry.get("visible_namespaces")) is int)
    if area == "pbs-snapshot-metadata":
        return (type(entry.get("visible_snapshots")) is int
                and entry.get("status") == "observed-namespace-only")
    if area == "pbs-job-configuration":
        return type(entry.get("visible_jobs")) is int
    return False


def _observed_entry(area: str, entry: Any) -> bool:
    """A partially valid group list is observed but its count is incomplete."""
    return (_valid_entry(area, entry) or (
        area == "pbs-group-metadata"
        and isinstance(entry, dict)
        and type(entry.get("visible_groups")) is int
        and entry.get("snapshot_count_complete") is False
        and entry.get("reported_snapshots") is None
        and type(entry.get("groups_with_unknown_backup_count")) is int
    ))


def _aggregate(area: str, entries: dict[str, Any], *, enabled: bool,
               attempted: int, scope: str, evidence_ids: list[str] | None = None
               ) -> dict[str, Any]:
    counted = list(entries.values())
    successful = sum(_valid_entry(area, v) for v in counted)
    observed = sum(_observed_entry(area, v) for v in counted)
    incomplete = max(0, len(counted) - successful)
    if not enabled:
        state = "not-collected"
    elif observed:
        state = "partial"
    else:
        state = "unavailable"
    return {
        "status": state, "attempted": attempted if enabled else 0,
        "successful": successful if enabled else 0,
        "observed": observed if enabled else 0,
        "incomplete": incomplete if enabled else 0,
        "evidence_ids": evidence_ids if evidence_ids is not None else _evidence_ids(entries),
        "scope": scope,
    }


def build_pbs_coverage(
    pbs: dict[str, Any], *,
    requested: bool, inventory: bool, job_config: bool,
    namespace_children: bool, snapshot_targets: tuple[str, ...] | list[str],
) -> dict[str, dict[str, Any]]:
    """One semantic definition for the same PBS data in all report formats.

    `successful` counts fully parsed observations of the *named metadata
    field*, not successful backup jobs, integrity checks or restores.
    A caller-visible group count with missing backup counts is only `observed`.
    """
    if not isinstance(pbs, dict):
        pbs = {}
    jobs = _entries(pbs.get("jobs"))
    evidence = pbs.get("evidence_ids")
    if not isinstance(evidence, list):
        evidence = []
    successful_jobs = (_entries(pbs.get("jobs")) if pbs.get("status") != "unavailable" else {})
    baseline = _aggregate(
        "pbs-readonly", successful_jobs, enabled=requested,
        attempted=len(jobs) if jobs else int(bool(evidence)),
        evidence_ids=[x for x in evidence if isinstance(x, str)],
        scope="permission-scoped-authenticated-GET-not-restore-proof",
    )
    result = {"pbs-readonly": baseline}
    for area, key in (
        ("pbs-datastore-status", "datastores"),
        ("pbs-group-metadata", "groups"),
        ("pbs-snapshot-files", "files"),
        ("pbs-namespaces", "namespaces"),
    ):
        entries = _entries(pbs.get(key))
        result[area] = _aggregate(
            area, entries, enabled=inventory, attempted=len(entries),
            scope="PBS-4.2+-token-ACL-visible-metadata-only-no-restore-proof",
        )
    config_entries = _entries(pbs.get("job_configs"))
    result["pbs-job-configuration"] = _aggregate(
        "pbs-job-configuration", config_entries, enabled=job_config,
        attempted=2, scope=(
            "PBS-4.2+-ACL-filtered-verify/prune-config-only-not-execution-or-restore-proof"
        ))
    child_entries = _entries(pbs.get("namespace_children"))
    result["pbs-namespace-children"] = _aggregate(
        "pbs-namespace-children", child_entries,
        enabled=namespace_children, attempted=len(child_entries),
        scope="explicit-parent-one-level-ACL-visible-not-full-namespace-discovery",
    )
    snapshots = _entries(pbs.get("snapshots"))
    result["pbs-snapshot-metadata"] = _aggregate(
        "pbs-snapshot-metadata", snapshots,
        enabled=bool(snapshot_targets), attempted=len(snapshot_targets),
        evidence_ids=[x for x in evidence if isinstance(x, str)],
        scope="explicit-namespace-caller-visible-last-verify-metadata-not-full-restore",
    )
    return result
