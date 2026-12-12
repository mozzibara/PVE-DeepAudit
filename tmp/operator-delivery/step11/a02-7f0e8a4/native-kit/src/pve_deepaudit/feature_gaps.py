"""Pure-data, offline tracker for selected PVE upstream feature gaps.

Never runs scanners, reads host configuration, invokes PVE commands, or resolves
network URLs. A referenced source-tree SHA is provenance, not test proof.
"""
from __future__ import annotations

from collections import Counter
from importlib.resources import files
import json
import re
from typing import Any


SCHEMA = "pve-deepaudit-feature-gaps-v1"
STATUSES = frozenset({
    "implemented_bounded", "partial", "missing",
    "blocked_external", "excluded_policy",
})
OPEN = frozenset({"partial", "missing", "blocked_external"})
PRIORITIES = frozenset({"P0", "P1", "P2"})
ID = re.compile(r"UP[0-9]{2}-[a-z][a-z0-9-]{1,60}\Z")
PATH = re.compile(r"(?:src/pve_deepaudit|tests)/[A-Za-z0-9_./-]+\.py\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")


def load_feature_registry() -> dict[str, Any]:
    """Load shipped JSON, not a user-supplied executable manifest."""
    body = files("pve_deepaudit").joinpath("data", "feature_gaps_v1.json").read_text(
        encoding="utf-8")
    if len(body) > 1_000_000:
        raise ValueError("Feature registry exceeds 1MB")
    document = json.loads(body)
    problems = validate_feature_registry(document)
    if problems:
        raise ValueError("Invalid feature registry: " + "; ".join(problems[:8]))
    return document


def validate_feature_registry(registry: Any) -> list[str]:
    """Validate consistency and explicit non-parity semantics; no runtime actions."""
    faults: list[str] = []
    if not isinstance(registry, dict) or registry.get("schema") != SCHEMA:
        return ["registry schema mismatch"]
    entries = registry.get("references")
    if not isinstance(entries, list) or len(entries) != 34:
        return ["exactly 34 partial upstream references required"]
    seen_repos: set[str] = set()
    seen_indices: set[int] = set()
    seen_features: set[str] = set()
    counts: Counter[str] = Counter()
    for item in entries:
        if not isinstance(item, dict):
            faults.append("reference not an object")
            continue
        idx = item.get("source_index")
        repo = item.get("repository")
        if type(idx) is not int or not 1 <= idx <= 53 or idx in seen_indices:
            faults.append("duplicate/invalid source index")
            continue
        if (not isinstance(repo, str) or
                not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or
                repo in seen_repos):
            faults.append(f"invalid/duplicate repository at index {idx}")
            continue
        seen_indices.add(idx)
        seen_repos.add(repo)
        if item.get("category") != "previously_partial":
            faults.append(f"{repo}: not classified previously partial")
        sha = item.get("pinned_upstream_tree_sha")
        if not isinstance(sha, str) or SHA.fullmatch(sha) is None:
            faults.append(f"{repo}: invalid pinned source tree")
        url = item.get("upstream_reference")
        if not isinstance(url, str) or not url.startswith(
                "https://github.com/" + repo + "/"):
            faults.append(f"{repo}: source URL not anchored to repository")
        feature_list = item.get("features")
        if not isinstance(feature_list, list) or len(feature_list) < 4:
            faults.append(f"{repo}: insufficient feature decomposition")
            continue
        for feature in feature_list:
            if not isinstance(feature, dict):
                faults.append(f"{repo}: invalid feature object")
                continue
            fid, status, priority = (feature.get("id"), feature.get("status"),
                                     feature.get("priority"))
            if not isinstance(fid, str) or not ID.fullmatch(fid) or fid in seen_features or (
                    not fid.startswith(f"UP{idx:02d}-")):
                faults.append(f"{repo}: duplicate or invalid feature ID")
            else:
                seen_features.add(fid)
            if status not in STATUSES:
                faults.append(f"{repo}: invalid feature status")
                continue
            counts[status] += 1
            if priority not in PRIORITIES:
                faults.append(f"{fid}: invalid priority")
            for field in ("title", "next_action", "acceptance_criteria", "note", "basis"):
                value = feature.get(field)
                if not isinstance(value, str) or not value.strip() or len(value) > 2000:
                    faults.append(f"{fid}: invalid {field}")
            paths = feature.get("code_paths")
            tests = feature.get("test_paths")
            if not isinstance(paths, list) or not isinstance(tests, list):
                faults.append(f"{fid}: missing evidence path arrays")
                continue
            for path in paths + tests:
                if not isinstance(path, str) or not PATH.fullmatch(path) or ".." in path:
                    faults.append(f"{fid}: unsafe/invalid evidence path")
            if status in {"implemented_bounded", "partial"}:
                if not paths or not tests:
                    faults.append(f"{fid}: supported status requires code and test mapping")
            elif paths or tests:
                faults.append(f"{fid}: unresolved/excluded status cannot assert local implementation")
            if feature.get("requires_real_host") is not (status == "blocked_external"):
                faults.append(f"{fid}: real-host blocker flag mismatch")
            if feature.get("decision") != (
                    "intentional_exclusion" if status == "excluded_policy"
                    else "open_or_supported"):
                faults.append(f"{fid}: exclusion decision mismatch")
            if feature.get("carries_source_drift") is not item.get(
                    "upstream_tree_changed_since_prior_audit"):
                faults.append(f"{fid}: upstream source drift marker mismatch")
    if registry.get("tracked_partial_repositories") != 34:
        faults.append("tracked repository count mismatch")
    if registry.get("feature_count") != sum(counts.values()):
        faults.append("feature count mismatch")
    if registry.get("status_counts") != dict(counts):
        faults.append("status count mismatch")
    if any(k not in registry for k in (
            "evidence_limit", "scope_limit", "source_matrix",
            "source_root_revalidation", "baseline_commit")):
        faults.append("source/provenance boundary missing")
    return faults


def select_features(registry: dict[str, Any], *, repository: str = "",
                    status: str = "", priority: str = "",
                    open_only: bool = False) -> list[dict[str, Any]]:
    """Filter only validated, locally shipped static records."""
    if status and status not in STATUSES:
        raise ValueError("Unknown feature status")
    if priority and priority not in PRIORITIES:
        raise ValueError("Unknown feature priority")
    selected: list[dict[str, Any]] = []
    query = repository.casefold().strip()
    for item in registry["references"]:
        if query and query not in item["repository"].casefold():
            continue
        for feature in item["features"]:
            if status and feature["status"] != status:
                continue
            if priority and feature["priority"] != priority:
                continue
            if open_only and feature["status"] not in OPEN:
                continue
            selected.append({
                "source_index": item["source_index"],
                "repository": item["repository"],
                "source_url": item["upstream_reference"],
                "source_tree_sha": item["pinned_upstream_tree_sha"],
                "source_tree_changed": item["upstream_tree_changed_since_prior_audit"],
                **feature,
            })
    return selected


def summarize_features(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_status = Counter(row["status"] for row in rows)
    by_priority = Counter(row["priority"] for row in rows)
    return {
        "feature_count": len(rows),
        "reference_count": len({row["repository"] for row in rows}),
        "open_count": sum(by_status.get(status, 0) for status in OPEN),
        "by_status": {key: by_status.get(key, 0) for key in sorted(STATUSES)},
        "by_priority": {key: by_priority.get(key, 0) for key in sorted(PRIORITIES)},
        "source_tree_drift_references": sorted({
            row["repository"] for row in rows if row["source_tree_changed"]
        }),
    }


def format_feature_gaps(registry: dict[str, Any], rows: list[dict[str, Any]],
                        *, output_format: str = "text") -> str:
    """Render machine-friendly JSON or a short text/Markdown backlog report."""
    if output_format not in {"text", "json", "markdown"}:
        raise ValueError("Unsupported output format")
    summary = summarize_features(rows)
    if output_format == "json":
        return json.dumps({"schema": SCHEMA, "summary": summary,
                           "features": rows,
                           "notice": registry["evidence_limit"]},
                          ensure_ascii=False, indent=2)
    first = (f"Feature gap inventory: {summary['feature_count']} features, "
             f"{summary['reference_count']} references, "
             f"{summary['open_count']} open "
             f"(partial/missing/blocked). Source SHA is not full parity.")
    if output_format == "text":
        lines = [first]
        for entry in rows:
            lines.append(
                f"[{entry['priority']}] [{entry['status']}] {entry['id']} "
                f"{entry['repository']}: {entry['title']}")
            lines.append(f"  Next: {entry['next_action']}")
            lines.append(f"  Accept: {entry['acceptance_criteria']}")
        return "\n".join(lines)
    # All embedded source names/titles are shipped, validated project data.
    def md(value: Any) -> str:
        return str(value).replace("|", "\\|").replace("\n", " ")
    lines = ["# PVE DeepAudit upstream feature gaps", "", first, "",
             "| ID | Upstream | Status | Priority | Feature | Acceptance |",
             "| --- | --- | --- | --- | --- | --- |"]
    for entry in rows:
        lines.append(
            f"| {md(entry['id'])} | {md(entry['repository'])} | "
            f"{md(entry['status'])} | {md(entry['priority'])} | "
            f"{md(entry['title'])} | {md(entry['acceptance_criteria'])} |")
    lines.extend(["", "Implementation evidence paths and raw source boundaries "
                  "are retained in the JSON registry.", ""])
    return "\n".join(lines)
