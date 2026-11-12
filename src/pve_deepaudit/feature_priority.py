"""Offline feature-priority scoring: 70 unresolved items, no host commands."""
from __future__ import annotations

from collections import Counter
from importlib.resources import files
import json
from typing import Any

from .feature_gaps import load_feature_registry

OPEN = frozenset({"missing", "partial", "blocked_external"})
KEY = "pve-deepaudit-feature-priority-v1"


def load_priorities() -> dict[str, Any]:
    """Shipped priority assessment only; never open arbitrary paths."""
    raw = files("pve_deepaudit").joinpath("data", "feature_priority_v1.json").read_text(
        encoding="utf-8")
    if len(raw) > 700_000:
        raise ValueError("Priority assessment unexpectedly large")
    priority = json.loads(raw)
    problems = validate_priorities(priority, load_feature_registry())
    if problems:
        raise ValueError("Invalid feature priority list: " + "; ".join(problems[:8]))
    return priority


def validate_priorities(priority: Any, registry: dict[str, Any]) -> list[str]:
    """Cross-check ID, status, exact counts, score and blocked/actionable lane."""
    faults: list[str] = []
    if not isinstance(priority, dict) or priority.get("schema") != KEY:
        return ["priority schema mismatch"]
    rows = priority.get("items")
    if not isinstance(rows, list) or len(rows) != 70:
        return ["expected 70 scored features"]
    expected = {
        x["id"]: (r["repository"], x)
        for r in registry["references"] for x in r["features"]
        if x["status"] in OPEN
    }
    if len(expected) != 70:
        return ["source registry open count no longer 70; regenerate priority data"]
    seen: set[str] = set()
    counters: Counter[str] = Counter()
    ranks: set[int] = set()
    build_ranks: set[int] = set()
    for item in rows:
        if not isinstance(item, dict):
            faults.append("non-object ranked item")
            continue
        name = item.get("id")
        if not isinstance(name, str) or name not in expected or name in seen:
            faults.append("missing/unrecognized/duplicated ranked ID")
            continue
        seen.add(name)
        repo, source = expected[name]
        if item.get("repository") != repo or item.get("status") != source["status"]:
            faults.append(f"{name}: source/status mismatch")
        if item.get("closure") != source["acceptance_criteria"]:
            faults.append(f"{name}: acceptance criteria out of sync")
        if item.get("expected_next_action") != source["next_action"]:
            faults.append(f"{name}: action out of sync")
        vals = [item.get(k) for k in ("importance", "practicality", "difficulty")]
        if any(type(v) is not int or not 1 <= v <= 5 for v in vals):
            faults.append(f"{name}: score inputs must be integers in 1..5")
            continue
        score = 8 * vals[0] + 8 * vals[1] + 4 * (6 - vals[2])
        if item.get("score") != score:
            faults.append(f"{name}: inconsistent weighted score")
        rank = item.get("rank_overall")
        if type(rank) is not int or not 1 <= rank <= 70 or rank in ranks:
            faults.append(f"{name}: duplicate/invalid global rank")
        else:
            ranks.add(rank)
        blocked = source["status"] == "blocked_external"
        if item.get("requires_operator_evidence") is not blocked:
            faults.append(f"{name}: field blocker classification mismatch")
        lane = item.get("execution_lane", "")
        if blocked and lane != "external":
            faults.append(f"{name}: external-only feature added to development lane")
        if not blocked:
            if lane == "external":
                faults.append(f"{name}: buildable item incorrectly labeled external")
            value = item.get("rank_buildable")
            if type(value) is not int or not 1 <= value <= 57 or value in build_ranks:
                faults.append(f"{name}: invalid buildable rank")
            else:
                build_ranks.add(value)
        if not isinstance(item.get("rationale"), str) or not item["rationale"].strip():
            faults.append(f"{name}: rationale missing")
        counters[item.get("status", "?")] += 1
    if len(seen) != 70 or len(ranks) != 70 or len(build_ranks) != 57:
        faults.append("incomplete rank/ID coverage")
    if priority.get("status_count") != dict(counters):
        faults.append("priority status totals inconsistent")
    if priority.get("snapshot_count") != 70:
        faults.append("snapshot_count not 70")
    if priority.get("source_registry") != "src/pve_deepaudit/data/feature_gaps_v1.json":
        faults.append("source registry mismatch")
    if not isinstance(priority.get("method"), str) or "Score=" not in priority["method"]:
        faults.append("scoring method missing")
    if [x.get("id") for x in rows] != [
            x.get("id") for x in sorted(
                rows, key=lambda x: (-x.get("score", -1), str(x.get("id", ""))))]:
        faults.append("ranked rows not sorted by weighted score")
    return faults


def select_priorities(priorities: dict[str, Any], *, lane: str = "buildable",
                      top: int = 20) -> list[dict[str, Any]]:
    if lane not in ("buildable", "external", "all"):
        raise ValueError("Priority lane must be buildable, external or all")
    if type(top) is not int or not 1 <= top <= 70:
        raise ValueError("Priority row limit must be 1..70")
    return [row for row in priorities["items"]
            if lane == "all" or (
                row["requires_operator_evidence"] == (lane == "external"))][:top]


def render_priorities(priority: dict[str, Any], rows: list[dict[str, Any]],
                      fmt: str = "markdown") -> str:
    if fmt not in ("text", "json", "markdown"):
        raise ValueError("Unsupported priority format")
    summary = {
        "shown": len(rows), "total_open": priority["snapshot_count"],
        "external_blockers": priority["status_count"].get("blocked_external", 0),
        "method": priority["method"], "read_only": True,
        "notice": priority["caution"],
    }
    if fmt == "json":
        return json.dumps({"summary": summary, "items": rows},
                          ensure_ascii=False, indent=2)
    if fmt == "markdown":
        lines = ["# PVE DeepAudit feature development priority", "",
                 f"Visible: {len(rows)}/70; external blockers: {summary['external_blockers']}.",
                 "Score measures judgmental importance, local practicality and effort; "
                 "not a safety certificate.", "",
                 "| Rank | Feature | Score | Importance | Practicality | Difficulty | Lane |",
                 "| ---: | --- | ---: | ---: | ---: | ---: | --- |"]
        for x in rows:
            lines.append(
                f"| {x['rank_overall']} | {x['id']} | {x['score']} | "
                f"{x['importance']} | {x['practicality']} | {x['difficulty']} | "
                f"{x['execution_lane']} |")
        lines.extend(["", "The full JSON contains repository, rationale, "
                      "future acceptance criteria and source traceability."])
        return "\n".join(lines)
    lines = [f"Prioritized features: {len(rows)}/70 (13 external blockers)"]
    for x in rows:
        lines.append(
            f"{x['rank_overall']:02d}. {x['id']} score={x['score']} "
            f"({x['importance']}/{x['practicality']}/{x['difficulty']}) "
            f"{x['execution_lane']} — {x['rationale']}")
    return "\n".join(lines)
