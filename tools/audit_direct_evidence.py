#!/usr/bin/env python3
"""Non-executing AST audit: every direct evidence write has a projector gate.

The only permitted direct EvidenceStore.record callsites are SafeRunner
(command.py) and the common direct-evidence projector (direct_evidence.py).
All other production paths use record_direct(...).
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src" / "pve_deepaudit"
EXPECTED_DIRECT_MODULES = frozenset({
    "adapters", "cli", "autonomous_runtime", "compliance_profiles", "config_archive",
    "external_security_adapters", "management_remote_tls",
    "osquery_adapter", "pbs_readonly", "recovery_assurance", "technical_reports",
})
EXPECTED_CALLS = {
    "adapters": 3, "cli": 13, "autonomous_runtime": 2, "compliance_profiles": 1,
    "config_archive": 2, "external_security_adapters": 1,
    "management_remote_tls": 1, "osquery_adapter": 1,
    "pbs_readonly": 23, "recovery_assurance": 1, "technical_reports": 1,
}
SINKS = {"command": 2, "direct_evidence": 1}


def inventory() -> dict:
    results = []
    found: dict[str, int] = {}
    unbound: list[dict] = []
    for path in sorted(ROOT.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        projected = [n for n in calls if isinstance(n.func, ast.Name)
                     and n.func.id == "record_direct"]
        sink = [n for n in calls if isinstance(n.func, ast.Attribute)
                and n.func.attr == "record"]
        if sink or projected:
            results.append({
                "module": path.stem,
                "projected_count": len(projected),
                "projected_lines": sorted(n.lineno for n in projected),
                "sink_count": len(sink),
                "sink_lines": sorted(n.lineno for n in sink),
            })
        if projected:
            found[path.stem] = len(projected)
        if sink and (path.stem not in SINKS
                     or len(sink) != SINKS[path.stem]):
            unbound.append({"module": path.stem, "lines": [
                n.lineno for n in sink]})
    if unbound:
        raise ValueError("Unprojected direct evidence sink: " + repr(unbound))
    if found != EXPECTED_CALLS:
        raise ValueError(
            "Direct callsite inventory changed; review and classify each new "
            f"source: observed={found}, expected={EXPECTED_CALLS}"
        )
    for module in SINKS:
        if not any(r["module"] == module
                   and r["sink_count"] == SINKS[module]
                   for r in results):
            raise ValueError("Evidence sink itself no longer matches audit")
    return {
        "schema": "pve-deepaudit-direct-evidence-inventory-v1",
        "scope": "static-production-source-callsite-coverage",
        "projected_modules": len(found),
        "projected_calls": sum(found.values()),
        "safe_runner_calls": SINKS["command"],
        "direct_wrapper_sink_calls": SINKS["direct_evidence"],
        "unprojected_direct_calls": 0,
        "modules": results,
        "limitations": [
            "AST invocation inventory, not exhaustive dynamic branch coverage",
            "reflective/monkeypatched calls and native code need separate review",
            "no actual PVE/PBS/host network or disk commands executed",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--format", choices=("summary", "json", "markdown"),
                        default="summary")
    args = parser.parse_args()
    result = inventory()
    if args.format == "json":
        print(json.dumps(result, indent=2))
    elif args.format == "markdown":
        print("# Direct EvidenceStore write-site registry\n")
        print("| Module | record_direct calls | Direct record calls | Lines |")
        print("| --- | ---: | ---: | --- |")
        for row in result["modules"]:
            print(f'| `{row["module"]}` | {row["projected_count"]} | '
                  f'{row["sink_count"]} | {row["projected_lines"]} |')
    else:
        for key in ("projected_modules", "projected_calls",
                    "safe_runner_calls", "direct_wrapper_sink_calls",
                    "unprojected_direct_calls"):
            print(f"{key}: {result[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
