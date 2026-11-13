#!/usr/bin/env python3
"""v0.5.33 analyzer-output schema inventory with fail-closed source drift checks.

Extracts *static* dictionary output candidates and assignments from the
actual production analyzer source modules. This is broader than runtime
observations and must not be represented as executed-branch coverage.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

from pve_deepaudit.semantic_registry import (
    FIELD, SENSITIVE_FIELDS, source_registry,
)

SRC = Path(__file__).resolve().parents[1] / "src" / "pve_deepaudit"


def _constant_field(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        if FIELD.fullmatch(node.value) and node.value.lower() not in SENSITIVE_FIELDS:
            return node.value
    return None


def static_source_keys(module: str) -> set[str]:
    path = SRC / (module + ".py")
    if path.is_symlink() or not path.is_file():
        raise ValueError("Missing or linked source analyzer")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for key in node.keys:
                label = _constant_field(key)
                if label:
                    found.add(label)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Subscript):
                    label = _constant_field(target.slice)
                    if label:
                        found.add(label)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            if isinstance(node.target, ast.Subscript):
                label = _constant_field(node.target.slice)
                if label:
                    found.add(label)
    return found


def cli_metric_fields() -> set[str]:
    path = SRC / "cli.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    reports: list[dict[str, ast.AST]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        fields = {
            key.value: val for key, val in zip(node.keys, node.values)
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        }
        if {"schema_version", "metrics", "topology", "network_topology",
                "evidence_manifest"} <= set(fields):
            reports.append(fields)
    if len(reports) != 1:
        raise ValueError("Unable to uniquely locate CLI report schema")
    metrics = reports[0]["metrics"]
    if not isinstance(metrics, ast.Dict):
        raise ValueError("CLI metrics schema must be a literal dictionary")
    names = [key.value for key in metrics.keys
             if isinstance(key, ast.Constant) and isinstance(key.value, str)]
    if len(names) != len(metrics.keys) or len(names) != len(set(names)):
        raise ValueError("Unsupported or duplicate CLI metrics field")
    return set(names)


def inventory() -> dict:
    registration = source_registry()
    cli_metrics = cli_metric_fields()
    expected_domains = {"metrics." + name for name in cli_metrics} | {
        "topology", "network_topology",
    }
    missing_domains = sorted(expected_domains - registration.keys())
    extra_domains = sorted(registration.keys() - expected_domains)
    entries: list[dict] = []
    total = 0
    all_unregistered = 0
    all_unproven = 0
    modules: set[str] = set()
    cache: dict[str, set[str]] = {}
    for domain, declaration in sorted(registration.items()):
        declared = set(declaration["fields"])
        current: set[str] = set()
        for module in declaration["modules"]:
            modules.add(module)
            if module not in cache:
                cache[module] = static_source_keys(module)
            current.update(cache[module])
        missing = sorted(current - declared)
        unproven = sorted(declared - current)
        all_unregistered += len(missing)
        all_unproven += len(unproven)
        total += len(declared)
        entries.append({
            "domain": domain, "producer_modules": declaration["modules"],
            "declared_fields": len(declared),
            "static_source_fields": len(current),
            "unregistered_static_keys": missing,
            "unproven_declared_fields": unproven,
            "static_only": True,
        })
    return {
        "schema": "pve-deepaudit-source-semantic-inventory-v0533",
        "production_modules_providing_fields": len(modules),
        "cli_metric_domains": len(cli_metrics),
        "registered_domains": len(registration),
        "registered_field_cases": total,
        "unregistered_static_keys": all_unregistered,
        "unproven_declared_keys": all_unproven,
        "missing_domains": missing_domains,
        "extra_domains": extra_domains,
        "entries": entries,
        "runtime_branches_proven": False,
        "dynamic_dataflow_proven": False,
        "ok": not (missing_domains or extra_domains or
                   all_unregistered or all_unproven),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--format", choices=("summary", "json"), default="summary")
    args = parser.parse_args()
    report = inventory()
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("semantic field audit: modules={production_modules_providing_fields} "
              "metrics={cli_metric_domains} domains={registered_domains} "
              "cases={registered_field_cases} missing={unregistered_static_keys} "
              "unproven={unproven_declared_keys} "
              "missing_domains={missing_domains} extra_domains={extra_domains} "
              "ok={ok}".format(**{
                  **report, "missing_domains": len(report["missing_domains"]),
                  "extra_domains": len(report["extra_domains"]),
              }))
        for item in report["entries"]:
            if item["unregistered_static_keys"] or item["unproven_declared_fields"]:
                print(item["domain"] + ": missing=" +
                      repr(item["unregistered_static_keys"]) +
                      " unproven=" + repr(item["unproven_declared_fields"]))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
