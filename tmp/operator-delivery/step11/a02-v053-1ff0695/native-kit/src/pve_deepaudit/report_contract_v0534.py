"""Pinned v0.5.34 contracts for the five CLI report envelopes.

Fields below come from Collector.scan, findings_for, coverage producers,
adapter importers, and EvidenceStore.record/manifest. These contracts are
not permission to persist arbitrary values. In particular a string is
always passed through the existing HMAC/privacy projector.
"""
from __future__ import annotations

from collections.abc import Mapping
import ast
from pathlib import Path
from typing import Any

# A field is pinned by its producer and its semantic type, not by name alone.
# 'optional' fields may be absent in inaccessible/partial/failed branches.
# Nested dynamic coverage keys are *not* an open schema field-name allowance.
ENVELOPES: dict[str, dict[str, Any]] = {
    "summary": {
        "modules": ("collect",), "functions": ("scan",),
        "container": "object",
        "fields": {"node": "identifier", "guests": "array"},
        "required": ("node", "guests"),
    },
    "findings": {
        "modules": ("checks", "health"), "functions": ("findings_for", "assess"),
        "container": "array",
        "fields": {"severity": "state", "title": "sensitive_string",
                   "detail": "sensitive_string", "evidence_ids": "evidence_ids",
                   "rule_id": "identifier", "target": "sensitive_string",
                   "source": "sensitive_string"},
        "required": (),
    },
    "coverage": {
        "modules": ("checks", "coverage_assurance"),
        "functions": ("findings_for", "source_coverage"),
        "container": "dynamic_object",
        "fields": {"status": "state", "successful": "count_nullable",
                   "attempted": "count_nullable", "evidence_ids": "evidence_ids",
                   "scope": "sensitive_string", "unverified": "array",
                   "note": "sensitive_string", "semantic_scope": "sensitive_string",
                   "reconciled": "bool_nullable", "partially_inspected": "count_nullable",
                   "observed": "count_nullable", "incomplete": "count_nullable",
                   "source": "sensitive_string"},
        "required": (),
    },
    "adapters": {
        "modules": ("adapters", "cli"),
        "functions": ("import_findings", "scan"),
        "container": "array",
        "fields": {"name": "sensitive_string", "source": "sensitive_string",
                   "kind": "sensitive_string",
                   "version": "sensitive_string", "source_sha256": "sha256",
                   "evidence_id": "evidence_id", "imported": "count_nullable",
                   "trust": "sensitive_string", "status": "state",
                   "error": "sensitive_string", "hardening_index": "count_nullable",
                   "complete": "bool_nullable", "unrecognized_advisories": "count_nullable",
                   "excluded_from_import": "sensitive_string"},
        "required": (),
    },
    "evidence_manifest": {
        "modules": ("evidence",), "functions": ("record", "manifest"),
        "container": "array",
        "fields": {"id": "evidence_id", "category": "sensitive_string",
                   "name": "sensitive_string", "status": "state",
                   "returncode": "integer_nullable", "elapsed_seconds": "number",
                   "path": "sensitive_string", "sha256": "sha256",
                   "truncated": "bool_nullable", "probe_type": "sensitive_string",
                     "failure_kind": "sensitive_string"},
        "required": ("id", "category", "name", "status", "returncode",
                     "elapsed_seconds", "path", "sha256", "truncated"),
    },
}
VALID_TYPES = frozenset({
    "identifier", "array", "state", "sensitive_string", "evidence_ids",
    "evidence_id", "count_nullable", "bool_nullable", "integer_nullable",
    "number", "sha256",
})
TOP_LEVEL_NAMES = frozenset(ENVELOPES)


def _source_keys(module: str) -> tuple[set[str], set[str]]:
    source = Path(__file__).resolve().parent / (module + ".py")
    if source.is_symlink() or not source.is_file():
        raise ValueError("Missing or linked envelope producer: " + module)
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    keys: set[str] = set()
    functions: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.add(node.name)
        if isinstance(node, ast.Dict):
            keys.update(key.value for key in node.keys
                        if isinstance(key, ast.Constant) and type(key.value) is str)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            keys.update(t.slice.value for t in targets
                        if isinstance(t, ast.Subscript)
                        and isinstance(t.slice, ast.Constant)
                        and type(t.slice.value) is str)
    return keys, functions


def envelope_inventory() -> dict[str, Any]:
    """Static provenance only. Does not claim runtime branch execution."""
    entries = []
    missing: list[str] = []
    unproven: list[str] = []
    untyped: list[str] = []
    modules = set()
    for name, spec in ENVELOPES.items():
        declared = spec["fields"]
        producer_keys: set[str] = set()
        producer_functions: set[str] = set()
        for module in spec["modules"]:
            modules.add(module)
            fields, functions = _source_keys(module)
            producer_keys.update(fields)
            producer_functions.update(functions)
        for field, kind in declared.items():
            if kind not in VALID_TYPES:
                untyped.append(name + "." + field)
            if field not in producer_keys:
                unproven.append(name + "." + field)
        for func in spec["functions"]:
            if func not in producer_functions:
                missing.append(name + ":" + func)
        entries.append({
            "domain": name, "producer_modules": list(spec["modules"]),
            "producer_functions": list(spec["functions"]),
            "container": spec["container"], "declared_fields": len(declared),
            "field_types": dict(declared), "static_only": True,
            "runtime_branches_executed": 0,
        })
    return {
        "schema": "pve-deepaudit-envelope-contract-v0534",
        "domains": len(ENVELOPES), "field_contracts": sum(len(x["fields"]) for x in ENVELOPES.values()),
        "production_modules": len(modules),
        "missing_functions": sorted(missing),
        "unproven_fields": sorted(unproven),
        "fields_without_type_contract": sorted(untyped),
        "entries": entries,
        "runtime_branches_proven": False,
        "ok": not (missing or unproven or untyped),
    }


def envelope_fields(name: str) -> frozenset[str]:
    return frozenset(ENVELOPES.get(name, {}).get("fields", {}))


def type_violation(field: str, kind: str, value: Any) -> str | None:
    """Reject wrong types in the *contract checker*; never coerce values."""
    if kind == "count_nullable":
        return None if value is None or (type(value) is int and value >= 0) else field
    if kind == "integer_nullable":
        return None if value is None or type(value) is int else field
    if kind == "bool_nullable":
        return None if value is None or type(value) is bool else field
    if kind == "number":
        return None if type(value) in (int, float) and value >= 0 else field
    if kind == "array" or kind == "evidence_ids":
        if not isinstance(value, list):
            return field
        if kind == "evidence_ids" and any(not isinstance(v, str) for v in value):
            return field
    if kind in {"identifier", "state", "sensitive_string", "evidence_id", "sha256"}:
        if kind == "identifier":
            return None if value is None or type(value) in (str, int) else field
        if kind == "state":
            if type(value) is not str:
                return field
            if field == "severity":
                return None if value in {"critical", "warning", "unknown",
                                         "info", "informational"} else field
            # Import only at runtime: the persistence projector imports the
            # contract module, so a module-level circular dependency is unsafe.
            from .portable_persistence import STATES
            return None if value in STATES else field
        return None if isinstance(value, str) else field
    return None


def envelope_type_violations(report: Mapping[str, Any]) -> list[str]:
    """Shape and type proof for observed fields, not completeness of branches."""
    errors: list[str] = []
    for domain, spec in ENVELOPES.items():
        if domain not in report:
            errors.append(domain + ":missing")
            continue
        value = report[domain]
        kind = spec["container"]
        if kind == "array":
            if not isinstance(value, list):
                errors.append(domain + ":not-array")
                continue
            rows = [(str(i), obj) for i, obj in enumerate(value)]
        elif kind == "dynamic_object":
            if not isinstance(value, dict):
                errors.append(domain + ":not-object")
                continue
            rows = list(value.items())
        else:
            if not isinstance(value, dict):
                errors.append(domain + ":not-object")
                continue
            rows = [("", value)]
        for label, item in rows:
            if not isinstance(item, dict):
                errors.append(domain + "." + label + ":not-object")
                continue
            for field in spec["required"]:
                if field not in item:
                    errors.append(domain + "." + label + "." + field + ":missing")
            for field, value in item.items():
                declared_type = spec["fields"].get(field)
                if declared_type is None:
                    # Finding/adapter schema remains extensible. Do not treat
                    # an unregistered nested field as runtime-verified.
                    continue
                if type_violation(field, declared_type, value):
                    errors.append(domain + "." + label + "." + field + ":type")
    return errors
