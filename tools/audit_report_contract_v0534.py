#!/usr/bin/env python3
"""Source-backed five-envelope inventory, separate from runtime proof."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
from pve_deepaudit.report_contract_v0534 import TOP_LEVEL_NAMES, envelope_inventory
from pve_deepaudit.semantic_registry import source_registry

ROOT = Path(__file__).resolve().parents[1] / "src/pve_deepaudit/cli.py"
EXPECTED_ROOT_KEYS = frozenset({
    "schema_version", "tool_version", "created_at", "read_only_policy",
    "guest_probes_enabled", "wake_disks_enabled", "volume_inventory_enabled",
    "backup_max_age_hours", "snapshot_max_age_days", "snapshot_warn_count",
    "snapshot_critical_count", "summary", "findings", "metrics", "topology",
    "network_topology", "coverage", "adapters", "evidence_manifest",
})

def current_cli_sections() -> list[str]:
    tree = ast.parse(ROOT.read_text(encoding="utf-8"))
    matches = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        labels = [key.value if isinstance(key, ast.Constant) and
                  isinstance(key.value, str) else None for key in node.keys]
        if {"schema_version", "summary", "findings", "metrics", "coverage",
            "adapters", "evidence_manifest", "topology", "network_topology"} <= set(labels):
            matches.append(labels)
    if len(matches) != 1:
        raise ValueError("Report root must be a unique literal dictionary")
    return matches[0]

def inventory() -> dict:
    old = source_registry()
    top = envelope_inventory()
    cli = current_cli_sections()
    missing = sorted(TOP_LEVEL_NAMES - set(cli))
    new_root_keys = sorted(set(cli) - EXPECTED_ROOT_KEYS)
    absent_root_keys = sorted(EXPECTED_ROOT_KEYS - set(cli))
    return {
        **top,
        "registered_total_domains": len(old) + top["domains"],
        "prior_static_field_candidates": sum(len(x["fields"]) for x in old.values()),
        "total_registered_field_candidates": sum(len(x["fields"]) for x in old.values()) + top["field_contracts"],
        "static_only_fields_without_full_type_contract": sum(len(x["fields"]) for x in old.values()),
        "missing_top_level_domains": missing,
        "new_unreviewed_root_keys": new_root_keys,
        "missing_pinned_root_keys": absent_root_keys,
        "all_cli_root_keys": cli,
        "runtime_verified_field_count": 0,
        "ok": (top["ok"] and not missing and not new_root_keys and
               not absent_root_keys and len(old) == 29),
    }

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--format", choices=("summary", "json"), default="summary")
    opts = parser.parse_args()
    out = inventory()
    if opts.format == "json":
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print("envelope audit: existing=29 new={domains} total={registered_total_domains} "
              "top_fields={field_contracts} unproven={unproven_fields} "
              "missing_functions={missing_functions} ok={ok}".format(**out))
    return 0 if out["ok"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
