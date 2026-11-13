#!/usr/bin/env python3
"""Emit auditable, complete closed-command -> evidence projection inventory.

No probe execution. This imports only Python registry constants and validates
the closed mapping before rendering an operator-readable manifest.
"""
from __future__ import annotations

import argparse
import json

from pve_deepaudit.command import STATIC, GUEST_PROBES, PVE_PATHS
from pve_deepaudit.evidence_routes import (
    STATIC_ROUTES, PVE_FIXED_ROUTES, PVE_DYNAMIC_ROUTES, DEVICE_ROUTES,
)


def inventory() -> dict[str, object]:
    missing = STATIC - set(STATIC_ROUTES)
    unlisted = set(STATIC_ROUTES) - STATIC
    if missing or unlisted:
        raise ValueError("Static command registry is not exactly closed")
    if len({value[0] for value in STATIC_ROUTES.values()}) != len(STATIC):
        raise ValueError("Static command names are not unique")
    fixed = [
        {"argv": list(argv), "evidence": evidence, "projector": route}
        for argv, (evidence, route) in sorted(STATIC_ROUTES.items())
    ]
    pve_fixed = [
        {"evidence": name, "projector": route}
        for name, route in sorted(PVE_FIXED_ROUTES.items())
    ]
    pve_dynamic = [
        {"evidence_pattern": regex, "projector": route}
        for regex, route in PVE_DYNAMIC_ROUTES
    ]
    device_dynamic = [
        {"evidence_pattern": regex, "projector": route}
        for regex, route in DEVICE_ROUTES
    ]
    return {
        "schema": "pve-deepaudit-command-evidence-routes-v1",
        "scope": "registry-and-statically-declared-command-families-no-probes-executed",
        "counts": {
            "static_commands": len(STATIC),
            "guest_commands": len(GUEST_PROBES),
            "pve_path_patterns": len(PVE_PATHS),
            "pve_fixed_evidence_slots": len(PVE_FIXED_ROUTES),
            "pve_dynamic_evidence_patterns": len(PVE_DYNAMIC_ROUTES),
            "device_dynamic_evidence_patterns": len(DEVICE_ROUTES),
        },
        "static": fixed,
        "pve_fixed": pve_fixed,
        "pve_dynamic": pve_dynamic,
        "device_dynamic": device_dynamic,
        "opaque_route_semantics": (
            "uninterpreted bounded metadata only; raw source transient in process"
        ),
        "limitations": (
            "static registry coverage is not runtime branch coverage; "
            "hardware and PVE ACL semantics need isolated operator evidence"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--format", choices=("json", "markdown", "summary"),
                        default="summary")
    args = parser.parse_args()
    report = inventory()
    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print("# Registered commands and evidence projection routes")
        print()
        print("| Allowed argv | Evidence name | Durable projector |")
        print("| --- | --- | --- |")
        for entry in report["static"]:
            print(f"| \`{json.dumps(entry['argv'])}\` | "
                  f"\`{entry['evidence']}\` | \`{entry['projector']}\` |")
        print()
        print("PVE fixed and regex routes are included in JSON output.")
    else:
        for key, val in report["counts"].items():
            print(f"{key}: {val}")
        print("coverage: closed static registry and classified dynamic families")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
