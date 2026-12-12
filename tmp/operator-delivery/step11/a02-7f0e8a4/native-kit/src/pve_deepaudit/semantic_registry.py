"""Pinned, source-derived report field policy for v0.5.33.

The registry is generated from production source, reviewed in the repository,
and bundled in the package. Runtime projection never accepts new schema keys
by implicitly scanning editable source, importing analyzers or executing code.
"""
from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
import re

SCHEMA = "pve-deepaudit-report-static-source-fields-v0533"
FILES = ("report_source_schema_v0533_a.json",
         "report_source_schema_v0533_b.json")
FIELD = re.compile(r"[a-z][a-z0-9_-]{1,63}\Z")
DOMAIN = re.compile(r"(?:metrics\.[a-z][a-z0-9_]{2,60}|topology|network_topology)\Z")
MODULE = re.compile(r"[a-z][a-z0-9_]{1,70}\Z")
MAX_FILE_BYTES = 100_000
SENSITIVE_FIELDS = frozenset({
    "authorization", "cookie", "passwd", "password", "private_key",
    "access_token", "api_key", "secret", "token", "credential",
    "sshkeys", "headers",
})


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data: dict[str, object] = {}
    for key, value in pairs:
        if key in data:
            raise ValueError("Duplicate source registry key")
        data[key] = value
    return data


@lru_cache(maxsize=1)
def source_registry() -> dict[str, dict[str, tuple[str, ...]]]:
    root = Path(__file__).resolve().parent / "data"
    merged: dict[str, dict[str, tuple[str, ...]]] = {}
    for filename in FILES:
        file = root / filename
        if file.is_symlink() or not file.is_file() or file.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("Invalid bundled report schema registry file")
        document = json.loads(file.read_text(encoding="utf-8"),
                              object_pairs_hook=_unique_pairs)
        if not isinstance(document, dict) or set(document) != {"schema", "domains"} or document["schema"] != SCHEMA:
            raise ValueError("Unsupported report schema registry")
        domains = document["domains"]
        if not isinstance(domains, dict):
            raise ValueError("Invalid report schema domain table")
        for name, item in domains.items():
            if (not isinstance(name, str) or not DOMAIN.fullmatch(name)
                    or name in merged or not isinstance(item, dict)
                    or set(item) != {"modules", "fields"}):
                raise ValueError("Invalid source registry domain")
            modules = item["modules"]
            fields = item["fields"]
            if (not isinstance(modules, list) or not modules or
                    any(not isinstance(x, str) or not MODULE.fullmatch(x)
                        for x in modules) or len(modules) != len(set(modules)) or
                    not isinstance(fields, list) or not fields or
                    any(not isinstance(x, str) or not FIELD.fullmatch(x) or
                        x.lower() in SENSITIVE_FIELDS for x in fields) or
                    fields != sorted(set(fields))):
                raise ValueError("Unreviewed or malformed source registry fields")
            merged[name] = {"modules": tuple(modules), "fields": tuple(fields)}
    return merged


@lru_cache(maxsize=1)
def source_fields() -> dict[str, frozenset[str]]:
    return {name: frozenset(data["fields"])
            for name, data in source_registry().items()}
