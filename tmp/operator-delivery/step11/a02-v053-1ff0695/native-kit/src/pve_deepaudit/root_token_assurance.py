"""Caller-scoped, identifier-free observations of root-principal API tokens.

Uses only the already projected per-user PVE token metadata. Never touches
token values or user-provided IDs, never infers that hidden tokens are absent.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

ROOT_KEY = "token-metadata-" + hashlib.sha256(b"root@pam").hexdigest()[:16]


def root_token_metrics(records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    rec = records.get(ROOT_KEY)
    result: dict[str, Any] = {
        "status": "unknown", "scope": "root-principal-visible-token-list-only",
        "token_count": None, "unrestricted": None, "nonexpiring": None,
        "uncertain_fields": None, "evidence_ids": [
            rec["id"]] if isinstance(rec, dict) and isinstance(rec.get("id"), str) else [],
        "absence_proven": False,
    }
    if (not isinstance(rec, dict) or rec.get("status") != "ok"
            or rec.get("truncated") or not isinstance(rec.get("_stdout"), str)
            or len(rec["_stdout"]) > 2048):
        return result
    try:
        data = json.loads(rec["_stdout"])
    except (TypeError, ValueError):
        return result
    if not isinstance(data, dict) or not all(
            type(data.get(k)) is int and 0 <= data[k] <= 1000
            for k in ("count", "unrestricted", "no_expiry", "uncertain")):
        return result
    count = data["count"]
    if (data["unrestricted"] > count or data["no_expiry"] > count or
            data["uncertain"] > count * 2):
        return result
    result.update(status="observed-visible-scope", token_count=count,
                  unrestricted=data["unrestricted"],
                  nonexpiring=data["no_expiry"],
                  uncertain_fields=data["uncertain"])
    return result


def root_token_findings(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    ref = metrics.get("evidence_ids", [])
    results = []

    def add(rule: str, severity: str, title: str, detail: str) -> None:
        results.append({"rule_id": rule, "severity": severity, "title": title,
                        "detail": detail, "target": "pve-auth/root-token",
                        "evidence_ids": ref, "source": "native:deterministic"})

    if metrics.get("status") != "observed-visible-scope":
        add("PVE_ROOT_TOKEN_SCOPE_UNKNOWN", "unknown",
            "Root principal token inventory unavailable",
            "No safely projected root token metadata; caller ACLs or user-list cap may hide tokens")
        return results
    count = metrics["token_count"]
    if count:
        add("PVE_ROOT_TOKENS_VISIBLE", "warning",
            "API tokens visible under root principal",
            f"{count} root-principal API token(s) observed; verify need, ACL and expiry")
    if metrics["unrestricted"]:
        add("PVE_ROOT_TOKEN_NOT_PRIVSEP", "warning",
            "Root-principal API token without privilege separation",
            f"{metrics['unrestricted']} observed root token(s) have privsep=0; assess inherited privilege scope")
    if metrics["nonexpiring"]:
        add("PVE_ROOT_TOKEN_NONEXPIRING", "warning",
            "Root-principal API token explicitly non-expiring",
            f"{metrics['nonexpiring']} observed root token(s) have expire=0")
    if metrics["uncertain_fields"]:
        add("PVE_ROOT_TOKEN_METADATA_UNKNOWN", "unknown",
            "Root-principal token security metadata incomplete",
            "One or more caller-visible token policy fields are missing or unrecognized")
    # Zero caller-visible tokens is not proof of global absence.
    return results
