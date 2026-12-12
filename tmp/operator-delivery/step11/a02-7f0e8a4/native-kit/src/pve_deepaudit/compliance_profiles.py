"""XCCDF/ComplianceAsCode profile inventory import, never a policy evaluation.

Reading an upstream benchmark and selecting a profile is distinct from
proving that its Debian controls apply to a Proxmox VE host. All profile/rule
identifiers are hashed before evidence persistence.
"""
from __future__ import annotations
from .direct_evidence import record_direct
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
from typing import Any
from .safeio import read_regular_bounded

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}\Z")
_MAX_INPUT = 3_000_000


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]


def import_compliance_benchmark(spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    if "=" not in spec:
        raise ValueError("Benchmark spec requires LABEL=/absolute/xccdf.xml")
    label, source_path = spec.split("=", 1)
    if not _LABEL.fullmatch(label):
        raise ValueError("Invalid compliance benchmark label")
    raw = read_regular_bounded(Path(source_path), _MAX_INPUT, min_bytes=10)
    # XML declaration is harmless. Any remaining processing instructions,
    # DTD or entities are explicitly rejected before ElementTree parses.
    body = re.sub(rb"^\s*<\?xml\s[^?]{1,200}\?>", b"", raw, count=1)
    if re.search(rb"(?i)<!DOCTYPE|<!ENTITY|<\?", body):
        raise ValueError("Compliance benchmark has disallowed XML constructs")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError("Invalid XCCDF benchmark XML") from exc
    if root.tag.rsplit("}", 1)[-1] != "Benchmark":
        raise ValueError("Expected XCCDF Benchmark root")
    profiles: list[dict[str, Any]] = []
    total_elements = 0
    for node in root.iter():
        total_elements += 1
        if total_elements > 30000:
            raise ValueError("XCCDF benchmark exceeds element limit")
        if node.tag.rsplit("}", 1)[-1] != "Profile":
            continue
        if len(profiles) >= 128:
            raise ValueError("Too many XCCDF profiles")
        ident = node.get("id")
        if not isinstance(ident, str) or not 1 <= len(ident) <= 256:
            raise ValueError("Invalid XCCDF Profile identity")
        selected = 0
        for child in node.iter():
            if child.tag.rsplit("}", 1)[-1] == "select":
                ref = child.get("idref")
                if not isinstance(ref, str) or not 1 <= len(ref) <= 512:
                    raise ValueError("Unsupported XCCDF rule selection")
                if child.get("selected") in ("true", "1"):
                    selected += 1
        profiles.append({"profile_hash": _digest(ident),
                         "explicit_selected_rules": selected})
    if not profiles:
        raise ValueError("XCCDF benchmark has no supported Profile elements")
    digest = hashlib.sha256(raw).hexdigest()
    out = {"schema": "xccdf-profile-inventory-v1",
           "profile_count": len(profiles),
           "profiles": profiles,
           "platform_compatibility": "unknown",
           "result": "not-evaluated",
           "source_sha256": digest,
           "trust": "external-unverified",
           "note": "Only policy shape; Debian/PVE platform version and rule applicability not established"}
    rec = record_direct(store, "external-compliance", "xccdf-profile-" + label,
       ["import-xccdf-policy", label], "ok",
       json.dumps({"source_sha256": digest,
                   "profile_count": len(profiles),
                   "total_elements": total_elements,
                   "platform_compatibility": "unknown",
                   "evaluation": "not-run"}),
       "", 0, 0.0, 1024)
    out["evidence_id"] = rec["id"]
    finding = {"rule_id": "COMPLIANCE_PROFILE_APPLICABILITY_UNKNOWN",
               "severity": "unknown",
               "title": "XCCDF profile applicability not verified for PVE host",
               "detail": "External benchmark profiles imported as metadata; rule applicability, host identity and CIS compliance have not been tested",
               "target": "compliance/" + label, "evidence_ids": [rec["id"]],
               "source": "external:compliance-policy:unverified"}
    meta = {"kind": "compliance-benchmark", "name": label,
            "profiles": len(profiles), "evidence_id": rec["id"],
            "source_sha256": digest, "trust": "external-unverified",
            "evaluation": "not-run"}
    return [finding], meta, out
