"""Versioned, data-only OSV/Grype/SCAP result adapters.

Strictly consumes already-generated external scanner artifacts. No network,
no CVE DB download, no package/shell execution, no XML external entities.
Findings include only advisory IDs and per-package one-way hashes; raw path,
package name, scanner logs and free text never leave this module.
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

MAX_BYTES = 1_000_000
MAX_FINDINGS = 800
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}\Z")
ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{1,79}\Z")
SEVERITY = {"critical": "critical", "high": "warning",
            "medium": "info", "low": "info", "negligible": "info",
            "unknown": "unknown"}


def _advisory(value: Any) -> str:
    if not isinstance(value, str) or not ADVISORY.fullmatch(value):
        raise ValueError("Unsupported advisory identifier")
    return value


def _hash(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]


def _finding(kind: str, label: str, advisory: str, package: str,
             level: str, detail: str) -> dict[str, Any]:
    return {
        "rule_id": f"{kind.upper()}_EXTERNAL_{advisory}",
        "severity": level,
        "title": f"{kind.upper()} reported {advisory}",
        "detail": detail[:240],
        "target": f"{kind}:{label}/{package}",
        "evidence_ids": [],
        "source": f"external:{kind}:{label}:unverified",
    }


def _osv(obj: Any, label: str) -> list[dict[str, Any]]:
    if not isinstance(obj, dict) or not isinstance(obj.get("results"), list):
        raise ValueError("OSV results array required")
    results: list[dict[str, Any]] = []
    if len(obj["results"]) > 500:
        raise ValueError("OSV result count excessive")
    for entry in obj["results"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("packages"), list):
            raise ValueError("OSV package records malformed")
        if len(entry["packages"]) > 500:
            raise ValueError("OSV package array excessive")
        for rec in entry["packages"]:
            if not isinstance(rec, dict) or not isinstance(rec.get("package"), dict):
                raise ValueError("OSV package malformed")
            package = rec["package"]
            identity = _hash((package.get("ecosystem"), package.get("name"),
                              package.get("version")))
            vulns = rec.get("vulnerabilities", [])
            if not isinstance(vulns, list) or len(vulns) > MAX_FINDINGS:
                raise ValueError("OSV vulnerabilities malformed")
            for vulnerability in vulns:
                if not isinstance(vulnerability, dict):
                    raise ValueError("OSV vulnerability malformed")
                fid = _advisory(vulnerability.get("id"))
                # OSV severity entries can be CVSS vectors, not comparable
                # named levels; do not infer severity by vulnerability ID.
                results.append(_finding("osv", label, fid, identity, "unknown",
                    "External OSV match: advisory identity observed; package and source path hashed; DB freshness and exploitability not independently verified"))
                if len(results) > MAX_FINDINGS:
                    raise ValueError("OSV report exceeds finding cap")
    return results


def _grype(obj: Any, label: str) -> list[dict[str, Any]]:
    if not isinstance(obj, dict) or not isinstance(obj.get("matches"), list):
        raise ValueError("Grype matches array required")
    if len(obj["matches"]) > MAX_FINDINGS:
        raise ValueError("Grype matches exceed finding cap")
    results: list[dict[str, Any]] = []
    for match in obj["matches"]:
        if not isinstance(match, dict):
            raise ValueError("Grype match malformed")
        vuln, artifact = match.get("vulnerability"), match.get("artifact")
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            raise ValueError("Grype vulnerability/artifact malformed")
        fid = _advisory(vuln.get("id"))
        severity = SEVERITY.get(str(vuln.get("severity") or "unknown").lower(), "unknown")
        identity = _hash((artifact.get("type"), artifact.get("name"),
                          artifact.get("version")))
        results.append(_finding("grype", label, fid, identity, severity,
            "External Grype match; package name/path omitted; database age, impact and false positives not independently verified"))
    return results


def _scap(raw: bytes, label: str) -> list[dict[str, Any]]:
    # ElementTree does not fetch remote URLs by default; explicitly reject
    # DTDs/entities and processing instructions to constrain parser surface.
    safe_xml = re.sub(rb"^\s*<\?xml\s[^?]{1,200}\?>", b"", raw, count=1)
    if re.search(rb"(?i)<!DOCTYPE|<!ENTITY|<\?", safe_xml):
        raise ValueError("SCAP document contains disallowed XML directives")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError("Invalid SCAP result XML") from exc
    tests = [node for node in root.iter() if
             node.tag.rsplit("}", 1)[-1] == "TestResult"]
    if not tests or len(tests) > 30:
        raise ValueError("No supported bounded XCCDF TestResult")
    results: list[dict[str, Any]] = []
    saw_rule = False
    for test in tests:
        for rule in test.iter():
            if rule.tag.rsplit("}", 1)[-1] != "rule-result":
                continue
            saw_rule = True
            raw_id = rule.attrib.get("idref")
            if not isinstance(raw_id, str) or len(raw_id) > 512:
                raise ValueError("SCAP rule identifier malformed")
            safe_id = _hash(raw_id)
            states = [
                child.text.strip().lower()
                for child in rule
                if child.tag.rsplit("}", 1)[-1] == "result" and
                isinstance(child.text, str)]
            if len(states) != 1 or states[0] not in {
                "pass", "fail", "error", "unknown", "notchecked",
                "notapplicable", "notselected", "informational", "fixed",
            }:
                raise ValueError("SCAP result state unsupported")
            state = states[0]
            if state in ("pass", "notapplicable", "notselected", "informational", "fixed"):
                continue
            results.append(_finding("scap", label, "RULE_" + safe_id,
                "xccdf", "warning" if state == "fail" else "unknown",
                f"External XCCDF rule result={state}; benchmark/platform applicability and PVE compatibility unverified"))
            if len(results) > MAX_FINDINGS:
                raise ValueError("SCAP rules exceed cap")
    if not saw_rule:
        raise ValueError("SCAP TestResult has no rule-result entries")
    return results


def import_security_scan(kind: str, spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if kind not in ("osv", "grype", "scap") or "=" not in spec:
        raise ValueError("Unsupported external scanner spec")
    name, filename = spec.split("=", 1)
    if not LABEL.fullmatch(name):
        raise ValueError("Invalid external scanner label")
    raw = read_regular_bounded(Path(filename), MAX_BYTES, min_bytes=2)
    if kind == "scap":
        findings = _scap(raw, name)
    else:
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("External security report must be UTF-8 JSON") from exc
        findings = _osv(data, name) if kind == "osv" else _grype(data, name)
    digest = hashlib.sha256(raw).hexdigest()
    evidence = record_direct(store, 
        "external-security", f"{kind}-{name}", ["import-security-report", kind, name],
        "ok", json.dumps({"format": kind, "source_sha256": digest,
                           "input_bytes": len(raw), "findings": len(findings),
                           "trust": "external-unverified"}),
        "", 0, 0.0, 1024)
    for finding in findings:
        finding["evidence_ids"] = [evidence["id"]]
    findings.append({
        "rule_id": "EXTERNAL_SCANNER_SCOPE_UNVERIFIED",
        "severity": "unknown", "title": "External scanner applicability and freshness unverified",
        "detail": f"{kind}: report imported without executing a scan; scanner version, rule applicability and CVE database freshness not attested",
        "target": f"{kind}:{name}", "evidence_ids": [evidence["id"]],
        "source": f"external:{kind}:{name}:unverified",
    })
    return findings, {"kind": kind, "name": name, "source_sha256": digest,
                      "evidence_id": evidence["id"], "imported": len(findings)-1,
                      "trust": "external-unverified", "raw_data_saved": False}
