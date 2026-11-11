"""Untrusted external JSON adapter. Imports findings, never executes third-party code."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

MAX_ADAPTER = 1_000_000
SEVERITIES = {"critical", "warning", "info", "unknown"}


def import_findings(spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if "=" not in spec:
        raise ValueError("Adapter must be NAME=/absolute/path.json")
    name, path = spec.split("=", 1)
    if not name.replace("-", "").replace("_", "").isalnum() or not name:
        raise ValueError("Invalid adapter name")
    source = Path(path)
    if not source.is_absolute() or source.is_symlink() or not source.is_file():
        raise ValueError("Adapter input must be a regular, absolute JSON file (not symlink)")
    if source.stat().st_size > MAX_ADAPTER:
        raise ValueError("Adapter file exceeds 1MB limit")
    raw = source.read_bytes()
    value = json.loads(raw)
    if not isinstance(value, dict) or not isinstance(value.get("findings"), list):
        raise ValueError("Adapter JSON must contain a findings array")
    items = value["findings"]
    if len(items) > 1000:
        raise ValueError("Too many adapter findings")
    # Capture provenance without storing arbitrary third-party raw output by default.
    original_hash = hashlib.sha256(raw).hexdigest()
    rec = store.record("adapter", name, ["import-json", name], "ok",
                       f"source_sha256={original_hash}; size={len(raw)}",
                       "", 0, 0.0, 1000)
    results = []
    for item in items:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "unknown")).lower()
        if severity not in SEVERITIES:
            severity = "unknown"
        results.append({
            "severity": severity,
            "title": str(item.get("title", "External finding"))[:160],
            "detail": str(item.get("detail", ""))[:1000],
            "evidence_ids": [rec["id"]],
            "source": f"external:{name}:unverified",
        })
    return results, {"name": name, "source_sha256": original_hash,
                     "evidence_id": rec["id"], "imported": len(results),
                     "trust": "unverified-third-party"}


def import_lynis_report(spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse an existing Lynis lynis-report.dat, without invoking Lynis.

    Supported repeated entries: warning[]=ID|text|details|solution|
    and suggestion[]=ID|text|details|solution|.
    """
    import re
    from .evidence import redact
    if "=" not in spec:
        raise ValueError("Lynis adapter expects NAME=/absolute/lynis-report.dat")
    name, src = spec.split("=", 1)
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError("Invalid Lynis adapter name")
    path = Path(src)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("Lynis report must be a regular absolute file")
    size = path.stat().st_size
    if size > MAX_ADAPTER:
        raise ValueError("Lynis report exceeds 1MB limit")
    content = path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    entries = content.decode("utf-8", "replace").splitlines()
    if len(entries) > 30_000:
        raise ValueError("Lynis report has too many lines")
    findings = []
    index = None
    version = "unknown"
    finished = False
    malformed = 0
    total_entries = 0
    for line in entries:
        if line.strip() == "finish=true":
            finished = True
        elif line.startswith("hardening_index="):
            value = line.split("=", 1)[1]
            if value.isdigit() and 0 <= int(value) <= 100:
                index = int(value)
        elif line.startswith("lynis_version="):
            version = redact(line.split("=", 1)[1])[:60]
        elif line.startswith(("warning[]=", "suggestion[]=")):
            total_entries += 1
            kind, value = line.split("=", 1)
            bits = value.split("|", 4)
            # Upstream emits named general checks (LYNIS, NONE) as well as
            # conventional subsystem identifiers (SSH-7408, AUTH-9230).
            supported_id = (r"(?:[A-Z]{2,12}-[0-9]{2,8}|LYNIS|NONE)")
            if (len(bits) < 2 or not re.fullmatch(supported_id, bits[0]) or
                    not bits[1].strip()):
                malformed += 1
                continue
            fid, title = bits[0], redact(bits[1].strip())[:160]
            detail = redact(bits[2].strip())[:400] if len(bits) > 2 else ""
            findings.append({
                "rule_id": f"LYNIS_{kind.split('[')[0].upper()}_{fid}",
                "severity": "warning" if kind.startswith("warning") else "info",
                "title": f"Lynis {fid}: {title}",
                "detail": detail or "See original Lynis audit log for supporting test execution",
                "target": f"lynis:{name}",
                "evidence_ids": [],
                "source": f"external:lynis:{name}:unverified",
            })
            if len(findings) >= 1000:
                raise ValueError("Lynis findings exceed 999; refusing incomplete import")
    if index is None and version == "unknown" and not findings and not finished:
        raise ValueError("No supported Lynis metadata or findings detected")
    if malformed:
        findings.append({
            "rule_id": "LYNIS_PARTIAL_PARSE", "severity": "unknown",
            "title": "Lynis report contains unrecognized warning/suggestion rows",
            "detail": f"{malformed}/{total_entries} advisory rows were not recognized; imported findings cannot be considered complete",
            "target": f"lynis:{name}", "evidence_ids": [],
            "source": f"external:lynis:{name}:unverified",
        })
    if not finished:
        findings.append({
            "rule_id": "LYNIS_REPORT_INCOMPLETE", "severity": "unknown",
            "title": "Lynis report has no completion marker",
            "detail": "finish=true absent; report may be truncated or an older/unsupported format",
            "target": f"lynis:{name}", "evidence_ids": [],
            "source": f"external:lynis:{name}:unverified",
        })
    if len(findings) >= 1000:
        raise ValueError("Lynis findings exceed 999; refusing incomplete import")
    evidence = store.record("adapter", f"lynis-{name}",
        ["import-lynis-report", name], "ok",
        f"source_sha256={digest}; size={size}; version={version}; hardening_index={index}; complete={finished}; malformed_rows={malformed}",
        "", 0, 0.0, 1024)
    for item in findings:
        item["evidence_ids"] = [evidence["id"]]
    return findings, {
        "name": name, "kind": "lynis", "version": version,
        "hardening_index": index, "complete": finished,
        "unrecognized_advisories": malformed, "source_sha256": digest,
        "evidence_id": evidence["id"], "imported": len(findings),
        "trust": "unverified-third-party",
    }


def import_trivy_report(spec: str, store: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Data-only import of Trivy JSON vulnerabilities/misconfigurations.

    Never import Trivy's Secrets results; the scanner never runs Trivy.
    """
    import re
    from .evidence import redact
    if "=" not in spec:
        raise ValueError("Trivy adapter expects NAME=/absolute/trivy.json")
    name, src = spec.split("=", 1)
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError("Invalid Trivy adapter name")
    path = Path(src)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("Trivy report must be a regular absolute file")
    if path.stat().st_size > MAX_ADAPTER:
        raise ValueError("Trivy report exceeds 1MB limit")
    raw = path.read_bytes()
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not isinstance(payload.get("Results"), list):
        raise ValueError("Missing Trivy Results array")
    findings: list[dict[str, Any]] = []
    severity_map = {"CRITICAL": "critical", "HIGH": "warning", "MEDIUM": "info",
                    "LOW": "info", "UNKNOWN": "unknown"}
    if len(payload["Results"]) > 1000:
        raise ValueError("Trivy contains too many targets; refusing partial import")
    for result in payload["Results"]:
        if not isinstance(result, dict):
            continue
        target = redact(str(result.get("Target", name)))[:150]
        for bucket, kind in (("Vulnerabilities", "CVE"), ("Misconfigurations", "MISCONFIG")):
            items = result.get(bucket) or []
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                fid = str(item.get("VulnerabilityID", "") if kind == "CVE"
                          else item.get("ID", ""))[:80]
                if not fid:
                    continue
                level = severity_map.get(str(item.get("Severity", "UNKNOWN")).upper(), "unknown")
                title = redact(str(item.get("Title") or fid))[:160]
                if kind == "CVE":
                    package = redact(str(item.get("PkgName", "unknown")))[:100]
                    version = redact(str(item.get("InstalledVersion", "unknown")))[:80]
                    detail = f"{package} {version}: {fid}"
                else:
                    detail = redact(str(item.get("Message", "Config issue")))[:400]
                findings.append({
                    "rule_id": f"TRIVY_{kind}_{fid}", "severity": level,
                    "title": title, "detail": detail, "target": f"trivy:{target}",
                    "evidence_ids": [], "source": f"external:trivy:{name}:unverified",
                })
                if len(findings) >= 1000:
                    raise ValueError("Trivy findings exceed 999; refusing incomplete import")
            if len(findings) >= 1000:
                raise ValueError("Trivy findings exceed 999; refusing incomplete import")
        if len(findings) >= 1000:
            raise ValueError("Trivy findings exceed 999; refusing incomplete import")
    digest = hashlib.sha256(raw).hexdigest()
    evidence = store.record("adapter", f"trivy-{name}", ["import-trivy", name],
                            "ok", f"source_sha256={digest}; bytes={len(raw)}",
                            "", 0, 0.0, 1000)
    for finding in findings:
        finding["evidence_ids"] = [evidence["id"]]
    return findings, {
        "name": name, "kind": "trivy", "source_sha256": digest,
        "evidence_id": evidence["id"], "imported": len(findings),
        "trust": "unverified-third-party",
        "excluded_from_import": "Secrets results",
    }
