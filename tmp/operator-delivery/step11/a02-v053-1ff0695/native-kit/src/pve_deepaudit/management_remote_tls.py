"""Explicit opt-in, CA-validated PVE management TLS handshake from the host.

Unlike loopback fingerprint observation, this validates the hostname and
certificate chain over the operator-supplied network path. It does not prove
internet reachability, firewall correctness or browser trust elsewhere.
"""
from __future__ import annotations
from .direct_evidence import record_direct
import hashlib
import ipaddress
import re
import socket
import ssl
import json
from pathlib import Path
from typing import Any
from .safeio import read_regular_bounded


def _target(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ValueError("Management target must be a hostname or IP with optional :port")
    if value.startswith("["):
        match = re.fullmatch(r"\[([0-9a-fA-F:.]+)\](?::([0-9]{1,5}))?", value)
        if not match:
            raise ValueError("Malformed IPv6 target")
        host, port = match.groups()
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValueError("Invalid IPv6 target") from exc
    else:
        if value.count(":") > 1:
            raise ValueError("IPv6 target must be bracketed")
        host, colon, port = value.partition(":")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host):
            raise ValueError("Malformed DNS/IP target")
        port = port if colon else None
    number = int(port) if port else 8006
    if not 1 <= number <= 65535:
        raise ValueError("Invalid management TLS port")
    return host, number


def probe_management_tls(hostport: str, store: Any, *,
                         ca_file: Path | None = None,
                         localhost_sha256: str | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    host, port = _target(hostport)
    context = ssl.create_default_context()
    if ca_file is not None:
        raw = read_regular_bounded(ca_file, 128_000, min_bytes=50)
        try:
            context.load_verify_locations(cadata=raw.decode("ascii"))
        except (UnicodeDecodeError, ssl.SSLError) as exc:
            raise ValueError("Untrusted management CA") from exc
    # No HTTP GET, no disabled certificate validation, no arbitrary redirect.
    result: dict[str, Any] = {
        "status": "unknown", "hostname_verified": False,
        "chain_verified": False, "local_fingerprint_matched": None,
        "evidence_ids": [], "scope": "operator-specified network from scan host only",
    }
    findings: list[dict[str, Any]] = []
    try:
        with socket.create_connection((host, port), timeout=4) as plain:
            with context.wrap_socket(plain, server_hostname=host) as tls:
                tls.settimeout(4)
                der = tls.getpeercert(binary_form=True)
                if not der:
                    raise ValueError("Management TLS peer certificate missing")
                digest = hashlib.sha256(der).hexdigest()
                version = str(tls.version() or "unknown")[:30]
        matched = (digest == localhost_sha256 if isinstance(localhost_sha256, str)
                   and re.fullmatch(r"[0-9a-f]{64}", localhost_sha256) else None)
        result.update({"status": "observed", "hostname_verified": True,
                       "chain_verified": True, "sha256": digest,
                       "tls_version": version,
                       "local_fingerprint_matched": matched})
    except (OSError, ssl.SSLError, ValueError):
        pass
    # Never store the hostname/IP or exception traceback, even on TLS errors.
    rec = record_direct(store, "management-external-tls", "trusted-management-remote",
                       ["tls-ca-verified", "configured-endpoint"], result["status"],
                       json.dumps(result), "", 0 if result["status"] == "observed" else 1,
                       0.0, 5000)
    result["evidence_ids"] = [rec["id"]]
    if result["status"] != "observed":
        findings.append({
            "rule_id": "MANAGEMENT_REMOTE_TLS_UNVERIFIED", "severity": "unknown",
            "title": "Remote management TLS identity not independently established",
            "detail": "Configured host TLS handshake/CA validation failed; do not infer exposure or certificate correctness",
            "target": "pve/management/tls", "evidence_ids": [rec["id"]],
            "source": "native:opt-in-validated-tls",
        })
    elif result["local_fingerprint_matched"] is False:
        findings.append({
            "rule_id": "MANAGEMENT_TLS_FINGERPRINT_DIFFERENT", "severity": "warning",
            "title": "Remote and loopback management certificates differ",
            "detail": "The configured hostname presents a CA-trusted certificate different from localhost:8006; reverse proxy or alternate server may be in use",
            "target": "pve/management/tls", "evidence_ids": [rec["id"]],
            "source": "native:opt-in-validated-tls",
        })
    return result, findings
