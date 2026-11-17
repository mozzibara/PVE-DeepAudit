"""P0-5/6 offline join: authoritative host evidence -> signed guest -> report.

This module never connects to SSH, PVE, guests, root broker or Docker, and
never mints signatures, keys, trusted identities, new commands or an install
authorization. Sources are independently operator-provisioned; MAC alone
cannot establish real guest identity or correctness of operating conditions.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping

from .collect import Collector
from .command import SafeRunner
from .direct_evidence import _digest, _key
from .evidence import EvidenceStore
from .guest_evidence_import import (
    COVERAGE_SCHEMA, _decode, _identity, _verify, correlate_guest_evidence,
)
from .technical_reports import build_technical_bundle

_MAX_EVIDENCE = 1_000_000
_ID = re.compile(r"[0-9]{4,8}\Z")


def _validate_host_snapshot(collector: Collector, host: dict[str, Any]) -> EvidenceStore:
    """Fail before guest import if the local in-process host source is changed."""
    if (type(collector) is not Collector or
            type(collector.runner) is not SafeRunner or
            type(collector.runner.store) is not EvidenceStore or
            type(host) is not dict or
            type(host.get("summary")) is not dict or
            type(host["summary"].get("guests")) is not list or
            host["summary"]["guests"] != collector.guests or
            len(collector.guests) > 4096):
        raise ValueError("Host and collector evidence must be the same bounded run")
    store = collector.runner.store
    manifest = store.manifest()
    if (host.get("evidence_manifest") != manifest or
            not manifest or len(manifest) > 100_000):
        raise ValueError("Untrusted host manifest")
    if (store.path.is_symlink() or not store.path.is_dir() or
            store.path.stat().st_uid != os.geteuid() or
            stat.S_IMODE(store.path.stat().st_mode) != 0o700):
        raise ValueError("Untrusted private evidence directory")
    base = store.path / "evidence"
    if base.is_symlink() or not base.is_dir():
        raise ValueError("Untrusted evidence subdirectory")
    seen = set()
    for row in manifest:
        if (type(row) is not dict or type(row.get("id")) is not str or
                _ID.fullmatch(row["id"]) is None or row["id"] in seen or
                type(row.get("sha256")) is not str or
                re.fullmatch(r"[a-f0-9]{64}", row["sha256"]) is None or
                row.get("path") != "evidence/" + row["id"] + ".json"):
            raise ValueError("Untrusted evidence manifest entry")
        seen.add(row["id"])
        path = base / (row["id"] + ".json")
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_EVIDENCE:
            raise ValueError("Unsafe source evidence path")
        data = path.read_bytes()
        if len(data) > _MAX_EVIDENCE or not hmac.compare_digest(
                hashlib.sha256(data).hexdigest(), row["sha256"]):
            raise ValueError("Host evidence checksum does not match the current run")
        try:
            body = json.loads(data)
        except (ValueError, UnicodeError, RecursionError):
            raise ValueError("Malformed source evidence") from None
        if (type(body) is not dict or
                any(body.get(name) != row.get(name)
                    for name in ("id", "category", "name", "status", "returncode"))):
            raise ValueError("Source evidence disagrees with its manifest")
    return store


def assemble_signed_reports(
    collector: Collector, host_report: dict[str, Any],
    envelopes: list[bytes],
    trusted_keys: Mapping[tuple[str, str], bytes],
    challenges: Mapping[tuple[str, str], str], *,
    now: datetime,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Assemble private P0-4 documents only from P0-1 verified envelope rows.

    P0-1's exact host-source, guest MAC, freshness, nonce, version and typed
    payload checks remain authoritative. Rejected/duplicate/missing envelopes
    produce UNKNOWN guest sections rather than fabricated empty inventories.

    Return (private in-process technical bundle, already-minimized coverage).
    The first output MUST NOT be exported to GitHub/cloud/AI. Callers persist
    it only via write_technical_bundle() and verify a portable report separately.
    """
    if (not isinstance(now, datetime) or now.tzinfo is None or
            type(envelopes) is not list or len(envelopes) > 4096 or
            not isinstance(trusted_keys, Mapping) or
            not isinstance(challenges, Mapping)):
        raise ValueError("Invalid out-of-band guest import context")
    store = _validate_host_snapshot(collector, host_report)
    # One private identity key per audit run. Never let the caller inject a
    # second pseudonymization secret that would break evidence/report joins.
    secret = collector.runner._volume_join_key
    if (type(secret) is not bytes or len(secret) != 32 or
            not hmac.compare_digest(secret, _key(store))):
        raise ValueError("The private report and evidence HMAC keys disagree")

    keys = {}
    for row in collector.guests:
        if type(row) is not dict:
            raise ValueError("Malformed PVE guest inventory")
        ident = _identity(row.get("type"), row.get("vmid"))
        if ident in keys:
            raise ValueError("Duplicate host guest identity")
        keys[ident] = row
    minimized = correlate_guest_evidence(
        {"guests": collector.guests}, envelopes,
        trusted_keys, challenges, store, now=now)
    if (type(minimized) is not dict or minimized.get("schema") != COVERAGE_SCHEMA or
            type(minimized.get("items")) is not list or
            len(minimized["items"]) != len(keys)):
        raise ValueError("Untrustworthy guest import coverage")
    statuses = {}
    for identity, row in zip(sorted(keys), minimized["items"]):
        kind, vmid = identity
        expected = "id-hmac:" + _digest(secret, "vmid", vmid)
        if (type(row) is not dict or row.get("type") != kind or
                row.get("vmid") != expected or
                row.get("status") not in {
                    "partial", "not-collected", "not-evaluated", "unverified"} or
                row.get("source_status") not in {"verified", "unverified"}):
            raise ValueError("Guest-source identity projection mismatch")
        statuses[identity] = row

    payloads: dict[tuple[str, str], dict[str, Any]] = {}
    for encoded in envelopes:
        try:
            item = _decode(encoded)
            identity_info = item.get("guest")
            if (type(identity_info) is not dict or
                    set(identity_info) != {"type", "vmid"}):
                continue
            identity = _identity(identity_info["type"], identity_info["vmid"])
            row = statuses.get(identity)
            if (row is None or row["status"] != "partial" or
                    row["source_status"] != "verified"):
                continue
            _, _, digest = _verify(
                item, trusted_keys[identity], challenges[identity], now)
            if (digest != row.get("source_sha256") or identity in payloads):
                raise ValueError("Guest evidence digest mismatch or duplicate")
            payloads[identity] = item["payload"]
        except (KeyError, ValueError, TypeError, RecursionError, OverflowError):
            # An envelope failure is already classified in the central P0-1
            # receipt; never promote it to a local verified payload.
            continue

    detailed = build_technical_bundle(host_report, payloads, secret=secret, now=now)
    by_ref = {(item["type"], item["ref"]): item\n              for item in detailed["external_summary"]["guest_refs"]}
    if len(by_ref) != len(keys):
        raise ValueError("Guest graph ref duplicated during report projection")
    for identity, item in statuses.items():
        expected = item["vmid"]
        if (identity[0], expected) not in by_ref:
            raise ValueError("Private and minimized guest references diverged")
        if (by_ref[(identity[0], expected)]["details"] == "observed-partial") != (
                identity in payloads):
            raise ValueError("Guest coverage and document completeness disagree")
    return detailed, minimized
