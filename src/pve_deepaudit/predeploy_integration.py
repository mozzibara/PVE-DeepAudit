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
from .technical_reports import build_technical_bundle, write_technical_bundle, technical_digest
from .safeio import read_regular_bounded
from .guest_evidence_import import NONCE, MAX_BYTES

_MAX_EVIDENCE = 1_000_000
_ID = re.compile(r"[0-9]{4,8}\Z")



def _validate_host_evidence_links(host: dict[str, Any],
                                  manifest_ids: set[str]) -> None:
    """Require every *claimed* host evidence link to resolve in this run.

    verify_run() already checks nested metric links AFTER report persistence.
    P0-6 private guest/host report assembly must fail BEFORE importing guest
    source receipts or writing private technical documents. Only semantic
    evidence_id(s) and collector-defined guest evidence fields are links;
    raw device IDs, VMIDs, volume IDs and arbitrary "id" fields are not.
    """
    count = 0
    single = frozenset({
        "evidence_id", "inventory_source", "config_evidence",
        "snapshot_evidence", "pending_evidence", "runtime_evidence",
    })
    multiple = frozenset({"evidence_ids", "internal_evidence"})

    def visit(value: Any, depth: int = 0) -> None:
        nonlocal count
        count += 1
        if count > 50_000 or depth > 28:
            raise ValueError("Unbounded host evidence reference graph")
        if type(value) is dict:
            if len(value) > 2500:
                raise ValueError("Unbounded host evidence map")
            for field, child in value.items():
                if field in single:
                    if child not in (None, "") and (
                            type(child) is not str or child not in manifest_ids):
                        raise ValueError("Host report refers to absent evidence")
                elif field in multiple:
                    if (type(child) is not list or len(child) > 4000 or
                            any(type(ref) is not str or ref not in manifest_ids
                                for ref in child)):
                        raise ValueError("Host evidence link list is untrusted")
                else:
                    visit(child, depth + 1)
        elif type(value) is list:
            if len(value) > 4000:
                raise ValueError("Unbounded host evidence array")
            for item in value:
                visit(item, depth + 1)

    for root in ("summary", "findings", "metrics", "topology",
                 "network_topology", "coverage", "adapters"):
        visit(host.get(root))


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
    _validate_host_evidence_links(host, seen)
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
    by_ref = {(item["type"], item["ref"]): item
              for item in detailed["external_summary"]["guest_refs"]}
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


def write_native_technical(
    collector: Collector, host_report: dict[str, Any],
    envelopes: list[bytes], trusted_keys: Mapping[tuple[str, str], bytes],
    challenges: Mapping[tuple[str, str], str], *, now: datetime,
) -> dict[str, Any]:
    """Join one live in-process Collector run with authenticated guest inputs.

    This is not a transport, key issuer or permission grant. Absent inputs
    remain unknown. Only an owner-private technical subtree is created.
    The returned coverage row contains counts, not private guest details.
    """
    folder = collector.runner.store.path / "technical"
    if folder.exists() or folder.is_symlink():
        raise ValueError("Native technical directory already exists")
    detailed, receipt = assemble_signed_reports(
        collector, host_report, envelopes, trusted_keys, challenges, now=now)
    rows = receipt["items"]
    observed = sum(row["source_status"] == "verified" and row["status"] == "partial"
                   for row in rows)
    # An empty discovered inventory does not establish zero actual guests.
    # Never promote authenticated inventory to complete in-guest coverage.
    refs = sorted({row["inventory_source"] for row in collector.guests
                   if isinstance(row.get("inventory_source"), str)})
    coverage = {"status": "partial" if observed else "not-collected",
                "attempted": len(rows) if rows else None,
                "successful": observed, "evidence_ids": refs,
                "scope": "authenticated-guest-inputs-only-not-complete-discovery"}
    if any(row["status"] == "unverified" for row in rows) and not observed:
        coverage["status"] = "unavailable"
    folder.mkdir(mode=0o700)
    write_technical_bundle(folder, detailed)
    coverage["source_sha256"] = technical_digest(collector.runner.store.path)
    return coverage


def load_guest_intake(profile: Path) -> tuple[list[bytes], dict, dict]:
    """Consume one operator-provisioned local batch; never contact a guest.

    A fresh owner-private directory and externally issued distinct challenge
    and key per guest are required. The fixed consumed marker is exclusive;
    a failed or interrupted scan consumes the batch. No automatic retry.
    """
    profile = Path(profile)
    if (not profile.is_absolute() or profile.name != "intake.json" or
            any(part.is_symlink() for part in (profile, *profile.parents))):
        raise ValueError("Invalid operator intake path")
    parent = profile.parent
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Intake must be in an owner-only directory")

    def private_read(path: Path, cap: int) -> bytes:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("Invalid private guest intake artifact")
        return read_regular_bounded(path, cap, min_bytes=1, require_private=True)

    data = _decode(private_read(profile, 32768))
    if (set(data) != {"schema", "guests"} or
            data["schema"] != "pve-deepaudit-native-guest-intake-v1" or
            type(data["guests"]) is not list or len(data["guests"]) > 32):
        raise ValueError("Malformed Native guest intake")
    keys, challenges, envelopes = {}, {}, []
    total = 0
    for row in data["guests"]:
        if type(row) is not dict or set(row) != {"type", "vmid", "nonce"}:
            raise ValueError("Malformed guest intake entry")
        ident = _identity(row["type"], row["vmid"])
        nonce = row["nonce"]
        if (ident in keys or type(nonce) is not str or not NONCE.fullmatch(nonce) or
                nonce in challenges.values()):
            raise ValueError("Duplicate guest identity or challenge")
        stem = "-".join(ident)
        key = private_read(parent / (stem + ".key"), 8192)
        if len(key) < 32 or key in keys.values():
            raise ValueError("Distinct private guest verification keys required")
        keys[ident], challenges[ident] = key, nonce
        file = parent / (stem + ".json")
        if file.exists() or file.is_symlink():
            raw = private_read(file, MAX_BYTES)
            total += len(raw)
            if total > 32_000_000:
                raise ValueError("Guest intake exceeds total budget")
            envelopes.append(raw)
    # O_EXCL is the one-use local batch guard; copying/reissuing the directory
    # is an operator trust action, not a cryptographic global replay ledger.
    fd = os.open(parent / "consumed", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    return envelopes, keys, challenges
