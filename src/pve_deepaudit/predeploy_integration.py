"""P0-5/6 offline join: authoritative host evidence -> signed guest -> report.

This module never connects to SSH, PVE, guests, root broker or Docker, and
never mints signatures, keys, trusted identities, new commands or an install
authorization. Sources are independently operator-provisioned; MAC alone
cannot establish real guest identity or correctness of operating conditions.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import secrets
import ipaddress
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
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
        data = read_regular_bounded(path, _MAX_EVIDENCE, require_private=True,
                                    require_single_link=True)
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
    now: datetime, transport_outcomes: Mapping[tuple[str, str], str] | None = None,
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
        trusted_keys, challenges, store, now=now, transport_outcomes=transport_outcomes)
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
        if identity in payloads:
            detail = detailed["guests"][identity[0] + ":" + identity[1]]
            reference = {"source_status": "verified", "source_sha256": item["source_sha256"],
                         "receipt": "metadata/guest-import.json",
                         "inventory_evidence_id": keys[identity]["inventory_source"]}
            detail["guest_source"] = reference
            for service in detail["services"].values():
                service["guest_source"] = reference
        if transport_outcomes is not None:
            detailed["guests"][identity[0] + ":" + identity[1]]["transport"] = {
                "status": item["transport_status"], "attempted": item["transport_attempted"]}
    return detailed, minimized


def write_native_technical(
    collector: Collector, host_report: dict[str, Any],
    envelopes: list[bytes], trusted_keys: Mapping[tuple[str, str], bytes],
    challenges: Mapping[tuple[str, str], str], *, now: datetime,
    transport_outcomes: Mapping[tuple[str, str], str] | None = None,
    admin_rehearsal=None, admin_commit=None, admin_approval_sha256=None, admin_observation=None,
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
        collector, host_report, envelopes, trusted_keys, challenges, now=now,
        transport_outcomes=transport_outcomes)
    rows = receipt["items"]
    observed = sum(row["source_status"] == "verified" and row["status"] == "partial"
                   for row in rows)
    # An empty discovered inventory does not establish zero actual guests.
    # Never promote authenticated inventory to complete in-guest coverage.
    refs = sorted({row["inventory_source"] for row in collector.guests
                   if isinstance(row.get("inventory_source"), str)})
    attempted = (sum(row["transport_attempted"] for row in rows)
                 if transport_outcomes is not None else len(rows))
    coverage = {"status": "partial" if observed else "not-collected",
                "attempted": attempted if rows else None,
                "successful": observed, "evidence_ids": refs,
                "scope": "authenticated-guest-inputs-only-not-complete-discovery"}
    if not observed and (any(row["status"] == "unverified" for row in rows) or
                         (transport_outcomes is not None and (attempted or any(
                             row["transport_status"] == "policy-blocked" for row in rows)))):
        coverage["status"] = "unavailable"
    if admin_rehearsal is not None:
        from .technical_reports import attach_admin_rehearsal, admin_rehearsal_coverage
        admin_receipt=attach_admin_rehearsal(detailed,admin_rehearsal,
            run_id=collector.runner.store.path.name,commit=admin_commit,approval_sha256=admin_approval_sha256)
        host_report["coverage"]["admin-rehearsal"]=admin_rehearsal_coverage(admin_receipt)
    if admin_observation is not None:
        from .technical_reports import attach_admin_observation,admin_observation_coverage
        admin_receipt=attach_admin_observation(detailed,admin_observation,run_id=collector.runner.store.path.name,
                                               store=collector.runner.store)
        host_report["evidence_manifest"]=collector.runner.store.manifest()
        host_report["coverage"]["admin-observation"]=admin_observation_coverage(admin_receipt)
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


class GuestChallengeLedger:
    """One protected persistent ledger per installation; no keys or raw IDs on disk.

    A trusted local adapter supplies the run ID and guest identity from the
    authenticated channel, never from the envelope. A lost/restored ledger
    requires operator trust recovery, not automatic reset.
    """
    def __init__(self, directory: Path, binding_key: bytes):
        self.directory = Path(directory)
        if (not self.directory.is_absolute() or
                any(part.is_symlink() for part in (self.directory, *self.directory.parents))):
            raise ValueError("Untrusted challenge directory")
        info = self.directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                stat.S_IMODE(info.st_mode) != 0o700 or
                type(binding_key) is not bytes or len(binding_key) != 32):
            raise ValueError("Private challenge ledger and independent binding key required")
        self.key = binding_key
        self.identity = (info.st_dev, info.st_ino)
        self._lock = Lock()

    def _check(self):
        info = self.directory.lstat()
        if ((info.st_dev, info.st_ino) != self.identity or
                info.st_uid != os.geteuid() or not stat.S_ISDIR(info.st_mode) or
                stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("Challenge ledger changed")

    def _binding(self, guest, run_id, nonce, now):
        kind, vmid = _identity(*guest)
        if (type(run_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", run_id) or
                type(nonce) is not str or not re.fullmatch(r"[0-9a-f]{64}", nonce) or
                type(now) is not int or not 0 <= now <= 2**63-301):
            raise ValueError("Invalid challenge binding")
        return ("guest-challenge-v1:" + kind + ":" + vmid + ":" + run_id + ":" + nonce).encode()

    def _exclusive(self, name: str, data: bytes) -> None:
        self._check()
        directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            meta = os.fstat(directory_fd)
            if (meta.st_dev, meta.st_ino) != self.identity:
                raise ValueError("Challenge directory changed")
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory_fd)
            try:
                if os.write(fd, data) != len(data):
                    raise ValueError("Incomplete challenge ledger write")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(directory_fd)
        except FileExistsError:
            raise ValueError("Challenge already issued or consumed") from None
        finally:
            os.close(directory_fd)

    def issue(self, guest, run_id, *, now: int) -> str:
        with self._lock:
            self._check()
            if sum(1 for _ in self.directory.iterdir()) >= 8192:
                raise ValueError("Challenge ledger capacity reached")
            nonce = secrets.token_hex(32)
            binding = self._binding(guest, run_id, nonce, now)
            timestamp = now.to_bytes(8, "big")
            record = timestamp + hmac.new(self.key, binding + timestamp, hashlib.sha256).digest()
            self._exclusive(hashlib.sha256(nonce.encode()).hexdigest() + ".issued", record)
            return nonce

    def consume(self, authenticated_guest, run_id, nonce, *, now: int) -> None:
        with self._lock:
            self._check()
            binding = self._binding(authenticated_guest, run_id, nonce, now)
            stem = hashlib.sha256(nonce.encode()).hexdigest()
            raw = read_regular_bounded(self.directory / (stem + ".issued"), 40,
                                       min_bytes=40, require_private=True, require_single_link=True)
            issued = int.from_bytes(raw[:8], "big")
            if (not issued <= now < issued + 300 or
                    not hmac.compare_digest(raw[8:], hmac.new(
                        self.key, binding + raw[:8], hashlib.sha256).digest())):
                raise ValueError("Challenge expired or identity mismatch")
            self._exclusive(stem + ".used", b"1")


def authenticated_guest_envelope(ledger: GuestChallengeLedger, authenticated_guest,
                                 run_id: str, nonce: str, payload: bytes, key: bytes,
                                 *, now: datetime) -> bytes:
    """Validate a response from an already authenticated trusted transport.

    This is not a network transport. Consume before verification; a bad reply
    or process interruption cannot refund a challenge.
    """
    if now.tzinfo is None:
        raise ValueError("Trusted UTC clock required")
    ledger.consume(authenticated_guest, run_id, nonce, now=int(now.timestamp()))
    envelope = _decode(payload)
    if envelope.get("guest") != {"type": authenticated_guest[0], "vmid": authenticated_guest[1]}:
        raise ValueError("Authenticated guest mismatch")
    _verify(envelope, key, nonce, now)
    return payload


class GuestTLSRejected(ValueError):
    """Fixed authenticated transport failure, never a raw remote diagnostic."""


def _tls_peer(conn, expected_pin: str) -> None:
    if (not isinstance(conn, ssl.SSLSocket) or
            conn.context.verify_mode != ssl.CERT_REQUIRED or
            type(expected_pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_pin)):
        raise GuestTLSRejected("Authenticated TLS channel required")
    certificate = conn.getpeercert(binary_form=True)
    if not certificate or not hmac.compare_digest(hashlib.sha256(certificate).hexdigest(), expected_pin):
        raise GuestTLSRejected("Guest transport peer mismatch")


def _tls_read(conn, size: int, deadline: float) -> bytes:
    if not 0 < size <= MAX_BYTES:
        raise ValueError("Invalid guest frame size")
    buffer = bytearray()
    while len(buffer) < size:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("Guest transport deadline")
        conn.settimeout(left)
        part = conn.recv(min(size - len(buffer), 65536))
        if not part:
            raise ValueError("Incomplete guest transport frame")
        buffer.extend(part)
    return bytes(buffer)


def tls_guest_reply(conn, host_pin: str, guest, key: bytes, collect) -> None:
    """Guest-side one-shot mTLS reply; fixed inventory callback, no remote argv.

    The caller is an independently provisioned, nonroot guest service. No
    listener, installation, key minting, or raw logging occurs here.
    """
    from .guest_evidence_import import seal_guest_inventory
    _tls_peer(conn, host_pin)
    deadline = time.monotonic() + 60
    nonce = _tls_read(conn, 64, deadline).decode("ascii")
    if not re.fullmatch(r"[0-9a-f]{64}", nonce):
        raise ValueError("Invalid guest challenge")
    kind, vmid = _identity(*guest)
    data = seal_guest_inventory(collect(), kind=kind, vmid=vmid, nonce=nonce, key=key)
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("Guest collection deadline")
    conn.settimeout(left)
    conn.sendall(len(data).to_bytes(4, "big") + data)


def request_guest_tls(conn, guest_pin: str, ledger: GuestChallengeLedger,
                      guest, run_id: str, key: bytes, *, deadline=None) -> tuple[str, bytes]:
    """Host-side one-shot request over an operator-authenticated TLS channel.

    Return the verified signed envelope in memory only. The calling transport
    adapter must pin the endpoint to the discovered guest before connecting.
    """
    _tls_peer(conn, guest_pin)
    nonce = ledger.issue(guest, run_id, now=int(time.time()))
    deadline = min(time.monotonic() + 60, deadline if deadline is not None else float('inf'))
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Guest transport budget exhausted")
        conn.settimeout(remaining)
        conn.sendall(nonce.encode("ascii"))
        size = int.from_bytes(_tls_read(conn, 4, deadline), "big")
        payload = _tls_read(conn, size, deadline)
    except (OSError, ValueError, TimeoutError):
        # A failed transmission is not retry authorization.
        ledger.consume(guest, run_id, nonce, now=int(time.time()))
        raise
    now = datetime.now(timezone.utc)
    return nonce, authenticated_guest_envelope(ledger, guest, run_id, nonce, payload, key, now=now)


HOST_TLS_ROOT = Path("/etc/pve-deepaudit/guest-transport")
CHALLENGE_ROOT = Path("/var/lib/pve-deepaudit/challenges")
GUEST_TLS_ROOT = Path("/var/lib/pve-deepaudit-guest/transport")
GUEST_COLLECTION_POLICY = Path("/etc/pve-deepaudit-guest/collection.json")
GUEST_BATCH_SECONDS = 120
GUEST_BATCH_BYTES = 32_000_000
GUEST_BATCH_WORKERS = 4
TLS_PORT = 9443
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(x) for x in
                         ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _protected_transport_dir(path: Path, uid: int) -> None:
    # Root controls all ancestors. The final directory belongs to its
    # separately provisioned service account and cannot be group writable.
    if not path.is_absolute():
        raise ValueError("Absolute private transport directory required")
    for part in path.parents:
        meta = part.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or
                stat.S_IMODE(meta.st_mode) & 0o022):
            raise ValueError("Transport ancestor is not root protected")
    meta = path.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != uid or
            stat.S_IMODE(meta.st_mode) != 0o700):
        raise ValueError("Owner-private transport directory required")


def _private_transport_file(path: Path, uid: int, cap=131072) -> bytes:
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or
            meta.st_uid != uid or stat.S_IMODE(meta.st_mode) != 0o600):
        raise ValueError("Private transport input required")
    return read_regular_bounded(path, cap, min_bytes=1, require_private=True,
                                require_single_link=True)


def _private_endpoint(value: str) -> str:
    if type(value) is not str:
        raise ValueError("Fixed private IPv4 endpoint required")
    ip = ipaddress.IPv4Address(value)
    if str(ip) != value or not any(ip in net for net in PRIVATE_NETWORKS):
        raise ValueError("Fixed private IPv4 endpoint required")
    return value


def _host_tls_policy():
    if os.geteuid() != 0:
        raise ValueError("Native host TLS requires approved local root execution")
    from .policy_generation import resolve_roots
    root,_ = resolve_roots(HOST_TLS_ROOT,None)
    if root is None:
        raise ValueError("No approved guest transport policy")
    _protected_transport_dir(root, 0)
    _protected_transport_dir(CHALLENGE_ROOT, 0)
    profile = _decode(_private_transport_file(root / "host.json", 0, 32768))
    if (set(profile) != {"schema", "guests"} or
            profile["schema"] != "pve-deepaudit-host-tls-v1" or
            type(profile["guests"]) is not list or len(profile["guests"]) > 32):
        raise ValueError("Invalid host guest transport policy")
    binding = _private_transport_file(root / "ledger.key", 0, 32)
    ledger = GuestChallengeLedger(CHALLENGE_ROOT, binding)
    endpoints, addresses, pins, keys = {}, set(), set(), set()
    for row in profile["guests"]:
        if type(row) is not dict or set(row) != {"type", "vmid", "address", "certificate_sha256"}:
            raise ValueError("Invalid guest transport identity")
        ident = _identity(row["type"], row["vmid"])
        address, pin = _private_endpoint(row["address"]), row["certificate_sha256"]
        if (type(pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", pin) or
                ident in endpoints or address in addresses or pin in pins):
            raise ValueError("Duplicate or invalid guest transport binding")
        key = _private_transport_file(root / ("-".join(ident) + ".key"), 0, 32)
        if len(key) != 32 or key == binding or key in keys:
            raise ValueError("Independent per-guest key required")
        endpoints[ident] = {"address": address, "pin": pin, "key": key}
        addresses.add(address)
        pins.add(pin)
        keys.add(key)
    for name in ("guest-ca.crt", "client.crt", "client.key"):
        _private_transport_file(root / name, 0)
    context = ssl.create_default_context(cafile=str(root / "guest-ca.crt"))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(root / "client.crt", root / "client.key")
    return endpoints, ledger, context


def _request_endpoint(endpoint, ledger, context, ident, run_id, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Guest transport budget exhausted")
    address = endpoint["address"]
    with socket.create_connection((address, TLS_PORT), timeout=min(10, remaining)) as raw:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Guest transport budget exhausted")
        raw.settimeout(min(10, remaining))
        with context.wrap_socket(raw, server_hostname=address) as channel:
            return request_guest_tls(channel, endpoint["pin"], ledger, ident,
                                     run_id, endpoint["key"], deadline=deadline)


def collect_guest_tls_batch(collector: Collector, host_report: dict[str, Any],
                            *, outcomes: dict | None = None):
    """Bounded one-attempt waves; keep the original three-item batch API.

    Only same-run discovered, running, registered identities can be contacted.
    All discovered targets receive fixed outcome codes, never exception text.
    The caller joins these process-local codes into the existing HMAC receipt.
    """
    store = _validate_host_snapshot(collector, host_report)
    outcomes = {} if outcomes is None else outcomes
    if type(outcomes) is not dict or outcomes:
        raise ValueError("Empty transport outcome map required")
    manifest = {row["id"]: row for row in store.manifest()}
    run_name = store.path.name
    run_id = run_name[7:] if re.fullmatch(r"native-[0-9a-f]{32}", run_name) else secrets.token_hex(16)
    deadline = time.monotonic() + GUEST_BATCH_SECONDS
    payloads, keys, challenges = [], {}, {}
    candidates = []
    for guest in collector.guests:
        ident = _identity(guest.get("type"), guest.get("vmid"))
        if ident in outcomes:
            raise ValueError("Duplicate host guest identity")
        source = manifest.get(guest.get("inventory_source"), {})
        if guest.get("status") != "running":
            outcomes[ident] = "not-running"
        elif (source.get("status") != "ok" or source.get("category") != "host" or
              source.get("name") not in ("resources", "qm-list" if ident[0] == "qemu" else "pct-list")):
            outcomes[ident] = "host-inventory-unverified"
        else:
            outcomes[ident] = "policy-blocked"
            candidates.append(ident)
    if not candidates:
        return payloads, keys, challenges
    try:
        endpoints, ledger, context = _host_tls_policy()
    except (OSError, ValueError, TypeError, RecursionError):
        return payloads, keys, challenges
    eligible = []
    for ident in candidates:
        if ident not in endpoints:
            outcomes[ident] = "not-enrolled"
        else:
            outcomes[ident] = "budget-exhausted"
            eligible.append(ident)
    total = 0
    index = 0
    # Allocate a fair share of remaining wall time to each wave. Reserve at
    # most four max-size in-flight responses, reducing concurrency as retained
    # bytes approach the existing batch cap; never retry an attempted target.
    with ThreadPoolExecutor(max_workers=GUEST_BATCH_WORKERS) as pool:
        while index < len(eligible):
            now = time.monotonic()
            remaining = deadline - now
            capacity = GUEST_BATCH_BYTES - total
            if remaining <= 0 or capacity <= 0:
                break
            workers = min(GUEST_BATCH_WORKERS, len(eligible) - index,
                          max(1, capacity // MAX_BYTES))
            waves = (len(eligible) - index + workers - 1) // workers
            wave_deadline = min(deadline, now + remaining / waves)
            wave = eligible[index:index + workers]
            index += len(wave)
            jobs = [(ident, pool.submit(_request_endpoint, endpoints[ident], ledger,
                                        context, ident, run_id, wave_deadline))
                    for ident in wave]
            for ident, job in jobs:
                try:
                    nonce, payload = job.result()
                    if type(payload) is not bytes or not 0 < len(payload) <= MAX_BYTES:
                        outcomes[ident] = "envelope-rejected"
                    elif total + len(payload) > GUEST_BATCH_BYTES:
                        outcomes[ident] = "response-budget-exceeded"
                    else:
                        total += len(payload)
                        payloads.append(payload)
                        keys[ident], challenges[ident] = endpoints[ident]["key"], nonce
                        outcomes[ident] = "verified-partial"
                except (GuestTLSRejected, ssl.SSLError):
                    outcomes[ident] = "tls-rejected"
                except TimeoutError:
                    outcomes[ident] = "collection-timeout"
                except OSError:
                    outcomes[ident] = "connect-unavailable"
                except (ValueError, TypeError, RecursionError, OverflowError):
                    outcomes[ident] = "envelope-rejected"
            del jobs
    return payloads, keys, challenges


def _parse_guest_collection_policy(profile):
    from .guest_readonly_collector import _approved_root
    if (type(profile) is not dict or set(profile) != {"schema", "python_roots", "docker_inventory"} or
            profile["schema"] != "pve-deepaudit-guest-collection-policy-v1" or
            type(profile["python_roots"]) is not list or len(profile["python_roots"]) > 8 or
            type(profile["docker_inventory"]) is not bool):
        raise ValueError("Invalid fixed guest collection policy")
    roots = []
    for raw in profile["python_roots"]:
        if (type(raw) is not str or not 0 < len(raw) <= 1024 or
                any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)):
            raise ValueError("Invalid guest Python root")
        path = Path(raw)
        if (not path.is_absolute() or str(path) != raw or ".." in path.parts or
                not _approved_root(path) or any(path == other or
                    path.is_relative_to(other) or other.is_relative_to(path) for other in roots)):
            raise ValueError("Unapproved or overlapping guest Python root")
        roots.append(path)
    return roots, profile["docker_inventory"]


def _guest_collection_policy():
    """Root-controlled, readable fixed guest scope; absence retains v1 behavior."""
    path = GUEST_COLLECTION_POLICY
    for parent in reversed(path.parents):
        try:
            meta = parent.lstat()
        except FileNotFoundError:
            return [], False
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or
                stat.S_IMODE(meta.st_mode) & 0o022):
            raise ValueError("Guest policy ancestor is not root protected")
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return [], False
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_nlink != 1 or
            stat.S_IMODE(meta.st_mode) not in (0o444, 0o644)):
        raise ValueError("Guest collection policy is not root owned")
    return _parse_guest_collection_policy(_decode(read_regular_bounded(
        path, 16384, min_bytes=1, require_single_link=True)))


def guest_tls_stdio() -> None:
    """One inherited TCP connection from an operator-provisioned guest socket.

    No listener creation, arbitrary command, root guest execution, or output
    file. systemd must enforce a hard deadline on this nonroot service.
    """
    uid = os.geteuid()
    if uid == 0 or "SSH_ORIGINAL_COMMAND" in os.environ:
        raise ValueError("Nonroot guest service required")
    _protected_transport_dir(GUEST_TLS_ROOT, uid)
    profile = _decode(_private_transport_file(GUEST_TLS_ROOT / "guest.json", uid, 4096))
    if set(profile) != {"schema", "type", "vmid", "host_certificate_sha256"} or profile["schema"] != "pve-deepaudit-guest-tls-v1":
        raise ValueError("Invalid guest service profile")
    ident = _identity(profile["type"], profile["vmid"])
    key = _private_transport_file(GUEST_TLS_ROOT / "guest.key", uid, 32)
    if len(key) != 32:
        raise ValueError("Invalid guest key")
    for name in ("host-ca.crt", "server.crt", "server.key"):
        _private_transport_file(GUEST_TLS_ROOT / name, uid)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(GUEST_TLS_ROOT / "host-ca.crt"))
    context.load_cert_chain(GUEST_TLS_ROOT / "server.crt", GUEST_TLS_ROOT / "server.key")
    roots, docker = _guest_collection_policy()
    from .guest_readonly_collector import collect_guest
    with socket.socket(fileno=os.dup(0)) as raw:
        if raw.family != socket.AF_INET or raw.type != socket.SOCK_STREAM:
            raise ValueError("Connected IPv4 guest socket required")
        _private_endpoint(raw.getpeername()[0])
        raw.settimeout(10)
        with context.wrap_socket(raw, server_side=True) as channel:
            tls_guest_reply(channel, profile["host_certificate_sha256"], ident, key,
                            lambda: collect_guest(roots, docker=docker))
