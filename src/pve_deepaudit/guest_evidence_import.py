"""P0-1: offline, externally authenticated import of guest-LOCAL inventories.

Never run guest commands or install anything. The operator-approved transport
supplies distinct guest keys and fresh one-use nonce challenges out-of-band.
Keys/raw guest payloads are process-local; only structural, per-run HMAC
projected coverage is written through EvidenceStore.json().
A verified MAC is NOT proof of live guest identity without that external trust.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from typing import Any, Mapping

from . import __version__
from .direct_evidence import _no_duplicate_keys
from .evidence import EvidenceStore
from .safeio import read_regular_bounded
from .guest_readonly_collector import SCHEMA as GUEST_SCHEMA, NAME, VERSION, UNIT, IMAGE
from .guest_readonly_collector import MAX_PACKAGES, MAX_DIST, MAX_VENVS

ENVELOPE_SCHEMA = "pve-deepaudit-guest-import-envelope-v1"
COVERAGE_SCHEMA = "pve-deepaudit-guest-import-coverage-v1"
MAX_BYTES = 8_000_000
GUEST_ID = re.compile(r"[1-9][0-9]{1,9}\Z")
NONCE = re.compile(r"[a-f0-9]{32,64}\Z")
TRANSPORT_ATTEMPTED = frozenset({"verified-partial", "connect-unavailable", "tls-rejected",
                                 "collection-timeout", "envelope-rejected", "response-budget-exceeded"})
TRANSPORT_STATUSES = TRANSPORT_ATTEMPTED | frozenset({"not-running", "not-enrolled",
    "host-inventory-unverified", "budget-exhausted", "policy-blocked"})
SOURCES = ("guest-os", "guest-python", "guest-systemd", "guest-docker",
           "guest-docker-images", "guest-docker-containers",
           "guest-docker-volumes", "guest-docker-networks")


def _identity(kind: Any, vmid: Any) -> tuple[str, str]:
    if kind not in ("qemu", "lxc") or type(vmid) is not str or not GUEST_ID.fullmatch(vmid):
        raise ValueError("Untrusted guest selector")
    return kind, vmid


def _key(key: Any) -> bytes:
    if type(key) is not bytes or len(key) < 32:
        raise ValueError("Missing independently provisioned guest verification key")
    return key


def _canonical(value: Any) -> bytes:
    try:
        data = json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise ValueError("Invalid guest envelope structure") from None
    if len(data) > MAX_BYTES:
        raise ValueError("Guest evidence exceeds source cap")
    return data


def _decode(raw: Any) -> dict[str, Any]:
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError("Invalid bounded envelope input")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Malformed guest envelope") from None
    if type(value) is not dict:
        raise ValueError("Guest envelope must be an object")
    return value


def _mac(key: bytes, body: dict[str, Any]) -> str:
    return hmac.new(key, b"pve-deepaudit-guest-import-v1\0" + _canonical(body),
                    hashlib.sha256).hexdigest()


def seal_guest_inventory(payload: dict[str, Any], *, kind: str, vmid: str,
                         nonce: str, key: bytes) -> bytes:
    """Pure offline envelope builder; not an attestor or an execution command.

    Callers must bind the key and challenge to a verified transport identity.
    This function alone cannot establish where the guest payload originated.
    """
    _identity(kind, vmid)
    _key(key)
    if type(nonce) is not str or not NONCE.fullmatch(nonce):
        raise ValueError("Challenge must be an externally issued nonce")
    body = {"schema": ENVELOPE_SCHEMA, "collector_version": __version__,
            "collector_schema": GUEST_SCHEMA,
            "guest": {"type": kind, "vmid": vmid}, "nonce": nonce,
            "payload": payload}
    signature = _mac(key, body)
    return _canonical({**body, "mac": signature})


def _source_status(value: dict[str, Any]) -> str:
    raw = value.get("status")
    if type(raw) is not str or len(raw) > 80:
        raise ValueError("Missing bounded source status")
    if raw == "observed":
        return "observed"
    if raw == "partial" or raw.startswith("partial:"):
        return "partial"
    if raw in ("not-enabled", "unavailable", "denied", "timeout",
               "not-assessed", "unsupported"):
        return "not-collected"
    return "unknown"


def _only(data: dict[str, Any], keys: set[str]) -> None:
    if type(data) is not dict or not set(data).issubset(keys):
        raise ValueError("Unexpected guest data key")


def _packages(rows: Any, limit: int, seen: dict[tuple[str, str, str], set[tuple[str, str]] | None]) -> int:
    if type(rows) is not list or len(rows) > limit:
        raise ValueError("Invalid guest package rows")
    for row in rows:
        _only(row, {"ecosystem", "environment", "name", "version",
                    "architecture", "dependencies", "direct_install"})
        if any(type(row.get(k)) is not str for k in
               ("ecosystem", "environment", "name", "version")):
            raise ValueError("Invalid package identity")
        if not NAME.fullmatch(row["ecosystem"]) or not NAME.fullmatch(row["environment"]):
            raise ValueError("Invalid package ecosystem")
        if not NAME.fullmatch(row["name"]) or not VERSION.fullmatch(row["version"]):
            raise ValueError("Invalid package name/version")
        identity = (row["ecosystem"], row["environment"], row["name"])
        arch = row.get("architecture")
        if "architecture" in row and (type(arch) is not str or not NAME.fullmatch(arch)):
            raise ValueError("Invalid package architecture")
        variant = ((arch, row["version"]) if identity[0] in ("deb", "rpm", "apk")
                   and identity[1] == "os" and arch not in (None, "unknown") else None)
        if identity in seen:
            if variant is None or seen[identity] is None or variant in seen[identity]:
                raise ValueError("Duplicate package identity")
            seen[identity].add(variant)
        else:
            seen[identity] = {variant} if variant is not None else None
        if "dependencies" in row:
            deps = row["dependencies"]
            if (type(deps) is not list or len(deps) > 256 or
                    any(type(d) is not str or len(d) > 200 for d in deps)):
                raise ValueError("Unbounded package dependency rows")
    return len(rows)


def _summarize(payload: Any, *, now: datetime) -> tuple[list[str], int]:
    _only(payload, {"schema", "collection_scope", "collection_time_utc",
                    "identity", "os", "python", "systemd", "docker", "limitations"})
    if (payload.get("schema") != GUEST_SCHEMA or
            payload.get("collection_scope") != "one-guest-nonroot-local" or
            payload.get("identity") != {
                "kind": "guest-unspecified", "external_binding_required": True}):
        raise ValueError("Guest collector contract mismatch")
    if not all(field in payload for field in ("os", "python", "systemd", "docker")):
        raise ValueError("Missing guest collection source")
    try:
        timestamp = datetime.fromisoformat(payload["collection_time_utc"])
        if timestamp.tzinfo is None:
            raise ValueError()
        age = (now - timestamp.astimezone(timezone.utc)).total_seconds()
        if not -300 <= age <= 900:
            raise ValueError()
    except (TypeError, KeyError, ValueError, OverflowError):
        raise ValueError("Stale, missing, or future guest observation") from None
    if (type(payload.get("limitations")) is not list or
            len(payload["limitations"]) > 32 or
            any(type(v) is not str or len(v) > 300 for v in payload["limitations"])):
        raise ValueError("Unbounded guest limitations")
    os_data, py_data = payload["os"], payload["python"]
    systemd, docker = payload["systemd"], payload["docker"]
    _only(os_data, {"status", "manager", "packages", "malformed",
                    "dependency_constraints_partial", "platform"})
    if "platform" in os_data:
        platform = os_data["platform"]
        fields = {"distribution_id", "distribution_version", "architecture", "kernel_release"}
        _only(platform, fields | {"status"})
        if set(platform) != fields | {"status"} or platform["status"] not in ("observed", "partial", "unavailable"):
            raise ValueError("Invalid guest platform observation")
        for field in fields:
            value = platform[field]
            if value is not None and (type(value) is not str or not VERSION.fullmatch(value)):
                raise ValueError("Invalid guest platform label")
        present = sum(platform[field] is not None for field in fields)
        if platform["status"] != ("observed" if present == 4 else "partial" if present else "unavailable"):
            raise ValueError("Inconsistent platform status")
    _only(py_data, {"status", "python_version", "environments",
                    "roots_attempted", "venv_search_limited", "venvs_observed",
                    "pipx_observed", "conda_observed"})
    _only(systemd, {"status", "unit_files_status", "runtime_status", "installed",
                    "runtime", "malformed", "timers", "timer_runtime", "failed",
                    "timer_files_status", "timer_runtime_status"})
    _only(docker, {"status", "images", "proxy_required", "malformed",
                   "image_packages", "containers", "volumes", "networks", "sources"})
    sources = [_source_status(v) for v in (os_data, py_data, systemd, docker)]
    seen: dict[tuple[str, str, str], set[tuple[str, str]] | None] = {}
    count = _packages(os_data.get("packages"), MAX_PACKAGES, seen)
    envs = py_data.get("environments")
    if type(envs) is not list or len(envs) > MAX_VENVS + 1:
        raise ValueError("Invalid Python environment inventory")
    env_names: set[str] = set()
    for env in envs:
        _only(env, {"environment", "status", "packages", "malformed"})
        label = env.get("environment")
        if type(label) is not str or not NAME.fullmatch(label) or label in env_names:
            raise ValueError("Invalid or repeated Python environment")
        env_names.add(label)
        _source_status(env)
        count += _packages(env.get("packages"), MAX_DIST, seen)
        if count > MAX_PACKAGES:
            raise ValueError("Guest package inventory exceeds aggregate assurance cap")
    for field in ("installed", "runtime", "timers", "timer_runtime"):
        records = systemd.get(field, [])
        if type(records) is not list or len(records) > 5000:
            raise ValueError("Invalid systemd unit inventory")
        for record in records:
            allowed = ({"unit", "state"} if field in ("installed", "timers")
                       else {"unit", "load", "active", "sub"})
            _only(record, allowed)
            unit = record.get("unit")
            if type(unit) is not str or not UNIT.fullmatch(unit):
                raise ValueError("Invalid systemd unit label")
            if any(type(value) is not str or len(value) > 200
                   for value in record.values()):
                raise ValueError("Unbounded systemd values")
    for name in ("pipx_observed", "conda_observed"):
        value = py_data.get(name)
        if value is not None and (type(value) is not int or not 0 <= value <= MAX_VENVS):
            raise ValueError("Invalid bounded Python runtime count")
    failed = systemd.get("failed", [])
    if (type(failed) is not list or len(failed) > 10000 or
            any(type(v) is not str or not UNIT.fullmatch(v) for v in failed)):
        raise ValueError("Invalid failed systemd units")
    for label in ("timer_files_status", "timer_runtime_status"):
        if label in systemd:
            value = systemd[label]
            if type(value) is not str or value not in {
                "observed", "unavailable", "timeout", "truncated"}:
                raise ValueError("Unrecognized timer collection status")
    route_names = {"images", "containers", "volumes", "networks"}
    route_state = docker.get("sources")
    if route_state is not None:
        if (type(route_state) is not dict or set(route_state) != route_names or
                any(type(v) is not str or v not in {
                    "observed", "not-enabled", "unavailable", "timeout",
                    "partial", "partial:image-cap", "partial:response-cap"}
                    for v in route_state.values())):
            raise ValueError("Invalid Docker source coverage contract")
        if docker.get("status") == "not-enabled" and any(
                v != "not-enabled" for v in route_state.values()):
            raise ValueError("Disabled Docker cannot have observed sources")
    for field in ("containers", "volumes", "networks"):
        if field not in docker:
            continue  # Compatible with the previous guest-local schema.
        entries = docker[field]
        if type(entries) is not list or len(entries) > 1000:
            raise ValueError("Unbounded Docker inventory section")
        for item in entries:
            if field == "containers":
                _only(item, {"id", "image_id", "state", "volumes", "networks", "compose"})
                if (type(item.get("id")) is not str or
                        re.fullmatch(r"[a-f0-9]{64}", item["id"]) is None or
                        type(item.get("image_id")) is not str or
                        re.fullmatch(r"sha256:[a-f0-9]{64}", item["image_id"]) is None or
                        item.get("state") not in {
                            "created", "restarting", "running", "removing",
                            "paused", "exited", "dead", "unknown"}):
                    raise ValueError("Invalid Docker container reference")
                for name in ("volumes", "networks"):
                    values = item.get(name)
                    if (type(values) is not list or len(values) > 64 or
                            any(type(v) is not str or not NAME.fullmatch(v)
                                for v in values)):
                        raise ValueError("Invalid Docker container topology")
                compose = item.get("compose")
                _only(compose, {"project", "service"})
                if any(type(v) is not str or not NAME.fullmatch(v)
                       for v in compose.values()):
                    raise ValueError("Invalid fixed Compose labels")
            else:
                _only(item, {"name", "driver"})
                if (type(item.get("name")) is not str or
                        not NAME.fullmatch(item["name"]) or
                        type(item.get("driver")) is not str or
                        not NAME.fullmatch(item["driver"])):
                    raise ValueError("Invalid Docker volume/network metadata")
    images = docker.get("images")
    if type(images) is not list or len(images) > 1000:
        raise ValueError("Invalid Docker image inventory")
    for image in images:
        _only(image, {"image_id", "tags"})
        digest, tags = image.get("image_id"), image.get("tags")
        if (type(digest) is not str or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest) or
                type(tags) is not list or len(tags) > 20 or
                any(type(tag) is not str or not IMAGE.fullmatch(tag) for tag in tags)):
            raise ValueError("Invalid Docker image metadata")
    # The nested Docker routes must not be inferred as observed merely
    # because some other route succeeded. Preserve explicit per-GET coverage.
    route_state = docker.get("sources")
    sources.extend([
        _source_status({"status": route_state[name]}) if route_state is not None
        else "not-collected"
        for name in ("images", "containers", "volumes", "networks")
    ])
    return sources, count


def _verify(envelope: dict[str, Any], key: bytes, challenge: str,
            now: datetime) -> tuple[list[str], int, str]:
    if (set(envelope) != {"schema", "collector_version", "collector_schema",
                          "guest", "nonce", "payload", "mac"} or
            envelope["schema"] != ENVELOPE_SCHEMA or
            envelope["collector_version"] != __version__ or
            envelope["collector_schema"] != GUEST_SCHEMA or
            type(challenge) is not str or not NONCE.fullmatch(challenge) or
            envelope["nonce"] != challenge):
        raise ValueError("Guest envelope version/challenge mismatch")
    signature = envelope["mac"]
    if type(signature) is not str or not re.fullmatch(r"[a-f0-9]{64}", signature):
        raise ValueError("Malformed envelope MAC")
    body = {k: v for k, v in envelope.items() if k != "mac"}
    if not hmac.compare_digest(_mac(_key(key), body), signature):
        raise ValueError("Guest source authentication failed")
    sources, count = _summarize(envelope["payload"], now=now)
    return sources, count, hashlib.sha256(_canonical(envelope["payload"])).hexdigest()


def correlate_guest_evidence(
    host_scan: dict[str, Any], envelopes: list[bytes],
    trusted_keys: Mapping[tuple[str, str], bytes],
    challenges: Mapping[tuple[str, str], str],
    store: EvidenceStore, *, now: datetime | None = None,
    transport_outcomes: Mapping[tuple[str, str], str] | None = None,
) -> dict[str, Any]:
    """Bind externally authenticated guest evidence to Collector.scan guests.

    The caller must supply the *actual* Collector.scan result and an operator
    trusted credential/challenge map, never identifiers or keys from envelopes.
    Invalid records fail closed; they never become empty/healthy inventories.
    Persisted/returned rows have run-private HMAC VMIDs and aggregate counts.
    """
    now = now or datetime.now(timezone.utc)
    if (now.tzinfo is None or type(host_scan) is not dict or
            type(host_scan.get("guests")) is not list or
            len(host_scan["guests"]) > 4096 or
            type(envelopes) is not list or len(envelopes) > 4096):
        raise ValueError("Invalid bounded host inventory batch")
    guests: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in host_scan["guests"]:
        if type(raw) is not dict:
            raise ValueError("Malformed host guest record")
        identity = _identity(raw.get("type"), raw.get("vmid"))
        if identity in guests:
            raise ValueError("Duplicate authoritative host guest identity")
        guests[identity] = raw

    if transport_outcomes is not None and (not isinstance(transport_outcomes, Mapping) or
            set(transport_outcomes) != set(guests) or any(type(code) is not str or
                code not in TRANSPORT_STATUSES for code in transport_outcomes.values())):
        raise ValueError("Invalid guest transport outcome map")

    indexed: dict[tuple[str, str], list[dict[str, Any]]] = {}
    invalid_kinds: set[str] = set()
    global_invalid = False
    for raw in envelopes:
        try:
            document = _decode(raw)
            guest = document.get("guest")
            if type(guest) is not dict or set(guest) != {"type", "vmid"}:
                raise ValueError("Malformed guest identity")
            kind, vmid = _identity(guest["type"], guest["vmid"])
            if (kind, vmid) not in guests:
                invalid_kinds.add(kind)
            else:
                indexed.setdefault((kind, vmid), []).append(document)
        except (ValueError, TypeError, KeyError):
            global_invalid = True

    manifest = {m["id"]: m for m in store.manifest()}
    rows: list[dict[str, Any]] = []
    for (kind, vmid), guest in sorted(guests.items()):
        state = guest.get("status")
        state = state if state in ("running", "stopped", "paused", "suspended") else "unknown"
        source = guest.get("inventory_source")
        trusted_host = False
        if type(source) is str and re.fullmatch(r"[0-9]{4,8}", source):
            evidence = manifest.get(source, {})
            label = evidence.get("name")
            if (evidence.get("status") == "ok" and
                    evidence.get("category") == "host" and
                    (label == "resources" or label == ("qm-list" if kind == "qemu"
                                                      else "pct-list"))):
                # The in-process Collector must supply host_scan, while this
                # check ensures its linked inventory record still exists and
                # matches its manifest digest. Do not parse/log raw details.
                try:
                    data = read_regular_bounded(store.path / "evidence" / (source + ".json"),
                                                2_000_000, require_private=True, require_single_link=True)
                    trusted_host = (len(data) <= 2_000_000 and
                                    hmac.compare_digest(hashlib.sha256(data).hexdigest(),
                                                        evidence.get("sha256", "")))
                except (OSError, ValueError):
                    trusted_host = False
        issued = indexed.get((kind, vmid), [])
        status = "not-collected"
        source_status = "unverified"
        checks = ["not-collected"] * len(SOURCES)
        package_count = 0
        digest = None
        if state != "running":
            status = "not-evaluated"
        elif global_invalid or kind in invalid_kinds or len(issued) > 1:
            status = "unverified"
        elif not issued:
            status = "not-collected"
        elif not trusted_host:
            status = "unverified"
        else:
            try:
                key = trusted_keys[(kind, vmid)]
                challenge = challenges[(kind, vmid)]
                checks, package_count, digest = _verify(issued[0], key, challenge, now)
                status, source_status = "partial", "verified"
            except (KeyError, ValueError, TypeError, RecursionError, OverflowError):
                status = "unverified"
        row: dict[str, Any] = {
            "type": kind, "vmid": vmid, "state": state, "status": status,
            "source_status": source_status, "package_count": package_count,
            "source_checks": [
                {"source": name, "status": check}
                for name, check in zip(SOURCES, checks)
            ],
        }
        if transport_outcomes is not None:
            code = transport_outcomes[(kind, vmid)]
            if source_status == "verified" and code != "verified-partial":
                raise ValueError("Guest transport outcome contradicts verified receipt")
            if code == "verified-partial" and source_status != "verified":
                code = "envelope-rejected"
            row["transport_status"] = code
            row["transport_attempted"] = code in TRANSPORT_ATTEMPTED
        if digest is not None:
            row["source_sha256"] = digest
        rows.append(row)
    # EvidenceStore.json rejects unknown persistence paths and applies its
    # own private per-run HMAC to raw structural guest VMIDs *before disk*.
    store.json("metadata/guest-import.json", {"schema": COVERAGE_SCHEMA, "items": rows})
    return json.loads((store.path / "metadata" / "guest-import.json").read_text(encoding="utf-8"))
