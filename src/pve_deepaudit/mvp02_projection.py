"""MVP02 versioned, offline-only observation primitives.

No command execution, raw rewriting, target admission or persistence authority.
These functions are not part of the historical personal-local-v2 replay path.
"""
from __future__ import annotations

import base64
import json
import re
from collections import Counter

PROFILE = "mvp02-projection-v1"
REGISTRY_CONTRACT = (PROFILE, "explicit-pve-text-or-qga-base64", "typed-unit-source-status", "complete-package-gate", "reported-block-topology")
MAX_QGA_BYTES = 120_000
UNIT_BODY = re.compile(r"(?:[A-Za-z0-9:_.-]|\\x[0-9a-fA-F]{2})+")
DEVICE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}")
SOURCE_STATES = frozenset({"OBSERVED", "PARTIAL", "UNKNOWN", "UNSUPPORTED", "ACCESS_UNAVAILABLE", "NOT_APPLICABLE", "NOT_ATTEMPTED", "PARSE_FAILED", "RESOURCE_LIMIT", "UNCERTAIN_EXECUTION", "TIMEOUT", "OUTPUT_TRUNCATED", "GUEST_OUTPUT_TRUNCATED", "DEFERRED_SIZE_LIMIT", "DEADLINE_NOT_STARTED", "COMMAND_FAILED", "TOOL_MISSING", "TARGET_CHANGED", "STORAGE_LIMIT", "LAUNCH_UNCERTAIN", "SIGNALLED", "PROCESS_GROUP_UNCERTAIN", "INTERRUPTED_UNSEALED", "GUEST_STOPPED", "DEFERRED_TARGET_LIMIT"})


def _pairs(rows):
    result = {}
    for key, value in rows:
        if key in result:
            raise ValueError("Duplicate QGA field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("Invalid JSON constant")


def qga_completion(raw: bytes, *, encoding: str) -> tuple[str, str | None]:
    """C01: explicit transport, optional QAPI truncation flags, strict envelope.

    Output is transient and still requires source projection and target guards.
    Missing stdout never proves an observed empty result.
    """
    unknown = ("UNKNOWN", None)
    if type(raw) is not bytes or len(raw) > MAX_QGA_BYTES or encoding not in ("pve-text", "qga-base64"):
        return unknown
    try:
        doc = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                         parse_constant=_invalid_constant)
        if type(doc) is not dict or set(doc) - {"exited", "exitcode", "signal", "out-data", "err-data", "out-truncated", "err-truncated", "pid"}:
            return unknown
        if type(doc.get("exited")) not in (bool, int) or doc["exited"] != 1:
            return unknown
        for key in ("out-truncated", "err-truncated"):
            if key in doc and (type(doc[key]) not in (bool, int) or doc[key] not in (0, 1)):
                return unknown
        if type(doc.get("exitcode")) is not int or not 0 <= doc["exitcode"] <= 255 or "signal" in doc:
            return unknown
        if "pid" in doc and (type(doc["pid"]) is not int or not 0 < doc["pid"] < 2**63):
            return unknown
        output = {}
        truncated = bool(doc.get("out-truncated", False) or doc.get("err-truncated", False))
        for key in ("out-data", "err-data"):
            if key not in doc:
                continue
            value = doc[key]
            if type(value) is not str or "\x00" in value:
                return unknown
            encoded = value.encode("utf-8", errors="strict")
            if encoding == "qga-base64":
                encoded = base64.b64decode(encoded, validate=True)
            if truncated:
                continue
            value = encoded.decode("utf-8", errors="strict")
            if "\x00" in value:
                return unknown
            output[key] = value
        if truncated:
            return "GUEST_OUTPUT_TRUNCATED", None
        if doc["exitcode"] != 0:
            return "COMMAND_FAILED", None
        if "out-data" not in output:
            return unknown
        return "SUCCESS", output["out-data"]
    except (ValueError, UnicodeError, RecursionError):
        return unknown


def unit_name(value: str, *, kind: str) -> str:
    """C02: private systemd identifier field only, not a generic label bypass."""
    if kind not in ("service", "timer") or type(value) is not str or len(value) > 255:
        raise ValueError("Invalid unit identifier")
    suffix = "." + kind
    if not value.endswith(suffix):
        raise ValueError("Wrong unit type")
    prefix = value[:-len(suffix)]
    base, sep, instance = prefix.partition("@")
    if (not UNIT_BODY.fullmatch(base) or (sep and instance and not UNIT_BODY.fullmatch(instance))
            or re.search(r"\\x00", prefix, re.IGNORECASE)):
        raise ValueError("Invalid unit grammar")
    return value


def application_applicability(packages, required, *, complete: bool, capture_state: str) -> str:
    """C03: complete, observed package evidence required to establish absence.

    Caller must prove all expected pages, origin and target guards before setting
    complete=True. No service reachability is inferred from package presence.
    """
    if (type(complete) is not bool or capture_state != "OBSERVED" or not complete
            or type(packages) is not dict or packages.get("status") != "observed"
            or packages.get("manager") not in ("deb", "rpm", "apk")
            or type(packages.get("malformed")) is not int or packages["malformed"] != 0):
        return "UNKNOWN"
    rows = packages.get("packages")
    if type(rows) is not list or len(rows) > 10_000 or type(required) not in (tuple, frozenset) or not required:
        return "UNKNOWN"
    name_pattern = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}(?::[A-Za-z0-9_-]{1,32})?")
    if any(type(n) is not str or not name_pattern.fullmatch(n) or ":" in n for n in required):
        return "UNKNOWN"
    identities, names = set(), set()
    for row in rows:
        if (type(row) is not dict or type(row.get("name")) is not str or not name_pattern.fullmatch(row["name"])
                or type(row.get("architecture")) is not str or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", row["architecture"])
                or type(row.get("version")) is not str or not row["version"]):
            return "UNKNOWN"
        ident = (row["name"], row["architecture"])
        if packages["manager"] == "rpm":
            ident += (row["version"],)
        if ident in identities:
            return "UNKNOWN"
        identities.add(ident)
        names.add(row["name"].split(":", 1)[0])
    return "ELIGIBLE" if names.intersection(required) else "NOT_APPLICABLE"


def systemd_coverage(*, service_files: str, service_units: str, timer_files: str, timer_units: str) -> dict:
    """C04: aggregate each pair independently; retain source dispositions."""
    sources = dict(service_files=service_files, service_units=service_units, timer_files=timer_files, timer_units=timer_units)
    if any(type(s) is not str or s not in SOURCE_STATES for s in sources.values()):
        raise ValueError("Unrecognized source state")
    def aggregate(a, b):
        if a == b:
            return a
        if "OBSERVED" in (a, b) or "PARTIAL" in (a, b):
            return "PARTIAL"
        return "UNKNOWN"
    return {"sources": sources, "services": aggregate(service_files, service_units), "timers": aggregate(timer_files, timer_units)}


def block_inventory(block: dict) -> dict:
    """C05: bounded reported topology; names alone confer no physical identity.

    Each occurrence has its own index and observed parent. Aliases are not
    merged; repeated reported identities cannot qualify for SMART admission.
    """
    if type(block) is not dict or type(block.get("blockdevices")) is not list:
        raise ValueError("Invalid block tree")
    if len(block["blockdevices"]) > 1000:
        raise ValueError("Block tree limit")
    stack = [(r, None, 0) for r in reversed(block["blockdevices"])]
    rows = []
    while stack:
        row, parent, depth = stack.pop()
        if len(rows) >= 1000 or depth > 20 or type(row) is not dict:
            raise ValueError("Block tree limit or invalid row")
        name, kernel, kind = row.get("name"), row.get("kname"), row.get("type")
        if (type(name) is not str or not DEVICE_NAME.fullmatch(name) or
                (kernel is not None and (type(kernel) is not str or not DEVICE_NAME.fullmatch(kernel))) or
                type(kind) is not str or not re.fullmatch(r"[a-z0-9_-]{1,40}", kind)):
            raise ValueError("Invalid device identifier")
        k = kernel or name
        transport = row.get("tran")
        transport = transport if type(transport) is str and transport in ("usb", "sata", "sas", "ata", "scsi", "nvme", "virtio") else "unknown"
        if re.fullmatch(r"zd[0-9]+", k):
            family = "ZFS_ZVOL"
        elif kind == "part":
            family = "PARTITION"
        elif kind == "loop" or re.fullmatch(r"loop[0-9]+", k):
            family = "LOOP"
        elif kind.startswith("raid") or re.fullmatch(r"md[0-9]+", k):
            family = "MD_RAID"
        elif kind in ("lvm", "crypt", "mpath", "dm") or re.fullmatch(r"dm-[0-9]+", k):
            family = "DEVICE_MAPPER"
        elif kind == "disk" and ((re.fullmatch(r"sd[a-z]+", k) and transport in ("usb", "sata", "sas", "ata", "scsi")) or (re.fullmatch(r"nvme[0-9]+n[0-9]+", k) and transport == "nvme")):
            family = "PHYSICAL_CANDIDATE"
        elif kind == "disk" and (transport == "virtio" or re.fullmatch(r"vd[a-z]+", k)):
            family = "VIRTUAL_DISK"
        else:
            family = "UNKNOWN"
        index = len(rows)
        size = row.get("size")
        if type(size) is str and re.fullmatch(r"[0-9]{1,20}", size):
            size = int(size)
        size = size if type(size) is int and 0 <= size < 2**64 else None
        pkname = row.get("pkname")
        pkname = pkname if type(pkname) is str and DEVICE_NAME.fullmatch(pkname) else None
        fs = row.get("fstype")
        fs = fs if type(fs) is str and re.fullmatch(r"[A-Za-z0-9_.+-]{1,40}", fs) else None
        def flag(key):
            value = row.get(key)
            return bool(value) if type(value) in (bool, int) and value in (0, 1) else None
        parent_conflict = parent is not None and pkname is not None and pkname not in (rows[parent]["name"], rows[parent]["kname"])
        rows.append(dict(index=index, parent_index=parent, name=name, kname=kernel, reported_type=kind,
                         size_bytes=size, filesystem_type=fs, read_only=flag("ro"), removable=flag("rm"),
                         reported_parent_name=pkname, reported_parent_conflict=parent_conflict,
                         family=family, transport=transport, physical_identity_verified=False,
                         execution_authorized=False))
        children = row.get("children", [])
        if type(children) is not list or len(rows) + len(stack) + len(children) > 1000:
            raise ValueError("Block tree limit or invalid children")
        stack.extend((child, index, depth + 1) for child in reversed(children))
    identities = Counter(value for r in rows for value in {r["name"], r["kname"]} if value is not None)
    for row in rows:
        unique = not row["reported_parent_conflict"] and all(identities[v] == 1 for v in {row["name"], row["kname"]} if v is not None)
        row["identity_ambiguous"] = not unique
        row["smart_candidate"] = unique and row["family"] == "PHYSICAL_CANDIDATE" and row["kname"] is not None and row["parent_index"] is None
    return {"rows": rows, "physical_identity_verified": False, "full_inventory_verified": False}


def systemd_projection(outputs):
    """Parse each fixed source independently; publish only typed unit fields.

    Unavailable placeholders below are parser inputs only, never evidence.
    Each output status and rows come exclusively from its real source.
    """
    from .guest_readonly_collector import project_systemd_services
    from .technical_reports import _entries
    fields = (("service", 0, "installed", "unit_files_status", ("state",)),
              ("service", 1, "runtime", "runtime_status", ("load", "active", "sub")),
              ("timer", 0, "timers", "timer_files_status", ("state",)),
              ("timer", 1, "timer_runtime", "timer_runtime_status", ("load", "active", "sub")))
    if type(outputs) is not dict or set(outputs) != {"service", "timer"} or any(type(v) is not tuple or len(v) != 2 for v in outputs.values()):
        raise ValueError("Invalid systemd source map")
    result = {"status": "observed", "malformed": 0}
    for kind, index, rows_key, status_key, keys in fields:
        pair = [(None, "unavailable"), (None, "unavailable")]
        pair[index] = outputs[kind][index]
        sources = {k: ((None, "unavailable"), (None, "unavailable")) for k in outputs}
        sources[kind] = tuple(pair)
        parsed = project_systemd_services(sources, unit_validator=unit_name)
        counts = Counter(row["unit"] for row in parsed[rows_key])
        rows = []
        for row in parsed[rows_key]:
            if counts[row["unit"]] != 1:
                continue
            try:
                rows.append({"unit": unit_name(row["unit"], kind=kind), **_entries([row], keys)[0]})
            except ValueError:
                continue
        rejected = parsed["malformed"] + len(parsed[rows_key]) - len(rows)
        state = parsed[status_key]
        if state == "observed" and parsed["status"] == "partial:unit-cap":
            state = "partial:unit-cap"
        elif state == "observed" and rejected:
            state = "partial"
        result[rows_key] = rows
        result[status_key] = state
        result["malformed"] += rejected
    result["failed"] = sorted({r["unit"] for key in ("runtime", "timer_runtime") for r in result[key] if r["active"] == "failed"})
    if any(result[key] == "partial:unit-cap" for _, _, _, key, _ in fields):
        result["status"] = "partial:unit-cap"
    elif any(result[key] != "observed" for _, _, _, key, _ in fields):
        result["status"] = "partial"
    return result


def systemd_source_state(projection, key, capture_state):
    """Only downgrade a successful capture; preserve other raw dispositions."""
    if capture_state != "OBSERVED":
        return capture_state
    return {"observed": "OBSERVED", "partial": "PARTIAL", "partial:unit-cap": "PARTIAL"}.get(projection[key], "PARSE_FAILED")


def application_route_state(packages, probe, *, capture_state):
    """Applicability of reviewed package-gated routes, not global app absence."""
    if probe == "app-docker-unit":
        required = ("docker-ce", "docker.io", "moby-engine")
    elif probe in ("app-pbs-unit", "pbs-datastores", "pbs-tasks", "pbs-verify", "pbs-prune", "pbs-gc", "pbs-sync"):
        required = ("proxmox-backup-server",)
    else:
        raise ValueError("Unregistered application probe")
    complete = type(packages) is dict and packages.get("status") == "observed" and bool(packages.get("packages"))
    return application_applicability(packages, required, complete=complete, capture_state=capture_state)
