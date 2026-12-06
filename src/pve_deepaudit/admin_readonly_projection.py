"""Bounded in-memory administrative observation projectors.

No transport, OS command execution, disk writes, new privilege, or guest
authentication claim. Raw QGA output may only pass to a reviewed per-source
projector in memory. Private package rows are NOT portable evidence.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from types import MappingProxyType
from typing import Any
from .privacy_projection import token
from .guest_evidence_import import _identity

MAX_TEXT = 120_000
MAX_ROWS = 10_000
MAX_GUESTS = 256
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}\Z")
_FREEBSD_VERSION = re.compile(r"[0-9][A-Za-z0-9.+~-]{0,189}(?:_[0-9]{1,9})?(?:,[0-9]{1,9})?\Z")
_DEB_VERSION = re.compile(r"(?:[0-9]{1,9}:)?[0-9][A-Za-z0-9.+~-]{0,199}\Z")
_PROCESS = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}|\[[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}\])\Z")
_HA_VERSION = re.compile(r"[0-9][A-Za-z0-9.+~-]{0,79}\Z")


def _bounded_text(raw: Any) -> bool:
    return type(raw) is str and len(raw) <= MAX_TEXT and "\x00" not in raw


def _match(value: Any, pattern: re.Pattern) -> str | None:
    return value if type(value) is str and pattern.fullmatch(value) else None


def project_freebsd_packages(raw: str) -> dict[str, Any]:
    """Fixed pkg query %n TAB %v only; PORTEPOCH comma and PORTREVISION."""
    result: dict[str, Any] = {
        "status": "unknown", "packages": [], "count": 0, "rejected": 0,
        "epoch_grammar_recovered": 0, "rejection_categories": {},
    }
    if not _bounded_text(raw) or not raw.strip():
        return result
    rows = raw.splitlines()
    if len(rows) > MAX_ROWS:
        return {**result, "status": "partial", "rejection_categories": {"ROW_CAP": 1}}
    seen: set[str] = set()
    for line in rows:
        fields = line.split("\t")
        if (len(fields) != 2 or not _match(fields[0], _PACKAGE) or
                not _match(fields[1], _FREEBSD_VERSION)):
            category = "PACKAGE_GRAMMAR"
        elif fields[0] in seen:
            category = "DUPLICATE_PACKAGE"
        else:
            name, version = fields
            seen.add(name)
            result["packages"].append({"name": name, "version": version})
            result["epoch_grammar_recovered"] += int("," in version)
            continue
        result["rejected"] += 1
        categories = result["rejection_categories"]
        categories[category] = categories.get(category, 0) + 1
    result["count"] = len(result["packages"])
    result["status"] = "partial" if result["rejected"] else "observed"
    return result


def project_process_labels(raw: str, *, secret: bytes) -> dict[str, Any]:
    """Fixed comm-only column; HMAC labels, no PID/argv/path or raw rejects."""
    if type(secret) is not bytes or len(secret) < 32:
        raise ValueError("Independent run key required")
    result: dict[str, Any] = {"status": "unknown", "count": 0, "rejected": 0,
                             "rejection_categories": {}, "labels": []}
    if not _bounded_text(raw) or not raw.strip():
        return result
    rows = raw.splitlines()
    if len(rows) > MAX_ROWS:
        return {**result, "status": "partial", "rejection_categories": {"ROW_CAP": 1}}
    for line in rows:
        value = line.strip()
        if _match(value, _PROCESS):
            result["labels"].append(token(secret, "admin-process-label", value))
        else:
            result["rejected"] += 1
    result["count"] = len(result["labels"])
    if result["rejected"]:
        result["rejection_categories"]["PROCESS_LABEL_GRAMMAR"] = result["rejected"]
    result["status"] = "partial" if result["rejected"] else "observed"
    return result


def project_pbs_versions(dpkg: str, apt_policy: str, cli_package: str,
                         cli_running: str) -> dict[str, Any]:
    """Cached policy only. CLI running report is not independent binary proof."""
    def version(value: Any) -> str | None:
        return _match(value.strip(), _DEB_VERSION) if _bounded_text(value) else None

    installed = version(dpkg)
    apt = {"Installed": [], "Candidate": []}
    if _bounded_text(apt_policy):
        for line in apt_policy.splitlines():
            match = re.fullmatch(r"\s*(Installed|Candidate):[ \t]+(\S+)[ \t]*", line)
            if match:
                apt[match[1]].append(version(match[2]))
    apt_installed = apt["Installed"][0] if len(apt["Installed"]) == 1 else None
    candidate = apt["Candidate"][0] if len(apt["Candidate"]) == 1 else None
    cli_pkg = version(cli_package)
    running = version(cli_running)
    agree = installed == apt_installed if installed and apt_installed else None
    complete = bool(agree and candidate and cli_pkg and running)
    return {
        "status": "observed" if complete else "partial",
        "installed": installed, "apt_installed": apt_installed,
        "candidate": candidate, "installed_sources_agree": agree,
        "cli_package_reported": cli_pkg, "cli_running_reported": running,
        "cli_package_matches_candidate": cli_pkg == candidate if cli_pkg and candidate else None,
        "cli_package_matches_installed": cli_pkg == installed if cli_pkg and installed else None,
        "independent_running_binary": None, "remote_tls_acl_verified": False,
        "restore_verified": False,
    }


def _unique_pairs(rows: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in rows:
        if key in result:
            raise ValueError("Duplicate QGA field")
        result[key] = value
    return result


def decode_qga_completion(raw: str, *, encoding: str = "pve-text") -> dict[str, Any]:
    """Require explicit completion and non-truncation; unknown means stop.

    Returned output is transient raw text, not a persistable record. The
    caller must never forward it to external AI or EvidenceStore.
    """
    if encoding not in ("pve-text", "qga-base64"):
        raise ValueError("Explicit QGA output encoding required")
    failure = {"status": "unknown", "execution_uncertain": True, "output": None}
    if not _bounded_text(raw):
        return failure
    try:
        data = json.loads(raw, object_pairs_hook=_unique_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError, RecursionError):
        return failure
    if type(data) is not dict or set(data) - {
            "exited", "exitcode", "signal", "out-data", "err-data",
            "out-truncated", "err-truncated", "pid"}:
        return failure
    def flag(key: str, expected: int) -> bool:
        return type(data.get(key)) in (bool, int) and data[key] == expected
    if not flag("exited", 1) or not flag("out-truncated", 0):
        return failure
    if "err-truncated" in data and not flag("err-truncated", 0):
        return failure
    code = data.get("exitcode")
    if type(code) is not int or not 0 <= code <= 255 or "signal" in data:
        return failure
    if code != 0:
        return {"status": "unavailable", "execution_uncertain": False, "output": None}
    output = data.get("out-data")
    if not _bounded_text(output):
        return failure
    if "err-data" in data and not _bounded_text(data["err-data"]):
        return failure
    if encoding == "qga-base64":
        try:
            output = base64.b64decode(output, validate=True).decode("utf-8", errors="strict")
            if "err-data" in data:
                base64.b64decode(data["err-data"], validate=True).decode("utf-8", errors="strict")
        except (ValueError, UnicodeError, binascii.Error):
            return failure
        if not _bounded_text(output):
            return failure
    return {"status": "observed", "execution_uncertain": False, "output": output}


QGA_METADATA_COMMANDS = ("network-get-interfaces", "get-fsinfo", "get-vcpus")


def project_admin_qga_metadata(command, data):
    """Bounded visible counts only; never retain guest identifiers or paths."""
    if command not in QGA_METADATA_COMMANDS:
        raise ValueError("Unregistered QGA metadata command")
    unknown = {"status": "unknown", "items_observed": None}
    if command == "get-vcpus":
        unknown["online_observed"] = None
    if type(data) is dict and set(data) in ({"data"}, {"result"}):
        data = next(iter(data.values()))
    if type(data) is not list or len(data) > 1024:
        return unknown
    seen = set()
    online = 0
    for row in data:
        if type(row) is not dict:
            return unknown
        if command == "get-vcpus":
            key = row.get("logical-id")
            if type(key) is not int or not 0 <= key < 2**31 or type(row.get("online")) is not bool:
                return unknown
            online += int(row["online"])
        else:
            def valid_text(value):
                return type(value) is str and 0 < len(value) <= 4096 and "\x00" not in value
            fields = ("name", "mountpoint", "type") if command == "get-fsinfo" else ("name",)
            if not all(valid_text(row.get(k)) for k in fields):
                return unknown
            if command == "get-fsinfo" and type(row.get("disk")) is not list:
                return unknown
            key = tuple(row[k] for k in fields)
        if key in seen:
            return unknown
        seen.add(key)
    result = {"status": "observed", "items_observed": len(data)}
    if command == "get-vcpus":
        result["online_observed"] = online
    return result


def validate_admin_qga_metadata(data):
    """Exact receipt allowlist; unknown must never be converted to zero."""
    if type(data) is not dict or not data or set(data) - set(QGA_METADATA_COMMANDS):
        raise ValueError("Invalid QGA metadata projection")
    for command, row in data.items():
        fields = {"status", "items_observed"} | ({"online_observed"} if command == "get-vcpus" else set())
        if type(row) is not dict or set(row) != fields or row["status"] not in ("observed", "unknown"):
            raise ValueError("Malformed QGA metadata projection")
        count = row["items_observed"]
        if row["status"] == "unknown":
            if any(row[k] is not None for k in fields - {"status"}):
                raise ValueError("Unknown QGA metadata contains counts")
        elif type(count) is not int or not 0 <= count <= 1024 or (command == "get-vcpus" and
                (type(row["online_observed"]) is not int or not 0 <= row["online_observed"] <= count)):
            raise ValueError("Invalid QGA metadata counts")
    return data


LINUX_METADATA_PACKAGES = MappingProxyType({
    "linux-process-names": "procps", "linux-interfaces": "iproute2",
    "linux-listeners": "iproute2", "linux-mountinfo": "coreutils",
})


def project_admin_linux_metadata(operation, raw):
    """Visible process/network/mount counts, not global namespace coverage."""
    if operation not in LINUX_METADATA_PACKAGES:
        raise ValueError("Unregistered Linux metadata operation")
    unknown = {"status": "unknown", "items_observed": None}
    if not _bounded_text(raw):
        return unknown
    if operation == "linux-interfaces":
        try:
            data = json.loads(raw, object_pairs_hook=_unique_pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (ValueError, TypeError, RecursionError):
            return unknown
        if type(data) is not list or len(data) > 1024:
            return unknown
        ids = set()
        for row in data:
            if type(row) is not dict or type(row.get("ifindex")) is not int or not 0 < row["ifindex"] < 2**31 or row["ifindex"] in ids:
                return unknown
            ids.add(row["ifindex"])
        count = len(ids)
    else:
        rows = raw.splitlines()
        if len(rows) > 1024 or (not rows and operation != "linux-listeners"):
            return unknown
        seen = set()
        for line in rows:
            if operation == "linux-process-names":
                if not _PROCESS.fullmatch(line.strip()):
                    return unknown
            elif operation == "linux-listeners":
                if not re.fullmatch(r"(?:tcp\s+LISTEN|udp\s+UNCONN)\s+\d+\s+\d+\s+\S+\s+\S+\s*", line):
                    return unknown
            else:
                left, sep, right = line.partition(" - ")
                fields = left.split()
                if (not sep or len(fields) < 6 or len(right.split()) < 3 or
                        not re.fullmatch(r"[1-9][0-9]{0,18}", fields[0]) or
                        not re.fullmatch(r"[1-9][0-9]{0,18}", fields[1]) or
                        not re.fullmatch(r"[0-9]+:[0-9]+", fields[2]) or fields[0] in seen):
                    return unknown
                seen.add(fields[0])
        count = len(rows)
    return {"status": "observed", "items_observed": count}


def validate_admin_linux_metadata(data):
    if type(data) is not dict or not data or set(data) - set(LINUX_METADATA_PACKAGES):
        raise ValueError("Invalid Linux metadata projection")
    for row in data.values():
        validate_admin_qga_metadata({"network-get-interfaces": row})
    return data


HAOS_RUNTIME_UNITS = ("haos-supervisor.service", "hassos-supervisor.service",
                      "docker.service", "containerd.service")
_HA_LOAD = frozenset({"loaded", "not-found", "masked", "error"})
_HA_ACTIVE = frozenset({"active", "inactive", "failed", "activating", "deactivating", "reloading"})
_HA_SUB = frozenset({"running", "exited", "dead", "failed", "start-pre", "start", "start-post",
                     "stop", "stop-sigterm", "stop-sigkill", "stop-post", "auto-restart",
                     "auto-restart-queued", "reload", "condition", "cleaning", "final-sigterm",
                     "final-sigkill", "stop-watchdog", "final-watchdog", "dead-before-auto-restart",
                     "dead-resources-pinned"})


def project_haos_runtime(raw):
    """Only existing systemd list-unit observations; never infer Docker readiness."""
    units = dict.fromkeys(HAOS_RUNTIME_UNITS)
    unknown = {"status": "unknown", "units": units}
    if not _bounded_text(raw) or len(raw.splitlines()) > 5000:
        return unknown
    for line in raw.splitlines():
        parts = line.lstrip("● ").split(maxsplit=4)
        if not parts or parts[0] not in units:
            continue
        name = parts[0]
        if (units[name] is not None or len(parts) < 4 or parts[1] not in _HA_LOAD or
                parts[2] not in _HA_ACTIVE or parts[3] not in _HA_SUB):
            return {"status": "unknown", "units": dict.fromkeys(HAOS_RUNTIME_UNITS)}
        units[name] = {"load": parts[1], "active": parts[2], "sub": parts[3]}
    # This is not a component version, container identity or activation proof.
    return {"status": "partial" if any(v is not None for v in units.values()) else "unknown", "units": units}


def validate_haos_runtime(doc):
    if (type(doc) is not dict or set(doc) != {"status", "units"} or
            type(doc["units"]) is not dict or set(doc["units"]) != set(HAOS_RUNTIME_UNITS)):
        raise ValueError("Invalid HAOS runtime projection")
    for item in doc["units"].values():
        if item is not None and (type(item) is not dict or set(item) != {"load", "active", "sub"} or
                type(item["load"]) is not str or item["load"] not in _HA_LOAD or
                type(item["active"]) is not str or item["active"] not in _HA_ACTIVE or
                type(item["sub"]) is not str or item["sub"] not in _HA_SUB):
            raise ValueError("Invalid HAOS service state")
    if doc["status"] != ("partial" if any(v is not None for v in doc["units"].values()) else "unknown"):
        raise ValueError("HAOS runtime status differs from evidence")
    return doc


def project_freebsd_listeners(raw):
    """sockstat -46ln -P tcp,udp: count visible descriptor rows, not unique sockets."""
    unknown = {"status": "unknown", "items_observed": None, "tcp_rows": None, "udp_rows": None}
    if not _bounded_text(raw):
        return unknown
    lines = raw.splitlines()
    if (not lines or len(lines) > 1025 or lines[0].split() !=
            "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS".split()):
        return unknown
    counts = {"tcp": 0, "udp": 0}
    for line in lines[1:]:
        fields = line.split()
        if (len(fields) != 7 or not all(re.fullmatch(r"[0-9]{1,12}", fields[i]) for i in (0, 2, 3)) or
                not re.fullmatch(r"(?:tcp|udp)(?:4|6|46)", fields[4])):
            return unknown
        counts[fields[4][:3]] += 1
    return {"status": "observed", "items_observed": sum(counts.values()),
            "tcp_rows": counts["tcp"], "udp_rows": counts["udp"]}


def validate_freebsd_listeners(doc):
    fields = {"items_observed", "tcp_rows", "udp_rows"}
    if type(doc) is not dict or set(doc) != fields | {"status"}:
        raise ValueError("Invalid FreeBSD listener projection")
    if doc["status"] == "unknown":
        if any(doc[k] is not None for k in fields):
            raise ValueError("Unknown listener count cannot be numeric")
    elif (doc["status"] != "observed" or any(type(doc[k]) is not int or not 0 <= doc[k] <= 1024 for k in fields) or
          doc["items_observed"] != doc["tcp_rows"] + doc["udp_rows"]):
        raise ValueError("Invalid FreeBSD listener counts")
    return doc


def project_ha_component(component: str, data: Any) -> dict[str, Any]:
    """Fixed HA info fields only; device-reported candidate is not official."""
    if component not in ("core", "os", "supervisor"):
        raise ValueError("Unregistered HA component")
    result: dict[str, Any] = {"status": "unknown", "component": component}
    if type(data) is not dict or len(data) > 128:
        return result
    result.update(version=_match(data.get("version"), _HA_VERSION),
                  reported_latest=_match(data.get("version_latest"), _HA_VERSION))
    fields = ["update_available"]
    if component == "supervisor":
        fields += ["healthy", "supported"]
    for field in fields:
        value = data.get(field)
        result[field] = value if type(value) is bool else None
    result["status"] = ("observed" if all(value is not None
                         for key, value in result.items() if key != "status") else "partial")
    return result


def plan_admin_routes(inventory: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Candidate routes only, NOT authorization or independent incarnation.

    Revalidation against live authoritative discovery and independent policy
    is required before any future executor. No caller-provided command.
    """
    if type(inventory) is not list or len(inventory) > MAX_GUESTS:
        raise ValueError("Unbounded inventory")
    seen = set()
    plan = []
    for row in inventory:
        if type(row) is not dict:
            raise ValueError("Invalid discovered target")
        kind, vmid = _identity(row.get("type"), row.get("vmid"))
        if not re.fullmatch(r"[1-9][0-9]{2,8}", vmid):
            raise ValueError("VMID outside PVE selector range")
        if vmid in seen:
            raise ValueError("Duplicate guest identifier")
        seen.add(vmid)
        state = row.get("status")
        if state not in ("running", "stopped", "paused", "suspended"):
            state = "unknown"
        if state != "running":
            route, reason = "none", "not-running-or-unverified"
        elif row.get("lock") not in (None, ""):
            route, reason = "none", "locked"
        else:
            route, reason = ("pct" if kind == "lxc" else "qga-probe"), "candidate-only"
        plan.append({"type": kind, "vmid": vmid, "state": state, "route": route, "reason": reason})
    return plan


def project_admin_docker(sources: dict[str, Any], *, daemon_active: bool,
                         socket_activation_excluded: bool) -> dict[str, Any]:
    """Reuse existing GET-list projections, never connect to a Docker socket.

    Guard inputs are observations, not proof of race-free daemon access. A
    reviewed live executor must establish both before requesting any list.
    """
    from .guest_readonly_collector import project_docker_images, _docker_list
    keys = ("images", "containers", "networks", "volumes")
    result: dict[str, Any] = {"status": "unknown", "sources": {k: "not-collected" for k in keys},
                             "inventory": {k: [] for k in keys},
                             "daemon_activation_performed": False}
    if daemon_active is not True or socket_activation_excluded is not True:
        return result
    if type(sources) is not dict or set(sources) != set(keys):
        return result
    for field in keys:
        value = sources[field]
        if type(value) is not tuple or len(value) != 2:
            result["sources"][field] = "unknown"
            continue
        data, status = value
        if status != "observed":
            result["sources"][field] = "unknown"
            continue
        if field == "volumes" and (type(data) is not dict or "Volumes" not in data):
            result["sources"][field] = "unknown"
            continue
        if field == "images":
            projected = project_docker_images(data, "observed")
            result["inventory"][field] = projected["images"]
            result["sources"][field] = projected["status"]
        else:
            try:
                rows, bad = _docker_list(data, field)
            except (ValueError, TypeError, KeyError):
                rows, bad = [], 1
            result["inventory"][field] = rows
            result["sources"][field] = "partial" if bad else "observed"
    result["status"] = "observed" if all(s == "observed" for s in result["sources"].values()) else "partial"
    return result


def project_pf_info(raw: str) -> dict[str, Any]:
    """Fixed pfctl -si counters only; no rule, address or config retention."""
    out: dict[str, Any] = {"status": "unknown", "enabled": None, "state_entries": None}
    if not _bounded_text(raw):
        return out
    states, counts = [], []
    for line in raw.splitlines():
        state = re.fullmatch(r"Status:\s+(Enabled|Disabled)(?:\s+.*)?", line)
        if state:
            states.append(state[1] == "Enabled")
        count = re.fullmatch(r"\s*current entries\s+([0-9]{1,12})\s*", line)
        if count:
            counts.append(int(count[1]))
    out["enabled"] = states[0] if len(states) == 1 else None
    out["state_entries"] = counts[0] if len(counts) == 1 else None
    if out["enabled"] is not None and out["state_entries"] is not None:
        out["status"] = "observed"
    elif out["enabled"] is not None or out["state_entries"] is not None:
        out["status"] = "partial"
    return out


def project_ha_addons(data: Any, *, secret: bytes) -> dict[str, Any]:
    """Fixed Supervisor add-on list; slugs HMAC-projected, no configuration."""
    if type(secret) is not bytes or len(secret) < 32:
        raise ValueError("Independent run key required")
    out: dict[str, Any] = {"status": "unknown", "addons": [], "rejected": 0}
    if type(data) is not list or len(data) > 512:
        return out
    seen = set()
    for item in data:
        if type(item) is not dict:
            out["rejected"] += 1
            continue
        slug = _match(item.get("slug"), _PACKAGE)
        version = _match(item.get("version"), _HA_VERSION)
        if not slug or not version or slug in seen:
            out["rejected"] += 1
            continue
        seen.add(slug)
        state = item.get("state")
        latest = _match(item.get("version_latest"), _HA_VERSION)
        update = item.get("update_available")
        out["addons"].append({"ref": token(secret, "admin-ha-addon", slug),
                              "version": version, "reported_latest": latest,
                              "state": state if state in ("started", "stopped", "error", "unknown") else None,
                              "update_available": update if type(update) is bool else None})
    incomplete = any(any(v is None for v in row.values()) for row in out["addons"])
    out["status"] = "partial" if out["rejected"] or incomplete else "observed"
    return out


def project_local_pbs_job_config(kind: str, data: Any) -> dict[str, Any]:
    """Reuse PBS config projection without promoting local observation to TLS."""
    from .pbs_job_assurance import project_job_config
    if kind not in ("verify", "prune"):
        raise ValueError("Unregistered PBS config projection")
    projected = project_job_config(data, kind)
    return {"status": "partial" if projected is not None else "unknown",
            "source": "pbs-local-admin-cli-candidate", "kind": kind,
            "job_config": projected, "remote_tls_acl_verified": False,
            "restore_verified": False, "manual_history_complete": False}


def plan_finding_crosschecks(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Group exact baseline evidence references without collapsing instances.

    This is an offline plan, not a closure decision or proof of cross-run
    identity. Missing independent same-instance evidence always stays pending.
    """
    if type(items) is not list or len(items) > 1024:
        raise ValueError("Unbounded finding register")
    seen = set()
    groups: dict[tuple[str, ...], list[str]] = {}
    rows = []
    for row in items:
        if type(row) is not dict or set(row) != {"instance", "rule", "evidence_ids"}:
            raise ValueError("Malformed finding instance")
        inst, rule, refs = row["instance"], row["rule"], row["evidence_ids"]
        if (type(inst) is not str or not re.fullmatch(r"[A-Z][A-Z0-9_-]{0,39}", inst)
                or inst in seen or type(rule) is not str or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,119}", rule)
                or type(refs) is not list or len(refs) > 64
                or any(type(ref) is not str or not re.fullmatch(r"[0-9]{4,8}", ref) for ref in refs)
                or len(set(refs)) != len(refs)):
            raise ValueError("Invalid finding identity or evidence refs")
        seen.add(inst)
        refs_key = tuple(sorted(refs))
        if refs_key:
            groups.setdefault(refs_key, []).append(inst)
        rows.append({"instance": inst, "rule": rule, "evidence_ids": list(refs_key),
                     "review_status": "pending", "verdict": "UNKNOWN_RETAINED"})
    return {"schema": "pve-deepaudit-admin-crosscheck-plan-v1", "instances": rows,
            "shared_evidence_groups": [{"evidence_ids": list(k), "instances": v} for k, v in sorted(groups.items())],
            "final_crosscheck_completed": False, "cross_run_identity_verified": False,
            "automatic_retry": False}



def _pbs_relation_unknown():
    return {"status":"UNKNOWN","links":[]}


def _relation_path(value):
    # Only exact, unescaped absolute bind mount paths. Do not normalize
    # aliases, walk the filesystem, resolve symlinks or inspect datastore data.
    return (value if type(value) is str and len(value)<=4096 and
            re.fullmatch(r"/[A-Za-z0-9_.+/-]+",value) and
            all(x not in ("",".","..") for x in value[1:].split("/")) else None)


def _relation_rows(data,key):
    if type(data) is not list or len(data)>256:
        return None
    rows={}
    for row in data:
        name=_match(row.get(key),_PACKAGE) if type(row) is dict else None
        if name is None or name in rows:
            return None
        rows[name]=row
    return rows


def _relation_fingerprint(value):
    if type(value) is str and re.fullmatch(r"(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})",value):
        return value.replace(":","").lower()
    return None


def _relation_certificate(raw):
    if not _bounded_text(raw):
        return None
    hits=[]
    for line in raw.splitlines():
        m=re.fullmatch(r"\s*Fingerprint(?:\s*\(SHA-?256\))?\s*:\s*(\S+)\s*",line,re.I)
        if m:
            hits.append(_relation_fingerprint(m[1]))
    return hits[0] if len(hits)==1 else None


def _relation_ip(value):
    import ipaddress
    if type(value) is not str or len(value)>64 or "%" in value:
        return None
    try:
        addr=ipaddress.ip_address(value)
    except ValueError:
        return None
    return addr if not (addr.is_loopback or addr.is_unspecified or addr.is_multicast or
                        addr.is_link_local or getattr(addr,"ipv4_mapped",None)) else None


def _relation_addresses(data):
    if type(data) is not list or len(data)>256:
        return None
    addresses=[]
    for row in data:
        items=row.get("addr_info") if type(row) is dict else None
        if type(items) is not list or len(items)>256:
            return None
        for item in items:
            if type(item) is not dict or type(item.get("local")) is not str:
                return None
            addr=_relation_ip(item["local"])
            if addr is not None:
                addresses.append(addr)
            if len(addresses)>1024:
                return None
    return addresses


def _relation_mount(raw,path):
    if not _bounded_text(raw) or not path:
        return None
    hits=[]
    for line in raw.splitlines():
        left,sep,right=line.partition(" - ")
        a,z=left.split(),right.split()
        if not sep or len(a)<6 or len(z)<3 or not re.fullmatch(r"\d+:\d+",a[2]):
            return None
        if a[4]==path:
            if not a[3].startswith("/") or a[3].find("\\")>=0 or z[1].find("\\")>=0:
                return None
            hits.append((a[2],a[3],z[0],z[1]))
    return hits[0] if len(hits)==1 else None


def _relation_bind(config,path):
    if type(config) is not dict or len(config)>512:
        return None
    hits=[]
    for key,value in config.items():
        if type(key) is not str or not re.fullmatch(r"mp[0-9]+",key) or type(value) is not str:
            continue
        parts=value.split(",")
        targets=[p[3:] for p in parts[1:] if p.startswith("mp=")]
        if path in targets:
            hits.append(_relation_path(parts[0]) if targets==[path] else None)
    return hits[0] if len(hits)==1 else None


def project_pbs_relation(*,storage_before,storage_after,datastores,datastores_after,
                         config,addresses,certificate,host_mountinfo,guest_mountinfo,
                         node,secret):
    """Same-run local correlation, NOT remote identity, TLS/ACL or restore.

    Inputs come only from bounded registered reads. No DNS, I/O, selector
    expansion or raw persistence. Duplicate or changed sources fail closed.
    Exact mount root is intentionally conservative (subdirectory binds remain
    unknown); comparison refers to the observed mount namespaces only.
    """
    if type(secret) is not bytes or len(secret)<32:
        raise ValueError("Independent run key required")
    result=_pbs_relation_unknown()
    stores=_relation_rows(storage_before,"storage")
    after=_relation_rows(storage_after,"storage")
    ds=_relation_rows(datastores,"name")
    ds_after=_relation_rows(datastores_after,"name")
    addrs=_relation_addresses(addresses)
    fingerprint=_relation_certificate(certificate)
    from .policy_generation import canonical
    if (stores is None or after is None or ds is None or ds_after is None or
            canonical(stores)!=canonical(after) or canonical(ds)!=canonical(ds_after) or
            addrs is None or not fingerprint or type(node) is not str or
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",node)):
        return result
    for name,row in stores.items():
        disabled=row.get("disable")
        nodes=row.get("nodes")
        port=row.get("port")
        addr=_relation_ip(row.get("server"))
        dsname=_match(row.get("datastore"),_PACKAGE)
        if (row.get("type")!="pbs" or (disabled is not None and
                not (type(disabled) in (int,bool) and disabled==0)) or
                (nodes is not None and (type(nodes) is not str or
                    node not in nodes.split(","))) or
                (port is not None and (type(port) is not int or port!=8007)) or
                not _match(row.get("digest"),re.compile(r"[0-9a-f]{40}")) or
                addr is None or addrs.count(addr)!=1 or
                _relation_fingerprint(row.get("fingerprint"))!=fingerprint or dsname not in ds):
            continue
        path=_relation_path(ds[dsname].get("path"))
        if path is None:
            continue
        bind=_relation_bind(config,path)
        host=_relation_mount(host_mountinfo,bind)
        guest=_relation_mount(guest_mountinfo,path)
        if host is None or guest is None or host!=guest:
            continue
        result["links"].append({"storage_ref":token(secret,"pve-storage-id",name),
                                "datastore_ref":token(secret,"admin-pbs-datastore",dsname)})
    result["links"].sort(key=lambda x:x["storage_ref"])
    if result["links"]:
        result["status"]="LOCAL_RELATION_CORROBORATED"
    return result


def validate_pbs_relation(doc,datastores):
    """No raw identifiers or stronger proof fields accepted in private reports."""
    if (type(doc) is not dict or set(doc)!={"status","links"} or
            doc["status"] not in ("UNKNOWN","LOCAL_RELATION_CORROBORATED") or
            type(doc["links"]) is not list or len(doc["links"])>256 or
            (doc["status"]=="LOCAL_RELATION_CORROBORATED")!=bool(doc["links"])):
        raise ValueError("Malformed PBS local relation")
    refs=[]
    for row in doc["links"]:
        if (type(row) is not dict or set(row)!={"storage_ref","datastore_ref"} or
                any(type(v) is not str or not re.fullmatch(r"[0-9a-f]{32}",v) for v in row.values()) or
                row["datastore_ref"] not in datastores["refs"]):
            raise ValueError("Unbound PBS relation reference")
        refs.append(row["storage_ref"])
    if refs!=sorted(set(refs)):
        raise ValueError("Duplicate or unordered PBS storage relation")
    return doc


def project_pbs_local(dpkg,apt,cli,datastores,verify,prune,gc,sync,history,*,secret,detailed_jobs=False):
    """Local PBS guest metadata; never remote TLS/ACL or PVE storage identity.

    Only bounded aggregates and same-run datastore HMACs survive. A visible
    empty list is not an assertion about all configured data or snapshots.
    """
    if type(secret) is not bytes or len(secret)<32:
        raise ValueError("Independent run key required")
    cli_package=cli_running=None
    if _bounded_text(cli):
        lines=[line for line in cli.splitlines() if re.match(r"^proxmox-backup-server(?:[: ]|$)",line)]
        if len(lines)==1:
            m=re.fullmatch(r"proxmox-backup-server:?[ \t]+(\S+)(?:[ \t]+(?:\(running version: ([^()\s]+)\)|running version: ([^()\s]+)))?[ \t]*",lines[0])
            if m:
                cli_package,cli_running=m[1],m[2] or m[3]
    versions=project_pbs_versions(dpkg,apt,cli_package,cli_running)
    names=None
    if type(datastores) is list and len(datastores)<=256:
        found=set()
        for row in datastores:
            name=_match(row.get("name"),_PACKAGE) if type(row) is dict else None
            if name is None or name in found:
                break
            found.add(name)
        else:
            names=found
    ds={"status":"partial" if names is not None else "unknown",
        "visible_count":len(names) if names is not None else None,
        "refs":sorted(token(secret,"admin-pbs-datastore",n) for n in names) if names is not None else [],
        "all_datastores_visible_proven":False}
    from .pbs_job_assurance import project_job_config
    jobs={}
    details={"verify":None,"prune":None}
    for kind,data in (("verify",verify),("prune",prune),("gc",gc),("sync",sync)):
        row={"status":"unknown","visible_count":None,"linked_visible_count":None,
             "scheduled_count":None,"retention_limit_count":None}
        if type(data) is list and len(data)<=256 and all(type(x) is dict for x in data):
            cfg=project_job_config(data,kind) if kind in ("verify","prune") else None
            stores=[_match(x.get("store"),_PACKAGE) for x in data]
            if (kind in ("verify","prune") and cfg is not None) or (kind in ("gc","sync") and all(s is not None for s in stores)):
                row.update(status="partial",visible_count=len(data),
                    linked_visible_count=sum(s in names for s in stores) if names is not None and all(s is not None for s in stores) else None)
                if cfg is not None:
                    details[kind]=cfg
                    row["scheduled_count"]=cfg["scheduled_jobs"]
                    if kind=="prune":
                        row["retention_limit_count"]=len(data)-cfg["no_retention_limit_configured_jobs"]
        jobs[kind]=row
    task={"status":"unknown","visible_count":None,"ok":None,"failure":None,"unknown":None,
          "complete_history_proven":False}
    if type(history) is list and len(history)<=64 and all(type(x) is dict for x in history):
        task.update(status="partial",visible_count=len(history),ok=0,failure=0,unknown=0)
        for item in history:
            s=item.get("status")
            label=("ok" if s=="OK" else "failure" if type(s) is str and s.startswith(("ERROR","FAIL")) else "unknown")
            task[label]+=1
    return {"status":"partial","versions":versions,"datastores":ds,"jobs":jobs,"history":task,
            **({"job_config_detail":details} if detailed_jobs else {}),
            "local_relation":_pbs_relation_unknown(),
            "configured_pve_storage_link_verified":False,"snapshot_scope":"not-collected",
            "remote_tls_acl_verified":False,"restore_verified":False}


def compare_finding_instances(items,baseline_report,current_report):
    """Conservative offline comparison of two separately verified report bytes.

    Rule IDs and evidence numbers are run-local, not cross-run identity.
    Without independent same-instance evidence, even an identical rule/ref
    pair is UNKNOWN_RETAINED. No implicit closure from absent new findings.
    """
    plan=plan_finding_crosschecks(items)
    from collections import Counter
    def findings(report,*,baseline=False):
        if type(report) is not dict or type(report.get("findings")) is not list or len(report["findings"])>100000:
            raise ValueError("Invalid comparison report findings")
        out=Counter()
        for row in report["findings"]:
            if type(row) is not dict or type(row.get("rule_id")) is not str or type(row.get("evidence_ids")) is not list:
                raise ValueError("Malformed comparison finding")
            refs=row["evidence_ids"]
            if len(refs)>64 or any(type(r) is not str or not re.fullmatch(r"[0-9]{4,8}",r) for r in refs):
                raise ValueError("Malformed comparison evidence reference")
            if len(refs)!=len(set(refs)):
                raise ValueError("Repeated comparison evidence reference")
            severity=row.get("severity")
            if severity not in ("critical","warning","unknown","info","informational"):
                raise ValueError("Invalid comparison finding severity")
            if not baseline or severity in ("critical","warning","unknown"):
                out[(row["rule_id"],tuple(sorted(refs)))]+=1
        return out
    old=findings(baseline_report,baseline=True)
    new=findings(current_report)
    register=Counter((row["rule"],tuple(row["evidence_ids"])) for row in plan["instances"])
    if register!=old:
        raise ValueError("Baseline register must preserve every critical/warning/unknown instance")
    new_rules={r for r,_ in new}
    for row in plan["instances"]:
        if (row["rule"],tuple(row["evidence_ids"])) not in old:
            raise ValueError("Baseline register differs from original findings")
        row["review_status"]="reviewed-identity-unverified"
        row["same_rule_reported"]=row["rule"] in new_rules
    plan["schema"]="pve-deepaudit-admin-crosscheck-result-v1"
    plan["final_crosscheck_completed"]=True
    plan["same_instance_verification_complete"]=False
    return plan


def project_system_python_packages(packages):
    """Installed interpreter package metadata, NOT runtime or venv enumeration."""
    out={"status":"unknown","packages":[],"runtime_version_verified":False,
         "approved_environment_inventory_collected":False}
    if type(packages) is not dict or packages.get("manager") not in ("deb","rpm","apk") or packages.get("status") not in ("observed","partial","partial:package-cap"):
        return out
    rows=packages.get("packages")
    if type(rows) is not list or len(rows)>MAX_ROWS:
        raise ValueError("Invalid system Python source")
    seen=set()
    for row in rows:
        if type(row) is not dict:raise ValueError("Invalid installed package row")
        name=row.get("name")
        if type(name) is not str or not re.fullmatch(r"python(?:[23](?:\.[0-9]{1,2})?)?(?:-minimal|-libs)?(?::[A-Za-z0-9_-]+)?",name):
            continue
        from .guest_readonly_collector import NAME, VERSION
        version,arch=row.get("version"),row.get("architecture")
        if not NAME.fullmatch(name) or type(version) is not str or not VERSION.fullmatch(version) or type(arch) is not str or not NAME.fullmatch(arch):
            raise ValueError("Invalid interpreter package metadata")
        identity=(name,arch,version)
        if identity not in seen:
            seen.add(identity)
            out["packages"].append({"name":name,"version":version,"architecture":arch})
    if out["packages"]:
        out["status"]="partial"
    out["packages"].sort(key=lambda r:(r["name"],r["architecture"],r["version"]))
    return out


def validate_pbs_local_projection(doc):
    """Strict idempotent validation of the only persistable PBS local fields."""
    if (type(doc) is not dict or set(doc)-{"job_config_detail"}!={"status","versions","datastores","jobs","history",
            "configured_pve_storage_link_verified","snapshot_scope","remote_tls_acl_verified","restore_verified","local_relation"} or
            doc["status"]!="partial" or doc["snapshot_scope"]!="not-collected" or
            any(doc[k] is not False for k in ("configured_pve_storage_link_verified","remote_tls_acl_verified","restore_verified"))):
        raise ValueError("Malformed local PBS projection")
    v=doc["versions"]
    keys=("installed","apt_installed","candidate","cli_package_reported","cli_running_reported")
    if type(v) is not dict or any(v.get(k) is not None and not _match(v[k],_DEB_VERSION) for k in keys):
        raise ValueError("Invalid PBS version projection")
    reconstructed=project_pbs_versions(v.get("installed"),
        "Installed: "+(v.get("apt_installed") or "(none)")+"\nCandidate: "+(v.get("candidate") or "(none)"),
        v.get("cli_package_reported"),v.get("cli_running_reported"))
    # Dict equality alone permits bool/int interchange, so compare canonical bytes.
    from .policy_generation import canonical
    if canonical(v)!=canonical(reconstructed):
        raise ValueError("PBS version source relation differs")
    def count(n,cap=256):
        return type(n) is int and 0<=n<=cap
    ds=doc["datastores"]
    if (type(ds) is not dict or set(ds)!={"status","visible_count","refs","all_datastores_visible_proven"} or
            ds["status"] not in ("partial","unknown") or ds["all_datastores_visible_proven"] is not False or
            type(ds["refs"]) is not list or len(ds["refs"])>256 or
            any(type(x) is not str or not re.fullmatch(r"[0-9a-f]{32}",x) for x in ds["refs"]) or
            len(set(ds["refs"]))!=len(ds["refs"]) or ds["refs"]!=sorted(ds["refs"]) or
            (ds["status"]=="partial" and (not count(ds["visible_count"]) or ds["visible_count"]!=len(ds["refs"]))) or
            (ds["status"]=="unknown" and (ds["visible_count"] is not None or ds["refs"]))):
        raise ValueError("Invalid PBS datastore projection")
    validate_pbs_relation(doc["local_relation"],ds)
    jobs=doc["jobs"]
    if type(jobs) is not dict or set(jobs)!={"verify","prune","gc","sync"}:
        raise ValueError("PBS job inventory incomplete")
    for kind,row in jobs.items():
        fields=("visible_count","linked_visible_count","scheduled_count","retention_limit_count")
        if (type(row) is not dict or set(row)!=set(fields)|{"status"} or row["status"] not in ("partial","unknown") or
                any(row[k] is not None and not count(row[k]) for k in fields)):
            raise ValueError("Invalid PBS job projection")
        if row["status"]=="unknown":
            if any(row[k] is not None for k in fields):raise ValueError("Unknown PBS job claims counts")
        else:
            n=row["visible_count"]
            if n is None or any(row[k] is not None and row[k]>n for k in fields[1:]):
                raise ValueError("PBS job count exceeds visible scope")
            if ds["status"]=="unknown" and row["linked_visible_count"] is not None:
                raise ValueError("Unverified PBS datastore relation")
            if kind in ("verify","prune") and row["scheduled_count"] is None:
                raise ValueError("PBS config schedule counts absent")
            if kind in ("gc","sync") and row["scheduled_count"] is not None:
                raise ValueError("Unsupported PBS config schedule proof")
            if (kind=="prune")!=(row["retention_limit_count"] is not None):
                raise ValueError("PBS retention count scope differs")
    if "job_config_detail" in doc:
        detail=doc["job_config_detail"]
        if type(detail) is not dict or set(detail)!={"verify","prune"}:
            raise ValueError("Malformed PBS job detail")
        common={"visible_jobs","scheduled_jobs","namespace_scoped_jobs","root_namespace_jobs","zero_depth_jobs"}
        flags={"status":"partial","scope":"caller-visible-job-config-only",
               "all_jobs_visible_proven":False,"snapshot_integrity_proven":False,"restore_proven":False}
        for kind,cfg in detail.items():
            job=jobs[kind]
            if job["status"]=="unknown":
                if cfg is not None:raise ValueError("Unknown PBS config has detail")
                continue
            specific=({"ignore_verified_effective_jobs","outdated_after_configured_jobs"} if kind=="verify"
                      else {"disabled_jobs","no_retention_limit_configured_jobs","retention_setting_counts"})
            if type(cfg) is not dict or set(cfg)!=common|specific|set(flags) or any(type(cfg[k]) is not type(v) or cfg[k]!=v for k,v in flags.items()):
                raise ValueError("Invalid PBS config detail shape")
            n=job["visible_count"]
            if (any(not count(cfg[k],n) for k in (common|specific)-{"retention_setting_counts"}) or
                    cfg["visible_jobs"]!=n or cfg["scheduled_jobs"]!=job["scheduled_count"] or
                    cfg["namespace_scoped_jobs"]+cfg["root_namespace_jobs"]!=n):
                raise ValueError("PBS config detail count differs")
            if kind=="prune":
                from .pbs_job_assurance import _RETENTION
                settings=cfg["retention_setting_counts"]
                limited=n-cfg["no_retention_limit_configured_jobs"]
                if (type(settings) is not dict or set(settings)!=set(_RETENTION) or
                        any(not count(v,limited) for v in settings.values()) or
                        sum(settings.values())<limited or limited!=job["retention_limit_count"]):
                    raise ValueError("PBS retention detail differs")
    h=doc["history"]
    fields=("visible_count","ok","failure","unknown")
    if (type(h) is not dict or set(h)!=set(fields)|{"status","complete_history_proven"} or
            h["status"] not in ("partial","unknown") or h["complete_history_proven"] is not False or
            (h["status"]=="unknown" and any(h[k] is not None for k in fields)) or
            (h["status"]=="partial" and (any(not count(h[k],64) for k in fields) or
                sum(h[k] for k in fields[1:])!=h["visible_count"]))):
        raise ValueError("Invalid bounded PBS task history")
    return doc
