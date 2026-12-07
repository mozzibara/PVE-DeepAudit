"""P0-4: bounded offline technical documents, not a host/guest collector.

Input host reports remain within the existing portable HMAC projector. Guest
details are validated P0-2 memory-only records and are restricted to 0700/0600
operator-private output. Only integer aggregates and per-run HMAC references
may be exported. The function cannot attest to any guest's live identity.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping

from .guest_evidence_import import _identity, _summarize
from .guest_package_assurance import (
    assess_guest_packages, build_guest_package_input, safe_guest_package_summary,
)
from .portable_persistence import project_report
from .reports import _markdown

SCHEMA = "pve-deepaudit-technical-bundle-v1"
DOCUMENT = "pve-deepaudit-technical-document-v1"
MAX_GUESTS = 4096
MAX_OUTPUT = 20_000_000  # Same as the bounded Native reader.
MAX_BUNDLE_OUTPUT = 126_000_000  # Reserve 2 MB of the 128 MB verifier cap for receipt.
SYSTEM_INDEX_LAYOUT = "indexed-guest-service-details-v1"
FORBIDDEN = re.compile(
    r"password|passwd|secret|token|credential|private.?key|api.?key|authorization",
    re.IGNORECASE,
)
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:!@/-]{0,199}\Z")


class _PrivateBundle(dict):
    """Only the in-process validated builder may make persistable reports."""


def _label(value: Any) -> str:
    if (type(value) is not str or not LABEL.fullmatch(value) or
            FORBIDDEN.search(value)):
        raise ValueError("Disallowed or sensitive technical label")
    return value


# Only reviewed static upstream unit identities, never a prefix/instance exception.
_SYSTEMD_SENSITIVE_NAME_EXCEPTIONS = frozenset({
    "systemd-ask-password-console.service", "systemd-ask-password-wall.service",
})
_DEB_ARCH_QUALIFIERS = frozenset({
    "all", "any", "native", "amd64", "i386", "arm64", "armhf", "armel",
    "ppc64el", "s390x", "riscv64", "mips64el", "mipsel", "loong64",
    "hurd-i386", "hurd-amd64", "kfreebsd-i386", "kfreebsd-amd64",
})


def _unit_name(value: Any) -> str:
    if type(value) is str and value in _SYSTEMD_SENSITIVE_NAME_EXCEPTIONS:
        return value
    return _label(value)


def _package_name(value: Any) -> str:
    # Private, structured package identifiers already passed P0-1/P0-3
    # validation. A normal package may contain "secret" or "token".
    # Do not extend this exception to arbitrary labels, paths, or values
    # with credential delimiters. External summaries remain count/HMAC only.
    if type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+~-]{0,199}", value):
        return value
    # A single reviewed Debian architecture qualifier is structural, not a
    # credential delimiter. Unknown qualifiers and other delimiters keep the
    # old fail-closed generic label policy.
    if type(value) is str and len(value) <= 200:
        base, sep, arch = value.rpartition(":")
        if (sep and arch in _DEB_ARCH_QUALIFIERS and
                re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,199}", base)):
            return value
    return _label(value)


def _entries(values: Any, keys: tuple[str, ...], *,
             package_names: bool = False) -> list[dict[str, Any]]:
    """Keep reviewed P0-2 semantic fields only, not arbitrary raw metadata."""
    if type(values) is not list:
        raise ValueError("Expected verified bounded inventory list")
    rows = []
    for record in values:
        if type(record) is not dict:
            raise ValueError("Malformed technical metadata record")
        row = {}
        for name in keys:
            if name in record:
                value = record[name]
                if type(value) is not str:
                    raise ValueError("Unreviewed technical value")
                if package_names and name == "name":
                    row[name] = _package_name(value)
                elif name == "unit":
                    row[name] = _unit_name(value)
                else:
                    row[name] = _label(value)
        rows.append(row)
    return rows


def _services(guest_id: str, payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    units = payload["systemd"]
    found: dict[str, dict[str, Any]] = {}
    for item in units.get("installed", []):
        name = _unit_name(item["unit"])
        if name in found:
            raise ValueError("Duplicate installed service identity")
        found[name] = {"schema": DOCUMENT, "kind": "service",
                       "guest": guest_id, "name": name, "origin": "systemd",
                       "installed_state": _label(item.get("state", "unknown")),
                       "reported_state": "unknown", "package_usage": "unknown",
                       "listener_reachability": "UNKNOWN",
                       "evidence_ids": [], "confidence": "guest-local-unverified"}
    for item in units.get("runtime", []):
        name = _unit_name(item["unit"])
        state = _label(item.get("active", "unknown"))
        row = found.setdefault(name, {
            "schema": DOCUMENT, "kind": "service", "guest": guest_id,
            "name": name, "origin": "systemd", "installed_state": "unknown",
            "reported_state": "unknown", "package_usage": "unknown",
            "listener_reachability": "UNKNOWN", "evidence_ids": [],
            "confidence": "guest-local-unverified"})
        if row["reported_state"] != "unknown":
            raise ValueError("Duplicate service runtime identity")
        row["reported_state"] = state
    container_ids = set()
    for item in sorted(payload["docker"].get("containers", []), key=lambda row: row["id"]):
        compose = item.get("compose", {})
        name = ("docker:" + _label(compose["project"]) + "/" +
                _label(compose["service"]) if compose else
                "docker:" + _label(item["id"][:16]))
        if item["id"] in container_ids:
            raise ValueError("Duplicate Docker container identity")
        container_ids.add(item["id"])
        instance = {"id": item["id"], "image_id": item["image_id"],
                    "state": _label(item["state"]),
                    "volumes": [_label(v) for v in item.get("volumes", [])],
                    "networks": [_label(v) for v in item.get("networks", [])]}
        if name in found:
            if not compose or "instances" not in found[name]:
                raise ValueError("Duplicate Docker service identity")
            row = found[name]
            row["instances"].append(instance)
            states = {v["state"] for v in row["instances"]}
            images = {v["image_id"] for v in row["instances"]}
            row["reported_state"] = next(iter(states)) if len(states) == 1 else "mixed"
            row["image_id"] = next(iter(images)) if len(images) == 1 else None
            for field in ("volumes", "networks"):
                row[field] = sorted({v for x in row["instances"] for v in x[field]})
            continue
        found[name] = {
            "schema": DOCUMENT, "kind": "service", "guest": guest_id,
            "name": name, "origin": "docker", "installed_state": "unknown",
            "reported_state": _label(item["state"]), "package_usage": "unknown",
            "image_id": item["image_id"],
            **({"instances": [instance]} if compose else {}),
            "volumes": [_label(v) for v in item.get("volumes", [])],
            "networks": [_label(v) for v in item.get("networks", [])],
            "listener_reachability": "UNKNOWN",
            "backup_restored": "UNKNOWN",
            "evidence_ids": [], "confidence": "guest-local-unverified",
        }
    return found


def _guest_detail(key: str, kind: str, vmid: str, state: str,
                  payload: dict[str, Any] | None, now: datetime,
                  inventory_source: str | None,
                  package_input: dict[str, Any] | None = None) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema": DOCUMENT, "kind": "guest", "guest": key,
        "type": kind, "vmid": vmid, "state": state,
        "evaluation": "UNKNOWN", "collector_trust": "not-live-verified",
        "evidence_ids": [inventory_source] if inventory_source is not None else [],
        "packages": None, "inventory_complete": False,
        "os_platform": None, "os_package_inventory": None,
        "package_assurance": {"vulnerability_status": "unknown-not-evaluated"},
        "coverage": {f"guest_{field}": "not-collected"
                     for field in ("os", "python", "systemd", "docker")},
        "python": {"status": "not-collected", "environments": None},
        "systemd": {"status": "not-collected", "installed": None,
                    "runtime": None, "timers": None, "timer_runtime": None},
        "docker": {"status": "not-collected", "images": None,
                   "containers": None, "volumes": None, "networks": None},
        "services": {},
        "relations": {name: {"status": "unknown", "references": []}
                      for name in ("storage", "network", "backup")},
        "limitations": [
            "No independent live guest/source identity verification",
            "Missing collection does not mean zero installed packages or services",
            "Service runtime state does not prove package runtime use",
            "Listener observation does not prove Internet reachability",
            "Backup metadata does not prove successful restore",
        ],
    }
    if payload is None:
        if package_input is not None:
            raise ValueError("Cannot attach package assessment without guest inventory")
        return doc
    if state != "running":
        raise ValueError("Cannot bind running guest details to non-running inventory")
    checks, _count = _summarize(payload, now=now)
    base_package_input = build_guest_package_input(payload, now=now)
    if package_input is not None:
        # External P0-3 declarations can augment graph/advisory claims only
        # for the exact guest-local package identities and installed versions.
        # A false complete/direct-install claim must never enter the report.
        if (type(package_input) is not dict or
                package_input.get("inventory_complete") is not False or
                type(package_input.get("packages")) is not list):
            raise ValueError("Untrusted package completeness or assessment input")
        def identity(rows: list[dict[str, Any]]) -> dict[tuple[str, str, str], str]:
            return {(r["ecosystem"], r["environment"], r["name"]): r["version"]
                    for r in rows}
        try:
            declared = identity(package_input["packages"])
            observed = identity(base_package_input["packages"])
        except (TypeError, KeyError):
            raise ValueError("Malformed package overlay identities") from None
        if (len(declared) != len(package_input["packages"]) or
                declared != observed or
                package_input.get("unresolved_variants", []) != base_package_input.get("unresolved_variants", []) or
                any(row.get("direct") != "unknown"
                    for row in package_input["packages"])):
            raise ValueError("Cross-guest, version, or direct-use package claim")
        base_package_input = package_input
    assessment = assess_guest_packages(base_package_input)
    # P0-3 owns the package/usage/advisory semantics, including UNKNOWN.
    rows = assessment["packages"]
    for row in rows:
        for field in ("ecosystem", "environment", "name", "installed_version"):
            (_package_name if field == "name" else _label)(row[field])
    systemd = payload["systemd"]
    docker = payload["docker"]
    py = payload["python"]
    doc["coverage"] = dict(zip(
        ("guest_os", "guest_python", "guest_systemd", "guest_docker"), checks[:4]))
    doc["coverage"]["docker_routes"] = dict(zip(
        ("images", "containers", "volumes", "networks"), checks[4:]))
    doc["packages"] = rows
    doc["os_platform"] = {k: _label(v) if v is not None else None
                          for k, v in payload["os"]["platform"].items()} if "platform" in payload["os"] else None
    doc["os_package_inventory"] = _entries(payload["os"]["packages"],
        ("ecosystem", "environment", "name", "version", "architecture"), package_names=True)
    doc["inventory_complete"] = False
    doc["package_assurance"] = {
        "vulnerability_status": assessment["vulnerability_status"],
        "advisory_trust": assessment["advisory_trust"],
        "inventory_status": assessment["inventory_status"],
        "dependency_uncertainties": assessment["dependency_uncertainties"],
        "missing_dependencies": assessment["missing_dependencies"],
        "safe_counts": safe_guest_package_summary(assessment),
        "unresolved_variant_count": len(assessment.get("unresolved_variants", [])),
    }
    doc["python"] = {
        "status": _label(py["status"]),
        "python_version": _label(py["python_version"]) if "python_version" in py else None,
        "environments": [
            {"environment": _label(env["environment"]),
             "status": _label(env["status"]),
             "packages": _entries(env["packages"],
                                  ("ecosystem", "environment", "name", "version"), package_names=True)}
            for env in py["environments"]],
    }
    doc["systemd"] = {
        "status": _label(systemd["status"]),
        "installed": _entries(systemd.get("installed", []), ("unit", "state")),
        "runtime": _entries(systemd.get("runtime", []),
                            ("unit", "load", "active", "sub")),
        "timers": _entries(systemd.get("timers", []), ("unit", "state")),
        "timer_runtime": _entries(systemd.get("timer_runtime", []),
                                  ("unit", "load", "active", "sub")),
    }
    doc["docker"] = {
        "status": _label(docker["status"]),
        "sources": doc["coverage"]["docker_routes"],
        "images": [{"image_id": img["image_id"],
                    "tags": [_label(tag) for tag in img["tags"]]}
                   for img in docker["images"]],
        "containers": [{
            "id": row["id"], "image_id": row["image_id"],
            "state": _label(row["state"]),
            "volumes": [_label(v) for v in row.get("volumes", [])],
            "networks": [_label(v) for v in row.get("networks", [])],
            "compose": {k: _label(v)
                        for k, v in row.get("compose", {}).items()},
        } for row in docker.get("containers", [])],
        "volumes": _entries(docker.get("volumes", []), ("name", "driver")),
        "networks": _entries(docker.get("networks", []), ("name", "driver")),
    }
    # A route that was not observed is never represented as an empty inventory.
    for route in ("images", "containers", "volumes", "networks"):
        if doc["coverage"]["docker_routes"][route] != "observed":
            doc["docker"][route] = None
    doc["services"] = _services(key, payload)
    for package in assessment["packages"]:
        for claim in package["services"]:
            service = doc["services"].get(claim["name"])
            if service is not None:
                service.setdefault("reported_package_claims", []).append({
                    "ecosystem": package["ecosystem"],
                    "environment": package["environment"], "name": package["name"],
                    "installed_version": package["installed_version"],
                    "basis": claim["basis"], "trust": "external-unverified",
                    "package_usage": package["usage"],
                })
    return doc


def build_technical_bundle(
    host_report: dict[str, Any],
    guest_payloads: Mapping[tuple[str, str], dict[str, Any]], *,
    secret: bytes, now: datetime,
    package_inputs: Mapping[tuple[str, str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build private documents from in-process PVE report and P0-2 inventories.

    The payload map must come from an independently authorized transport; no
    HMAC or source verification is claimed by this offline report generator.
    """
    if package_inputs is None:
        package_inputs = {}
    if (type(host_report) is not dict or
            not isinstance(guest_payloads, Mapping) or
            not isinstance(package_inputs, Mapping) or
            type(secret) is not bytes or len(secret) < 32 or
            not isinstance(now, datetime) or now.tzinfo is None):
        raise ValueError("Invalid technical report inputs")
    summary = host_report.get("summary")
    if type(summary) is not dict or type(summary.get("guests")) is not list:
        raise ValueError("Host inventory is missing")
    raw = summary["guests"]
    if (len(raw) > MAX_GUESTS or len(guest_payloads) > MAX_GUESTS or
            len(package_inputs) > MAX_GUESTS):
        raise ValueError("Unbounded host/guest inventory")
    manifest = host_report.get("evidence_manifest", [])
    if type(manifest) is not list:
        raise ValueError("Invalid manifest")
    evidences = set()
    for rec in manifest:
        if (type(rec) is not dict or type(rec.get("id")) is not str or
                re.fullmatch(r"[0-9]{4,8}", rec["id"]) is None or
                rec["id"] in evidences):
            raise ValueError("Duplicate or invalid host evidence reference")
        evidences.add(rec["id"])
    sanitized_host = project_report(host_report, secret)
    guests: dict[str, Any] = {}
    services: dict[str, Any] = {}
    graph = {"nodes": [{"id": "host", "kind": "host"}], "edges": []}
    identities: set[tuple[str, str]] = set()
    guest_refs = []
    for index, row in enumerate(raw):
        if type(row) is not dict:
            raise ValueError("Malformed authoritative host guest")
        kind, vmid = _identity(row.get("type"), str(row.get("vmid")))
        if (kind, vmid) in identities:
            raise ValueError("Duplicate authoritative guest identity")
        identities.add((kind, vmid))
        state = row.get("status")
        if state not in {"running", "stopped", "paused", "suspended"}:
            state = "unknown"
        source = row.get("inventory_source")
        for reference_name in ("inventory_source", "config_evidence",
                               "snapshot_evidence", "pending_evidence",
                               "runtime_evidence"):
            reference = row.get(reference_name)
            if reference is not None and (
                    type(reference) is not str or reference not in evidences):
                raise ValueError("Unresolvable host inventory evidence ID")
        key = kind + ":" + vmid
        payload = guest_payloads.get((kind, vmid))
        doc = _guest_detail(key, kind, vmid, state, payload, now, source,
                            package_inputs.get((kind, vmid)))
        projected = sanitized_host["summary"]["guests"][index]
        doc["pve_inventory"] = projected  # existing portable allowlist/HMAC
        guests[key] = doc
        graph["nodes"].append({"id": key, "kind": "guest", "state": state})
        graph["edges"].append({"from": "host", "to": key,
                               "relation": "inventory-reported-unverified"})
        guest_refs.append({"type": kind, "ref": projected["vmid"],
                           "details": "observed-partial" if payload is not None
                                      else "not-collected"})
        for name, service in doc["services"].items():
            sid = key + "/" + name
            if sid in services:
                raise ValueError("Duplicate service reference")
            services[sid] = service
            graph["nodes"].append({"id": sid, "kind": "service"})
            graph["edges"].append({"from": key, "to": sid,
                                   "relation": "guest-local-reported"})
        if doc["packages"] is not None:
            for package in doc["packages"]:
                identity = "/".join((package["ecosystem"],
                                      package["environment"], package["name"]))
                pid = key + "/package/" + identity
                graph["nodes"].append({"id": pid, "kind": "package"})
                graph["edges"].append({"from": key, "to": pid,
                                       "relation": "installed-reported"})
                for dep in package["dependencies_in_inventory"]:
                    did = key + "/package/" + "/".join(
                        (package["ecosystem"], package["environment"], dep))
                    graph["edges"].append({"from": pid, "to": did,
                                           "relation": "required-dependency-reported"})
    if (any(key not in identities for key in guest_payloads) or
            any(key not in identities for key in package_inputs)):
        raise ValueError("Guest detail not in authoritative PVE inventory")
    host_doc = {
        "schema": DOCUMENT, "kind": "host", "node": sanitized_host["summary"].get("node"),
        "created_at": sanitized_host.get("created_at"),
        "coverage": sanitized_host.get("coverage", {}),
        "metrics": sanitized_host.get("metrics", {}),
        "topology": sanitized_host.get("topology", {"status": "not-collected"}),
        "network_topology": sanitized_host.get(
            "network_topology", {"status": "not-collected"}),
        "findings": sanitized_host.get("findings", []),
        "evidence_manifest": sanitized_host.get("evidence_manifest", []),
        "restore_verified": False,
        "limitations": ["Only reported and discovered host scope; unknown is not healthy",
                        "No offline report proves live guest identity, Internet exposure or restoreability"],
    }
    external = {
        "schema": "pve-deepaudit-technical-safe-summary-v1",
        "guest_count": len(guests), "service_count": len(services),
        "guests_with_private_detail": sum(d["packages"] is not None
                                          for d in guests.values()),
        "guests_unknown": sum(d["evaluation"] == "UNKNOWN" for d in guests.values()),
        "guest_refs": guest_refs,
        "real_host_verified": False,
        "restore_verified": False,
    }
    return _PrivateBundle({
        "schema": SCHEMA, "kind": "system", "created_at": now.isoformat(),
        "host": host_doc, "guests": guests, "services": services,
        "diagram": graph, "external_summary": external,
        "limitations": [
            "No live guest source identity independently verified",
            "Normal, risk and UNKNOWN states retain separate report fields",
            "Missing inventories are UNKNOWN, not empty or healthy",
        ],
    })


def attach_admin_rehearsal(bundle, rehearsal, *, run_id, commit, approval_sha256):
    """Attach only bounded synthetic observations, never promote guest trust.

    Exact identities must be in the authoritative technical inventory.
    Only integer aggregates cross the private report boundary in this
    increment; raw captured text and arbitrary fixture fields never persist.
    """
    from .admin_readonly_runtime import _AdminRehearsal, MAX_CALLS
    from .admin_readonly_projection import MAX_GUESTS
    if type(bundle) is not _PrivateBundle or type(rehearsal) is not _AdminRehearsal:
        raise ValueError("In-process rehearsal required")
    if ("admin_rehearsal" in bundle or
            not re.fullmatch(r"native-[0-9a-f]{32}", run_id) or
            not re.fullmatch(r"[0-9a-f]{40}", commit) or
            not re.fullmatch(r"[0-9a-f]{64}", approval_sha256) or
            rehearsal.get("schema") != "pve-deepaudit-admin-rehearsal-v1" or
            rehearsal.get("proof_level") != "SYNTHETIC_ONLY"):
        raise ValueError("Invalid administrative rehearsal binding")
    safe = rehearsal.get("safe")
    rows = rehearsal.get("private_rows")
    if (type(safe) is not dict or type(rows) is not list or len(rows)>MAX_GUESTS or
            safe.get("native_authenticated_guest_evidence") is not False or
            safe.get("production_execution_enabled") is not False or
            safe.get("restore_verified") is not False or
            type(safe.get("calls")) is not int or not 0<=safe["calls"]<=MAX_CALLS or
            type(safe.get("execution_uncertain")) is not bool or
            type(safe.get("inventory_drift_or_unverified")) is not bool):
        raise ValueError("Invalid administrative rehearsal result")
    projected = {}
    for row in rows:
        if type(row) is not dict:
            raise ValueError("Invalid administrative rehearsal row")
        kind,vmid = _identity(row.get("type"),row.get("vmid"))
        key = kind+":"+vmid
        if key not in bundle["guests"] or key in projected or row.get("status") not in ("partial","unknown") or row.get("native_authenticated_guest_evidence") is not False or row.get("independent_incarnation_verified") is not False:
            raise ValueError("Administrative rehearsal identity or provenance differs")
        obs=row.get("observations")
        if type(obs) is not dict:
            raise ValueError("Invalid administrative observations")
        counts={}
        for field,source in (("packages","packages"),("services","installed"),("runtime_units","runtime"),("timers","timers")):
            section=obs.get("packages" if field=="packages" else "systemd")
            values=section.get(source) if type(section) is dict else None
            count=len(values) if type(values) is list else None
            if count is not None and count>10000:
                raise ValueError("Administrative observation count exceeds bounds")
            counts[field]=count
        projected[key]={"source":"synthetic-admin-rehearsal","status":row["status"],"counts":counts,
                        "live_verified":False,"native_authenticated_guest_evidence":False}
    if set(projected)!=set(bundle["guests"]):
        raise ValueError("Administrative rehearsal must enumerate every discovered guest")
    receipt={"schema":"pve-deepaudit-admin-rehearsal-receipt-v1","run_id":run_id,
             "commit":commit,"approval_sha256":approval_sha256,
             "created_at":bundle["created_at"],"rows":projected,
             "synthetic_calls":safe["calls"],"execution_uncertain":safe["execution_uncertain"],
             "inventory_drift_or_unverified":safe["inventory_drift_or_unverified"],
             "live_verified":False,"native_authenticated_guest_evidence":False,"restore_verified":False}
    bundle["admin_rehearsal"]=receipt
    for key,row in projected.items():
        bundle["guests"][key]["admin_rehearsal"]=row
    return receipt


def admin_rehearsal_coverage(receipt):
    """Synthetic data never counts as a successful live audit."""
    return {"status":"not-collected","attempted":0,"successful":0,
            "evidence_ids":[]}


def _admin_opnsense_detail(p):
    from .admin_readonly_projection import _PACKAGE, _FREEBSD_VERSION
    if type(p) is not dict or set(p)-{"listeners"}!={"kernel_release","architecture","packages","processes","pf"}:
        raise ValueError("Malformed OPNsense observation")
    kernel=_label(p["kernel_release"])
    arch=_label(p["architecture"])
    def counts(row,fields,categories):
        if (type(row) is not dict or set(row)!=fields|{"status","count","rejected","rejection_categories"} or
                row["status"] not in ("observed","partial","unknown") or
                any(type(row[k]) is not int or not 0<=row[k]<=10000 for k in ("count","rejected")) or
                type(row["rejection_categories"]) is not dict or
                set(row["rejection_categories"])-categories or
                any(type(v) is not int or not 1<=v<=10000 for v in row["rejection_categories"].values()) or
                ("ROW_CAP" in row["rejection_categories"] and (row["count"]!=0 or row["rejected"]!=0 or
                    row["rejection_categories"]!={"ROW_CAP":1} or row["status"]!="partial")) or
                ("ROW_CAP" not in row["rejection_categories"] and sum(row["rejection_categories"].values())!=row["rejected"]) or
                (row["status"]=="observed" and (row["rejected"] or row["rejection_categories"])) or
                (row["status"]=="unknown" and (row["count"] or row["rejected"] or row["rejection_categories"]))):
            raise ValueError("Invalid OPNsense projection counters")
    pkg=p["packages"]
    counts(pkg,{"packages","epoch_grammar_recovered"},{"ROW_CAP","PACKAGE_GRAMMAR","DUPLICATE_PACKAGE"})
    if type(pkg["packages"]) is not list or len(pkg["packages"])!=pkg["count"]:
        raise ValueError("OPNsense package rows differ from count")
    names=set()
    for row in pkg["packages"]:
        if (type(row) is not dict or set(row)!={"name","version"} or
                type(row["name"]) is not str or not _PACKAGE.fullmatch(row["name"]) or
                type(row["version"]) is not str or not _FREEBSD_VERSION.fullmatch(row["version"]) or row["name"] in names):
            raise ValueError("Invalid OPNsense package row")
        names.add(row["name"])
    if (len(names&{"opnsense","opnsense-business"})!=1 or
            type(pkg["epoch_grammar_recovered"]) is not int or
            pkg["epoch_grammar_recovered"]!=sum("," in x["version"] for x in pkg["packages"])):
        raise ValueError("OPNsense identity or epoch evidence differs")
    proc=p["processes"]
    counts(proc,{"labels"},{"ROW_CAP","PROCESS_LABEL_GRAMMAR"})
    if (type(proc["labels"]) is not list or len(proc["labels"])!=proc["count"] or
            any(type(v) is not str or not re.fullmatch(r"[0-9a-f]{32}",v) for v in proc["labels"])):
        raise ValueError("Invalid private process HMAC labels")
    pf=p["pf"]
    if (type(pf) is not dict or set(pf)!={"status","enabled","state_entries"} or
            pf["enabled"] is not None and type(pf["enabled"]) is not bool or
            pf["state_entries"] is not None and (type(pf["state_entries"]) is not int or not 0<=pf["state_entries"]<10**12)):
        raise ValueError("Invalid PF counters")
    expected=("observed" if pf["enabled"] is not None and pf["state_entries"] is not None else
              "partial" if pf["enabled"] is not None or pf["state_entries"] is not None else "unknown")
    if pf["status"]!=expected:
        raise ValueError("PF coverage differs from fields")
    result={"kernel_release":kernel,"architecture":arch,"packages":pkg,"processes":proc,"pf":pf}
    if "listeners" in p:
        from .admin_readonly_projection import validate_freebsd_listeners
        result["listeners"]=validate_freebsd_listeners(p["listeners"])
    return result


def _admin_linux_detail(observations):
    """Reproject existing Linux/OPNsense parser fields, never raw command output."""
    if type(observations) is not dict or set(observations)-{"platform","packages","systemd","opnsense","python_system","pbs_local","qga_metadata","linux_metadata","haos_runtime"}:
        raise ValueError("Unknown administrative observation fields")
    out={}
    if "qga_metadata" in observations:
        from .admin_readonly_projection import validate_admin_qga_metadata
        out["qga_metadata"]=validate_admin_qga_metadata(observations["qga_metadata"])
    if "opnsense" in observations:
        if set(observations)-{"opnsense","qga_metadata"}:
            raise ValueError("Mixed administrative platform observations")
        return {**out,"opnsense":_admin_opnsense_detail(observations["opnsense"])}
    if "platform" in observations:
        p=observations["platform"]
        fields=("distribution_id","distribution_version","kernel_release","architecture")
        if type(p) is not dict or set(p)!=set(fields)|{"status"} or p["status"] not in ("partial","observed"):
            raise ValueError("Malformed administrative platform")
        out["platform"]={"status":p["status"],**{k:_label(p[k]) if p[k] is not None else None for k in fields}}
    if "packages" in observations:
        p=observations["packages"]
        if (type(p) is not dict or p.get("manager") not in ("deb","rpm","apk") or
                p.get("status") not in ("observed","partial","partial:package-cap","unavailable","timeout","truncated") or
                type(p.get("packages")) is not list or len(p["packages"])>10000 or
                type(p.get("malformed")) is not int or not 0<=p["malformed"]<=120000 or
                type(p.get("dependency_constraints_partial")) is not bool):
            raise ValueError("Malformed administrative package projection")
        rows=[]
        for item in p["packages"]:
            if (type(item) is not dict or set(item)!={"ecosystem","environment","name","version","architecture","dependencies","direct_install"} or
                    item["ecosystem"]!=p["manager"] or item["environment"]!="os" or item["direct_install"]!="unknown" or
                    type(item["dependencies"]) is not list or len(item["dependencies"])>1000):
                raise ValueError("Unreviewed administrative package row")
            row=_entries([item],("ecosystem","environment","name","version","architecture","direct_install"),package_names=True)[0]
            row["dependencies"]=[_package_name(d) for d in item["dependencies"]]
            rows.append(row)
        out["packages"]={"status":p["status"],"manager":p["manager"],"packages":rows,
                         "malformed":p["malformed"],"dependency_constraints_partial":p["dependency_constraints_partial"]}
    if "systemd" in observations:
        p=observations["systemd"]
        if type(p) is not dict or type(p.get("malformed")) is not int or not 0<=p["malformed"]<=20000:
            raise ValueError("Malformed administrative service projection")
        fields=("unit_files_status","runtime_status","timer_files_status","timer_runtime_status")
        states={"observed","partial","partial:unit-cap","unavailable","timeout","truncated","unknown"}
        if p.get("status") not in states or any(p.get(k) not in states for k in fields):
            raise ValueError("Unreviewed administrative service status")
        service={"status":p["status"],"malformed":p["malformed"],**{k:p[k] for k in fields}}
        for key,keys in (("installed",("unit","state")),("timers",("unit","state")),
                         ("runtime",("unit","load","active","sub")),("timer_runtime",("unit","load","active","sub"))):
            values=p.get(key)
            if type(values) is not list or len(values)>5000:
                raise ValueError("Administrative service inventory exceeds bounds")
            service[key]=_entries(values,keys)
        if type(p.get("failed")) is not list or len(p["failed"])>10000:
            raise ValueError("Malformed administrative failed units")
        service["failed"]=[_unit_name(v) for v in p["failed"]]
        out["systemd"]=service
    if "python_system" in observations:
        from .admin_readonly_projection import project_system_python_packages
        from .policy_generation import canonical
        expected=project_system_python_packages(out.get("packages"))
        if canonical(expected)!=canonical(observations["python_system"]):
            raise ValueError("System interpreter metadata differs from installed packages")
        out["python_system"]=expected
    if "haos_runtime" in observations:
        from .admin_readonly_projection import validate_haos_runtime
        out["haos_runtime"]=validate_haos_runtime(observations["haos_runtime"])
    if "linux_metadata" in observations:
        from .admin_readonly_projection import validate_admin_linux_metadata
        out["linux_metadata"]=validate_admin_linux_metadata(observations["linux_metadata"])
    if "pbs_local" in observations:
        from .admin_readonly_projection import validate_pbs_local_projection
        from .admin_readonly_runtime import _pbs_local_eligible
        p=validate_pbs_local_projection(observations["pbs_local"])
        if not _pbs_local_eligible("lxc",out.get("packages"),out.get("systemd")):
            raise ValueError("Missing local PBS package/service evidence")
        installed=next(x["version"] for x in out["packages"]["packages"] if x["name"]=="proxmox-backup-server")
        if p["versions"]["installed"]!=installed:
            raise ValueError("Local PBS installed version differs from same-target package inventory")
        out["pbs_local"]=p
    return out


def _validate_admin_detail_sources(kind,detail):
    """Bind each projected field to its own reviewed observed operation.

    The separate authenticated route cannot supply an administrative receipt.
    In particular a failed PBS list is not evidence of an observed empty list,
    and blocked HA/Docker candidates are never actual administrative operations.
    """
    from .admin_readonly_runtime import Operation, ApplianceOperation, PBS_RELATION_OPERATIONS
    ops=detail.get("operations")
    obs=detail.get("observations")
    source=detail.get("source")
    linux={op.value for op in Operation}
    pbs={op.value for op in ApplianceOperation if op.value.startswith("pbs-")}
    appliance={op.value for op in (ApplianceOperation.FREEBSD_PACKAGES,
                                  ApplianceOperation.FREEBSD_PROCESSES,ApplianceOperation.FREEBSD_PF,ApplianceOperation.FREEBSD_LISTENERS)}
    if kind not in ("lxc","qemu") or type(ops) is not dict or type(obs) is not dict:
        raise ValueError("Malformed administrative source bindings")
    from .admin_readonly_projection import QGA_METADATA_COMMANDS, LINUX_METADATA_PACKAGES
    permitted=linux|pbs|PBS_RELATION_OPERATIONS if kind=="lxc" else linux|appliance|{"qga-osinfo"}|{"qga-"+cmd for cmd in QGA_METADATA_COMMANDS}
    expected="pve-admin-pct" if kind=="lxc" else "pve-admin-qga"
    if (set(ops)-permitted or any(v not in ("observed","unknown","unavailable","timeout","truncated") for v in ops.values())
            or source not in ("none",expected) or type(detail.get("attempted")) is not bool
            or detail["attempted"]!=bool(ops) or (source=="none" and (ops or obs))
            or (obs and not detail["attempted"])):
        raise ValueError("Unreviewed administrative source or operation")
    def observed(op):
        if ops.get(op)!="observed":
            raise ValueError("Administrative field lacks observed source operation")
    if detail.get("status")=="partial":
        for field,names,prefix in (("linux_metadata",LINUX_METADATA_PACKAGES,""),
                                   ("qga_metadata",QGA_METADATA_COMMANDS,"qga-")):
            if {name for name in names if prefix+name in ops}!=set(obs.get(field,{})):
                raise ValueError("Administrative metadata receipt omits an attempted source")
    if "linux_metadata" in obs:
        packages=obs.get("packages", {})
        if packages.get("manager")!="deb" or packages.get("status")!="observed":
            raise ValueError("Linux metadata lacks installed package evidence")
        installed={p["name"].split(":",1)[0] for p in packages["packages"]}
        for name,item in obs["linux_metadata"].items():
            state=ops.get(name)
            if LINUX_METADATA_PACKAGES[name] not in installed or state is None or (state=="observed")!=(item["status"]=="observed"):
                raise ValueError("Linux metadata lacks matching source operation")
    if "qga_metadata" in obs:
        if kind!="qemu":raise ValueError("QGA metadata source differs")
        for cmd,item in obs["qga_metadata"].items():
            state=ops.get("qga-"+cmd)
            if state is None or (state=="observed")!=(item["status"]=="observed"):
                raise ValueError("QGA metadata lacks matching source operation")
    if "haos_runtime" in obs:
        if (kind!="qemu" or obs.get("platform",{}).get("distribution_id")!="haos" or
                ops.get("qga-osinfo")!="observed" or "linux-service-units" not in ops or
                (ops["linux-service-units"]=="observed")!=(obs["haos_runtime"]["status"]=="partial")):
            raise ValueError("HAOS runtime lacks matching source operation")
    if (detail.get("status")=="partial" and obs.get("platform",{}).get("distribution_id")=="haos" and
            ops.get("qga-osinfo")=="observed" and "linux-service-units" in ops and "haos_runtime" not in obs):
        raise ValueError("HAOS runtime receipt omits attempted source")
    if "platform" in obs:
        p=obs["platform"]
        if p.get("distribution_id")=="haos" and ops.get("qga-osinfo")=="observed":
            if kind!="qemu":raise ValueError("HAOS metadata source differs")
        else:
            observed("linux-kernel")
            # OS metadata can be missing after a completed, denied QGA read.
            if p.get("distribution_id") is not None or p.get("distribution_version") is not None:
                observed("linux-os")
    if "packages" in obs:
        p=obs["packages"]
        op="linux-"+p["manager"]
        if p["status"] in ("observed","partial","partial:package-cap") or p["packages"]:
            observed(op)
    if "systemd" in obs:
        p=obs["systemd"]
        for field,status,op in (("installed","unit_files_status","linux-service-files"),
                                ("runtime","runtime_status","linux-service-units"),
                                ("timers","timer_files_status","linux-timer-files"),
                                ("timer_runtime","timer_runtime_status","linux-timer-units")):
            if p[status] in ("observed","partial","partial:unit-cap") or p[field]:
                observed(op)
    if "opnsense" in obs:
        p=obs["opnsense"]
        observed("linux-kernel")
        observed("freebsd-packages")
        if p["processes"]["status"]!="unknown":observed("freebsd-processes")
        if p["pf"]["status"]!="unknown":observed("freebsd-pf")
        if "listeners" in p and ("freebsd-listeners" not in ops or
                (ops["freebsd-listeners"]=="observed")!=(p["listeners"]["status"]=="observed")):
            raise ValueError("FreeBSD listener source differs")
    if (detail.get("status")=="partial" and "freebsd-listeners" in ops and
            "listeners" not in obs.get("opnsense",{})):
        raise ValueError("FreeBSD listener receipt omits attempted source")
    if "pbs_local" in obs:
        if kind!="lxc":raise ValueError("Local PBS source differs")
        p=obs["pbs_local"]
        observed("pbs-installed")
        observed("pbs-installed-final")
        v=p["versions"]
        if v["apt_installed"] is not None or v["candidate"] is not None:
            observed("pbs-candidate")
        if v["cli_package_reported"] is not None or v["cli_running_reported"] is not None:
            observed("pbs-versions")
        if p["datastores"]["status"]!="unknown":observed("pbs-datastores")
        for name,job in p["jobs"].items():
            if job["status"]!="unknown":observed("pbs-"+name)
        if p["history"]["status"]!="unknown":observed("pbs-history")
        if p["local_relation"]["status"]=="LOCAL_RELATION_CORROBORATED":
            observed("pbs-datastores")
            for op in PBS_RELATION_OPERATIONS:observed(op)


def _admin_subscope_status(detail,guest):
    """Reuse existing verified envelope data, without promoting admin provenance."""
    verified=guest.get("guest_source",{}).get("source_status")=="verified"
    running=guest.get("state")=="running"
    py=guest.get("python",{})
    docker=guest.get("docker",{})
    python_status=("existing-authenticated-observation" if verified and type(py.get("environments")) is list
        else "blocked-unapproved-environment-roots" if running else "not-collected")
    docker_status=("existing-authenticated-observation" if verified and any(type(docker.get(k)) is list and
            guest.get("coverage",{}).get("docker_routes",{}).get(k) in ("observed","partial")
            for k in ("images","containers","volumes","networks"))
        else "blocked-activation-unverified" if running else "not-collected")
    return {"docker_status":docker_status,"python_environment_status":python_status,
            "pbs_local_status":"partial" if "pbs_local" in detail.get("observations",{}) else "not-collected"}


def _validate_admin_observation_receipt(receipt,run_id,guest_keys,*,before_persistence=False):
    from .admin_readonly_runtime import MAX_CALLS, DYNAMIC_MAX_CALLS, admin_collection_completion
    v3=type(receipt) is dict and receipt.get("schema")=="pve-deepaudit-admin-observation-receipt-v3"
    v2=v3 or (type(receipt) is dict and receipt.get("schema")=="pve-deepaudit-admin-observation-receipt-v2")
    extra=({"completion"} if v2 else set()) | ({"capacity","inventory_calls"} if v3 else set())
    if (type(receipt) is not dict or set(receipt)!={"schema","commit","run_id","approval_sha256","observed_at","rows",
            "calls","inventory_stable","execution_uncertain","collection_stopped","native_authenticated_guest_evidence","remote_pbs_tls_acl_verified","restore_verified"}|extra or
            receipt["schema"] not in ("pve-deepaudit-admin-observation-receipt-v1","pve-deepaudit-admin-observation-receipt-v2","pve-deepaudit-admin-observation-receipt-v3") or receipt["run_id"]!=run_id or
            type(run_id) is not str or not re.fullmatch(r"native-[0-9a-f]{32}",run_id) or
            type(receipt["commit"]) is not str or not re.fullmatch(r"[0-9a-f]{40}",receipt["commit"]) or
            type(receipt["approval_sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}",receipt["approval_sha256"]) or
            type(receipt["calls"]) is not int or not 0<=receipt["calls"]<=(DYNAMIC_MAX_CALLS if v3 else MAX_CALLS) or
            type(receipt["inventory_stable"]) is not bool or type(receipt["execution_uncertain"]) is not bool or
            type(receipt["collection_stopped"]) is not bool or
            (not receipt["collection_stopped"] and
             (not receipt["inventory_stable"] or receipt["execution_uncertain"])) or
            any(receipt[k] is not False for k in ("native_authenticated_guest_evidence","remote_pbs_tls_acl_verified","restore_verified")) or
            type(receipt["rows"]) is not dict or set(receipt["rows"])!=set(guest_keys)):
        raise ValueError("Malformed administrative observation receipt")
    observed_at=receipt["observed_at"]
    if type(observed_at) is not str or len(observed_at)>64 or datetime.fromisoformat(observed_at).tzinfo is None:
        raise ValueError("Administrative observation time missing")
    for row in receipt["rows"].values():
        if (type(row) is not dict or set(row)!={"source","status","attempted","evidence_ids","inventory_evidence_ids","detail_sha256"}|({"outcome"} if v2 else set())|({"target_calls"} if v3 else set()) or
                row["source"] not in ("none","pve-admin-pct","pve-admin-qga") or row["status"] not in ("unknown","partial") or
                type(row["attempted"]) is not bool or
                (row["status"]=="partial" and (not row["attempted"] or not receipt["inventory_stable"])) or
                (row["attempted"] and row["source"]=="none") or
                type(row["evidence_ids"]) is not list or len(row["evidence_ids"])!=(0 if before_persistence else 1) or
                type(row["inventory_evidence_ids"]) is not list or len(row["inventory_evidence_ids"])>4 or
                any(type(i) is not str or not re.fullmatch(r"[0-9]{4,8}",i) for i in row["inventory_evidence_ids"]) or
                len(set(row["inventory_evidence_ids"]))!=len(row["inventory_evidence_ids"]) or
                (row["attempted"] and not row["inventory_evidence_ids"]) or
                bool(set(row["evidence_ids"])&set(row["inventory_evidence_ids"])) or
                any(type(i) is not str or not re.fullmatch(r"[0-9]{4,8}",i) for i in row["evidence_ids"]) or
                len(set(row["evidence_ids"]))!=len(row["evidence_ids"]) or
                (not before_persistence and row["attempted"] and not row["evidence_ids"]) or
                type(row["detail_sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}",row["detail_sha256"])):
            raise ValueError("Malformed administrative target receipt")
        if v2 and (row["outcome"] not in ("bounded-complete","incomplete","not-applicable") or
                (row["outcome"]=="bounded-complete" and row["status"]!="partial") or
                (row["outcome"]=="not-applicable" and (row["attempted"] or row["source"]!="none"))):
            raise ValueError("Malformed administrative target outcome")
    if v2 and receipt["completion"]!=admin_collection_completion((row["outcome"] for row in receipt["rows"].values()),
            inventory_stable=receipt["inventory_stable"],execution_uncertain=receipt["execution_uncertain"],
            collection_stopped=receipt["collection_stopped"]):
        raise ValueError("Administrative collection completion differs")
    if v3:_validate_admin_capacity_receipt(receipt,receipt["rows"])
    all_ids=[eid for row in receipt["rows"].values() for eid in row["evidence_ids"]]
    if len(set(all_ids))!=len(all_ids):
        raise ValueError("Administrative receipt evidence ID reused")
    return receipt


def _validate_admin_capacity_receipt(receipt,rows):
    from .admin_readonly_runtime import validate_admin_capacity
    capacity=validate_admin_capacity(receipt.get("capacity"),rows)
    inv=receipt.get("inventory_calls")
    if (type(inv) is not int or not 0<=inv<=4 or (receipt.get("inventory_stable") is True and inv!=4) or
            type(receipt.get("calls")) is not int or receipt["calls"]>capacity["max_calls"] or
            any(type(row.get("target_calls")) is not int or not 0<=row["target_calls"]<=capacity["targets"][key]["calls"]
                for key,row in rows.items()) or receipt["calls"]!=inv+sum(row["target_calls"] for row in rows.values())):
        raise ValueError("Administrative capacity receipt totals differ")
    return capacity


def _admin_evidence_payload(run_id,key,row):
    from .policy_generation import digest
    return {"source":row["source"],"status":row["status"],"attempted":row["attempted"],
            "source_sha256":digest({"run_id":run_id,"target":key,
                                    "detail_sha256":row["detail_sha256"],
                                    "inventory_evidence_ids":row["inventory_evidence_ids"]})}


def _validate_pbs_relation_uniqueness(detail,seen):
    """One storage reference cannot bind to two guest receipts in one run."""
    pbs=detail["observations"].get("pbs_local")
    if pbs is None:
        return
    for link in pbs["local_relation"]["links"]:
        ref=link["storage_ref"]
        if ref in seen:
            raise ValueError("Ambiguous PBS storage relation across guest receipts")
        seen.add(ref)


def attach_admin_observation(bundle,observation,*,run_id,store):
    """Keep local privileged observations distinct from authenticated envelopes."""
    from .admin_readonly_runtime import (_AdminLiveObservation, Operation, ApplianceOperation,
        PBS_RELATION_OPERATIONS, TARGET_FAILURE_REASONS, admin_target_outcome, admin_collection_completion,
        validate_admin_capacity, admin_accounted_outcome)
    from .admin_readonly_projection import QGA_METADATA_COMMANDS
    from .policy_generation import digest
    v3=type(observation) is _AdminLiveObservation and observation.get("schema")=="pve-deepaudit-admin-observation-v3"
    v2=v3 or (type(observation) is _AdminLiveObservation and observation.get("schema")=="pve-deepaudit-admin-observation-v2")
    if (type(bundle) is not _PrivateBundle or type(observation) is not _AdminLiveObservation or
            "admin_observation" in bundle or "admin_rehearsal" in bundle or
            observation.get("schema") not in ("pve-deepaudit-admin-observation-v1","pve-deepaudit-admin-observation-v2","pve-deepaudit-admin-observation-v3") or observation.get("run_id")!=run_id or
            type(observation.get("rows")) is not list or len(observation["rows"])>256):
        raise ValueError("Invalid in-process administrative observation")
    if store.path.name!=run_id:
        raise ValueError("Administrative evidence store differs from run")
    capacity=validate_admin_capacity(observation.get("capacity"),bundle["guests"]) if v3 else None
    summary={}
    pending={}
    pbs_relation_refs=set()
    for row in observation["rows"]:
        if type(row) is not dict:
            raise ValueError("Malformed administrative target")
        kind,vmid=_identity(row.get("type"),row.get("vmid"))
        key=kind+":"+vmid
        if key not in bundle["guests"] or key in summary or row.get("state")!=bundle["guests"][key]["state"] or row.get("native_authenticated_guest_evidence") is not False or row.get("independent_incarnation_verified") is not False:
            raise ValueError("Administrative target identity differs")
        ops=row.get("operations")
        if (type(ops) is not dict or set(ops)-({op.value for op in Operation}|{op.value for op in (ApplianceOperation.FREEBSD_PACKAGES,ApplianceOperation.FREEBSD_PROCESSES,ApplianceOperation.FREEBSD_PF,ApplianceOperation.FREEBSD_LISTENERS)}|{op.value for op in ApplianceOperation if op.value.startswith("pbs-")}|PBS_RELATION_OPERATIONS|{"qga-osinfo"}|{"qga-"+cmd for cmd in QGA_METADATA_COMMANDS}) or
                any(state not in ("observed","unknown","unavailable","timeout","truncated") for state in ops.values()) or
                type(row.get("attempted")) is not bool or row["attempted"]!=bool(ops) or
                (row["attempted"] and row["state"]!="running")):
            raise ValueError("Administrative operation receipt differs")
        expected_source="pve-admin-pct" if kind=="lxc" else "pve-admin-qga"
        if row.get("source") not in ("none",expected_source):
            raise ValueError("Administrative route type mismatch")
        reasons={"candidate-only","not-running-or-unverified","locked","route-stopped","target-unverified",
            "qga-capability-unverified","non-linux-or-platform-unverified","bounded-linux-observation-only",
            "bounded-opnsense-observation-only","freebsd-appliance-unverified","haos-cli-activation-unverified",
            "unsupported-linux-distribution","execution-uncertain","budget-or-wrapper-stop",
            "target-drift-or-unverified","inventory-drift-or-unverified"}
        if v2:
            reasons |= TARGET_FAILURE_REASONS
        if row.get("reason") not in reasons:
            raise ValueError("Unregistered administrative reason")
        detail={"source":row["source"],"status":row["status"],"reason":row["reason"],
                "attempted":row["attempted"],"operations":dict(ops),
                "observations":_admin_linux_detail(row["observations"]),
                "independent_incarnation_verified":False,"native_authenticated_guest_evidence":False}
        _validate_admin_detail_sources(kind,detail)
        _validate_pbs_relation_uniqueness(detail,pbs_relation_refs)
        detail.update(_admin_subscope_status(detail,bundle["guests"][key]))
        if "pbs_local" in detail["observations"] and (kind!="lxc" or row["source"]!="pve-admin-pct" or ops.get(ApplianceOperation.PBS_INSTALLED.value)!="observed"):
            raise ValueError("Local PBS route proof missing")
        if "opnsense" in detail["observations"] and (kind!="qemu" or row["source"]!="pve-admin-qga" or ops.get(ApplianceOperation.FREEBSD_PACKAGES.value)!="observed"):
            raise ValueError("OPNsense route proof missing")
        if detail["observations"] and not row["attempted"]:
            raise ValueError("Unattempted administrative observations")
        if v3:
            detail["execution"]=row.get("execution")
            outcome=admin_accounted_outcome({**detail,"type":kind,"state":row["state"]},capacity["targets"][key])
        refs=list(bundle["guests"][key]["evidence_ids"])
        summary[key]={"source":row["source"],"status":row["status"],"attempted":row["attempted"],
                      "inventory_evidence_ids":refs,"evidence_ids":[],"detail_sha256":digest(detail)}
        if v3:
            summary[key]["outcome"]=outcome
            summary[key]["target_calls"]=detail["execution"]["calls"]
        elif v2:
            summary[key]["outcome"]=admin_target_outcome({**detail,"type":kind,"state":row["state"]})
        pending[key]=detail
    if set(pending)!=set(bundle["guests"]):
        raise ValueError("Administrative target receipts must enumerate every guest")
    # Validate the complete projection and receipt before writing any receipt evidence.
    receipt={k:observation.get(k) for k in ("commit","run_id","approval_sha256","observed_at",
        "calls","inventory_stable","execution_uncertain","collection_stopped","native_authenticated_guest_evidence","remote_pbs_tls_acl_verified","restore_verified")}
    receipt.update(schema=("pve-deepaudit-admin-observation-receipt-v3" if v3 else
        "pve-deepaudit-admin-observation-receipt-v2" if v2 else "pve-deepaudit-admin-observation-receipt-v1"),rows=summary)
    if v3:
        receipt.update(capacity=capacity,inventory_calls=observation["inventory_calls"])
    if v2:
        receipt["completion"]=observation["completion"]
    _validate_admin_observation_receipt(receipt,run_id,bundle["guests"],before_persistence=True)
    if v3:
        existing_ids={item["id"] for item in store.records}
        if any(not set(row["inventory_evidence_ids"])<=existing_ids for row in summary.values()):
            raise ValueError("Administrative inventory evidence missing before persistence")
    from .direct_evidence import record_direct
    for key,row in summary.items():
        payload=_admin_evidence_payload(run_id,key,row)
        # Outer status is receipt projection success, never guest command
        # success. The inner status and attempted flag preserve uncertainty.
        recorded=record_direct(store,"admin-observation","admin-target-receipt",
            ["admin-projected-observation"],"ok",json.dumps(payload,sort_keys=True),
            "",0,0.0,4096)
        row["evidence_ids"]=[recorded["id"]]
        bundle["guests"][key]["admin_observation"]=pending[key]
    _validate_admin_observation_receipt(receipt,run_id,bundle["guests"])
    bundle["admin_observation"]=receipt
    return receipt


def admin_observation_coverage(receipt):
    """Only projected aggregate coverage; no raw identifiers or details."""
    rows=list(receipt["rows"].values())
    attempted=sum(r["attempted"] for r in rows)
    successful=sum(r["status"]=="partial" for r in rows)
    refs=sorted({i for r in rows for i in r["evidence_ids"]})
    coverage={"status":"partial" if successful else "unavailable" if attempted else "not-collected",
              "attempted":attempted,"successful":successful,"evidence_ids":refs}
    if receipt.get("schema") in ("pve-deepaudit-admin-observation-receipt-v2","pve-deepaudit-admin-observation-receipt-v3"):
        coverage["unverified_count"]=sum(r["outcome"]=="incomplete" for r in rows)
        if not successful and (coverage["unverified_count"] or receipt["completion"]=="STOPPED"):
            coverage["status"]="unavailable"
    return coverage


def _json_section(lines: list[str], title: str, data: Any) -> None:
    """Preserve already validated/projection-safe structure in private Markdown."""
    lines.extend(["", "## " + _markdown(title), "", "```json",
                  json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False),
                  "```", ""])


def render_technical_markdown(doc: dict[str, Any]) -> str:
    """Material technical reference, with provenance and uncertainty visible."""
    kind = doc.get("kind", "unknown")
    lines = ["# PVE DeepAudit — " + _markdown(kind) + " technical report", "",
             "**SOURCE_READY / SYNTHETIC_VERIFIED does not mean LIVE_VERIFIED.**", ""]
    if kind == "system":
        lines.extend(["## Whole-system topology", "",
                      "Reported host/guest/service/package edges only; no inferred exposure.", "",
                      "```mermaid", "flowchart TD"])
        indexes = {v["id"]: i for i, v in enumerate(doc["diagram"]["nodes"])}
        for edge in doc["diagram"]["edges"]:
            lines.append(f"  n{indexes[edge['from']]} --> n{indexes[edge['to']]}")
        lines.extend(["```", "", "## Guest inventory", ""])
        for ident, detail in doc["guests"].items():
            lines.append("- " + _markdown(ident) + ": " +
                         _markdown(detail["state"]) + " / " +
                         _markdown(detail["coverage"]["guest_os"]) +
                         "; technical detail in guests/*.json and *.md")
        lines.extend(["", "## Service inventory", ""])
        for name, detail in doc["services"].items():
            lines.append("- " + _markdown(name) + ": " +
                         _markdown(detail["reported_state"]) +
                         " (reported; package usage unverified)")
        _json_section(lines, "Reference graph and source semantics", doc["diagram"])
        if doc.get("document_layout") == SYSTEM_INDEX_LAYOUT:
            lines.extend(["system.json contains the bounded topology and document index; "
                          "exact guest and service details are in the referenced component "
                          "JSON and Markdown files.", ""])
        else:
            lines.extend(["Complete machine-readable host configuration and all guest "
                          "details are in system.json; host and per-component files "
                          "retain their separate evidence fields.", ""])
    elif kind == "host":
        _json_section(lines, "Host coverage and observation scope", doc["coverage"])
        _json_section(lines, "Host configuration and measured diagnostic fields",
                      doc["metrics"])
        _json_section(lines, "Disk and volume topology", doc["topology"])
        _json_section(lines, "Network topology", doc["network_topology"])
        _json_section(lines, "Normal, risk and UNKNOWN findings", doc["findings"])
        _json_section(lines, "Existing evidence manifest", doc["evidence_manifest"])
        lines.extend(["Backup restore verified: NO (not tested)", ""])
    elif kind == "guest":
        lines.extend(["## Identity and coverage", "",
                      "Guest: " + _markdown(doc["guest"]) + "; state: " +
                      _markdown(doc["state"]) + "; overall evaluation: UNKNOWN",
                      "No independent live-guest identity attestation.", ""])
        _json_section(lines, "PVE configuration, pending and runtime information",
                      doc["pve_inventory"])
        _json_section(lines, "Per-source coverage (missing is not zero)",
                      doc["coverage"])
        if "transport" in doc:
            _json_section(lines, "Authenticated transport outcome", doc["transport"])
        lines.extend(["", "## Exact installed package versions", ""])
        if doc["packages"] is None:
            lines.append("UNKNOWN / not-collected (not an empty inventory).")
        else:
            lines.extend(["| Ecosystem | Environment | Name | Version | Direct declaration | Use |",
                          "|---|---|---|---|---|---|"])
            for item in doc["packages"]:
                lines.append("| " + " | ".join(_markdown(item[k]) for k in
                    ("ecosystem", "environment", "name", "installed_version",
                     "direct_declared", "usage")) + " |")
            _json_section(lines, "Package dependencies, reverse links and source claims",
                          doc["packages"])
        _json_section(lines, "Guest OS platform", doc.get("os_platform"))
        _json_section(lines, "Exact OS package observations (including unresolved variants)",
                      doc.get("os_package_inventory"))
        _json_section(lines, "Authenticated guest source receipt", doc.get("guest_source"))
        _json_section(lines, "Python interpreters, venv/pipx/Conda observations",
                      doc["python"])
        _json_section(lines, "systemd installation, runtime and timers",
                      doc["systemd"])
        _json_section(lines, "Docker images, containers, Compose, networks, volumes",
                      doc["docker"])
        _json_section(lines, "Claim-limited package/advisory assessment",
                      doc["package_assurance"])
        _json_section(lines, "Cross-component storage, network and backup relations",
                      doc["relations"])
        lines.extend(["", "## Observed or reported services", ""])
        if not doc["services"]:
            lines.append("UNKNOWN / no verified service attribution.")
        for name, service in doc["services"].items():
            lines.append("- " + _markdown(name) + ": " +
                         _markdown(service["reported_state"]) +
                         "; package runtime use unverified")
        _json_section(lines, "Available evidence IDs", doc["evidence_ids"])
    elif kind == "service":
        lines.extend(["## Location and identity", "",
                      "Service: " + _markdown(doc["name"]) +
                      "; guest: " + _markdown(doc["guest"]),
                      "Origin: " + _markdown(doc["origin"]),
                      "Reported installation: " + _markdown(doc["installed_state"]),
                      "Reported runtime: " + _markdown(doc["reported_state"]),
                      "Package usage: " + _markdown(doc["package_usage"]),
                      "Internet reachability: UNKNOWN",
                      "Backup restore: UNKNOWN", ""])
        _json_section(lines, "Related declared packages, versions and evidence basis",
                      doc.get("reported_package_claims", []))
        _json_section(lines, "Source fields and unknowns", doc)
    else:
        lines.extend(["Status: UNKNOWN", ""])
    if "admin_rehearsal" in doc:
        _json_section(lines, "Synthetic administrative rehearsal (NOT live evidence)", doc["admin_rehearsal"])
    if "admin_observation" in doc:
        _json_section(lines, "PVE local administrative observation (not authenticated guest evidence)", doc["admin_observation"])
    lines.extend(["", "## Limitations", "",
                  "- Source claims are not independent actual runtime verification.",
                  "- Missing collections are not confirmed empty, patched, inactive or normal.",
                  "- Package installation, process usage, listener reachability, security backports and successful restore are separate claims.",
                  "- Evidence IDs are only retained when supplied by the host manifest.", ""])
    return "\n".join(lines)

def _writer(path: Path, body: str) -> None:
    data = body.encode("utf-8")
    if len(data) > MAX_OUTPUT:
        raise ValueError("Private technical artifact exceeds size cap")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(data)


def write_technical_bundle(folder: Path, bundle: dict[str, Any]) -> None:
    """Only write validated in-process bundle to an existing owner-only root."""
    if type(bundle) is not _PrivateBundle or bundle.get("schema") != SCHEMA:
        raise ValueError("Unverified technical report bundle")
    folder = Path(folder)
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Existing owner-only report directory required")
    info = folder.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise PermissionError("Technical reports require owner-only 0700 directory")
    # The existing embedded layout remains the default. For large audits,
    # remove only redundant copies of the already separate component documents.
    # Their exact data and the entire topology are retained, not truncated.
    system_doc = bundle
    system_body = json.dumps(bundle, ensure_ascii=False, indent=2, allow_nan=False)
    if len(system_body.encode("utf-8")) > MAX_OUTPUT:
        system_body = json.dumps(bundle, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(system_body.encode("utf-8")) > MAX_OUTPUT:
        system_doc = {**bundle, "document_layout": SYSTEM_INDEX_LAYOUT,
                      "guests": {}, "services": {}}
        for key, detail in bundle["guests"].items():
            item = {"state": detail["state"], "coverage": detail["coverage"],
                    "document": "guests/" + key.replace(":", "-") + ".json"}
            if "transport" in detail:
                item["transport"] = detail["transport"]
            system_doc["guests"][key] = item
        for key, detail in bundle["services"].items():
            slug = re.sub(r"[^A-Za-z0-9-]+", "-", key).strip("-")
            system_doc["services"][key] = {"reported_state": detail["reported_state"],
                                           "document": "services/" + slug + ".json"}
        system_body = json.dumps(system_doc, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    docs: list[tuple[str, str, dict[str, Any]]] = [
        ("system", "system", system_doc),
        ("host", "host", bundle["host"]),
    ]
    docs.extend(("guests", key.replace(":", "-"), value)
                for key, value in bundle["guests"].items())
    names: set[str] = set()
    for key, value in bundle["services"].items():
        slug = re.sub(r"[^A-Za-z0-9-]+", "-", key).strip("-")
        if not slug or slug in names:
            raise ValueError("Ambiguous service report path")
        names.add(slug)
        docs.append(("services", slug, value))
    prepared: list[tuple[Path, str]] = []
    total = 0
    for section, name, doc in docs:
        directory = folder if section in ("system", "host") else folder / section
        for ext, body in (("json", system_body if section == "system" else json.dumps(
                              doc, ensure_ascii=False, indent=2, allow_nan=False)),
                          ("md", render_technical_markdown(doc))):
            size = len(body.encode("utf-8"))
            total += size
            if size > MAX_OUTPUT or total > MAX_BUNDLE_OUTPUT:
                raise ValueError("Private technical report exceeds verifier size budget")
            path = directory / (name + "." + ext)
            if path.exists() or path.is_symlink():
                raise FileExistsError("Technical report would overwrite existing file")
            prepared.append((path, body))
    for sub in ("guests", "services"):
        dest = folder / sub
        if dest.is_symlink():
            raise ValueError("Symlink report subdirectory")
        if not dest.exists():
            dest.mkdir(mode=0o700)
        if (not dest.is_dir() or dest.stat().st_uid != os.geteuid() or
                stat.S_IMODE(dest.stat().st_mode) != 0o700):
            raise PermissionError("Private report subdirectory is not owner-only")
    for path, body in prepared:
        _writer(path, body)


def technical_digest(run: Path) -> str:
    """Digest the exact private technical inventory and guest import receipt.

    Names stay in process. No file list or private contents enter the portable
    report, only this digest. Local integrity, not remote authenticity.
    """
    from .safeio import read_regular_bounded
    run = Path(run).absolute()
    folder = run / "technical"
    for directory in (run, folder, folder / "guests", folder / "services",
                      run / "metadata"):
        meta = directory.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or
                stat.S_IMODE(meta.st_mode) != 0o700):
            raise ValueError("Untrusted Native report directory")
    paths = [run / "metadata/guest-import.json"]
    for item in folder.iterdir():
        if item.name in {"guests", "services"}:
            paths.extend(item.iterdir())
        elif item.name in {"system.json", "system.md", "host.json", "host.md"}:
            paths.append(item)
        else:
            raise ValueError("Unexpected Native technical entry")
    if len(paths) > 20000 or len(paths) < 5:
        raise ValueError("Invalid Native technical inventory size")
    system = json.loads(read_regular_bounded(folder / "system.json", 20_000_000))
    if (type(system) is not dict or system.get("schema") != SCHEMA or
            type(system.get("guests")) is not dict or type(system.get("services")) is not dict):
        raise ValueError("Malformed Native technical inventory")
    admin_receipt = system.get("admin_rehearsal")
    if admin_receipt is not None:
        if (type(admin_receipt) is not dict or admin_receipt.get("schema")!="pve-deepaudit-admin-rehearsal-receipt-v1" or
                admin_receipt.get("run_id")!=run.name or admin_receipt.get("live_verified") is not False or
                admin_receipt.get("native_authenticated_guest_evidence") is not False or admin_receipt.get("restore_verified") is not False or
                type(admin_receipt.get("rows")) is not dict or set(admin_receipt["rows"])!=set(system["guests"])):
            raise ValueError("Invalid administrative rehearsal receipt")
    live_receipt=system.get("admin_observation")
    if live_receipt is not None:
        if admin_receipt is not None:
            raise ValueError("Mixed synthetic/live administrative receipt")
        _validate_admin_observation_receipt(live_receipt,run.name,system["guests"])
    layout = system.get("document_layout")
    if layout not in (None, SYSTEM_INDEX_LAYOUT):
        raise ValueError("Unknown Native technical document layout")
    index = {}
    expected = {"metadata/guest-import.json", "technical/system.json",
                "technical/system.md", "technical/host.json", "technical/host.md"}
    for kind, keys in (("guests", system["guests"]), ("services", system["services"])):
        for key in keys:
            slug = key.replace(":", "-") if kind == "guests" else re.sub(r"[^A-Za-z0-9-]+", "-", key).strip("-")
            if not re.fullmatch(r"[A-Za-z0-9-]{1,240}", slug):
                raise ValueError("Invalid private report name")
            if layout == SYSTEM_INDEX_LAYOUT:
                detail = keys[key]
                fields = {"state", "coverage"} if kind == "guests" else {"reported_state"}
                if kind == "guests" and type(detail) is dict and "transport" in detail:
                    fields.add("transport")
                reference = kind + "/" + slug + ".json"
                if (type(detail) is not dict or set(detail) != fields | {"document"} or
                        detail["document"] != reference):
                    raise ValueError("Invalid indexed technical document reference")
                index["technical/" + reference] = (detail, fields)
            for ext in ("json", "md"):
                name = "technical/" + kind + "/" + slug + "." + ext
                if name in expected:
                    raise ValueError("Duplicate private report name")
                expected.add(name)
    if {p.relative_to(run).as_posix() for p in paths} != expected:
        raise ValueError("Native technical inventory incomplete or unexpected")
    rows, total = [], 0
    pbs_relation_refs=set()
    for path in sorted(paths):
        meta = path.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or
                meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600):
            raise ValueError("Untrusted Native report artifact")
        total += meta.st_size
        if total > 128_000_000:
            raise ValueError("Native report verification size budget exceeded")
        data = read_regular_bounded(path, 20_000_000, require_private=True, require_single_link=True)
        relative = path.relative_to(run).as_posix()
        if relative in index:
            summary, fields = index[relative]
            detail = json.loads(data)
            if type(detail) is not dict or any(detail.get(field) != summary[field] for field in fields):
                raise ValueError("Indexed technical summary differs from component")
        if relative.startswith("technical/guests/") and relative.endswith(".json"):
            detail=json.loads(data)
            if admin_receipt is not None:
                guest_key=detail.get("guest")
                if guest_key not in admin_receipt["rows"] or detail.get("admin_rehearsal")!=admin_receipt["rows"][guest_key]:
                    raise ValueError("Administrative rehearsal receipt differs from guest document")
            elif "admin_rehearsal" in detail:
                raise ValueError("Administrative rehearsal receipt missing")
            if live_receipt is not None:
                from .policy_generation import digest
                key=detail.get("guest")
                row=live_receipt["rows"].get(key)
                admin=detail.get("admin_observation")
                if (type(row) is not dict or type(admin) is not dict or
                        digest(admin)!=row["detail_sha256"] or detail.get("evidence_ids")!=row["inventory_evidence_ids"] or
                        any(admin.get(k)!=row[k] for k in ("source","status","attempted")) or
                        admin.get("native_authenticated_guest_evidence") is not False or
                        admin.get("independent_incarnation_verified") is not False or
                        (layout is None and system["guests"][key].get("admin_observation")!=admin)):
                    raise ValueError("Administrative observation receipt differs from component")
                if (_admin_linux_detail(admin.get("observations"))!=admin.get("observations") or
                        any(admin.get(k)!=v for k,v in _admin_subscope_status(admin,detail).items())):
                    raise ValueError("Administrative detail or separate route status differs")
                _validate_admin_detail_sources(detail.get("type"),admin)
                if live_receipt["schema"]=="pve-deepaudit-admin-observation-receipt-v3":
                    from .admin_readonly_runtime import admin_accounted_outcome
                    if (relative!="technical/guests/"+key.replace(":","-")+".json" or
                            detail.get("type")!=key.split(":")[0] or
                            detail.get("state")!=system["guests"][key].get("state")):
                        raise ValueError("Administrative component target identity differs")
                    if (row["outcome"]!=admin_accounted_outcome({**admin,"type":detail.get("type"),"state":detail.get("state")},live_receipt["capacity"]["targets"][key]) or
                            row["target_calls"]!=admin["execution"]["calls"]):
                        raise ValueError("Administrative execution receipt differs from verified detail")
                elif live_receipt["schema"]=="pve-deepaudit-admin-observation-receipt-v2":
                    from .admin_readonly_runtime import admin_target_outcome
                    if row["outcome"]!=admin_target_outcome({**admin,"type":detail.get("type"),"state":detail.get("state")}):
                        raise ValueError("Administrative target outcome differs from verified detail")
                _validate_pbs_relation_uniqueness(admin,pbs_relation_refs)
                if "pbs_local" in admin["observations"] and (detail.get("type")!="lxc" or
                        admin.get("source")!="pve-admin-pct" or admin.get("operations",{}).get("pbs-installed")!="observed"):
                    raise ValueError("Invalid local PBS receipt target")
                eid=row["evidence_ids"][0]
                evidence=json.loads(read_regular_bounded(run/"evidence"/(eid+".json"),1_000_000,
                    require_private=True,require_single_link=True))
                if (type(evidence) is not dict or evidence.get("id")!=eid or
                        evidence.get("category")!="admin-observation" or
                        evidence.get("name")!="admin-target-receipt" or
                        evidence.get("argv")!=["admin-projected-observation","projection=direct-evidence-v1"] or
                        evidence.get("status")!="ok" or evidence.get("returncode")!=0 or
                        evidence.get("probe_type")!="direct-admin-projected-observation" or
                        evidence.get("stderr")!="" or evidence.get("truncated") is not False or
                        json.loads(evidence.get("stdout"))!=_admin_evidence_payload(run.name,key,row)):
                    raise ValueError("Administrative receipt evidence differs from target projection")
            elif "admin_observation" in detail:
                raise ValueError("Administrative observation receipt missing")
        rows.append((relative, len(data), hashlib.sha256(data).hexdigest()))
    return hashlib.sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()
