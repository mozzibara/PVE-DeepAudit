"""Offline evidence hash and reference integrity verification.

Local hashes alone do not authenticate a mutable report. Use attest.py with an
independently stored secret when synchronized report/evidence tampering matters.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any
from .portable_persistence import REPORT_FIELDS, HMAC_TOKEN
from .safeio import read_regular_bounded


def _safe_diagnostic_field(field: Any) -> str:
    """Offline verification must never echo an untrusted report key/path."""
    if isinstance(field, str) and (
            field in REPORT_FIELDS or HMAC_TOKEN.fullmatch(field)):
        return field
    return "[dynamic]"



def verify_run(run_dir: Path, *, require_native: bool = False,
               expected_report: bytes | None = None,
               require_family: str | None = None,
               require_guest_tls: bool = False) -> dict[str, Any]:
    if require_native and require_family is not None:
        raise ValueError("Full and targeted integrity scopes are exclusive")
    requested = run_dir.expanduser()
    if requested.is_symlink():
        raise ValueError("Refusing symlinked audit directory")
    root = requested.resolve(strict=True)
    report_path = root / "report.json"
    evidence_dir = root / "evidence"
    if report_path.is_symlink() or evidence_dir.is_symlink() or not evidence_dir.is_dir():
        raise ValueError("Refusing symlinked/missing report or evidence directory")
    if not report_path.is_file() or report_path.stat().st_size > 20_000_000:
        raise ValueError("Invalid or oversized report.json")
    try:
        raw = read_regular_bounded(report_path, 20_000_000, require_single_link=require_native or require_family is not None)
        if expected_report is not None and raw != expected_report:
            raise ValueError("Report snapshot mismatch")
        report = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return {"ok": False, "verified": 0, "problems": ["Invalid report snapshot"],
                "note": "Saved data integrity only. For externally anchored authenticity use verify-attestation."}
    if not isinstance(report, dict) or not isinstance(report.get("evidence_manifest"), list):
        raise ValueError("Invalid audit report manifest")
    expected_types = {
        "findings": list, "coverage": dict, "summary": dict,
        "metrics": dict, "topology": dict, "network_topology": dict,
        "adapters": list,
    }
    for field, expected_type in expected_types.items():
        if field in report and not isinstance(report[field], expected_type):
            raise ValueError(f"Malformed report: {field} must be {expected_type.__name__}")
    if not isinstance(report.get("summary", {}).get("guests", []), list):
        raise ValueError("Malformed guest inventory")
    if not isinstance(report.get("metrics", {}).get("disks", []), list):
        raise ValueError("Malformed disk metrics")
    if len(report["evidence_manifest"]) > 100_000:
        raise ValueError("Excessive evidence manifest entries")
    problems: list[str] = []
    identifiers: set[str] = set()
    for index, entry in enumerate(report["evidence_manifest"]):
        if not isinstance(entry, dict):
            problems.append(f"manifest[{index}]: not an object")
            continue
        eid = str(entry.get("id", ""))
        rel = str(entry.get("path", ""))
        digest = str(entry.get("sha256", ""))
        if (not re.fullmatch(r"[0-9]{4,}", eid) or eid in identifiers or
                rel != f"evidence/{eid}.json" or
                not re.fullmatch(r"[0-9a-f]{64}", digest)):
            problems.append(f"manifest[{index}]: duplicate/invalid ID, path or digest")
            continue
        identifiers.add(eid)
        evidence_file = evidence_dir / f"{eid}.json"
        if evidence_file.is_symlink() or not evidence_file.is_file():
            problems.append(f"{eid}: evidence missing or symlink")
            continue
        if evidence_file.stat().st_size > 1_000_000:
            problems.append(f"{eid}: evidence unexpectedly large")
            continue
        try:
            data = read_regular_bounded(evidence_file, 1_000_000, require_single_link=require_native or require_family is not None)
        except (ValueError, OSError):
            problems.append(f"{eid}: unsafe evidence file")
            continue
        if hashlib.sha256(data).hexdigest() != digest:
            problems.append(f"{eid}: SHA-256 mismatch")
            continue
        try:
            body = json.loads(data)
            if not isinstance(body, dict) or any(
                body.get(field) != entry.get(field)
                for field in ("id", "status", "category", "name", "returncode",
                              "probe_type", "failure_kind")
            ):
                problems.append(f"{eid}: evidence metadata disagrees with manifest")
            elif any(k in body or k in entry for k in ("probe_type", "failure_kind")):
                from .diagnostic_labels import valid_probe_type, valid_failure_kind
                if not (valid_probe_type(entry.get("probe_type")) and
                        valid_failure_kind(entry.get("failure_kind"))):
                    problems.append(f"{eid}: invalid diagnostic metadata")
        except (ValueError, TypeError):
            problems.append(f"{eid}: invalid JSON body")
    actual = {
        obj.name for obj in evidence_dir.iterdir()
        if obj.is_file() or obj.is_symlink()
    }
    expected = {f"{eid}.json" for eid in identifiers}
    for name in sorted(actual - expected):
        problems.append("Unlisted evidence file (name withheld)")
    for name in sorted(expected - actual):
        problems.append(f"Missing evidence file: {name}")
    def check_ref(raw: Any, origin: str) -> None:
        if not isinstance(raw, str) or raw not in identifiers:
            # Canonical evidence references are intentionally public run-local
            # IDs; do not suppress them in offline integrity diagnostics.
            # Arbitrary caller supplied labels remain withheld.
            safe_ref = (raw if isinstance(raw, str) and
                        re.fullmatch(r"[0-9]{4,8}", raw) else "[withheld]")
            problems.append(f"{origin}: invalid or missing evidence ID {safe_ref}")
    for index, finding in enumerate(report.get("findings", [])):
        if not isinstance(finding, dict) or not isinstance(finding.get("evidence_ids"), list):
            problems.append(f"finding[{index}]: malformed finding references")
            continue
        for eid in finding["evidence_ids"]:
            check_ref(eid, f"finding[{index}]")
    for area, value in report.get("coverage", {}).items():
        if not isinstance(value, dict):
            problems.append(f"coverage[{_safe_diagnostic_field(area)}]: malformed")
            continue
        if not isinstance(value.get("evidence_ids", []), list):
            problems.append(f"coverage[{_safe_diagnostic_field(area)}]: malformed evidence references")
            continue
        for eid in value.get("evidence_ids", []):
            check_ref(eid, f"coverage[{_safe_diagnostic_field(area)}]")
    for index, guest in enumerate(report.get("summary", {}).get("guests", [])):
        if not isinstance(guest, dict):
            problems.append(f"guest[{index}]: malformed")
            continue
        for name in ("config_evidence", "snapshot_evidence", "inventory_source"):
            if guest.get(name):
                check_ref(guest[name], f"guest[{index}].{name}")
        internal = guest.get("internal_evidence", [])
        if not isinstance(internal, list):
            problems.append(f"guest[{index}]: internal evidence must be a list")
        else:
            for eid in internal:
                check_ref(eid, f"guest[{index}].internal")
    metrics = report.get("metrics", {})
    for index, disk in enumerate(metrics.get("disks", [])):
        if isinstance(disk, dict) and disk.get("evidence_id"):
            check_ref(disk["evidence_id"], f"disk[{index}]")
    for name in ("storages", "pressure", "osquery_packages", "compliance_profiles"):
        items = metrics.get(name, [])
        if not isinstance(items, list):
            problems.append(f"metrics[{name}]: expected a list")
            continue
        for index, entry in enumerate(items):
            if not isinstance(entry, dict):
                problems.append(f"metrics[{name}][{index}]: malformed")
            elif entry.get("evidence_id"):
                check_ref(entry["evidence_id"], f"metrics[{name}][{index}]")
    for name in ("vcpu_allocation", "cluster", "mdraid", "docker", "pbs_readonly", "system_counters", "host_config_integrity", "management_tls_remote", "backup_history_quality", "resilience"):
        obj = metrics.get(name, {})
        if not isinstance(obj, dict):
            problems.append(f"metrics[{name}]: expected an object")
            continue
        if obj.get("evidence_id"):
            check_ref(obj["evidence_id"], f"metrics[{name}]")
        if "evidence_ids" in obj:
            if not isinstance(obj["evidence_ids"], list):
                problems.append(f"metrics[{name}].evidence_ids: malformed")
            else:
                for eid in obj["evidence_ids"]:
                    check_ref(eid, f"metrics[{name}]")
        collections = ("arrays",) if name == "mdraid" else (
            "sources", "containers") if name == "docker" else ()
        for category in collections:
            entries = obj.get(category, [])
            if not isinstance(entries, list):
                problems.append(f"metrics[{name}].{category}: malformed")
                continue
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    problems.append(f"metrics[{name}].{category}[{index}]: malformed")
                elif entry.get("evidence_id"):
                    check_ref(entry["evidence_id"], f"metrics[{name}].{category}[{index}]")
    # Cross-version integrity: v0.5.12+ added nested P0/P1 diagnostic
    # metrics that were never included in the legacy fixed metric-name list.
    # Validate *every* explicit evidence_id(s) link, including nested guests,
    # backup log samples and future metric objects. Do not recursively treat
    # arbitrary "id" values as evidence IDs.
    checked_nodes = [0]
    def check_metric_links(value: Any, origin: str, depth: int = 0) -> None:
        checked_nodes[0] += 1
        if checked_nodes[0] > 100_000 or depth > 32:
            if checked_nodes[0] == 100_001 or depth == 33:
                problems.append("metrics: evidence-reference validation budget exceeded")
            return
        if isinstance(value, dict):
            for field, sub in value.items():
                target = f"{origin}.{_safe_diagnostic_field(field)}"
                if field == "evidence_id":
                    if sub not in (None, ""):
                        check_ref(sub, target)
                elif field == "evidence_ids":
                    if not isinstance(sub, list):
                        problems.append(f"{target}: evidence_ids must be a list")
                    else:
                        for index, eid in enumerate(sub):
                            check_ref(eid, f"{target}[{index}]")
                else:
                    check_metric_links(sub, target, depth + 1)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                check_metric_links(item, f"{origin}[{index}]", depth + 1)

    check_metric_links(metrics, "metrics")
    topology = report.get("topology", {})
    if isinstance(topology, dict):
        if not isinstance(topology.get("evidence_ids", []), list):
            problems.append("topology: malformed evidence references")
        for eid in topology.get("evidence_ids", []) if isinstance(topology.get("evidence_ids", []), list) else []:
            check_ref(eid, "topology")
    network = report.get("network_topology", {})
    if isinstance(network, dict):
        refs = network.get("evidence_ids", [])
        if not isinstance(refs, list):
            problems.append("network_topology: malformed evidence references")
        else:
            for eid in refs:
                check_ref(eid, "network_topology")
    for index, adapter in enumerate(report.get("adapters", [])):
        if not isinstance(adapter, dict):
            problems.append(f"adapter[{index}]: malformed")
        elif adapter.get("evidence_id"):
            check_ref(adapter["evidence_id"], f"adapter[{index}]")
    # Native coverage binds the private technical artifacts and receipt into
    # report.json (and thus an optional external report HMAC). Reject an
    # incomplete technical subtree even if the portable evidence is valid.
    native = report.get("coverage", {}).get("guest-inventory")
    technical = root / "technical"
    # Old offline P0 fixtures may contain private technical documents without
    # a Native binding. Verify their portable rendering, not those documents.
    # Native execution MUST require the binding out of band, even when an
    # attacker removed every in-report Native marker and the technical tree.
    targeted_guest = isinstance(native, dict) and native.get("scope") == "authenticated-targeted-guest-inventory"
    native_declared = isinstance(native, dict) and not targeted_guest and (
        "source_sha256" in native or
        native.get("scope") == "authenticated-guest-inputs-only-not-complete-discovery")
    admin_declared=isinstance(report.get("coverage"),dict) and any(k in report["coverage"] for k in ("admin-rehearsal","admin-observation"))
    if require_native or native_declared or admin_declared or technical.exists() or technical.is_symlink():
        try:
            from .technical_reports import technical_digest
            from .reports import render_markdown, render_html
            import hmac
            if technical.is_symlink() or not technical.is_dir():
                raise ValueError("Invalid technical directory")
            if require_native or native_declared or admin_declared:
                expected = native["source_sha256"]
                if (type(expected) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected) or
                        not hmac.compare_digest(expected, technical_digest(root))):
                    raise ValueError("Native technical digest mismatch")
            system_doc=json.loads(read_regular_bounded(technical/"system.json",20_000_000,require_private=True,require_single_link=True))
            admin_receipt=system_doc.get("admin_rehearsal")
            admin_coverage=report.get("coverage",{}).get("admin-rehearsal")
            if (admin_receipt is None)!=(admin_coverage is None):
                raise ValueError("Administrative rehearsal coverage binding missing")
            if admin_receipt is not None:
                from .technical_reports import admin_rehearsal_coverage
                if admin_coverage!=admin_rehearsal_coverage(admin_receipt):
                    raise ValueError("Administrative rehearsal coverage promotion")
            live_receipt=system_doc.get("admin_observation")
            live_coverage=report.get("coverage",{}).get("admin-observation")
            if (live_receipt is None)!=(live_coverage is None):
                raise ValueError("Administrative observation coverage binding missing")
            if live_receipt is not None:
                from .technical_reports import admin_observation_coverage,_validate_admin_observation_receipt
                _validate_admin_observation_receipt(live_receipt,root.name,system_doc["guests"])
                if live_coverage!=admin_observation_coverage(live_receipt):
                    raise ValueError("Administrative observation coverage differs")
            for name, rendered in (("report.md", render_markdown(report)),
                                   ("report.html", render_html(report))):
                if read_regular_bounded(root / name, 20_000_000, require_private=True, require_single_link=require_native or require_family is not None) != rendered.encode("utf-8"):
                    raise ValueError("Native portable rendering mismatch")
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            problems.append("Native technical/report integrity failed")
    if require_guest_tls and (require_family != "guests" or not targeted_guest):
        problems.append("Required targeted guest receipt missing")
    if targeted_guest:
        try:
            from .guest_evidence_import import COVERAGE_SCHEMA, TRANSPORT_STATUSES, TRANSPORT_ATTEMPTED
            raw = read_regular_bounded(root / "metadata/guest-import.json", 8_000_000,
                                       require_private=True, require_single_link=True)
            receipt = json.loads(raw)
            rows = receipt["items"]
            if type(rows) is not list or len(rows) > 4096 or any(type(row) is not dict for row in rows):
                raise ValueError("Invalid targeted guest rows")
            observed = sum(row["status"] == "partial" and row["source_status"] == "verified" for row in rows)
            attempted = len(rows)
            if any("transport_status" in row or "transport_attempted" in row for row in rows):
                for row in rows:
                    code = row.get("transport_status")
                    if (type(code) is not str or code not in TRANSPORT_STATUSES or
                            type(row.get("transport_attempted")) is not bool or
                            row["transport_attempted"] != (code in TRANSPORT_ATTEMPTED) or
                            (code == "verified-partial") != (row["status"] == "partial" and
                                                              row["source_status"] == "verified")):
                        raise ValueError("Invalid targeted transport outcome")
                attempted = sum(row["transport_attempted"] for row in rows)
            if (receipt["schema"] != COVERAGE_SCHEMA or len(rows)>4096 or
                    hashlib.sha256(raw).hexdigest() != native["source_sha256"] or
                    native["successful"] != observed or native["attempted"] != (attempted if rows else None) or
                    native["status"] != ("partial" if observed else "not-collected")):
                raise ValueError("Targeted guest receipt mismatch")
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            problems.append("Targeted guest receipt integrity failed")
    if require_family is not None:
        try:
            from .autonomous_runtime import ACTIONS, NATIVE_FAMILY_DEPENDENCIES
            from .reports import render_markdown, render_html
            expected_areas = {"autonomous-readonly", "autonomous-" + require_family}
            if require_family in NATIVE_FAMILY_DEPENDENCIES:
                expected_areas.add("autonomous-inventory")
            if targeted_guest and require_family == "guests":
                expected_areas.add("guest-inventory")
            if (require_family not in ACTIONS or set(report.get("coverage", {})) != expected_areas
                    or report.get("read_only_policy") is not True or technical.exists() or technical.is_symlink()
                    or report["coverage"]["autonomous-readonly"]["status"] not in {"partial", "unavailable"}):
                raise ValueError("Targeted family scope mismatch")
            for name, rendered in (("report.md", render_markdown(report)), ("report.html", render_html(report))):
                if read_regular_bounded(root/name, 20_000_000, require_private=True,
                        require_single_link=True) != rendered.encode("utf-8"):
                    raise ValueError("Targeted report rendering mismatch")
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            problems.append("Native targeted report integrity failed")
    return {
        "ok": not problems,
        "verified": len(identifiers),
        "problems": problems,
        "note": "Saved data integrity only. For externally anchored authenticity use verify-attestation.",
    }
