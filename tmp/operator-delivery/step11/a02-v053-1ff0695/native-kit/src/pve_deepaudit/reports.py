"""Portable HTML/Markdown/JSON reports with escaped, evidence-linked findings."""
from __future__ import annotations

from collections import Counter
from html import escape
import os
import json
from pathlib import Path
import re
from typing import Any
from .portable_persistence import project_report


def _markdown(value: Any) -> str:
    clean = escape(str(value), quote=False).replace("\n", " ").replace("\r", " ")
    return re.sub(r"([\\\u0060*_{}\[\]()#+.!|~-])", lambda m: "\\" + m.group(0), clean)


def _evidence_link(eid: Any) -> str:
    value = str(eid)
    if re.fullmatch(r"[0-9]{4,}", value):
        return f'<a href="evidence/{value}.json">{escape(value)}</a>'
    return escape(value)


def _coverage_number(value: Any) -> str:
    """A missing, boolean or invalid counter is UNKNOWN, not numeric zero."""
    return str(value) if type(value) is int and value >= 0 else "?"


def render_markdown(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    findings = report.get("findings", [])
    coverage = report.get("coverage", {})
    counts = Counter(str(f.get("severity", "unknown")) for f in findings)
    lines = [
        "# PVE DeepAudit report", "",
        f"UTC: {_markdown(report.get('created_at', '?'))}", "",
        f"Node: {_markdown(summary.get('node', 'unknown'))}", "",
        f"Guests discovered: {len(summary.get('guests', []))}", "",
        f"Critical: {counts['critical']} · Warning: {counts['warning']} · "
        f"Unknown: {counts['unknown']}", "",
        "**Coverage complete describes attempted probes only, not exhaustive health.**", "",
        "## Findings", "",
    ]
    for f in findings:
        ids = ", ".join(map(str, f.get("evidence_ids", [])))
        lines.append(
            f"- **{_markdown(f.get('severity', 'unknown')).upper()}** "
            f"[{_markdown(f.get('rule_id', 'unclassified'))}] "
            f"{_markdown(f.get('title', 'Finding'))} "
            f"({_markdown(f.get('target', 'host'))}): {_markdown(f.get('detail', ''))} "
            f"(evidence: {_markdown(ids)})")
    if not findings:
        lines.append("No triggered findings. This does **not** establish system health.")
    lines.extend(["", "## Coverage", "",
                  "| Area | Status | Successful / attempted | Unverified probes |",
                  "| --- | --- | --- | --- |"])
    for name, item in coverage.items():
        missing = ", ".join(map(str, item.get("unverified", [])))
        lines.append(f"| {_markdown(name)} | {_markdown(item.get('status', 'unknown'))} | "
                     f"{_coverage_number(item.get('successful'))} / {_coverage_number(item.get('attempted'))} | "
                     f"{_markdown(missing or '-')} |")
    lines.extend(["", "## Guest inventory and internal inspection", ""])
    for guest in summary.get("guests", []):
        lines.append(
            f"- {_markdown(guest.get('type'))}/{_markdown(guest.get('vmid'))} "
            f"({_markdown(guest.get('status', 'unknown'))}): "
            f"{_markdown(guest.get('internal_probe', 'not checked'))}")
    disks = report.get("metrics", {}).get("disks", [])
    lines.extend(["", "## Disk health snapshots", "",
                  "| Device | Model | Firmware | RPM | Power-on h | Power cycles | Bus | SMART | ATA 5 / 197 / 198 | SCSI defects | Evidence |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
    for disk in disks:
        attrs = disk.get("ata_attributes", {})
        numbers = " / ".join(str(attrs.get(n, "?")) for n in ("5", "197", "198"))
        lines.append(
            f"| {_markdown(disk.get('device'))} | {_markdown(disk.get('model', ''))} | "
            f"{_markdown(disk.get('firmware', '?'))} | {_markdown(disk.get('rotation_rpm', '?'))} | "
            f"{_markdown(disk.get('power_on_hours', '?'))} | {_markdown(disk.get('power_cycle_count', '?'))} | "
            f"{_markdown(disk.get('transport'))} | {_markdown(disk.get('smart_status'))} | "
            f"{_markdown(numbers)} | {_markdown(disk.get('scsi', {}).get('grown_defect_list', '?'))} | "
            f"{_markdown(disk.get('evidence_id'))} |")
    storages = report.get("metrics", {}).get("storages", [])
    lines.extend(["", "## PVE storage capacity snapshots", "",
                  "| Storage | Node | Status | Used / total bytes | Usage % | Evidence |",
                  "| --- | --- | --- | --- | --- | --- |"])
    for item in storages:
        capacity = (f"{item.get('used_bytes', '?')} / {item.get('total_bytes', '?')}"
                    if item.get("status") == "observed" else "unverified")
        lines.append(
            f"| {_markdown(item.get('storage'))} | {_markdown(item.get('node'))} | "
            f"{_markdown(item.get('status'))} | {_markdown(capacity)} | "
            f"{_markdown(item.get('usage_pct') if item.get('usage_pct') is not None else '?')} | "
            f"{_markdown(item.get('evidence_id'))} |")
    docker = report.get("metrics", {}).get("docker", {})
    if isinstance(docker, dict):
        lines.extend(["", "## Docker service inventory (observed only)", "",
                      f"Status: {_markdown(docker.get('status', 'not-collected'))}", "",
                      "| Origin | Container | Image | State | Health | Exit | Evidence |",
                      "| --- | --- | --- | --- | --- | --- | --- |"])
        for item in docker.get("containers", []):
            lines.append(
                f"| {_markdown(item.get('source', ''))} | {_markdown(item.get('name', ''))} | "
                f"{_markdown(item.get('image', '?'))} | {_markdown(item.get('state', 'unknown'))} | "
                f"{_markdown(item.get('health', 'unknown'))} | "
                f"{_markdown(item.get('exit_code') if item.get('exit_code') is not None else '?')} | "
                f"{_markdown(item.get('evidence_id', ''))} |")
        lines.append("Docker health is a Docker ps observation, not proof of an expected restart policy.")
    topology = report.get("topology", {})
    lines.extend(["", "## Storage topology (observed only)", "",
                  f"State: {_markdown(topology.get('status', 'unavailable'))}",
                  f"Devices: {len(topology.get('nodes', []))}, links: {len(topology.get('edges', []))}, "
                  f"md arrays: {len(topology.get('arrays', []))}",
                  "This is inferred from lsblk/udev/mdstat, not a guarantee of physical topology.", ""])
    network = report.get("network_topology", {})
    pbs = report.get("metrics", {}).get("pbs_readonly", {})
    history = report.get("metrics", {}).get("backup_history_quality", {})
    archive = report.get("metrics", {}).get("host_config_integrity", {})
    counters = report.get("metrics", {}).get("system_counters", {})
    lines.extend(["", "## Network adjacency (metadata-only)", "",
        f"State: {_markdown(network.get('status', 'unavailable'))}; "
        f"node interfaces: {len(network.get('interfaces', []))}; "
        f"guest NICs: {len(network.get('guest_links', []))}; "
        f"links: {len(network.get('edges', []))}.",
        "IP/MAC omitted; VLAN and end-to-end packet reachability not tested.", "",
        "## PBS optional GET observation", "",
        f"Status: {_markdown(pbs.get('status', 'not-collected'))}; "
        f"permission-scoped job groups: {len(pbs.get('jobs', {}))}.",
        "Job lists are not independent verify/restore proof.", "",
        "## Backup collection quality", "",
        f"Status: {_markdown(history.get('status', 'not-collected'))}; "
        f"visible tasks: {_markdown(history.get('visible_vzdump_tasks', '?'))}; "
        f"incomplete reasons: {_markdown(', '.join(history.get('reasons', [])) or 'none observed')}.",
        "The bounded 90-day history can never establish lifetime completeness.", "",
        "## Host config archive integrity", "",
        f"Status: {_markdown(archive.get('status', 'not-collected'))}; "
        f"hashed archive files: {len(archive.get('archives', []))}.",
        "Checksum identity does not prove restoreability or independent offsite storage.", "",
        "## Kernel cumulative counters", "",
        f"Status: {_markdown(counters.get('status', 'not-collected'))}; "
        f"interfaces: {len(counters.get('interfaces', {}))}; "
        f"stable disk identities: {len(counters.get('disks', {}))}.",
        "Counter rates require two reports, and identical NIC names can be reused.", ""])
    lines.extend(["", "## Limitations", "",
                  "- Errors, missing probes, skipped and truncated evidence are not healthy states.",
                  "- Backups reported as completed still require independent integrity/restore verification.",
                  "- Disk standby requests are best-effort; some USB bridges may still wake drives.",
                  "- Guest internal inspection is limited by guest-agent and opt-in policies.",
                  "- Evidence may contain operational metadata. Keep the run folder private.", ""])
    return "\n".join(lines)


def render_html(report: dict[str, Any]) -> str:
    esc = lambda value: escape(str(value), quote=True)
    findings = report.get("findings", [])
    severity = Counter(str(x.get("severity", "unknown")) for x in findings)
    finding_rows = "\n".join(
        "<tr><td>" + esc(f.get("severity", "")) + "</td><td>" +
        esc(f.get("rule_id", "unclassified")) + "</td><td>" +
        esc(f.get("target", "host")) + "</td><td>" +
        esc(f.get("title", "")) + "</td><td>" +
        esc(f.get("detail", "")) + "</td><td>" +
        ", ".join(_evidence_link(i) for i in f.get("evidence_ids", [])) +
        "</td></tr>" for f in findings)
    cov_rows = "\n".join(
        "<tr><td>" + esc(name) + "</td><td>" +
        esc(row.get("status", "")) + "</td><td>" +
        _coverage_number(row.get("successful")) + "/" + _coverage_number(row.get("attempted")) +
        "</td><td>" + esc(", ".join(map(str, row.get("unverified", [])))) +
        "</td></tr>" for name, row in report.get("coverage", {}).items())
    guests = "\n".join(
        "<tr><td>" + esc(g.get("type")) + "</td><td>" + esc(g.get("vmid")) +
        "</td><td>" + esc(g.get("status")) + "</td><td>" +
        esc(g.get("internal_probe", "")) + "</td></tr>"
        for g in report.get("summary", {}).get("guests", []))
    disk_rows = "\n".join(
        "<tr><td>" + esc(d.get("device", "")) + "</td><td>" +
        esc(d.get("model", "")) + "</td><td>" + esc(d.get("firmware", "")) +
        "</td><td>" + esc(d.get("rotation_rpm", "?")) + "</td><td>" +
        esc(d.get("power_on_hours", "?")) + "</td><td>" +
        esc(d.get("power_cycle_count", "?")) + "</td><td>" +
        esc(d.get("transport", "")) + "</td><td>" +
        esc(d.get("smart_status", "unknown")) + "</td><td>" +
        esc(str(d.get("ata_attributes", {}).get("197", "?"))) + "</td><td>" +
        esc(d.get("scsi", {}).get("grown_defect_list", "?")) +
        "</td><td>" + _evidence_link(d.get("evidence_id", "")) + "</td></tr>"
        for d in report.get("metrics", {}).get("disks", []))
    storage_rows = "\n".join(
        "<tr><td>" + esc(item.get("storage", "")) + "</td><td>" +
        esc(item.get("node", "")) + "</td><td>" + esc(item.get("status", "unknown")) +
        "</td><td>" + esc(item.get("used_bytes")) + "</td><td>" +
        esc(item.get("total_bytes")) + "</td><td>" +
        esc(item.get("usage_pct")) + "</td><td>" +
        _evidence_link(item.get("evidence_id", "")) + "</td></tr>"
        for item in report.get("metrics", {}).get("storages", []))
    docker = report.get("metrics", {}).get("docker", {})
    docker_rows = "\n".join(
        "<tr><td>" + esc(x.get("source", "")) + "</td><td>" +
        esc(x.get("name", "")) + "</td><td>" + esc(x.get("image", "")) +
        "</td><td>" + esc(x.get("state", "")) + "</td><td>" +
        esc(x.get("health", "unknown")) + "</td><td>" +
        esc(x.get("exit_code") if x.get("exit_code") is not None else "?") +
        "</td><td>" + _evidence_link(x.get("evidence_id", "")) + "</td></tr>"
        for x in (docker.get("containers", []) if isinstance(docker, dict) else []))
    docker_status = esc(docker.get("status", "not-collected") if isinstance(docker, dict) else "not-collected")
    topology = report.get("topology", {})
    network = report.get("network_topology", {})
    pbs = report.get("metrics", {}).get("pbs_readonly", {})
    history = report.get("metrics", {}).get("backup_history_quality", {})
    network_summary = (
        "Status: " + esc(network.get("status", "unavailable")) +
        "; interfaces: " + str(len(network.get("interfaces", []))) +
        "; guest NICs: " + str(len(network.get("guest_links", []))) +
        "; links: " + str(len(network.get("edges", []))))
    pbs_summary = ("Status: " + esc(pbs.get("status", "not-collected")) +
                   "; job groups: " + str(len(pbs.get("jobs", {}))))
    history_summary = ("Status: " + esc(history.get("status", "not-collected")) +
                       "; visible tasks: " + esc(history.get("visible_vzdump_tasks", "?")))
    topology_summary = (f"Observed block nodes: {len(topology.get('nodes', []))}; "
                        f"relationships: {len(topology.get('edges', []))}; "
                        f"status: {esc(topology.get('status', 'unavailable'))}")
    css = """body{font:15px system-ui,sans-serif;max-width:1300px;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#223246}
h1,h2{color:#253957} table{border-collapse:collapse;width:100%;margin:1rem 0 2rem;overflow-wrap:anywhere}
td,th{border:1px solid #ccd4df;padding:.6rem;text-align:left;vertical-align:top}
th{background:#e9eff6}tr:nth-child(even){background:#f7f9fb}
.notice{border-left:3px solid #4f6590;padding:.5rem 1rem;background:#f4f6fa}
small{color:#586474}a{color:#1859a9}"""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>PVE DeepAudit</title><style>' + css + '</style></head><body>'
        '<h1>PVE DeepAudit</h1>'
        '<p>Node: ' + esc(report.get("summary", {}).get("node", "unknown")) +
        ' · UTC: ' + esc(report.get("created_at", "?")) + '</p>'
        '<div class="notice"><strong>Critical: ' + str(severity["critical"]) +
        ' · Warning: ' + str(severity["warning"]) + ' · Unknown: ' +
        str(severity["unknown"]) + '</strong><p>Probe completion is not proof of full system health.</p></div>'
        '<h2>Findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Target</th>'
        '<th>Finding</th><th>Detail</th><th>Evidence</th></tr></thead><tbody>' +
        finding_rows + '</tbody></table>'
        '<h2>Coverage</h2><table><thead><tr><th>Area</th><th>Status</th>'
        '<th>Success/attempt</th><th>Unverified</th></tr></thead><tbody>' +
        cov_rows + '</tbody></table>'
        '<h2>Guests</h2><table><thead><tr><th>Kind</th><th>ID</th><th>State</th>'
        '<th>Internal</th></tr></thead><tbody>' + guests + '</tbody></table>'
        '<h2>Disk SMART</h2><table><thead><tr><th>Device</th><th>Model</th>'
        '<th>Firmware</th><th>RPM</th><th>Power-on h</th><th>Power cycles</th>'
        '<th>Transport</th><th>Health</th><th>Pending sector count</th><th>SCSI defects</th><th>Evidence</th>'
        '</tr></thead><tbody>' + disk_rows + '</tbody></table>'
        '<h2>PVE storage capacity</h2><table><thead><tr><th>Storage</th><th>Node</th>'
        '<th>Status</th><th>Used bytes</th><th>Total bytes</th><th>Usage %</th><th>Evidence</th>'
        '</tr></thead><tbody>' + storage_rows + '</tbody></table>'
        '<h2>Docker service inventory (observed only)</h2><p>Status: ' + docker_status +
        '</p><table><thead><tr><th>Origin</th><th>Container</th><th>Image</th>' +
        '<th>State</th><th>Health</th><th>Exit</th><th>Evidence</th></tr></thead><tbody>' +
        docker_rows + '</tbody></table>' +
        '<small>Docker ps observations do not verify restart policies or full guest internals.</small>' +
        '<h2>Storage topology</h2><p>' + topology_summary + '</p>'
        '<small>Inferred topology, not proof of physical connections. Review original evidence.</small>' +
        '<h2>Network topology</h2><p>' + network_summary + '</p>' +
        '<small>IP/MAC omitted; VLAN forwarding not independently tested.</small>' +
        '<h2>PBS job observation</h2><p>' + pbs_summary + '</p>' +
        '<small>Permission-scoped GETs are not restore proofs.</small>' +
        '<h2>Backup history collection</h2><p>' + history_summary + '</p>' +
        '<small>90-day bounded history is not lifetime-complete.</small>'
        '</body></html>'
    )


def write_reports(folder: Path, report: dict[str, Any],
                  *, secret: bytes | None = None,
                  trusted_manifest: list[dict[str, Any]] | None = None) -> None:
    """Project before any of the three report formats reaches a file.

    No pattern-only scrub or renderer is a confidentiality boundary.  Caller
    data must pass semantic field allowlists and the run-private HMAC projector
    even when this function is invoked independently of cli.scan().
    """
    sanitized = project_report(report, secret, trusted_manifest=trusted_manifest)
    # Pre-render every representation first. Any projection/serialization or
    # rendering failure happens before a single report artifact is created.
    contents = (
        ("report.json", json.dumps(sanitized, ensure_ascii=False,
                                   indent=2, allow_nan=False)),
        ("report.md", render_markdown(sanitized)),
        ("report.html", render_html(sanitized)),
    )
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Report destination must be an existing non-symlink directory")
    for name, content in contents:
        target = folder / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(content)
