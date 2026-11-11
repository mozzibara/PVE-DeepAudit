"""Portable JSON, Markdown and self-contained HTML reporting."""
from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any
import json


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# PVE DeepAudit report", "",
        f"UTC: {report['created_at']}", "",
        f"Node: {s['node']}", "",
        f"Guests discovered: {len(s['guests'])}", "",
        "## Findings", ""
    ]
    for finding in report["findings"]:
        ids = ", ".join(finding["evidence_ids"])
        lines.append(f"- **{finding['severity'].upper()}** {finding['title']}: "
                     f"{finding['detail']} (evidence: {ids})")
    if not report["findings"]:
        lines.append("No rule-triggered findings. This does NOT establish system health.")
    lines.extend(["", "## Coverage", "",
                  "| Area | Coverage | Successful / attempted |",
                  "| --- | --- | --- |"])
    for domain, item in report["coverage"].items():
        lines.append(f"| {domain} | {item['status']} | "
                     f"{item['successful']} / {item['attempted']} |")
    lines.extend(["", "## Guests", ""])
    for guest in s["guests"]:
        lines.append(f"- {guest['type']}/{guest['vmid']} "
                     f"({guest['status']}): {guest.get('internal_probe', 'not checked')}")
    lines.extend(["", "## Limitations", "",
                  "- Unavailable, failed, skipped and truncated probes are NOT healthy results.",
                  "- Backup task history and backup schedules do NOT prove successful restoration.",
                  "- Docker inventory and guest OS details are best-effort and privilege-dependent.",
                  "- The evidence directory may contain sensitive operational metadata.",
                  ""])
    return "\n".join(lines)


def render_html(report: dict[str, Any]) -> str:
    esc = lambda x: escape(str(x), quote=True)
    finding_rows = "\n".join(
        "<tr><td>" + esc(f["severity"]) + "</td><td>" +
        esc(f["title"]) + "</td><td>" + esc(f["detail"]) +
        "</td><td>" + ", ".join(esc(i) for i in f["evidence_ids"]) +
        "</td></tr>" for f in report["findings"])
    coverage_rows = "\n".join(
        "<tr><td>" + esc(name) + "</td><td>" + esc(v["status"]) +
        "</td><td>" + str(v["successful"]) + "/" + str(v["attempted"]) +
        "</td></tr>" for name, v in report["coverage"].items())
    guests = "\n".join(
        "<tr><td>" + esc(g["type"]) + "</td><td>" + esc(g["vmid"]) +
        "</td><td>" + esc(g["status"]) + "</td><td>" +
        esc(g.get("internal_probe", "")) + "</td></tr>"
        for g in report["summary"]["guests"])
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PVE DeepAudit</title><style>
body{font:15px system-ui,sans-serif;max-width:1100px;margin:3rem auto;padding:0 1rem;line-height:1.5}
h1,h2{color:#253957}table{border-collapse:collapse;width:100%;margin:1rem 0 2rem}
td,th{border:1px solid #ccd4df;padding:.55rem;text-align:left;vertical-align:top}
th{background:#e9eff6}small{color:#5c6675}tr:nth-child(even){background:#f7f9fb}
</style></head><body><h1>PVE DeepAudit</h1>""" + (
        f"<p>Node: {esc(report['summary']['node'])} · "
        f"UTC: {esc(report['created_at'])}</p>") + (
        "<h2>Findings</h2><table><thead><tr><th>Severity</th><th>Finding</th>"
        "<th>Evidence-based detail</th><th>Evidence IDs</th></tr></thead><tbody>" +
        finding_rows + "</tbody></table>") + (
        "<h2>Coverage</h2><table><thead><tr><th>Area</th><th>Status</th>"
        "<th>Successful/attempted</th></tr></thead><tbody>" +
        coverage_rows + "</tbody></table>") + (
        "<h2>Guests</h2><table><thead><tr><th>Kind</th><th>ID</th>"
        "<th>State</th><th>Internal audit</th></tr></thead><tbody>" +
        guests + "</tbody></table>"
        "<small>No alert does not imply health. Evidence and omitted checks must be reviewed.</small>"
        "</body></html>")


def write_reports(folder: Path, report: dict[str, Any]) -> None:
    (folder / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (folder / "report.md").write_text(render_markdown(report), encoding="utf-8")
    (folder / "report.html").write_text(render_html(report), encoding="utf-8")
    for target in ("report.json", "report.md", "report.html"):
        (folder / target).chmod(0o600)
