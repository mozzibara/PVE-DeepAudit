# External adapter compatibility and provenance

Current interface: NAME=/absolute/path.json to a JSON object containing a findings array. Accepted severities: critical, warning, info, unknown. Import is **data-only**. No code from upstream is executed, installed, copied or dynamically loaded. Invalid and unsupported inputs are treated as incomplete, not as healthy.

## Upstream design references

| Priority | Repository | Intended research |
|---|---|---|
| P0 | https://github.com/Corsinvest/cv4pve-diag | deterministic health rules |
| P0 | https://github.com/Corsinvest/cv4pve-report | inventory and topology |
| P0 | https://github.com/CISOfy/lynis | Linux hardening controls |
| P1 | https://github.com/3kirt/proxmox-mcp | GET-only API tool design |
| P1 | https://github.com/edymol/proxmox-mcp | LXC Docker inventory |
| P1 | https://github.com/Lazarev-Cloud/proxmox-prometheus-exporter | SMART and hardware metrics |
| P1 | https://github.com/Sunwood-ai-labs/proxmox-skill | skill composition |
| P1 | https://github.com/prometheus-pve/prometheus-pve-exporter | monitoring metrics |
| P1 | https://github.com/tis24dev/proxsave | recovery inventory concepts |

References are design candidates, **not** integrated upstream executables, verified licenses, pinned dependencies or endorsed security controls. A functioning upstream adapter requires: stable format parser, test fixtures, version pin, repository origin check, license and transitive license review, security review, sandboxing, and release notes.

## Adapter compatibility matrix

| Adapter | Status |
|---|---|
| Generic findings JSON | Implemented |
| cv4pve-diag raw output | Planned |
| cv4pve-report raw output | Planned |
| Lynis raw report | Planned |
| Prometheus PVE exporter metric stream | Planned |
| Proxmox MCP transport | Not installed; deliberately excluded from scanner |
| Optional remote guest agent | Not implemented |

Do not add code licensed under incompatible terms or copy content without validating its license and provenance. Imported results do not gain first-party verification; they must retain upstream identification, hashes and evidence references.


## Native Lynis report parser (opt-in, data only)

The `--lynis-report` option imports an existing `lynis-report.dat` file without executing Lynis. It recognizes `warning[]=TEST|text|details|solution|`, `suggestion[]=`, `hardening_index`, and `lynis_version` and retains SHA-256 provenance with an unverified external finding label. The report must be created separately and reviewed before import. This is **not** an automatic host or guest hardening scan.

~~~bash
pve-deepaudit scan --lynis-report host=/absolute/path/lynis-report.dat
~~~


## Native Trivy JSON adapter (opt-in, data only)

`--trivy-report NAME=/absolute/trivy.json` imports only the `Results[].Vulnerabilities` and `Results[].Misconfigurations` arrays from an existing Trivy JSON report. It intentionally excludes `Secrets` and does **not** execute Trivy, fetch vulnerability databases, create containers, or open network connections. Imported findings retain source hashes and remain unverified external observations. Large inputs over 1 MB are rejected.
