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
| Lynis raw report (lynis-report.dat) | Implemented: data-only opt-in parser, version/format limitations apply |
| Trivy JSON results | Implemented: data-only opt-in adapter; secrets excluded |\n| Prometheus PVE exporter metric stream | Planned |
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


## Lynis report completion and missing rows (v0.4.6)

Lynis's own report writer emits lines such as:
- warning[]=AUTH-9230|... and suggestion[]=SSH-7408|...
- warning[]=LYNIS|... and warning[]=NONE|... for general checks
- finish=true on normal successful report emission

PVE DeepAudit treats missing finish=true as an unknown completeness warning
and unrecognized advisory rows as partial/unverified. A report containing
a hardening index is not proof of health or completeness. No solution
commands are run, and raw imported report contents are not persisted:
the evidence record stores only a source SHA-256 and bounded metadata.

## v0.5.1 external recovery metadata (strict data-only)

`--recovery-evidence LABEL=/absolute/recovery-status.json` imports only the
fixed schema specified in [RECOVERY-ASSURANCE-V051.md](./RECOVERY-ASSURANCE-V051.md).
Unknown fields, credentials, unexpected timestamps or symlinked input are
rejected. The source file itself is never attached to the report and the
import does not authenticate to PBS or perform a restore. Every finding is
marked external/unverified, not native confirmation of recoverability.


## v0.5.2 opt-in adapters

| Feature | CLI interface | Accepted evidence | Trust |
| --- | --- | --- | --- |
| OSV Scanner | --osv-report LABEL=/absolute/osv.json | results/packages/vulnerabilities, hashed package IDs | external-unverified, no scan run |
| Grype | --grype-report LABEL=/absolute/grype.json | matches with vulnerability + artifact, hashed package IDs | external-unverified, severity claimed |
| XCCDF/OpenSCAP | --scap-report LABEL=/absolute/xccdf.xml | bounded TestResult/rule-result; DTD/entity forbidden | external-unverified, policy profile applicability unknown |
| osquery | --osquery-report LABEL=/absolute/packages.json | exact name/version JSON rows, hashed values | external-unverified, no SQL execution |
| PBS | --pbs-url, --pbs-token-file, --pbs-ca-file | authenticated read-only verify/GC/prune counts | permissions filtered; not restore proof |
| Host archive | --host-config-archive, --host-config-copy | local SHA-256 and byte equality | not disaster recovery certification |
| Management TLS | --management-probe-host, --management-probe-ca-file | CA/hostname validated TLS handshake | scan-host vantage only |

Input bytes are never stored as raw scanner reports. Security scanner files are limited to 1 MB and invalid formats result in unknown findings. External source hashes indicate input byte identity, not authenticity. ComplianceAsCode Debian/PVE-specific rule applicability is not automatically validated.


--compliance-benchmark LABEL=/absolute/benchmark.xml accepts a bounded XCCDF Benchmark/Profile as policy inventory with hashed IDs and execution marked NOT RUN. It is distinct from --scap-report, which consumes existing TestResult observations. Neither determines whether ComplianceAsCode rules actually apply to PVE.
