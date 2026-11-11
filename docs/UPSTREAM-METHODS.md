# Upstream implementation methods reviewed for v0.2

The purpose of this document is to record implementation **patterns**, not transplant executable upstream code. Direct installation, remote MCP write methods and remediation execution remain outside the read-only scanner.

## 1. SMART exporters and Scrutiny

- https://github.com/prometheus-community/smartctl_exporter/blob/main/smartctl.go separates model/serial/device identity from ATA/SCSI/NVMe health metrics. Its repository includes diverse real-world JSON fixtures under testdata/.
- https://github.com/AnalogJ/scrutiny organizes discovery, collectors and historical SMART trend analysis as separate components.
- In PVE DeepAudit: smartctl is called with fixed JSON-reading argv only; ATA IDs 5/187/197/198, NVMe media errors, available spare, critical warning and percentage used are parsed. Disk identity uses a serial hash for historical comparisons.
- Difference: no permanent daemon, no drive polling, no predictive lifetime percentage; a one-shot report with explicit unknown and historical metric delta.

## 2. ProxGuard security checks

- https://github.com/lidless-labs/proxguard/tree/main/src/rules splits checks into auth, firewall, container, SSH, storage and API categories, with stable IDs.
- LXC rules distinguish privilege mode and nesting; authentication rules warn when MFA data is unavailable instead of interpreting missing input as no MFA.
- In PVE DeepAudit: stable rule IDs, LXC privilege/nesting indicators, backup exclusions, PVE ACL Administrator review, sshd -T effective settings, cluster firewall configuration. Automatic remediation scripts are intentionally excluded.
- Difference: configuration observations are warnings/info and avoid claiming an insecure state without evaluating perimeter controls.

## 3. Read-only MCP boundaries

- https://github.com/3kirt/proxmox-mcp/blob/main/src/client.rs uses explicit GET requests, connection timeouts, and bounded error messages, with token scope separated from tool behavior.
- https://github.com/edymol/proxmox-mcp/blob/master/src/proxmoxmcp/redaction.py performs redaction at the output boundary and parses JSON before masking, including nested sensitive fields. Its audit.py uses constrained non-user-controlled metadata.
- In PVE DeepAudit: fixed argv, no shell, default LXC exec disabled, bounded temporary-file stdout capture, restricted JSON redaction and evidence records.
- Difference: local CLI evidence collection; no open network port, no chat-facing administrative tool surface.

## 4. cv4pve-diag and cv4pve-report

- https://github.com/Corsinvest/cv4pve-diag implements independent checks with resource IDs and severities; examples include excluded backup disks, missing MFA, lingering snapshots and reboot requirements.
- https://github.com/Corsinvest/cv4pve-report separates inventory from diagnosis and can provide historical and topology relationships.
- In PVE DeepAudit: separate collected evidence, risk rules, cross-source VM/LXC inventory comparison, guest-targeted backup selection and historical report comparison.
- Difference: v0.2 has a fraction of their rule catalog and no Proxmox-based RRD history, HA/replication/SDN coverage or topology diagram.

## 5. Lynis and auditing

- https://github.com/CISOfy/lynis outputs a machine-readable lynis-report.dat with repeated warnings/suggestions, test IDs, hardening index and version.
- In PVE DeepAudit: opt-in import parses a pre-existing report only. Warnings/suggestions become unverified external findings tied to input hash and stable Lynis test IDs.
- Difference: DeepAudit does not execute Lynis, install host packages or elevate a guest agent.

## 6. Proxmox official API and tasks

- https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm defines node task listing and a limited status/error view; listing alone cannot prove per-guest restore success.
- https://pve.proxmox.com/pve-docs/api-viewer/index.html is the compatibility reference for each GET endpoint, permission requirement and result shape.
- In PVE DeepAudit: scheduled selection and recent task history are evaluated separately; unknown exit state and missing history remain explicit. Full restore testing is not invoked.

## Validation boundary

The implementation has mocked/fixture CI and no deployment-time access to the target Proxmox host. Some API endpoints may require version-specific handling. A disposable-host read-only integration run is required before accepting 'complete audit' claims. No unsigned external material is dynamically downloaded, installed or invoked by the collector.

## v0.3 additional implementation patterns

- Pulse: https://github.com/rcourtman/Pulse/blob/main/pkg/proxmox/client.go
  GET-only task list with source=all and bounded per-task status/log queries.
- PVE-Backup-Proofing:
  https://github.com/Breadth-Security/PVE-Backup-Proofing/blob/main/internal/pve/backups.go
  PVE content=backup inventory keyed by guest kind, VMID, storage and time.
  Its restore/boot actions are intentionally NOT imported.
- Backup Sentinel:
  https://github.com/wvogel/backup-sentinel/blob/main/app/services/vzdump_log.py
  Multi-guest vzdump log sections and per-guest backup result handling.
- Scrutiny:
  https://github.com/AnalogJ/scrutiny/blob/master/collector/pkg/detect/devices_linux.go
  Udev transport and disk WWN/serial cross-identification.
- Proxmox QEMU:
  https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu.pm
  Snapshot timestamps and guest metadata.
- Proxmox LXC:
  https://github.com/proxmox/pve-container/blob/master/src/PVE/API2/LXC/Snapshot.pm
  Read-side LXC snapshot timestamps.

The implementation borrows safe data models and validation patterns; it does
not install upstream daemons, import Proxmox mutating operations, or add an
administrative MCP server.
