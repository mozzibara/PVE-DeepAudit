# Architecture and implementation boundaries

## Data flow

1. CLI creates a private timestamped run folder.
2. Allowlisted, no-shell commands gather host/node/resource data. Missing binaries and nonzero results are evidence, not silently ignored.
3. Cluster resource listing is merged with qm/pct CLI fallback for best-effort guest enumeration, including stopped guests. Per-guest config retrieval is attempted.
4. Running QEMU guests: fixed QGA OS, filesystem and interface metadata queries (not guest-shell execution). Running LXC: optional strictly predefined read-only internal probes.
5. Host disks from lsblk are restricted to sd*/nvme*n* names before SMART queries. ZFS/LVM, Docker, network, systemd and backup scheduling/task listing are collected.
6. Evidence JSON is best-effort redacted (including nested JSON strings), bounded, SHA-256 identified and stored with strict filesystem permissions. Redaction is not a guarantee against arbitrary credential encodings.
7. Deterministic rules consume evidence and generate findings with evidence IDs; coverage distinguishes complete/partial/unavailable/not-collected.
8. JSON, Markdown and HTML reports are rendered with HTML escaping.
9. Optional data-only external finding adapter normalizes imported findings with trust="unverified-third-party".
10. The optional AI phase is performed later by non-root Codex CLI ChatGPT OAuth using a compact bounded summary.

## Evidence model

Each manifest entry contains id, category, name, status, return code, elapsed time, relative evidence path, SHA-256 and truncation flag. Evidence JSON contains executed argv and bounded redacted stdout/stderr. Hashes attest to the saved redacted file, **not** the untouched original command output. Evidence IDs are unique within each run only.

Coverage "complete" means all attempted probes of a domain succeeded; it does not establish that every possible diagnostic was attempted. Inspect domain probe inventory and guest internal depth separately. A discovery failure can hide guests; do not infer zero guests.

## Known gaps before production-grade acceptance

- Read-only VM interior inspection is OS-info level only; deeper VM checks need a separately authenticated, restricted guest-side agent with demonstrable no-write access.
- Real Proxmox command variants and version compatibility (PVE 8/9), guest-agent API permissions, task history shapes, and USB UASP/SMART bridge behavior need fixture-based integration tests.
- Backups: basic job/storage retention parsing, recent tasks, artifact inventory and Sys.Audit-scope warnings are implemented; offsite reconciliation, PBS verification, restore-success evidence and complete paginated task histories are not.
- Hardware: md RAID health/sync progress, selected SMART counters and USB bridge heuristics are implemented. Physical UASP/SAT, external enclosure power-state effects and device identity across replug still need real hardware validation.
- Security: selected user/ACL, SSH, TLS-file, NTP, core-service, token/TFA and firewall-backend checks are implemented. Runtime firewall enforcement, enabled TFA count, effective served TLS, patch policy and full CIS mapping remain unverified.
- No continuous scheduling, redaction policy customization or automated forensic archive. Offline report-to-report comparison and HMAC report attestation are implemented; neither proves provenance of original host data.
- CI runs mocked/unit tests, not actual PVE integration or OAuth.
- Imported project-specific raw formats require explicit versioned converters. Do not automatically install or execute upstream scripts.

## Guiding rule

Separate **observed evidence**, **rule-based finding**, **coverage/uncertainty**, and **LLM interpretation**. Neither third-party findings nor LLM conclusions can silently become confirmed facts.


## v0.2 modules

- `health.py`: native deterministic rules for SMART, mdadm, ZFS, guests, backup selection, PVE ACLs, SSH, Docker and kernel logs. Each emitted observation carries stable `rule_id`, `target`, severity and evidence IDs.
- `metrics.py`: curated, JSON-derived per-disk SMART counters; raw serials are hashed. Unknown device identity is path-only and excluded from longitudinal metric comparison.
- `history.py`: report-to-report comparison of new/no-longer-observed findings, severity escalation, coverage regression and SMART counter increases. Does not assert remediation.
- `adapters.py`: existing generic JSON adapter plus data-only Lynis report parser, never spawning Lynis.
- `reports.py`: escape-safe HTML/Markdown with per-finding evidence hyperlinks and disk tables.

### Version compatibility and unverified fields

The CI test matrix runs on generic Ubuntu runners, not PVE. Some `pvesh` endpoints differ across Proxmox VE versions or require privileges. All such exceptions remain unknown/unavailable until a disposable node validates the exact commands. The API/qm/pct inventory comparison is a cross-check, not a mathematical proof that no guest is hidden. `pct exec` creates a process inside running LXC and requires explicit opt-in.

## v0.5.1 evidence and external provenance

The task collector reads at most five 200-row history pages since 90 days
ago, deduplicates UPIDs and reports insufficient pages and permission scope
as UNKNOWN. Proxmox certificate PEM and nft ruleset are projected into
bounded scalar metadata before writing any evidence; a separate localhost
TLS handshake compares served certificate fingerprints. TFA enabled/disabled
states are distinct. The data-only recovery assurance schema accepts
operator-supplied PBS verify/GC/prune, host config archive and restore-drill
statuses without executing those operations; the resulting trust remains
`external-unverified`.


## v0.5.2 optional read-only extensions

- network_topology.py joins existing PVE node-network GET evidence with minimized guest NIC configuration.
- pbs_readonly.py issues at most three explicitly authorized TLS-validated PBS job-list GETs, projecting counts before saving. No PBS backup verification or restore is executed.
- external_security_adapters.py and osquery_adapter.py accept only existing bounded offline result documents, emitting external-unverified findings.
- heartbeat.py checks whether the last locally verified audit timestamp meets a caller-declared schedule; it cannot attest independent scheduler execution.
- system_counters.py collects two fixed procfs files; history.py derives cautious rates for consecutive reports.
- config_archive.py streams private pre-existing archive SHA-256 and byte-level copy comparisons; no extraction/restoration.
- management_remote_tls.py performs a single opt-in CA/hostname validated TLS handshake; no arbitrary HTTP, no active WAN scanning.
- backup_history_quality.py preserves permission, page, time and UPID drift limits; full historical completion is never claimed.
- Existing immutable read-only allowlist expands only with /proc/net/dev, /proc/diskstats and test -f /run/reboot-required.

Do not infer any PVE/PBS real-host compatibility, physical USB performance or verified disaster recovery from CI fixtures.


- compliance_profiles.py: data-only XCCDF Benchmark/Profile metadata, hashed IDs, no host/PVE compatibility scoring. XCCDF TestResult parsing is separate and remains externally attested.
