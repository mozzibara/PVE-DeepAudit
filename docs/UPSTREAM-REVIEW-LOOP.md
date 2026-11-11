# Upstream per-repository audit loop

Each reference is processed in this order:
1. Pin and enumerate upstream repository.
2. Read relevant implementation, tests, schemas, docs and negative fixtures.
3. Identify one or more concrete gaps, assess risk/compatibility.
4. Implement in DeepAudit's read-only architecture and add regression tests.
5. Run Python 3.11/3.13 CI plus non-PVE scan/verify smoke.
6. Revisit the same upstream source and document accepted, deferred, rejected.
7. Continue to the next upstream.

"Review complete" means **no newly actionable gap in the inspected scope**.
It does not establish that every upstream line or future commit has been
read or that there are no conceivable future enhancements.

## Pass 1: Corsinvest/cv4pve-diag

- Source: https://github.com/Corsinvest/cv4pve-diag
- Reviewed HEAD: 1a14d80a15cfc409a11cd5a5ec9d68f97dd38d90
- Enumerated: 122 repository files.
- Inspected modules: DiagnosticEngine.Cluster.cs, Storage.cs,
  Permissions.cs, Node.cs, Vm.cs, Container.cs, Safe.cs,
  SettingsBackup.cs, SettingsSnapshot.cs.
- Accepted: effective-permission gate for absence claims,
  inherited backup retention, no-schedule/overlap detection,
  disabled storage references and task-status time-order safeguards.
- Revisit discovered Node.cs LVM-thin metadata/data exhaustion controls;
  implemented >=90% warning, >=95% critical from existing lvs JSON.
  Missing/malformed metadata is explicitly unknown.
- Additional review gate: PVE 8/9 live privilege shapes and PBS-specific
  prune semantics cannot be verified in ordinary GitHub CI.
- Deferred: full PVE 8/9 live permissions, cross-node high availability,
  PBS server-side prune job existence (requires PBS read access),
  complete RRD/proxmox performance history.
- Rejected: any state-changing PVE method, automatic restore,
  direct binary or daemon installation from another project.
- Evidence: tests/test_cv4pve_diag_backup.py,
  tests/test_cv4pve_storage.py and existing backup/coverage tests.
- CI: to be filled after exact merged commit validation.

## Pass 2: Corsinvest/cv4pve-report

- HEAD reviewed: d2c1d51e83ceeb2c6f7635dd43b8b124e6752220.
- Full tree enumerated: 160 files; relevant Engine.CapacityPlanning,
  Storage, StorageContent, Disks and CapacityPlanningTests modules inspected.
- Applied: evidence-linked storage-by-storage total/used/availability,
  85/95% thresholds, two-run signed usage delta and a separate offline
  three-or-more-sample OLS trend model (minimum 48h history, stable reported
  capacity, positive slope and R² >= 0.8 for days-to-full estimates).
- Revisit: RRD data and unallocated disks require live PVE collection; do not
  infer reliable time series from only two runs. No unverified forecast.
- Evidence: tests/test_cv4pve_report_capacity.py and existing CI.

## Pass 3: lidless-labs/proxguard

- Source: https://github.com/lidless-labs/proxguard
- HEAD observed: e3efbee328603c5f6234d4f2ed44963d4e27f0fe.
- Tree enumerated: 123 files (not a claim all were read line by line).
- Inspected: src/rules/auth.ts, ssh.ts, api.ts, firewall.ts, storage.ts,
  container.ts, src/parsers/pveproxy.ts, tfa.ts, tests/issue18-pveproxy-access.test.ts,
  README and related negative fixtures.
- Applied: joint effective SSH root/password risk, MaxAuthTries>6
  warning, observed pveproxy host-filter reachability warning, IPv4/IPv6
  literal/wildcard semantics, malformed/dynamic config UNKNOWN.
- Confidentiality improvement: only allowlisted pveproxy directives
  are retained in saved evidence, not unrelated shell environment values.
- Rejected: scripts that change SSH/firewall/pveproxy settings, advice that
  a nondefault SSH port is a substitute for authentication, arbitrary
  credential file reads, and a claim of WAN exposure from local config.
- Deferred: metadata-only TFA and API token inventories, until exact PVE
  endpoint and secret-handling support are confirmed on a live host;
  NFS/CIFS mount security needs server/host context beyond storage.cfg;
  policy scoring remains out of scope for an evidence-first risk report.
- Evidence: tests/test_proxguard_extensions.py; original fixtures include
  issue18 quoting, wildcard listeners, no file and denied-policy cases.
- CI state: to be confirmed on branch head and then on merged main.

## Pass 4: ascii42/check_pve_health

- Source: https://github.com/ascii42/check_pve_health
- Pinned HEAD: 03901fafc24fb66bebc80cbee7ceed3194dd2b7e.
- Entire tree enumerated: three tracked files. Reviewed README and relevant
  check_pve_health.sh sections of v1.8.0 (2,917 shell lines total) covering
  PSI PVE 8.x/9.x fallback, vCPU:pCPU ratio and guest snapshot count.
- Accepted: version-neutral kernel /proc/pressure directly on PVE host,
  bounded missing/partial PSI, 20/50% thresholds, visible running VM vCPU
  allocation with opt-in ratio alerting, optional count-based guest snapshot
  thresholds only when guest inventory is complete.
- Rejected: passing authentication tokens/passwords on a shell command line,
  disabling TLS certificate verification, importing Nagios plugin scripts,
  and labeling partial filtered VM inventories as global usage totals.
- Deferred: Ceph, HA, OVS, task log alert thresholds, and rrddata time-series
  endpoints until the relevant PVE API shapes and single-node applicability
  can be validated without writes.
- Evidence: tests/test_pve_health_psi.py + historical snapshot tests.
- CI: verify full 3.11/3.13 matrix and merged main run.

## Next source: prometheus-community/smartctl_exporter

Review disk identity, SMART standby behavior, transport-specific metrics and
monitoring correctness. Avoid running tests or device state changes.


The shell-based monitor has only three tracked files. Inspect its check
set, command bounds and safe thresholds; import patterns only, not its
network/power or management commands.

