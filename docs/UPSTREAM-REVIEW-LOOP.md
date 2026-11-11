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

## Pass 5: prometheus-community/smartctl_exporter

- Source: https://github.com/prometheus-community/smartctl_exporter
- Reviewed HEAD: 9ddc80bfea2cc39bd3fe39f3dbd970818b7fcc7f.
- Full tree enumerated: 207 files; reviewed smartctl.go, smartctl_test.go,
  smartctlinfo.go, device_filter.go and selected real SMART JSON testdata:
  HGST HUS726040ALE614 SAT, WDC WD20EFRX ATA SAT, SEAGATE ST373453LC
  SCSI and Intel SSDPE2KX020T7 NVMe.
- Accepted: firmware revision, block sizes, interface protocol,
  power cycles, RPM and model fallback; SCSI grown defects and uncorr.
  read/write/verify errors; NVMe error-log/data-unit counters;
  explicit ATA FAILING_NOW and a separate *historical* ATA 199 CRC signal.
- Historical comparison monitors SCSI defect/uncorrected deltas and NVMe
  err-log entry deltas, without claiming a nonzero CRC proves current
  transport failure. SMART self-tests are never triggered.
- Deferred: export to Prometheus, continuously scheduled polling, all
  smartmontools transport overrides (SAS RAID, megaraid, cciss) and
  multi-namespace NVMe mapping until live device-access verification.
- Regression evidence: tests/test_smartctl_exporter_shapes.py.
- CI and main integration: verify before declaring accepted.

## Pass 6: AnalogJ/scrutiny

- Source: https://github.com/AnalogJ/scrutiny
- Observed HEAD: 79bf60e4fce50f2a241676682f33aa037bbc2882.
- Tree enumerated: 640 files. Reviewed collector/pkg/detect/wwn.go,
  scrutiny_uuid.go, devices_linux.go, devices_linux_test.go, wwn_test.go,
  webapp/backend/pkg/models/collector/smartctl_exit_status.go and its
  unit tests. This is targeted, not a claim to have read all 640 files.
- Accepted: smartctl bitmask interpretation: bit 0/1 fatal/unknown even
  when partial JSON is returned, bit 2 SMART command/checksum issue
  nonfatal, bit 3 failing disk (existing), bit 4 current prefail (existing),
  bit 5 past prefail, bit 6 historical error-log contents, bit 7 historical
  self-test-log failures. Distinct stable rule IDs preserve evidence.
- Accepted: secondary hashed model+serial fingerprint guards against
  joining SMART time series when a bridge or disk reports the same WWN
  across different physical devices, without disclosing raw serials.
- Deferred: arbitrary smartctl -d controller variants and on-device
  polling; these would widen device-access policy and require physical
  RAID bridge/SAS verification. Scrutiny's database/predictive machinery
  is not run or installed in the single-shot read-only audit.
- Evidence: tests/test_scrutiny_safety.py and existing SMART collision
  and longitudinal regression tests.
- Exact-head Python CI and main CI: verify before marking merged.

## Pass 7: CISOfy/lynis

- Source: https://github.com/CISOfy/lynis
- HEAD reviewed: 9319416fa0726369ab0a48f686155a90363f3f9c.
- Tree enumerated: 133 files, with focused review of include/functions
  ReportWarning/ReportSuggestion implementations, include/report,
  include/tests_ssh, include/tests_authentication, main lynis script
  report metadata and finish=true emission.
- Accepted: test IDs LYNIS and NONE (in addition to subsystem numeric IDs),
  report finish marker to detect incomplete/aborted runs, explicit unknown
  finding for malformed advisory rows, source hash and incomplete metadata,
  and preserving duplicate same-test findings.
- Still no Lynis invocation, downloads or arbitrary script execution.
  Imported reports remain external and unverified even when complete.
- Deferred: full Linux host hardening benchmark interpretation and
  exact output/version-specific field parsing until real local report.dat
  samples can be independently checked.
- Evidence: tests/test_lynis.py with source-shape negative regressions.
- CI / main merge: validate on exact branch and final main commit.

## Pass 8: prometheus-pve/prometheus-pve-exporter

- Source: https://github.com/prometheus-pve/prometheus-pve-exporter
- HEAD reviewed: 19ac2e2b1c6972dea7a629142ebce9cc2498b793.
- Tree enumerated: 26 files. Reviewed src/pve_exporter/collector/cluster.py,
  node.py, config.py, scrape_metrics.py and README.rst.
- Accepted: read-only PVE GET /cluster/status, positive native
  /cluster/backup-info/not-backed-up list (without treating absence as proof
  of backup coverage), guest operation lock states and explicit PVE quorum
  loss when an actual cluster object has quorate=0.
- An empty/unsupported native backup policy endpoint is not a positive
  completeness claim. Source disagreement is UNKNOWN with both evidence IDs.
  A standalone node lacking a cluster status object is not called broken.
- Rejected: exporter HTTP daemon/public listener, duplicative Prometheus
  counters and any user/pass/token handling; DeepAudit uses local pvesh.
- Deferred: dynamic RRD time series, HA/replication and QDevice checks
  that lack local/cluster integration evidence or are irrelevant for a
  standalone single-node host.
- Evidence: tests/test_prompve_status.py, plus native backup fixtures.
- CI: exact PR-head Python 3.11/3.13 and main run required.

## Pass 9: Techdox/trove

- Source: https://github.com/Techdox/trove
- Reviewed HEAD: 00afae3166a8ecdd0482477aa3b24fcedd1ae991.
- Enumerated tree: 197 files. Examined cmd/trove-agent-docker/collect.go,
  docker.go; cmd/trove-agent-proxmox/main.go; internal/staleness/staleness.go;
  internal/hostmetrics/linux.go; docs/agents/docker.md and a v0.17.0
  example container report. Not a complete line-by-line review.
- Accepted: independent status vs health semantics, explicit unknown for
  running containers without an observed healthcheck, retained exited
  containers with informational nonzero exit codes, provenance-labeled
  host and opt-in LXC Docker inventory, partial data as partial,
  cross-run state changes only with observed sources and stable container ID.
- Native collection remains fixed docker ps -a --format '{{json .}}';
  no Docker socket privilege escalation, arbitrary docker inspect, remote
  daemon, restart policy inference or image registry interactions.
- HTML/Markdown tables retain evidence IDs and escape untrusted
  container names/images. Read-only historical comparison never equates
  disappeared or replaced container names with a proven outage.
- Deferred: exact container restart policy, healthcheck failure detail,
  image digest refresh and aggregate host network traffic until secure,
  non-mutating, bounded and privilege-scoped sources are available.
- Evidence: tests/test_trove_docker_inventory.py (16 added tests) and
  existing test_metrics.py; Python 3.11/3.13 CI to validate exact head.

## Next source: Lazarev-Cloud/proxmox-prometheus-exporter

Review SMART/temperature/ZFS vocabulary and current API/collector
behavior; avoid any externally reachable monitoring daemon.


