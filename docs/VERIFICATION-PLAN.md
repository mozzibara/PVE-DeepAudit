# Safe integration verification plan (PVE 8 / PVE 9)

Use a disposable/noncritical single Proxmox VE host, with one running QEMU VM (QGA installed if available), one stopped VM, one running LXC, one stopped LXC, and an optional USB SMART bridge. Do not use the test to start or stop machines.

## Before

1. Record PVE version and VM/LXC status through the Proxmox UI.
2. Review the exact source code and command allowlist in command.py.
3. Confirm output storage is private and large enough; do not commit reports.
4. Run the package unit tests and check Python version (3.11+).

## Safe first scan

~~~bash
.venv/bin/pve-deepaudit doctor
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs
sudo .venv/bin/pve-deepaudit verify /var/lib/pve-deepaudit/runs/RUN_ID
~~~

The scanner writes local evidence files. It does not claim zero side effects: access logs, disk queries and existing-running guest-agent queries occur.

## Acceptance checklist

- The resource API and fallback qm/pct guest counts reconcile. All stopped guests must be listed.
- Every discovered guest gets a configuration record or an explicit failure.
- If Guest Agent is absent, QEMU internal inspection is not reported as successful.
- SMART/USB bridge data is separately labeled unknown if SMART health is unreadable.
- No disk self-test, filesystem scrub, backup restore or VM lifecycle action executes.
- Verify md RAID [U_] fires a critical finding; [UU] does not.
- Verify an explicitly unprotected disk backup=0 is visible in guest findings.
- Confirm no secret strings from fixture configs or logs escape redaction into reports.
- Confirm backup jobs and task history result in unknown when incomplete.
- Check SMART output and local dmesg before opting into --wake-disks.
- Take two separate baseline scans and compare them with pve-deepaudit compare; count no-longer-observed separately from resolved.
- Execute Codex OAuth analysis only on a separate no-sudo account using the copied report.json, never on PVE root.

## Reject acceptance if

Any scan starts/stops or modifies a guest, any exposed secret is discovered, an unavailable probe is marked complete, guest inventory silently drops a resource, SMART commands unexpectedly initiate long self-tests, or the same evidence indicates contradictory health states without a recorded explanation.

The CI result is **not** the integration result. Archive the PVE version, permission profile, anonymized failures and command-level evidence only after a human review.

## v0.3 real-host gates

- Prove PVE 8/9 support for task --source all, task status/log, content=backup,
  guest snapshot GET and required ACL permissions.
- Verify per-guest backup content and multi-VM vzdump failures without
  implying a restore actually succeeded.
- Cross-check two USB HDDs for distinct WWN/serial, UASP connection, standby,
  SMART SAT fallback and md RAID member reconciliation.
- Test an intentionally bad nonproduction fixture: truncated GET, missing
  storage, [U_] degraded md, duplicate disk ID, symlinked evidence, report
  HMAC tamper, stale guest snapshot and unknown guest-agent state.
- Test Codex ChatGPT OAuth as a separate unprivileged user, on copied report
  JSON and without forwarding any OpenAI API key.

Ordinary GitHub Actions runners do not prove actual Proxmox host compatibility.


## v0.3.3 targeted verification

- Snapshot current pseudo-entry, missing snaptime, numeric-string epochs,
  future timestamps, and partial success must be reported separately.
- Failed QEMU/LXC config collection must not suppress independently
  collected stale snapshot warnings.
- Test WWN reconstruction with NAA/OUI/vendor identifier against lsblk
  hex WWN; reject incomplete WWN and collisions.
- Confirm md0 healthy plus md1/md2 degraded cases result in two
  array-specific findings, and inactive md entries without RAID level
  produce critical findings.
- ID_USB_INTERFACES indicates interface descriptors only; UASP is
  unverified unless the active driver is observed independently.
- Python 3.11 and 3.13 unit tests and read-only scan/verify smoke must
  pass on the **same exact PR head**, followed by a successful main run.


## v0.4.2 actual host validation gates

- Compare /etc/default/pveproxy source, systemctl runtime bind and pveproxy
  logs after any config change; **DeepAudit never changes this file**.
- Confirm host/router firewall exposure separately; pveproxy wildcard bind
  alone does not prove external accessibility.
- Confirm 'sshd -T' default context vs root-/source-specific Match blocks.
- Review file redaction: only four pveproxy access keys are saved to evidence.
- Run tests/test_proxguard_extensions.py and Python 3.11/3.13 scan smoke.


## v0.4.3 kernel PSI and vCPU checks

- Ensure Linux exposes all pressure files; do not treat unsupported kernels
  or denied reads as healthy.
- Compare PSI point-in-time avg10 with PVE 8/9 node status / RRD when available,
  without substituting RRD values into a native /proc sample.
- Validate node-status cpuinfo.cpus and /cluster/resources maxcpu/VM status
  on the actual host; partial ACL visibility means observed-visible-only.
- Confirm current pseudo-snapshot excluded before optional count thresholds.
- Ensure shell command allowlist forbids arbitrary cat paths and any
  state-changing storage/guest commands.


## v0.4.4 controller-model data validation

- Compare raw smartctl -j -a ATA/SAT, SCSI/SAS and NVMe JSON shapes with the
  evidence-linked metrics; test real USB bridge fallback and standby behavior.
- Track device firmware, hours, power cycles, SCSI grown defects and actual
  increases in read/write uncorrected errors over at least two scans.
- Do not treat old ATA UDMA CRC totals as proof of ongoing USB errors.
- Do not assume all device types provide SMART health or that unknown means
  good; preserve stderr, exit bitmask and unavailable status.


## v0.4.5 SMART provenance acceptance

- Confirm smartctl exit_status bits 0/1 (fatal) vs 2 (nonfatal
  smart command/checksum) on the installed smartmontools version.
- Correlate ATA UDMA CRC increments with kernel USB/UAS reset records
  instead of treating old nonzero counters as an active problem.
- Compare hashed secondary model+serial and WWN across USB replug/reorder
  cycles, then verify no wrong SMART history is joined.
- Confirm missing serials and synthetic USB-bridge identifiers remain
  explicitly path-only or unknown; verify with full hardware evidence.


## v0.4.7 PVE native backup scope/cluster gates

- Run /cluster/backup-info/not-backed-up GET on actual PVE 8/9 and
  compare with the currently configured backup jobs, including pool
  selection, disabled jobs and unexpected ACL filtering.
- Verify /cluster/status behavior for standalone single-node and
  single-node clustered installations; do not infer quorum from a missing
  record alone.
- Compare guest lock data from /cluster/resources vs VM/LXC config; a
  backup/snapshot temporary lock must not be treated as a failed guest.


## v0.4.8 Docker service inventory validation

- Verify Docker host list/exit JSON and bound output on real host.
- Enable --guest-probes only with explicit consent; validate LXC guest
  Docker info collection without attributing host Docker to the guest.
- Distinguish exited, unhealthy, restarting and intentionally stopped
  containers. Restart policy requires a future opt-in, fixed Docker inspect
  probe (not currently collected).
- Compare two audit reports across restart and container replacement;
  verify ID hash mismatch prevents a false state-transition claim.
- Never mount /var/run/docker.sock into the auditing process nor create
  a publicly exposed Docker/Prometheus listener.


## v0.5.0 — PVE 8/9 physical-host acceptance (PENDING)

**CI is not physical-host integration verification.** Unit fixtures simulate PVE 8
and PVE 9 response shapes. The following must be run separately on a
noncritical *actual PVE 8* node and an *actual PVE 9* node. No network remote
control or host-changing action is performed by the acceptance checker.

1. Confirm the major version in the Proxmox UI and through pveversion -v.
2. Review the immutable command allowlist and snapshot the state of QEMU,
   LXC, USB bridge, RAID, SMART, and services before the first scan.
3. Without enabling guest probes or wake-disks, execute:

~~~bash
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs
# Substitute the exact report_dir printed by scan:
RUN_DIR=/var/lib/pve-deepaudit/runs/REPLACE_WITH_ACTUAL_RUN_ID
sudo .venv/bin/pve-deepaudit verify "$RUN_DIR"
sudo .venv/bin/pve-deepaudit acceptance "$RUN_DIR" --expect-pve-major 8
# On an actual PVE 9 host use --expect-pve-major 9.
~~~

4. For a disposable mixed QEMU/LXC lab, append --require-mixed-guests.
   When an actual USB enclosure is attached, append --require-usb. These
   presence checks do not confirm a correct driver or readable SMART.
5. Compare backup tasks and permissions under full-scope Sys.Audit and a
   deliberately restricted read-only PVE principal. A successful GET does
   not establish the visibility of other users' tasks, and a 200-row
   response is not the entire task archive. Verify schedule, artifact,
   PBS, and restore-test evidence independently; no restore is run.
6. Check the two USB disk identities across replug, UASP/uas driver and
   USB reset errors, SMART standby vs access failure, RAID recovery/resync
   progress and actual degraded member conditions. Never run scrub,
   rebuild, restore, guest start/stop or SMART self-tests here.
7. Independently compare on-disk candidate TLS certificates against the
   *actually served* pveproxy certificate and hostname SAN using a trusted
   browser. A TLS_KEY_FILE override must be checked by an operator, never
   reading the private key. Verify time sync through chrony/other NTP
   clients when timedatectl is inconclusive, and runtime firewall rules
   rather than relying solely on enabled unit status.
8. Confirm TFA and token metadata are properly permission-scoped; no raw
   TFA secret, recovery code, token value or unfiltered comment may
   appear in evidence. Audit reports must remain local and private.
9. Independently sign off any unknown or missing probes. The offline
   state=needs-operator-review means evidence consistency ONLY and
   never means PVE hardware, live TLS, backup recoverability or complete
   guest visibility was independently proven.

### Required operator records

| Platform | Actual host evidence | Local verify/acceptance | Operator signoff |
| --- | --- | --- | --- |
| PVE 8.x | Not supplied | Not executed on real host | Pending |
| PVE 9.x | Not supplied | Not executed on real host | Pending |

Never substitute simulated CI fixtures for these two required real-host runs.
Do not publicly upload raw evidence or access metadata.

## v0.5.1 — strict acceptance evidence and still-pending real-host results

In addition to v0.5.0, use the source/read-only runtime gates to prevent
silently accepting an incomplete 90-day backup history, unknown TFA activation,
or an inaccessible USB bridge. No gate changes VM, storage or firewall state.

1. On **each independently provided real PVE 8 and real PVE 9 host**, first
   confirm the installed CLI and running host version in the UI. Do not confuse
   simulated GitHub CI fixtures with real host records.
2. Run `scan --management-host <the-DNS-name-or-IP-you-open-in-your-browser>`
   to store a Boolean SAN match rather than sensitive SAN values. Local
   TLS fingerprint probes 127.0.0.1:8006 only; compare the same fingerprint
   against the observed management connection from a separate trusted client.
3. Run `verify` and then
   `acceptance RUN_DIR --expect-pve-major 8 --require-live-tls --require-tls-san-match --require-sys-audit`.
   For 9.x change the major. A nonmatching live certificate or insufficient
   node Sys.Audit must reject acceptance; a pass still requires operator review.
4. For a verified USB enclosure append `--require-usb --require-usb-smart`.
   Compare serial/WWN hashes between drives and after replug, compare
   `lsusb -t`, udev ID_PATH, active UAS/USBSTOR driver, kernel USB reset
   warnings and SMART/SAT health. USB bridges may ignore standby requests.
5. Verify that PVE backup tasks are constrained to **90 days** and no more
   than **five pages of 200**, with duplicates, page failures and full final
   pages explicitly marked incomplete. Verify the actual result shapes on
   both PVE versions with a lower-privilege principal where feasible.
6. Independently collect PBS verify, prune, GC, second-copy and restore-drill
   metadata; optionally import the restricted schema described in
   `docs/RECOVERY-ASSURANCE-V051.md`. DeepAudit must never create a backup,
   invoke restore, delete snapshots, change firewall configuration, issue
   SMART self-tests or touch PBS maintenance tasks.
7. Correlate nft named tables, runtime hook-chain presence, legacy/nft service
   status and actual firewall policy in the operator UI. Counted chains alone
   do not prove enforcement. Review alternate NTP services when timedatectl
   is inconclusive; review TFA **enabled** flags separately from enrollment.

**Physical acceptance PVE 8: PENDING. Physical acceptance PVE 9: PENDING.**
No external hardware, network or backup credentials were available to the
coding CI; neither real version is claimed verified in this release.

## 2026-11-12 independent v0.5.1 audit and retest

- Include official PVE archived task result fixtures: `status=OK`,
  `status=WARNINGS:n`, an explicit ERROR, RUNNING and stopped-without-exit.
- Reorder pages and deliberately swap task sample indices: only a matching
  private UPID digest may attach a log/exitstatus to a task; no unrelated
  guest may inherit another task's failure or success.
- Attempt symlink/FIFO/oversized recovery/adapter inputs and mismatched JSON
  keys/secret strings. No invalid source bytes may be persisted as evidence.
- A valid subprocess result cannot be reported SMART-passed if its process
  exit contains fatal bits even when embedded smartctl JSON reports zero.
- An expired *inactive* candidate TLS certificate is a warning, while an
  expired cert actually served by pveproxy remains critical. CA-only
  fingerprint matches do not establish end-entity certificate validity.
- Verify the selected 90-day window, page drift and missing timestamps
  downgrade semantic backup coverage even when all available GETs succeed.
- Codex analyzer output over-limit, stderr overflow and timeout must
  terminate processes without saving an unbounded or partially trusted result.
- On production hosts, do not run mutation tests, restore operations, SMART
  self-tests or pveproxy/nft reconfiguration. Real-host PVE 8/PVE 9 acceptance
  remains PENDING until actual operator-generated scans are reviewed.


## v0.5.2 source-by-source test and physical acceptance

Run the Python 3.11 and 3.13 unittest CI for all upstream-focused suites: test_upstream_network_topology, test_upstream_pbs_readonly, test_upstream_proxguard_scope, test_upstream_external_security_adapters, test_upstream_heartbeat, test_upstream_counter_rates, test_upstream_docker_projection, test_upstream_config_archive, test_upstream_management_remote_tls, test_upstream_reboot_sentinel, test_upstream_osquery_adapter, test_upstream_backup_history_quality and test_v052_summary_semantics.

New source-by-source audit records are in UPSTREAM-53-IMPLEMENTATION-LOOP-V052.json. Source code from third parties was not vendored, and optional scanner/MCP servers were not executed.

**P0 remains pending:** operator-approved physical PVE 8 and 9 host validation; PVE ACL visibility, 2-bay USB SAT/UASP/SMART/device identity, md RAID restart/reset under actual conditions, isolated PBS restore drill, and actual Codex OAuth login. Native PBS GET verifies only the caller-visible scheduled jobs and cannot replace restore testing or comprehensive PBS datastore audit.

Additional physical checks:
- Compare NIC/bridge/VLAN PVE views with the generated network topology, never claim packet connectivity from config alone.
- Confirm private PBS token scope and trusted CA; authenticate in a deliberately read-only account. Never run verify/GC/prune jobs through the collector.
- Hash a pre-existing host archive and a copy with mode 0600; independently establish correct archive contents, offsite media and a restore runbook.
- Confirm remote management TLS from a trusted authorized probe host; a success on the PVE host does not establish public internet reachability.
- Validate that unavailable scanner data, malformed input, missing scheduler runs and incomplete task pagination remain unknown rather than healthy.


For ComplianceAsCode, validate Benchmark/Profile import with an XML declaration, hashed selected-rule IDs, UNKNOWN platform compatibility and NOT RUN evaluation. Reject DTD/entities, oversized files and malformed schema. Run no Bash, Ansible or OVAL generated actions during audit.

## v0.5.3 HA, replication, Ceph real-node checks

- Compare the official PVE `GET /cluster/ha/status/current`, `GET /cluster/ha/resources`, `GET /nodes/{node}/replication`, and `GET /cluster/ceph/status` responses with their projected saved evidence (authorized operator only). A single node without Ceph or HA must show unknown/unavailable, **not a service failure or healthy certification**.
- For Ceph-enabled clusters, compare `HEALTH_WARN` / `HEALTH_ERR` status and observed OSD counts against the native PVE UI; counts without monitor/PG context do not prove recoverability.
- Verify root/admin vs read-only scoped API principals show limited resources and that the scanner labels the scope appropriately. Never infer complete cluster health from one successful GET.
- Verify no node hostname, Ceph FSID, VM ID, HA group ID, replication error text or auth credential leaks into any new resilience evidence JSON, report, or Codex summary.
- Confirm no PVE POST, PUT, DELETE, VM lifecycle calls, cluster state changes, Ceph scrubs or backup restore tasks are executed.
