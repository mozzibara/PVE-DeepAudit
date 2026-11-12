# PVE DeepAudit v0.5.12 — P0 seven-feature implementation and regression ledger

Baseline: `main@600b6ad8fefa0689aeb0a293a246279f4a97ad60`; source analysis: [100-project feature mapping](UPSTREAM-100-FEATURE-PRIORITY-2026-11-12.md). Work branch: `feat/v0.5.12-p0-seven-assurance`.

## What this release actually implements

This release implements **bounded, read-only subsets of all seven P0 code candidates**, not the entirety of the upstream projects' behavior. Tests are synthetic/host-independent until a separate PVE 8/9 hardware acceptance run.

| Candidate | Production module | Function-level behavior | Automated verification | Unresolved evidence |
| --- | --- | --- | --- | --- |
| **F03** backup/PBS proof chain | `backup_proof_chain.py` | `build_backup_proof_chain()` separates scheduled intent, sampled execution, visible stored artifacts, PBS verify job *last run*, snapshot-manifest verification, and independent restore | `test_p0_seven_assurance.py` F03 tests | Real PBS manifest/chunk verification, per-namespace ACL and witnessed restore |
| **F04** volume reference candidates | `volume_assurance.py`, `command.py`, `collect.py`, `cli.py` | `project_volume_inventory()` keyed 32-byte-per-run HMACs volids **before persistence**; `assess_volume_references()` compares scoped local volume content against attached and `unusedN` guest config refs | F04 projection, rejection, `SafeRunner` privacy, HMAC key variation and opt-in tests | Snapshot references, other nodes/guests, complete ACL; NEVER recommend deleting volumes |
| **F05** VLAN/SDN/firewall | `network_runtime_assurance.py` | `network_runtime_assurance()` joins running guest bridge-port VLAN membership and explicitly disabled PVE firewall options; warns only for observed contradictions | F05 running/stopped/unknown tests | Packet forwarding, OVS flow evaluation, firewall enforcement and network reachability |
| **F07** ZFS/LVM/mdRAID/SMART | `storage_risk_assurance.py` | `evaluate_storage_correlations()` parses bounded ZFS vdev READ/WRITE/CKSUM rows, counts md and LVM thin pools and directly name-matched disks | F07 checksum/missing/parent-count tests | Not all ZFS by-id names map to SMART, no scrub/resilver or filesystem integrity proof; parent and leaf ZFS counters can double count |
| **F08** task pagination | `backup_history_quality.py`, `cli.py` | `page_continuity()` detects time-order inversion, out-of-window records, changed total hints and invalid timestamps; no assertion of gap-free pagination | F08 order/hints/window tests | Concurrent offset page drift and per-user ACL can still hide tasks |
| **F09** backup schedule monitoring | `schedule_execution_assurance.py` | `schedule_execution_assurance()` joins scheduled job selection with sampled task log and operator-declared freshness. Disabled jobs do not count | F09 job/sampled/missing tests | Schedule firing, external cron notifications and unobserved tasks cannot be certified |
| **F14** vendor-safe SMART trends | `smart_model_assurance.py`, `history.py` | `smart_model_assurance()` flags contradictory device-reported normalized ATA thresholds and multibay identity collisions; historical ATA raw counter comparison requires stable primary/secondary ID, identical model and nonempty equal firmware | F14 contradiction/collision/firmware and strengthened older history regression tests | No vendor-specific raw unit transforms, independent model profiles or failure prediction |

## Read-only, privacy and completeness constraints

- No POST, PUT, DELETE, `qmrestore`, `vzdump` invocation, SMART self-test, USB reset, RAID rebuild, guest start/stop or network modification was added.
- `--volume-inventory` is **explicitly opt-in and off by default**. Even a PVE GET of storage image metadata may wake idle disks or cause network storage access.
- PVE volume selectors never enter durable evidence: a run-specific private HMAC key is used to project them; raw volume notes and credentials are discarded before `EvidenceStore.record`.
- A volume absent from the *visible* guest configs is a **possible unreferenced candidate**, not verified orphaned storage. Snapshot metadata, replication, other nodes, disabled storages, ACL and stopped/hidden guests may explain it.
- All new reports retain `restore_proven=False` / `independently_verified_restore=False`, `deletion_safe=False`, and `network_reachability_proven=False` when applicable.
- ZFS READ/WRITE/CKSUM parent rows and leaf rows can represent the **same events**. Summing reported rows is descriptive, never a count of unique physical errors.
- SMART ATA raw counters are not universally comparable. Missing model, firmware, secondary identity, or changed firmware produces uncertainty, not an increase finding.
- Existing reports can still contain user-visible configuration fields and may need privacy review before sharing; this release does not claim comprehensive redaction.
- All seven new areas produce selected scoped metrics or findings in `report.json`, and are included in `coverage` as partial/unavailable—not globally complete.

## Commands

```bash
# Safe default (F04 volume listing disabled)
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs

# Optional: additional storage metadata GETs; may wake sleeping storage
sudo .venv/bin/pve-deepaudit scan --output /var/lib/pve-deepaudit/runs --volume-inventory

# Verify portable report after scan
sudo .venv/bin/pve-deepaudit verify /var/lib/pve-deepaudit/runs/YOUR-RUN-ID
```

## CI / release acceptance

- `tests/test_p0_seven_assurance.py`: seven feature suites and negative privacy/permission/partial-result fixtures.
- `tests/test_scrutiny_safety.py`, `tests/test_metrics.py`: historically permissive ATA counter expectations updated to require matching model, firmware and independent identity corroboration.
- CI executes Python **3.11 and 3.13**, `compileall`, `pip check` and all unittest fixtures on Ubuntu generic runners.
- **Not executed by CI**: PVE 8/9 actual API, double-bay USB UASP/SAT electrical wake behavior, live VLAN packet tests, true PBS snapshot chunk verification, actual restore drill. See [real-host checklist](VERIFICATION-PLAN.md).

## Next acceptance gates (not automatically complete)

1. PVE 8 and 9: verify filtered node storage GET `--content images,rootdir` and per-scope guest configuration schemas, including permission denial and storage plugin differences.
2. External USB two-bay: characterize disk wake and UASP reset behavior; validate serial/WWN uniqueness across enclosure reboot and replug.
3. PBS: opt-in least privilege and actual independent restore-test evidence from a disposable separate target (operator-approved; never inside DeepAudit).
4. Network: PVE8/9 kernel bridge VLAN/veth and nft backend evidence; never infer reachability from configuration.
5. SMART firmware: manufacturer evidence before adding any vendor-specific raw decoding tables.
