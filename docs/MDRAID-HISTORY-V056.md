# v0.5.6 — two-point md RAID operation comparison

Refocused upstream theme: `Lazarev-Cloud/proxmox-prometheus-exporter` and
`prometheus/node_exporter` time-series health observations; `proxmox/pve-manager`
read-only host operations. The behavior is a DeepAudit-native offline
projection, **not** the upstream exporter daemon.

## Inputs and constraints

- Two schema-valid DeepAudit reports, identical explicit summary node.
- Both `metrics.mdraid` sources must be `status=observed`; each operation
  must be `active` and be one of recovery/resync/reshape/check/repair.
- Same `/dev/mdN`, supported RAID level and required-member count.
  Reused md names are not independently verified stable identities.
- UTC-aware report timestamps 60s–24h apart; bounded maximum 64
  array records per report.
- Percentages numeric, finite and in 0..100; duplicate md names rejected.
- Result in the existing offline `compare` output key `mdraid_progress`.
  Emits previous/current percentage and percentage point change only.
- Equal percentages mean **no observed movement in two samples**, not
  continuous lack of progress or a stalled disk. A decrease means likely
  operation restart or array identity uncertainty, not necessarily failure.
- No extrapolated ETA, throughput promise, recovery-success or failure verdict.

## Pending physical acceptance

On a real PVE node compare two distinct audit reports with actual 2-bay
USB SAT/UASP-backed md RAID. Verify member identity by independent
udev/serial/WWN mapping before interpreting a sequence. Observe USB reset
and controller reports separately; never initiate a rebuild or resync.
A single 2-point progress comparison is not RAID reliability certification.

Regression: `tests/test_upstream_mdraid_progress_window.py`. Requires
Python 3.11/3.13 CI success before PR merge.
