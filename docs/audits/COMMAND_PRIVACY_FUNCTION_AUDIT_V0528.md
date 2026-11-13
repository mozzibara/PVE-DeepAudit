# v0.5.28 — command.py and privacy_projection.py function/branch & persistence boundary audit

Baseline: `main@86fd61fa90f4055cdb894f3317747393e2674c79` (v0.5.27).
Branch: `feat/command-privacy-boundary-v0528`.
Execution scope: private GitHub source review, synthetic source-shaped tests, isolated
EvidenceStore files, and GitHub Actions. **No production Proxmox, PBS,
SMART, RAID, ZFS, USB, guest, network or backup operation was executed.**

## A. Source inventory / limits

The built-in `tools/audit_source_inventory.py` enumerates every Python
function and AST decision site, including nested functions. At the final
code revision prior to the version-only commit:

| Scope | Functions | AST decision sites | Review candidates |
| --- | ---: | ---: | ---: |
| `command.py` | **21** | **585** | 39 |
| `privacy_projection.py` | **25** | **339** | 10 |
| Combined | **46** | **924** | **49** |
| Whole `src/pve_deepaudit/*.py` | **353** | **4,685** | 636 |

Whole source inventory remains 71 modules and 5 classes. These are **static
counts**: a decision site is not a covered test branch and a review candidate
is not a confirmed defect. The explicit function-shape gate in
`tests/test_command_privacy_function_matrix_v0528.py` fails if unclassified
functions are added to either high-risk module. Full runtime statement and
branch coverage is not claimed.

**Function groups inspected:**

- **Command admission and execution:** `_bounded_task_page_options`,
  `allowed`, `_bound_pve_probe_name`, `bounded_capture`,
  `bounded_capture.terminate`, `SafeRunner.__init__`, `SafeRunner.run`.
  Confirmed closed subprocess mode, fixed PATH, bounded capture, group kill
  on timeout/overflow, strict PVE GET command/name association and opt-ins.
- **Command response projectors:** `_safe_proxy_excerpt`,
  `_safe_openssl_certificate_text`, `_safe_journal_events`,
  `_task_state`, `_safe_task_index`, `_safe_task_detail`,
  `_safe_docker_response`, `_safe_auth_response`,
  `_safe_auth_response.principal_digest`, `_safe_acl_response`,
  `_safe_certificate_response`, `_safe_nft_tables`,
  `_safe_nft_ruleset`, and the nested lsblk substitution walker.
  Each is reviewed for raw strings, unknown input, cardinality and
  source-specific allowlist projection.
- **Privacy primitives:** `token`, `_json`, `_number`, `_simple`,
  `_id`, `_wwn`, `_hmac_selector`, `_mask_string`.
  HMAC key lifetime, bounded parsing and explicit numeric zero are retained.
- **Source privacy projectors:** `project_lsblk` (and nested walker),
  `project_smartctl`, `project_udev`, `project_node_disks`,
  `project_nvme_cli`, `project_guest_config`, `project_backup_jobs`,
  `project_backup_policy`, `project_task_log_events`,
  `project_cluster_resources`, `project_network_metadata`,
  `project_storage_inventory`, `project_guest_snapshot_list`.
- **Final report boundary:** `project_portable_report` and its nested
  `visit` and `where` functions. Per-run substitutions plus fail-closed
  raw selector check remain; reports still pass through `write_reports` redaction.

## B. Concrete reproduced defects and changes

| Priority | Before | After | Source |
| --- | --- | --- | --- |
| P0 — privacy | PVE `/cluster/resources` names, pools, descriptions written as raw JSON | Bounded VM/LXC structural metadata, HMAC guest name; original data used only in process | `project_cluster_resources`, `SafeRunner.run` |
| P0 — privacy | Kernel/system journal free text written even when it contains arbitrary identifiers | Only fixed USB-reset and I/O-error event labels persist; matched warning rules still fire | `_safe_journal_events` |
| P0 — execution safety | Direct `SafeRunner.run` accepted SMART `-a` without `-n standby` even without wake permission | Explicit `runner.wake_disks=True` is required for potentially waking SMART variant; guarded variant remains available | `SafeRunner.run` |
| P0 — projector bypass | An alternate journal name or opted-in `pct exec` Docker label could bypass its expected projector | Immutable command→probe-name mapping before spawn | `SafeRunner.run` |
| P0 — privacy | `openssl x509 -text` included Subject/SAN and host-specific text in evidence | Bounded certificate key bits and signature algorithm only persist; original remains process-local for existing checks | `_safe_openssl_certificate_text` |
| P0 — privacy | Host `ip -j` and PVE node-network GET persisted IPs, MACs and comments | Count-only, scope-labeled structural projections; raw remains in memory for topology and findings | `project_network_metadata` |
| P0 — privacy | PVE storage config and node inventory GET persisted backend names, mount paths and possibly remote identifiers | Per-run storage HMAC, explicit flags and numeric capacity only | `project_storage_inventory` |
| P0 — privacy | PVE QEMU/LXC snapshot list persisted human-assigned names, parents and descriptions | HMAC names/parents, bounded timestamp and explicit VM-state only | `project_guest_snapshot_list` |
| P0 — privacy | Docker name/image/Compose identifiers persisted raw or used cross-run bare SHA | Production runner uses per-run HMAC with bounded status; transient raw view retains health analysis | `_safe_docker_response`, `SafeRunner.run` |
| P0 — privacy | A full privacy selector substitution table silently skipped later identifiers | Abort before writing new evidence when the HMAC substitution budget is exceeded | `SafeRunner.run`, `_PrivacyBudgetExceeded` |

Source mappings are **before** EvidenceStore.record. Errors, oversized or
unsupported input fail closed. No new PVE GET endpoints, write commands or
disk self-tests were authorized. Data in process memory remains outside the
on-disk persistence guarantee and may be accessible to an administrator with
process-memory access.

## C. RED and regression evidence

- First RED [run 43415220253](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43415220253):
  **688 tests, 5 failing cases** — resource/journal raw text, journal
  label bypass, unguarded SMART.
- Certificate & guest-command RED:
  [run 43415942619](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43415942619).
- Network configuration/IP JSON RED:
  [run 43416472839](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43416472839).
- Storage config/snapshot list RED:
  [run 43416979961](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43416979961).
- Docker identity/unsalted digest RED:
  [run 43417537545](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43417537545).
- Exact journal event semantics RED:
  [run 43418712911](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43418712911).
- Private selector overflow RED:
  [run 43418877987](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43418877987).
- Post-fix
  [run 43419020694](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43419020694):
  **704 tests succeeded on Python 3.11 and 3.13**, including compile,
  CLI smoke and unprivileged mock-environment smoke.

Two direct synthetic test families were added:
`tests/test_command_privacy_red_v0528.py` (API/command/evidence sink tests) and
`tests/test_command_privacy_function_matrix_v0528.py` (static function
enumeration and projector rejects/positive zero/HMAC comparison).
The tests confirm that the persisted stdout and JSON evidence are minimized;
the in-process source remains available where needed for existing analyzers.

## D. Cross-effects and semantics

- `status=ok` still means a bounded source read succeeded, **not** health or
  comprehensive reachability. No absence-of-issue claim follows from an empty
  event list.
- Strict projection failure changes the source record to `error`, rather than
  recording raw output or claiming a valid empty list.
- Disk `-n standby` is still a best-effort guard with hardware-dependent
  behavior; no absolute non-wakeup claim is made.
- Plain confirmed zero/False persists for PVE storage `active`/`disable`
  and capacity counters. Missing bits are omitted, not defaulted.
- Human-supplied identifiers are HMACed with per-run keys; historical
  cross-run joins are not inferred.
- Existing report schema remains 1. Source-specific persisted stdout becomes
  more minimal but in-memory analysis retains the original where required;
  this is a deliberate evidence-format reduction, not a claim of strict
  backwards compatibility for consumers parsing raw persisted probe JSON.

## E. Outstanding limitations / next iteration

**NOT COMPLETE:** all 924 AST decision sites have been enumerated, but they
have not all been dynamically exercised in every response/state combination.
This patch focused on directly reproducible persistence leaks and command
gate exceptions. The new test matrix is not comprehensive official PVE 8/9
or PBS 4.x schema parity.

**Privacy residuals:** other fixed host command stdout, unclassified PVE
metadata families and external adapter reports are not all covered by new
pre-persistence field-level projections in this PR. General regex-based
EvidenceStore redaction is best-effort and is not equivalent to a universal
allowlist. Future audits should inventory every `SafeRunner.run` caller
and persistence sink and classify unprojected sources explicitly. The per-run private selector substitution cap is now checked before
writing the next evidence record: an overflowing unique-identifier table
raises `_PrivacyBudgetExceeded` rather than silently dropping identifiers.
This is tested synthetically but is not a general anonymity guarantee.

**Safety residuals:** a GET is not automatically free of storage side
effects. Current explicit backend/detail opt-ins are retained, but physical
spin-up behavior depends on actual PVE plugins, USB bridges, SMART transport
and controller/driver firmware. Unprivileged synthetic CI cannot establish
such properties.

**Hardware-only checks:** real PVE node ACL response variants, optical
certificate chain, OCI/PBS connectivity, SATA/USB standby behavior and
storage-device topologies require operator-supplied isolated evidence.
No live testing or destructive or state-changing operation was performed.
