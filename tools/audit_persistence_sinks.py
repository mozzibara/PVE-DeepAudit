#!/usr/bin/env python3
"""v0.5.31 source-wide AST persistence callsite inventory.

The registry is deliberately keyed by module + enclosing function + called
primitive, *not* line number. Future unclassified writes break CI. The report
is an audit aid: static AST coverage does not prove runtime branch coverage.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "pve_deepaudit"
# Pin the reviewed aggregate AST-site count as well as function/primitive
# categories. A new call inside an already registered function would otherwise
# quietly inherit a previously reviewed classification.
EXPECTED_CALLSITES = 215

# The hard-coded registry is reviewed alongside the pre-write projections.
# A new sink cannot quietly inherit a "safe" label from a generic pattern.
REGISTERED: dict[tuple[str, str, str], tuple[str, str, str, str]] = {
    ("mvp02_collector", "inspect_interrupted_session", "fcntl.flock"):
        ("fixture-inspection-lock", "exclusive nonblocking existing parent lock; read-only crash prefix inspection, no resume", "0700-private-local", "offline-fixture"),
    ("mvp02_collector", "run_fixture", "fcntl.flock"):
        ("fixture-session-lock", "private directory lock for new C06 fixture ledger", "0700/0600-private-local", "offline-fixture"),
    ("mvp02_collector", "_run_native_session", "fcntl.flock"):
        ("native-c06-session-lock", "exclusive nonblocking existing private audit root; exact consumed admission and unique run", "0700/0600-private-local", "native-v3-candidate"),
    ("mvp02_collector", "export_native_session", "fcntl.flock"):
        ("native-export-lock", "exclusive private audit parent lock", "0700/0600-private-local", "native-v3-retrieval"),
    ("mvp02_collector", "export_native_session", "os.fdopen"):
        ("native-archive-stage", "new private pending ZIP only", "0700/0600-private-local", "native-v3-retrieval"),
    ("mvp02_collector", "export_native_session", "os.open"):
        ("native-sealed-evidence-read", "fixed snapshot member read-only nofollow and identity checked", "0700/0600-private-local", "native-v3-retrieval"),
    ("mvp02_collector", "export_native_session", "archive.open"):
        ("native-archive-member", "stored ZIP member from sealed private evidence", "0700/0600-private-local", "native-v3-retrieval"),
    ("mvp02_collector", "export_native_session", "out.write"):
        ("native-archive-member", "bounded streaming bytes of verified source", "0700/0600-private-local", "native-v3-retrieval"),
    ("mvp02_collector", "export_native_session", "os.fsync"):
        ("native-archive-publication", "durable private ZIP and directory publication", "0700/0600-private-local", "native-v3-retrieval"),
    # MVP02 I04/I46: bounded C06 supervisor; actual candidate requires consumed Native Context.
    ("mvp02_execution", "_w2_kernel_dirs", "os.open"):
        ("fixed-w2-kernel-directory-read", "fixed components and sealed numeric PID/FD; O_RDONLY/O_DIRECTORY/O_NOFOLLOW; no persistence or registered route", "no-write", "review-candidate"),
    ("mvp02_execution", "_w2_kernel_text", "os.open"):
        ("fixed-w2-kernel-file-read", "fixed procfs files and derived fdinfo; read-only nofollow 4096-byte cap, transient only", "no-write", "review-candidate"),
    ("mvp02_execution", "_w2_g_chain", "os.open"):
        ("fixed-w2-fixture-ancestry-read", "qualified bounded components under synthetic mount dirfd; O_RDONLY/O_DIRECTORY/O_NOFOLLOW; no write or live route", "no-write", "offline-fixture"),
    ("mvp02_execution", "_w2_g_member", "os.open"):
        ("fixed-w2-fixture-membership-read", "fixed cgroup.procs, read-only nofollow, 4096-byte bound, transient guarded PID membership only", "no-write", "offline-fixture"),
    ("mvp02_execution", "_w2_fixture_dirfd_sample", "os.open"):
        ("fixed-w2-fixture-control-read", "fixed cgroup-v2 control names, synthetic dirfd only; O_RDONLY/O_NOFOLLOW/O_NONBLOCK, 4096-byte bound; no data sink or live route", "no-write", "offline-fixture"),
    ("mvp02_execution", "_p2_usb_field", "path.open"):
        ("fixed-usb-sysfs-read", "fixed sysfs disk and USB ancestor attributes, 128-byte ASCII limit, no identifiers persisted", "offline-host-read", "review-candidate"),
    ("mvp02_execution", "_p2_usb_capture", "os.open"):
        ("fixed-usb-device-read", "exact sealed sd disk, O_RDONLY/O_NONBLOCK/O_NOFOLLOW/CLOEXEC; same open description, explicit SAT power guard", "offline-host-read", "review-candidate"),
    ("mvp02_execution", "_p2_lvm_confined_report", "os.open"):
        ("fixed-lvm-device-read", "sealed eligible NVMe PV only; read-only/no-follow/nonblocking handle, before/after identity; not same-OFD LVM proof", "offline-host-read", "review-candidate"),
    ("mvp02_execution", "_guarded_stdout", "subprocess.Popen"):
        ("fixed-native-guarded-query", "fixed scoped LVM or NIC/firewall query in admitted leaf; transient bounded output and exact pre/post identity; no raw persistence", "private-session-pipe", "native-v3-candidate"),
    ("mvp02_execution", "read_pressure_summary", "open"):
        ("kernel-pressure-read", "six fixed procfs summaries, read-only ASCII, 64KiB cap; normalized counters only", "offline-host-read", "offline-fixture"),
    ("mvp02_execution", "_write_control", "os.open"):
        ("fixture-cgroup-control", "owned leaf fixed controls only; no controller activation", "delegated-session-boundary", "fixture-or-native-candidate"),
    ("mvp02_execution", "_write_control", "os.write"):
        ("fixture-cgroup-control", "exact limit, own gated child PID or own leaf kill", "delegated-session-boundary", "fixture-or-native-candidate"),
    ("mvp02_execution", "delegated_leaf", "os.open"):
        ("fixture-cgroup-directory/control", "exclusive predelegated parent and unique own leaf", "delegated-session-boundary", "fixture-or-native-candidate"),
    ("mvp02_execution", "delegated_leaf", "fcntl.flock"):
        ("fixture-cgroup-lock", "nonblocking cooperative lock on existing delegated parent", "delegated-session-boundary", "fixture-or-native-candidate"),
    ("mvp02_execution", "delegated_leaf", "os.mkdir"):
        ("fixture-cgroup-leaf", "new unique owned leaf only", "delegated-session-boundary", "fixture-or-native-candidate"),
    ("mvp02_execution", "delegated_leaf", "os.rmdir"):
        ("fixture-cgroup-leaf", "remove only identity-checked empty own leaf", "delegated-session-boundary", "fixture-or-native-candidate"),
    ("mvp02_execution", "_capture_worker", "subprocess.Popen"):
        ("fixed-offline-worker", "fixed fixture or admitted registered worker, gated stdin, bounded projected streams", "private-session", "fixture-or-native-candidate"),
    ("mvp02_execution", "_capture_worker", "os.write"):
        ("fixed-worker-gate", "single release byte to just-created child pipe", "private-fixture", "offline-fixture"),
    ("mvp02_execution", "_run_session", "fcntl.flock"):
        ("fixture-session-lock", "nonblocking lock of explicit private output directory", "0700/0600-private-local", "offline-fixture"),
    ("mvp02_execution", "__call__", "os.write"):
        ("supervisor-progress-pipe", "one of H/P/W/E single bytes on private nonblocking supervisor pipe; no source data", "offline-fixture-pipe", "offline-fixture"),
    ("mvp02_execution", "_supervise_fixture", "os.write"):
        ("supervisor-receipt-pipe", "at most 4096 bytes to just-created private parent pipe; no file write", "private-session-pipe", "fixture-or-native-candidate"),
    ("mvp02_execution", "_bounded_replay", "subprocess.Popen"):
        ("fixed-offline-replay", "private session path, fixed verifier, exact independent admission digest for Native, bounded receipt", "private-session", "fixture-or-native-candidate"),
    ("mvp02_execution", "_bounded_replay", "os.write"):
        ("fixed-replay-gate", "single release byte to just-created verifier pipe", "private-fixture", "offline-fixture"),
    ("cli", "do_deep_plan", "sys.stdout.write"):
        ("private-unsigned-plan", "canonical local v3 plan only; no signing, private key or actual audit result", "local-operator-stdout", "native-v3-candidate"),
    ("mvp02_execution", "_native_w2_workload_worker", "sys.stdout.buffer.write"):
        ("fixed-workload-receipt-pipe", "approved typed local/ancestor controls and exact release only; raw identities transient; parent validates and seals", "private-session-pipe", "native-v3-candidate"),
    ("mvp02_execution", "_native_guarded_network_worker", "sys.stdout.buffer.write"):
        ("guarded-worker-pipe", "bounded fixed NIC/firewall output only after pre/post identity equality; parent projects before persistence", "private-session-pipe", "native-v3-candidate"),
    # UC STEP 02: 18 explicitly reviewed local-only sites (13 keys).
    # Raw persistence is NOT a portable/AI output and never changes legacy gates.
    ("local_audit", "_control_read", "os.open"):
        ("local-cgroup-read", "fixed control pseudo-file, no-follow", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_control_write", "os.open"):
        ("local-cgroup-control", "own dedicated leaf control files only", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_control_write", "os.write"):
        ("local-cgroup-control", "fixed exact limit or own leaf kill value", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "spawn_kwargs", "os.open"):
        ("local-cgroup-attach", "own leaf cgroup.procs descriptor", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_join_before_exec", "os.write"):
        ("local-cgroup-attach", "0 means child itself before exec", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_global_lock", "os.open"):
        ("local-global-lock", "root-owned fixed /run directory or existing private lock inode", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_global_lock", "fcntl.flock"):
        ("local-global-lock", "exclusive nonblocking cooperative lock", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_cgroup_session", "os.open"):
        ("local-cgroup-read", "fixed cgroup2 mount, dedicated parent, own leaf/control only", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_cgroup_session", "os.mkdir"):
        ("local-cgroup-leaf", "unique own leaf, no parent controller changes", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_cgroup_session", "os.rmdir"):
        ("local-cgroup-leaf", "only own empty leaf after population check", "root-owned-runtime-boundary", "local-run"),
    ("local_audit", "_private_dir", "os.open"):
        ("read-only-dirfd", "absolute directory walk; no-follow", "0700/0600/private-local", "local-run"),
    ("local_audit", "_new_dir", "os.mkdir"):
        ("local-private-raw-layout", "exclusive audit run directory; 0700", "0700/0600/private-local", "local-run"),
    ("local_audit", "_new_dir", "os.open"):
        ("read-only-dirfd", "exclusive run directory; no-follow", "0700/0600/private-local", "local-run"),
    ("local_audit", "_new_dir", "os.fsync"):
        ("local-raw-durability", "parent directory checkpoint", "0700/0600/private-local", "local-run"),
    ("local_audit", "_new_file", "os.open"):
        ("local-private-raw-sink", "fixed operation filenames; O_EXCL/O_NOFOLLOW/0600", "0700/0600/private-local", "local-run"),
    ("local_audit", "_write_all", "os.write"):
        ("local-private-raw-sink", "raw stdout/stderr or bounded metadata; private dirfd", "0700/0600/private-local", "local-run"),
    ("local_audit", "_publish", "os.fsync"):
        ("local-raw-durability", "pending metadata and directory checkpoint", "0700/0600/private-local", "local-run"),
    ("local_audit", "_rename_noreplace", "bound-writer:libc.renameat2"):
        ("local-private-no-replace-kernel-publication", "Linux renameat2 RENAME_NOREPLACE, same private dirfd, fixed relative names; no fallback", "0700/0600/private-local", "local-run"),
    ("local_audit", "_publish", "_rename_noreplace"):
        ("local-private-atomic-metadata", "same private dirfd; new fixed filename", "0700/0600/private-local", "local-run"),
    ("local_audit", "_publication_guard", "os.fsync"):
        ("local-private-publication-guard", "empty exclusive marker and directory before final rename", "0700/0600/private-local", "local-run"),
    ("local_audit", "_publish", "os.unlink"):
        ("local-private-publication-guard", "only own checkpoint marker after final metadata directory fsync", "0700/0600/private-local", "local-run"),
    ("local_audit", "_write_local_documents", "_rename_noreplace"):
        ("local-derived-publication", "unique pending directory to final within same private parent", "0700/0600/private-local", "local-run"),
    ("local_audit", "_write_local_documents", "os.fsync"):
        ("local-derived-publication", "parent checkpoint before publication guard removal", "0700/0600/private-local", "local-run"),
    ("local_audit", "_write_local_documents", "os.unlink"):
        ("local-derived-publication", "only own publication marker after directory checkpoint", "0700/0600/private-local", "local-run"),
    ("local_audit", "_capture", "os.fsync"):
        ("local-raw-durability", "directory, raw chunks and completion checkpoints", "0700/0600/private-local", "local-run"),
    ("local_audit", "_capture", "subprocess.Popen"):
        ("local-fixed-read-only-process", "registry argv only via public root entrypoint; private fixture injection in tests; no shell", "0700/0600/private-local", "local-run"),
    ("local_audit", "append", "os.fsync"):
        ("local-segment-durability", "new private part directory and retained chunk checkpoints", "0700/0600/private-local", "local-run"),
    ("local_audit", "_run", "fcntl.flock"):
        ("nonblocking-local-run-lock", "same private output directory; no file creation", "no-data-write", "local-run"),
    ("mvp02_local_audit", "_run", "fcntl.flock"):
        ("nonblocking-local-run-lock", "synthetic-only versioned private output directory; no file creation", "no-data-write", "local-run"),
    ("local_audit", "guard", "open"):
        ("device-boot-identity-read", "fixed kernel boot_id path, bounded ASCII read only", "no-write", "unregistered-device-primitive"),
    ("local_audit", "_read_blob", "os.open"):
        ("read-only-raw-verifier", "private regular no-follow/nonblock evidence read", "0700/0600/private-local", "local-run"),
    ("admin_readonly_runtime", "read_admin_inventory", "b.json"):
        ("bounded-read-parser", "in-memory authoritative node/resource JSON", "no-write", "process"),
    ("admin_readonly_runtime", "_target_guard", "budget.json"):
        ("bounded-read-parser", "in-memory target config/status JSON", "no-write", "process"),
    ("admin_readonly_runtime", "_collect_claimed_linux", "b.json"):
        ("bounded-read-parser", "in-memory fixed QGA capability JSON", "no-write", "process"),
    ("release_management", "_verify_admin_launch", "os.open"):
        ("read-only-lock-descriptor", "existing protected release lock", "O_RDONLY/O_NOFOLLOW", "process"),
    ("release_management", "_verify_admin_launch", "fcntl.flock"):
        ("nonblocking-lock-check", "existing release lock", "no-data-write", "process"),
    ("release_management", "_claim_native_session", "os.write"):
        ("operator-private-consumption-receipt", "fixed exclusive approval marker; hashes/run id only", "0600/O_EXCL", "installation"),
    # v0.5.43 guest-local only: normalized package/systemd/image metadata,
    # operator-only path whose existing parent is owned by caller and mode 0700.
    # Never model-facing; report/persistence integration is explicitly separate.
    # P0-2 conda: bounded manifests are opened read-only with O_NOFOLLOW,
    # regular-file/size checks, and name/version-only transient projection.
    ("guest_readonly_collector", "_conda_packages", "os.open"):
        ("read-only", "approved conda-meta JSON", "O_RDONLY/O_NOFOLLOW", "process-lifetime"),
    ("guest_readonly_collector", "_conda_packages", "os.fdopen"):
        ("read-only", "bounded duplicate read descriptor", "rb", "process-lifetime"),
    ("guest_readonly_collector", "_save_private", "os.open"):
        ("operator-private-allowlisted-guest-metadata", "explicit owner-only output", "0600/O_EXCL/O_NOFOLLOW", "one-guest-run"),
    ("guest_readonly_collector", "_save_private", "os.fdopen"):
        ("operator-private-guest-descriptor", "new exclusive owner-only file", "0600", "one-guest-run"),
    ("guest_readonly_collector", "_save_private", "stream.write"):
        ("operator-private-normalized-inventory", "not exported to AI or host EvidenceStore", "0600", "one-guest-run"),
    ("guest_readonly_collector", "_save_private", "os.fsync"):
        ("operator-private-output-sync", "exclusive guest inventory descriptor", "0600", "one-guest-run"),
    ("guest_readonly_collector", "_save_private", "path.unlink"):
        ("guest-private-failure-cleanup", "exclusive new output only", "0600", "failed-guest-write"),
    ("evidence", "__init__", "output.mkdir"):
        ("static-directory", "random-run-parent", "0700", "run-lifetime"),
    ("evidence", "__init__", "self.path.mkdir"):
        ("static-directory", "random-run-id", "0700", "run-lifetime"),
    ("evidence", "__init__", "mkdir"):
        ("static-directory", "evidence-subfolder", "0700", "run-lifetime"),
    ("evidence", "record", "self._private_write"):
        ("pre-projected", "evidence/NNNN.json", "0600", "run-lifetime"),
    ("evidence", "_private_write", "os.open"):
        ("private-descriptor", "run/namespace/file", "0600/0700", "run-lifetime"),
    ("evidence", "_private_write", "os.fdopen"):
        ("private-descriptor", "run/namespace/file", "0600", "run-lifetime"),
    ("evidence", "_private_write", "output.write"):
        ("private-descriptor", "run/namespace/file", "0600", "run-lifetime"),
    ("evidence", "_private_write", "os.mkdir"):
        ("static-directory", "metadata/", "0700", "run-lifetime"),
    ("evidence", "write", "self._private_write"):
        ("strict-json-projected", "metadata/static-name.json", "0600", "run-lifetime"),
    ("evidence", "json", "self.write"):
        ("strict-json-projected", "metadata/static-name.json", "0600", "run-lifetime"),
    # P0-1: only structural guest counts/statuses reach the pre-write projector.
    # The guest-local raw inventory and source credential never enter this call.
    ("guest_evidence_import", "correlate_guest_evidence", "store.json"):
        ("strict-json-projected", "metadata/guest-import.json", "0600", "run-lifetime"),
    # P0-4: only in-process validated technical bundles are persisted beneath
    # an existing owner-only 0700 root; no raw collector stdout/stderr or
    # AI-facing detailed guest package/service names are written.
    # Durable challenge ledger: fixed hash filenames, timestamps/MAC and one-bit
    # consumption only; no raw guest identity, nonce, key or payload on disk.
    ("predeploy_integration", "_exclusive", "os.open"):
        ("operator-private-ledger", "pinned directory/exclusive hash marker", "0700/0600", "installation"),
    ("predeploy_integration", "_exclusive", "os.write"):
        ("operator-private-ledger", "timestamp/MAC or consumed bit", "0600/O_EXCL", "installation"),
    ("predeploy_integration", "_exclusive", "os.fsync"):
        ("operator-private-ledger", "file and directory durability", "no additional data", "installation"),
    ("predeploy_integration", "load_guest_intake", "os.open"):
        ("operator-private-one-use-marker", "owner-only intake/consumed", "0600/O_EXCL", "one-batch"),
    ("release_management", "native_initial_stage", "tempfile.mkdtemp"):
        ("operator-approved-private-layout", "new private sibling of fixed Native base", "0700/root", "staging"),
    ("release_management", "native_initial_stage", "mkdir"):
        ("operator-approved-layout", "private staged releases directory", "0755/root", "installation"),
    ("release_management", "native_initial_stage", "staging.chmod"):
        ("operator-approved-layout", "verified new Native layout", "0755/root", "installation"),
    ("release_management", "native_initial_stage", "staging.rename"):
        ("operator-approved-layout", "atomic publication of new Native base", "root-only", "installation"),
    ("release_management", "native_initial_stage", "shutil.rmtree"):
        ("operator-private-failure-cleanup", "only newly created staging sibling", "root-only", "failed-stage"),
    ("release_management", "_stage_lock", "os.open"):
        ("operator-directory-lock", "protected parent directory descriptor", "read-only", "stage"),
    ("release_management", "_stage_lock", "fcntl.flock"):
        ("operator-directory-lock", "exclusive stage serialization", "no data", "stage"),
    ("release_management", "_sync_directory", "os.open"):
        ("operator-durability", "protected directory descriptor", "read-only", "operation"),
    ("release_management", "_sync_directory", "os.fsync"):
        ("operator-durability", "directory metadata sync", "no new data", "operation"),
    ("release_management", "_claim_native_session", "os.open"):
        ("operator-private-session-ledger", "protected directory and exclusive hash marker", "0700/0600/O_EXCL", "installation"),
    ("release_management", "_claim_native_session", "os.fsync"):
        ("operator-private-session-ledger", "durable approval consumption", "no additional data", "installation"),
    ("autonomous_runtime", "run_native_family", "write_reports"):
        ("strict-json-projected", "one exact Native targeted portable report", "0700/0600", "one run"),
    ("release_management", "native_control_transition", "retained.rename"):
        ("operator-approved-control-recovery", "fixed retained exact signed control", "root-only", "installation"),
    ("release_management", "native_control_transition", "CONTROL.rename"):
        ("operator-approved-control-retirement", "fixed exact signed retained sibling", "root-only", "installation"),
    ("release_management", "native_control_transition", "pending.rename"):
        ("operator-approved-control-replacement", "verified pending exact signed control", "root-only", "installation"),
    ("release_management", "native_personal_exec", "subprocess.run"):
        ("personal-local-signed-child", "exact active signed entrypoint and exclusive private Raw/Report roots", "existing Local limits and verified sealed replay", "local-operator"),
    ("release_management", "_run_native_child", "subprocess.Popen"):
        ("operator-approved-root-audit-child", "exact signed Native child/cgroup cancellation", "fixed argv/no shell/no raw output", "one scan"),
    ("release_management", "_run_native_child", "subprocess.run"):
        ("operator-approved-root-audit-child", "verified immutable active release/fixed scan argv", "fixed env/no shell/no captured raw output", "one scan"),
    ("release_management", "native_services_inactive", "subprocess.run"):
        ("read-only-service-state", "two fixed DeepAudit units", "no restart", "process"),
    ("release_management", "native_deactivate", "unlink"):
        ("operator-approved-pointer-removal", "/opt/pve-deepaudit/active only", "root-only", "first-install recovery"),
    ("predeploy_integration", "write_native_technical", "folder.mkdir"):
        ("operator-private-technical-root", "current owner-private EvidenceStore/technical", "0700", "one-run"),
    ("predeploy_integration", "write_native_technical", "write_technical_bundle"):
        ("operator-private-prevalidated-report", "current run/technical", "0600/0700", "one-run"),
    ("technical_reports", "_writer", "os.open"):
        ("operator-private-prevalidated-report", "private/*.json|md", "0600/O_EXCL/O_NOFOLLOW", "one-offline-report"),
    ("technical_reports", "_writer", "os.fdopen"):
        ("operator-private-descriptor", "new exclusive technical report file", "0600", "one-offline-report"),
    ("technical_reports", "_writer", "output.write"):
        ("operator-private-projected-technical-report", "private/*.json|md", "0600", "one-offline-report"),
    ("technical_reports", "write_technical_bundle", "dest.mkdir"):
        ("operator-private-report-subdir", "private/guests|services", "0700", "one-offline-report"),
    ("reports", "write_reports", "os.open"):
        ("report-semantic-projected", "report.json/md/html", "0600", "run-lifetime"),
    ("reports", "write_reports", "os.fdopen"):
        ("report-semantic-projected", "report.json/md/html", "0600", "run-lifetime"),
    ("reports", "write_reports", "fp.write"):
        ("report-semantic-projected", "report.json/md/html", "0600", "run-lifetime"),
    ("autonomous_probes", "run_probe_batch", "write_reports"):
        ("report-semantic-projected", "autonomous-readonly/report.json/md/html", "0600", "run-lifetime"),
    ("autonomous_runtime", "run_autonomous_audit", "write_reports"):
        ("report-semantic-projected", "adaptive-readonly/report.json/md/html", "0600", "run-lifetime"),
    ("ssh_gateway", "append_event", "os.open"):
        ("private-descriptor", "owned audit root/ssh-gateway-events.jsonl", "0600/0700", "bounded-append-only"),
    ("ssh_gateway", "append_event", "os.write"):
        ("pre-enumerated-event-json", "ssh-gateway-events.jsonl", "0600", "bounded-append-only"),
    # The new root-owned UDS broker writes only its fixed socket inode and
    # enumerated journal event. No host configuration or collected stdout is
    # written by the privileged service.
    ("privileged_broker", "serve_broker", "server.bind"):
        ("root-owned-uds-inode", "/run/pve-deepaudit/broker.sock", "0660", "service-lifetime"),
    ("privileged_broker", "serve_broker", "os.chown"):
        ("root-owned-uds-ownership", "/run/pve-deepaudit/broker.sock", "root:pve-audit", "service-lifetime"),
    ("privileged_broker", "serve_broker", "os.chmod"):
        ("root-owned-uds-mode", "/run/pve-deepaudit/broker.sock", "0660", "service-lifetime"),
    ("privileged_broker", "serve_broker", "path.unlink"):
        ("root-owned-uds-cleanup", "/run/pve-deepaudit/broker.sock", "owner-checked", "service-shutdown"),
    ("privileged_broker", "handle_connection", "syslog.syslog"):
        ("enumerated-privileged-event", "system journal enum-only outcome", "system-journal", "operator-journal-policy"),
    ("ssh_gateway", "exclusive_audit_session", "fcntl.flock"):
        ("existing-gateway-session-lock", "private nonroot SSH gateway exclusive audit lock", "LOCK_EX|LOCK_UN", "one-session"),
    ("ssh_gateway", "exclusive_audit_session", "os.open"):
        ("private-concurrency-lock", "owner-only gateway audit lock", "0600/0700", "one-session"),
    ("ai_audit_tools", "export_safe_bundle", "os.open"):
        ("private-export-descriptor", "pre-verified-ai-safe-bundle-only", "0600", "operator-export"),
    ("ai_audit_tools", "export_safe_bundle", "os.fdopen"):
        ("private-export-descriptor", "pre-verified-ai-safe-bundle-only", "0600", "operator-export"),
    ("ai_audit_tools", "export_safe_bundle", "handle.write"):
        ("ai-minimal-structured-projection", "ai-safe-bundle.json", "0600", "operator-export"),
    ("ai", "_bounded_codex", "tempfile.TemporaryFile"):
        ("AI-input-projected", "unlinked-temporary-stdin", "private", "process-lifetime"),
    ("ai", "_bounded_codex", "prepared.write"):
        ("AI-input-projected", "unlinked-temporary-stdin", "private", "process-lifetime"),
    ("ai", "analyze", "tempfile.TemporaryDirectory"):
        ("isolated-child-cwd", "pve-ai-*/", "private", "process-lifetime"),
    ("ai", "analyze", "os.open"):
        ("AI-structured-projected", "ai-analysis.md", "0600", "run-lifetime"),
    ("ai", "analyze", "os.fdopen"):
        ("AI-structured-projected", "ai-analysis.md", "0600", "run-lifetime"),
    ("ai", "analyze", "handle.write"):
        ("AI-structured-projected", "ai-analysis.md", "0600", "run-lifetime"),
    ("attest", "seal_run", "os.open"):
        ("static-integrity-only", "attestation.json", "0600", "run-lifetime"),
    ("attest", "seal_run", "os.fdopen"):
        ("static-integrity-only", "attestation.json", "0600", "run-lifetime"),
    ("attest", "seal_run", "json.dump"):
        ("static-integrity-only", "attestation.json", "0600", "run-lifetime"),
    ("attest", "seal_run", "output.unlink"):
        ("failure-cleanup", "attestation.json", "0600", "failed-write-only"),
    ("safeio", "read_regular_bounded", "os.open"):
        ("read-only", "untrusted-input", "no-write", "none"),
    ("config_archive", "_file_digest", "os.open"):
        ("read-only", "existing-host-config", "no-write", "none"),
    ("pbs_readonly", "_get_json", "opener.open"):
        ("read-only-network", "PBS-GET", "no-write", "none"),
    ("command", "run", "self.store.record"):
        ("pre-projected", "EvidenceStore.record()", "0600", "run-lifetime"),
    ("direct_evidence", "record_direct", "store.record"):
        ("pre-projected", "EvidenceStore.record()", "0600", "run-lifetime"),
    ("cli", "scan", "write_reports"):
        ("report-semantic-projected", "report.json/md/html", "0600", "run-lifetime"),
    ("command", "bounded_capture", "subprocess.Popen"):
        ("external-execution", "read-only-capture-pipes", "no-app-file-write",
         "child-side-effects-not-proven"),
    ("ai", "_bounded_codex", "subprocess.Popen"):
        ("external-runtime-unverified", "Codex child and inherited HOME",
         "outside-Python-write-proof", "external-process-policy-dependent"),
    ("command", "bounded_capture", "getattr:dynamic"):
        ("reviewed-pipe-selector", "child.stdout/child.stderr only",
         "no-file-write", "process-lifetime"),
    ("ai", "_bounded_codex", "getattr:dynamic"):
        ("reviewed-pipe-selector", "proc.stdout/proc.stderr only",
         "no-file-write", "process-lifetime"),
    ("cli", "scan", "getattr:dynamic"):
        ("reviewed-argument-selector", "fixed CLI adapter argument names",
         "no-file-write", "process-lifetime"),
    ("config_archive", "_file_digest", "getattr:dynamic"):
        ("reviewed-stat-attributes", "fixed stat_result immutable field names",
         "no-file-write", "process-lifetime"),
    # Signed release packaging: exact allowlisted source projection, external
    # detached signature, and no runtime secrets. Host writes below require a
    # local root operator, a pinned trust anchor and stopped broker service.
    ("release_management", "_write_new", "os.open"):
        ("release-bounded-file", "operator-chosen offline bundle or private root staging", "0600/O_EXCL/O_NOFOLLOW", "release-lifetime"),
    ("release_management", "_write_new", "os.fdopen"):
        ("release-bounded-fd", "exclusive staged file descriptor", "0600", "release-lifetime"),
    ("release_management", "_write_new", "handle.write"):
        ("release-bounded-bytes", "allowlisted package source and signed metadata", "0600", "release-lifetime"),
    ("release_management", "_write_new", "os.fsync"):
        ("release-sync", "exclusive package file descriptor", "0600", "release-lifetime"),
    ("release_management", "_write_new", "path.unlink"):
        ("release-failure-cleanup", "private exclusive new file", "owner-only", "failed-write"),
    ("release_management", "_command", "subprocess.run"):
        ("offline-crypto-only", "ssh-keygen detached sign/verify, fixed namespace", "no-host-mutation", "process"),
    ("release_management", "run", "subprocess.run"):
        ("local-provenance-read", "git rev-parse/status source worktree", "no-host-command", "process"),
    ("release_management", "build_bundle", "output.mkdir"):
        ("offline-bundle-directory", "operator-specified new external directory", "0700", "bundle-lifetime"),
    ("release_management", "build_bundle", "mkdir"):
        ("offline-allowlisted-package-subdir", "src/python-source+json", "0700", "bundle-lifetime"),
    ("release_management", "build_bundle", "shutil.rmtree"):
        ("bundle-failure-cleanup", "new external output only", "0700", "failed-build"),
    ("release_management", "_stage_bundle", "tempfile.mkdtemp"):
        ("root-only-stage-directory", "/opt/pve-deepaudit/releases/.stage-*", "0700", "temporary-stage"),
    ("release_management", "_stage_bundle", "mkdir"):
        ("root-only-stage-subdirectory", "allowlisted src/data dirs", "0700", "temporary-stage"),
    ("release_management", "_stage_bundle", "chmod"):
        ("immutable-stage-mode", "new root-owned release files and folders", "0444/0555", "release-lifetime"),
    ("release_management", "_stage_bundle", "staging.chmod"):
        ("immutable-stage-root-mode", "new root-owned release root", "0555", "release-lifetime"),
    ("release_management", "_stage_bundle", "staging.rename"):
        ("atomic-versioned-release", "private stage -> unique /opt/.../releases/id", "root-owned/0555", "release-lifetime"),
    ("release_management", "_stage_bundle", "shutil.rmtree"):
        ("root-private-stage-cleanup", "private .stage-* only", "root-only", "failed-stage"),
    ("release_management", "_service_inactive", "subprocess.run"):
        ("stopped-service-check", "systemctl show read-only unit state", "no-restart", "process"),
    ("release_management", "_operator_lock", "os.open"):
        ("root-private-operator-lock", "/opt/pve-deepaudit/.release-switch.lock", "0600/O_NOFOLLOW", "release-lifetime"),
    ("release_management", "_operator_lock", "fcntl.flock"):
        ("exclusive-release-switch-guard", "root-owned release lock descriptor", "LOCK_EX|LOCK_NB", "one-switch"),
    ("release_management", "switch_release", "os.symlink"):
        ("manual-root-operator-link-create", "private temporary active pointer", "root-only", "one-switch"),
    ("release_management", "switch_release", "os.replace"):
        ("manual-root-operator-atomic-pointer", "/opt/pve-deepaudit/active", "root-only", "one-switch"),
    ("release_management", "switch_release", "temporary.unlink"):
        ("manual-link-failure-cleanup", "temporary active pointer only", "root-only", "failed-switch"),

}

WRITE_CALLS = {
    "open", "builtins.open", "io.open", "os.open", "os.fdopen", "os.write",
    "os.mkdir", "os.makedirs", "os.replace", "os.system", "os.popen",
    "os.chown", "os.chmod", "os.fsync", "os.symlink", "os.unlink",
    "os.rename", "os.rmdir", "fcntl.flock", "server.bind", "syslog.syslog",
    "libc.renameat2", "_rename_noreplace",
    "json.dump", "pickle.dump",
    "tempfile.TemporaryFile", "tempfile.NamedTemporaryFile",
    "tempfile.TemporaryDirectory", "tempfile.SpooledTemporaryFile",
    "tempfile.mkstemp", "tempfile.mkdtemp",
    "shutil.copy", "shutil.copy2", "shutil.copyfile",
    "shutil.copytree", "shutil.move", "shutil.rmtree",
    "logging.FileHandler", "logging.handlers.RotatingFileHandler",
    "logging.handlers.TimedRotatingFileHandler", "logging.basicConfig",
    "traceback.print_exc", "traceback.print_exception",
    "contextlib.redirect_stdout", "contextlib.redirect_stderr",
    "subprocess.Popen", "subprocess.run", "subprocess.call",
    "subprocess.check_call", "subprocess.check_output",
    "importlib.import_module", "exec", "eval",
    "write_reports", "write_technical_bundle", "self._private_write", "self.write",
    "self.store.record", "store.record",
}
WRITABLE_METHODS = {
    "write", "write_text", "write_bytes", "mkdir", "unlink", "rename",
    "touch", "chmod", "symlink_to", "writelines", "to_csv", "to_json", "save", "json",
}


def symbol(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = symbol(node.value)
        return prefix + "." + node.attr if prefix else node.attr
    if isinstance(node, ast.Call):
        return symbol(node.func)
    return ""


class Detector(ast.NodeVisitor):
    """Conservative AST candidate discovery, including common indirections.

    Imports, simple writer aliases, static getattr() writer selectors and
    external process boundaries are included. Runtime monkeypatches,
    dynamic import hooks and third-party internals remain outside proof.
    """
    def __init__(self, module: str):
        self.module = module
        self.stack: list[str] = []
        self.hits: list[dict] = []
        self.import_aliases: dict[str, str] = {}
        self.bound_writers: dict[str, str] = {}

    def _resolved(self, value: str) -> str:
        prefix, sep, rest = value.partition(".")
        if prefix in self.bound_writers:
            return self.bound_writers[prefix] + (sep + rest if sep else "")
        if prefix in self.import_aliases:
            return self.import_aliases[prefix] + (sep + rest if sep else "")
        return value

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.import_aliases[alias.asname or alias.name.split(".")[0]] = (
                alias.name if alias.asname else alias.name.split(".")[0])

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and node.level == 0:
            for alias in node.names:
                if alias.name != "*":
                    self.import_aliases[alias.asname or alias.name] = (
                        node.module + "." + alias.name)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.stack.append(node.name)
        saved = self.bound_writers
        self.bound_writers = dict(saved)
        self.generic_visit(node)
        self.bound_writers = saved
        self.stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node: ast.Assign) -> None:
        value = self._resolved(symbol(node.value))
        leaf = value.rsplit(".", 1)[-1]
        candidate = None
        if isinstance(node.value, ast.Attribute) and (
                leaf in WRITABLE_METHODS or value in WRITE_CALLS):
            candidate = "bound-writer:" + value
        elif isinstance(node.value, ast.Call) and self._resolved(
                symbol(node.value.func)) in {"getattr", "builtins.getattr"}:
            if len(node.value.args) >= 2 and isinstance(
                    node.value.args[1], ast.Constant) and isinstance(
                    node.value.args[1].value, str) and (
                    node.value.args[1].value in WRITABLE_METHODS or
                    node.value.args[1].value in {"open", "dump"}):
                candidate = "bound-getattr:" + node.value.args[1].value
        elif isinstance(node.value, ast.Call) and self._resolved(
                symbol(node.value.func)) == "functools.partial":
            if node.value.args:
                wrapped = self._resolved(symbol(node.value.args[0]))
                if wrapped in WRITE_CALLS or (
                        wrapped.rsplit(".", 1)[-1] in WRITABLE_METHODS):
                    candidate = "bound-partial:" + wrapped
        elif isinstance(node.value, ast.Name):
            if node.value.id in self.bound_writers:
                candidate = self.bound_writers[node.value.id]
            elif value in WRITE_CALLS:
                candidate = value
        for target in node.targets:
            if isinstance(target, ast.Name):
                if candidate:
                    self.bound_writers[target.id] = candidate
                else:
                    self.bound_writers.pop(target.id, None)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        callee = self._resolved(symbol(node.func))
        if callee in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
            arg = node.args[1]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                if arg.value in WRITABLE_METHODS or arg.value in {"open", "dump"}:
                    callee = "getattr:" + arg.value
            else:
                # Unknown selector could resolve to a writer. The module must
                # explicitly register/review it, rather than inherit safety.
                callee = "getattr:dynamic"
        if callee == "functools.partial" and node.args:
            wrapped = self._resolved(symbol(node.args[0]))
            if wrapped in WRITE_CALLS or (
                    wrapped.rsplit(".", 1)[-1] in WRITABLE_METHODS):
                callee = "partial:" + wrapped
        leaf = callee.rsplit(".", 1)[-1]
        if (callee in WRITE_CALLS or
                callee.startswith(("getattr:", "partial:", "bound-partial:",
                                   "bound-writer:", "bound-getattr:")) or
                leaf in WRITABLE_METHODS or
                (leaf == "open" and callee.endswith(".open"))):
            func = self.stack[-1] if self.stack else "<module>"
            key = (self.module, func, callee)
            policy = REGISTERED.get(key)
            self.hits.append({
                "module": self.module, "function": func,
                "line": node.lineno, "callee": callee,
                "classification": policy[0] if policy else "UNCLASSIFIED",
                "destination": policy[1] if policy else "UNKNOWN",
                "permissions": policy[2] if policy else "UNKNOWN",
                "retention": policy[3] if policy else "UNKNOWN",
                "projector": (
                    "project_report" if self.module == "reports" else
                    "project_ai_result/project_report" if self.module == "ai" else
                    "direct_evidence._project" if self.module == "evidence" and
                    func in {"write", "json"} else
                    "existing SafeRunner/direct_evidence" if
                    self.module in {"command", "direct_evidence"} else
                    "not applicable / see classification"
                ),
            })
        self.generic_visit(node)


def inventory() -> dict:
    entries = []
    for path in sorted(SRC.rglob("*.py")):
        module = path.stem
        visitor = Detector(module)
        visitor.visit(ast.parse(path.read_text(encoding="utf-8"),
                                filename=str(path)))
        entries.extend(visitor.hits)
    actual = {(e["module"], e["function"], e["callee"]) for e in entries}
    missing = sorted(set(REGISTERED) - actual)
    unknown = [e for e in entries if e["classification"] == "UNCLASSIFIED"]
    site_count_matches_baseline = len(entries) == EXPECTED_CALLSITES
    return {
        "base": "all production Python modules in src/pve_deepaudit",
        "source_modules": len(list(SRC.rglob("*.py"))),
        "callsite_count": len(entries),
        "unclassified_count": len(unknown),
        "stale_registered": [".".join(x) for x in missing],
        "entries": entries,
        "static_only": True,
        "runtime_branches_proven": False,
        "expected_callsites": EXPECTED_CALLSITES,
        "site_count_matches_baseline": site_count_matches_baseline,
        "ok": not unknown and not missing and site_count_matches_baseline,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--format", choices=("summary", "json", "markdown"),
                        default="summary")
    args = parser.parse_args()
    data = inventory()
    if args.format == "json":
        print(json.dumps(data, ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print("| Module | Function | Line | Sink | Category | Path | Policy |\n"
              "|---|---|---:|---|---|---|---|")
        for row in data["entries"]:
            print("| {module} | {function} | {line} | {callee} | "
                  "{classification} | {destination} | {projector} |".format(**row))
    else:
        print("persistence AST audit: modules={source_modules} sites={callsite_count} "
              "expected={expected_callsites} reviewed_count={site_count_matches_baseline} "
              "unclassified={unclassified_count} stale={stale_registered} "
              "ok={ok}".format(**{**data, "stale_registered": len(data["stale_registered"])}))
        for row in data["entries"]:
            if row["classification"] == "UNCLASSIFIED":
                print("UNCLASSIFIED: {module}:{line} {function} {callee}".format(**row))
        for item in data["stale_registered"]:
            print("STALE: " + item)
    return 0 if data["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
