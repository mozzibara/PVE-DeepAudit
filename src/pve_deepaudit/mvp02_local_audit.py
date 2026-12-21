"""MVP02 Increment 03 versioned integration engine (synthetic fixtures only).

The v0.5.53 local_audit.py remains byte-identical. This module specializes
only the reachable version-dependent call graph; the fixed commands, raw
streams, guard and paging machinery are shared with the frozen implementation.
No CLI/Native or LOCAL_HOST admission until the C06 supervisor is complete.
"""
from __future__ import annotations

import base64
import codecs
import errno
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from functools import wraps
from inspect import signature
import threading
import hashlib
from itertools import chain
import json
import math
import os
from pathlib import Path
import selectors
import re
import socket
import signal
import stat
import subprocess
import time
from types import MappingProxyType
import uuid

from .local_audit import (
    ADAPTIVE_PAGE_IDS,
    BACKUP_ARTIFACT_IDS,
    BACKUP_ARTIFACT_LIMIT,
    BACKUP_ARTIFACT_NAME,
    BACKUP_ARTIFACT_PROGRAM,
    CONTAINMENT,
    CPU_BUDGET_USEC,
    DEB_ENV,
    DEB_GROUPS,
    DEB_PAGES,
    GUEST_APPLIANCE_PROFILE,
    GUEST_APPLIANCE_REGISTRY,
    GUEST_DISCOVERY,
    GUEST_DYNAMIC_PROFILE,
    GUEST_FAIR_MAX_OPERATIONS,
    GUEST_FAIR_MIN_BYTES_PER_WEIGHT,
    GUEST_FAIR_PROFILE,
    GUEST_LIMIT,
    GUEST_METADATA_PROBES,
    GUEST_METADATA_PROFILE,
    GUEST_OBSERVATION_STATES,
    GUEST_PHASES,
    GUEST_PROBES,
    GUEST_RUNTIME_ARGV,
    GUEST_RUNTIME_PROBE,
    GUEST_RUNTIME_PROFILE,
    HOST_CONTROL_REGISTRY,
    HOST_DOMAIN_REGISTRY,
    HOST_EXTRA_REGISTRY,
    HOST_IDENTITY_REGISTRY,
    HOST_INVENTORY_REGISTRY,
    HOST_PERSONAL_EXTENDED_REGISTRY,
    HOST_PERSONAL_REGISTRY,
    HOST_RUNTIME_REGISTRY,
    JSON_ROWS,
    LocalAuditError,
    MAX_RAW,
    META_CAP,
    PAGE_IDS,
    PAGE_SIZE,
    PAGE_WINDOW_END,
    PARSE_CAP,
    PARTITION_PROFILE,
    PERSONAL_BACKUP_IDS,
    PERSONAL_HEALTH_IDS,
    PERSONAL_HEALTH_PROGRAM,
    PERSONAL_SMART,
    PERSONAL_UNITS,
    PERSONAL_USB_IDS,
    PERSONAL_USB_PROGRAM,
    QGA_DIRECT_PROBES,
    QGA_DIRECT_PROFILE,
    REGISTRY,
    RESOURCE_WRAPPER,
    STATES,
    STOP_REASONS,
    TASK_DETAIL_IDS,
    TASK_DETAIL_LOG_LIMIT,
    UNCERTAIN,
    _BOUNDARY,
    _CHECKPOINT_SUFFIX,
    _DEADLINE,
    _RowParseLimit,
    _SESSION_CLOSURE,
    _SESSION_RUNS,
    _SegmentSink,
    _adaptive_page_end,
    _allocation_window,
    _argv_digest,
    _array_count,
    _assess_pages,
    _backup_page_coverage,
    _backup_page_ids,
    _check_binding,
    _check_derived_deadline,
    _check_lock,
    _check_path_binding,
    _combined_documents,
    _control_rows,
    _deb_pattern,
    _declared_attachment_correlation,
    _declared_vlan_observation,
    _device_probe_candidates,
    _directory_identity,
    _disjoint_output,
    _dynamic_schedule,
    _fair_guest_admission,
    _file_snapshot,
    _finish_snapshot,
    _finite_float,
    _fixed_host_vectors,
    _free,
    _guest_config_observation,
    _guest_fresh as _legacy_guest_fresh,
    _guest_guard,
    _guest_guard_parts,
    _guest_inventory,
    _guest_json,
    _guest_metadata_eligibility,
    _guest_min_timeout,
    _guest_probes as _legacy_guest_probes,
    _guest_report_documents,
    _guest_same,
    _guest_saved,
    _guest_schedule_binding,
    _health_route_disposition,
    _host_artifact_plan,
    _host_control_plan,
    _host_domain_plan,
    _host_extra_detail,
    _host_extra_plan,
    _host_identity_plan,
    _host_inventory_plan,
    _host_page_operations,
    _host_personal_plan,
    _host_report_documents,
    _host_runtime_plan,
    _invalid_constant,
    _is_sha,
    _kernel_disk_snapshot,
    _limits,
    _local_backup_observations,
    _local_linux_metadata,
    _local_mdraid_qualify,
    _local_task_keys,
    _local_task_pairs,
    _lxc_mount_relations,
    _lxc_network_relations,
    _merge_deb_partitions,
    _meta,
    _metadata_bytes,
    _new_dir,
    _observed_rows,
    _operation_allocation,
    _page_early_stop_allowed,
    _page_window,
    _partial_segments,
    _partition_argv,
    _personal_audit_outcome,
    _personal_backup_plan,
    _personal_coverage_summary,
    _personal_extended_host_detail,
    _personal_extended_plan,
    _personal_guest_appliance,
    _personal_health_inputs,
    _personal_health_result,
    _personal_health_vectors,
    _personal_runtime_paths,
    _personal_unit_observation,
    _personal_usb_plan,
    _private_dir,
    _process_executable_observation,
    _project_local_packages,
    _publish,
    _qemu_network_relations,
    _qga_direct_projection,
    _qualify_local_packages,
    _qualify_local_systemd,
    _raw_inputs,
    _read_blob,
    _read_segments,
    _registered_local_guest_argv as _legacy_registered_guest_argv,
    _reported_disk_keys,
    _runtime_service_label_observation,
    _sealed_backup_archive_relations,
    _segment_chunks,
    _segment_policy,
    _session_closure_document,
    _session_owns,
    _storage_artifact_report,
    _storage_artifact_vectors,
    _storage_backing_label_observation,
    _storage_mount_observations,
    _task_detail_argv,
    _task_detail_observations,
    _task_detail_plan,
    _unique_pairs,
    _usb_tree_observation,
    _validate_guest_schedule,
    _validated_block_tree,
    _weighted_share,
    _write_guest_report,
    _write_local_documents,
    qga_transport_state,
)
from .mvp02_projection import (PROFILE, REGISTRY_CONTRACT, application_route_state,
    block_inventory, qga_completion, systemd_coverage, systemd_projection, systemd_source_state)

COMBINED_REPORT_SCHEMA = 'pve-deepaudit-mvp02-combined-report-v1'
GUEST_REPORT_SCHEMA = 'pve-deepaudit-mvp02-guest-report-v1'
REPORT_SCHEMA = 'pve-deepaudit-mvp02-coverage-v1'
SCHEMA = 'pve-deepaudit-mvp02-raw-v1'
SCHEMA_GUEST = 'pve-deepaudit-mvp02-guest-raw-v3'
SCHEMA_V2 = 'pve-deepaudit-mvp02-raw-v2'
C06_PLAN = "mvp02-c06-finite-plan-v1"
# C06 accepts every row that can fit the existing bounded JSON capture.
# A valid resource row consumes more than 32 bytes even in compact JSON.
# Historical guest plans retain the original 256-row / three-digit limits.
C06_MAX_INVENTORY_ROWS = PARSE_CAP // 32
C06_SLOT_PATTERN = r"(?:[0-9]{3}|[1-9][0-9]{3,5})"

def _capture(*args, **kwargs):
    """Fail closed until C06 supplies the reviewed execution supervisor."""
    raise LocalAuditError("MVP02 capture requires an injected synthetic fixture")


def _validate_plan(operations, *, v2=False, guest_plan=None):
    if guest_plan is not None:
        if type(guest_plan) is dict and guest_plan.get("collector_profile") == C06_PLAN:
            raise LocalAuditError("C06 plan requires the separate session ledger")
        expected = _guest_operations(guest_plan)
        if type(operations) not in (tuple, list) or tuple(operations) != expected:
            raise LocalAuditError("Invalid guest operation plan")
        return expected
    if _host_domain_plan(operations):
        identity = _host_identity_plan(operations)
        runtime = _host_runtime_plan(operations)
        artifacts = _host_artifact_plan(operations)
        personal = _host_personal_plan(operations)
        mounted_backup = _personal_backup_plan(operations)
        extended, usb = _personal_extended_plan(operations), _personal_usb_plan(operations)
        if (personal and (not identity or not runtime) or mounted_backup and not personal or
                artifacts and personal or extended and not personal or usb and not extended):
            raise LocalAuditError("Invalid personal host profile")
        if artifacts and not identity:
            raise LocalAuditError("Backup artifact plan requires current host profile")
        if runtime and not identity:
            raise LocalAuditError("Runtime path plan requires current host profile")
        pages = _backup_page_ids(operations)
        details = _task_detail_plan(operations)
        if details and (not identity or pages != ADAPTIVE_PAGE_IDS):
            raise LocalAuditError("Task detail plan requires adaptive current host profile")
        if pages == ADAPTIVE_PAGE_IDS and not identity:
            raise LocalAuditError("Adaptive page plan requires current host profile")
        control = _host_control_plan(operations) or identity
        inventory = _host_inventory_plan(operations) or control
        expected = (*REGISTRY, *HOST_DOMAIN_REGISTRY,
                    *(HOST_EXTRA_REGISTRY if _host_extra_plan(operations) or inventory else ()),
                    *(HOST_INVENTORY_REGISTRY if inventory else ()),
                    *(HOST_CONTROL_REGISTRY if control else ()),
                    *(HOST_IDENTITY_REGISTRY if identity else ()), *(HOST_RUNTIME_REGISTRY if runtime else ()),
                    *(BACKUP_ARTIFACT_IDS if artifacts else ()),
                    *((*HOST_PERSONAL_REGISTRY, *PERSONAL_HEALTH_IDS) if personal else ()),
                    *(HOST_PERSONAL_EXTENDED_REGISTRY if extended else ()),
                    *(PERSONAL_USB_IDS if usb else ()),
                    *(PERSONAL_BACKUP_IDS if mounted_backup else ()), *_host_page_operations(pages, details))
        if not v2 or tuple(operations) != expected:
            raise LocalAuditError("Invalid fixed host domain plan")
        return tuple(operations)
    if type(operations) not in (list, tuple) or not operations or any(
            type(x) is not str or (x not in REGISTRY and not (v2 and x in PAGE_IDS)) for x in operations):
        raise LocalAuditError("Unknown operation")
    if len(set(operations)) != len(operations):
        raise LocalAuditError("Duplicate operation")
    pages = tuple(x for x in operations if x in PAGE_IDS)
    if pages and (pages != PAGE_IDS or tuple(operations[-len(PAGE_IDS):]) != PAGE_IDS):
        raise LocalAuditError("Fixed contiguous page plan required")
    return tuple(operations)

def _registry_digest(v2=False, guest=False, partition=False, *, host_domains=False, host_extra=False, guest_metadata=False, host_inventory=False, host_control=False, guest_fair=False, guest_dynamic=False, host_identity=False, host_runtime=False, qga_metadata=False, adaptive_pages=False, task_details=False, guest_runtime=False, host_artifacts=False, host_personal=False, personal_backup=False, personal_extended=False, personal_usb=False, guest_appliance=False):
    contract = dict(REGISTRY)
    contract[PROFILE] = REGISTRY_CONTRACT
    if host_domains:
        contract["host-domain-contract-v1"] = dict(HOST_DOMAIN_REGISTRY)
    if host_extra:
        contract["host-domain-extra-v2"] = dict(HOST_EXTRA_REGISTRY)
    if host_inventory:
        contract["host-inventory-v3"] = dict(HOST_INVENTORY_REGISTRY)
    if host_control:
        contract["host-control-v4"] = dict(HOST_CONTROL_REGISTRY)
    if host_identity:
        contract["host-identity-v5"] = dict(HOST_IDENTITY_REGISTRY)
    if host_runtime:
        contract["host-runtime-path-v1"] = dict(HOST_RUNTIME_REGISTRY)
    if host_artifacts:
        contract["host-backup-artifact-v1"] = [BACKUP_ARTIFACT_IDS, BACKUP_ARTIFACT_NAME, BACKUP_ARTIFACT_LIMIT, BACKUP_ARTIFACT_PROGRAM, "sealed-memory-backed-directory-no-activation"]
    if host_personal:
        contract["host-personal-v1"] = [dict(HOST_PERSONAL_REGISTRY), PERSONAL_HEALTH_IDS,
            PERSONAL_SMART, PERSONAL_HEALTH_PROGRAM, "internal-sat-explicit-power-and-nvme-runtime-guard-v1"]
    if personal_extended:
        contract["personal-host-extended-v2"] = dict(HOST_PERSONAL_EXTENDED_REGISTRY)
    if personal_usb:
        contract["personal-usb-opt-in-v1"] = [PERSONAL_USB_IDS, PERSONAL_USB_PROGRAM, "explicit-opt-in-may-wake"]
    if guest_appliance:
        contract["guest-appliance-v1"] = [dict(GUEST_APPLIANCE_REGISTRY), "debian-package-gated-fixed-local-metadata"]
    if personal_backup:
        contract["personal-mounted-backup-v1"] = [PERSONAL_BACKUP_IDS, BACKUP_ARTIFACT_NAME,
            BACKUP_ARTIFACT_LIMIT, BACKUP_ARTIFACT_PROGRAM, "explicit-opt-in-mounted-local-filesystem-metadata-may-wake"]
    if adaptive_pages:
        contract["adaptive-page-contract"] = [*ADAPTIVE_PAGE_IDS, PAGE_SIZE,
            "sealed-prefix-two-short-terminal-empty-no-duplicate-no-order-inversion-v1"]
    if task_details:
        contract["backup-detail-contract"] = [*TASK_DETAIL_IDS, TASK_DETAIL_LOG_LIMIT,
            "first-five-sealed-pages-unique-ordered-legacy-sample-pre-log-post-v1"]
    if v2:
        contract["page-contract"] = [*PAGE_IDS, PAGE_SIZE, "vzdump-all-90d-pinned-end-v1"]
        contract["resource-contract"] = ["prlimit", "as=1073741824", "nofile=256", "core=0", "cpu=300"]
    if guest:
        from .admin_readonly_runtime import _FIXED, _NODES, _RESOURCES, COMMAND_SECONDS, LINUX_DISTRIBUTION_MANAGERS
        contract["guest-contract"] = ["guard-v1-weighted-read4-qga-grace1", GUEST_LIMIT, GUEST_PROBES, GUEST_PHASES,
                                     _NODES, _RESOURCES, COMMAND_SECONDS, dict(LINUX_DISTRIBUTION_MANAGERS),
                                     {op.value: argv for op, argv in _FIXED.items()}]
    if partition:
        contract["guest-partition-contract"] = [PARTITION_PROFILE, DEB_GROUPS, DEB_ENV, DEB_PAGES]
    if guest_metadata:
        from .admin_readonly_projection import LINUX_METADATA_PACKAGES
        contract["guest-metadata-contract"] = [GUEST_METADATA_PROFILE, GUEST_METADATA_PROBES,
                                               dict(LINUX_METADATA_PACKAGES), "observed-debian-package-gate",
                                               "external-config-for-nonselected-v1"]
    if qga_metadata:
        contract["qga-direct-contract"] = [QGA_DIRECT_PROFILE, QGA_DIRECT_PROBES,
                                          "capability-first-guarded-direct-json-no-guest-exec"]
    if guest_runtime:
        contract["guest-runtime-contract"] = [GUEST_RUNTIME_PROFILE, GUEST_RUNTIME_PROBE,
            GUEST_RUNTIME_ARGV, "observed-debian-procps-guarded-fixed-local-only"]
    if guest_fair:
        contract["guest-fair-contract"] = [GUEST_FAIR_PROFILE, GUEST_FAIR_MAX_OPERATIONS,
            GUEST_FAIR_MIN_BYTES_PER_WEIGHT, "90-percent-time-headroom", "lxc-1-qga-3-second-weight",
            "alternating-kind-by-vmid", "probe-round-guard-contiguous"]
    if guest_dynamic:
        contract["guest-reentry-contract"] = [GUEST_DYNAMIC_PROFILE, "fixed-reserve-bundles",
            "initial-rounds-then-reserve-groups", "actual-first-slot-time-and-byte-share",
            "no-retry-on-denial", "allocation-window-per-bundle"]
    return hashlib.sha256(json.dumps(contract, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def _source_digest():
    names = (Path(__file__).name, "local_audit.py", "mvp02_projection.py",
             "guest_readonly_collector.py", "technical_reports.py")
    parts = [(name, hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()) for name in names]
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()

def _run(base, operations, resolver, *, timeout, whole_timeout, per_command_bytes, total_bytes, reserve,
         execution_mode="SYNTHETIC_FIXTURE", segment_bytes=None, page_window=None, guest_plan=None,
         host_argv_contract=False):
    v2 = segment_bytes is not None
    guest = guest_plan is not None
    if guest and type(guest_plan) is dict and guest_plan.get("collector_profile") == C06_PLAN:
        raise LocalAuditError("C06 plan requires the separate session ledger")
    if guest and not v2:
        raise LocalAuditError("Guest run requires segmented storage")
    operations = _validate_plan(operations, v2=v2, guest_plan=guest_plan)
    _limits(timeout, whole_timeout, per_command_bytes, total_bytes, reserve, v2=v2)
    if guest:
        _guest_schedule_binding(guest_plan, timeout, whole_timeout, total_bytes)
    if v2:
        _segment_policy(segment_bytes, per_command_bytes)
        _page_window(page_window, operations)
    elif page_window is not None:
        raise LocalAuditError("Page window requires segmented schema")
    if execution_mode != "SYNTHETIC_FIXTURE" or _BOUNDARY.get() is not None:
        raise LocalAuditError("MVP02 integration is synthetic-only until C06 admission")
    if (type(host_argv_contract) is not bool or (host_argv_contract and (guest or execution_mode != "LOCAL_HOST")) or
            (_host_domain_plan(operations) and execution_mode == "LOCAL_HOST" and not host_argv_contract)):
        raise LocalAuditError("Invalid host argv contract")
    end = min(time.monotonic() + whole_timeout, _DEADLINE.get())
    boundary = _BOUNDARY.get()
    parent = _private_dir(base)
    folder = None
    name = "run-" + uuid.uuid4().hex
    try:
        _check_lock()
        # Same private output base, cooperating local runs only. The dirfd
        # lock creates no lock file and is released automatically on close.
        import fcntl
        try:
            fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LocalAuditError("Output base already in use") from exc
        session_runs = _SESSION_RUNS.get()
        closure_required = execution_mode == "LOCAL_HOST" and session_runs is not None
        metadata_reserve = reserve + META_CAP * (2 * len(operations) + 2 + int(closure_required))
        if _free(parent) < metadata_reserve:
            raise LocalAuditError("Insufficient output reserve")
        folder = _new_dir(parent, name)
        if closure_required:
            session_runs.append((Path(base) / name, _directory_identity(folder)))
        def check_run():
            _check_lock()
            _check_path_binding(base, parent)
            _check_binding(parent, name, folder)
        check_run()
        _publish(folder, "manifest.json", {"schema": SCHEMA_GUEST if guest else SCHEMA_V2 if v2 else SCHEMA, "operations": list(operations),
                  "projection_profile": PROFILE, "per_command_bytes": per_command_bytes, "total_bytes": total_bytes,
                 "timeout": timeout, "whole_timeout": whole_timeout, "reserve": reserve,
                 "execution_mode": execution_mode, "registry_sha256": _registry_digest(v2, guest, bool(guest_plan and guest_plan.get("partition_profile")),
                    host_domains=_host_domain_plan(operations), host_extra=_host_extra_plan(operations),
                    guest_metadata=bool(guest_plan and guest_plan.get("metadata_profile")),
                    host_inventory=_host_inventory_plan(operations), host_control=_host_control_plan(operations),
                    guest_fair=bool(guest_plan and guest_plan.get("schedule")),
                    guest_dynamic=_dynamic_schedule(guest_plan),
                    host_identity=_host_identity_plan(operations), host_runtime=_host_runtime_plan(operations),
                    qga_metadata=bool(guest_plan and guest_plan.get("qga_metadata_profile")),
                    guest_runtime=bool(guest_plan and guest_plan.get("runtime_profile")),
                    adaptive_pages=_backup_page_ids(operations) == ADAPTIVE_PAGE_IDS,
                    task_details=_task_detail_plan(operations), host_artifacts=_host_artifact_plan(operations),
                    host_personal=_host_personal_plan(operations), personal_backup=_personal_backup_plan(operations),
                    personal_extended=_personal_extended_plan(operations), personal_usb=_personal_usb_plan(operations),
                    guest_appliance=bool(guest_plan and guest_plan.get("appliance_profile"))),
                 "source_observed_sha256": _source_digest(), "started_unix_ns": time.time_ns(),
                 **({"segment_bytes": segment_bytes, "page_window": page_window} if v2 else {}),
                 **({"guest_plan": guest_plan} if guest else {}),
                 **({"host_argv_contract": "fixed-canonical-v1"} if host_argv_contract else {}),
                 **({"session_cleanup_required": True} if closure_required else {}),
                 **({"containment": CONTAINMENT, "cpu_start_usec": boundary.usage()} if boundary is not None else {})})
        used = discarded = 0
        stop_reason = "PLAN_EXHAUSTED"
        outcomes = []
        windows = _guest_allocation_boundaries(guest_plan, operations)
        for index, op in enumerate(operations):
            window = _allocation_window(operations, index, windows)
            check_run()
            if boundary is not None and boundary.exhausted():
                stop_reason = "CPU_BUDGET"
                break
            remaining = min(per_command_bytes, total_bytes - used)
            left = end - time.monotonic()
            if remaining <= 0:
                stop_reason = "TOTAL_RAW_LIMIT"
                break
            if left <= 0:
                stop_reason = "RUN_TIMEOUT"
                break
            if _free(folder) <= metadata_reserve:
                stop_reason = "STORAGE_RESERVE"
                break
            if (_page_early_stop_allowed(operations, op) and
                    _adaptive_page_end(folder, outcomes, page_window, segment_bytes)):
                stop_reason = PAGE_WINDOW_END
                break
            allocation = None
            operation_end = end
            if v2:
                available = max(0, _free(folder) - metadata_reserve)
                remaining = _operation_allocation(window, 0, per_command_bytes, total_bytes - used, available, guest)
                if remaining <= 0:
                    stop_reason = ("TOTAL_RAW_LIMIT" if _operation_allocation(window, 0, per_command_bytes,
                                   total_bytes - used, total_bytes - used, guest) == 0 else "STORAGE_RESERVE")
                    break
                allocation_sample = time.monotonic()
                remaining_ns = max(0, int((end - allocation_sample) * 1e9))
                allotted_ns = min(timeout * 10**9, _weighted_share(window, 0, remaining_ns, guest))
                if not allotted_ns:
                    stop_reason = "RUN_TIMEOUT"
                    break
                operation_end = min(end, allocation_sample + allotted_ns / 1e9)
                allocation = {"allocated_bytes": remaining, "available_bytes_observed": available,
                              "allocated_ns": allotted_ns, "remaining_ns_observed": remaining_ns}
            started = time.monotonic_ns()
            _publish(folder, op + ".start.json", {"operation": op, "started_unix_ns": time.time_ns(),
                     **(allocation or {})})
            argv_digest = None
            try:
                if guest and _dynamic_route_reason(folder, guest_plan, op) not in (None, "READMITTED"):
                    raise PermissionError("Dynamic guest budget admission denied")
                argv = resolver(op, folder) if guest or op in (*TASK_DETAIL_IDS, *BACKUP_ARTIFACT_IDS, *PERSONAL_BACKUP_IDS, *PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS) else resolver(op)
            except (FileNotFoundError, PermissionError) as exc:
                result = {"state": "TOOL_MISSING" if isinstance(exc, FileNotFoundError) else "ACCESS_UNAVAILABLE",
                          "returncode": None, "execution_uncertain": False, "streams": {}}
            else:
                if op in TASK_DETAIL_IDS:
                    try:
                        detail_argv = _task_detail_argv(folder, op, page_window, segment_bytes)
                    except PermissionError as exc:
                        raise LocalAuditError("Task detail execution without qualified source") from exc
                    if host_argv_contract and tuple(argv) != (*RESOURCE_WRAPPER, *detail_argv):
                        raise LocalAuditError("Task detail command contradicts source")
                elif op in (*PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS):
                    try:
                        vectors = _personal_health_vectors(folder, op, segment_bytes)
                    except PermissionError as exc:
                        raise LocalAuditError("Health execution without qualified source") from exc
                    if host_argv_contract and tuple(argv) not in vectors:
                        raise LocalAuditError("Health command contradicts sealed target")
                elif op in (*BACKUP_ARTIFACT_IDS, *PERSONAL_BACKUP_IDS):
                    try:
                        vectors = _storage_artifact_vectors(folder, op, page_window, segment_bytes)
                    except PermissionError as exc:
                        raise LocalAuditError("Backup artifact execution without qualified source") from exc
                    if host_argv_contract and tuple(argv) not in vectors:
                        raise LocalAuditError("Backup artifact command contradicts source")
                elif host_argv_contract and tuple(argv) not in _fixed_host_vectors(op, v2=v2, window=page_window):
                    raise LocalAuditError("Host command outside fixed canonical vector")
                check_run()
                capture_sample = time.monotonic()
                capture_end = min(operation_end, capture_sample + timeout)
                left = capture_end - capture_sample
                if left <= 0 or (guest and left < _guest_min_timeout(argv)):
                    result = {"state": "DEADLINE_NOT_STARTED", "returncode": None,
                              "execution_uncertain": False, "streams": {}}
                else:
                    argv_digest = _argv_digest(argv)
                    capture_deadline = _DEADLINE.set(capture_end)
                    try:
                        result = _capture(folder, op, argv, timeout=left, cap=remaining, reserve=metadata_reserve,
                                          **({"segment_bytes": segment_bytes} if v2 else {}))
                    finally:
                        _DEADLINE.reset(capture_deadline)
            used += sum(v["bytes"] for v in result["streams"].values())
            discarded += sum(v["discarded_bytes"] for v in result["streams"].values())
            check_run()
            _publish(folder, op + ".result.json", {"operation": op, **result,
                     "argv_sha256": argv_digest, "elapsed_ns": time.monotonic_ns() - started,
                     "ended_unix_ns": time.time_ns()})
            outcomes.append([op, result["state"]])
            if result["execution_uncertain"]:
                stop_reason = "UNCERTAIN_EXECUTION"
                break  # no blind retries or continued work after uncertain process termination
        check_run()
        _publish(folder, "summary.json", {"outcomes": outcomes, "raw_bytes": used,
                 "discarded_bytes_observed": discarded, "stop_reason": stop_reason,
                 "complete": len(outcomes) == len(operations) and all(s == "SUCCESS" for _, s in outcomes),
                 **({"cpu_end_usec": boundary.usage()} if boundary is not None else {})})
        check_run()
        return Path(base) / name
    finally:
        try:
            if folder is not None:
                os.close(folder)
        finally:
            # Release the cooperating output lock even if folder close fails.
            os.close(parent)

def verify_local(path):
    """Verify local sealed files; incomplete/unsealed data is never called valid."""
    fd = _private_dir(path)
    try:
        snapshot = _file_snapshot(fd)
        actual_files = set(snapshot)
        guards = {name for name in actual_files if name.endswith(_CHECKPOINT_SUFFIX)}
        guarded = ({name[:-len(_CHECKPOINT_SUFFIX)] for name in guards} |
                   {name[:-8] for name in actual_files - guards if name.endswith(".pending")})
        for name in guards:
            if _read_blob(fd, name, 0)["bytes"] != 0:
                raise LocalAuditError("Invalid publication guard")
        # A final filename with an outstanding checkpoint is not committed.
        files = actual_files - guards - guarded
        if "manifest.json" not in files:
            # Crash before manifest publication: no operation may have started.
            # A pending record is never promoted or trusted as a plan.
            name = Path(path).name
            if (len(name) != 36 or not name.startswith("run-") or
                    any(c not in "0123456789abcdef" for c in name[4:]) or
                    actual_files - {"manifest.json", "manifest.json.pending", "manifest.json" + _CHECKPOINT_SUFFIX}):
                raise LocalAuditError("Missing manifest with unexpected layout")
            for filename in actual_files - guards:
                _read_blob(fd, filename, META_CAP)
            _finish_snapshot(path, fd, snapshot)
            return {"schema": SCHEMA, "integrity_verified": False, "complete": False,
                    "raw_bytes_sealed": 0, "raw_bytes_unsealed": 0,
                    "discarded_bytes_observed": 0, "stop_reason": "MANIFEST_UNCOMMITTED",
                    "execution_mode": None, "source_observed_sha256": None,
                    "source_matches_current": False, "outcomes": [], "sealed_evidence": {},
                    "unsealed": True, "scope": "local-raw-foundation-only"}
        plan = _meta(fd, "manifest.json")
        guest = type(plan) is dict and plan.get("schema") == SCHEMA_GUEST
        v2 = type(plan) is dict and plan.get("schema") in (SCHEMA_V2, SCHEMA_GUEST)
        if (type(plan) is not dict or set(plan) != ({"schema", "operations", "per_command_bytes",
                "total_bytes", "started_unix_ns", "timeout", "whole_timeout", "reserve",
                "execution_mode", "registry_sha256", "source_observed_sha256", "projection_profile"} |
                ({"segment_bytes", "page_window"} if v2 else set()) |
                ({"guest_plan"} if guest else set()) |
                ({"host_argv_contract"} if "host_argv_contract" in plan else set()) |
                ({"session_cleanup_required"} if "session_cleanup_required" in plan else set()) |
                ({"containment", "cpu_start_usec"} if "containment" in plan else set())) or
                type(plan.get("schema")) is not str or plan["schema"] not in {SCHEMA, SCHEMA_V2, SCHEMA_GUEST} or
                type(plan.get("started_unix_ns")) is not int or plan["started_unix_ns"] <= 0 or
                plan.get("execution_mode") != "SYNTHETIC_FIXTURE" or plan.get("projection_profile") != PROFILE or
                plan.get("registry_sha256") != _registry_digest(v2, guest, bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("partition_profile")),
                    host_domains=_host_domain_plan(plan.get("operations")),
                    host_extra=_host_extra_plan(plan.get("operations")), guest_metadata=bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("metadata_profile")),
                    host_inventory=_host_inventory_plan(plan.get("operations")),
                    host_control=_host_control_plan(plan.get("operations")), guest_fair=bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("schedule")),
                    guest_dynamic=guest and _dynamic_schedule(plan.get("guest_plan")),
                    host_identity=_host_identity_plan(plan.get("operations")), host_runtime=_host_runtime_plan(plan.get("operations")), qga_metadata=bool(guest and
                    type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("qga_metadata_profile")),
                    guest_runtime=bool(guest and type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("runtime_profile")),
                    adaptive_pages=_backup_page_ids(plan.get("operations")) == ADAPTIVE_PAGE_IDS,
                    task_details=_task_detail_plan(plan.get("operations")), host_artifacts=_host_artifact_plan(plan.get("operations")),
                    host_personal=_host_personal_plan(plan.get("operations")), personal_backup=_personal_backup_plan(plan.get("operations")),
                    personal_extended=_personal_extended_plan(plan.get("operations")), personal_usb=_personal_usb_plan(plan.get("operations")),
                    guest_appliance=bool(guest and type(plan.get("guest_plan")) is dict and plan["guest_plan"].get("appliance_profile"))) or not _is_sha(plan.get("source_observed_sha256"))):
            raise LocalAuditError("Unknown manifest")
        host_contract = "host_argv_contract" in plan
        if ((host_contract and (guest or plan["execution_mode"] != "LOCAL_HOST" or plan["host_argv_contract"] != "fixed-canonical-v1")) or
                (_host_domain_plan(plan.get("operations")) and plan["execution_mode"] == "LOCAL_HOST" and not host_contract)):
            raise LocalAuditError("Unknown host argv contract")
        closure_required = "session_cleanup_required" in plan
        if closure_required and (plan["session_cleanup_required"] is not True or plan["execution_mode"] != "LOCAL_HOST"):
            raise LocalAuditError("Invalid session cleanup requirement")
        contained = "containment" in plan
        if contained and (plan["containment"] != CONTAINMENT or
                          type(plan["containment"]["cpu_budget_usec"]) is not int or
                          plan["containment"]["guest_execution_contained"] is not False or
                          plan["execution_mode"] != "LOCAL_HOST" or
                          type(plan["cpu_start_usec"]) is not int or plan["cpu_start_usec"] < 0):
            raise LocalAuditError("Unknown containment contract")
        if guest and type(plan.get("guest_plan")) is not dict:
            raise LocalAuditError("Missing guest plan")
        ops = _validate_plan(plan.get("operations"), v2=v2, guest_plan=plan.get("guest_plan"))
        pending_targets = {"summary.json", *[op + suffix for op in ops for suffix in (".start.json", ".result.json")]}
        if closure_required:
            pending_targets.add(_SESSION_CLOSURE)
        if not guarded <= pending_targets:
            raise LocalAuditError("Unexpected publication guard")
        per, total = plan.get("per_command_bytes"), plan.get("total_bytes")
        _limits(plan["timeout"], plan["whole_timeout"], per, total, plan["reserve"], v2=v2)
        if guest:
            _guest_schedule_binding(plan["guest_plan"], plan["timeout"], plan["whole_timeout"], total)
        if v2:
            _segment_policy(plan["segment_bytes"], per)
            _page_window(plan["page_window"], ops)
        expected = {"manifest.json"}
        rows, sealed, raw_bytes, discarded, unsealed_bytes = [], [], 0, 0, 0
        sealed_evidence, allocations = {}, {}
        unsealed = False
        gap = False
        prior_remaining_ns = plan["whole_timeout"] * 10**9
        windows = _guest_allocation_boundaries(plan.get("guest_plan"), ops)
        for index, op in enumerate(ops):
            _check_derived_deadline()
            window = _allocation_window(ops, index, windows)
            start, result = op + ".start.json", op + ".result.json"
            streams = {s: op + "." + s + ".bin" for s in ("stdout", "stderr")}
            if start not in files:
                gap = True
                rows.append([op, "NOT_ATTEMPTED"])
                continue
            if (_page_early_stop_allowed(ops, op) and
                    _adaptive_page_end(fd, sealed, plan["page_window"], plan["segment_bytes"])):
                raise LocalAuditError("Started page after qualified window end")
            # The owned cgroup counter is monotonic. An exhausted manifest
            # observation cannot precede any valid operation start.
            if contained and plan["cpu_start_usec"] >= CPU_BUDGET_USEC:
                raise LocalAuditError("Started operation after CPU budget exhaustion")
            start_doc = _meta(fd, start)
            if (gap or type(start_doc) is not dict or set(start_doc) != ({"operation", "started_unix_ns"} |
                    ({"allocated_bytes", "available_bytes_observed", "allocated_ns", "remaining_ns_observed"} if v2 else set())) or
                    start_doc.get("operation") != op or type(start_doc.get("started_unix_ns")) is not int or
                    start_doc["started_unix_ns"] <= 0):
                raise LocalAuditError("Invalid operation sequence")
            expected.add(start)
            cap = min(per, total - raw_bytes)
            if cap <= 0:
                raise LocalAuditError("Started operation after raw budget exhaustion")
            if v2:
                available = start_doc["available_bytes_observed"]
                cap = start_doc["allocated_bytes"]
                allotted_ns, remaining_ns = start_doc["allocated_ns"], start_doc["remaining_ns_observed"]
                if (type(available) is not int or available < 0 or type(cap) is not int or cap <= 0 or
                        cap != _operation_allocation(window, 0, per, total - raw_bytes, available, guest) or
                        type(remaining_ns) is not int or not 0 < remaining_ns <= prior_remaining_ns or
                        type(allotted_ns) is not int or not 0 < allotted_ns == min(
                            plan["timeout"] * 10**9, _weighted_share(window, 0, remaining_ns, guest))):
                    raise LocalAuditError("Invalid dynamic allocation")
                prior_remaining_ns = remaining_ns
                allocations[op] = {k: start_doc[k] for k in ("allocated_bytes", "available_bytes_observed", "allocated_ns", "remaining_ns_observed")}
            if result not in files:
                gap = unsealed = True
                partial_bytes = 0
                for key, filename in streams.items():
                    if v2:
                        partial_bytes += _partial_segments(fd, op + "." + key, plan["segment_bytes"], cap, files, expected)
                    elif filename in files:
                        partial_bytes += _read_blob(fd, filename, per)["bytes"]
                        expected.add(filename)
                if partial_bytes > cap or raw_bytes + partial_bytes > total:
                    raise LocalAuditError("Unsealed evidence exceeds cap")
                unsealed_bytes = partial_bytes
                rows.append([op, "INTERRUPTED_UNSEALED"])
                continue
            doc = _meta(fd, result)
            if type(doc) is not dict:
                raise LocalAuditError("Invalid result metadata")
            state, uncertain, rc, saved = (doc.get(k) for k in ("state", "execution_uncertain", "returncode", "streams"))
            if (set(doc) != {"operation", "state", "execution_uncertain", "returncode", "streams",
                             "argv_sha256", "elapsed_ns", "ended_unix_ns"} or
                    type(doc.get("elapsed_ns")) is not int or doc["elapsed_ns"] < 0 or
                    type(doc.get("ended_unix_ns")) is not int or doc["ended_unix_ns"] <= 0 or
                    (doc.get("argv_sha256") is not None and not _is_sha(doc["argv_sha256"])) or
                    doc.get("operation") != op or type(state) is not str or state not in STATES or type(uncertain) is not bool or
                    (rc is not None and type(rc) is not int) or
                    (state in {"TOOL_MISSING", "ACCESS_UNAVAILABLE", "LAUNCH_UNCERTAIN", "DEADLINE_NOT_STARTED"} and rc is not None) or
                    type(saved) is not dict or set(saved) not in (set(), set(streams)) or
                    (not saved and state not in {"TOOL_MISSING", "ACCESS_UNAVAILABLE", "DEADLINE_NOT_STARTED"}) or
                    uncertain != (state in UNCERTAIN) or (state == "RESOURCE_LIMIT" and not contained) or
                    (saved and doc["argv_sha256"] is None) or (not saved and doc["argv_sha256"] is not None) or
                    (state == "SUCCESS" and (type(rc) is not int or rc != 0)) or
                    (state == "COMMAND_FAILED" and (type(rc) is not int or rc <= 0)) or
                    (state in {"OUTPUT_TRUNCATED", "STORAGE_LIMIT"} and (type(rc) is not int or rc < 0)) or
                    (state == "SIGNALLED" and (type(rc) is not int or rc >= 0)) or
                    (state == "PROCESS_GROUP_UNCERTAIN" and (type(rc) is not int or rc < 0))):
                raise LocalAuditError("Invalid result metadata")
            if v2:
                # Elapsed time is measured inside the interval between the
                # two remaining-budget samples. Allow 1us for historical
                # float-monotonic to integer-nanosecond rounding only.
                prior_remaining_ns = max(0, prior_remaining_ns - max(0, doc["elapsed_ns"] - 1000))
            if op in TASK_DETAIL_IDS and doc["argv_sha256"] is not None:
                try:
                    argv = _task_detail_argv(fd, op, plan["page_window"], plan["segment_bytes"])
                except PermissionError as exc:
                    raise LocalAuditError("Task detail execution without qualified source") from exc
                if host_contract and doc["argv_sha256"] != _argv_digest((*RESOURCE_WRAPPER, *argv)):
                    raise LocalAuditError("Task detail argv contradicts sealed index or guard")
            elif op in (*PERSONAL_HEALTH_IDS, *PERSONAL_USB_IDS) and doc["argv_sha256"] is not None:
                try:
                    vectors = _personal_health_vectors(fd, op, plan["segment_bytes"])
                except PermissionError as exc:
                    raise LocalAuditError("Health execution without qualified source") from exc
                if host_contract and doc["argv_sha256"] not in {_argv_digest(argv) for argv in vectors}:
                    raise LocalAuditError("Health argv contradicts sealed source")
            elif op in (*BACKUP_ARTIFACT_IDS, *PERSONAL_BACKUP_IDS) and doc["argv_sha256"] is not None:
                try:
                    vectors = _storage_artifact_vectors(fd, op, plan["page_window"], plan["segment_bytes"])
                except PermissionError as exc:
                    raise LocalAuditError("Backup artifact execution without qualified source") from exc
                if host_contract and doc["argv_sha256"] not in {_argv_digest(argv) for argv in vectors}:
                    raise LocalAuditError("Backup artifact argv contradicts sealed source")
            elif host_contract and doc["argv_sha256"] is not None:
                try:
                    vectors = _fixed_host_vectors(op, v2=v2, window=plan.get("page_window"))
                except PermissionError as exc:
                    raise LocalAuditError("Unavailable host route contradicts execution") from exc
                if doc["argv_sha256"] not in {_argv_digest(argv) for argv in vectors}:
                    raise LocalAuditError("Host argv digest contradicts fixed command")
            if guest and _dynamic_route_reason(fd, plan["guest_plan"], op) not in (None, "READMITTED") and (
                    state != "ACCESS_UNAVAILABLE" or doc["argv_sha256"] is not None or saved):
                raise LocalAuditError("Execution contradicts dynamic guest budget admission")
            if guest and doc["argv_sha256"] is not None:
                argv = _guest_expected_argv(fd, plan["guest_plan"], op, plan["segment_bytes"])
                if argv is None or (plan["execution_mode"] == "LOCAL_HOST" and
                                    doc["argv_sha256"] != _argv_digest((*RESOURCE_WRAPPER, *argv))):
                    raise LocalAuditError("Guest route or persisted guard contradicts execution")
            expected.add(result)
            subtotal = subdiscarded = 0
            for key, info in saved.items():
                filename = streams[key]
                if v2:
                    actual = _read_segments(fd, op + "." + key, info, plan["segment_bytes"], cap, expected)
                else:
                    actual = _read_blob(fd, filename, cap)
                    expected.add(filename)
                if (type(info) is not dict or set(info) != ({"bytes", "sha256", "discarded_bytes"} |
                        ({"parts"} if v2 else set())) or
                        type(info.get("bytes")) is not int or type(info.get("discarded_bytes")) is not int or
                        info["discarded_bytes"] < 0 or actual != {k: info[k] for k in ("bytes", "sha256")}):
                    raise LocalAuditError("Evidence hash or size mismatch")
                subtotal += actual["bytes"]
                subdiscarded += info["discarded_bytes"]
            if (state in {"OUTPUT_TRUNCATED", "STORAGE_LIMIT"} and subdiscarded == 0 or
                    state in {"SUCCESS", "COMMAND_FAILED", "TOOL_MISSING", "ACCESS_UNAVAILABLE", "LAUNCH_UNCERTAIN",
                              "DEADLINE_NOT_STARTED"}
                    and subdiscarded != 0):
                raise LocalAuditError("Discard count contradicts state")
            # Hash consistency alone does not qualify a reported outcome.
            # The capture opens empty streams before spawn, and freezes both
            # retained prefixes at the first limit. Reconstruct these state
            # constraints from independently verified byte counts.
            if state in {"TOOL_MISSING", "ACCESS_UNAVAILABLE", "LAUNCH_UNCERTAIN",
                         "DEADLINE_NOT_STARTED"} and subtotal:
                raise LocalAuditError("Unstarted operation contradicts retained bytes")
            if (state == "OUTPUT_TRUNCATED" and subtotal != cap or
                    state == "STORAGE_LIMIT" and subtotal >= cap):
                raise LocalAuditError("Retained bytes contradict capture limit")
            if subtotal > cap:
                raise LocalAuditError("Operation cap exceeded")
            raw_bytes += subtotal
            discarded += subdiscarded
            if raw_bytes > total:
                raise LocalAuditError("Run cap exceeded")
            sealed.append([op, state])
            sealed_evidence[op] = saved
            rows.append([op, state])
            gap = uncertain
        complete = False
        cpu_end = None
        stop_reason = "IN_PROGRESS_OR_INTERRUPTED"
        if "summary.json" in files:
            expected.add("summary.json")
            summary = _meta(fd, "summary.json")
            complete = len(sealed) == len(ops) and all(s == "SUCCESS" for _, s in sealed)
            if type(summary) is not dict:
                raise LocalAuditError("Invalid summary")
            stop_reason = summary.get("stop_reason")
            last_uncertain = bool(sealed and sealed[-1][1] in UNCERTAIN)
            if contained:
                cpu_end = summary.get("cpu_end_usec")
                if type(cpu_end) is not int or cpu_end < plan["cpu_start_usec"] or (
                        (stop_reason == "CPU_BUDGET" or (sealed and sealed[-1][1] == "RESOURCE_LIMIT")) and cpu_end < CPU_BUDGET_USEC):
                    raise LocalAuditError("Invalid aggregate CPU observation")
            elif stop_reason == "CPU_BUDGET":
                raise LocalAuditError("CPU budget stop without containment")
            if (type(stop_reason) is not str or stop_reason not in STOP_REASONS or
                    (stop_reason == "PLAN_EXHAUSTED") != (len(sealed) == len(ops) and not last_uncertain) or
                    (stop_reason == "UNCERTAIN_EXECUTION") != last_uncertain or
                    (stop_reason == PAGE_WINDOW_END and (
                        len(sealed) >= len(ops) or not _page_early_stop_allowed(ops, ops[len(sealed)]) or
                        not _adaptive_page_end(fd, sealed, plan["page_window"], plan["segment_bytes"]))) or
                    (contained and plan["cpu_start_usec"] >= CPU_BUDGET_USEC and stop_reason != "CPU_BUDGET") or
                    # The runner checks CPU, then exhausted raw bytes, before
                    # time or storage on the next iteration. A final operation
                    # or an uncertain execution does not reach that check.
                    (len(sealed) < len(ops) and raw_bytes == total and not last_uncertain and
                     stop_reason not in {"TOTAL_RAW_LIMIT", "CPU_BUDGET"}) or
                    (stop_reason == "TOTAL_RAW_LIMIT" and (
                        (len(sealed) >= len(ops) or _operation_allocation(_allocation_window(ops, len(sealed), windows), 0, per, total - raw_bytes,
                         total - raw_bytes, guest) > 0) if v2 else raw_bytes != total)) or
                    type(summary.get("complete")) is not bool or type(summary.get("raw_bytes")) is not int or
                    type(summary.get("discarded_bytes_observed")) is not int or unsealed or
                    summary != {"outcomes": sealed, "raw_bytes": raw_bytes, "complete": complete,
                                "discarded_bytes_observed": discarded, "stop_reason": stop_reason,
                                **({"cpu_end_usec": cpu_end} if contained else {})}):
                raise LocalAuditError("Summary contradicts evidence")
        else:
            unsealed = True
        session_cleanup = None
        if closure_required:
            if _SESSION_CLOSURE in files:
                if "summary.json" not in files or unsealed or _meta(fd, _SESSION_CLOSURE) != _session_closure_document(fd):
                    raise LocalAuditError("Session closure contradicts evidence")
                expected.add(_SESSION_CLOSURE)
                session_cleanup = "CLOSED"
            elif _session_owns(path, fd):
                session_cleanup = "PENDING_ACTIVE_CONTEXT"
            else:
                session_cleanup = "UNCONFIRMED"
                unsealed = True
        extras = actual_files - expected
        if not extras <= ({name + ".pending" for name in pending_targets} | guards | guarded):
            raise LocalAuditError("Unexpected evidence files")
        if extras:
            closure_pending = {_SESSION_CLOSURE, _SESSION_CLOSURE + ".pending", _SESSION_CLOSURE + _CHECKPOINT_SUFFIX}
            if "summary.json" in files and not (closure_required and session_cleanup != "CLOSED" and extras <= closure_pending):
                raise LocalAuditError("Pending files in finalized run")
            for filename in extras - guards:
                _read_blob(fd, filename, META_CAP)
            unsealed = True
        _finish_snapshot(path, fd, snapshot)
        return {"schema": plan["schema"], "projection_profile": PROFILE, "integrity_verified": not unsealed,
                "complete": complete and not unsealed, "raw_bytes_sealed": raw_bytes,
                "raw_bytes_unsealed": unsealed_bytes, "discarded_bytes_observed": discarded,
                "stop_reason": stop_reason, "execution_mode": plan["execution_mode"],
                "source_observed_sha256": plan["source_observed_sha256"],
                "source_matches_current": plan["source_observed_sha256"] == _source_digest(),
                "outcomes": rows, "sealed_evidence": sealed_evidence,
                "unsealed": unsealed, "scope": "local-raw-foundation-only",
                **({"session_cleanup": session_cleanup} if closure_required else {}),
                **({"host_argv_contract_verified": True} if host_contract else {}),
                **({"segment_bytes": plan["segment_bytes"], "page_window": plan["page_window"], "allocations": allocations} if v2 else {}),
                **({"guest_plan": plan["guest_plan"]} if guest else {}),
                **({"containment": plan["containment"], "cpu_start_usec": plan["cpu_start_usec"],
                    "cpu_end_usec": cpu_end} if contained else {})}
    finally:
        os.close(fd)

def _verified_stdout(fd, op, info, verdict):
    if verdict.get("collector_profile") == C06_PLAN:
        op = {"pve-nodes": "guest-nodes", "pve-guests": "guest-resources"}.get(op, op)
    if verdict["schema"] in (SCHEMA_V2, SCHEMA_GUEST):
        return _read_segments(fd, op + ".stdout", info, verdict["segment_bytes"], PARSE_CAP, set(), materialize=True)
    data = _read_blob(fd, op + ".stdout.bin", PARSE_CAP, metadata=True)
    if len(data) != info["bytes"] or hashlib.sha256(data).hexdigest() != info["sha256"]:
        raise LocalAuditError("Legacy local stream changed before consumption")
    return data

def analyze_local(path):
    """Offline initial coverage report; never executes commands or mutates raw.

    Individually sealed observations can be analyzed even after a missing
    summary; the run-level integrity/completeness verdict remains unchanged.
    Raw bytes are not included in this report. Evidence hashes are private.
    """
    # Internal collection may analyze its own active run; never certify teardown here.
    with _raw_inputs(path, allow_active=True) as check:
        report = _analyze_local(path)
        check()
        return report

def _host_domain_detail(fd, verdict):
    from .pressure import pressure_metrics, pressure_checks
    from .mdraid_state import mdraid_metrics, mdraid_checks
    from .pve_status import cluster_status, cluster_checks
    from .privacy_projection import project_network_metadata
    records, coverage = {}, {}
    states = dict(verdict["outcomes"])
    extra_profile = _host_extra_plan(list(states))
    for op in (*HOST_DOMAIN_REGISTRY, *(HOST_EXTRA_REGISTRY if extra_profile else ())):
        state = states.get(op, "NOT_ATTEMPTED")
        coverage[op] = state
        if state != "SUCCESS":
            continue
        info = verdict["sealed_evidence"][op]["stdout"]
        # A bridge may report every VLAN individually. Only this typed JSON
        # source uses the existing Local parse budget, not the other domains.
        if info["bytes"] > (PARSE_CAP if op == "bridge-vlan-runtime" else 65536):
            coverage[op] = "DEFERRED_SIZE_LIMIT"
            continue
        raw = _verified_stdout(fd, op, info, verdict)
        try:
            value = raw.decode("utf-8", errors="strict")
            if verdict.get("projected_fixture") is True and op in ("ip-route", "ip-links"):
                from . import mvp02_execution as execution
                if not execution._verify_projected_stdout("p3-links" if op == "ip-links" and verdict.get("collector_profile") == C06_PLAN else "network-"+op, raw, node=verdict["page_window"]["node"]):
                    raise ValueError("Invalid normalized network receipt")
            elif op in ("cluster-status", "ip-route", "ip-links", "bridge-vlan-runtime"):
                obj = json.loads(value, object_pairs_hook=_unique_pairs,
                                 parse_constant=_invalid_constant, parse_float=_finite_float)
                if type(obj) is not list or any(type(row) is not dict for row in obj):
                    raise ValueError("Unexpected domain rows")
                if op == "cluster-status" and any(row.get("type") == "cluster" and
                        type(row.get("quorate")) not in (bool, int, str) for row in obj):
                    raise ValueError("Unexpected quorum type")
            if op.startswith("pressure-"):
                kinds = set()
                for line in value.splitlines():
                    words = line.split()
                    if not words:
                        continue
                    keys = [word.split("=", 1)[0] for word in words[1:]]
                    if words[0] in kinds or len(keys) != len(set(keys)):
                        raise ValueError("Duplicate pressure fields")
                    kinds.add(words[0])
        except (ValueError, UnicodeError, RecursionError):
            coverage[op] = "PARSE_FAILED"
            continue
        records[op] = {"id": op, "status": "ok", "truncated": False, "_stdout": value}
        coverage[op] = "VALIDATED_INPUT"
    pressure = pressure_metrics(records)
    for entry in pressure:
        op = "pressure-" + entry["resource"]
        if op in verdict["sealed_evidence"]:
            entry["evidence_id"] = op
        if op in records and entry["status"] != "observed":
            coverage[op] = "PARTIAL" if entry["status"] == "partial" else "PARSE_FAILED"
    cluster = cluster_status(records)
    if "cluster-status" in records and cluster["status"] == "unknown":
        coverage["cluster-status"] = "PARSE_FAILED"
    try:
        raid = _local_mdraid_qualify(mdraid_metrics(records), records.get("mdstat", {}).get("_stdout", ""))
        if raid["status"] == "partial":
            coverage["mdstat"] = "PARTIAL"
        elif "mdstat" in records and raid["status"] == "unknown":
            coverage["mdstat"] = "PARSE_FAILED"
        if len(raid["arrays"]) > 32 or len(_metadata_bytes(raid)) > 12000:
            raise ValueError("RAID detail exceeds bounded report")
        raid_findings = mdraid_checks(raid)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raid = {"status": "unknown", "arrays": [], "evidence_id": "mdstat", "source": "kernel:/proc/mdstat"}
        raid_findings = []
        coverage["mdstat"] = "DEFERRED_OR_PARSE_FAILED"
    network = {}
    for op in ("ip-route", "ip-links"):
        projected = (records[op]["_stdout"] if verdict.get("projected_fixture") is True and not (op == "ip-links" and verdict.get("collector_profile") == C06_PLAN) else
                     project_network_metadata(records[op]["_stdout"], op)) if op in records else None
        network[op] = json.loads(projected) if projected is not None else None
        if op in records and projected is None:
            coverage[op] = "PARSE_FAILED"
    extra, runtime_findings = _host_extra_detail(records, coverage) if extra_profile else (None, [])
    return {"scope": "bounded-host-domain-observations-not-full-health",
            "source_states": coverage, "pressure": pressure, "cluster": cluster, "mdraid": raid,
            "network_structural": network, "findings": pressure_checks(pressure) + cluster_checks(cluster) + raid_findings + runtime_findings,
            **({"extended_observations": extra} if extra_profile else {}),
            "full_inventory_verified": False}

def _host_inventory_detail(fd, verdict):
    """Normalize sealed host package/service and namespace metadata only."""
    from .technical_reports import _admin_linux_detail
    states, values = dict(verdict["outcomes"]), {}
    coverage = {}
    for op in HOST_INVENTORY_REGISTRY:
        state = states.get(op, "NOT_ATTEMPTED")
        value = None
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                raw = _verified_stdout(fd, op, info, verdict)
                try:
                    value = raw.decode("utf-8", errors="strict")
                    state = "OBSERVED"
                except UnicodeError:
                    state = "PARSE_FAILED"
        coverage[op] = state
        values[op] = (value, {"OBSERVED": "observed", "TIMEOUT": "timeout",
                            "OUTPUT_TRUNCATED": "truncated"}.get(state, "unavailable"))
    detail = {}
    packages = _qualify_local_packages(_project_local_packages("deb", *values["host-packages"]))
    # A successful empty package query is not a supported PVE host inventory.
    if packages["status"] == "observed" and not packages["packages"]:
        packages["status"] = "partial"
        packages["dependency_constraints_partial"] = True
    services = systemd_projection({
        "service": (values["host-service-files"], values["host-service-units"]),
        "timer": (values["host-timer-files"], values["host-timer-units"])})
    for op, key in (("host-service-files", "unit_files_status"), ("host-service-units", "runtime_status"),
                    ("host-timer-files", "timer_files_status"), ("host-timer-units", "timer_runtime_status")):
        coverage[op] = systemd_source_state(services, key, coverage[op])
    detail["systemd"] = services
    for section, projection, ops in (("packages", packages, ("host-packages",)),):
        try:
            detail.update(_admin_linux_detail({section: projection}))
        except ValueError:
            for op in ops:
                if coverage[op] == "OBSERVED":
                    coverage[op] = "PROJECTION_REJECTED"
        else:
            if projection["status"] != "observed":
                for op in ops:
                    if coverage[op] == "OBSERVED":
                        coverage[op] = "PARTIAL"
    meta = {}
    for op in ("host-process-names", "host-listeners", "host-mountinfo"):
        value, state = values[op]
        if verdict.get("projected_fixture") is True and state == "observed":
            from . import mvp02_execution as execution
            if op == "host-mountinfo" and verdict.get("collector_profile") == C06_PLAN:
                # C06 now retains the bounded, guard-only mount structure.
                item = _local_linux_metadata("linux-mountinfo", value)
            else:
                item = execution._normalized_count("count-linux-"+op.removeprefix("host-"), value.encode("ascii"))
        else:
            item = _local_linux_metadata("linux-" + op.removeprefix("host-"),
                                            value if state == "observed" else None)
        meta[op] = {**item, "evidence_id": op if op in verdict["sealed_evidence"] else None}
        if coverage[op] == "OBSERVED" and item["status"] != "observed":
            coverage[op] = "PARSE_FAILED"
    if _host_runtime_plan(list(states)):
        op = "host-process-executables"
        state = states.get(op, "NOT_ATTEMPTED")
        projection = None
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                # Evidence integrity errors must propagate, not become parser states.
                data = _verified_stdout(fd, op, info, verdict)
                try:
                    if verdict.get("projected_fixture") is True:
                        from . import mvp02_execution as execution
                        summary = execution._host_slot_metadata("process-executable-summary", data, projected=True)
                        # The sealed summary counts absolute-looking paths, not
                        # the stricter lexical qualification of legacy ps text.
                        projection = {"state": "PARTIAL", "rows_observed": summary["processes"],
                            "absolute_paths_observed": summary["path_observed_count"],
                            "absolute_paths_not_observed": summary["processes"]-summary["path_observed_count"],
                            "qualified_paths": None, "unqualified_paths": None,
                            "path_categories": None, "runtime_basename_counts": None,
                            "process_identity_verified": False, "application_binding_verified": False,
                            "complete_inventory_verified": False}
                    else:
                        projection = _process_executable_observation(data.decode("utf-8", errors="strict"))
                    state = projection["state"]
                except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
                    state = "PARSE_FAILED"
        coverage[op] = state
        meta[op] = {"state": state, "observation": projection,
                    "evidence_id": op if op in verdict["sealed_evidence"] else None,
                    "service_label_observation": _runtime_service_label_observation(
                        projection if projection is None or projection.get("runtime_basename_counts") is not None else None,
                        detail.get("systemd"))}
    return {"scope": "observed-host-packages-services-and-namespace-metadata",
            "source_states": coverage, "observations": detail, "namespace_metadata": meta,
            "systemd_coverage": systemd_coverage(service_files=coverage["host-service-files"],
                service_units=coverage["host-service-units"], timer_files=coverage["host-timer-files"],
                timer_units=coverage["host-timer-units"]),
            "effective_permissions_verified": False, "full_inventory_verified": False}

def _personal_host_detail(fd, verdict):
    from .command import _safe_nft_tables
    from .health import storage_checks
    states = dict(verdict["outcomes"])
    def text(op):
        if states.get(op) != "SUCCESS":
            return None
        info = verdict["sealed_evidence"][op]["stdout"]
        if info["bytes"] > PARSE_CAP:
            return None
        try:
            return _verified_stdout(fd, op, info, verdict).decode("utf-8", errors="strict")
        except UnicodeError:
            return None
    block = _host_json(fd, verdict, "host-block-transport")
    devices = {row["name"]:row for row in block["blockdevices"] if row["type"] == "disk"} if _validated_block_tree(block) else {}
    targets = _personal_health_inputs(fd, verdict["segment_bytes"])
    if _personal_usb_plan(list(states)) and targets is not None:
        extra_targets = _personal_health_inputs(fd, verdict["segment_bytes"], usb=True)
        if extra_targets is not None:
            targets = [row for row in targets if row["transport"] != "usb"] + extra_targets
    health, findings = [], []
    for target in targets or ():
        _check_derived_deadline()
        row = {k:v for k,v in target.items() if k != "selector"}
        op = target.get("operation")
        if op is not None:
            state = states.get(op, "NOT_ATTEMPTED")
            observation = _personal_health_result(_host_json(fd, verdict, op), devices[target["reported_name"]]) if state == "SUCCESS" else {"state":state,"metrics":None,"findings":[],"no_wake_verified":False,"physical_identity_verified":False}
            metrics = observation.pop("metrics")
            if metrics is not None:
                metrics["evidence_id"] = op
            for finding in observation.pop("findings"):
                finding["evidence_ids"] = [op]
                findings.append(finding)
            row.update(capture_state=state, observation=observation, metrics=metrics, evidence_id=op)
        health.append(row)
    pool_text = text("personal-zpool-list")
    pools, seen = [], set()
    pool_state = states.get("personal-zpool-list", "NOT_ATTEMPTED")
    if pool_state == "SUCCESS":
        pool_state = "PARSE_FAILED"
        if pool_text is not None and len(pool_text) <= 65536 and len(pool_text.splitlines()) <= 128:
            for line in pool_text.splitlines():
                cols = line.split()
                if (len(cols) != 5 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", cols[0]) or cols[0] in seen or
                        not all(re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?[KMGTPEZY]?[B]?|-)", v) for v in cols[1:4]) or
                        cols[4] not in ("ONLINE","DEGRADED","FAULTED","OFFLINE","UNAVAIL","SUSPENDED","REMOVED")):
                    pools = []
                    break
                seen.add(cols[0])
                pools.append(dict(zip(("pool","size","allocated","free","health"),cols)))
            else:
                pool_state = "OBSERVED"
                findings.extend(storage_checks({"zpool-list":{"id":"personal-zpool-list","status":"ok","truncated":False,"_stdout":pool_text}}))
    nft = _host_json(fd, verdict, "personal-nft-tables")
    nft_projection = _safe_nft_tables(json.dumps(nft, allow_nan=False)) if nft is not None else None
    nft_state = states.get("personal-nft-tables", "NOT_ATTEMPTED")
    if nft_state == "SUCCESS":
        nft_state = "OBSERVED" if nft_projection is not None else "PARSE_FAILED"
    executables = text("host-process-executables")
    services = []
    for i, unit in enumerate(PERSONAL_UNITS):
        op = "personal-unit-" + str(i)
        row = _personal_unit_observation(text(op), unit, executables)
        if states.get(op) != "SUCCESS":
            row["state"] = states.get(op, "NOT_ATTEMPTED")
        row["evidence_id"] = op
        services.append(row)
    extended = _personal_extended_host_detail(text, states) if _personal_extended_plan(list(states)) else {}
    if extended:
        runtime = _personal_runtime_paths(executables,text("host-mountinfo"))
        extended["rows"]["runtime_paths"] = runtime.pop("process_paths")
        extended["rows"]["data_mount_paths"] = runtime.pop("data_mount_paths")
        extended["runtime_path_summary"] = runtime
    for row in extended.get("rows", {}).get("device_mapper_targets", []):
        if row["target"] != "thin-pool":
            continue
        for field, rule in (("metadata_blocks","LVM_THIN_METADATA_HIGH"),("data_blocks","LVM_THIN_DATA_HIGH")):
            pair = row.get(field)
            if pair and pair[0] * 100 >= pair[1] * 90:
                findings.append({"rule_id":rule,"severity":"critical" if pair[0]*100 >= pair[1]*95 else "warning",
                                 "title":"Kernel thin-pool usage near full","detail":field + " reported above threshold",
                                 "target":row["name"],"evidence_ids":["personal-dm-status"],"source":"native:deterministic"})
    return {"source_states": {"pools":pool_state,"nft":nft_state, **extended.get("source_states", {})},
            **({"usb_smart_power_policy":"EXPLICIT_OPT_IN_MAY_WAKE"} if _personal_usb_plan(list(states)) else {}),
            **({"runtime_path_summary":extended["runtime_path_summary"]} if extended else {}),
            "device_inventory_qualified": targets is not None,
            "nft_table_summary":json.loads(nft_projection) if nft_projection is not None else None,
            "observations":{"personal":{"device_health":health,"health_findings":findings,"zfs_pools":pools,"services":services, **extended.get("rows", {})}},
            "scope":"bounded-personal-host-observations-not-full-inventory",
            "full_inventory_verified":False}

def _host_identity_detail(fd, verdict, candidates):
    states, coverage, values = dict(verdict["outcomes"]), {}, {}
    for op in HOST_IDENTITY_REGISTRY:
        state = states.get(op, "NOT_ATTEMPTED")
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                raw = _verified_stdout(fd, op, info, verdict)
                try:
                    text = raw.decode("utf-8", errors="strict")
                    if op.startswith("device-boot-"):
                        value = text.strip()
                        if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value) or value == "00000000-0000-0000-0000-000000000000":
                            value = None
                    elif op.startswith("device-instance-"):
                        value = _kernel_disk_snapshot(json.loads(text, object_pairs_hook=_unique_pairs,
                            parse_constant=_invalid_constant, parse_float=_finite_float))
                    else:
                        value = _usb_tree_observation(text)
                    if value is None:
                        raise ValueError("Unqualified identity observation")
                    values[op] = value
                    state = "OBSERVED"
                except (ValueError, UnicodeError, RecursionError):
                    state = "PARSE_FAILED"
        coverage[op] = state
    boot_before, boot_after = (values.get("device-boot-" + phase) for phase in ("before", "after"))
    boot_match = boot_before == boot_after if boot_before is not None and boot_after is not None else None
    before, after = (values.get("device-instance-" + phase) for phase in ("before", "after"))
    rows = []
    for candidate in candidates or []:
        name = candidate["reported_name"]
        left = before.get(name) if before is not None else None
        right = after.get(name) if after is not None else None
        state = "IDENTITY_UNVERIFIED"
        if boot_match is False or (before is not None and after is not None and left != right):
            state = "IDENTITY_CHANGED"
        elif (boot_match is True and left is not None and left == right and
              left[2] == candidate["transport"] and candidate["state"] == "IDENTITY_GUARD_REQUIRED"):
            state = "INSTANCE_MATCHED"
        rows.append({"disk_row_index": candidate["disk_row_index"], "reported_name": name,
                     "state": state, "health_route_disposition": _health_route_disposition(candidate, state),
                     "media_identity_verified": False, "execution_bound": False,
                     "execution_authorized": False,
                     "evidence_ids": ["host-block-transport", "device-boot-before", "device-instance-before",
                                      "device-instance-after", "device-boot-after"]})
    return {"source_states": coverage, "boot_observation_matches": boot_match,
            "source_inventory_available": candidates is not None, "instance_rows": rows,
            "usb": values.get("usb-tree"), "physical_identity_verified": False,
            "scope": "two-passive-kernel-snapshots-not-execution-or-media-binding"}

def _host_control_detail(fd, verdict):
    """Private declaration/observed metadata; not activation or restore evidence."""
    from .admin_readonly_runtime import _platform
    from .storage_plugin_assurance import TYPES, STORAGE
    from .metrics import disk_metrics
    states, values, coverage = dict(verdict["outcomes"]), {}, {}
    for op in HOST_CONTROL_REGISTRY:
        state = states.get(op, "NOT_ATTEMPTED")
        if state == "SUCCESS":
            info = verdict["sealed_evidence"][op]["stdout"]
            if info["bytes"] > PARSE_CAP:
                state = "DEFERRED_SIZE_LIMIT"
            else:
                raw = _verified_stdout(fd, op, info, verdict)
                try:
                    text = raw.decode("utf-8", errors="strict")
                    values[op] = (json.loads(text, object_pairs_hook=_unique_pairs,
                        parse_constant=_invalid_constant, parse_float=_finite_float)
                        if op.startswith("pve-") or op == "host-block-transport" else text)
                    state = "OBSERVED"
                except (ValueError, UnicodeError, RecursionError):
                    state = "PARSE_FAILED"
        coverage[op] = state
    platform = _platform(values.get("host-os-release"), values.get("host-platform"))
    for op in ("host-platform", "host-os-release"):
        if coverage[op] == "OBSERVED" and platform["status"] != "observed":
            coverage[op] = "PARTIAL"
    nodes, stores, jobs = (_control_rows(values.get(op), key, cap) for op, key, cap in (
        ("pve-nodes", "node", 256), ("pve-storage-config", "storage", 1024), ("pve-backup-jobs", "id", 500)))
    for op, rows in (("pve-nodes", nodes), ("pve-storage-config", stores), ("pve-backup-jobs", jobs)):
        if coverage[op] == "OBSERVED" and rows is None:
            coverage[op] = "PARSE_FAILED"
    def flag(value):
        return True if type(value) in (bool, int, str) and value in (True, 1, "1") else False if type(value) in (bool, int, str) and value in (False, 0, "0") else None
    node_status = values.get("pve-node-status")
    status = None
    if type(node_status) is dict:
        cpuinfo = node_status.get("cpuinfo")
        cpu_count = cpuinfo.get("cpus") if type(cpuinfo) is dict else None
        uptime = node_status.get("uptime")
        status = {"logical_cpus": cpu_count if type(cpu_count) is int and 0 < cpu_count < 1000000 else None,
                  "uptime_seconds": uptime if type(uptime) is int and 0 <= uptime < 2**63 else None}
        for key in ("memory", "swap", "rootfs"):
            obj = node_status.get(key)
            total = obj.get("total") if type(obj) is dict else None
            used = obj.get("used") if type(obj) is dict else None
            status[key] = ({"total_bytes": total, "used_bytes": used} if type(total) is int and type(used) is int and 0 <= used <= total < 2**63 else None)
    if coverage["pve-node-status"] == "OBSERVED" and (status is None or any(v is None for v in status.values())):
        coverage["pve-node-status"] = "PARTIAL" if status and any(v is not None for v in status.values()) else "PARSE_FAILED"
    store_names = {row["storage"] for row in stores} if stores is not None else None
    content_types = {"images", "rootdir", "vztmpl", "iso", "backup", "snippets", "import", "none"}
    def contents(row):
        value = row.get("content")
        if type(value) is not str or len(value) > 512:
            return None
        items = [item.strip() for item in value.split(",")]
        return sorted(set(items)) if items and all(item in content_types for item in items) else None
    storage_rows = [{"storage": row["storage"], "plugin": row["type"] if type(row.get("type")) is str and row["type"] in TYPES else "unknown",
                     "disabled": flag(row.get("disable")), "shared": flag(row.get("shared")), "content": contents(row),
                     "activation_verified": False} for row in stores] if stores is not None else []
    def job_storage(row):
        value = row.get("storage")
        return value if type(value) is str and STORAGE.fullmatch(value) else None
    backup_rows = [{"job_id": row["id"], "enabled": flag(row.get("enabled")), "all_guests_declared": flag(row.get("all")),
                    "storage": job_storage(row), "storage_config_reference_observed": (job_storage(row) in store_names if store_names is not None and job_storage(row) is not None else None),
                    "schedule": row["schedule"] if type(row.get("schedule")) is str and re.fullmatch(r"[A-Za-z0-9 :.,*/+~-]{1,128}", row["schedule"]) else None,
                    "inclusion_or_restore_verified": False} for row in jobs] if jobs is not None else []
    mount_text = None
    if verdict.get("projected_fixture") is not True and states.get("host-mountinfo") == "SUCCESS":
        info = verdict["sealed_evidence"]["host-mountinfo"]["stdout"]
        if info["bytes"] <= PARSE_CAP:
            try:
                mount_text = _verified_stdout(fd, "host-mountinfo", info, verdict).decode("utf-8", errors="strict")
            except UnicodeError:
                pass
    mount_observation = _storage_mount_observations(stores, mount_text)
    mount_rows = mount_observation.pop("rows")
    block = values.get("host-block-transport")
    candidates = _device_probe_candidates(block)
    disks, omitted_disks = [], None
    if _validated_block_tree(block):
        try:
            reported = [row["name"] for row in block["blockdevices"] if row["type"] == "disk"]
            if len(reported) != len(set(reported)):
                raise ValueError("Duplicate reported disk path")
            records = {"lsblk": {"id": "host-block-transport", "status": "ok", "truncated": False, "_stdout": json.dumps(block, allow_nan=False)}}
            disks = disk_metrics(records)
            if any(type(row.get("transport")) is not str or row["transport"] not in ("usb", "sata", "sas", "nvme", "ata", "scsi", "virtio", "unknown") for row in disks):
                raise ValueError("Unreviewed transport")
            omitted_disks = len(reported) - len(disks)
            if omitted_disks:
                coverage["host-block-transport"] = "PARTIAL"
        except (ValueError, TypeError, OverflowError, KeyError, RecursionError):
            coverage["host-block-transport"] = "PARSE_FAILED"
            disks = []
    elif coverage["host-block-transport"] == "OBSERVED":
        coverage["host-block-transport"] = "PARSE_FAILED"
    topology = None
    topology_state = coverage["host-block-transport"]
    if block is not None:
        try:
            topology = block_inventory(block)
            topology_state = "PARTIAL" if not topology["rows"] or any(r["family"] == "UNKNOWN" or r["identity_ambiguous"] for r in topology["rows"]) else "OBSERVED"
        except ValueError:
            topology_state = "PARSE_FAILED"
    return {"scope": "private-observed-platform-device-and-pve-configuration-only", "source_states": coverage,
            "block_inventory_state": topology_state, "block_inventory_evidence_id": "host-block-transport" if block is not None else None,
            "platform": platform, "node_status": status, "unsupported_top_level_disk_rows": omitted_disks,
            "storage_mount_observation": mount_observation,
            "observations": {"control": {"nodes": [{"node": row["node"], "state": row.get("status") if row.get("status") in ("online", "offline") else "unknown"} for row in nodes] if nodes is not None else [],
                                         "storage": storage_rows, "backup_jobs": backup_rows, "reported_disks": disks,
                                         "storage_mount_rows": mount_rows,
                                         "storage_backing_labels": _storage_backing_label_observation(stores, block, mount_text),
                                         "device_probe_candidates": candidates,
                                         "block_inventory": topology["rows"] if topology is not None else []}},
            "physical_identity_verified": False, "storage_activation_verified": False,
            "backup_restore_verified": False, "full_inventory_verified": False}

def _analyze_local(path):
    verdict = verify_local(path)
    if verdict["schema"] == SCHEMA_GUEST:
        return analyze_guest_local(path, verdict=verdict)
    fd = _private_dir(path)
    try:
        rows, pages = [], {}
        for op, state in verdict["outcomes"]:
            evidence = verdict["sealed_evidence"].get(op, {})
            row = {"operation": op, "collection_state": state,
                   "normalization_state": "UNKNOWN", "top_level_records_observed": None,
                   "evidence": evidence}
            if state == "SUCCESS":
                if op in ADAPTIVE_PAGE_IDS and evidence["stdout"]["bytes"] <= PARSE_CAP:
                    pages[op] = _verified_stdout(fd, op, evidence["stdout"], verdict)
                if op not in JSON_ROWS:
                    row["normalization_state"] = "DEFERRED"
                elif verdict["schema"] == SCHEMA_V2 and JSON_ROWS[op] is None:
                    try:
                        row["top_level_records_observed"] = _array_count(_segment_chunks(
                            fd, op + ".stdout", evidence["stdout"], verdict["segment_bytes"], MAX_RAW, set()))
                    except _RowParseLimit:
                        row["normalization_state"] = "DEFERRED_SIZE_LIMIT"
                    except (ValueError, UnicodeError, RecursionError):
                        row["normalization_state"] = "PARSE_FAILED"
                    else:
                        row["normalization_state"] = "OBSERVED"
                elif evidence["stdout"]["bytes"] > PARSE_CAP:
                    row["normalization_state"] = "DEFERRED_SIZE_LIMIT"
                else:
                    raw = _verified_stdout(fd, op, evidence["stdout"], verdict)
                    if (len(raw) != evidence["stdout"]["bytes"] or
                            hashlib.sha256(raw).hexdigest() != evidence["stdout"]["sha256"]):
                        raise LocalAuditError("Evidence changed before normalization")
                    try:
                        row["top_level_records_observed"] = _observed_rows(raw, JSON_ROWS[op])
                    except (ValueError, UnicodeError, RecursionError):
                        row["normalization_state"] = "PARSE_FAILED"
                    else:
                        row["normalization_state"] = "OBSERVED"
            rows.append(row)
        domain_detail = _host_domain_detail(fd, verdict) if _host_domain_plan([op for op, _ in verdict["outcomes"]]) else None
        inventory_detail = _host_inventory_detail(fd, verdict) if _host_inventory_plan([op for op, _ in verdict["outcomes"]]) else None
        control_detail = _host_control_detail(fd, verdict) if _host_control_plan([op for op, _ in verdict["outcomes"]]) else None
        if control_detail is not None:
            summary, task_rows = _local_backup_observations(pages, verdict["page_window"],
                _backup_page_ids([op for op, _ in verdict["outcomes"]]), verdict["stop_reason"])
            control_detail["backup_task_index"] = {**summary, "page_coverage": _backup_page_coverage(pages, verdict)}
            control_detail["observations"]["control"]["backup_tasks"] = task_rows
            if _task_detail_plan([op for op, _ in verdict["outcomes"]]):
                sample, detail_rows = _task_detail_observations(fd, verdict)
                control_detail["backup_task_detail"] = sample
                control_detail["observations"]["control"]["backup_task_details"] = detail_rows
            personal = _host_personal_plan([op for op, _ in verdict["outcomes"]])
            mounted = _personal_backup_plan([op for op, _ in verdict["outcomes"]])
            control_detail["live_route_limits"] = {
                "device_health": "GUARDED_INTERNAL_HEALTH_BEST_EFFORT" if personal else "NO_REVIEWED_POWER_SAFE_LIVE_ROUTE",
                "backup_artifacts": ("OPT_IN_MOUNTED_METADATA_MAY_WAKE" if mounted else "SEALED_ARTIFACT_PLAN_PRESENT" if
                    _host_artifact_plan([op for op, _ in verdict["outcomes"]]) else
                    "NO_REVIEWED_LIVE_BACKING_OR_POWER_ROUTE"),
                "remote_backend": "NOT_REQUESTED_BY_LOCAL_PROFILE",
                "scope": "coverage-limits-not-negative-health-or-backup-findings"}
            if personal:
                inventory_detail["personal_host"] = _personal_host_detail(fd, verdict)
            if mounted or _host_artifact_plan([op for op, _ in verdict["outcomes"]]):
                summary, artifact_rows = _storage_artifact_report(fd, verdict)
                control_detail["backup_artifact_inventory"] = summary
                control_detail["observations"]["control"]["backup_artifact_stores"] = artifact_rows
                if _task_detail_plan([op for op, _ in verdict["outcomes"]]):
                    control_detail["observations"]["control"]["backup_archive_label_relations"] = _sealed_backup_archive_relations(fd, verdict, detail_rows)
            if _host_identity_plan([op for op, _ in verdict["outcomes"]]):
                identity = _host_identity_detail(fd, verdict, control_detail["observations"]["control"]["device_probe_candidates"])
                control_detail["observations"]["control"]["kernel_identity_rows"] = identity.pop("instance_rows")
                control_detail["kernel_identity"] = identity
    finally:
        os.close(fd)
    if verify_local(path) != verdict:
        raise LocalAuditError("Run changed during normalization")
    return {"schema": REPORT_SCHEMA, "projection_profile": PROFILE, "private_only": True,
            "integrity_verified": verdict["integrity_verified"], "complete": verdict["complete"],
            "stop_reason": verdict["stop_reason"], "execution_mode": verdict["execution_mode"],
            "source_observed_sha256": verdict["source_observed_sha256"],
            "analysis_source_sha256": _source_digest(), "parse_cap_bytes": PARSE_CAP,
            "operations": rows, "scope": "initial-coverage-not-health-or-full-inventory",
            "full_inventory_verified": False,
            **({"host_domain_detail": domain_detail} if domain_detail is not None else {}),
            **({"host_inventory_detail": inventory_detail} if inventory_detail is not None else {}),
            **({"host_control_detail": control_detail} if control_detail is not None else {}),
            **({"allocations": verdict["allocations"]} if verdict["schema"] == SCHEMA_V2 else {}),
            **({"pagination": _assess_pages(pages, verdict["page_window"], _backup_page_ids([op for op, _ in verdict["outcomes"]]),
                verdict["stop_reason"])} if verdict.get("page_window") is not None else {})}

def write_local_report(path, output):
    """Write a private derived report into a new disjoint owner-only directory."""
    raw, base = Path(path), Path(output)
    if raw.is_relative_to(base) or base.is_relative_to(raw):
        raise LocalAuditError("Report output must be separate from raw run")
    with _raw_inputs(raw) as check:
        report = analyze_local(raw)
        if report["schema"] == GUEST_REPORT_SCHEMA:
            return _write_guest_report(raw, base, report, check=check)
        return _write_local_documents(base, "report", _host_report_documents(report), check_inputs=check)

def verify_local_report(path, raw, *, personal_status=False, coverage_summary=False):
    """Recompute a private host coverage report, including explicit partial raw."""
    with _raw_inputs(raw) as check:
        before = verify_local(raw)
        if before["schema"] == SCHEMA_GUEST:
            result = verify_local_guest_report(path, raw)
            check()
            return result
        report = analyze_local(raw)
        fd = _private_dir(path)
        try:
            snapshot = _file_snapshot(fd)
            expected = set()
            for name, doc in _host_report_documents(report):
                expected.add(name)
                if name not in snapshot or _read_blob(fd, name, META_CAP, metadata=True) != _metadata_bytes(doc):
                    raise LocalAuditError("Host report differs from raw-derived projection")
            if set(snapshot) != expected or Path(path).name.startswith("pending-"):
                raise LocalAuditError("Host report layout changed")
            if verify_local(raw) != before:
                raise LocalAuditError("Raw changed during report verification")
            check()
            _finish_snapshot(path, fd, snapshot)
            return {"projection_verified": True, "raw_integrity_verified": before["integrity_verified"],
                    "full_inventory_verified": False,
                    **({"personal_outcome": _personal_audit_outcome(report, None)} if personal_status else {}),
                    **({"personal_coverage": _personal_coverage_summary(report, None)} if coverage_summary else {})}
        finally:
            os.close(fd)

def _c06_inventory(nodes, resources, node):
    """Validate each captured page using the frozen authoritative parser."""
    if type(resources) is not list:
        return _guest_inventory(nodes, resources, node)
    rows, seen = [], set()
    for first in range(0, max(1, len(resources)), 128):
        page = _guest_inventory(nodes, resources[first:first+128], node)
        ids = {r["vmid"] for r in page}
        if seen.intersection(ids):
            raise ValueError("Cross-page duplicate VMID")
        seen.update(ids)
        rows.extend(page)
    return sorted(rows, key=lambda row: int(row["vmid"]))


def _guest_fresh(fd, plan, size):
    if plan.get("collector_profile") != C06_PLAN:
        return _legacy_guest_fresh(fd, plan, size)
    try:
        return _c06_inventory(_guest_json(fd, GUEST_DISCOVERY[0], size),
                              _guest_json(fd, GUEST_DISCOVERY[1], size),
                              plan["node"]) == plan["inventory"]
    except ValueError:
        return False


def _guest_routes(plan):
    from .admin_readonly_projection import plan_admin_routes
    if (type(plan) is not dict or set(plan) - {"partition_profile", "metadata_profile", "schedule", "qga_metadata_profile", "runtime_profile", "appliance_profile", "collector_profile"} !=
            {"node", "inventory", "origin_run", "origin_inventory_sha256", "projection_profile"} or
            plan.get("projection_profile") != PROFILE or
            ("collector_profile" in plan and (plan["collector_profile"] != C06_PLAN or "schedule" in plan)) or
            ("metadata_profile" in plan and plan["metadata_profile"] != GUEST_METADATA_PROFILE) or
            ("partition_profile" in plan and plan["partition_profile"] != PARTITION_PROFILE) or
            ("qga_metadata_profile" in plan and (plan["qga_metadata_profile"] != QGA_DIRECT_PROFILE or
                plan.get("metadata_profile") != GUEST_METADATA_PROFILE)) or
            ("runtime_profile" in plan and (plan["runtime_profile"] != GUEST_RUNTIME_PROFILE or
                plan.get("qga_metadata_profile") != QGA_DIRECT_PROFILE)) or
            ("appliance_profile" in plan and (plan["appliance_profile"] != GUEST_APPLIANCE_PROFILE or plan.get("runtime_profile") != GUEST_RUNTIME_PROFILE)) or
            type(plan["node"]) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", plan["node"]) or
            type(plan["origin_run"]) is not str or not re.fullmatch(r"run-[0-9a-f]{32}", plan["origin_run"]) or
            not _is_sha(plan["origin_inventory_sha256"]) or type(plan["inventory"]) is not list or
            len(plan["inventory"]) > (C06_MAX_INVENTORY_ROWS if plan.get("collector_profile") == C06_PLAN else 256)):
        raise LocalAuditError("Invalid guest inventory plan")
    if "schedule" in plan:
        _validate_guest_schedule(plan)
    for row in plan["inventory"]:
        if (type(row) is not dict or set(row) != {"type", "vmid", "status", "lock"} or
                row["type"] not in ("lxc", "qemu") or type(row["vmid"]) is not str or
                not re.fullmatch(r"[1-9][0-9]{2,8}", row["vmid"]) or
                row["status"] not in ("running", "stopped", "paused", "suspended", "unknown") or
                row["lock"] not in (None, "locked")):
            raise LocalAuditError("Invalid guest inventory row")
    if plan["inventory"] != sorted(plan["inventory"], key=lambda row: int(row["vmid"])):
        raise LocalAuditError("Unordered guest inventory")
    if plan.get("collector_profile") == C06_PLAN:
        routes, seen = [], set()
        for first in range(0, len(plan["inventory"]), 128):
            page = plan_admin_routes(plan["inventory"][first:first+128])
            ids = {r["vmid"] for r in page}
            if seen.intersection(ids):
                raise LocalAuditError("Cross-page duplicate VMID")
            seen.update(ids)
            routes.extend(page)
        return routes
    return plan_admin_routes(plan["inventory"])

def _guest_candidate_groups(plan):
    routes = _guest_routes(plan)
    if plan.get("collector_profile") == C06_PLAN:
        return [r for r in routes if r["reason"] == "candidate-only"], []
    if "schedule" not in plan:
        return [r for r in routes if r["reason"] == "candidate-only"][:GUEST_LIMIT], []
    initial, reasons = _fair_guest_admission(plan, routes)
    if not _dynamic_schedule(plan):
        return initial, []
    # Preserve initial admission and external configuration slots. Only
    # estimates rejected for time/raw may be reconsidered, in the same
    # alternating kind order, without growing the sealed manifest at runtime.
    by_id = {r["vmid"]: r for r in routes}
    count = len(GUEST_DISCOVERY) + len(routes) - len(initial) + sum(
        len(_guest_probes(plan, t)) * len(GUEST_PHASES) + int(t["type"] == "qemu") for t in initial)
    reserve = []
    for vmid, reason in reasons.items():
        if reason not in ("TIME_ADMISSION_BUDGET", "RAW_ADMISSION_BUDGET"):
            continue
        target = by_id[vmid]
        extra = len(_guest_probes(plan, target)) * len(GUEST_PHASES) + int(target["type"] == "qemu")
        if count + extra <= GUEST_FAIR_MAX_OPERATIONS:
            reserve.append(target)
            count += extra
    return initial, reserve

def _guest_selected(plan):
    initial, reserve = _guest_candidate_groups(plan)
    return initial + reserve

def _guest_allocation_boundaries(plan, operations):
    if not _dynamic_schedule(plan):
        return ()
    initial, reserve = _guest_candidate_groups(plan)
    prefixes = {f"g{i:03d}-" for i in range(len(initial), len(initial) + len(reserve))}
    return tuple(i for i, op in enumerate(operations) if op[:5] in prefixes and
                 (i == 0 or operations[i-1][:5] != op[:5]))

def _dynamic_route_reason(fd, plan, op):
    if not _dynamic_schedule(plan) or not op.startswith("g") or not re.fullmatch(r"g[0-9]{3}-.+", op):
        return None
    initial, reserve = _guest_candidate_groups(plan)
    index = int(op[1:4]) - len(initial)
    if not 0 <= index < len(reserve):
        return None
    target = reserve[index]
    probes = _guest_probes(plan, target)
    first = f"g{index + len(initial):03d}-{probes[0]}-pre-config"
    try:
        start = _meta(fd, first + ".start.json")
    except FileNotFoundError:
        return "REENTRY_NOT_ATTEMPTED"
    # First pre-config has weight one. Its replay-verified byte share
    # accounts for actual remaining raw, free space and the per-command cap.
    weight = len(probes) * (len(GUEST_PHASES) + 3) + int(target["type"] == "qemu")
    seconds = weight * (3 if target["type"] == "qemu" else 1)
    if start["remaining_ns_observed"] < seconds * 10**9:
        return "REENTRY_TIME_BUDGET"
    if start["allocated_bytes"] < GUEST_FAIR_MIN_BYTES_PER_WEIGHT:
        return "REENTRY_RAW_OR_STORAGE_BUDGET"
    return "READMITTED"

def _guest_external_targets(plan):
    if plan.get("metadata_profile") != GUEST_METADATA_PROFILE:
        return []
    selected = {target["vmid"] for target in _guest_candidate_groups(plan)[0]}
    return [target for target in _guest_routes(plan) if target["vmid"] not in selected]

def _guest_operations(plan):
    ops = list(GUEST_DISCOVERY)
    ops.extend(f"e{index:03d}-config" for index, _ in enumerate(_guest_external_targets(plan)))
    initial, reserve = _guest_candidate_groups(plan)
    targets = [(i, target, _guest_probes(plan, target)) for i, target in enumerate(initial)]
    tail = [(i, target, probe) for i, target in enumerate(reserve, len(initial))
            for probe in _guest_probes(plan, target)]
    if "schedule" in plan or plan.get("collector_profile") == C06_PLAN:
        # Each read and its pre/post guards remain contiguous. Align rounds
        # by probe ordinal; never reorder dependencies within a target.
        order = ((i, target, probes[j]) for j in range(max((len(p) for _, _, p in targets), default=0))
                 for i, target, probes in targets if j < len(probes))
    else:
        order = ((i, target, probe) for i, target, probes in targets for probe in probes)
    from itertools import chain
    for index, target, probe in chain(order, tail):
        prefix = f"g{index:03d}-"
        for phase in GUEST_PHASES:
            if probe == _guest_probes(plan, target)[0] and phase == "read" and target["type"] == "qemu":
                ops.append(prefix + "capabilities")
            ops.append(prefix + probe + "-" + phase)
    if "schedule" in plan and (len(ops) > GUEST_FAIR_MAX_OPERATIONS or
            len(_metadata_bytes({"operations": ops, "guest_plan": plan})) > META_CAP - 8192 or
            len(_metadata_bytes({"outcomes": [[op, "PROCESS_GROUP_UNCERTAIN"] for op in ops]})) > META_CAP - 4096):
        raise LocalAuditError("Guest schedule exceeds metadata envelope")
    return tuple(ops)

def _guest_source_plan(path, node, *, fixture=False, partition=False, metadata=False, schedule=None, qga_metadata=False, guest_runtime_paths=False):
    if fixture is not True:
        raise LocalAuditError("MVP02 guest planning requires synthetic fixture mode")
    if type(guest_runtime_paths) is not bool or (guest_runtime_paths and not qga_metadata):
        raise LocalAuditError("Invalid guest runtime profile flag")
    if type(metadata) is not bool or type(qga_metadata) is not bool or (qga_metadata and not metadata):
        raise LocalAuditError("Invalid guest metadata profile flag")
    with _raw_inputs(path, allow_active=True) as check:
        verdict = verify_local(path)
        if (verdict["schema"] not in (SCHEMA, SCHEMA_V2) or not verdict["integrity_verified"] or
                verdict["stop_reason"] in {"UNCERTAIN_EXECUTION", "CPU_BUDGET"} or
                (not fixture and verdict["execution_mode"] != "LOCAL_HOST") or
                dict(verdict["outcomes"]).get("pve-guests") != "SUCCESS"):
            raise LocalAuditError("Sealed host inventory required")
        info = verdict["sealed_evidence"]["pve-guests"]["stdout"]
        if info["bytes"] > PARSE_CAP:
            raise LocalAuditError("Host inventory exceeds guest planning bound")
        fd = _private_dir(path)
        try:
            raw = _verified_stdout(fd, "pve-guests", info, verdict)
        finally:
            os.close(fd)
        if hashlib.sha256(raw).hexdigest() != info["sha256"] or verify_local(path) != verdict:
            raise LocalAuditError("Host inventory changed")
        # Shape validation only here. A real nodes GET is persisted in the new run
        # and both fresh observations must agree before any target route is used.
        resources = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
        plan = {"node": node, "projection_profile": PROFILE, "inventory": _guest_inventory([{"node": node, "status": "online"}], resources, node),
                "origin_run": Path(path).name, "origin_inventory_sha256": info["sha256"],
                **({"partition_profile": PARTITION_PROFILE} if partition else {}),
                **({"metadata_profile": GUEST_METADATA_PROFILE} if metadata else {}),
                **({"schedule": schedule} if schedule is not None else {}),
                **({"qga_metadata_profile": QGA_DIRECT_PROFILE} if qga_metadata else {}),
                **({"runtime_profile": GUEST_RUNTIME_PROFILE} if guest_runtime_paths else {}),
                **({"appliance_profile": GUEST_APPLIANCE_PROFILE} if guest_runtime_paths and _personal_extended_plan([op for op, _ in verdict["outcomes"]]) else {})}
        _guest_routes(plan)
        check()
        return plan

def _guest_read(fd, target, prefix, size):
    state, raw = _guest_saved(fd, prefix + "-read", size)
    if state != "SUCCESS":
        return ("UNKNOWN" if target["type"] == "qemu" and state in
                ("COMMAND_FAILED",) else state), None
    if target["type"] == "qemu" and any(prefix.endswith("-" + probe) for probe in QGA_DIRECT_PROBES):
        # qm guest cmd is a direct metadata reply, not an exec completion envelope.
        try:
            return "OBSERVED", raw.decode("utf-8", errors="strict")
        except UnicodeError:
            return "PARSE_FAILED", None
    if target["type"] == "qemu":
        state, output = qga_completion(raw, encoding="pve-text")
        page = next((p for p in DEB_PAGES if prefix.endswith("-" + p)), None)
        if page is not None and state == "COMMAND_FAILED" and _empty_deb_partition(raw, page):
            return "OBSERVED", ""
        if state != "SUCCESS":
            return state, None
        return "OBSERVED", output
    try:
        return "OBSERVED", raw.decode("utf-8", errors="strict")
    except UnicodeError:
        return "PARSE_FAILED", None

def _guest_observation(fd, plan, target, prefix, size):
    state, value = _guest_read(fd, target, prefix, size)
    if state in ("NOT_ATTEMPTED", "ACCESS_UNAVAILABLE", "TOOL_MISSING", "DEADLINE_NOT_STARTED"):
        return state, None
    before = _guest_guard(fd, plan, target, prefix, "pre", size)
    after = _guest_guard(fd, plan, target, prefix, "post", size)
    if not _guest_same(before, after):
        return "TARGET_CHANGED" if before is not None and after is not None else "UNKNOWN", None
    return state, value

# C06-only source additions; frozen local_audit.py and legacy command digests stay intact.
C06_FREEBSD_VECTORS = MappingProxyType({
    "interfaces": ("/sbin/ifconfig", "-l"),
    "mountinfo": ("/sbin/mount", "-p"),
    "freebsd-route": ("/usr/bin/netstat", "-rn"),
    "freebsd-df": ("/bin/df", "-n", "-l", "-k", "-i"),
    "freebsd-pf": ("/sbin/pfctl", "-s", "info"),
    "freebsd-userland": ("/bin/freebsd-version", "-u"),
})
C06_INIT_VECTOR = ("/usr/bin/cat", "/proc/1/comm")
C06_PBS_VECTORS = MappingProxyType({
    "pbs-acl": ("/usr/sbin/proxmox-backup-manager", "acl", "list", "--output-format", "json"),
    "pbs-versions": ("/usr/sbin/proxmox-backup-manager", "versions"),
})
from .mvp02_execution import P3_DOCKER, P3_DOCKER_VECTOR
C06_APP_VECTORS = MappingProxyType({**C06_PBS_VECTORS, P3_DOCKER: P3_DOCKER_VECTOR})


def _guest_probes(plan, target):
    base = _legacy_guest_probes(plan, target)
    if plan.get("collector_profile") != C06_PLAN:
        return base
    pos = base.index("os") + 1
    extra = ("freebsd-route", "freebsd-df", "freebsd-pf", "freebsd-userland") if target["type"] == "qemu" else ()
    if target["type"] == "lxc" and plan.get("appliance_profile") == GUEST_APPLIANCE_PROFILE:
        extra = (*C06_APP_VECTORS,)
    return (*base[:pos], "init-kind", *base[pos:], *extra)


def _registered_local_guest_argv(argv, *, c06=False):
    if _legacy_registered_guest_argv(argv):
        return True
    if not c06 or type(argv) is not tuple:
        return False
    from .admin_readonly_runtime import COMMAND_SECONDS
    if (len(argv) >= 6 and argv[:2] == ("/usr/sbin/pct", "exec") and
            re.fullmatch(r"[1-9][0-9]{2,8}", argv[2]) and argv[3] == "--" and argv[4:] in (C06_INIT_VECTOR, *C06_APP_VECTORS.values())):
        return True
    return (len(argv) > 9 and argv[:3] == ("/usr/sbin/qm", "guest", "exec") and
            re.fullmatch(r"[1-9][0-9]{2,8}", argv[3]) is not None and
            argv[4:9] == ("--synchronous", "1", "--timeout", str(COMMAND_SECONDS), "--") and
            argv[9:] in (*C06_FREEBSD_VECTORS.values(), C06_INIT_VECTOR))


def _guest_platform(fd, plan, target, prefix, size):
    from .admin_readonly_runtime import _platform
    kernel = _guest_observation(fd, plan, target, prefix + "kernel", size)[1]
    os_text = _guest_observation(fd, plan, target, prefix + "os", size)[1]
    return _c06_platform(plan, os_text, kernel)


def _c06_platform(plan, os_text, kernel):
    from .admin_readonly_runtime import _platform
    if plan.get("collector_profile") == C06_PLAN and type(kernel) is str:
        parts = kernel.strip().split()
        if (len(parts) == 3 and parts[0] == "FreeBSD" and all(
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~:-]{0,127}", v) for v in parts[1:])):
            # uname does not identify an appliance or userland version.
            return {"status":"partial", "distribution_id":"freebsd", "distribution_version":None,
                    "kernel_release":parts[1], "architecture":parts[2]}
    return _platform(os_text, kernel)


def _guest_metadata_packages(fd, plan, target, prefix, size, partition, manager="deb"):
    probes = DEB_PAGES if partition else ("packages",)
    values = {}
    for probe in probes:
        state, value = _guest_observation(fd, plan, target, prefix + probe, size)
        values[probe] = (value, "observed" if state == "OBSERVED" else "unavailable")
    if partition:
        return _merge_deb_partitions(values)[0]
    return _qualify_local_packages(_project_local_packages(manager, *values["packages"]))


# Keep Debian's existing dependency contract; only observed package evidence
# qualifies the same fixed vectors on RPM/APK. Missing packages are not absence.
def _c06_metadata_eligibility(plan, packages, probe, manager):
    if manager == "deb":
        return _guest_metadata_eligibility(packages, probe)
    if plan.get("collector_profile") != C06_PLAN or manager not in ("rpm", "apk") or probe == GUEST_RUNTIME_PROBE:
        return "PLATFORM_NOT_REVIEWED"
    if type(packages) is not dict or packages.get("manager") != manager or packages.get("status") != "observed":
        return "PACKAGE_INVENTORY_UNVERIFIED"
    required = {"process-names": ("procps-ng",) if manager == "rpm" else ("procps-ng", "procps"),
                "interfaces": ("iproute", "iproute2"), "listeners": ("iproute", "iproute2"),
                "mountinfo": ("coreutils",)}[probe]
    return "ELIGIBLE" if any(row["name"] in required for row in packages["packages"]) else "REQUIRED_PACKAGE_NOT_OBSERVED"

def _guest_application_state(fd, plan, target, prefix, probe, size):
    """Only the reviewed Debian LXC package gate proves app applicability."""
    from .admin_readonly_runtime import LINUX_DISTRIBUTION_MANAGERS
    if (plan.get("appliance_profile") != GUEST_APPLIANCE_PROFILE or target["type"] != "lxc" or
            LINUX_DISTRIBUTION_MANAGERS.get(_guest_platform(fd, plan, target, prefix, size)["distribution_id"]) != "deb"):
        return "UNKNOWN"
    packages = _guest_metadata_packages(fd, plan, target, prefix, size, False)
    return application_route_state(packages, "pbs-datastores" if probe in C06_PBS_VECTORS else "app-docker-unit" if probe == P3_DOCKER else probe, capture_state="OBSERVED")


def _guest_operation(fd, plan, target, prefix, probe, size):
    from .admin_readonly_runtime import Operation, LINUX_DISTRIBUTION_MANAGERS, project_qga_capabilities
    if target["type"] == "qemu" and plan.get("qga_metadata_profile") == QGA_DIRECT_PROFILE:
        caps = project_qga_capabilities(_guest_json(fd, prefix + "capabilities", size))
        if probe in QGA_DIRECT_PROBES:
            command = probe[4:]
            return command if "guest-" + command in caps else None
        if not {"guest-exec", "guest-exec-status"} <= caps:
            return None
    if probe == "kernel":
        return Operation.KERNEL
    if probe == "os":
        kernel = _guest_observation(fd, plan, target, prefix + "kernel", size)[1]
        return Operation.OS if type(kernel) is str and kernel.startswith("Linux ") else None
    platform = _guest_platform(fd, plan, target, prefix, size)
    manager = LINUX_DISTRIBUTION_MANAGERS.get(platform["distribution_id"])
    if plan.get("collector_profile") == C06_PLAN:
        if probe == "init-kind":
            kernel = _guest_observation(fd, plan, target, prefix + "kernel", size)[1]
            return probe if type(kernel) is str and kernel.startswith("Linux ") else None
        if probe in C06_FREEBSD_VECTORS and target["type"] == "qemu" and platform["distribution_id"] == "freebsd":
            return probe
        if probe.startswith("freebsd-"):
            return None
        if probe in GUEST_PROBES[3:]:
            init = _guest_observation(fd, plan, target, prefix + "init-kind", size)[1]
            if init in ("openrc-init\n", "busybox\n", "runit\n", "s6-svscan\n"):
                return None
    partition = plan.get("partition_profile") == PARTITION_PROFILE and target["type"] == "qemu" and manager == "deb"
    if probe in DEB_PAGES:
        return Operation.DEB if partition else None
    if probe == "packages":
        if (plan.get("collector_profile") == C06_PLAN and target["type"] == "qemu" and
                platform["distribution_id"] == "freebsd"):
            from .admin_readonly_runtime import ApplianceOperation
            return ApplianceOperation.FREEBSD_PACKAGES
        return Operation("linux-" + manager) if manager and not partition else None
    if probe in GUEST_APPLIANCE_REGISTRY or (plan.get("collector_profile") == C06_PLAN and probe in C06_APP_VECTORS):
        if plan.get("appliance_profile") != GUEST_APPLIANCE_PROFILE or target["type"] != "lxc" or manager != "deb":
            return None
        if _guest_application_state(fd, plan, target, prefix, probe, size) != "ELIGIBLE":
            return None
        if probe == P3_DOCKER:
            from .local_audit import _personal_unit_observation
            state, data = _guest_observation(fd, plan, target, prefix + "app-docker-unit", size)
            unit = _personal_unit_observation(data, "docker.service", None)
            if (state != "OBSERVED" or unit["load_state"] != "loaded" or unit["active_state"] != "active" or not unit["main_pid"]):
                return None
        return probe
    if (plan.get("collector_profile") == C06_PLAN and target["type"] == "qemu" and
            platform["distribution_id"] == "freebsd" and probe in ("process-names", "listeners")):
        from .admin_readonly_runtime import ApplianceOperation
        return {"process-names": ApplianceOperation.FREEBSD_PROCESSES,
                "listeners": ApplianceOperation.FREEBSD_LISTENERS}[probe]
    if probe in (*GUEST_METADATA_PROBES, GUEST_RUNTIME_PROBE):
        if probe == GUEST_RUNTIME_PROBE and plan.get("runtime_profile") != GUEST_RUNTIME_PROFILE:
            return None
        if (manager != "deb" and not (plan.get("collector_profile") == C06_PLAN and manager in ("rpm", "apk") and probe != GUEST_RUNTIME_PROBE)) or plan.get("metadata_profile") != GUEST_METADATA_PROFILE:
            return None
        packages = _guest_metadata_packages(fd, plan, target, prefix, size, partition, manager)
        if _c06_metadata_eligibility(plan, packages, probe, manager) != "ELIGIBLE":
            return None
        return GUEST_RUNTIME_PROBE if probe == GUEST_RUNTIME_PROBE else Operation("linux-" + probe)
    if (plan.get("collector_profile") == C06_PLAN and target["type"] == "qemu" and
            platform["distribution_id"] == "haos" and probe == "service-units"):
        return Operation.SERVICE_UNITS
    if manager in ("deb", "rpm"):
        return Operation("linux-" + probe)
    return None

def _empty_deb_partition(raw, page):
    # Exit 1 can also mean an incomplete query. Only an explicit empty result
    # and exact C-locale no-match diagnostic for this single selector qualify.
    if qga_completion(raw, encoding="pve-text")[0] != "COMMAND_FAILED":
        return False
    doc = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    return (doc["exitcode"] == 1 and doc.get("out-data") == "" and
            doc.get("err-data") == "dpkg-query: no packages found matching " + _deb_pattern(page) + "\n")

class C06RouteIndex:
    """Session-local index of an independently validated immutable discovery.

    Pin the initial start/result and stdout segment stamps before and after
    full content verification. Check them, including publication guards,
    at each use. This avoids quadratic JSON re-parsing, not live target
    guard reads or final independent byte replay.
    """
    def __init__(self, fd, plan, size):
        from . import local_audit as raw
        if plan.get("collector_profile") != C06_PLAN:
            raise LocalAuditError("C06 route index profile mismatch")
        self.fd, self.plan, self.size = fd, plan, size
        self.binding = {k: v for k,v in plan.items() if k != "inventory"}
        self.inventory_ref, self.inventory_count = plan["inventory"], len(plan["inventory"])
        names = []
        self.metadata = tuple(op + suffix for op in GUEST_DISCOVERY
                              for suffix in (".start.json", ".result.json"))
        initial = {name: _meta(fd, name) for name in self.metadata}
        for op in GUEST_DISCOVERY:
            info = initial[op + ".result.json"]["streams"]["stdout"]
            names.extend(raw._part_name(op + ".stdout", i) for i in range(len(info["parts"])))
        if initial["guest-resources.result.json"]["streams"]["stdout"]["sha256"] != plan["origin_inventory_sha256"]:
            raise LocalAuditError("C06 indexed inventory origin mismatch")
        self.names = (*self.metadata, *names)
        self.stamps = self._stamps()
        self.routes = _guest_routes(plan)
        self.selected = [row for row in self.routes if row["reason"] == "candidate-only"]
        self.external = ([row for row in self.routes if row["reason"] != "candidate-only"]
                         if plan.get("metadata_profile") == GUEST_METADATA_PROFILE else [])
        self.by_key = {row["type"] + ":" + row["vmid"]: row for row in self.routes}
        self.selected_indices = {row["vmid"]: i for i, row in enumerate(self.selected)}
        self.external_indices = {row["vmid"]: i for i, row in enumerate(self.external)}
        if (not _guest_fresh(fd, plan, size)
                or any(_meta(fd, name) != doc for name,doc in initial.items())
                or not self.fresh(fd, plan, size)):
            raise LocalAuditError("C06 initial inventory changed")

    def _stamps(self):
        from . import local_audit as raw
        return tuple(raw._file_stamp(os.stat(name, dir_fd=self.fd, follow_symlinks=False))
                     for name in self.names)

    def fresh(self, fd, plan, size):
        from . import local_audit as raw
        if (fd != self.fd or plan is not self.plan or size != self.size
                or plan.get("inventory") is not self.inventory_ref
                or len(self.inventory_ref) != self.inventory_count
                or {k: v for k,v in plan.items() if k != "inventory"} != self.binding):
            raise LocalAuditError("C06 route index binding mismatch")
        if (any(raw._metadata_pending(fd, name) for name in self.metadata)
                or self._stamps() != self.stamps):
            raise LocalAuditError("C06 indexed discovery changed")
        return True


def _guest_expected_argv(fd, plan, op, size, *, route_index=None):
    from .admin_readonly_runtime import (_NODES, _RESOURCES, _target_path, _registered_admin_argv,
        fixed_lxc_argv, fixed_qga_argv, project_qga_capabilities)
    if op in GUEST_DISCOVERY:
        return (_NODES, _RESOURCES)[GUEST_DISCOVERY.index(op)]
    if route_index is not None and type(route_index) is not C06RouteIndex:
        raise LocalAuditError("Invalid C06 route index")
    fresh = (_guest_fresh(fd, plan, size) if route_index is None else route_index.fresh(fd, plan, size))
    if not fresh or _dynamic_route_reason(fd, plan, op) not in (None, "READMITTED"):
        return None
    pattern = C06_SLOT_PATTERN if plan.get("collector_profile") == C06_PLAN else r"\d{3}"
    external = re.fullmatch(r"e(" + pattern + r")-config", op)
    if external:
        targets = _guest_external_targets(plan) if route_index is None else route_index.external
        if int(external[1]) >= len(targets):
            raise LocalAuditError("Unregistered external config slot")
        return _target_path(plan["node"], targets[int(external[1])], "config")
    match = re.fullmatch(r"g(" + pattern + r")-(.+)", op)
    selected = _guest_selected(plan) if route_index is None else route_index.selected
    if match is None or int(match[1]) >= len(selected):
        raise LocalAuditError("Unregistered guest slot")
    target = selected[int(match[1])]
    prefix = "g" + match[1] + "-"
    if match[2] == "capabilities":
        if target["type"] != "qemu" or _guest_guard(fd, plan, target, prefix + _guest_probes(plan, target)[0], "pre", size) is None:
            return None
        return ("/usr/sbin/qm", "guest", "cmd", target["vmid"], "info")
    probes = _guest_probes(plan, target)
    probe, phase = next(((probe, phase) for probe in probes for phase in GUEST_PHASES
                        if match[2] == probe + "-" + phase), (None, None))
    if probe is None:
        raise LocalAuditError("Unregistered guest probe")
    current = prefix + probe
    # Only read post guards if the guest read was actually attempted. This
    # preserves evidence of ordinary nonzero/truncated completion as well.
    if phase.startswith("post-"):
        try:
            read_doc = _meta(fd, current + "-read.result.json")
        except FileNotFoundError:
            return None
        if read_doc.get("argv_sha256") is None:
            return None
        return _target_path(plan["node"], target, "config" if phase.endswith("config") else "status/current")
    # Compare each prior attempted read's pre/post identity and uptime, then
    # compare the new pre guard to the most recent successful post guard.
    previous = None
    for prior in probes[:probes.index(probe)]:
        p = prefix + prior
        try:
            read_doc = _meta(fd, p + "-read.result.json")
        except FileNotFoundError:
            return None
        if read_doc.get("argv_sha256") is None:
            # A positively recorded pre-release unavailability of a new
            # independent optional source cannot erase other sources. A
            # released/uncertain read still needs every original guard.
            if (plan.get("collector_profile") == C06_PLAN and
                    (prior in (*C06_FREEBSD_VECTORS, "init-kind") or probe in (*GUEST_APPLIANCE_REGISTRY, *C06_APP_VECTORS))
                    and read_doc.get("state") in ("ACCESS_UNAVAILABLE", "TOOL_MISSING")
                    and read_doc.get("execution_uncertain") is False and not read_doc.get("streams")):
                continue
            if _guest_operation(fd, plan, target, prefix, prior, size) is not None:
                return None
            continue
        before = _guest_guard(fd, plan, target, p, "pre", size)
        after = _guest_guard(fd, plan, target, p, "post", size)
        if not _guest_same(before, after) or (previous is not None and not _guest_same(previous, before)):
            return None
        if target["type"] == "qemu" and _guest_read(fd, target, p, size)[0] not in (
                "OBSERVED", "COMMAND_FAILED", "GUEST_OUTPUT_TRUNCATED", "TOOL_MISSING", "ACCESS_UNAVAILABLE"):
            return None
        previous = after
    # The first direct metadata pre-guard must precede capability discovery.
    if (target["type"] == "qemu" and probe == QGA_DIRECT_PROBES[0] and phase.startswith("pre-")):
        return _target_path(plan["node"], target, "config" if phase.endswith("config") else "status/current")
    operation = _guest_operation(fd, plan, target, prefix, probe, size)
    if operation is None:
        return None
    if phase.startswith("pre-"):
        return _target_path(plan["node"], target, "config" if phase.endswith("config") else "status/current")
    before = _guest_guard(fd, plan, target, current, "pre", size)
    if before is None or (previous is not None and not _guest_same(previous, before)):
        return None
    try:
        if isinstance(operation, str) and operation in (*GUEST_APPLIANCE_REGISTRY, *C06_APP_VECTORS):
            if target["type"] != "lxc":
                return None
            argv = ("/usr/sbin/pct","exec",target["vmid"],"--",*(GUEST_APPLIANCE_REGISTRY.get(operation) or C06_APP_VECTORS[operation]))
        elif operation == GUEST_RUNTIME_PROBE:
            # Local-only fixed vector; do not widen signed legacy _FIXED.
            from .admin_readonly_runtime import COMMAND_SECONDS
            if target["type"] == "lxc":
                argv = ("/usr/sbin/pct", "exec", target["vmid"], "--", *GUEST_RUNTIME_ARGV)
            else:
                argv = ("/usr/sbin/qm", "guest", "exec", target["vmid"], "--synchronous", "1",
                        "--timeout", str(COMMAND_SECONDS), "--", *GUEST_RUNTIME_ARGV)
        elif plan.get("collector_profile") == C06_PLAN and operation in (*C06_FREEBSD_VECTORS, "init-kind"):
            from .admin_readonly_runtime import COMMAND_SECONDS
            vector = C06_INIT_VECTOR if operation == "init-kind" else C06_FREEBSD_VECTORS[operation]
            if target["type"] == "lxc" and operation == "init-kind":
                argv = ("/usr/sbin/pct", "exec", target["vmid"], "--", *vector)
            elif target["type"] == "qemu":
                caps = project_qga_capabilities(_guest_json(fd, prefix + "capabilities", size))
                if not {"guest-exec", "guest-exec-status"} <= caps:
                    return None
                argv = ("/usr/sbin/qm", "guest", "exec", target["vmid"], "--synchronous", "1",
                        "--timeout", str(COMMAND_SECONDS), "--", *vector)
            else:
                return None
        elif target["type"] == "lxc":
            argv = fixed_lxc_argv(target, operation)
        else:
            caps = project_qga_capabilities(_guest_json(fd, prefix + "capabilities", size))
            from .admin_readonly_runtime import ApplianceOperation, fixed_appliance_candidate
            if (plan.get("collector_profile") == C06_PLAN and operation is ApplianceOperation.FREEBSD_PACKAGES):
                argv = fixed_appliance_candidate(target, operation, reviewed_platform="freebsd", capabilities=caps)
            elif (plan.get("collector_profile") == C06_PLAN and operation in
                    (ApplianceOperation.FREEBSD_PROCESSES, ApplianceOperation.FREEBSD_LISTENERS)):
                from .admin_readonly_runtime import _APPLIANCE_FIXED, Operation
                # The platform was independently qualified above. Reuse only
                # these exact FreeBSD vectors, not the OPNsense identity.
                argv = (*fixed_qga_argv(target, Operation.KERNEL, caps)[:-2], *_APPLIANCE_FIXED[operation][1])
            else:
                argv = (("/usr/sbin/qm", "guest", "cmd", target["vmid"], operation)
                        if probe in QGA_DIRECT_PROBES else fixed_qga_argv(target, operation, caps))
            if probe in DEB_PAGES:
                argv = _partition_argv(argv, probe)
    except ValueError:
        return None
    if not _registered_local_guest_argv(argv, c06=plan.get("collector_profile") == C06_PLAN):
        raise LocalAuditError("Unregistered guest argv")
    return argv

def analyze_guest_local(path, *, verdict=None):
    """Reuse pure legacy parsers and pin the input across offline analysis."""
    with _raw_inputs(path, allow_active=True) as check:
        report = _analyze_guest_local(path, verdict=verdict)
        check()
        return report

def _analyze_guest_local(path, *, verdict=None):
    verdict = verify_local(path) if verdict is None else verdict
    fd = _private_dir(path)
    try:
        report = _project_guest_ledger(fd, verdict)
    finally:
        os.close(fd)
    if verify_local(path) != verdict:
        raise LocalAuditError("Guest run changed during analysis")
    return report


def _project_guest_ledger(fd, verdict, *, only=None, route_index=None, rows_only=False):
    from .admin_readonly_runtime import LINUX_DISTRIBUTION_MANAGERS
    from .technical_reports import _admin_linux_detail
    if verdict["schema"] != SCHEMA_GUEST:
        raise LocalAuditError("Guest raw schema required")
    plan, size = verdict["guest_plan"], verdict["segment_bytes"]
    if type(rows_only) is not bool or (rows_only and (only is None or plan.get("collector_profile") != C06_PLAN)):
        raise LocalAuditError("C06 single-row projection required")
    if route_index is not None and type(route_index) is not C06RouteIndex:
        raise LocalAuditError("Invalid C06 route index")
    selected = ({t["vmid"]: i for i, t in enumerate(_guest_selected(plan))}
                if route_index is None else route_index.selected_indices)
    admission = _fair_guest_admission(plan, _guest_routes(plan))[1] if "schedule" in plan else None
    external = ({t["vmid"]: i for i, t in enumerate(_guest_external_targets(plan))}
                if route_index is None else route_index.external_indices)
    expanded = plan.get("metadata_profile") == GUEST_METADATA_PROFILE
    rows = []
    capture_states = (verdict["outcomes"] if route_index is not None and type(verdict["outcomes"]) is dict
                      else dict(verdict["outcomes"]))
    fresh = (_guest_fresh(fd, plan, size) if route_index is None else route_index.fresh(fd, plan, size))
    routes = (_guest_routes(plan) if route_index is None else route_index.routes
              if only is None else [route_index.by_key[only]])
    for target in routes:
        if only is not None and only != target["type"] + ":" + target["vmid"]:
            continue
        row = {"vmid": target["vmid"], "type": target["type"], "inventory_state": target["state"],
               "state": "UNKNOWN", "observations": {}, "operations": {}, "capture_states": {},
               "bounded_stage_complete": False, "independent_incarnation_verified": False}
        rows.append(row)
        if admission is not None:
            row["budget_admission_reason"] = admission.get(target["vmid"],
                "GUEST_STOPPED" if target["state"] == "stopped" else "TARGET_NOT_ELIGIBLE")
        if expanded:
            row["pve_configuration"] = _guest_config_observation(fd, target,
                [f"e{external[target['vmid']]:03d}-config"] if fresh and target["vmid"] in external else [], size)
        if not fresh:
            continue
        if target["state"] == "stopped":
            row["bounded_stage_complete"] = not expanded or row["pve_configuration"]["state"] == "OBSERVED"
            row["state"] = "GUEST_STOPPED"
            continue
        if target["reason"] != "candidate-only":
            row["state"] = "ACCESS_UNAVAILABLE"
            continue
        if target["vmid"] not in selected:
            row["state"] = "DEFERRED_TARGET_LIMIT"
            continue
        prefix = f"g{selected[target['vmid']]:03d}-"
        reentry = _dynamic_route_reason(fd, plan, prefix + _guest_probes(plan, target)[0] + "-pre-config")
        if reentry is not None:
            row["budget_admission_reason"] = admission[target["vmid"]] = reentry
            if reentry != "READMITTED":
                row["state"] = "DEFERRED_TARGET_LIMIT"
                continue
        # C06 uses its separate ledger accounting, not I03's allocation
        # schema; avoid rescanning all other targets' captures for every row.
        if route_index is None:
            allocation = [v for op, v in verdict["allocations"].items() if op.startswith(prefix)]
            streams = [stream for op, evidence in verdict["sealed_evidence"].items() if op.startswith(prefix)
                       for stream in evidence.values()]
            row["budget"] = {"planned_operations": sum(op.startswith(prefix) for op in capture_states),
                             "started_operations": len(allocation),
                             "offered_bytes_sum": sum(v["allocated_bytes"] for v in allocation),
                             "offered_ns_sum": sum(v["allocated_ns"] for v in allocation),
                             "sealed_raw_bytes": sum(v["bytes"] for v in streams),
                             "discarded_bytes_observed": sum(v["discarded_bytes"] for v in streams)}
        obs = {}
        values = {}
        previous = None
        last_known = [None, None, None]
        changed = False
        for probe in _guest_probes(plan, target):
            p = prefix + probe
            state, value = _guest_observation(fd, plan, target, p, size)
            row["capture_states"][probe] = capture_states.get(p + "-read", "NOT_ATTEMPTED")
            before = _guest_guard(fd, plan, target, p, "pre", size)
            after = _guest_guard(fd, plan, target, p, "post", size)
            if previous is not None and before is not None and not _guest_same(previous, before):
                state, value = "TARGET_CHANGED", None
            if before is not None and after is not None:
                if not _guest_same(before, after):
                    state, value = "TARGET_CHANGED", None
                previous = after
            # A missing digest must not hide a reported PID/uptime
            # contradiction, nor may a missing status hide digest drift.
            # This is negative evidence only; the full guard still gates
            # execution and positive observation, unchanged.
            for phase, sample in (("pre", before), ("post", after)):
                parts = sample if sample is not None else _guest_guard_parts(fd, target, p, phase, size)
                for index, current in enumerate(parts):
                    if current is None:
                        continue
                    prior = last_known[index]
                    if prior is not None and (current < prior if index == 2 else current != prior):
                        state, value = "TARGET_CHANGED", None
                    last_known[index] = current
            changed |= state == "TARGET_CHANGED"
            if state not in GUEST_OBSERVATION_STATES:
                state = "UNKNOWN"
            row["operations"][probe] = state
            values[probe] = (value, {"OBSERVED": "observed", "TIMEOUT": "timeout",
                "OUTPUT_TRUNCATED": "truncated", "GUEST_OUTPUT_TRUNCATED": "truncated"}.get(state, "unavailable"))
        from .admin_readonly_runtime import _platform
        obs["platform"] = _c06_platform(plan, values["os"][0], values["kernel"][0])
        manager = LINUX_DISTRIBUTION_MANAGERS.get(obs["platform"]["distribution_id"])
        if obs["platform"]["distribution_id"] == "freebsd" and plan.get("collector_profile") == C06_PLAN:
            from .admin_readonly_projection import project_freebsd_packages
            value, state = values["packages"]
            detail = project_freebsd_packages(value if state == "observed" else None)
            obs["packages"] = {**detail, "manager":"freebsd"}
            if row["operations"]["packages"] == "OBSERVED" and detail["status"] != "observed":
                row["operations"]["packages"] = "PARTIAL"
        if manager:
            if manager == "deb" and plan.get("partition_profile") == PARTITION_PROFILE and target["type"] == "qemu":
                obs["packages"], row["package_partitions"] = _merge_deb_partitions(values)
                row["package_partitions"]["page_observation_states"] = {page: row["operations"][page] for page in DEB_PAGES}
                # Retain an identity contradiction when individual page
                # probe states are collapsed into the package observation.
                row["operations"]["packages"] = ("TARGET_CHANGED" if any(row["operations"][page] == "TARGET_CHANGED" for page in DEB_PAGES)
                                                 else "OBSERVED" if obs["packages"]["status"] == "observed" else "PARTIAL")
            else:
                obs["packages"] = _qualify_local_packages(_project_local_packages(manager, *values["packages"]))
            if manager in ("deb", "rpm"):
                obs["systemd"] = systemd_projection({
                    "service": (values["service-files"], values["service-units"]),
                    "timer": (values["timer-files"], values["timer-units"])})
                for probe, key in (("service-files", "unit_files_status"), ("service-units", "runtime_status"),
                                   ("timer-files", "timer_files_status"), ("timer-units", "timer_runtime_status")):
                    row["operations"][probe] = systemd_source_state(obs["systemd"], key, row["operations"][probe])
        if plan.get("collector_profile") == C06_PLAN and obs["platform"]["distribution_id"] == "haos":
            from .admin_readonly_projection import project_haos_runtime
            value, state = values["service-units"]
            obs["haos_runtime"] = project_haos_runtime(value if state == "observed" else None)
            if row["operations"]["service-units"] == "OBSERVED":
                row["operations"]["service-units"] = "PARTIAL" if obs["haos_runtime"]["status"] == "partial" else "PARSE_FAILED"
        if plan.get("collector_profile") == C06_PLAN:
            from . import mvp02_execution as execution
            init, init_state = values["init-kind"]
            if init_state == "observed":
                try:
                    kind = execution._p2_init_kind(init.encode("ascii"))
                    obs["init_metadata"] = {"reported_init":kind.strip(), "reported_systemd_comm":kind == "systemd\n"}
                    if kind in ("unknown\n", "init\n"):
                        row["operations"]["init-kind"] = "PARTIAL"
                except (ValueError, TypeError, UnicodeError):
                    row["operations"]["init-kind"] = "PARSE_FAILED"
            if init in ("openrc-init\n", "busybox\n", "runit\n", "s6-svscan\n"):
                for probe in GUEST_PROBES[3:]:
                    if row["capture_states"][probe] in ("ACCESS_UNAVAILABLE", "NOT_ATTEMPTED", "DEADLINE_NOT_STARTED"):
                        row["operations"][probe] = "UNSUPPORTED"
            if obs["platform"]["distribution_id"] == "freebsd":
                for probe in ("freebsd-route", "freebsd-df", "freebsd-pf", "freebsd-userland"):
                    value, state = values.get(probe, (None,"unavailable"))
                    if state != "observed":
                        continue
                    try:
                        obs.setdefault("freebsd_metadata", {})[probe] = execution._p2_freebsd_metadata(
                            probe, value.encode("ascii"), projected=verdict.get("projected_fixture") is True)
                    except (ValueError, TypeError, UnicodeError, RecursionError):
                        row["operations"][probe] = "PARSE_FAILED"
        for page in DEB_PAGES:
            row["operations"].pop(page, None)
        if manager == "apk":
            for probe in GUEST_PROBES[3:]:
                # The reviewed APK profile has no systemd probe. Keep the
                # raw capture state separately: absent support is not
                # proof that systemd is absent on an APK system.
                if (row["operations"][probe] in ("ACCESS_UNAVAILABLE", "NOT_ATTEMPTED", "UNKNOWN", "DEADLINE_NOT_STARTED") and
                        row["capture_states"][probe] in ("ACCESS_UNAVAILABLE", "NOT_ATTEMPTED", "DEADLINE_NOT_STARTED")):
                    row["operations"][probe] = "UNSUPPORTED" if plan.get("collector_profile") == C06_PLAN else "NOT_APPLICABLE"
        if plan.get("metadata_profile") == GUEST_METADATA_PROFILE:
            metadata, reasons = {}, {}
            for probe in GUEST_METADATA_PROBES:
                if (plan.get("collector_profile") == C06_PLAN and obs["platform"]["distribution_id"] == "freebsd"
                        and probe in ("process-names", "listeners", "interfaces", "mountinfo")):
                    from . import mvp02_execution as execution
                    value, state = values[probe]
                    reasons[probe] = "FREEBSD_FIXED_ROUTE"
                    try:
                        detail = execution._p2_freebsd_metadata("freebsd-"+probe, value.encode("ascii"),
                            projected=verdict.get("projected_fixture") is True) if state == "observed" else None
                    except (ValueError, TypeError, UnicodeError, RecursionError):
                        detail = None
                    if detail is not None:
                        obs.setdefault("freebsd_metadata", {})[probe] = detail
                    elif row["operations"][probe] == "OBSERVED":
                        row["operations"][probe] = "PARSE_FAILED"
                    continue
                eligibility = _c06_metadata_eligibility(plan, obs.get("packages"), probe, manager)
                reasons[probe] = eligibility
                # Never normalize unqualified or failed reads, even if a
                # synthetic/old capture returned bytes for an ineligible route.
                value, state = values[probe]
                if (verdict.get("projected_fixture") is True and probe != "interfaces" and
                        eligibility == "ELIGIBLE" and state == "observed"):
                    from . import mvp02_execution as execution
                    metadata["linux-" + probe] = execution._normalized_count("count-linux-"+probe, value.encode("ascii"))
                else:
                    metadata["linux-" + probe] = _local_linux_metadata(
                        "linux-" + probe, value if eligibility == "ELIGIBLE" and state == "observed" else None)
                if row["operations"][probe] == "OBSERVED" and metadata["linux-" + probe]["status"] != "observed":
                    row["operations"][probe] = "PARSE_FAILED"
                elif eligibility == "PLATFORM_NOT_REVIEWED" and row["operations"][probe] in (
                        "ACCESS_UNAVAILABLE", "NOT_ATTEMPTED", "DEADLINE_NOT_STARTED"):
                    row["operations"][probe] = "UNSUPPORTED"
            row["metadata_eligibility"] = reasons
            obs["linux_metadata"] = metadata
        if plan.get("runtime_profile") == GUEST_RUNTIME_PROFILE:
            probe = GUEST_RUNTIME_PROBE
            eligibility = (_guest_metadata_eligibility(obs.get("packages"), probe)
                           if manager == "deb" else "PLATFORM_NOT_REVIEWED")
            row["metadata_eligibility"][probe] = eligibility
            value, state = values[probe]
            if verdict.get("projected_fixture") is True and eligibility == "ELIGIBLE" and state == "observed":
                from . import mvp02_execution as execution
                projection = execution._guest_executable_summary(value.encode("ascii"), projected=True)
            else:
                projection = _process_executable_observation(value if eligibility == "ELIGIBLE" and state == "observed" else None)
            if row["operations"][probe] == "OBSERVED":
                row["operations"][probe] = projection["state"]
            else:
                projection = {**projection, "state": row["operations"][probe]}
            obs["runtime_executables"] = projection
        direct = plan.get("qga_metadata_profile") == QGA_DIRECT_PROFILE and target["type"] == "qemu"
        if direct:
            obs["qga_metadata"] = {}
            for probe in QGA_DIRECT_PROBES:
                value, state = values[probe]
                if (verdict.get("projected_fixture") is True and probe in ("qga-network-get-interfaces","qga-get-fsinfo")
                        and state == "observed"):
                    from . import mvp02_execution as execution
                    projection = execution._normalized_count("count-"+probe, value.encode("ascii"))
                else:
                    projection = _qga_direct_projection(probe, value if state == "observed" else None)
                obs["qga_metadata"][probe] = projection
                if row["operations"][probe] == "OBSERVED" and projection["status"] != "observed":
                    row["operations"][probe] = {"partial": "PARTIAL", "unavailable": "UNKNOWN"}.get(
                        projection["status"], "PARSE_FAILED")
            # Capability absence is distinct from an attempted but failed read.
            from .admin_readonly_runtime import project_qga_capabilities
            caps = project_qga_capabilities(_guest_json(fd, prefix + "capabilities", size))
            for probe in (*QGA_DIRECT_PROBES, *GUEST_PROBES, *GUEST_METADATA_PROBES,
                          *((GUEST_RUNTIME_PROBE,) if plan.get("runtime_profile") == GUEST_RUNTIME_PROFILE else ())):
                unsupported = ("guest-" + probe[4:] not in caps if probe in QGA_DIRECT_PROBES else
                               not {"guest-exec", "guest-exec-status"} <= caps)
                if unsupported and row["operations"].get(probe) == "ACCESS_UNAVAILABLE" and caps:
                    row["operations"][probe] = "UNSUPPORTED"
            if "runtime_executables" in obs:
                obs["runtime_executables"]["state"] = row["operations"][GUEST_RUNTIME_PROBE]
        if expanded:
            config_probe = next((p for p in QGA_DIRECT_PROBES if direct and
                capture_states.get(prefix + p + "-read") == "SUCCESS"), "kernel")
            config = _guest_config_observation(fd, target,
                [prefix + config_probe + "-pre-config", prefix + config_probe + "-post-config"], size)
            if changed or config["state"] == "TARGET_CHANGED":
                config.update(state="TARGET_CHANGED", detail=None, declared_references=None)
                changed = True
                row["operations"]["kernel"] = "TARGET_CHANGED"
            if verdict.get("projected_fixture") is True and config["state"] == "OBSERVED":
                # The projected guard carries only identity/digest/lock.
                # It cannot prove that any omitted device or declaration is absent.
                config.update(state="UNKNOWN", detail=None, declared_references=None)
            row["pve_configuration"] = config
        if changed:
            # An incarnation contradiction takes precedence over detail
            # validation. Never let a private label hide target change.
            row["observations"] = {}
            row["state"] = "TARGET_CHANGED"
            row["evidence_operations"] = [op for op in verdict["sealed_evidence"] if op.startswith(prefix)]
            continue
        # The current Local Linux sections have independent sources and
        # validation contracts. A rejected private label in one section
        # must not erase other validated observations or their evidence.
        # Keep the legacy validator unchanged; never publish rejected data.
        section_probes = {"platform": GUEST_PROBES[:2],
                          "packages": GUEST_PROBES[2:3],
                          "systemd": GUEST_PROBES[3:], "linux_metadata": GUEST_METADATA_PROBES,
                          "qga_metadata": QGA_DIRECT_PROBES, "runtime_executables": (GUEST_RUNTIME_PROBE,),
                          "freebsd_metadata": ("process-names", "listeners", "interfaces", "mountinfo", "freebsd-route", "freebsd-df", "freebsd-pf", "freebsd-userland"),
                          "init_metadata": ("init-kind",), "haos_runtime": ("service-units",)}
        failures = {}
        for section, detail in obs.items():
            if section not in section_probes:
                raise LocalAuditError("Unregistered local guest detail section")
            if (section == "packages" and plan.get("collector_profile") == C06_PLAN and
                    detail.get("manager") == "freebsd"):
                # Already qualified by the separate fixed FreeBSD parser.
                row["observations"][section] = detail
                continue
            if section in ("qga_metadata", "runtime_executables", "systemd", "freebsd_metadata", "init_metadata", "haos_runtime"):
                # Each detail is a closed enum/count projection, not raw metadata.
                row["observations"][section] = detail
                continue
            try:
                row["observations"].update(_admin_linux_detail({section: detail}))
            except ValueError:
                failures[section] = "PROJECTION_REJECTED"
        if failures:
            row["normalization_failures"] = failures
        # Probe states still describe guarded capture, not normalization.
        # Only accepted sections can qualify a positive summary/count.
        accepted = row["observations"]
        if "systemd" in accepted:
            row["systemd_coverage"] = systemd_coverage(service_files=row["operations"]["service-files"],
                service_units=row["operations"]["service-units"], timer_files=row["operations"]["timer-files"],
                timer_units=row["operations"]["timer-units"])
        if "runtime_executables" in accepted:
            row["runtime_service_label_observation"] = _runtime_service_label_observation(
                accepted["runtime_executables"], accepted.get("systemd"))
        if plan.get("appliance_profile") == GUEST_APPLIANCE_PROFILE:
            exe, exe_state = values.get(GUEST_RUNTIME_PROBE,(None,"unavailable"))
            mount, mount_state = values.get("mountinfo",(None,"unavailable"))
            row["personal_runtime_paths"] = _personal_runtime_paths(
                exe if exe_state == "observed" and verdict.get("projected_fixture") is not True else None,
                mount if mount_state == "observed" and verdict.get("projected_fixture") is not True else None)
        if plan.get("appliance_profile") == GUEST_APPLIANCE_PROFILE and target["type"] == "lxc":
            applicability = {}
            for probe in GUEST_APPLIANCE_REGISTRY:
                state = (application_route_state(accepted.get("packages"), probe, capture_state=row["operations"]["packages"])
                         if manager == "deb" else "UNKNOWN")
                applicability[probe] = state
                # Only a resolver denial without argv or streams can be reclassified.
                # A launched failure or budget cutoff remains its actual disposition.
                if row["capture_states"][probe] == "ACCESS_UNAVAILABLE":
                    read_doc = _meta(fd, prefix + probe + "-read.result.json")
                    if read_doc.get("argv_sha256") is None and not read_doc.get("streams") and state in ("NOT_APPLICABLE", "UNKNOWN"):
                        row["operations"][probe] = state
            row["application_applicability"] = applicability
            appliance = _personal_guest_appliance(values, accepted.get("packages"), prefix, plan["origin_inventory_sha256"])
            row["personal_appliance"] = appliance
            pbs = appliance.get("pbs")
            for probe, field in (("pbs-datastores","datastores"),("pbs-tasks","history"),
                                 ("pbs-verify","verify"),("pbs-prune","prune"),("pbs-gc","gc"),("pbs-sync","sync")):
                if row["operations"][probe] == "OBSERVED":
                    detail = (pbs.get(field) if field in ("datastores","history") else pbs.get("jobs",{}).get(field)) if type(pbs) is dict else None
                    if type(detail) is not dict or detail.get("visible_count") is None:
                        row["operations"][probe] = "PARSE_FAILED"
            for probe, unit in (("app-docker-unit","docker.service"),("app-pbs-unit","proxmox-backup-proxy.service")):
                if row["operations"][probe] == "OBSERVED" and not any(r["unit"] == unit and r["state"] == "OBSERVED" for r in appliance["services"]):
                    row["operations"][probe] = "PARSE_FAILED"
        if any(row["operations"][probe] == "OBSERVED"
               for section in accepted for probe in section_probes[section]):
            row["state"] = "PARTIAL"  # bounded stage, not complete guest inventory
            required = GUEST_PROBES if manager in ("deb", "rpm") else GUEST_PROBES[:3]
            row["bounded_stage_complete"] = bool(not failures and manager and
                accepted.get("platform", {}).get("status") == "observed" and
                accepted.get("packages", {}).get("status") == "observed" and
                (manager == "apk" or accepted.get("systemd", {}).get("status") == "observed") and
                all(row["operations"][probe] == "OBSERVED" for probe in required) and
                (not expanded or (row["pve_configuration"]["state"] == "OBSERVED" and all(
                    row["operations"][probe] == "OBSERVED" for probe in GUEST_METADATA_PROBES))) and
                (not direct or all(row["operations"][probe] in ("OBSERVED", "UNSUPPORTED") for probe in QGA_DIRECT_PROBES)) and
                (plan.get("runtime_profile") != GUEST_RUNTIME_PROFILE or row["operations"][GUEST_RUNTIME_PROBE] == "OBSERVED"))
        else:
            row["state"] = "PARSE_FAILED" if failures else "UNKNOWN"
        row["evidence_operations"] = [op for op in verdict["sealed_evidence"] if op.startswith(prefix)]
    # C06 persists each row under its own source-bound session envelope.
    # Do not construct/hash an unused legacy report envelope for every row.
    if rows_only:
        if len(rows) != 1:
            raise LocalAuditError("C06 single-row projection mismatch")
        return rows
    return {"schema": GUEST_REPORT_SCHEMA, "projection_profile": PROFILE, "private_only": True, "integrity_verified": verdict["integrity_verified"],
            "full_inventory_verified": False, "fresh_inventory_matched": fresh, "guests": rows,
            "bounded_stage_complete": verdict["integrity_verified"] and fresh and all(row["bounded_stage_complete"] for row in rows),
            "origin_cross_run_verified": False,
            "origin_run": plan["origin_run"], "origin_inventory_sha256": plan["origin_inventory_sha256"],
            "source_observed_sha256": verdict["source_observed_sha256"], "analysis_source_sha256": _source_digest(),
            "stop_reason": verdict["stop_reason"], "scope": "bounded-guarded-guest-observations",
            **({"schedule_coverage": {"profile": plan["schedule"]["profile"], "discovered": len(rows),
                "eligible": len(admission), "admitted": sum(r in ("ADMITTED", "READMITTED") for r in admission.values()),
                "deferred_by_admission": sum(r not in ("ADMITTED", "READMITTED") for r in admission.values()),
                "admission_reasons": {reason: sum(r == reason for r in admission.values()) for reason in sorted(set(admission.values()))},
                "planned_operations": len(capture_states), "started_operations": len(verdict["allocations"]),
                "not_attempted_operations": sum(state == "NOT_ATTEMPTED" for state in capture_states.values()),
                "stop_reason": verdict["stop_reason"], "full_inventory_verified": False}}
                if admission is not None else {})}

def verify_local_guest_report(path, raw):
    """Offline exact deterministic recomputation against the sealed raw run."""
    with _raw_inputs(raw) as check:
        before = verify_local(raw)
        report = analyze_guest_local(raw, verdict=before)
        if not report["integrity_verified"] or before.get("session_cleanup") == "PENDING_ACTIVE_CONTEXT":
            raise LocalAuditError("Unsealed guest run cannot verify technical report")
        fd = _private_dir(path)
        try:
            snapshot = _file_snapshot(fd)
            files = set(snapshot)
            expected = set()
            for name, doc in _guest_report_documents(report):
                expected.add(name)
                if name not in files or _read_blob(fd, name, META_CAP, metadata=True) != _metadata_bytes(doc):
                    raise LocalAuditError("Technical report differs from raw-derived projection")
            if files != expected or Path(path).name.startswith("pending-"):
                raise LocalAuditError("Unexpected technical report layout")
            if verify_local(raw) != before:
                raise LocalAuditError("Raw changed during guest report verification")
            check()
            _finish_snapshot(path, fd, snapshot)
            return {"integrity_verified": True, "guest_count": len(report["guests"]),
                    "full_inventory_verified": False}
        finally:
            os.close(fd)

def verify_guest_origin(guest_run, host_run):
    """Cross-check the recorded origin against the actual separately sealed run."""
    # Internal two-stage execution may verify its own active runs, but
    # standalone origin checks still pin both full private read sets.
    with _raw_inputs(guest_run, host_run, allow_active=True) as check:
        verdict = verify_local(guest_run)
        if verdict["schema"] != SCHEMA_GUEST or not verdict["integrity_verified"]:
            raise LocalAuditError("Sealed guest run required")
        host = verify_local(host_run)
        if host["execution_mode"] != verdict["execution_mode"]:
            raise LocalAuditError("Guest/host execution mode mismatch")
        expected = _guest_source_plan(host_run, verdict["guest_plan"]["node"],
                                      fixture=verdict["execution_mode"] == "SYNTHETIC_FIXTURE",
                                      partition=verdict["guest_plan"].get("partition_profile") == PARTITION_PROFILE,
                                      metadata=verdict["guest_plan"].get("metadata_profile") == GUEST_METADATA_PROFILE,
                                      schedule=verdict["guest_plan"].get("schedule"),
                                      qga_metadata=verdict["guest_plan"].get("qga_metadata_profile") == QGA_DIRECT_PROFILE,
                                      guest_runtime_paths=verdict["guest_plan"].get("runtime_profile") == GUEST_RUNTIME_PROFILE)
        if expected != verdict["guest_plan"]:
            raise LocalAuditError("Guest origin binding mismatch")
        if verify_local(guest_run) != verdict or verify_local(host_run) != host:
            raise LocalAuditError("Linked run changed during origin check")
        check()
        return True

def _host_json(fd, verdict, op):
    if dict(verdict["outcomes"]).get(op) != "SUCCESS":
        return None
    info = verdict["sealed_evidence"][op]["stdout"]
    if info["bytes"] > PARSE_CAP:
        return None
    raw = _verified_stdout(fd, op, info, verdict)
    if len(raw) != info["bytes"] or hashlib.sha256(raw).hexdigest() != info["sha256"]:
        raise LocalAuditError("Host evidence changed before analysis")
    try:
        return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_local_task_pairs if op in ADAPTIVE_PAGE_IDS else _unique_pairs, parse_constant=_invalid_constant, parse_float=_finite_float)
    except (ValueError, UnicodeError, RecursionError):
        return None

def _host_technical(host, verdict, *, identity_only=False):
    from .metrics import disk_metrics
    from .topology import build_topology, topology_checks
    from .pve_status import guest_lock_checks
    from .privacy_projection import project_network_metadata
    fd = _private_dir(host)
    try:
        block = _host_json(fd, verdict, "block-devices")
        if identity_only:
            return _reported_disk_keys(block)
        resources = _host_json(fd, verdict, "pve-guests")
        interfaces = _host_json(fd, verdict, "interfaces")
        disks, graph = [], {"status": "unavailable", "nodes": [], "edges": [], "arrays": [], "missing": ["validated lsblk unavailable"], "evidence_ids": []}
        findings = []
        if _validated_block_tree(block):
            records = {"lsblk": {"id": "block-devices", "status": "ok", "truncated": False, "_stdout": json.dumps(block, allow_nan=False)}}
            try:
                disks = disk_metrics(records)
                graph = build_topology(records, disks)
                findings.extend(topology_checks(graph))
            except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
                disks = []
                graph = {"status": "unavailable", "nodes": [], "edges": [], "arrays": [], "missing": ["block projection rejected"], "evidence_ids": ["block-devices"]}
        if type(resources) is list and len(resources) <= 256 and all(type(row) is dict and row.get("type") in ("qemu", "lxc") and type(row.get("vmid")) in (str, int) for row in resources):
            findings.extend(guest_lock_checks([{"type": row["type"], "vmid": row["vmid"],
                "lock": row.get("lock"), "inventory_source": "pve-guests"} for row in resources]))
        network = project_network_metadata(json.dumps(interfaces), "ip-address") if interfaces is not None else None
        window = verdict.get("page_window")
        task_counts = []
        if window is not None:
            for op in _backup_page_ids([op for op, _ in verdict["outcomes"]]):
                page = _host_json(fd, verdict, op)
                keys = _local_task_keys(page, window) if page is not None and len(json.dumps(page, allow_nan=False)) <= 120_000 else None
                if keys is not None and len(set(keys)) != len(keys):
                    keys = None
                task_counts.append({"operation": op, "validated_records": len(keys) if keys is not None else None})
        return {"disk_metrics": disks, "storage_topology": graph, "findings": findings,
                "network_structural": json.loads(network) if network is not None else None,
                "backup_page_validation": task_counts,
                "health_complete": False, "guest_storage_attachment_verified": False,
                "scope": "observed-lsblk-lock-network-task-structure-only"}
    finally:
        os.close(fd)

def _sealed_lxc_mount_relations(host_fd, guest_fd, hv, gv, guest_report):
    plan, size = gv["guest_plan"], gv["segment_bytes"]
    stores = _host_json(host_fd, hv, "pve-storage-config")
    snapshots = None
    identity_ops = ("device-boot-before", "device-instance-before", "device-instance-after", "device-boot-after")
    if all(dict(hv["outcomes"]).get(op) == "SUCCESS" for op in identity_ops):
        boots = []
        for op in (identity_ops[0], identity_ops[3]):
            info = hv["sealed_evidence"][op]["stdout"]
            try:
                boots.append(_verified_stdout(host_fd, op, info, hv).decode("ascii").strip() if info["bytes"] <= 64 else None)
            except UnicodeError:
                boots.append(None)
        snapshots = (boots[0], _host_json(host_fd, hv, identity_ops[1]),
                     _host_json(host_fd, hv, identity_ops[2]), boots[1])
    host_text = None
    if dict(hv["outcomes"]).get("host-mountinfo") == "SUCCESS":
        info = hv["sealed_evidence"]["host-mountinfo"]["stdout"]
        if info["bytes"] <= PARSE_CAP:
            try:
                host_text = _verified_stdout(host_fd, "host-mountinfo", info, hv).decode("utf-8", errors="strict")
            except UnicodeError:
                pass
    selected = {t["vmid"]: (i, t) for i, t in enumerate(_guest_selected(plan))}
    result = {}
    for row in guest_report["guests"]:
        if row["type"] != "lxc":
            continue
        entry = {"state": "GUARDED_MOUNT_EVIDENCE_UNAVAILABLE", "rows": [], "effective_attachment_verified": False}
        result[row["vmid"]] = entry
        if (row["vmid"] not in selected or row.get("pve_configuration", {}).get("state") != "OBSERVED" or
                row.get("operations", {}).get("mountinfo") != "OBSERVED"):
            continue
        index, target = selected[row["vmid"]]
        prefix = f"g{index:03d}-mountinfo"
        state, text = _guest_observation(guest_fd, plan, target, prefix, size)
        before = _guest_json(guest_fd, prefix + "-pre-config", size)
        after = _guest_json(guest_fd, prefix + "-post-config", size)
        if state != "OBSERVED" or type(before) is not dict or before != after:
            continue
        entry = _lxc_mount_relations(before, host_text, text, stores=stores, vmid=target["vmid"], node=plan["node"], snapshots=snapshots)
        entry["evidence_operations"] = (["pve-storage-config"] if stores is not None else []) + (["host-mountinfo"] if host_text is not None else []) + (list(identity_ops) if snapshots is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
        result[row["vmid"]] = entry
    return result

def _sealed_lxc_network_relations(guest_fd, gv, guest_report, host_links, host_vlan=None):
    plan, size = gv["guest_plan"], gv["segment_bytes"]
    selected = {t["vmid"]: (i, t) for i, t in enumerate(_guest_selected(plan))}
    result = {}
    for row in guest_report["guests"]:
        if row["type"] != "lxc":
            continue
        result[row["vmid"]] = {"state": "GUARDED_LINK_EVIDENCE_UNAVAILABLE", "rows": [],
                               "effective_attachment_verified": False, "reachability_verified": False}
        if (row["vmid"] not in selected or row.get("pve_configuration", {}).get("state") != "OBSERVED" or
                row.get("operations", {}).get("interfaces") != "OBSERVED"):
            continue
        index, target = selected[row["vmid"]]
        prefix = f"g{index:03d}-interfaces"
        state, text = _guest_observation(guest_fd, plan, target, prefix, size)
        before = _guest_json(guest_fd, prefix + "-pre-config", size)
        after = _guest_json(guest_fd, prefix + "-post-config", size)
        if state != "OBSERVED" or type(before) is not dict or before != after:
            continue
        entry = _lxc_network_relations(before, host_links, text, row["vmid"])
        vlan = _declared_vlan_observation(before, host_links, host_vlan, row["vmid"], "lxc")
        if vlan["rows"] or "state" in vlan:
            vlan["evidence_operations"] = (["bridge-vlan-runtime"] if host_vlan is not None else []) + (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
            entry["declared_vlan_observation"] = vlan
        entry["evidence_operations"] = (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
        result[row["vmid"]] = entry
    return result

def _sealed_qemu_network_relations(guest_fd, gv, guest_report, host_links, host_vlan=None):
    plan, size = gv["guest_plan"], gv["segment_bytes"]
    selected = {t["vmid"]: (i, t) for i, t in enumerate(_guest_selected(plan))}
    result = {}
    for row in guest_report["guests"]:
        if row["type"] != "qemu":
            continue
        result[row["vmid"]] = {"state": "GUARDED_LINK_EVIDENCE_UNAVAILABLE", "rows": [],
                               "effective_attachment_verified": False, "reachability_verified": False}
        if (row["vmid"] not in selected or row.get("pve_configuration", {}).get("state") != "OBSERVED" or
                row.get("operations", {}).get("qga-network-get-interfaces") != "OBSERVED"):
            continue
        index, target = selected[row["vmid"]]
        prefix = f"g{index:03d}-qga-network-get-interfaces"
        state, text = _guest_observation(guest_fd, plan, target, prefix, size)
        before = _guest_json(guest_fd, prefix + "-pre-config", size)
        after = _guest_json(guest_fd, prefix + "-post-config", size)
        if state != "OBSERVED" or type(before) is not dict or before != after:
            continue
        entry = _qemu_network_relations(before, host_links, text, row["vmid"])
        vlan = _declared_vlan_observation(before, host_links, host_vlan, row["vmid"], "qemu")
        if vlan["rows"] or "state" in vlan:
            vlan["evidence_operations"] = (["bridge-vlan-runtime"] if host_vlan is not None else []) + (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
            entry["declared_vlan_observation"] = vlan
        entry["evidence_operations"] = (["ip-links"] if host_links is not None else []) + [prefix + "-" + phase for phase in GUEST_PHASES]
        result[row["vmid"]] = entry
    return result

def analyze_local_combined(host_run, guest_run):
    """Cross-link sealed stages while pinning both private input read sets."""
    with _raw_inputs(host_run, guest_run) as check:
        report = _analyze_local_combined(host_run, guest_run)
        check()
        return report

def _analyze_local_combined(host_run, guest_run):
    host_run, guest_run = Path(host_run), Path(guest_run)
    hv, gv = verify_local(host_run), verify_local(guest_run)
    if (not hv["integrity_verified"] or not gv["integrity_verified"] or
            any(v.get("session_cleanup") == "PENDING_ACTIVE_CONTEXT" for v in (hv, gv)) or
            not verify_guest_origin(guest_run, host_run)):
        raise LocalAuditError("Sealed linked host and guest runs required")
    host, guest = analyze_local(host_run), analyze_guest_local(guest_run, verdict=gv)
    detail = _host_technical(host_run, hv)
    if "host_control_detail" in host and gv["guest_plan"].get("metadata_profile") == GUEST_METADATA_PROFILE:
        fd = _private_dir(host_run)
        try:
            links = _host_json(fd, hv, "ip-links")
            detail["declared_attachment_correlation"] = _declared_attachment_correlation(host, guest, links)
            guest_fd = _private_dir(guest_run)
            try:
                mounts = _sealed_lxc_mount_relations(fd, guest_fd, hv, gv, guest)
                vlans = _host_json(fd, hv, "bridge-vlan-runtime")
                networks = _sealed_lxc_network_relations(guest_fd, gv, guest, links, vlans)
                qemu_networks = _sealed_qemu_network_relations(guest_fd, gv, guest, links, vlans)
            finally:
                os.close(guest_fd)
            for row in detail["declared_attachment_correlation"]["rows"]:
                if row["vmid"] in mounts:
                    row["lxc_mount_observation"] = mounts[row["vmid"]]
                if row["vmid"] in networks:
                    row["lxc_network_observation"] = networks[row["vmid"]]
                if row["vmid"] in qemu_networks:
                    row["qemu_network_observation"] = qemu_networks[row["vmid"]]
        finally:
            os.close(fd)
    if verify_local(host_run) != hv or verify_local(guest_run) != gv:
        raise LocalAuditError("Linked raw run changed during analysis")
    return {"schema": COMBINED_REPORT_SCHEMA, "projection_profile": PROFILE, "private_only": True, "integrity_verified": True,
            "origin_cross_run_verified": True, "full_inventory_verified": False,
            "host_run": host_run.name, "guest_run": guest_run.name, "host": host, "guest": guest,
            "host_technical": detail, "analysis_source_sha256": _source_digest()}

def write_local_combined_report(host_run, guest_run, output):
    _disjoint_output(output, host_run, guest_run)
    with _raw_inputs(host_run, guest_run) as check:
        report = analyze_local_combined(host_run, guest_run)
        return _write_local_documents(output, "report", _combined_documents(report), check_inputs=check)

def verify_local_combined_report(path, host_run, guest_run, *, personal_status=False, coverage_summary=False):
    with _raw_inputs(host_run, guest_run) as check:
        before = (verify_local(host_run), verify_local(guest_run))
        report = analyze_local_combined(host_run, guest_run)
        fd = _private_dir(path)
        try:
            expected = set()
            snapshot = _file_snapshot(fd)
            files = set(snapshot)
            for filename, doc in _combined_documents(report):
                expected.add(filename)
                if filename not in files or _read_blob(fd, filename, META_CAP, metadata=True) != _metadata_bytes(doc):
                    raise LocalAuditError("Combined report differs from sealed raw projection")
            if files != expected or Path(path).name.startswith("pending-"):
                raise LocalAuditError("Combined report layout changed")
            if (verify_local(host_run), verify_local(guest_run)) != before:
                raise LocalAuditError("Linked raw changed during combined report verification")
            check()
            _finish_snapshot(path, fd, snapshot)
            return {"integrity_verified": True, "origin_cross_run_verified": True, "full_inventory_verified": False,
                    **({"personal_outcome": _personal_audit_outcome(report["host"], report["guest"])} if personal_status else {}),
                    **({"personal_coverage": _personal_coverage_summary(report["host"], report["guest"])} if coverage_summary else {})}
        finally:
            os.close(fd)
