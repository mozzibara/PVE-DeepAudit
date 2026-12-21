"""CLI: scan, doctor, and separate non-root Codex analysis."""
from __future__ import annotations
from .direct_evidence import record_direct
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sys
from . import __version__
from .adapters import import_findings, import_lynis_report, import_trivy_report
from .ai import analyze
from .recovery_assurance import import_recovery_evidence
from .external_security_adapters import import_security_scan
from .osquery_adapter import import_osquery_packages
from .compliance_profiles import import_compliance_benchmark
from .backup_history_quality import backup_history_quality
from .auth_assurance import tfa_principal_coverage
from .checks import findings_for
from .collect import Collector
from .command import SafeRunner
from .evidence import EvidenceStore
from .reports import write_reports
from .verify import verify_run
from .realhost import evaluate_run
from .attest import seal_run, verify_seal
from .history import compare_files, _read as read_audit_report
from .heartbeat import schedule_status
from .metrics import disk_metrics
from .capacity import storage_metrics, storage_trends
from .pressure import pressure_metrics, vcpu_allocation
from .pve_status import cluster_status
from .pve_resilience import resilience_metrics, resilience_checks
from .docker_inventory import docker_inventory
from .mdraid_state import mdraid_metrics
from .topology import build_topology
from .system_counters import counter_snapshot, counter_coverage
from .pbs_readonly import collect_pbs_readonly
from .official_backup_inclusion import inclusion_findings
from .storage_plugin_assurance import plugin_scope_assurance
from .config_archive import inspect_host_archives
from .management_remote_tls import probe_management_tls
from .network_topology import build_network_topology, network_topology_checks
from .feature_gaps import load_feature_registry, select_features, format_feature_gaps
from .lxc_mount_assurance import lxc_mount_inventory
from .root_token_assurance import root_token_metrics
from .backup_expectations import load_backup_expectations, evaluate_backup_freshness
from .feature_priority import load_priorities, select_priorities, render_priorities
from .backup_proof_chain import build_backup_proof_chain
from .backup_log_assurance import guest_vzdump_log_assurance
from .storage_risk_assurance import evaluate_storage_correlations
from .volume_assurance import assess_volume_references
from .network_runtime_assurance import network_runtime_assurance
from .schedule_execution_assurance import schedule_execution_assurance
from .smart_model_assurance import smart_model_assurance
from .ai_audit_tools import plan_scan, export_safe_bundle, invoke_read_tool, TOOL_NAMES
from .autonomous_probes import get_probe_catalog, run_probe_batch
from .autonomous_runtime import ACTIONS as NATIVE_ACTIONS, run_autonomous_audit, load_operator_pbs_config, work_safe_completion, read_model_json_line
from .ssh_gateway import ssh_gateway_main
from .privileged_broker import serve_broker
from .release_management import (build_bundle, verify_bundle, stage_release,
                                 plan_switch, switch_release)

def scan(args: argparse.Namespace) -> int:
    import time
    scan_started=time.monotonic()
    intake = ([], {}, {})
    transport_outcomes = None
    tls = getattr(args, "guest_tls", False)
    if getattr(args, "native_pbs", False):
        from .autonomous_runtime import load_native_pbs_config
        if (not getattr(args, "native_run_id", None) or args.pbs_url or
                args.pbs_token_file or args.pbs_ca_file or
                getattr(args, "pbs_snapshot_target", ()) or
                getattr(args, "pbs_namespace_children", False) or
                getattr(args, "pbs_inventory", False) or
                getattr(args, "pbs_job_config", False)):
            raise ValueError("Native PBS requires fixed policy only")
        config = load_native_pbs_config()
        args.pbs_url, args.pbs_token_file, args.pbs_ca_file = (config[k] for k in ("url", "token_file", "ca_file"))
        args.pbs_inventory = args.pbs_job_config = True
        args.pbs_snapshot_target = config.get("snapshot_targets", ())
        args.pbs_namespace_children = config.get("namespace_children", False)
    native_run_id = getattr(args, "native_run_id", None)
    admin_approval=getattr(args,"native_admin_approval",None)
    if admin_approval is not None:
        from .release_management import native_audit_root
        import re as _re
        if (type(admin_approval) is not str or not _re.fullmatch(r"[0-9a-f]{64}",admin_approval) or
                not native_run_id or not getattr(args,"technical_report",False) or
                args.guest_probes or getattr(args,"guest_intake",None) is not None or
                Path(args.output)!=native_audit_root()):
            raise ValueError("Administrative collection requires exact full Native run")
    if (tls or native_run_id is not None) and not getattr(args, "technical_report", False):
        raise ValueError("Native transport/run identity requires technical report")
    if tls and getattr(args, "guest_intake", None) is not None:
        raise ValueError("Choose one trusted guest input mode")
    if getattr(args, "guest_intake", None) is not None:
        if not getattr(args, "technical_report", False):
            raise ValueError("Guest intake requires --technical-report")
        from .predeploy_integration import load_guest_intake
        intake = load_guest_intake(args.guest_intake)
    store = EvidenceStore(Path(args.output), native_run_id=native_run_id)
    runner = SafeRunner(store, guest_enabled=args.guest_probes, timeout=args.timeout)
    runner.wake_disks = args.wake_disks
    if args.backup_max_age_hours < 0 or args.backup_max_age_hours > 8760:
        raise ValueError("Backup max age must be from 0 to 8760 hours")
    import re
    host = getattr(args, "management_host", "")
    if host and (len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", host)):
        raise ValueError("Invalid management-host value")
    runner.expected_management_host = host
    collector = Collector(runner)
    collector.enable_volume_inventory = bool(getattr(args, "volume_inventory", False))
    from .storage_detail_preview import (
        volume_target, preview_target, MAX_TARGETS,
    )
    volume_targets = tuple(getattr(args, "volume_detail", ()))
    prune_targets = tuple(getattr(args, "prune_preview", ()))
    if (len(volume_targets) > MAX_TARGETS or len(set(volume_targets)) != len(volume_targets)
            or any(volume_target(target) is None for target in volume_targets)):
        raise ValueError("Expected up to eight unique safe STORAGE:volume selectors")
    if (len(prune_targets) > MAX_TARGETS or len(set(prune_targets)) != len(prune_targets)
            or any(preview_target(target) is None for target in prune_targets)):
        raise ValueError("Expected up to eight unique STORAGE:qemu|lxc:vmid prune targets")
    runner.enable_volume_detail = bool(volume_targets)
    runner.enable_prune_preview = bool(prune_targets)
    runner.allowed_volume_targets = frozenset(volume_targets)
    runner.allowed_prune_targets = frozenset(prune_targets)
    collector.requested_volume_targets = volume_targets
    collector.requested_prune_targets = prune_targets
    if not 0 <= args.vcpu_warn_ratio <= 64 or not 0 <= args.vcpu_critical_ratio <= 64:
        raise ValueError("vCPU ratio thresholds must be between 0 and 64 (0 disables)")
    if args.vcpu_warn_ratio and args.vcpu_critical_ratio and args.vcpu_warn_ratio > args.vcpu_critical_ratio:
        raise ValueError("vCPU critical threshold must be >= warning threshold")
    collector.vcpu_warn_ratio = args.vcpu_warn_ratio
    collector.vcpu_critical_ratio = args.vcpu_critical_ratio
    collector.backup_max_age_hours = args.backup_max_age_hours
    if args.snapshot_max_age_days < 0 or args.snapshot_max_age_days > 3650:
        raise ValueError("Snapshot max age must be 0 to 3650 days")
    collector.snapshot_max_age_days = args.snapshot_max_age_days
    if (not 0 <= args.snapshot_warn_count <= 1000 or
            not 0 <= args.snapshot_critical_count <= 1000):
        raise ValueError("Snapshot count thresholds must be 0..1000 (0 disables)")
    if (args.snapshot_warn_count and args.snapshot_critical_count and
            args.snapshot_warn_count > args.snapshot_critical_count):
        raise ValueError("Critical snapshot count must be >= warning count")
    collector.snapshot_warn_count = args.snapshot_warn_count
    collector.snapshot_critical_count = args.snapshot_critical_count
    summary = collector.scan()
    result = findings_for(collector)
    from .p1_api_assurance import evaluate_p1_sources
    p1_coverage, p1_findings = evaluate_p1_sources(collector)
    result["coverage"].update(p1_coverage)
    result["findings"].extend(p1_findings)
    from .p1_api_assurance import evaluate_backup_job_detail
    detail_coverage, detail_findings = evaluate_backup_job_detail(collector.backup_job_details)
    result["coverage"]["pve-backup-job-detail"] = detail_coverage
    result["findings"].extend(detail_findings)
    from .runtime_api_assurance import evaluate_guest_runtime, evaluate_storage_status
    runtime_coverage, runtime_findings = evaluate_guest_runtime(collector.guests)
    storage_coverage, storage_findings = evaluate_storage_status(collector.storage_probes)
    result["coverage"]["pve-guest-pending-runtime"] = runtime_coverage
    result["coverage"]["pve-storage-detail-status"] = storage_coverage
    result["findings"].extend(runtime_findings + storage_findings)
    from .storage_detail_preview import evaluate_storage_detail
    selected_coverage, selected_findings = evaluate_storage_detail(
        collector.volume_detail_probes, collector.prune_preview_probes)
    result["coverage"].update(selected_coverage)
    result["findings"].extend(selected_findings)
    included, included_findings = inclusion_findings(collector.collected)
    plugins, plugins_findings = plugin_scope_assurance(collector.collected, collector.guests)
    result["findings"].extend(included_findings + plugins_findings)
    result["coverage"]["official-backup-disk-inclusion"] = included
    result["coverage"]["official-storage-plugin-scope"] = plugins
    resilience = resilience_metrics(collector.collected)
    result["findings"].extend(resilience_checks(resilience))
    result["coverage"]["resilience"] = {
        "status": "partial" if resilience["successful"] else "unavailable",
        "successful": resilience["successful"], "attempted": resilience["attempted"],
        "evidence_ids": resilience["evidence_ids"],
        "scope": "optional HA/Ceph/replication and caller-filtered GETs",
    }
    network = build_network_topology(collector.collected, collector.guests)
    result["findings"].extend(network_topology_checks(network))
    kernel_vlan = network.get("runtime_vlan", {})
    result["coverage"]["network-vlan-runtime"] = {
        "status": "partial" if kernel_vlan.get("status") == "kernel-observed"
                  else "unavailable",
        "successful": int(kernel_vlan.get("status") == "kernel-observed"),
        "attempted": 1,
        "evidence_ids": kernel_vlan.get("evidence_ids", []),
        "scope": "kernel-interface-bridge-VLAN-config-only-no-packet-reachability",
    }
    result["coverage"]["network-topology"] = {
        "status": "partial" if network["status"] != "observed" else "complete",
        "successful": len(network["interfaces"]),
        "attempted": len(network["interfaces"]) + len(network["missing"]),
        "evidence_ids": network["evidence_ids"],
        "scope": "observed-node-network-and-minimized-guest-config",
        "note": "does not prove packets, VLAN connectivity, or external exposure"}
    adapters = []
    for spec in args.adapter:
        try:
            extra, meta = import_findings(spec, store)
            result["findings"].extend(extra)
            adapters.append(meta)
        except (ValueError, OSError, json.JSONDecodeError):
            adapter_error = record_direct(store, "adapter", "import-failed",
                                         ["import-json", spec.split("=", 1)[0]],
                                         "error", "", "External input rejected; private path and parse details withheld", None, 0.0, 1000)
            result["findings"].append({
                "severity": "unknown", "title": "External adapter import failed",
                "detail": "External input rejected; private path and parse details withheld", "evidence_ids": [adapter_error["id"]], "source": "adapter"
            })
            adapters.append({"source": spec.split("=", 1)[0],
                             "status": "failed", "error": "External input rejected; private path and parse details withheld"})
    for spec in args.lynis_report:
        try:
            extra, meta = import_lynis_report(spec, store)
            result["findings"].extend(extra)
            adapters.append(meta)
        except (ValueError, OSError, json.JSONDecodeError):
            failure = record_direct(store, "adapter", "lynis-import-failed",
                                   ["import-lynis-report", spec.split("=", 1)[0]],
                                   "error", "", "External input rejected; private path and parse details withheld", None, 0.0, 1000)
            result["findings"].append({
                "rule_id": "LYNIS_IMPORT_FAILURE",
                "severity": "unknown", "title": "Lynis report unavailable",
                "detail": "External input rejected; private path and parse details withheld", "evidence_ids": [failure["id"]],
                "source": "adapter:lynis"})
    for spec in args.trivy_report:
        try:
            extra, meta = import_trivy_report(spec, store)
            result["findings"].extend(extra)
            adapters.append(meta)
        except (ValueError, OSError, json.JSONDecodeError):
            failure = record_direct(store, "adapter", "trivy-import-failed",
                                   ["import-trivy", spec.split("=", 1)[0]],
                                   "error", "", "External input rejected; private path and parse details withheld", None, 0.0, 1000)
            result["findings"].append({
                "rule_id": "TRIVY_IMPORT_FAILURE",
                "severity": "unknown", "title": "Trivy report unavailable",
                "detail": "External input rejected; private path and parse details withheld", "evidence_ids": [failure["id"]],
                "source": "adapter:trivy"})
    for kind, attr in (("osv", "osv_report"), ("grype", "grype_report"),
                       ("scap", "scap_report")):
        for spec in getattr(args, attr, []):
            try:
                imported, metadata = import_security_scan(kind, spec, store)
                result["findings"].extend(imported)
                adapters.append(metadata)
            except (ValueError, OSError):
                # Input paths, arbitrary XML/JSON, exception repr and scanner
                # error messages are untrusted and never copied to reports.
                failure = record_direct(store, "external-security", "scanner-import-rejected",
                    ["import-security-report", kind], "error", "",
                    "Malformed/unavailable/bounded external scan report",
                    None, 0.0, 300)
                result["findings"].append({
                    "rule_id": "EXTERNAL_SCANNER_IMPORT_FAILED",
                    "severity": "unknown", "title": "External scanner report unavailable",
                    "detail": f"{kind} input invalid or unsupported; scan results unverified",
                    "evidence_ids": [failure["id"]],
                    "source": f"external:{kind}:unverified"})
    osquery_results = []
    for spec in args.osquery_report:
        try:
            extra, meta, packages = import_osquery_packages(spec, store)
            result["findings"].extend(extra)
            adapters.append(meta)
            osquery_results.append(packages)
        except (ValueError, OSError):
            failure = record_direct(store, "external-security", "osquery-import-rejected",
                ["import-osquery-package-rows"], "error", "",
                "Invalid osquery data-only input", None, 0.0, 256)
            result["findings"].append({
                "rule_id": "OSQUERY_IMPORT_UNAVAILABLE", "severity": "unknown",
                "title": "osquery package inventory unavailable",
                "detail": "Operator-supplied fixed-schema package results rejected; no query was executed",
                "evidence_ids": [failure["id"]],
                "source": "external:osquery:unverified"})
    result["coverage"]["osquery-packages"] = {
        "status": "not-collected" if not args.osquery_report else "partial",
        "successful": len(osquery_results), "attempted": len(args.osquery_report),
        "evidence_ids": [x["evidence_id"] for x in osquery_results],
        "scope": "operator-exported-JSON-not-live-agent-or-CVE-evaluation",
    }
    compliance_profiles = []
    for spec in args.compliance_benchmark:
        try:
            findings, meta, projected = import_compliance_benchmark(spec, store)
            result["findings"].extend(findings)
            adapters.append(meta)
            compliance_profiles.append(projected)
        except (ValueError, OSError):
            rec = record_direct(store, "external-compliance", "compliance-profile-rejected",
                 ["import-xccdf-policy"], "error", "",
                 "Unsupported, unavailable or untrusted XCCDF benchmark input",
                 None, 0.0, 250)
            result["findings"].append({
                "rule_id": "COMPLIANCE_PROFILE_IMPORT_UNKNOWN",
                "severity": "unknown", "title": "XCCDF policy import unavailable",
                "detail": "Benchmark shape not verified; no compliance conclusion",
                "evidence_ids": [rec["id"]],
                "source": "external:compliance-policy:unverified"})
    result["coverage"]["compliance-policy"] = {
        "status": "not-collected" if not args.compliance_benchmark else "partial",
        "successful": len(compliance_profiles),
        "attempted": len(args.compliance_benchmark),
        "evidence_ids": [x["evidence_id"] for x in compliance_profiles],
        "scope": "XCCDF policy metadata only; no platform mapping or CIS evaluation",
    }
    recovery_metrics = []
    recovery_imported = 0
    recovery_rejected = 0
    for spec in getattr(args, "recovery_evidence", []):
        try:
            extra, meta, projected = import_recovery_evidence(spec, store)
            result["findings"].extend(extra)
            adapters.append(meta)
            recovery_metrics.append(projected)
            recovery_imported += 1
        except (ValueError, OSError, json.JSONDecodeError):
            # Do not persist raw source content, input paths or exception repr.
            failure = record_direct(store, "adapter", "recovery-evidence-rejected",
                                   ["import-recovery-evidence"], "error", "",
                                   "Invalid or unavailable recovery evidence input",
                                   None, 0.0, 1000)
            result["findings"].append({
                "rule_id": "RECOVERY_EVIDENCE_IMPORT_FAILED", "severity": "unknown",
                "title": "Recovery metadata import failed",
                "detail": "Schema/path/size validation failed; no recovery status may be inferred",
                "evidence_ids": [failure["id"]],
                "source": "adapter:recovery-assurance"})
            recovery_rejected += 1
    pbs_live = {"status": "not-collected", "evidence_ids": [],
                "scope": "explicit opt-in only"}
    if args.pbs_url or args.pbs_token_file or args.pbs_ca_file or getattr(args, "pbs_snapshot_target", []) or getattr(args, "pbs_inventory", False) or getattr(args, "pbs_job_config", False) or getattr(args, "pbs_namespace_children", False):
        if not args.pbs_url or not args.pbs_token_file:
            raise ValueError("--pbs-url and --pbs-token-file are required together")
        try:
            pbs_live, pbs_findings = collect_pbs_readonly(
                args.pbs_url, Path(args.pbs_token_file), store,
                ca_file=Path(args.pbs_ca_file) if args.pbs_ca_file else None,
                timeout=args.timeout,
                snapshot_targets=tuple(getattr(args, "pbs_snapshot_target", [])),
                datastore_inventory=bool(getattr(args, "pbs_inventory", False)),
                job_config=bool(getattr(args, "pbs_job_config", False)),
                namespace_children=bool(getattr(args, "pbs_namespace_children", False)))
            result["findings"].extend(pbs_findings)
        except (OSError, ValueError):
            # Do not expose private certificate/token filenames or credentials.
            failure = record_direct(store, "pbs-readonly", "pbs-configuration-rejected",
                                   ["pbs-config-check"], "error", "",
                                   "PBS opt-in endpoint/token/CA configuration is invalid",
                                   None, 0.0, 512)
            pbs_live = {"status": "unavailable", "evidence_ids": [failure["id"]],
                        "scope": "no trustworthy PBS API data",
                        "trust": "not-established"}
            result["findings"].append({
                "rule_id": "PBS_READONLY_CONFIGURATION_UNKNOWN", "severity": "unknown",
                "title": "PBS read-only connection could not be established",
                "detail": "HTTPS origin, private token or CA trust could not be verified",
                "evidence_ids": [failure["id"]], "source": "native:pbs-authenticated-get"})
    from .coverage_assurance import build_pbs_coverage
    result["coverage"].update(build_pbs_coverage(
        pbs_live,
        requested=pbs_live.get("status") != "not-collected",
        inventory=bool(getattr(args, "pbs_inventory", False)),
        job_config=bool(getattr(args, "pbs_job_config", False)),
        namespace_children=bool(getattr(args, "pbs_namespace_children", False)),
        snapshot_targets=tuple(getattr(args, "pbs_snapshot_target", ())),
    ))
    host_archive = {"status": "not-collected", "evidence_ids": [],
                    "scope": "explicit opt-in private local files"}
    if args.host_config_archive or args.host_config_copy:
        try:
            host_archive, host_findings = inspect_host_archives(
                args.host_config_archive, args.host_config_copy, store)
            result["findings"].extend(host_findings)
        except (OSError, ValueError):
            rec = record_direct(store, "host-config-integrity", "archive-config-rejected",
                ["hash-host-config-archive"], "error", "",
                "Invalid host config archive input", None, 0.0, 300)
            host_archive = {"status": "unavailable", "evidence_ids": [rec["id"]],
                            "scope": "no trusted file integrity observation"}
            result["findings"].append({
                "rule_id": "HOST_CONFIG_ARCHIVE_INPUT_UNKNOWN", "severity": "unknown",
                "title": "Host configuration archive inputs invalid",
                "detail": "No integrity conclusions can be drawn",
                "evidence_ids": [rec["id"]], "source": "native:read-only-local-archive"})
    result["coverage"]["host-config-integrity"] = {
        "status": "not-collected" if host_archive["status"] == "not-collected" else "partial",
        "successful": len(host_archive.get("archives", [])),
        "attempted": len(host_archive["evidence_ids"]),
        "evidence_ids": host_archive["evidence_ids"],
        "scope": "file checksum only; no restore or independent media claim"
    }
    remote_management = {"status": "not-collected", "evidence_ids": [],
                         "scope": "operator opt-in CA-verified hostname TLS"}
    if args.management_probe_host or args.management_probe_ca_file:
        if args.management_probe_host:
            try:
                local_rec = collector.collected.get("pve-live-tls")
                local_fingerprint = None
                if local_rec and local_rec.get("status") == "ok":
                    body = json.loads(local_rec.get("_stdout", "{}"))
                    local_fingerprint = body.get("sha256") if isinstance(body, dict) else None
                remote_management, remote_findings = probe_management_tls(
                    args.management_probe_host, store,
                    ca_file=Path(args.management_probe_ca_file)
                        if args.management_probe_ca_file else None,
                    localhost_sha256=local_fingerprint)
                result["findings"].extend(remote_findings)
            except (ValueError, OSError, json.JSONDecodeError):
                rec = record_direct(store, "management-external-tls", "remote-tls-config-error",
                    ["tls-ca-verified", "configured-endpoint"], "error", "",
                    "Untrusted management TLS configuration", None, 0.0, 512)
                remote_management = {"status": "unknown", "evidence_ids": [rec["id"]],
                                     "scope": "CA/endpoint configuration invalid"}
        else:
            rec = record_direct(store, "management-external-tls", "remote-tls-target-missing",
                               ["tls-ca-verified"], "error", "",
                               "Missing opt-in management target", None, 0.0, 300)
            remote_management = {"status": "unknown", "evidence_ids": [rec["id"]],
                                 "scope": "target unspecified"}
    result["coverage"]["management-remote-tls"] = {
        "status": "not-collected" if remote_management["status"] == "not-collected"
                  else "partial",
        "successful": 1 if remote_management["status"] == "observed" else 0,
        "attempted": int(bool(remote_management["evidence_ids"])),
        "evidence_ids": remote_management["evidence_ids"],
        "scope": "host-vantage-CA-trust-not-internet-reachability",
    }
    result["coverage"]["recovery-assurance"] = {
        "status": ("not-collected" if not recovery_imported and not recovery_rejected
                   else "partial" if recovery_rejected else "partial"),
        "successful": recovery_imported,
        "attempted": recovery_imported + recovery_rejected,
        "scope": "externally-supplied-unverified-only",
        "note": "Never claims a restore was executed or PBS APIs were queried"
    }
    counters_for_report = counter_snapshot(
        collector.collected, disk_metrics(collector.collected))
    result["coverage"]["cumulative-counters"] = counter_coverage(
        counters_for_report, collector.collected)
    from .management_security import _json as _security_json
    tfa_principal_metrics = tfa_principal_coverage(
        _security_json(collector.collected.get("pve-users")),
        _security_json(collector.collected.get("pve-tfa-metadata")))
    task_quality = backup_history_quality(
        collector.collected, collector.node_name, collector.backup_task_since,
        getattr(collector, "backup_task_until", None))
    result["coverage"]["backup-history-quality"] = {
        "status": ("partial" if task_quality["window_source_readable"]
                   else "unavailable"),
        "successful": int(task_quality["window_source_readable"]),
        "attempted": 1, "evidence_ids": task_quality["evidence_ids"],
        "scope": "permission-scoped-bounded-90-day-local-node-history",
        "note": "Lifetime completeness and restores are never established",
    }
    expected_backups: dict[str, Any] = {
        "status": "not-collected", "policies": [], "evidence_ids": [],
        "restorability_proven": False,
        "scope": "private-policy-not-supplied",
    }
    expectation_path = getattr(args, "backup_expectations_file", "")
    if expectation_path:
        try:
            expected_rows, policy_digest = load_backup_expectations(
                Path(expectation_path))
            policy_rec = record_direct(store, 
                "operator-policy", "backup-expectations",
                ["private-bounded-expectation-json"], "ok",
                json.dumps({"policy_sha256": policy_digest,
                            "expected_guest_count": len(expected_rows)}),
                "", 0, 0.0, 300)
            expected_backups, expected_findings = evaluate_backup_freshness(
                collector.collected, collector.guests, expected_rows,
                policy_evidence_id=policy_rec["id"])
            result["findings"].extend(expected_findings)
        except (OSError, ValueError, TypeError):
            rec = record_direct(store, 
                "operator-policy", "backup-expectations",
                ["private-bounded-expectation-json"], "error", "",
                "Backup expectation policy unavailable or malformed",
                None, 0.0, 300)
            expected_backups = {
                "status": "unknown", "policies": [], "evidence_ids": [rec["id"]],
                "restorability_proven": False,
                "scope": "operator-policy-rejected-no-guest-claims",
            }
            result["findings"].append({
                "rule_id": "BACKUP_EXPECTATION_POLICY_UNKNOWN", "severity": "unknown",
                "title": "Operator backup expectation policy cannot be verified",
                "detail": "Private policy file unavailable or malformed; backup timing not evaluated",
                "target": "backup/policy", "evidence_ids": [rec["id"]],
                "source": "policy:operator-private-backup-expectations",
            })
    result["coverage"]["backup-expectations"] = {
        "status": ("not-collected" if expected_backups["status"] == "not-collected"
                   else "partial" if expected_backups["status"] in
                        ("partial", "scoped-observation")
                   else "unavailable"),
        "successful": int(expected_backups["status"] == "scoped-observation"),
        "attempted": int(bool(expectation_path)),
        "evidence_ids": expected_backups["evidence_ids"],
        "scope": "operator-specified-freshness-never-restore-proof",
    }
    # Seven P0 read-only, evidence-bounded assurance modules. None prove
    # hardware recovery, guest reachability, or hidden PVE resources.
    disks_p0 = disk_metrics(collector.collected)
    md_p0 = mdraid_metrics(collector.collected)
    storage_p0, storage_p0_findings = evaluate_storage_correlations(
        collector.collected, disks_p0, md_p0)
    if getattr(args, "volume_inventory", False):
        volumes_p0, volumes_p0_findings = assess_volume_references(
            collector.collected, collector.guests,
            secret=runner._volume_join_key)
    else:
        volumes_p0, volumes_p0_findings = ({
            "status": "not-collected", "volume_inventory_enabled": False,
            "deletion_safe": False, "evidence_ids": [],
            "scope": "operator-opt-in-disabled-to-avoid-waking-idle-storage",
        }, [])
    network_p0, network_p0_findings = network_runtime_assurance(
        network, collector.collected, collector.guests)
    schedule_p0, schedule_p0_findings = schedule_execution_assurance(
        collector.collected, collector.guests, expected_backups,
        pool_secret=runner._volume_join_key)
    smart_p0, smart_p0_findings = smart_model_assurance(disks_p0)
    chain_p0, chain_p0_findings = build_backup_proof_chain(
        collector.collected, collector.guests, pbs_live, recovery_metrics,
        expected_backups)
    guest_logs_p1, guest_logs_findings = guest_vzdump_log_assurance(
        collector.collected)
    for findings_p0 in (
            storage_p0_findings, volumes_p0_findings, network_p0_findings,
            schedule_p0_findings, smart_p0_findings, chain_p0_findings,
            guest_logs_findings):
        result["findings"].extend(findings_p0)
    continuity = task_quality.get("page_continuity", {})
    if (continuity.get("inverted_boundaries") or
            continuity.get("out_of_order_rows") or
            continuity.get("outside_window_rows") or
            continuity.get("inconsistent_total_hints") or
            continuity.get("terminal_total_disagreement") or
            continuity.get("reported_total_below_observed_rows") or
            continuity.get("unexpected_page_after_short_page")):
        result["findings"].append({
            "rule_id": "BACKUP_TASK_PAGE_CONTINUITY_UNCERTAIN",
            "severity": "unknown",
            "title": "Backup task pages show inconsistent ordering or window",
            "detail": "Frozen since/until does not prevent concurrent offset drift; tasks cannot be considered gap-free",
            "target": "backup/task-history",
            "evidence_ids": task_quality.get("evidence_ids", []),
            "source": "native:p0-task-continuity",
        })
    from .coverage_assurance import source_coverage
    for domain, output, ids in (
        ("p0-storage-correlation", storage_p0, storage_p0.get("evidence_ids", [])),
        ("p0-volume-references", volumes_p0, volumes_p0.get("evidence_ids", [])),
        ("p0-network-policy", network_p0, network_p0.get("evidence_ids", [])),
        ("p0-backup-proof", chain_p0, chain_p0.get("evidence_ids", [])),
        ("p0-backup-schedule", schedule_p0, schedule_p0.get("evidence_ids", [])),
        ("p0-smart-model", smart_p0, [])):
        result["coverage"][domain] = source_coverage(
            output.get("status"), ids,
            scope="selected read-only evidence; never global/restore/packet proof",
        )
    result["coverage"]["p1-vzdump-guest-log-samples"] = source_coverage(
        guest_logs_p1.get("status"), guest_logs_p1.get("evidence_ids", []),
        scope="sampled-only-per-guest-logs-not-complete-history-or-backup-restorability",
    )
    result["coverage"]["p0-task-continuity"] = source_coverage(
        continuity.get("status"), task_quality.get("evidence_ids", []),
        scope="observed-page-order-only-not-gap-free-proven",
    )
    report = {
        "schema_version": "1", "tool_version": __version__,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "read_only_policy": True, "guest_probes_enabled": args.guest_probes,
        "wake_disks_enabled": args.wake_disks,
        "volume_inventory_enabled": bool(getattr(args, "volume_inventory", False)),
        "backup_max_age_hours": args.backup_max_age_hours,
        "snapshot_max_age_days": args.snapshot_max_age_days,
        "snapshot_warn_count": args.snapshot_warn_count,
        "snapshot_critical_count": args.snapshot_critical_count,
        "summary": summary, "findings": result["findings"],
        "metrics": {"disks": disks_p0,
                    "storages": storage_metrics(collector.collected, summary.get("node", "")),
                    "pressure": pressure_metrics(collector.collected),
                    "vcpu_allocation": vcpu_allocation(collector.collected, summary.get("node", "")),
                    "cluster": cluster_status(collector.collected),
                    "resilience": resilience,
                    "mdraid": md_p0,
                    "storage_correlations": storage_p0,
                    "volume_references": volumes_p0,
                    "network_policy_assurance": network_p0,
                    "backup_proof_chain": chain_p0,
                    "guest_backup_log_samples": guest_logs_p1,
                    "backup_schedule_assurance": schedule_p0,
                    "smart_model_assurance": smart_p0,
                    "lxc_mounts": lxc_mount_inventory(collector.guests),
                    "root_token_policy": root_token_metrics(collector.collected),
                    "docker": docker_inventory(collector.collected),
                    "recovery_assurance": recovery_metrics,
                    "pbs_readonly": pbs_live,
                    "host_config_integrity": host_archive,
                    "backup_history_quality": task_quality,
                    "tfa_principal_coverage": tfa_principal_metrics,
                    "backup_expectations": expected_backups,
                    "osquery_packages": osquery_results,
                    "compliance_profiles": compliance_profiles,
                    "management_tls_remote": remote_management,
                    "system_counters": counters_for_report},
        "topology": build_topology(collector.collected, disk_metrics(collector.collected)),
        "network_topology": network,
        "coverage": result["coverage"], "adapters": adapters,
        "evidence_manifest": store.manifest(),
    }
    if getattr(args, "technical_report", False):
        from .predeploy_integration import write_native_technical
        if tls:
            from .predeploy_integration import collect_guest_tls_batch
            transport_outcomes = {}
            intake = collect_guest_tls_batch(collector, report, outcomes=transport_outcomes)
        # Only explicitly provisioned sources are used; missing input UNKNOWN.
        admin_observation=None
        if admin_approval is not None:
            from .admin_readonly_runtime import collect_native_admin
            admin_observation=collect_native_admin(collector.guests,approval_sha256=admin_approval,
                run_id=native_run_id,secret=runner._volume_join_key,outer_deadline=scan_started+540)
        report["coverage"]["guest-inventory"] = write_native_technical(
            collector, report, *intake, now=datetime.now(timezone.utc),
            transport_outcomes=transport_outcomes,admin_observation=admin_observation)
    from .privacy_projection import project_portable_report
    # Analysis uses the in-process raw view for rule compatibility, while the
    # exported report is a different, HMAC-projected object. No unprojected
    # guest configuration, raw disk serial, WWN or job selector is written.
    trusted_manifest = store.manifest()
    report = project_portable_report(
        report, runner._volume_join_key, runner._privacy_values,
        trusted_manifest=trusted_manifest)
    write_reports(store.path, report, secret=runner._volume_join_key,
                  trusted_manifest=trusted_manifest)
    if getattr(args, "technical_report", False) and not verify_run(store.path, require_native=True)["ok"]:
        raise ValueError("Native portable report verification failed")
    print(json.dumps({"report_dir": str(store.path),
                      "guests": len(summary["guests"]),
                      "findings": len(report["findings"]),
                      "partial_domains": [
                          x for x, v in result["coverage"].items()
                          if v["status"] != "complete"
                      ]}, ensure_ascii=False))
    return 0

def doctor(_: argparse.Namespace) -> int:
    from .command import SAFE_PATH
    names = ("pvesh", "qm", "pct", "lsblk", "smartctl", "nvme",
             "zpool", "pvs", "journalctl", "openssl", "timedatectl", "codex")
    print(json.dumps({key: bool(shutil.which(key, path=SAFE_PATH))
                      if key != "codex" else bool(shutil.which(key))
                      for key in names}, indent=2))
    return 0

def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    local_invocation = False

    def is_local_command(command: str) -> bool:
        return command in ("personal-audit", "native-personal-exec", "native-deep-review", "native-deep-plan", "native-deep-exec", "native-deep-export") or command.startswith("local-")

    class AuditArgumentParser(argparse.ArgumentParser):
        def error(self, message):
            # Both the top-level parser and its subparsers can expose raw
            # argument values before any Local command handler is entered.
            if local_invocation:
                self.exit(2, "ERROR: Invalid local audit arguments\n")
            super().error(message)

    parser = AuditArgumentParser(
        prog="pve-deepaudit",
        description="Evidence-first Proxmox read-only audit; no start/stop/modify actions")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    p_prior = commands.add_parser(
        "feature-priorities", help="Offline scoring of 70 unresolved upstream feature gaps")
    p_prior.add_argument("--lane", choices=("buildable", "external", "all"),
                         default="buildable", help="Separate code work from physical acceptance")
    p_prior.add_argument("--top", type=int, default=20,
                         help="Rows 1..70 (sorted by weighted score)")
    p_prior.add_argument("--format", choices=("text", "json", "markdown"),
                         default="markdown")
    def do_feature_priorities(a: argparse.Namespace) -> int:
        priorities = load_priorities()
        rows = select_priorities(priorities, lane=a.lane, top=a.top)
        print(render_priorities(priorities, rows, fmt=a.format))
        return 0
    p_prior.set_defaults(func=do_feature_priorities)
    p_gaps = commands.add_parser(
        "feature-gaps", help="Offline 34-upstream/feature-level implementation backlog")
    p_gaps.add_argument("--repo", default="", help="Case-insensitive upstream substring")
    p_gaps.add_argument("--status",
                        choices=("implemented_bounded", "partial", "missing",
                                 "blocked_external", "excluded_policy"),
                        default="", help="Filter one capability status")
    p_gaps.add_argument("--priority", choices=("P0", "P1", "P2"),
                        default="", help="Filter per-feature priority")
    p_gaps.add_argument("--open-only", action="store_true",
                        help="Include partial, missing and real-host blocked items only")
    p_gaps.add_argument("--format", choices=("text", "json", "markdown"),
                        default="text", help="Read-only output; no PVE probes")
    def do_feature_gaps(a: argparse.Namespace) -> int:
        registry = load_feature_registry()
        selected = select_features(
            registry, repository=a.repo, status=a.status,
            priority=a.priority, open_only=a.open_only)
        print(format_feature_gaps(registry, selected, output_format=a.format))
        return 0
    p_gaps.set_defaults(func=do_feature_gaps)
    p_scan = commands.add_parser("scan", help="Collect read-only host and guest evidence")
    p_scan.add_argument("--output", default="./audits")
    p_scan.add_argument("--technical-report", action="store_true",
                        help="Write private technical documents; absent signed guest inputs remain UNKNOWN")
    p_scan.add_argument("--native-run-id", help=argparse.SUPPRESS)
    p_scan.add_argument("--native-admin-approval",help=argparse.SUPPRESS)
    p_scan.add_argument("--native-pbs", action="store_true", help=argparse.SUPPRESS)
    p_scan.add_argument("--guest-tls", action="store_true", help="Fixed operator-provisioned Native guest mTLS profile")
    p_scan.add_argument("--guest-intake", type=Path,
                        help="Operator-only private one-use intake.json; no network/guest commands")
    p_scan.add_argument("--guest-probes", action="store_true",
                        help="Opt-in fixed read-only commands in running LXC only")
    p_scan.add_argument("--adapter", action="append", default=[],
                        metavar="NAME=/absolute/path.json")
    p_scan.add_argument("--lynis-report", action="append", default=[],
                        metavar="NAME=/absolute/lynis-report.dat",
                        help="Import pre-existing Lynis report data only; never execute Lynis")
    p_scan.add_argument("--trivy-report", action="append", default=[],
                        metavar="NAME=/absolute/trivy.json",
                        help="Import existing Trivy vulnerability/misconfiguration JSON only")
    p_scan.add_argument("--compliance-benchmark", action="append", default=[],
                        metavar="LABEL=/absolute/xccdf-benchmark.xml",
                        help="Import XCCDF profile metadata only (no evaluation or PVE/CIS compliance claim)")
    p_scan.add_argument("--osquery-report", action="append", default=[],
                        metavar="LABEL=/absolute/packages.json",
                        help="Data-only osquery name/version package rows; never run SQL")
    p_scan.add_argument("--osv-report", action="append", default=[],
                        metavar="LABEL=/absolute/osv.json",
                        help="Data-only import of OSV-Scanner JSON; no scan execution")
    p_scan.add_argument("--grype-report", action="append", default=[],
                        metavar="LABEL=/absolute/grype.json",
                        help="Data-only import of Grype JSON; no scan execution")
    p_scan.add_argument("--scap-report", action="append", default=[],
                        metavar="LABEL=/absolute/xccdf-results.xml",
                        help="Data-only import of XCCDF TestResult XML, DTD forbidden")
    p_scan.add_argument("--recovery-evidence", action="append", default=[],
                        metavar="LABEL=/absolute/recovery.json",
                        help="Import pre-existing allowlisted PBS/host-config/restore-test metadata; never run restores")
    p_scan.add_argument("--host-config-archive", action="append", default=[],
                        metavar="LABEL=/absolute/backup-file",
                        help="Opt-in private existing Proxmox host config archive byte checksum (no restore)")
    p_scan.add_argument("--host-config-copy", action="append", default=[],
                        metavar="LABEL=/absolute/copy-file",
                        help="Optional second file for matching named host config archive SHA-256")
    p_scan.add_argument("--volume-detail", action="append", default=[],
                        metavar="STORAGE:VOLUME",
                        help="Opt-in exact volume GET, maximum eight; can access remote storage and read metadata (never file contents)")
    p_scan.add_argument("--prune-preview", action="append", default=[],
                        metavar="STORAGE:qemu|lxc:VMID",
                        help="Opt-in PVE prune GET dry run for one guest, max eight; may activate/mount storage, never deletes archives")
    p_scan.add_argument("--pbs-url", default="",
                        help="Opt-in PBS HTTPS origin; GET verify/GC/prune job metadata only")
    p_scan.add_argument("--pbs-token-file", default="",
                        help="Absolute 0600 file containing PBSAPIToken=ID:SECRET; never logged")
    p_scan.add_argument("--pbs-ca-file", default="",
                        help="Optional trusted PEM CA for strict PBS HTTPS certificate validation")
    p_scan.add_argument("--pbs-inventory", action="store_true",
                        help="Opt-in PBS 4.2+ datastore status and bounded group/file/namespace metadata; requires --pbs-url/token and explicit snapshot targets for group/file GETs")
    p_scan.add_argument("--pbs-job-config", action="store_true",
                         help="Opt-in PBS 4.2+ GET /config/verify and /config/prune; ACL-filtered and aggregate-only, never runs jobs")
    p_scan.add_argument("--pbs-namespace-children", action="store_true",
                         help="Opt-in one-level GET of children under at most 8 explicit --pbs-snapshot-target namespaces; requires --pbs-inventory; datastore read I/O possible")
    p_scan.add_argument("--pbs-snapshot-target", action="append", default=[],
                        metavar="DATASTORE[/NAMESPACE]",
                        help="Opt-in up to 8 caller-authorized PBS namespace-scoped snapshot metadata GETs; never executes verify or restore")
    p_scan.add_argument("--management-probe-host", default="",
                        help="Opt-in remote TLS hostname/IP[:port] probe (trusted CA enforced; from scan host only)")
    p_scan.add_argument("--management-probe-ca-file", default="",
                        help="Optional private trusted PEM CA for remote PVE management TLS probe")
    p_scan.add_argument("--management-host", default="",
                        help="Optional DNS/IP name expected in served PVE TLS certificate SAN; only Boolean match persisted")
    p_scan.add_argument("--timeout", type=int, default=20)
    p_scan.add_argument("--snapshot-max-age-days", type=int, default=30,
                        help="Warn about guest snapshots older than N days; 0 disables age checks")
    p_scan.add_argument("--snapshot-warn-count", type=int, default=0,
                        help="Optional warning if retained guest snapshots >= N (0 disables)")
    p_scan.add_argument("--snapshot-critical-count", type=int, default=0,
                        help="Optional critical if guest snapshots >= N (0 disables)")
    p_scan.add_argument("--backup-expectations-file", default="",
                        help="Opt-in absolute private 0600 JSON with per-guest max_age_hours; no backup creation/restore")
    p_scan.add_argument("--backup-max-age-hours", type=int, default=336,
                        help="Warn if newest observed guest recovery point exceeds hours; 0 disables age check")
    p_scan.add_argument("--vcpu-warn-ratio", type=float, default=0.0,
                        help="Optional warning for visible running QEMU vCPU / physical logical CPU ratio; 0 disables")
    p_scan.add_argument("--vcpu-critical-ratio", type=float, default=0.0,
                        help="Optional critical vCPU allocation ratio; 0 disables")
    p_scan.add_argument("--volume-inventory", action="store_true",
                        help="Opt-in: read storage image/rootdir metadata; may wake sleeping storage, never delete")
    p_scan.add_argument("--wake-disks", action="store_true",
                        help="Opt-in: SMART collection may wake sleeping HDDs")
    p_scan.set_defaults(func=scan)
    p_local_verify = commands.add_parser("local-verify", help="Offline private local raw verification")
    p_local_verify.add_argument("run_dir", type=Path)
    p_local_verify.add_argument("--host-run", type=Path, help="Verify separate sealed host origin for guest run")
    def do_local_verify(a: argparse.Namespace) -> int:
        from .local_audit import verify_local, verify_guest_origin
        verdict = verify_local(a.run_dir)
        if a.host_run is not None:
            verdict["origin_cross_run_verified"] = verify_guest_origin(a.run_dir, a.host_run)
        print(json.dumps(verdict, sort_keys=True))
        return 0 if verdict["integrity_verified"] else 1
    p_local_verify.set_defaults(func=do_local_verify)
    p_local_report = commands.add_parser("local-report", help="Offline private initial coverage report; not Safe Bundle")
    p_local_report.add_argument("run_dir", type=Path)
    p_local_report.add_argument("--output", type=Path, required=True)
    def do_local_report(a: argparse.Namespace) -> int:
        from .local_audit import write_local_report
        print(write_local_report(a.run_dir, a.output))
        return 0
    p_local_report.set_defaults(func=do_local_report)
    p_local_report_verify = commands.add_parser("local-report-verify", help="Recompute private local coverage report from raw")
    p_local_report_verify.add_argument("report_dir", type=Path)
    p_local_report_verify.add_argument("run_dir", type=Path)
    def do_local_report_verify(a: argparse.Namespace) -> int:
        from .local_audit import verify_local_report
        print(json.dumps(verify_local_report(a.report_dir, a.run_dir), sort_keys=True))
        return 0
    p_local_report_verify.set_defaults(func=do_local_report_verify)
    p_local_guest_report_verify = commands.add_parser("local-guest-report-verify", help="Recompute private guest technical report from sealed raw")
    p_local_guest_report_verify.add_argument("report_dir", type=Path)
    p_local_guest_report_verify.add_argument("run_dir", type=Path)
    def do_local_guest_report_verify(a: argparse.Namespace) -> int:
        from .local_audit import verify_local_guest_report
        print(json.dumps(verify_local_guest_report(a.report_dir, a.run_dir), sort_keys=True))
        return 0
    p_local_guest_report_verify.set_defaults(func=do_local_guest_report_verify)
    p_local_run = commands.add_parser("local-audit", help="Candidate fixed host and bounded backup history audit; not full coverage")
    p_local_run.add_argument("--output", type=Path, required=True)
    p_local_run.add_argument("--total-mib", type=int, default=1024)
    p_local_run.add_argument("--per-command-mib", type=int, default=256)
    p_local_run.add_argument("--reserve-mib", type=int, default=64)
    p_local_run.add_argument("--include-guests", action="store_true", help="Bounded guarded guest stage with shared raw/time budget")
    p_local_run.add_argument("--host-domains", action="store_true", help="Optional reviewed host resources, storage, network, package, service and runtime reads")
    p_local_run.add_argument("--adaptive-backup-pages", action="store_true", help="Opt-in bounded adaptive task page reads; requires --host-domains")
    p_local_run.add_argument("--backup-task-details", action="store_true", help="Opt-in eight guarded local task status/log samples; requires adaptive pages")
    p_local_run.add_argument("--backup-artifacts", action="store_true", help="Reserved backup metadata profile; live access blocked pending power/backing safety")
    p_local_run.add_argument("--qga-package-pages", action="store_true", help="Optional fixed Debian QGA source partitions")
    p_local_run.add_argument("--qga-metadata", action="store_true", help="Optional capability-guarded native QGA metadata reads")
    p_local_run.add_argument("--fair-guest-schedule", action="store_true", help="Opt-in budget-based guarded guest probe rounds")
    p_local_run.add_argument("--maximum-available-preview", action="store_true", help="All reviewed profiles in one launch; not STEP10 accepted")
    p_local_run.add_argument("--personal-local-candidate", action="store_true", help="UC-R2 one-launch candidate; guarded internal disk health may change NVMe power state")
    p_local_run.add_argument("--personal-local-v2", action="store_true", help="Extended UC-R2 one-launch candidate; not accepted default")
    p_local_run.add_argument("--usb-smart", action="store_true", help="Opt-in USB SAT SMART; bridge may wake disk, no automatic fallback")
    p_local_run.add_argument("--mounted-backup-metadata", action="store_true", help="Explicit opt-in: already-mounted local backup directory metadata may cause disk I/O/wake")
    p_local_run.add_argument("--report-output", type=Path, help="Separate private report base for preview or personal candidate")
    p_local_run.add_argument("--safe-output", type=Path, help="Explicit separate local Safe Bundle base for preview")
    def do_local_run(a: argparse.Namespace) -> int:
        if a.usb_smart and not a.personal_local_v2:
            raise ValueError("USB SMART requires explicit personal v2 candidate")
        if a.mounted_backup_metadata and not (a.personal_local_candidate or a.personal_local_v2):
            raise ValueError("Mounted backup metadata requires explicit personal candidate")
        if a.personal_local_candidate or a.personal_local_v2:
            if (a.personal_local_candidate and a.personal_local_v2) or a.maximum_available_preview or a.report_output is None or any((a.include_guests, a.host_domains,
                    a.adaptive_backup_pages, a.qga_package_pages, a.qga_metadata, a.fair_guest_schedule,
                    a.backup_task_details, a.backup_artifacts)):
                raise ValueError("Personal candidate requires separate report output and owns profile selection")
            from .local_audit import run_personal_local_candidate
            result = run_personal_local_candidate(a.output, a.report_output, safe_output=a.safe_output,
                total_bytes=a.total_mib * 1024**2, per_command_bytes=a.per_command_mib * 1024**2,
                reserve=a.reserve_mib * 1024**2, mounted_backup_metadata=a.mounted_backup_metadata,
                **({"extended": True, "usb_smart": a.usb_smart} if a.personal_local_v2 else {}))
            print(json.dumps(result, sort_keys=True))
            return 1  # Candidate is not yet an accepted default.
        if a.maximum_available_preview:
            if a.report_output is None or any((a.include_guests, a.host_domains, a.adaptive_backup_pages,
                    a.qga_package_pages, a.qga_metadata, a.fair_guest_schedule, a.backup_task_details, a.backup_artifacts)):
                raise ValueError("Preview requires report output and owns profile selection")
            from .local_audit import run_maximum_available_preview
            result = run_maximum_available_preview(a.output, a.report_output, safe_output=a.safe_output,
                total_bytes=a.total_mib * 1024**2, per_command_bytes=a.per_command_mib * 1024**2,
                reserve=a.reserve_mib * 1024**2)
            print(json.dumps(result, sort_keys=True))
            return 1  # A preview must not imply full accepted audit coverage.
        if a.report_output is not None or a.safe_output is not None:
            raise ValueError("Derived output options require preview")
        if a.backup_task_details and not a.adaptive_backup_pages:
            raise ValueError("Backup task details require adaptive pages")
        if a.backup_artifacts:
            if not a.host_domains:
                raise ValueError("Backup artifacts require --host-domains")
            raise ValueError("Backup artifact live access blocked: power and backing safety unverified")
        if a.adaptive_backup_pages and not a.host_domains:
            raise ValueError("Adaptive backup pages require --host-domains")
        if (a.qga_package_pages or a.fair_guest_schedule or a.qga_metadata) and not a.include_guests:
            raise ValueError("Guest profiles require --include-guests")
        from .local_audit import run_segmented_local, run_local_with_guests, verify_local
        if a.include_guests:
            result = run_local_with_guests(a.output, total_bytes=a.total_mib * 1024**2,
                       per_command_bytes=a.per_command_mib * 1024**2, reserve=a.reserve_mib * 1024**2,
                       qga_package_pages=a.qga_package_pages, guest_metadata=True,
                       **({"host_domains": True} if a.host_domains else {}),
                       **({"adaptive_backup_pages": True} if a.adaptive_backup_pages else {}),
                       **({"backup_task_details": True} if a.backup_task_details else {}),
                       **({"host_backup_artifacts": True} if a.backup_artifacts else {}),
                       **({"fair_guest_schedule": True} if a.fair_guest_schedule else {}),
                       **({"qga_metadata": True} if a.qga_metadata else {}))
            print(json.dumps(result, sort_keys=True))
            return 0 if result["state"] == "BOUNDED_STAGE_COMPLETE" else 1
        path = run_segmented_local(a.output, total_bytes=a.total_mib * 1024**2,
                                   per_command_bytes=a.per_command_mib * 1024**2, reserve=a.reserve_mib * 1024**2,
                                   **({"host_domains": True} if a.host_domains else {}),
                                   **({"adaptive_backup_pages": True} if a.adaptive_backup_pages else {}),
                                   **({"backup_task_details": True} if a.backup_task_details else {}),
                                   **({"host_backup_artifacts": True} if a.backup_artifacts else {}))
        print(path)
        return 0 if verify_local(path)["complete"] else 1
    p_local_run.set_defaults(func=do_local_run)
    p_personal = commands.add_parser("personal-audit", help="Standard one-launch UC-R2 Personal Local v2 profile")
    p_personal.add_argument("--output", type=Path, required=True, help="Existing owner-only Raw output directory")
    p_personal.add_argument("--report-output", type=Path, required=True, help="Existing separate owner-only report directory")
    p_personal.add_argument("--safe-output", type=Path, help="Optional separate Safe output directory")
    p_personal.add_argument("--total-mib", type=int, default=1024)
    p_personal.add_argument("--per-command-mib", type=int, default=256)
    p_personal.add_argument("--reserve-mib", type=int, default=64)
    p_personal.add_argument("--usb-smart", action="store_true", help="Opt-in USB SAT health; may wake disk")
    p_personal.add_argument("--mounted-backup-metadata", action="store_true", help="Opt-in already-mounted local backup directory metadata; may wake disk")
    def do_personal(a: argparse.Namespace) -> int:
        from .local_audit import run_personal_local
        result = run_personal_local(a.output, a.report_output, safe_output=a.safe_output,
            total_bytes=a.total_mib * 1024**2, per_command_bytes=a.per_command_mib * 1024**2,
            reserve=a.reserve_mib * 1024**2, usb_smart=a.usb_smart,
            mounted_backup_metadata=a.mounted_backup_metadata)
        print(json.dumps(result, sort_keys=True))
        return result["exit_code"]
    p_personal.set_defaults(func=do_personal)
    p_local_guest = commands.add_parser("local-guest-audit", help="Candidate guarded guest stage from sealed local host run")
    p_local_guest.add_argument("host_run", type=Path)
    p_local_guest.add_argument("--output", type=Path, required=True)
    p_local_guest.add_argument("--total-mib", type=int, default=1024)
    p_local_guest.add_argument("--per-command-mib", type=int, default=256)
    p_local_guest.add_argument("--reserve-mib", type=int, default=64)
    p_local_guest.add_argument("--qga-package-pages", action="store_true", help="Optional fixed Debian QGA source partitions")
    p_local_guest.add_argument("--qga-metadata", action="store_true", help="Optional capability-guarded native QGA metadata reads")
    p_local_guest.add_argument("--fair-guest-schedule", action="store_true", help="Opt-in budget-based guarded guest probe rounds")
    def do_local_guest(a: argparse.Namespace) -> int:
        from .local_audit import run_guest_local, analyze_guest_local
        path = run_guest_local(a.host_run, a.output, total_bytes=a.total_mib * 1024**2,
                               per_command_bytes=a.per_command_mib * 1024**2, reserve=a.reserve_mib * 1024**2,
                               qga_package_pages=a.qga_package_pages, guest_metadata=True,
                               **({"fair_guest_schedule": True} if a.fair_guest_schedule else {}),
                               **({"qga_metadata": True} if a.qga_metadata else {}))
        print(path)
        report = analyze_guest_local(path)
        # This stage never attests full guest coverage, even on successful reads.
        return 0 if report["bounded_stage_complete"] else 1
    p_local_guest.set_defaults(func=do_local_guest)
    for command_name, writer in (("local-combined-report", "write_local_combined_report"),
                                 ("local-combined-safe", "write_local_combined_safe"),
                                 ("local-compare", "write_local_comparison")):
        p_local_document = commands.add_parser(command_name, help="Offline local raw-derived document")
        p_local_document.add_argument("first", type=Path)
        p_local_document.add_argument("second", type=Path)
        p_local_document.add_argument("--output", required=True, type=Path)
        if writer == "write_local_comparison":
            p_local_document.add_argument("--expected", action="store_true", help="First argument is a private expected.json directory; second is the exact sealed C06 run")
        def do_local_document(a, writer=writer):
            from .local_audit import write_local_combined_report, write_local_combined_safe, write_local_comparison
            fn = {"write_local_combined_report": write_local_combined_report,
                  "write_local_combined_safe": write_local_combined_safe, "write_local_comparison": write_local_comparison}[writer]
            path = fn(a.first, a.second, a.output, **({"expected": True} if getattr(a, "expected", False) else {}))
            # Safe export status may be shared; the operator already knows
            # the requested parent. Private report/comparison paths stay local.
            print(path.name if writer == "write_local_combined_safe" else path)
            return 0
        p_local_document.set_defaults(func=do_local_document)
    p_local_compare_verify = commands.add_parser("local-compare-verify", help="Offline exact private comparison verification")
    p_local_compare_verify.add_argument("report_dir", type=Path)
    p_local_compare_verify.add_argument("previous_run", type=Path)
    p_local_compare_verify.add_argument("current_run", type=Path)
    p_local_compare_verify.add_argument("--expected", action="store_true", help="Verify typed comparison with the original expected.json directory")
    def do_local_compare_verify(a):
        from .local_audit import verify_local_comparison
        print(json.dumps(verify_local_comparison(a.report_dir, a.previous_run, a.current_run, **({"expected": True} if a.expected else {})), sort_keys=True))
        return 0
    p_local_compare_verify.set_defaults(func=do_local_compare_verify)
    p_local_combined_verify = commands.add_parser("local-combined-report-verify", help="Offline exact linked report verification")
    p_local_combined_verify.add_argument("report_dir", type=Path)
    p_local_combined_verify.add_argument("host_run", type=Path)
    p_local_combined_verify.add_argument("guest_run", type=Path)
    def do_local_combined_verify(a):
        from .local_audit import verify_local_combined_report
        print(json.dumps(verify_local_combined_report(a.report_dir, a.host_run, a.guest_run), sort_keys=True))
        return 0
    p_local_combined_verify.set_defaults(func=do_local_combined_verify)
    p_local_combined_safe_verify = commands.add_parser("local-combined-safe-verify", help="Offline combined Safe Bundle structure verification")
    p_local_combined_safe_verify.add_argument("bundle_dir", type=Path)
    def do_local_combined_safe_verify(a):
        from .local_audit import verify_local_combined_safe
        print(json.dumps(verify_local_combined_safe(a.bundle_dir), sort_keys=True))
        return 0
    p_local_combined_safe_verify.set_defaults(func=do_local_combined_safe_verify)
    p_local_safe = commands.add_parser("local-safe-bundle", help="Offline minimized coverage/guest inventory export, no raw data")
    p_local_safe.add_argument("run_dir", type=Path)
    p_local_safe.add_argument("--output", type=Path, required=True)
    def do_local_safe(a: argparse.Namespace) -> int:
        from .local_audit import write_local_safe_bundle
        print(write_local_safe_bundle(a.run_dir, a.output).name)
        return 0
    p_local_safe.set_defaults(func=do_local_safe)
    p_local_safe_verify = commands.add_parser("local-safe-verify", help="Validate minimized local coverage export")
    p_local_safe_verify.add_argument("bundle_dir", type=Path)
    def do_local_safe_verify(a: argparse.Namespace) -> int:
        from .local_audit import verify_local_safe_bundle
        print(json.dumps(verify_local_safe_bundle(a.bundle_dir), sort_keys=True))
        return 0
    p_local_safe_verify.set_defaults(func=do_local_safe_verify)
    p_verify = commands.add_parser("verify", help="Verify evidence hashes and finding references")
    p_verify.add_argument("run_dir", type=Path)
    def do_verify(a: argparse.Namespace) -> int:
        verdict = verify_run(a.run_dir)
        print(json.dumps(verdict, ensure_ascii=False, indent=2))
        return 0 if verdict["ok"] else 1
    p_verify.set_defaults(func=do_verify)
    p_accept = commands.add_parser(
        "acceptance", help="Offline PVE 8/9 report consistency and operator acceptance gate")
    p_accept.add_argument("run_dir", type=Path)
    p_accept.add_argument("--expect-pve-major", type=int, choices=(8, 9), required=True)
    p_accept.add_argument("--require-mixed-guests", action="store_true")
    p_accept.add_argument("--require-usb", action="store_true")
    p_accept.add_argument("--require-usb-smart", action="store_true",
                          help="Require USB disk SMART passed and distinct serial/WWN-derived identities")
    p_accept.add_argument("--require-sys-audit", action="store_true",
                          help="Require evidence of effective node-wide Sys.Audit for task history")
    p_accept.add_argument("--require-live-tls", action="store_true",
                          help="Require locally observed TLS fingerprint to match a PVE cert candidate")
    p_accept.add_argument("--require-tls-san-match", action="store_true",
                          help="Require observed TLS certificate SAN to match scan --management-host")
    def do_acceptance(a: argparse.Namespace) -> int:
        verdict = evaluate_run(
            a.run_dir, expected_major=a.expect_pve_major,
            require_mixed_guests=a.require_mixed_guests,
            require_usb=a.require_usb,
            require_usb_smart=a.require_usb_smart,
            require_sys_audit=a.require_sys_audit,
            require_live_tls=a.require_live_tls,
            require_tls_san_match=a.require_tls_san_match)
        print(json.dumps(verdict, ensure_ascii=False, indent=2))
        return 1 if verdict["state"] == "rejected" else 0
    p_accept.set_defaults(func=do_acceptance)
    p_compare = commands.add_parser("compare", help="Offline history comparison; no remediation claims")
    p_compare.add_argument("previous", type=Path)
    p_compare.add_argument("current", type=Path)
    p_compare.set_defaults(func=lambda a: print(json.dumps(
        compare_files(a.previous, a.current), ensure_ascii=False, indent=2)) or 0)
    p_trend = commands.add_parser("trends", help="Offline storage trends from 3+ saved reports")
    p_trend.add_argument("reports", nargs="+", type=Path)
    p_trend.set_defaults(func=lambda a: print(json.dumps(
        storage_trends([read_audit_report(p) for p in a.reports]),
        ensure_ascii=False, indent=2)) or 0)
    p_seal = commands.add_parser("attest", help="HMAC-sign finished report with an external key")
    p_seal.add_argument("run_dir", type=Path)
    p_seal.add_argument("--key-file", type=Path, required=True)
    p_seal.set_defaults(func=lambda a: print(json.dumps(seal_run(a.run_dir, a.key_file))) or 0)
    p_vseal = commands.add_parser("verify-attestation", help="Verify evidence and report HMAC")
    p_vseal.add_argument("run_dir", type=Path)
    p_vseal.add_argument("--key-file", type=Path, required=True)
    def do_vseal(a: argparse.Namespace) -> int:
        result = verify_seal(a.run_dir, a.key_file)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    p_vseal.set_defaults(func=do_vseal)
    p_schedule = commands.add_parser("schedule-check",
        help="Offline run-missing check against one integrity-verified completed run")
    p_schedule.add_argument("run_dir", type=Path)
    p_schedule.add_argument("--expected-hours", type=int, required=True)
    p_schedule.add_argument("--grace-hours", type=int, default=2)
    def do_schedule(a: argparse.Namespace) -> int:
        result = schedule_status(a.run_dir, a.expected_hours, a.grace_hours)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1 if result["state"] == "run-missing" else 2 if result["state"] == "unknown" else 0
    p_schedule.set_defaults(func=do_schedule)
    p_plan = commands.add_parser(
        "plan-scan", help="Nonexecuting operator safety preflight; not an execution promise")
    p_plan.add_argument("--profile", choices=("baseline", "expanded"), default="baseline")
    p_plan.set_defaults(func=lambda a: print(json.dumps(
        plan_scan(a.profile), ensure_ascii=False, indent=2)) or 0)
    p_export = commands.add_parser(
        "export-safe-bundle", help="Write a minimal verified JSON bundle, never raw evidence")
    p_export.add_argument("run_dir", type=Path)
    p_export.add_argument("--output-dir", type=Path, required=True,
                          help="Existing absolute directory outside the audit run")
    def do_safe_export(a: argparse.Namespace) -> int:
        result = export_safe_bundle(a.run_dir, a.output_dir)
        print(json.dumps({"saved_to": str(result), "raw_evidence_included": False}))
        return 0
    p_export.set_defaults(func=do_safe_export)
    p_tools = commands.add_parser(
        "ai-tool", help="Closed, verified, nonexecuting read-only AI JSON interface")
    p_tools.add_argument("tool", choices=sorted(TOOL_NAMES))
    p_tools.add_argument("--run-dir", type=Path)
    p_tools.add_argument("--evidence-id", default="")
    p_tools.add_argument("--profile", choices=("baseline", "expanded"), default="baseline")
    p_tools.add_argument("--limit", type=int, default=50)
    def do_ai_tool(a: argparse.Namespace) -> int:
        result = invoke_read_tool(a.tool, run_dir=a.run_dir,
                                  evidence_id=a.evidence_id, profile=a.profile,
                                  limit=a.limit)
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    p_tools.set_defaults(func=do_ai_tool)
    p_probe_catalog = commands.add_parser(
        "ai-probe-catalog",
        help="Enumerate immutable read-only commands available to a trusted AI agent")
    p_probe_catalog.set_defaults(func=lambda a: print(json.dumps(
        get_probe_catalog(), ensure_ascii=False, indent=2)) or 0)
    p_ai_probe = commands.add_parser(
        "ai-probe",
        help="Run bounded AI-selected static read-only probes; no source or host mutations")
    p_ai_probe.add_argument("--probes", nargs="+", required=True,
                            help="Exact named IDs from ai-probe-catalog (max 16)")
    p_ai_probe.add_argument("--output", required=True,
                            help="Audit evidence-only output parent; no host configuration changes")
    p_ai_probe.add_argument("--timeout", type=int, default=20)
    p_ai_probe.set_defaults(func=lambda a: print(json.dumps(
        run_probe_batch(a.probes, Path(a.output), timeout=a.timeout),
        ensure_ascii=False, indent=2)) or 0)
    p_loop = commands.add_parser(
        "ai-audit-loop",
        help="Bounded dynamic read-only audit, deterministic or externally model-driven")
    p_loop.add_argument("--output", type=Path, required=True,
                        help="Preprovisioned absolute owner-only pve-deepaudit/audits directory")
    p_loop.add_argument("--rounds", type=int, default=8,
                        help="Maximum eight adaptive audit families")
    p_loop.add_argument("--decision-provider", choices=("deterministic", "stdio"),
                        default="deterministic",
                        help="Stdio emits sanitized state and accepts strict one-key model JSON")
    p_loop.add_argument("--lxc-process-read", action="store_true",
                        help="Allow registered LXC docker ps read-only process probe")
    p_loop.add_argument("--no-storage-content", action="store_true",
                        help="Skip backend metadata content GETs when storage I/O is undesirable")
    p_loop.add_argument("--pbs-config", type=Path,
                        help="Operator-maintained private JSON with pinned PBS URL/token file")
    def run_ai_loop(a: argparse.Namespace) -> int:
        def stdio_model(state: dict) -> str:
            import select
            request = {"schema": "pve-deepaudit-work-stdio-decision-v1",
                       "type": "decision-request",
                       "permitted_fields_only": True, "state": state}
            print(json.dumps(request, ensure_ascii=False, separators=(",", ":")),
                  flush=True)
            return read_model_json_line(sys.stdin.buffer, timeout=60)

        config = load_operator_pbs_config(a.pbs_config)
        result = run_autonomous_audit(
            a.output, decide=(stdio_model if a.decision_provider == "stdio" else None),
            max_rounds=a.rounds,
            allow_lxc_processes=a.lxc_process_read,
            include_volume_metadata=not a.no_storage_content,
            pbs_config=config)
        # Only the operator's deterministic local mode may disclose a run
        # directory. Work consumes stdin/stdout and must not see host paths.
        displayed = (work_safe_completion(result)
                     if a.decision_provider == "stdio" else result)
        print(json.dumps(displayed, ensure_ascii=False, indent=2, allow_nan=False))
        return 0 if not result["stopped_due_to_invalid_model_decision"] else 2
    p_loop.set_defaults(func=run_ai_loop)
    p_ssh_gateway = commands.add_parser(
        "ssh-gateway",
        help="OpenSSH ForceCommand entrypoint, never a generic remote shell")
    p_ssh_gateway.add_argument(
        "--config", required=True, type=Path,
        help="Pinned operator-owned 0600 private configuration")
    p_ssh_gateway.set_defaults(func=lambda a: ssh_gateway_main(a.config))
    p_broker = commands.add_parser(
        "privileged-broker",
        help="Operator-only root-owned Unix collection broker service")
    p_broker.add_argument("--config", required=True, type=Path)
    p_broker.set_defaults(func=lambda a: serve_broker(a.config))
    # Release-management verbs are absent from the forced-command SSH gateway
    # and accept no AI-originated command/selector arguments.
    p_release_build = commands.add_parser(
        "release-build", help="Offline signed release package; NO host deployment")
    p_release_build.add_argument("--source", type=Path, required=True)
    p_release_build.add_argument("--output", type=Path, required=True)
    p_release_build.add_argument("--commit", required=True)
    p_release_build.add_argument("--version", required=True)
    p_release_build.add_argument("--signing-key", type=Path, required=True)
    p_release_build.set_defaults(func=lambda a: print(json.dumps({
        "release_id": build_bundle(a.source, a.output, a.commit, a.version,
                                   a.signing_key), "host_modified": False})) or 0)
    p_release_verify = commands.add_parser(
        "release-verify", help="Verify detached signature and all bundled files")
    p_release_verify.add_argument("--bundle", type=Path, required=True)
    p_release_verify.add_argument("--trusted-signers", type=Path, required=True)
    p_release_verify.add_argument("--installed", action="store_true",
                                  help="Require root-owned non-writable installed tree")
    p_release_verify.set_defaults(func=lambda a: print(json.dumps(
        verify_bundle(a.bundle, a.trusted_signers,
                      require_root_owned=a.installed))) or 0)
    p_release_stage = commands.add_parser(
        "release-stage", help="ROOT OPERATOR ONLY: stage signed release, never activate")
    p_release_stage.add_argument("--bundle", type=Path, required=True)
    p_release_stage.set_defaults(func=lambda a: print(json.dumps(
        stage_release(a.bundle))) or 0)
    p_release_plan = commands.add_parser(
        "release-plan", help="Read-only candidate activation/rollback planning")
    p_release_plan.add_argument("--target", required=True)
    p_release_plan.add_argument("--action", choices=("activate", "rollback"), required=True)
    p_release_plan.set_defaults(func=lambda a: print(json.dumps(
        plan_switch(a.target, a.action))) or 0)
    p_release_switch = commands.add_parser(
        "release-switch", help="ROOT OPERATOR ONLY: manual stopped-service link switch")
    p_release_switch.add_argument("--target", required=True)
    p_release_switch.add_argument("--action", choices=("activate", "rollback"), required=True)
    p_release_switch.add_argument("--expected-current", required=True)
    p_release_switch.add_argument("--confirm", required=True,
                                  help="Exact literal SWITCH:<release-id>")
    p_release_switch.set_defaults(func=lambda a: print(json.dumps(
        switch_release(a.target, expected_current=a.expected_current,
                       confirmation=a.confirm, action=a.action))) or 0)
    p_family = commands.add_parser("native-family-scan", help="Bounded local targeted observation, not full technical audit")
    p_family.add_argument("--family", required=True, choices=NATIVE_ACTIONS)
    p_family.add_argument("--output", required=True, type=Path)
    p_family.add_argument("--native-run-id", required=True)
    p_family.add_argument("--guest-tls", action="store_true")
    p_family.add_argument("--native-pbs", action="store_true")
    def do_native_family(a):
        from .autonomous_runtime import run_native_family
        run = run_native_family(a.output, a.family, a.native_run_id, guest_tls=a.guest_tls, native_pbs=a.native_pbs)
        return 0 if verify_run(run, require_family=a.family, require_guest_tls=a.guest_tls)["ok"] else 2
    p_family.set_defaults(func=do_native_family)
    p_native = commands.add_parser("native-exec", help="Trusted local control only: execute verified active root release")
    p_native.add_argument("--expected-commit", required=True)
    p_native.add_argument("--guest-tls", action="store_true", help="Use fixed trusted host TLS policy")
    p_native.add_argument("--guest-intake", action="store_true",
                          help="Use fixed operator-provisioned one-use Native intake")
    p_native.add_argument("--admin-approval-sha256",help="Exact dual-signed one-use local update approval")
    def do_native_scan(a: argparse.Namespace) -> int:
        from .release_management import native_exec
        kwargs={"guest_intake":a.guest_intake,"guest_tls":a.guest_tls}
        if a.admin_approval_sha256 is not None:
            kwargs["admin_approval_sha256"]=a.admin_approval_sha256
        print(json.dumps(native_exec(a.expected_commit,**kwargs)))
        return 0
    p_native.set_defaults(func=do_native_scan)
    p_native_personal = commands.add_parser("native-personal-exec", help="Trusted local Control: execute signed active Personal Local release")
    p_native_personal.add_argument("--expected-commit", required=True)
    p_native_personal.add_argument("--confirm", required=True)
    def do_native_personal(a):
        from .release_management import native_personal_exec
        result = native_personal_exec(a.expected_commit, a.confirm)
        print(json.dumps(result, sort_keys=True))
        return result["exit_code"]
    p_native_personal.set_defaults(func=do_native_personal)
    p_deep_review = commands.add_parser("native-deep-review", help="Review-only signed MVP02 profile binding; no installation or execution")
    p_deep_review.add_argument("--bundle", required=True, type=Path)
    p_deep_review.add_argument("--trusted-signers", required=True, type=Path)
    p_deep_review.add_argument("--expected-commit", required=True)
    p_deep_review.add_argument("--manifest-sha256", required=True)
    def do_deep_review(a):
        from .release_management import review_deep_profile
        print(json.dumps(review_deep_profile(a.bundle, a.trusted_signers, expected_commit=a.expected_commit,
                                            expected_manifest_sha256=a.manifest_sha256),sort_keys=True))
        return 0
    p_deep_review.set_defaults(func=do_deep_review)
    p_deep_plan = commands.add_parser("native-deep-plan", help="Prepare unsigned exact local v3 execution plan; no execution")
    p_deep_plan.add_argument("--expected-commit", required=True)
    p_deep_plan.add_argument("--approval-id", required=True)
    p_deep_plan.add_argument("--issued-at", required=True, type=int)
    p_deep_plan.add_argument("--expires-at", required=True, type=int)
    def do_deep_plan(a):
        from .mvp02_admission import native_deep_plan
        sys.stdout.write(native_deep_plan(a.expected_commit, a.approval_id, a.issued_at, a.expires_at).decode("ascii"))
        return 0
    p_deep_plan.set_defaults(func=do_deep_plan)
    p_deep_exec = commands.add_parser("native-deep-exec", help="Trusted local Control: consume exact signed v3 approval once")
    p_deep_exec.add_argument("--expected-commit", required=True)
    p_deep_exec.add_argument("--plan", type=Path, required=True)
    p_deep_exec.add_argument("--signature", type=Path, required=True)
    p_deep_exec.add_argument("--plan-sha256", required=True)
    p_deep_exec.add_argument("--confirm", required=True)
    p_deep_exec.add_argument("--update-start-boottime-ns", type=int)
    p_deep_exec.add_argument("--update-boot")
    def do_deep_exec(a):
        from .mvp02_admission import native_deep_exec
        kwargs = {} if a.update_start_boottime_ns is None and a.update_boot is None else {
            "update_start": a.update_start_boottime_ns, "update_boot": a.update_boot}
        result = native_deep_exec(a.expected_commit, a.plan, a.signature, a.plan_sha256, a.confirm, **kwargs)
        print(json.dumps(result, sort_keys=True))
        return result["exit_code"]
    p_deep_exec.set_defaults(func=do_deep_exec)
    p_export = commands.add_parser("native-deep-export", help="Export one exact verified private v3 session, no audit")
    for field in ("expected-commit","session","admission-sha256","receipt-sha256","confirm"):
        p_export.add_argument("--"+field,required=True)
    def do_deep_export(a):
        from .mvp02_admission import native_deep_export
        result=native_deep_export(a.expected_commit,a.session,a.admission_sha256,a.receipt_sha256,a.confirm)
        print(json.dumps(result,sort_keys=True))
        return 0
    p_export.set_defaults(func=do_deep_export)
    p_session = commands.add_parser("native-session-stdio", help="Trusted local control, one inherited approved Unix connection")
    def do_native_session(a):
        from .release_management import native_session_stdio
        try:
            return 0 if native_session_stdio() else 2
        except (OSError, ValueError, RuntimeError, TypeError, RecursionError):
            return 2
    p_session.set_defaults(func=do_native_session)
    p_native_gateway = commands.add_parser("native-gateway-stdio", help="Nonroot exact Native SSH forced-command relay")
    def do_native_gateway(a):
        from .native_protocol import native_gateway_stdio
        try:
            return 0 if native_gateway_stdio() else 2
        except (OSError, ValueError, RuntimeError, TypeError, RecursionError):
            return 2
    p_native_gateway.set_defaults(func=do_native_gateway)
    p_guest_tls = commands.add_parser("guest-tls-stdio", help="Guest-local nonroot inherited TLS socket only")
    def do_guest_tls(a):
        from .predeploy_integration import guest_tls_stdio
        try:
            guest_tls_stdio()
            return 0
        except (OSError, ValueError, RuntimeError, TypeError, RecursionError):
            return 2
    p_guest_tls.set_defaults(func=do_guest_tls)
    p_control = commands.add_parser("native-stage-control", help="Local operator only: stage independently signed control")
    p_control.add_argument("--bundle", type=Path, required=True)
    p_control.add_argument("--expected-commit", required=True)
    p_control.add_argument("--confirm", required=True)
    def do_native_control(a: argparse.Namespace) -> int:
        from .release_management import native_control_stage
        print(json.dumps(native_control_stage(a.bundle, a.expected_commit, a.confirm)))
        return 0
    p_control.set_defaults(func=do_native_control)
    p_transition = commands.add_parser("native-control-transition", help="Independent offline operator control replacement/recovery")
    p_transition.add_argument("--action", required=True, choices=("replace", "restore", "retire"))
    p_transition.add_argument("--expected-current", required=True)
    p_transition.add_argument("--target", required=True)
    p_transition.add_argument("--confirm", required=True)
    p_transition.add_argument("--bundle", type=Path)
    def do_control_transition(a):
        from .release_management import native_control_transition
        print(json.dumps(native_control_transition(a.action, a.expected_current, a.target, a.confirm, a.bundle)))
        return 0
    p_transition.set_defaults(func=do_control_transition)
    p_initial = commands.add_parser("native-stage-initial", help="Local operator only: stage first signed release, no activation")
    p_initial.add_argument("--bundle", type=Path, required=True)
    p_initial.add_argument("--expected-commit", required=True)
    p_initial.add_argument("--confirm", required=True)
    def do_native_initial(a: argparse.Namespace) -> int:
        from .release_management import native_initial_stage
        print(json.dumps(native_initial_stage(a.bundle, a.expected_commit, a.confirm)))
        return 0
    p_initial.set_defaults(func=do_native_initial)
    p_native_switch = commands.add_parser("native-switch", help="Local operator only: signed activation or rollback")
    p_native_switch.add_argument("target")
    p_native_switch.add_argument("--expected-current", required=True)
    p_native_switch.add_argument("--confirm", required=True)
    p_native_switch.add_argument("--action", choices=("activate", "rollback"), required=True)
    def do_native_switch(a: argparse.Namespace) -> int:
        from .release_management import native_switch
        print(json.dumps(native_switch(a.target, expected_current=a.expected_current,
                                       confirmation=a.confirm, action=a.action)))
        return 0
    p_native_switch.set_defaults(func=do_native_switch)
    p_deactivate = commands.add_parser("native-deactivate", help="Local operator only: remove exact active pointer, retain release")
    p_deactivate.add_argument("--expected-current", required=True)
    p_deactivate.add_argument("--confirm", required=True)
    def do_native_deactivate(a: argparse.Namespace) -> int:
        from .release_management import native_deactivate
        print(json.dumps(native_deactivate(a.expected_current, a.confirm)))
        return 0
    p_deactivate.set_defaults(func=do_native_deactivate)
    p_doctor = commands.add_parser("doctor", help="Check locally installed prerequisites")
    p_doctor.set_defaults(func=doctor)
    p_ai = commands.add_parser("analyze", help="Review copied report via non-root Codex OAuth")
    p_ai.add_argument("report", type=Path)
    p_ai.add_argument("--timeout", type=int, default=240)
    p_ai.set_defaults(func=lambda a: print(analyze(a.report, timeout=a.timeout)) or 0)
    # A top-level `--` or rejected prefix option can precede the command.
    # Select the first registered command or Local-like selector, so errors
    # before Local parsing cannot echo private argv. An earlier Legacy
    # selector wins even when its positional values look like Local commands.
    first_selector = next((arg for arg in raw_argv
                           if arg in commands.choices or is_local_command(arg)), "")
    local_invocation = is_local_command(first_selector)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        if not is_local_command(args.command):
            raise
        # Do not expose interruption arguments or claim cleanup completed.
        print("ERROR: Local audit interrupted", file=sys.stderr)
        return 130
    except Exception as exc:
        if is_local_command(args.command):
            # Local raw paths and external exception arguments are private.
            # LocalAuditError messages are fixed product diagnostics, not raw
            # text; preserve those and the bounded OS error category only.
            from .local_audit import LocalAuditError, PersonalAuditError
            import errno
            if isinstance(exc, LocalAuditError):
                message = str(exc)
            elif isinstance(exc, OSError):
                category = errno.errorcode.get(exc.errno, "UNKNOWN") if type(exc.errno) is int else "UNKNOWN"
                message = f"Local audit I/O failed ({category})"
            else:
                message = "Local audit input or execution failed"
            print(f"ERROR: {message}", file=sys.stderr)
            if args.command == "personal-audit":
                return exc.exit_code if isinstance(exc, PersonalAuditError) else 3
        else:
            # Keep the historical Legacy exception contract exactly.
            if not isinstance(exc, (OSError, ValueError, RuntimeError)):
                raise
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
