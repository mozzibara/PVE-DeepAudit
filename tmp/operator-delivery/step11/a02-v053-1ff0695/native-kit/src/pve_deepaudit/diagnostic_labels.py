"""Source-reviewed static labels, not arbitrary identifiers or attestation."""
from __future__ import annotations

from functools import lru_cache

# Host DOMAINS, CLI, P1 API/storage-detail/PBS producers and Native families.
COVERAGE_AREAS = frozenset("""
compute pressure hardware memory storage smart zfs lvm network security
services logs docker backup guests guest-snapshots guest-inventory guest-internal admin-rehearsal admin-observation
pve-node-rrd-day pve-snapshot-config pve-guest-qga-lxc-runtime
pve-guest-pending-runtime pve-storage-detail-status pve-backup-job-detail
pve-volume-detail pve-prune-preview official-backup-disk-inclusion
official-storage-plugin-scope resilience network-vlan-runtime network-topology
osquery-packages compliance-policy pbs-readonly pbs-datastore-status
pbs-group-metadata pbs-snapshot-files pbs-namespaces pbs-job-configuration
pbs-namespace-children pbs-snapshot-metadata host-config-integrity
management-remote-tls recovery-assurance cumulative-counters backup-history-quality
backup-expectations p0-storage-correlation p0-volume-references p0-network-policy
p0-backup-proof p0-backup-schedule p0-smart-model p0-task-continuity
p1-vzdump-guest-log-samples autonomous-readonly autonomous-inventory
autonomous-guests autonomous-smart-raid autonomous-docker autonomous-storage
autonomous-backup autonomous-network autonomous-pbs
""".split())

# Exact reviewed emitter names, with first positional argument being rule ID.
RULE_EMITTERS = {
    "health": "_finding", "security_extensions": "_finding",
    "pressure": "_finding", "backup": "_emit",
    "management_security": "_emit", "pve_resilience": "add",
    "usb_assurance": "add", "root_token_assurance": "add",
    "lxc_mount_assurance": "add", "checks": "add",
}
# Finite alternatives from the reviewed health, capacity, backup expectations,
# config archive, network runtime and recovery producers. External dynamically
# generated advisory IDs intentionally remain private.
FINITE_RULES = frozenset("""
SMART_COMMAND_CHECKSUM_ISSUE SMART_PAST_PREFAIL SMART_ERROR_LOG_HISTORY
SMART_SELFTEST_LOG_HISTORY SMART_ATA_5 SMART_ATA_187 SMART_ATA_197 SMART_ATA_198
SMART_NVME_MEDIA_ERRORS SMART_NVME_PERCENTAGE_USED
LVM_THIN_METADATA_HIGH LVM_THIN_DATA_HIGH KERNEL_IO_ERROR USB_LINK_RESET
PVE_STORAGE_INACTIVE PVE_STORAGE_CAPACITY_UNKNOWN PVE_STORAGE_CAPACITY_CRITICAL
PVE_STORAGE_CAPACITY_HIGH BACKUP_EXPECTED_OVERDUE BACKUP_EXPECTED_MISSING
BACKUP_EXPECTED_UNKNOWN HOST_CONFIG_COPY_UNVERIFIED HOST_CONFIG_COPY_HASH_MISMATCH
HOST_CONFIG_COPY_NOT_INDEPENDENT HOST_CONFIG_MEDIA_INDEPENDENCE_UNKNOWN
PVE_GUEST_PORT_VLAN_MEMBERSHIP_MISMATCH PVE_GUEST_FIREWALL_SCOPE_DISABLED
HOST_CONFIG_BACKUP_UNVERIFIED HOST_CONFIG_BACKUP_STALE_REPORTED
HOST_CONFIG_SECOND_COPY_UNKNOWN HOST_CONFIG_SECOND_COPY_STALE_REPORTED
HOST_CONFIG_UNENCRYPTED_REPORTED HOST_CONFIG_RESTORE_PLAN_UNKNOWN
PBS_VERIFICATION_UNVERIFIED PBS_VERIFY_FAILURE_REPORTED PBS_VERIFY_STALE_REPORTED
PBS_MAINTENANCE_UNVERIFIED PBS_MAINTENANCE_STALE_REPORTED PBS_SECOND_COPY_UNVERIFIED
RECOVERY_DRILL_UNVERIFIED RESTORE_DRILL_FAILURE_REPORTED RESTORE_DRILL_UNVERIFIED
RESTORE_DRILL_STALE_REPORTED
""".split())

FAILURE_KINDS = frozenset({
    "none", "unknown", "unavailable", "executable-unavailable", "timeout",
    "capture-limit", "capture-error", "nonzero-exit", "signal-exit",
    "postprocess-rejected", "zero-exit-rejected", "output-truncated",
})


@lru_cache(maxsize=1)
def _probe_labels():
    from .evidence_routes import STATIC_ROUTES, PVE_FIXED_ROUTES, PVE_DYNAMIC_ROUTES, DEVICE_ROUTES
    from .direct_evidence import OPERATIONS
    fixed = frozenset(name for name, _ in STATIC_ROUTES.values()) | frozenset(PVE_FIXED_ROUTES)
    routes = frozenset("route-" + route for _, route in PVE_DYNAMIC_ROUTES + DEVICE_ROUTES)
    routes |= {"route-guest-exec", "route-docker"}
    return fixed, fixed | routes | frozenset("direct-" + op for op in OPERATIONS) | {"unknown"}


def safe_probe_type(name, route=None):
    fixed, allowed = _probe_labels()
    if type(name) is str and name in fixed:
        return name
    candidate = "route-" + route if type(route) is str else "unknown"
    return candidate if candidate in allowed else "unknown"


def valid_probe_type(value):
    return type(value) is str and value in _probe_labels()[1]


def valid_failure_kind(value):
    return type(value) is str and value in FAILURE_KINDS


def fallback_failure(status, rc, truncated=False):
    """Only what saved metadata establishes; never decode exit bits as health."""
    if truncated is True:
        return "output-truncated"
    if status in ("timeout", "timed-out"):
        return "timeout"
    if status == "unavailable":
        return "unavailable"
    if status in ("ok", "success"):
        return "none"
    if type(rc) is int and rc < 0:
        return "signal-exit"
    if type(rc) is int and rc > 0:
        return "nonzero-exit"
    if status in ("error", "failed") and type(rc) is int and rc == 0:
        return "zero-exit-rejected"
    return "unknown"
