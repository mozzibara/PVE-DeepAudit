"""Closed command-to-evidence-projection registry.

Every allowlisted command must have exactly one bound evidence name and
one pre-persistence projection route. An explicit 'opaque' route preserves
source bytes only transiently, never on disk. No command execution here.
"""
from __future__ import annotations

import re

# Exact fixed command -> (evidence name, persistence projector).
# Keep this exhaustive against command.STATIC in tests. No implicit fallback.
STATIC_ROUTES: dict[tuple[str, ...], tuple[str, str]] = {
    ("pveversion", "-v"): ("pveversion", "opaque"),
    ("timedatectl", "show", "--property=NTP", "--property=NTPSynchronized"): ("time-sync", "opaque"),
    ("systemctl", "is-active", "pveproxy"): ("pve-service-pveproxy", "opaque"),
    ("systemctl", "is-active", "pvedaemon"): ("pve-service-pvedaemon", "opaque"),
    ("systemctl", "is-active", "pve-cluster"): ("pve-service-pve-cluster", "opaque"),
    ("systemctl", "is-active", "pvestatd"): ("pve-service-pvestatd", "opaque"),
    ("test", "-f", "/etc/pve/local/pveproxy-ssl.key"): ("pve-custom-cert-key-present", "opaque"),
    ("test", "-f", "/run/reboot-required"): ("reboot-required", "opaque"),
    ("openssl", "x509", "-in", "/etc/pve/local/pveproxy-ssl.pem", "-noout", "-text"): ("pve-custom-cert", "openssl-certificate"),
    ("openssl", "x509", "-in", "/etc/pve/local/pve-ssl.pem", "-noout", "-text"): ("pve-default-cert", "openssl-certificate"),
    ("sshd", "-T"): ("sshd-effective", "opaque"),
    ("systemctl", "is-enabled", "pve-firewall"): ("legacy-firewall-unit", "opaque"),
    ("systemctl", "is-enabled", "proxmox-firewall"): ("nft-firewall-unit", "opaque"),
    ("systemctl", "is-active", "pve-firewall"): ("legacy-firewall-active", "opaque"),
    ("systemctl", "is-active", "proxmox-firewall"): ("nft-firewall-active", "opaque"),
    ("nft", "-j", "list", "tables"): ("nft-tables", "nft-tables"),
    ("nft", "-j", "list", "ruleset"): ("nft-ruleset", "nft-ruleset"),
    ("tls-local", "127.0.0.1:8006"): ("pve-live-tls", "local-tls-metadata"),
    ("journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200"): ("kernel-warnings", "journal-events"),
    ("lscpu", "-J"): ("cpu", "opaque"),
    ("sensors", "-j"): ("sensors", "opaque"),
    ("lsusb", "-t"): ("lsusb", "opaque"),
    ("ls", "-l", "/dev/disk/by-id"): ("zfs-device-aliases", "disk-aliases"),
    ("cat", "/proc/mdstat"): ("mdstat", "opaque"),
    ("cat", "/proc/net/dev"): ("host-netdev", "opaque"),
    ("cat", "/proc/diskstats"): ("host-diskstats", "opaque"),
    ("cat", "/proc/pressure/cpu"): ("pressure-cpu", "opaque"),
    ("cat", "/proc/pressure/memory"): ("pressure-memory", "opaque"),
    ("cat", "/proc/pressure/io"): ("pressure-io", "opaque"),
    ("cat", "/etc/default/pveproxy"): ("pveproxy-defaults", "opaque"),
    ("mdadm", "--detail", "--scan"): ("mdadm-scan", "opaque"),
    ("pve-firewall", "status"): ("pve-firewall-status", "opaque"),
    ("systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain"): ("services", "opaque"),
    ("hostname",): ("hostname", "opaque"),
    ("uname", "-a"): ("uname", "opaque"),
    ("qm", "list"): ("qm-list", "opaque"),
    ("pct", "list"): ("pct-list", "opaque"),
    ("pvesm", "status"): ("pvesm", "opaque"),
    ("lsblk", "-b", "-J", "-o", "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME"): ("lsblk", "lsblk"),
    ("df", "-P"): ("df", "opaque"),
    ("free", "-b"): ("free", "opaque"),
    ("ip", "-j", "addr"): ("ip-address", "network-metadata"),
    ("ip", "-j", "route"): ("ip-route", "network-metadata"),
    ("ip", "-j", "-d", "link", "show"): ("ip-links", "network-metadata"),
    ("bridge", "-j", "vlan", "show"): ("bridge-vlan-runtime", "bridge-vlans"),
    ("ss", "-tuln"): ("sockets", "opaque"),
    ("systemctl", "--failed", "--no-pager", "--plain"): ("failed-services", "opaque"),
    ("journalctl", "--no-pager", "-p", "warning", "-n", "200"): ("journal", "journal-events"),
    ("zpool", "status", "-x"): ("zpool-status", "opaque"),
    ("zpool", "status", "-v"): ("zpool-status-verbose", "zpool-verbose"),
    ("zpool", "list", "-H", "-o", "name,size,alloc,free,health"): ("zpool-list", "opaque"),
    ("zfs", "list", "-H", "-o", "name,used,avail,mountpoint"): ("zfs-list", "opaque"),
    ("pvs", "--reportformat", "json"): ("pvs", "opaque"),
    ("vgs", "--reportformat", "json"): ("vgs", "opaque"),
    ("lvs", "--reportformat", "json"): ("lvs", "opaque"),
    ("docker", "ps", "-a", "--format", "{{json .}}"): ("host-docker", "docker"),
}

# PVE GET evidence slot -> pre-persistence projector.
# Binding of each authorized API path to the evidence slot is separately
# enforced in SafeRunner._bound_pve_probe_name and special-selector gates.
PVE_FIXED_ROUTES: dict[str, str] = {
    "nodes-list": "opaque",
    "resources": "cluster-resources",
    "backup-jobs": "backup-jobs",
    "backup-policy-not-backed-up": "backup-policy",
    "cluster-status": "opaque",
    "ha-current": "resilience",
    "ha-resources": "resilience",
    "ceph-health": "resilience",
    "firewall": "opaque",
    "cluster-firewall-rules": "opaque",
    "pve-users": "auth",
    "pve-tfa-metadata": "auth",
    "pve-effective-permissions": "opaque",
    "pve-acls": "acl",
    "sdn-zones": "sdn",
    "sdn-vnets": "sdn",
    "cluster-storage-config": "storage-inventory",
    "node-rrd-day": "rrd",
    "replication-status": "resilience",
    "node-network": "network-metadata",
    "node-firewall": "opaque",
    "node-firewall-rules": "opaque",
    "node-disks": "node-disks",
    "node-status": "opaque",
    "node-storage": "storage-inventory",
    "pve-certificates-info": "certificate-metadata",
    "backup-tasks": "task-page",
}
PVE_DYNAMIC_ROUTES: tuple[tuple[str, str], ...] = (
    (r"token-metadata-[0-9a-f]{16}", "auth"),
    (r"lxc-[1-9][0-9]{1,9}-runtime-interfaces", "lxc-interfaces"),
    (r"(?:qemu|lxc)-[1-9][0-9]{1,9}-(?:config)", "guest-config"),
    (r"(?:qemu|lxc)-[1-9][0-9]{1,9}-pending", "guest-pending"),
    (r"(?:qemu|lxc)-[1-9][0-9]{1,9}-current", "guest-current"),
    (r"(?:qemu|lxc)-[1-9][0-9]{1,9}-snapshots", "guest-snapshots"),
    (r"(?:qemu|lxc)-[1-9][0-9]{1,9}-snapshot-config-[0-9a-f]{24}", "snapshot-config"),
    (r"qemu-[1-9][0-9]{1,9}-agent-(?:os|filesystems|interfaces)", "qga-core"),
    (r"qemu-[1-9][0-9]{1,9}-agent-(?:disks|diskstats)", "qga-disks"),
    (r"backup-task-page-[1-4]", "task-page"),
    (r"backup-task-(?:status|log)-[0-7]", "task-detail"),
    (r"backup-content-[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", "backup-content"),
    (r"volume-content-(?:images|rootdir)-[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", "volume-content"),
    (r"storage-status-[0-9a-f]{24}", "storage-status"),
    (r"pool-members-[0-9a-f]{24}", "pool-members"),
    (r"backup-included-[0-9a-f]{24}", "backup-included"),
    (r"backup-job-detail-[0-9a-f]{24}", "backup-job-detail"),
    (r"volume-detail-[0-9a-f]{24}", "volume-detail"),
    (r"storage-prune-preview-[0-9a-f]{24}", "prune-preview"),
)
DEVICE_ROUTES: tuple[tuple[str, str], ...] = (
    (r"smart-(?:sat-)?(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", "smartctl"),
    (r"udev-(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", "udev"),
    (r"nvme-nvme[0-9]+n[0-9]+", "nvme-cli"),
    (r"mdadm-md[0-9]+", "opaque"),
)


def projection_route(args: tuple[str, ...], name: str) -> str:
    """Resolve the uniquely authorized projector or reject before execution.

    Call only after command.allowed and SafeRunner's dynamic path/target
    binding checks. For opaque routes, raw stdout is transient-only.
    """
    if args in STATIC_ROUTES:
        expected, projector = STATIC_ROUTES[args]
        if name != expected:
            raise ValueError("Static command/evidence route binding rejected")
        return projector
    if args and args[0] == "pvesh" and args[:2] == ("pvesh", "get"):
        if name in PVE_FIXED_ROUTES:
            return PVE_FIXED_ROUTES[name]
        matches = [projector for pattern, projector in PVE_DYNAMIC_ROUTES
                   if re.fullmatch(pattern, name)]
        if len(matches) != 1:
            raise ValueError("PVE GET has no unique evidence projection route")
        return matches[0]
    if args and args[0] == "pct" and args[:2] == ("pct", "exec"):
        guest = re.fullmatch(r"lxc-([1-9][0-9]{1,9})-(os|uname|df|services|docker)", name)
        if guest is None or len(args) < 5 or args[2] != guest.group(1):
            raise ValueError("Guest command/evidence route binding rejected")
        return "docker" if guest.group(2) == "docker" else "opaque"
    if args and args[0] == "mdadm" and args[:2] == ("mdadm", "--detail"):
        if name != "mdadm-" + args[2].removeprefix("/dev/"):
            raise ValueError("RAID device/evidence identity mismatch")
    if args and args[0] in ("smartctl", "udevadm", "nvme", "mdadm"):
        matches = [projector for pattern, projector in DEVICE_ROUTES
                   if re.fullmatch(pattern, name)]
        if len(matches) != 1:
            raise ValueError("Device command has no unique evidence projection route")
        return matches[0]
    raise ValueError("Allowed command lacks an evidence projection route")


def safe_evidence_category(category: str, secret: bytes) -> str:
    """Only repository-defined category labels may persist as literals."""
    recognized = {"host", "guest", "security", "storage", "backup", "network"}
    if category in recognized:
        return category
    if isinstance(category, str) and 0 < len(category) <= 1024:
        from .privacy_projection import token
        return "caller-category-hmac:" + token(
            secret, "caller-supplied-evidence-category", category, length=24)
    return "caller-category-unknown"


def safe_evidence_name(name: str, route: str, secret: bytes) -> str:
    """Remove dynamic backend/guest selector content from persisted name."""
    # Guest opt-in commands may use an opaque stdout projector, but their
    # evidence labels still contain a raw VMID. Treat name privacy and
    # stdout projection as independent constraints.
    if re.fullmatch(
            r"lxc-[1-9][0-9]{1,9}-(?:os|uname|df|services|docker)", name):
        from .privacy_projection import token
        return "probe-hmac:" + token(
            secret, "stored-evidence-name", name, length=24)
    if (
        route in {"backup-content", "volume-content", "task-page",
                  "task-detail", "auth", "pool-members", "backup-included",
                  "backup-job-detail", "volume-detail", "prune-preview",
                  "guest-snapshots", "guest-config", "guest-current",
                  "guest-pending", "snapshot-config", "lxc-interfaces",
                  "qga-core", "qga-disks", "storage-status"}
        and (any(char.isdigit() for char in name) or
             route in {"backup-content", "volume-content"})
    ):
        from .privacy_projection import token
        return "probe-hmac:" + token(secret, "stored-evidence-name", name, length=24)
    return name


def project_local_tls_metadata(value: object) -> dict[str, object]:
    """One-line TLS status evidence without arbitrary plugin/socket fields."""
    if not isinstance(value, dict):
        return {"state": "unverified"}
    state = value.get("state")
    clean: dict[str, object] = {
        "state": state if state in (
            "observed", "missing-certificate", "handshake-unavailable"
        ) else "unverified"
    }
    digest = value.get("sha256")
    if isinstance(digest, str) and re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        clean["sha256"] = digest.lower()
    protocol = value.get("tls_version")
    if isinstance(protocol, str) and protocol in (
            "TLSv1.2", "TLSv1.3", "TLSv1.1", "TLSv1", "unknown"):
        clean["tls_version"] = protocol
    return clean


def opaque_evidence(route: str) -> str:
    """Schema-controlled proof of collection, never a claim of source health."""
    import json
    return json.dumps({
        "projection": "opaque-source-transient-only",
        "route": route,
        "interpreted": False,
        "raw_evidence_persisted": False,
    }, separators=(",", ":"))
