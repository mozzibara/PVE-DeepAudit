"""Deterministic read-only risk rules for disk, RAID, guests, backup and host security.

Observations cite evidence IDs. Rule IDs remain stable for longitudinal diffs.
No absent data is interpreted as a clean bill of health.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from .backup import backup_checks, _enabled
from .capacity import storage_metrics, storage_capacity_checks
from .security_extensions import extended_security_checks
from .pressure import pressure_metrics, pressure_checks, vcpu_allocation, vcpu_allocation_checks
from .pve_status import cluster_status, cluster_checks, guest_lock_checks
from .docker_inventory import docker_inventory, docker_inventory_checks
from .mdraid_state import mdraid_metrics, mdraid_checks
from .smart_state import is_explicit_standby, smart_exit_bits
from .metrics import disk_metrics
from .topology import build_topology, topology_checks
from .usb_assurance import usb_checks
from .lxc_mount_assurance import lxc_mount_findings
from .root_token_assurance import root_token_metrics, root_token_findings


def _decoded(rec: dict[str, Any] | None) -> Any:
    if not rec or rec.get("truncated") or rec.get("status") not in ("ok", "error"):
        return None
    try:
        return json.loads(rec.get("_stdout", ""))
    except (ValueError, TypeError):
        return None


def _num(value: Any) -> int | None:
    # bool must not masquerade as a count.
    if isinstance(value, bool):
        return None
    try:
        if value is None:
            return None
        return int(value)
    except (ValueError, TypeError, OverflowError):
        return None


def _finding(rule: str, severity: str, title: str, detail: str,
             ids: list[str], target: str = "host") -> dict[str, Any]:
    return {"rule_id": rule, "severity": severity, "title": title,
            "detail": detail[:1000], "evidence_ids": list(dict.fromkeys(ids)),
            "target": target, "source": "native:deterministic"}


def smart_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for key, rec in records.items():
        if not key.startswith("smart-"):
            continue
        evidence = [rec["id"]]
        target = key.removeprefix("smart-")
        rc = rec.get("returncode")
        status = rec.get("status")
        obj = _decoded(rec)
        smart = obj.get("smart_status", {}) if isinstance(obj, dict) else {}
        bitmask = smart_exit_bits(obj if isinstance(obj, dict) else None, rc)
        standby = is_explicit_standby(obj)
        if standby:
            found.append(_finding("SMART_STANDBY", "info",
                "Disk explicitly reports standby",
                f"{key}: smartctl states the device is sleeping; health is not verified in this scan",
                evidence, target))
        if status not in ("ok", "error") or rec.get("truncated"):
            found.append(_finding("SMART_UNAVAILABLE", "unknown",
                "SMART status unavailable", f"{key}: {status}, truncated={rec.get('truncated')}",
                evidence, target))
            continue
        # smartctl bits 0 and 1 mean command/device access failure. Even if
        # partial JSON happens to contain health fields, the collection is
        # incomplete and must not count as a trusted healthy SMART probe.
        if bitmask is not None and bitmask & 0x03:
            found.append(_finding("SMART_UNAVAILABLE", "unknown",
                "SMART command or device access failed",
                f"{key}: smartctl fatal exit bits {bitmask & 0x03}; raw data may be partial",
                evidence, target))
        if obj is None and status == "error" and not rec.get("_stdout", ""):
            found.append(_finding("SMART_UNAVAILABLE", "unknown",
                "SMART status unavailable", f"{key}: query did not return usable data",
                evidence, target))
        # A successful smartctl invocation may still lack disk-health information.
        if isinstance(obj, dict) and not standby and smart.get("passed") is None and not (
            isinstance(obj.get("ata_smart_attributes"), dict) or
            isinstance(obj.get("nvme_smart_health_information_log"), dict)):
            found.append(_finding("SMART_HEALTH_UNKNOWN", "unknown",
                "SMART health not reported",
                f"{key}: missing SMART status/attributes; possible standby or USB bridge limitation",
                evidence, target))
        failed_text = bool(re.search(
            r"SMART overall-health self-assessment test result:\s*FAILED|SMART Health Status:\s*(?:FAILED|BAD)",
            rec.get("_stdout", ""), re.I))
        if smart.get("passed") is False or failed_text or (bitmask is not None and bitmask & 0x08):
            found.append(_finding("SMART_FAILED", "critical", "Disk reports SMART failure",
                f"{key}: health test failed or smartctl status bit 3 is set", evidence, target))
        elif bitmask is not None and bitmask & 0x10:
            found.append(_finding("SMART_PREFAIL", "warning",
                "SMART prefailure attribute threshold reached",
                f"{key}: smartctl exit bit 4", evidence, target))
        if not isinstance(obj, dict):
            continue
        # smartctl encodes multiple independent conditions into its exit
        # code. Bit 2 (a failed SMART command or checksum) is NOT a fatal
        # collection failure when the JSON payload is otherwise usable.
        for bit, code, severity, title in (
            (0x04, "SMART_COMMAND_CHECKSUM_ISSUE", "warning",
             "SMART command or data checksum reported a problem"),
            (0x20, "SMART_PAST_PREFAIL", "warning",
             "SMART attribute crossed a failure threshold in the past"),
            (0x40, "SMART_ERROR_LOG_HISTORY", "info",
             "SMART error log contains historical entries"),
            (0x80, "SMART_SELFTEST_LOG_HISTORY", "warning",
             "SMART self-test log contains failed or interrupted tests"),
        ):
            if bitmask is not None and bitmask & bit:
                found.append(_finding(code, severity, title,
                    f"{key}: smartctl status bit {bit.bit_length() - 1} is set; "
                    "correlate historical events with current SMART health",
                    evidence, target))
        table = obj.get("ata_smart_attributes", {})
        if isinstance(table, dict):
            for attr in table.get("table", []):
                if not isinstance(attr, dict):
                    continue
                aid = _num(attr.get("id"))
                raw = attr.get("raw", {})
                count = _num(raw.get("value")) if isinstance(raw, dict) else None
                if str(attr.get("when_failed") or "").strip().upper() in ("FAILING_NOW", "NOW"):
                    found.append(_finding("SMART_ATTRIBUTE_FAILING_NOW", "critical",
                        "A SMART attribute is failing its threshold",
                        f"{key}: ATA attribute {aid} explicitly reports FAILING_NOW",
                        evidence, target))
                if aid == 199 and count is not None and count > 0:
                    found.append(_finding("SMART_ATA_LINK_CRC_HISTORY", "info",
                        "Historical ATA interface CRC errors observed",
                        f"{key}: attribute 199 total={count}; a nonzero historical count alone does not prove current cable errors",
                        evidence, target))
                if aid not in (5, 187, 197, 198) or count is None or count <= 0:
                    continue
                level = "critical" if aid in (197, 198) and count >= 10 else "warning"
                labels = {5: "Reallocated Sectors", 187: "Reported Uncorrectable",
                          197: "Current Pending Sectors", 198: "Offline Uncorrectable"}
                found.append(_finding(f"SMART_ATA_{aid}", level,
                    f"Disk SMART {labels[aid]} nonzero",
                    f"{key}: attribute {aid} raw count={count}; vendor interpretation may vary",
                    evidence, target))
        nvme = obj.get("nvme_smart_health_information_log", {})
        if isinstance(nvme, dict):
            for field, threshold, name in (
                ("media_errors", 1, "NVMe media errors"),
                ("percentage_used", 100, "NVMe estimated endurance consumed"),
            ):
                value = _num(nvme.get(field))
                if value is not None and value >= threshold:
                    found.append(_finding("SMART_NVME_" + field.upper(), "warning",
                        name, f"{key}: {field}={value}", evidence, target))
            warning = _num(nvme.get("critical_warning"))
            if warning:
                found.append(_finding("SMART_NVME_CRITICAL_WARNING", "critical",
                    "NVMe SMART critical warning bit set",
                    f"{key}: critical_warning={warning}", evidence, target))
            spare = _num(nvme.get("available_spare"))
            spare_threshold = _num(nvme.get("available_spare_threshold"))
            if spare is not None and spare_threshold is not None and spare < spare_threshold:
                found.append(_finding("SMART_NVME_LOW_SPARE", "critical",
                    "NVMe available spare below threshold",
                    f"{key}: spare={spare}%, threshold={spare_threshold}%", evidence, target))
        defects = _num(obj.get("scsi_grown_defect_list"))
        if defects is not None and defects > 0:
            found.append(_finding("SMART_SCSI_GROWN_DEFECTS", "warning",
                "SCSI/SAS grown defect list is nonzero",
                f"{key}: {defects} grown defects recorded; assess baseline and recent change",
                evidence, target))
        log = obj.get("scsi_error_counter_log")
        if isinstance(log, dict):
            for operation in ("read", "write", "verify"):
                row = log.get(operation)
                if not isinstance(row, dict):
                    continue
                errors = _num(row.get("total_uncorrected_errors"))
                if errors is not None and errors > 0:
                    found.append(_finding("SMART_SCSI_UNCORRECTED", "warning",
                        "SCSI/SAS uncorrected error history",
                        f"{key}: {operation} total_uncorrected_errors={errors}; investigate change over time",
                        evidence, f"{target}/{operation}"))
    return found


def storage_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    mdstat = records.get("mdstat")
    if mdstat and mdstat.get("status") == "ok" and not mdstat.get("truncated"):
        # Correlate member indicators with each individual md device instead
        # of attributing every degraded array to a shared 'mdraid' target.
        active_md: str | None = None
        for line in mdstat.get("_stdout", "").splitlines():
            header = re.match(r"^\s*(md[0-9]+)\s*:", line)
            if header:
                active_md = header.group(1)
            elif not line.strip():
                active_md = None
            if active_md:
                indicators = re.search(r"\[([U_]+)\]", line)
                if indicators and "_" in indicators.group(1):
                    found.append(_finding("MD_RAID_DEGRADED", "critical",
                        "md RAID degraded member",
                        f"{active_md}: member indicators [{indicators.group(1)}]",
                        [mdstat["id"]], f"/dev/{active_md}"))
    for key, rec in records.items():
        if key.startswith("mdadm-md") and rec.get("status") == "ok":
            raw = rec.get("_stdout", "")
            if re.search(r"(?im)^\s*State\s*:\s*.*\b(degraded|failed|inactive)\b", raw):
                found.append(_finding("MD_RAID_STATE", "critical",
                    "md RAID reports degraded or failed state",
                    f"{key}: inspect mdadm details", [rec["id"]], key))
        if key == "zpool-list" and rec.get("status") == "ok":
            for line in rec.get("_stdout", "").splitlines():
                cols = line.split()
                if len(cols) >= 5 and cols[-1].upper() in {
                    "DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL", "SUSPENDED"
                }:
                    found.append(_finding("ZFS_POOL_UNHEALTHY", "critical",
                        "ZFS pool unhealthy", f"{cols[0]}: {cols[-1]}",
                        [rec["id"]], cols[0]))
    disk_rec = records.get("lsblk")
    devices = _decoded(disk_rec)
    if isinstance(devices, dict) and isinstance(devices.get("blockdevices"), list):
        for disk in devices["blockdevices"]:
            if not isinstance(disk, dict) or disk.get("type") != "disk":
                continue
            name = disk.get("name")
            if not isinstance(name, str):
                continue
            if disk.get("tran") != "usb":
                continue
            probes = [records.get("smart-" + name), records.get("smart-sat-" + name)]
            usable = any(isinstance(_decoded(rec), dict) and isinstance(
                _decoded(rec).get("smart_status"), dict) for rec in probes if rec)
            if not usable:
                found.append(_finding("USB_SMART_NOT_VERIFIED", "unknown",
                    "USB disk individual SMART health unverified",
                    f"/dev/{name}: bridge may block SMART; check UASP/SAT support",
                    [x["id"] for x in probes if x] or [disk_rec["id"]], f"/dev/{name}"))
    return found


def lvm_thin_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Use existing lvs --reportformat json evidence to inspect thin pools."""
    import math
    result: list[dict[str, Any]] = []
    lv = records.get("lvs")
    if not lv or lv.get("status") != "ok" or lv.get("truncated"):
        return result
    parsed = _decoded(lv)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("report"), list):
        return result
    for group in parsed["report"][:20]:
        if not isinstance(group, dict) or not isinstance(group.get("lv"), list):
            continue
        for item in group["lv"][:500]:
            if not isinstance(item, dict):
                continue
            attr = str(item.get("lv_attr") or "")
            if not (attr.startswith("t") or str(item.get("segtype") or "") == "thin-pool"):
                continue
            vg = str(item.get("vg_name") or "unknown")[:80]
            name = str(item.get("lv_name") or "unknown")[:80]
            target = f"lvm/{vg}/{name}"
            for key, code, title in (
                ("metadata_percent", "LVM_THIN_METADATA_HIGH", "LVM-thin metadata near full"),
                ("data_percent", "LVM_THIN_DATA_HIGH", "LVM-thin pool data near full"),
            ):
                raw = item.get(key)
                try:
                    usage = float(raw) if raw is not None and str(raw).strip() else None
                except (ValueError, TypeError, OverflowError):
                    usage = None
                if usage is None or not math.isfinite(usage) or not 0 <= usage <= 100:
                    if key == "metadata_percent":
                        result.append(_finding("LVM_THIN_METADATA_UNKNOWN", "unknown",
                            "LVM-thin metadata usage unavailable",
                            f"{target}: no reliable metadata_percent in lvs JSON",
                            [lv["id"]], target))
                    continue
                if usage >= 90:
                    severity = "critical" if usage >= 95 else "warning"
                    result.append(_finding(code, severity, title,
                        f"{target}: {key}={usage:.2f}% (90/95 warning/critical thresholds)",
                        [lv["id"]], target))
    return result


def storage_dependency_checks(
    records: dict[str, dict[str, Any]], guests: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Detect known references to explicitly disabled PVE storages.

    Missing storage configuration never means that a storage is healthy.
    Only cluster storage entries with an explicit disable bit are inspected.
    """
    found: list[dict[str, Any]] = []
    config_rec = records.get("cluster-storage-config")
    storages = _decoded(config_rec)
    if not isinstance(storages, list):
        return found
    disabled = {
        str(x["storage"]): x for x in storages
        if isinstance(x, dict) and isinstance(x.get("storage"), str)
        and str(x.get("disable", "0")).lower() in ("1", "true")
    }
    if not disabled:
        return found
    backup_rec = records.get("backup-jobs")
    jobs = _decoded(backup_rec)
    if isinstance(jobs, list):
        for index, job in enumerate(jobs):
            if not isinstance(job, dict):
                continue
            activation = _enabled(job)
            if activation is False:
                continue
            storage = str(job.get("storage") or "local")
            if storage in disabled:
                ids = [x["id"] for x in (config_rec, backup_rec) if x]
                target = f"backup/storage/{storage}"
                if activation is None:
                    found.append(_finding(
                        "BACKUP_STORAGE_DEPENDENCY_ENABLEMENT_UNKNOWN", "unknown",
                        "Backup storage dependency activation is indeterminate",
                        "A backup job references disabled storage, but malformed or "
                        "conflicting flags cannot prove the job is enabled",
                        ids, target))
                else:
                    found.append(_finding("BACKUP_STORAGE_DISABLED", "warning",
                        "Enabled backup job uses disabled storage",
                        f"Job {str(job.get('id') or index)[:80]} refers to disabled storage {storage}",
                        ids, target))
    for guest in guests:
        config = guest.get("config")
        if not isinstance(config, dict):
            continue
        kind, vmid = str(guest.get("type")), str(guest.get("vmid"))
        refs = [x for x in (
            guest.get("config_evidence"), config_rec.get("id") if config_rec else None
        ) if x]
        for disk, value in config.items():
            if not re.fullmatch(r"(?:scsi|sata|virtio|ide|mp)\d+|rootfs", str(disk)):
                continue
            if not isinstance(value, str):
                continue
            matches = re.match(r"^([A-Za-z0-9][A-Za-z0-9_.-]{0,100}):", value)
            if matches and matches.group(1) in disabled:
                storage = matches.group(1)
                found.append(_finding("GUEST_STORAGE_DISABLED", "warning",
                    "Guest disk refers to disabled PVE storage",
                    f"{kind}/{vmid}: {disk} references disabled storage {storage}",
                    refs, f"{kind}/{vmid}/{disk}"))
    return found


def guest_checks(guests: list[dict[str, Any]], *,
                 max_snapshot_age_days: int = 30,
                 warn_snapshot_count: int = 0,
                 critical_snapshot_count: int = 0,
                 now: datetime | None = None) -> list[dict[str, Any]]:
    """Snapshot evidence is independent of guest configuration availability."""
    found: list[dict[str, Any]] = []
    now_ts = int((now or datetime.now(timezone.utc)).timestamp())
    for guest in guests:
        kind, vmid = guest.get("type"), guest.get("vmid")
        target = f"{kind}/{vmid}"
        evidence = [guest["config_evidence"]] if guest.get("config_evidence") else []
        snap_evidence = ([guest["snapshot_evidence"]]
                         if guest.get("snapshot_evidence") else [])
        snap_status = guest.get("snapshot_status")
        if ("snapshot_status" in guest or "snapshot_evidence" in guest) and snap_status != "ok":
            found.append(_finding("GUEST_SNAPSHOT_UNKNOWN", "unknown",
                "Guest snapshots not fully enumerated",
                f"{target}: {snap_status or 'not-collected'}",
                snap_evidence, target))
        if snap_status == "ok" and isinstance(guest.get("snapshots"), list):
            count = len(guest["snapshots"])
            severity = ("critical" if critical_snapshot_count and count >= critical_snapshot_count
                        else "warning" if warn_snapshot_count and count >= warn_snapshot_count
                        else None)
            if severity:
                found.append(_finding("GUEST_SNAPSHOT_COUNT_HIGH", severity,
                    "Guest has many retained snapshots",
                    f"{target}: {count} observed snapshots; review retention and restore points",
                    snap_evidence, target))
        for snapshot in guest.get("snapshots", []):
            timestamp = _num(snapshot.get("created_unix")) if isinstance(snapshot, dict) else None
            if timestamp is None or timestamp <= 0 or timestamp > now_ts:
                found.append(_finding("GUEST_SNAPSHOT_TIMESTAMP_UNKNOWN", "unknown",
                    "Snapshot timestamp not reliable",
                    f"{target}: missing, invalid, or future snapshot creation timestamp",
                    snap_evidence, target))
                continue
            age_days = (now_ts - timestamp) / 86400
            if max_snapshot_age_days and age_days > max_snapshot_age_days:
                found.append(_finding("GUEST_SNAPSHOT_STALE", "warning",
                    "Old VM/LXC snapshot retained",
                    f"{target}: snapshot is {age_days:.0f} days old; retention should be reviewed",
                    snap_evidence,
                    f"{target}/snapshot/{snapshot.get('name_hash')}"))

        if kind == "qemu" and guest.get("status") == "running":
            probes = guest.get("agent_probes")
            if not isinstance(probes, dict):
                found.append(_finding("QGA_COVERAGE_UNKNOWN", "unknown",
                    "QEMU Guest Agent per-command coverage unavailable",
                    f"{target}: guest OS/filesystem/network evidence not individually verified",
                    guest.get("internal_evidence", []), target))
            else:
                for area in ("os", "filesystems", "interfaces"):
                    state = probes.get(area)
                    if not isinstance(state, dict) or state.get("status") != "ok":
                        found.append(_finding("QGA_PROBE_UNKNOWN", "unknown",
                            "QEMU Guest Agent data unavailable",
                            f"{target}/{area}: GET unavailable, denied or timed out; other agent probes remain independent",
                            [state["evidence_id"]] if isinstance(state, dict)
                                and isinstance(state.get("evidence_id"), str) else [], target))
        cfg = guest.get("config")
        if not isinstance(cfg, dict):
            found.append(_finding("GUEST_CONFIG_UNKNOWN", "unknown",
                "Guest config unavailable", f"{target}: config collection failed",
                evidence, target))
            continue
        if kind == "lxc":
            found.extend(lxc_mount_findings(guest))
            unpriv = _num(cfg.get("unprivileged", 0))
            if unpriv == 0:
                found.append(_finding("LXC_PRIVILEGED", "warning",
                    "Privileged LXC requires risk review",
                    f"{target}: unprivileged=0 or default; host device access may be elevated",
                    evidence, target))
            elif unpriv not in (0, 1):
                found.append(_finding("LXC_PRIVILEGE_UNKNOWN", "unknown",
                    "LXC privilege mode cannot be verified",
                    f"{target}: unprivileged option is malformed",
                    evidence, target))
            features = str(cfg.get("features", ""))
            if re.search(r"(?:^|,)nesting=1(?:,|$)", features):
                found.append(_finding("LXC_NESTING", "info",
                    "LXC nesting enabled", f"{target}: nesting=1; check intentional Docker usage",
                    evidence, target))
        for key, value in cfg.items():
            if not isinstance(value, str):
                continue
            if not re.fullmatch(r"(?:scsi|sata|virtio|ide|mp)\d+|rootfs", key):
                continue
            if re.search(r"(?:^|,)backup=0(?:,|$)", value):
                found.append(_finding("GUEST_VOLUME_BACKUP_EXCLUDED", "warning",
                    "Guest volume excluded from backup",
                    f"{target}: {key} has backup=0", evidence, f"{target}/{key}"))
        if kind == "qemu" and any(re.fullmatch(r"(?:hostpci|usb)\d+", key) for key in cfg):
            found.append(_finding("QEMU_DEVICE_PASSTHROUGH", "info",
                "Guest has direct host device passthrough",
                f"{target}: review isolation, backup portability, and device reset behavior",
                evidence, target))
        if kind == "qemu" and guest.get("status") == "running":
            if str(cfg.get("agent", "0")).split(",")[0] in ("0", ""):
                found.append(_finding("QEMU_GUEST_AGENT_DISABLED", "info",
                    "QEMU guest agent disabled", f"{target}: deep internal metadata limited",
                    evidence, target))
    return found


def security_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    # A host-only/SSH unit fixture with no attempted auth inventory should
    # not manufacture an extra root-token finding. Real scans include pve-users.
    if "pve-users" in records or any(
            key.startswith("token-metadata-") for key in records):
        found.extend(root_token_findings(root_token_metrics(records)))
    ssh = records.get("sshd-effective")
    if ssh and ssh.get("status") == "ok":
        text = ssh.get("_stdout", "")
        pairs = dict((key.lower(), val.lower()) for key, val in re.findall(
            r"(?m)^([A-Za-z]+)\s+(\S+)\s*$", text))
        if pairs.get("permitrootlogin") == "yes":
            found.append(_finding("SSH_ROOT_LOGIN", "warning",
                "SSH direct root login permitted",
                "Effective sshd config permitrootlogin=yes", [ssh["id"]], "ssh"))
        if pairs.get("passwordauthentication") == "yes":
            found.append(_finding("SSH_PASSWORD_AUTH", "info",
                "SSH password authentication enabled",
                "Check whether host access is restricted by network policy",
                [ssh["id"]], "ssh"))
    fw = records.get("firewall")
    fw_data = _decoded(fw)
    if isinstance(fw_data, dict) and str(fw_data.get("enable", "0")) in ("0", "false", "False"):
        found.append(_finding("PVE_CLUSTER_FIREWALL_DISABLED", "info",
            "PVE cluster firewall disabled",
            "This is a configuration observation; upstream/router or nft firewall may provide protection",
            [fw["id"]], "firewall"))
    acls = _decoded(records.get("pve-acls"))
    acl_rec = records.get("pve-acls")
    if isinstance(acls, list):
        for acl in acls:
            if not isinstance(acl, dict):
                continue
            if str(acl.get("roleid", "")) != "Administrator":
                continue
            entity = str(acl.get("ugid", ""))
            if entity not in ("root@pam", ""):
                found.append(_finding("PVE_BROAD_ADMINISTRATOR", "warning",
                    "Non-root entity granted Administrator role",
                    f"Principal {entity} has Administrator role at {acl.get('path', '?')}",
                    [acl_rec["id"]], "pve-auth"))
    return found




def reboot_request_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Passive reboot sentinel; never infer version ordering from kernel strings."""
    rec = records.get("reboot-required")
    if rec and rec.get("status") == "ok" and rec.get("returncode") in (0, None):
        return [_finding("PVE_REBOOT_SENTINEL_PRESENT", "warning",
            "Host has an explicit reboot-required sentinel",
            "/run/reboot-required exists; this is not proof that a specific kernel is outdated, and no reboot action will be attempted",
            [rec["id"]], "host/reboot")]
    return []


def runtime_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for key, rec in records.items():
        if key not in ("host-docker",) and not re.fullmatch(
            r"lxc-[0-9]+-docker", key):
            continue
        if rec.get("status") != "ok":
            # Docker is optional on PVE and in LXC; coverage records the probe state.
            continue
        for line in rec.get("_stdout", "").splitlines():
            try:
                container = json.loads(line)
            except ValueError:
                continue
            if not isinstance(container, dict):
                continue
            state = str(container.get("State", "")).lower()
            status = str(container.get("Status", "")).lower()
            name = str(container.get("Names", "unknown"))[:80]
            if "unhealthy" in status:
                found.append(_finding("DOCKER_UNHEALTHY", "warning",
                    "Docker container unhealthy",
                    f"{key}: {name} has unhealthy healthcheck status",
                    [rec["id"]], f"{key}/{name}"))
            elif state == "restarting" or status.startswith("restarting"):
                found.append(_finding("DOCKER_RESTART_LOOP", "warning",
                    "Docker container restarting",
                    f"{key}: {name} restart state observed",
                    [rec["id"]], f"{key}/{name}"))
    for log_key in ("kernel-warnings", "journal"):
        rec = records.get(log_key)
        if not rec or rec.get("status") != "ok" or rec.get("truncated"):
            continue
        lines = rec.get("_stdout", "").splitlines()
        patterns = (
            ("KERNEL_IO_ERROR", r"(?i)\b(?:Buffer I/O error|blk_update_request: I/O error|EXT4-fs error|ZFS:.*I/O error|nvme.*(?:timeout|I/O error))\b",
             "Storage I/O or filesystem error observed"),
            ("USB_LINK_RESET", r"(?i)(?:reset\s+(?:SuperSpeed|high-speed|full-speed)\s+USB device|uas_eh_abort_handler|uas_eh_device_reset_handler)",
             "USB transport reset or UAS recovery observed"),
        )
        for code, pattern, title in patterns:
            hits = sum(bool(re.search(pattern, line)) for line in lines)
            if hits:
                found.append(_finding(code, "warning", title,
                    f"{log_key}: {hits} matching log lines in limited warning window",
                    [rec["id"]], "kernel"))
    zfs = records.get("zpool-status-verbose")
    if zfs and zfs.get("status") == "ok":
        text = zfs.get("_stdout", "")
        if re.search(r"(?im)^\s*errors:\s*[1-9][0-9]*\s+data errors\b", text):
            found.append(_finding("ZFS_DATA_ERRORS", "critical",
                "ZFS data errors reported",
                "zpool status -v reports one or more data errors",
                [zfs["id"]], "zfs"))
    return found


def assess(collector: Any) -> list[dict[str, Any]]:
    records = collector.collected
    return (smart_checks(records) + storage_checks(records) +
            mdraid_checks(mdraid_metrics(records)) +
            storage_capacity_checks(storage_metrics(records, getattr(collector, "node_name", ""))) +
            lvm_thin_checks(records) +
            storage_dependency_checks(records, collector.guests) +
            guest_checks(collector.guests,
                         max_snapshot_age_days=getattr(collector, "snapshot_max_age_days", 30),
                         warn_snapshot_count=getattr(collector, "snapshot_warn_count", 0),
                         critical_snapshot_count=getattr(collector, "snapshot_critical_count", 0)) +
            backup_checks(records, collector.guests,
                          max_age_hours=getattr(collector, "backup_max_age_hours", 336),
                          node_name=getattr(collector, "node_name", ""),
                          history_since=getattr(collector, "backup_task_since", None)) +
            cluster_checks(cluster_status(records)) + guest_lock_checks(collector.guests) +
             reboot_request_checks(records) +
            security_checks(records) + extended_security_checks(records) +
            pressure_checks(pressure_metrics(records)) +
            vcpu_allocation_checks(vcpu_allocation(records, getattr(collector, "node_name", "")),
                warn=getattr(collector, "vcpu_warn_ratio", 0.0),
                critical=getattr(collector, "vcpu_critical_ratio", 0.0)) +
            docker_inventory_checks(docker_inventory(records)) + runtime_checks(records) +
            topology_checks(build_topology(records, disk_metrics(records))) +
            usb_checks(records))
