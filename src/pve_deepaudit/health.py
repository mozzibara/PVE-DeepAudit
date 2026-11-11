"""Deterministic read-only risk rules for disk, RAID, guests, backup and host security.

Observations cite evidence IDs. Rule IDs remain stable for longitudinal diffs.
No absent data is interpreted as a clean bill of health.
"""
from __future__ import annotations

import json
import re
from typing import Any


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
        smartctl = obj.get("smartctl", {}) if isinstance(obj, dict) else {}
        exit_code = smartctl.get("exit_status", rc) if isinstance(smartctl, dict) else rc
        bitmask = _num(exit_code)
        if bitmask is not None and bitmask < 0:
            bitmask = None
        if status not in ("ok", "error") or rec.get("truncated"):
            found.append(_finding("SMART_UNAVAILABLE", "unknown",
                "SMART status unavailable", f"{key}: {status}, truncated={rec.get('truncated')}",
                evidence, target))
            continue
        if obj is None and status == "error" and not rec.get("_stdout", ""):
            found.append(_finding("SMART_UNAVAILABLE", "unknown",
                "SMART status unavailable", f"{key}: query did not return usable data",
                evidence, target))
        # A successful smartctl invocation may still lack disk-health information.
        if isinstance(obj, dict) and smart.get("passed") is None and not (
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
        table = obj.get("ata_smart_attributes", {})
        if isinstance(table, dict):
            for attr in table.get("table", []):
                if not isinstance(attr, dict):
                    continue
                aid = _num(attr.get("id"))
                raw = attr.get("raw", {})
                count = _num(raw.get("value")) if isinstance(raw, dict) else None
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
    return found


def storage_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    mdstat = records.get("mdstat")
    if mdstat and mdstat.get("status") == "ok":
        # The underscores in [U_] indicate missing RAID members.
        for status in re.findall(r"\[([U_]+)\]", mdstat.get("_stdout", "")):
            if "_" in status:
                found.append(_finding("MD_RAID_DEGRADED", "critical",
                    "md RAID degraded member", f"mdstat member indicators [{status}]",
                    [mdstat["id"]], "mdraid"))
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


def guest_checks(guests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for guest in guests:
        kind, vmid = guest.get("type"), guest.get("vmid")
        target = f"{kind}/{vmid}"
        evidence = [guest.get("config_evidence")] if guest.get("config_evidence") else []
        cfg = guest.get("config")
        if not isinstance(cfg, dict):
            found.append(_finding("GUEST_CONFIG_UNKNOWN", "unknown",
                "Guest config unavailable", f"{target}: config collection failed",
                evidence, target))
            continue
        if kind == "lxc":
            unpriv = _num(cfg.get("unprivileged", 0))
            if unpriv == 0:
                found.append(_finding("LXC_PRIVILEGED", "warning",
                    "Privileged LXC requires risk review",
                    f"{target}: unprivileged=0 or default; host device access may be elevated",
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
        if kind == "qemu" and guest.get("status") == "running":
            if str(cfg.get("agent", "0")).split(",")[0] in ("0", ""):
                found.append(_finding("QEMU_GUEST_AGENT_DISABLED", "info",
                    "QEMU guest agent disabled", f"{target}: deep internal metadata limited",
                    evidence, target))
    return found


def backup_checks(records: dict[str, dict[str, Any]],
                  guests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    jobs_rec = records.get("backup-jobs")
    tasks_rec = records.get("backup-tasks")
    jobs = _decoded(jobs_rec)
    tasks = _decoded(tasks_rec)
    if not isinstance(jobs, list):
        found.append(_finding("BACKUP_JOBS_UNKNOWN", "unknown",
            "Backup schedule cannot be verified",
            "Missing, failed or unparseable /cluster/backup result",
            [jobs_rec["id"]] if jobs_rec else [], "backup"))
        return found
    active = [j for j in jobs if isinstance(j, dict)
              and not (j.get("enabled") is False or str(j.get("enabled")) == "0")]
    for guest in guests:
        vmid = str(guest.get("vmid"))
        matching = []
        for job in active:
            includes = str(job.get("vmid", "")).replace(",", " ").split()
            excludes = str(job.get("exclude", "")).replace(",", " ").split()
            if vmid in excludes:
                continue
            if vmid in includes or (str(job.get("all", "0")).lower() in ("1", "true")
                                   and not includes):
                matching.append(job)
        if not matching:
            found.append(_finding("BACKUP_POLICY_GAP", "warning",
                "Guest has no verified scheduled backup selection",
                f"{guest.get('type')}/{vmid}: no matching enabled job in collected policy; manual/external backups may exist",
                [jobs_rec["id"]], f"{guest.get('type')}/{vmid}"))
    if not isinstance(tasks, list):
        found.append(_finding("BACKUP_HISTORY_UNKNOWN", "unknown",
            "Recent vzdump execution history unavailable",
            "Cannot establish recent successful backups from task listing",
            [tasks_rec["id"]] if tasks_rec else [], "backup"))
        return found
    errors = []
    successes = []
    for task in tasks:
        if not isinstance(task, dict):
            continue
        status = str(task.get("exitstatus") or task.get("status") or "").upper()
        if status in ("ERROR", "FAILED") or status.startswith(("ERROR:", "FAIL", "ABORT")):
            errors.append(task)
        elif status == "OK":
            successes.append(task)
    if errors:
        found.append(_finding("BACKUP_RECENT_FAILURE", "warning",
            "Recent vzdump task failures reported",
            f"{len(errors)} failed task(s) in limited history; inspect individual exitstatus",
            [tasks_rec["id"]], "backup"))
    if not successes:
        found.append(_finding("BACKUP_RECENT_SUCCESS_UNVERIFIED", "unknown",
            "Recent successful vzdump task not verified",
            "No explicit OK result found in collected task window; not proof that backups do not exist",
            [tasks_rec["id"]], "backup"))
    return found


def security_checks(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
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
            guest_checks(collector.guests) + backup_checks(records, collector.guests) +
            security_checks(records) + runtime_checks(records))
