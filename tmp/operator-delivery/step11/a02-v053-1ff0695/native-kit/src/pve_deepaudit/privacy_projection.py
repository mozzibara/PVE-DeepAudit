"""Pre-persistence source projections for sensitive PVE/host evidence.

The scan-local HMAC key never enters EvidenceStore. The collector may retain a
bounded raw value in process memory for existing topology/backup/SMART rules;
every persisted stdout passes a fail-closed source allowlist first.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
from typing import Any

_DISK = re.compile(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)\Z")
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+/-]{0,119}\Z")
_GUEST_DISK = re.compile(r"(?:scsi|sata|virtio|ide|mp|unused)[0-9]{1,3}|rootfs|efidisk0|tpmstate0\Z")
_NET = re.compile(r"net[0-9]{1,3}\Z")
_VOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}:[^\s,]{1,300}\Z")
_STANDARD_MOUNTS = {"/", "/boot", "/boot/efi", "/proc", "/sys", "/dev", "[SWAP]"}
_NUMERICS = ("rotation_rate", "power_cycle_count", "logical_block_size",
             "physical_block_size", "scsi_grown_defect_list")
_NVME = ("media_errors", "percentage_used", "unsafe_shutdowns",
         "num_err_log_entries", "data_units_read", "data_units_written",
         "available_spare", "available_spare_threshold", "critical_warning",
         "temperature", "power_on_hours")
_SCALAR_CONFIG = {"onboot", "unprivileged", "agent", "features", "ostype",
                  "lock", "startup", "backup", "hookscript", "tags"}
_STORAGE_OPTS = {"backup", "ro", "size", "replicate", "discard", "cache",
                 "ssd", "aio", "iothread", "mbps", "mbps_rd", "mbps_wr", "quota",
                 "acl", "mountoptions"}
_CONFIG_TOGGLES = {"backup", "ro", "replicate", "discard", "ssd", "iothread",
                   "quota", "acl"}
_JOB_FIELDS = {"all", "enabled", "disable", "schedule",
               "next-run", "repeat-missed", "maxfiles", "selection-mode",
               "prune-backups", "starttime", "dow", "compress", "mode",
               "mailnotification", "remove"}
_JOB_IDENTIFIERS = {"id", "storage", "pool", "node"}


def token(secret: bytes, domain: str, value: str, *, length: int = 32) -> str:
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("Independent per-scan HMAC secret is required")
    return hmac.new(secret, (domain + "\0" + value).encode("utf-8"),
                    hashlib.sha256).hexdigest()[:length]


def _json(raw: str, *, limit: int = 120000) -> Any:
    if not isinstance(raw, str) or len(raw) > limit:
        raise ValueError("Oversized source response")
    return json.loads(raw)


def _number(value: Any) -> int | None:
    if type(value) is int and 0 <= value <= 2 ** 64 - 1:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        parsed = int(value)
        return parsed if parsed <= 2 ** 64 - 1 else None
    return None


def _simple(value: Any, *, limit: int = 120) -> str | None:
    return value[:limit] if isinstance(value, str) and len(value) <= limit and (
        _SAFE_NAME.fullmatch(value) is not None) else None


def _id(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if stripped and stripped.lower() not in (
        "unknown", "none", "null", "n/a", "0", "0000000000000000") and len(stripped) <= 240 else None


def _wwn(raw: Any) -> str | None:
    if isinstance(raw, dict):
        nums = [raw.get(x) for x in ("naa", "oui", "id")]
        if all(type(n) is int for n in nums):
            naa, oui, val = nums
            if 1 <= naa <= 6 and 0 <= oui < 2**24 and 0 <= val < 2**36:
                raw = f"{naa:01x}{oui:06x}{val:09x}"
    if not isinstance(raw, str):
        return None
    val = raw.strip().lower().removeprefix("0x")
    return val if re.fullmatch(r"(?:[0-9a-f]{16}|[0-9a-f]{32})", val) and int(val, 16) else None


def project_lsblk(raw: str, secret: bytes) -> str | None:
    """Allowlisted lsblk disk tree; serial/WWN and nonstandard mounts are HMACed."""
    try:
        obj = _json(raw)
        rows = obj.get("blockdevices") if isinstance(obj, dict) else None
        if not isinstance(rows, list) or len(rows) > 512:
            return None

        budget = [0]
        def walk(d: Any, depth: int) -> dict[str, Any]:
            budget[0] += 1
            if depth > 6 or budget[0] > 2048 or not isinstance(d, dict):
                raise ValueError("Invalid block-device graph")
            name = d.get("name")
            kind = d.get("type")
            if not isinstance(name, str) or not re.fullmatch(
                    r"[A-Za-z0-9_.+-]{1,63}", name):
                raise ValueError("Untrusted block-device name")
            if not isinstance(kind, str) or not re.fullmatch(
                    r"[a-z0-9_-]{1,24}", kind):
                raise ValueError("Untrusted block-device kind")
            out: dict[str, Any] = {"name": name, "type": kind}
            for key in ("size", "rm", "ro"):
                number = _number(d.get(key))
                if number is not None:
                    out[key] = number
            for key in ("fstype", "tran", "pkname"):
                simple = _simple(d.get(key))
                if simple:
                    out[key] = simple
            model = _simple(d.get("model"))
            if model:
                out["model"] = model
            for key in ("serial", "wwn"):
                value = _wwn(d.get(key)) if key == "wwn" else _id(d.get(key))
                if value:
                    out[key + "_hmac"] = token(secret, key, value)
            mount = d.get("mountpoint")
            if isinstance(mount, str) and mount:
                out["mountpoint"] = mount if mount in _STANDARD_MOUNTS else (
                    "mount-hmac:" + token(secret, "mount", mount))
            children = d.get("children")
            if children is not None:
                if not isinstance(children, list) or len(children) > 512:
                    raise ValueError("Invalid lsblk children")
                out["children"] = [walk(child, depth + 1) for child in children]
            return out
        return json.dumps({"blockdevices": [walk(d, 0) for d in rows]},
                          separators=(",", ":"))
    except (TypeError, ValueError, OverflowError):
        return None


def project_smartctl(raw: str, secret: bytes) -> str | None:
    """Numerical SMART evidence; never persist serial, WWN, log strings or commands."""
    try:
        data = _json(raw)
        if not isinstance(data, dict):
            return None
        out: dict[str, Any] = {}
        for key in ("serial_number",):
            identity = _id(data.get(key))
            if identity:
                out["serial_hmac"] = token(secret, "serial", identity)
        wwn = _wwn(data.get("wwn"))
        if wwn:
            out["wwn_hmac"] = token(secret, "wwn", wwn)
        for key in ("model_name", "scsi_model_name", "firmware_version"):
            value = _simple(data.get(key))
            if value:
                out[key] = value
        dev = data.get("device")
        if isinstance(dev, dict):
            out["device"] = {k: v for k in ("protocol", "type")
                             if (v := _simple(dev.get(k), limit=40))}
        sc = data.get("smartctl")
        if isinstance(sc, dict):
            status = _number(sc.get("exit_status"))
            if status is not None and status <= 255:
                out["smartctl"] = {"exit_status": status}
        power = data.get("power_mode")
        if isinstance(power, dict) and power.get("is_standby") is True:
            out["power_mode"] = {"is_standby": True}
        if isinstance(sc, dict) and not out.get("power_mode"):
            messages = sc.get("messages")
            if isinstance(messages, list):
                for msg in messages[:30]:
                    line = msg.get("string") if isinstance(msg, dict) else ""
                    if isinstance(line, str) and re.search(
                            r"(?i)\b(?:device|drive)\s+is\s+in\s+STANDBY\s+mode\b", line):
                        out["power_mode"] = {"is_standby": True}
                        break
        status = data.get("smart_status")
        if isinstance(status, dict) and type(status.get("passed")) is bool:
            out["smart_status"] = {"passed": status["passed"]}
        for key in _NUMERICS:
            num = _number(data.get(key))
            if num is not None:
                out[key] = num
        for key, field in (("temperature", "current"), ("power_on_time", "hours")):
            obj = data.get(key)
            if isinstance(obj, dict) and (num := _number(obj.get(field))) is not None:
                out[key] = {field: num}
        nv = data.get("nvme_smart_health_information_log")
        if isinstance(nv, dict):
            out["nvme_smart_health_information_log"] = {
                key: num for key in _NVME
                if (num := _number(nv.get(key))) is not None}
        scsi = data.get("scsi_error_counter_log")
        if isinstance(scsi, dict):
            out["scsi_error_counter_log"] = {
                op: {"total_uncorrected_errors": num}
                for op in ("read", "write", "verify")
                if isinstance(scsi.get(op), dict)
                and (num := _number(scsi[op].get("total_uncorrected_errors"))) is not None}
        ata = data.get("ata_smart_attributes")
        if isinstance(ata, dict):
            rows = ata.get("table")
            if not isinstance(rows, list) or len(rows) > 256:
                return None
            table = []
            for row in rows:
                if not isinstance(row, dict):
                    return None
                entry: dict[str, Any] = {
                    k: n for k in ("id", "value", "worst", "thresh")
                    if (n := _number(row.get(k))) is not None}
                if "id" not in entry or not 1 <= entry["id"] <= 255:
                    return None
                failed = row.get("when_failed")
                if isinstance(failed, str) and failed.lower() in (
                        "now", "past", "in_the_past", "failing_now", "-"):
                    entry["when_failed"] = failed.lower()
                rawnum = row.get("raw")
                if isinstance(rawnum, dict) and (n := _number(rawnum.get("value"))) is not None:
                    entry["raw"] = {"value": n}
                table.append(entry)
            out["ata_smart_attributes"] = {"table": table}
        tests = data.get("ata_smart_self_test_log")
        if isinstance(tests, dict):
            standard = tests.get("standard")
            rows = standard.get("table") if isinstance(standard, dict) else None
            if rows is not None:
                if not isinstance(rows, list) or len(rows) > 256:
                    return None
                projected = []
                for row in rows:
                    state = row.get("status") if isinstance(row, dict) else None
                    val = state.get("string") if isinstance(state, dict) else None
                    if not isinstance(val, str):
                        return None
                    known = ("Completed: read failure", "Completed: unknown failure",
                             "Completed: electrical failure", "Completed without error")
                    outcome = next((name for name in known if name.lower() in val.lower()), "other")
                    projected.append({"status": {"string": outcome}})
                out["ata_smart_self_test_log"] = {"standard": {"table": projected}}
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None



def project_udev(raw: str, secret: bytes) -> str | None:
    """Preserve transport/driver observations without ID_SERIAL/ID_PATH leakage."""
    if not isinstance(raw, str) or len(raw) > 120000:
        return None
    rows = raw.splitlines()
    if len(rows) > 2500:
        return None
    result = {}
    for line in rows:
        name, sep, value = line.partition("=")
        if not sep or len(name) > 80 or len(value) > 2048:
            continue
        if name == "ID_PATH" and value:
            result["ID_PATH_HMAC"] = token(secret, "udev-path", value)
        elif name in ("ID_BUS", "ID_USB_DRIVER"):
            if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.+-]{1,40}", value):
                result[name] = value
        elif name == "ID_USB_INTERFACES":
            if re.fullmatch(r"(?::[0-9a-fA-F]{6}){1,20}:?", value):
                result[name] = value[:140]
        elif name in ("ID_SERIAL", "ID_SERIAL_SHORT", "ID_WWN") and value:
            result[name + "_HMAC"] = token(secret, name, value)
    return "\n".join(key + "=" + str(result[key]) for key in sorted(result))


def project_node_disks(raw: str, secret: bytes) -> str | None:
    """PVE node disk GET has direct serial numbers, paths and model labels."""
    try:
        body = _json(raw)
        if isinstance(body, dict) and set(body) == {"data"}:
            body = body["data"]
        if not isinstance(body, list) or len(body) > 512:
            return None
        out = []
        for row in body:
            if not isinstance(row, dict):
                return None
            record = {}
            for key in ("type", "model", "vendor", "health"):
                value = _simple(row.get(key))
                if value:
                    record[key] = value
            for key in ("size", "wearout", "rpm"):
                value = _number(row.get(key))
                if value is not None:
                    record[key] = value
            path = row.get("devpath")
            if isinstance(path, str) and re.fullmatch(
                    r"/dev/(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", path):
                record["devpath"] = path
            for key in ("serial", "wwn"):
                val = _id(row.get(key))
                if val:
                    record[key + "_hmac"] = token(secret, key, val)
            out.append(record)
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_nvme_cli(raw: str, secret: bytes) -> str | None:
    """Permit only numeric CLI smart-log counters; no device headers or ID text."""
    if not isinstance(raw, str) or len(raw) > 120000:
        return None
    fields = {"critical_warning", "temperature", "available_spare",
              "available_spare_threshold", "percentage_used", "data_units_read",
              "data_units_written", "host_read_commands", "host_write_commands",
              "controller_busy_time", "power_cycles", "power_on_hours",
              "unsafe_shutdowns", "media_errors", "num_err_log_entries"}
    out = {}
    for line in raw.splitlines()[:2000]:
        key, sep, value = line.partition(":")
        key = key.strip().lower()
        if not sep or key not in fields:
            continue
        clean = value.strip().replace(",", "")
        match = re.fullmatch(r"([0-9]{1,20})(?:\s*(?:K|C|%))?", clean)
        if match and (num := _number(match.group(1))) is not None:
            out[key] = num
    return json.dumps({"counters": out, "scope": "numeric-nvme-cli-only"},
                      separators=(",", ":"))


def _hmac_selector(value: str, secret: bytes) -> str:
    if value.startswith("/dev/"):
        return "/dev/by-hmac/" + token(secret, "device-path", value)
    if value.startswith("/"):
        return "/by-hmac/" + token(secret, "bind-path", value)
    if _VOL.fullmatch(value):
        storage, _ = value.split(":", 1)
        return storage + ":volume-hmac-" + token(secret, "volume", value, length=64)
    return "selector-hmac:" + token(secret, "opaque-selector", value)


def project_guest_config(raw: str, secret: bytes) -> str | None:
    """PVE VM/LXC allowed config, immutable drive selectors and path hashes."""
    try:
        obj = _json(raw)
        if isinstance(obj, dict) and set(obj) == {"data"}:
            obj = obj["data"]
        if not isinstance(obj, dict) or len(obj) > 1024:
            return None
        out: dict[str, Any] = {}
        for key, value in obj.items():
            if not isinstance(key, str) or len(key) > 64:
                return None
            if key in _SCALAR_CONFIG:
                if key in ("hookscript", "tags"):
                    if isinstance(value, str) and value:
                        out[key] = "value-hmac:" + token(secret, key, value)
                elif type(value) in (int, bool):
                    out[key] = value
                elif (val := _simple(value, limit=120)) is not None:
                    out[key] = val
                continue
            if _NET.fullmatch(key):
                if not isinstance(value, str) or len(value) > 1024:
                    return None
                parts = []
                for token_part in value.split(","):
                    part_key, sep, part_value = token_part.partition("=")
                    if not sep or part_key not in ("bridge", "tag", "firewall", "trunks", "type"):
                        continue
                    if re.fullmatch(r"[A-Za-z0-9_.:+; -]{1,120}", part_value):
                        parts.append(part_key + "=" + part_value)
                out[key] = ",".join(parts)
                continue
            if _GUEST_DISK.fullmatch(key):
                if not isinstance(value, str) or len(value) > 2048:
                    return None
                fields = value.split(",")
                selector = fields[0].strip()
                if not selector:
                    return None
                parts = [_hmac_selector(selector, secret)]
                for segment in fields[1:]:
                    option, sep, val = segment.partition("=")
                    if not sep or option not in _STORAGE_OPTS or len(val) > 128:
                        continue
                    if option in _CONFIG_TOGGLES and val not in ("0", "1"):
                        continue
                    if option in ("size", "mbps", "mbps_rd", "mbps_wr") and not re.fullmatch(
                            r"[0-9]{1,16}(?:[KMGTP])?", val):
                        continue
                    if option == "mountoptions":
                        continue
                    if not re.fullmatch(r"[A-Za-z0-9_.:/+-]{1,128}", val):
                        continue
                    parts.append(option + "=" + val)
                out[key] = ",".join(parts)
                continue
            if re.fullmatch(r"(?:hostpci|usb)[0-9]{1,3}", key):
                out[key] = "configured"
        return json.dumps(out, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError):
        return None


def project_backup_jobs(raw: str, secret: bytes) -> str | None:
    """Bounded PVE vzdump schedule fields; redact backup job/pool/storage IDs."""
    try:
        obj = _json(raw)
        if isinstance(obj, dict) and set(obj) == {"data"}:
            obj = obj["data"]
        if not isinstance(obj, list) or len(obj) > 500:
            return None
        rows = []
        for job in obj:
            if not isinstance(job, dict):
                return None
            out: dict[str, Any] = {}
            for field in _JOB_FIELDS:
                val = job.get(field)
                if type(val) is bool or type(val) is int:
                    out[field] = val
                elif isinstance(val, str) and len(val) <= 128 and re.fullmatch(
                        r"[A-Za-z0-9\s,:;._*\/+-]{0,128}", val):
                    out[field] = val
                elif field == "prune-backups" and isinstance(val, dict):
                    out[field] = {key: num for key, num_raw in val.items()
                                  if re.fullmatch(r"keep-(?:last|daily|weekly|monthly|yearly|hourly)", str(key))
                                  if (num := _number(num_raw)) is not None}
            for selector in ("vmid", "exclude"):
                val = job.get(selector)
                if isinstance(val, str) and val:
                    ids = re.split(r"[\s,;]+", val.strip())
                    if len(ids) > 256 or not all(re.fullmatch(r"[1-9][0-9]{0,9}", v) for v in ids):
                        return None
                    out[selector + "_hmac"] = [
                        token(secret, "backup-guest-id", v) for v in ids]
            for field in _JOB_IDENTIFIERS:
                val = job.get(field)
                if isinstance(val, str) and val:
                    out[field] = field + "-hmac:" + token(secret, "backup-" + field, val)
            rows.append(out)
        return json.dumps(rows, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError):
        return None



def project_storage_inventory(raw: str, source: str, secret: bytes) -> str | None:
    """Minimize PVE storage configuration and runtime storage list evidence.

    Raw storage names, hostnames, paths, SMB usernames, credentials and
    freeform settings remain transient. Observed metrics and explicit zero
    remain numeric; absent activation/disable flags stay omitted.
    """
    if source not in ("node-storage", "cluster-storage-config"):
        return None
    try:
        rows = _json(raw)
        if isinstance(rows, dict) and set(rows) == {"data"}:
            rows = rows["data"]
        if not isinstance(rows, list) or len(rows) > 1024:
            return None
        out = []
        safe_types = {"dir", "lvm", "lvmthin", "zfspool", "btrfs",
                      "nfs", "cifs", "pbs", "rbd", "cephfs", "iscsi",
                      "iscsidirect", "zfs", "glusterfs"}
        kinds = {"images", "rootdir", "vztmpl", "iso", "backup",
                 "snippets", "import"}
        for row in rows:
            if not isinstance(row, dict):
                return None
            name = row.get("storage")
            if not isinstance(name, str) or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name):
                return None
            projected = {"storage_hmac": token(secret, "pve-storage-id", name)}
            kind = row.get("type")
            projected["type"] = kind if kind in safe_types else "unknown"
            for key in ("active", "disable", "shared", "enabled"):
                if key not in row:
                    continue
                value = row[key]
                if type(value) is bool:
                    projected[key] = int(value)
                elif type(value) is int and value in (0, 1):
                    projected[key] = value
                elif isinstance(value, str) and value in ("0", "1"):
                    projected[key] = int(value)
            for key in ("used", "total", "avail", "maxdisk", "disk"):
                if key in row and (number := _number(row[key])) is not None:
                    projected[key] = number
            content = row.get("content")
            if isinstance(content, str) and len(content) <= 512:
                projected["content"] = ",".join(sorted(
                    set(x.strip() for x in content.split(",")) & kinds))
            out.append(projected)
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_guest_snapshot_list(raw: str, secret: bytes) -> str | None:
    """Preserve snapshot structure and timestamps, never user labels/notes."""
    try:
        rows = _json(raw)
        if isinstance(rows, dict) and set(rows) == {"data"}:
            rows = rows["data"]
        if not isinstance(rows, list) or len(rows) > 512:
            return None
        projected: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                return None
            name = row.get("name")
            if not isinstance(name, str) or not 1 <= len(name) <= 200:
                return None
            item: dict[str, Any] = {
                "is_current": name == "current",
            }
            if name != "current":
                item["name_hmac"] = token(secret, "pve-snapshot-name", name)
            parent = row.get("parent")
            if isinstance(parent, str) and parent:
                item["parent_hmac"] = token(secret, "pve-snapshot-name", parent)
            number = _number(row.get("snaptime"))
            if number is not None:
                item["snaptime"] = number
            if type(row.get("vmstate")) in (bool, int) and row["vmstate"] in (0, 1):
                item["vmstate"] = int(row["vmstate"])
            projected.append(item)
        return json.dumps(projected, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_network_metadata(raw: str, source: str) -> str | None:
    """Pre-persist projection for Linux ip JSON and PVE node-network GET.

    Active network addresses and MACs are needed by in-process topology
    analyses, but exposing them in a durable record is unnecessary. Only
    bounded source counts and structural signals survive.
    """
    if source not in ("ip-address", "ip-route", "ip-links", "node-network"):
        return None
    try:
        obj = _json(raw)
        if isinstance(obj, dict) and set(obj) == {"data"}:
            obj = obj["data"]
        if not isinstance(obj, list) or len(obj) > 4096:
            return None
        if any(not isinstance(row, dict) for row in obj):
            return None
        result: dict[str, Any] = {
            "items_observed": len(obj),
            "scope": "bounded-network-structural-metadata-no-addresses-or-names",
        }
        if source == "ip-route":
            result["default_routes_observed"] = sum(
                row.get("dst") in ("default", "0.0.0.0/0", "::/0")
                for row in obj)
        if source == "node-network":
            kinds = ("bridge", "bond", "vlan", "eth", "ovsbridge",
                     "ovsbond", "ovsport", "ovsintport")
            result["recognized_type_counts"] = {
                kind: sum(row.get("type") == kind for row in obj)
                for kind in kinds if any(row.get("type") == kind for row in obj)
            }
        return json.dumps(result, separators=(",", ":"))
    except (TypeError, ValueError, OverflowError):
        return None


def project_cluster_resources(raw: str, secret: bytes) -> str | None:
    """Minimize ACL-visible VM/LXC inventory before writing any evidence.

    VM IDs, kind and recognized runtime status remain structural evidence.
    Human-assigned guest names, pool IDs, notes, tags and unexpected API
    fields never persist. The original source is kept process-local for
    inventory reconciliation and other existing analyzers.
    """
    try:
        rows = _json(raw)
        if isinstance(rows, dict) and set(rows) == {"data"}:
            rows = rows["data"]
        if not isinstance(rows, list) or len(rows) > 4096:
            return None
        out: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                return None
            kind = row.get("type")
            vmid = row.get("vmid")
            if kind not in ("qemu", "lxc"):
                return None
            if type(vmid) is int:
                vmid = str(vmid)
            if not isinstance(vmid, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", vmid):
                return None
            item: dict[str, Any] = {"type": kind, "vmid": int(vmid)}
            state = row.get("status")
            item["status"] = (state if state in ("running", "stopped",
                  "paused", "suspended") else "unknown")
            if "name" in row and isinstance(row["name"], str) and row["name"]:
                item["name_hmac"] = token(secret, "guest-inventory-name", row["name"])
            out.append(item)
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_backup_policy(raw: str, secret: bytes) -> str | None:
    """PVE not-backed-up list: keep type and HMAC VMID only."""
    try:
        obj = _json(raw)
        if isinstance(obj, dict) and set(obj) == {"data"}:
            obj = obj["data"]
        if not isinstance(obj, list) or len(obj) > 2000:
            return None
        out = []
        for row in obj:
            if not isinstance(row, dict):
                return None
            kind = row.get("type")
            vmid = row.get("vmid")
            if kind not in ("qemu", "lxc"):
                return None
            if type(vmid) is int:
                vmid = str(vmid)
            if not isinstance(vmid, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", vmid):
                return None
            out.append({"type": kind, "vmid_hmac": token(secret, "backup-guest-id", vmid)})
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError):
        return None


def project_task_log_events(raw: str, secret: bytes) -> str | None:
    """Convert pre-minimized vzdump task log lines to HMAC guest evidence.

    This accepts ONLY the output of _safe_task_detail; no raw PVE log text.
    The process-only copy retains the bounded machine-readable VMID for
    deterministic guest failure classification.
    """
    try:
        obj = _json(raw, limit=120000)
        if not isinstance(obj, list) or len(obj) > 128:
            return None
        out = []
        regex = re.compile(
            r"(Finished Backup of|Backup of) (VM|CT) ([1-9][0-9]{0,9})( failed)?\Z")
        for row in obj:
            if not isinstance(row, dict) or not isinstance(row.get("t"), str):
                return None
            m = regex.fullmatch(row["t"])
            if m is None:
                return None
            verb, kind, vmid, failure = m.groups()
            if verb == "Backup of" and failure != " failed":
                return None
            if verb == "Finished Backup of" and failure:
                return None
            out.append({
                "guest_hmac": token(secret, "backup-guest-id", vmid),
                "kind": "qemu" if kind == "VM" else "lxc",
                "outcome": "failed" if failure else "finished",
            })
        return json.dumps(out, separators=(",", ":"))
    except (ValueError, TypeError):
        return None


def _mask_string(value: str, secret: bytes) -> str:
    # Direct-by-id serials and nonstandard user/guest filesystem paths should
    # not be written into rendered Markdown/HTML/JSON via derived findings.
    parts = (
        r"/dev/disk/by-id/[A-Za-z0-9_.:+/-]{4,240}",
        r"/(?:mnt|media|srv|home|tank)/[A-Za-z0-9_.+/:-]{2,240}",
    )
    for regex in parts:
        value = re.sub(regex, lambda m: "path-hmac:" + token(
            secret, "reported-path", m.group(0)), value)
    return value


def project_portable_report(report: dict[str, Any], secret: bytes,
                            sensitive_values: dict[str, str] | None = None,
                            *, trusted_manifest: list[dict[str, Any]] | None = None
                            ) -> dict[str, Any]:
    """Project derived report paths/IDs without modifying live scan analysis.

    Raw runtime records are discarded when the process exits; only this
    privacy-reduced report and source-specific projected evidence persist.
    """
    # The in-process EvidenceStore manifest is already source-minimized.
    # A private selector can coincidentally equal a static evidence label.
    # Never run broad selector substitution over that equality link.
    # Only the exact, separate store snapshot supplied by the producer is
    # eligible; an untrusted report alone cannot request this exemption.
    if trusted_manifest is not None and (
            not isinstance(trusted_manifest, list) or
            report.get("evidence_manifest") != trusted_manifest):
        raise ValueError("Trusted manifest differs before privacy projection")
    result = copy.deepcopy(report)
    if trusted_manifest is not None:
        result.pop("evidence_manifest")
    identity_substitutions: dict[str, str] = {}
    # Hostnames appear both in the command collection view and in derived
    # topology/findings. They must not re-enter the portable report merely
    # because the command stdout was sealed at the evidence boundary.
    summary = result.get("summary")
    if isinstance(summary, dict):
        node = summary.get("node")
        if isinstance(node, str) and node:
            safe_node = "node-hmac:" + token(secret, "pve-node-name", node)
            identity_substitutions[node] = safe_node
            summary["node"] = safe_node
    for guest in result.get("summary", {}).get("guests", []):
        if not isinstance(guest, dict):
            continue
        cfg = guest.get("config")
        if isinstance(cfg, dict):
            projected = project_guest_config(json.dumps(cfg), secret)
            guest["config"] = json.loads(projected) if projected is not None else None
        name = guest.get("name")
        if isinstance(name, str) and name:
            guest["name"] = "guest-hmac:" + token(secret, "guest-name", name)
        snaps = guest.get("snapshots")
        if isinstance(snaps, list):
            for item in snaps:
                if isinstance(item, dict):
                    for field in ("name", "description"):
                        val = item.get(field)
                        if isinstance(val, str) and val:
                            item[field] = "snapshot-hmac:" + token(
                                secret, field, val)
    for disk in result.get("metrics", {}).get("disks", []):
        if not isinstance(disk, dict):
            continue
        for field in ("identity", "identity_secondary"):
            old = disk.get(field)
            if isinstance(old, str) and old.startswith(
                    ("wwn-sha256:", "serial-sha256:", "model-serial-sha256:")):
                prefix = old.split(":", 1)[0].replace("-sha256", "-hmac")
                converted = prefix + ":" + token(secret, field, old)
                identity_substitutions[old] = converted
                disk[field] = converted
                disk["cross_run_identity_comparable"] = False
    topo = result.get("topology")
    if isinstance(topo, dict):
        for item in topo.get("nodes", []):
            if isinstance(item, dict):
                mount = item.get("mountpoint")
                if isinstance(mount, str) and mount and mount not in _STANDARD_MOUNTS:
                    item["mountpoint"] = "mount-hmac:" + token(secret, "mount", mount)
                path_hash = item.get("physical_path_hash")
                if isinstance(path_hash, str) and path_hash:
                    item["physical_path_hash"] = "udev-path-hmac:" + token(
                        secret, "physical-path-digest", path_hash)
                for key in ("identity", "identity_secondary"):
                    value = item.get(key)
                    if isinstance(value, str) and value.startswith(
                            ("serial-sha256:", "wwn-sha256:", "model-serial-sha256:")):
                        if value not in identity_substitutions:
                            prefix = value.split(":", 1)[0].replace("-sha256", "-hmac")
                            identity_substitutions[value] = prefix + ":" + token(
                                secret, key, value)
                        item[key] = identity_substitutions[value]
    combined_values = dict(sensitive_values or {})
    combined_values.update(identity_substitutions)
    masks = [(raw, hashed) for raw, hashed in combined_values.items()
             if isinstance(raw, str) and len(raw) >= 4 and
             isinstance(hashed, str) and hashed]
    masks.sort(key=lambda item: len(item[0]), reverse=True)
    def visit(obj: Any, depth: int = 0) -> Any:
        if depth > 32:
            return None
        if isinstance(obj, dict):
            return {k: visit(v, depth + 1) for k, v in obj.items()
                    if not str(k).startswith("_private")}
        if isinstance(obj, list):
            return [visit(item, depth + 1) for item in obj]
        if isinstance(obj, str):
            value = _mask_string(obj, secret)
            for raw, hashed in masks:
                if raw in value:
                    value = re.sub(
                        r"(?<![A-Za-z0-9_.-])" + re.escape(raw) + r"(?![A-Za-z0-9_.-])",
                        hashed, value)
            return value
        return obj
    result = visit(result)
    # Fail closed if any original sensitive selector survives in a portable
    # report. Do not silently truncate the substitution table and leak the
    # 257th pool, serial or volume when an installation grows.
    # Inspect actual JSON string values/keys rather than matching serialized
    # JSON bytes: a numeric-only serial may happen to equal an unrelated
    # SMART counter, or "null" a legitimate JSON keyword, neither of which
    # constitutes the original sensitive *string* being persisted.
    for raw, label in masks:
        pattern = re.compile(
            r"(?<![A-Za-z0-9_.-])" + re.escape(raw) + r"(?![A-Za-z0-9_.-])")
        def where(obj: Any, path: str = "report", depth: int = 0) -> str | None:
            if depth > 32:
                return None
            if isinstance(obj, str):
                return path if pattern.search(obj) else None
            if isinstance(obj, dict):
                for key, val in obj.items():
                    segment = str(key) if re.fullmatch(
                        r"[A-Za-z_][A-Za-z_0-9]{0,60}", str(key)) else "[dynamic]"
                    # /proc/diskstats keys are kernel device labels,
                    # never raw lsblk serial/WWN selectors. A coincidentally
                    # equal string cannot be treated as source-identifier
                    # leakage without breaking safe counter-rate analysis.
                    if (pattern.search(str(key)) and
                            path != "report.metrics.system_counters.disks"):
                        return path + ".[sensitive-key]"
                    located = where(val, path + "." + segment, depth + 1)
                    if located:
                        return located
            if isinstance(obj, list):
                for val in obj:
                    located = where(val, path + "[]", depth + 1)
                    if located:
                        return located
            return None
        leaked_path = where(result)
        if leaked_path:
            # Report schema path only: no private value or HMAC in exceptions.
            raise ValueError(
                "Portable report contains unminimized sensitive selector at " +
                leaked_path + " category=" +
                str(label.split("-hmac:", 1)[0])[:40])
    if trusted_manifest is not None:
        # Restore the verified source snapshot only after all broad masking
        # and leak checks. The final writer independently rechecks equality
        # and validates diagnostic enums; other report fields remain covered.
        result["evidence_manifest"] = copy.deepcopy(trusted_manifest)
    result["privacy_projection"] = {
        "mode": "pre-persistence-allowlist-and-per-run-hmac",
        "source_evidence_minimized": [
            "lsblk", "smartctl", "udev", "nvme-cli", "node-disks",
            "pve-guest-config", "pve-backup-jobs", "pve-backup-policy",
            "pve-task-index", "pve-task-log"
        ],
        "cross_run_serial_wwn_join_proven": False,
        "arbitrary_external_evidence_anonymity_proven": False,
    }
    return result
