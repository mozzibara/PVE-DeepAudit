"""Portable, redacted, comparable health metrics extracted from collected evidence."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from .smart_state import smart_exit_bits, is_explicit_standby
from .smart_attribute_assurance import project_ata_attribute_details, project_selftest_history


ATA_TRACKED_IDS = {5, 9, 12, 187, 188, 197, 198, 199}


def _obj(rec: dict[str, Any] | None) -> dict[str, Any] | None:
    if not rec or rec.get("truncated"):
        return None
    try:
        value = json.loads(rec.get("_stdout", ""))
        return value if isinstance(value, dict) else None
    except (TypeError, ValueError):
        return None


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError, OverflowError):
        return None


def _canonical_wwn(value: Any) -> str | None:
    """Only full 64-/128-bit identifiers qualify for stable WWN matching."""
    if not isinstance(value, str):
        return None
    normalized = value.lower().strip()
    if normalized.startswith("0x"):
        normalized = normalized[2:]
    if re.fullmatch(r"(?:[0-9a-f]{16}|[0-9a-f]{32})", normalized) and any(
            c != "0" for c in normalized):
        return normalized
    return None


def _smart_wwn(raw: dict[str, Any] | None) -> str | None:
    """Assemble smartctl's ATA WWN from NAA + OUI + ID, never ID alone."""
    wwn = raw.get("wwn") if isinstance(raw, dict) else None
    if not isinstance(wwn, dict):
        return None
    naa, oui, identifier = (wwn.get("naa"), wwn.get("oui"), wwn.get("id"))
    if any(type(x) is not int for x in (naa, oui, identifier)):
        return None
    if not (1 <= naa <= 6 and 0 <= oui < 2 ** 24 and 0 <= identifier < 2 ** 36):
        return None
    return _canonical_wwn(f"{naa:01x}{oui:06x}{identifier:09x}")


def disk_metrics(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    lsblk = _obj(records.get("lsblk"))
    if not lsblk:
        return devices
    disks = lsblk.get("blockdevices", [])
    if not isinstance(disks, list):
        return devices
    for dev in disks:
        if not isinstance(dev, dict) or dev.get("type") != "disk":
            continue
        name = dev.get("name", "")
        if not isinstance(name, str) or not re.fullmatch(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", name):
            continue
        current = records.get("smart-" + name)
        sat = records.get("smart-sat-" + name)
        raw = _obj(current)
        alternate = _obj(sat)
        primary_exit = _int(current.get("returncode")) if current else None
        alternate_exit = _int(sat.get("returncode")) if sat else None
        alternate_usable = bool(alternate and sat and sat.get("status") in ("ok", "error")
                                and not sat.get("truncated") and
                                (alternate_exit is None or not (alternate_exit & 0x03)))
        if alternate_usable and (
                not raw or not isinstance(raw.get("smart_status"), dict) or
                (primary_exit is not None and primary_exit & 0x03)):
            raw = alternate
            current = sat
        serial = (str(raw.get("serial_number") or "") if isinstance(raw, dict) else "")
        serial = serial.strip() or str(dev.get("serial") or "").strip()
        if serial.lower() in ("unknown", "none", "n/a", "null"):
            serial = ""
        wwn = _canonical_wwn(dev.get("wwn")) or _smart_wwn(raw)
        stable = (("wwn-sha256:", wwn) if wwn else
                  ("serial-sha256:", serial) if serial else None)
        model = ((str(raw.get("model_name") or raw.get("scsi_model_name") or "")
                  if isinstance(raw, dict) else "") or str(dev.get("model") or ""))
        entry: dict[str, Any] = {
            "device": f"/dev/{name}",
            "identity": (stable[0] + hashlib.sha256(stable[1].encode()).hexdigest()[:24]
                         if stable else "device:" + name),
            "identity_confidence": "wwn" if wwn else "serial" if serial else "path-only",
            "identity_secondary": (
                "model-serial-sha256:" + hashlib.sha256(
                    (model.casefold().strip() + "\\0" + serial.casefold().strip()).encode()).hexdigest()[:24]
                if model.strip() and serial else None),
            "model": model[:120], "transport": str(dev.get("tran") or "unknown"),
            "size_bytes": _int(dev.get("size")),
            "evidence_id": current.get("id") if current else (records["lsblk"]["id"]),
            "smart_status": "unknown", "ata_attributes": {}, "ata_attribute_details": {},
            "selftest_history": {"status": "unknown", "previous_failures": None},
            "nvme": {},
            "scsi": {}, "smart_protocol": "unknown", "firmware": "",
        }
        if isinstance(raw, dict):
            smartdev = raw.get("device")
            if isinstance(smartdev, dict):
                entry["smart_protocol"] = str(smartdev.get("protocol") or smartdev.get("type") or "unknown")[:40]
            entry["firmware"] = str(raw.get("firmware_version") or "")[:80]
            for src, field in (("rotation_rate", "rotation_rpm"),
                               ("power_cycle_count", "power_cycle_count"),
                               ("logical_block_size", "logical_block_bytes"),
                               ("physical_block_size", "physical_block_bytes")):
                number = _int(raw.get(src))
                if number is not None:
                    entry[field] = number
            status = raw.get("smart_status", {})
            exit_bits = smart_exit_bits(raw, current.get("returncode") if current else None)
            if is_explicit_standby(raw) and not (
                    isinstance(status, dict) and isinstance(status.get("passed"), bool)):
                entry["smart_status"] = "standby"
            elif exit_bits is not None and exit_bits & 0x03:
                entry["smart_status"] = "unavailable"
            elif isinstance(status, dict) and isinstance(status.get("passed"), bool):
                entry["smart_status"] = "passed" if status["passed"] else "failed"
            table = raw.get("ata_smart_attributes", {})
            entry["selftest_history"] = project_selftest_history(raw)
            if isinstance(table, dict) and isinstance(table.get("table"), list):
                entry["ata_attribute_details"] = project_ata_attribute_details(table["table"])
                for a in table["table"]:
                    if not isinstance(a, dict) or _int(a.get("id")) not in ATA_TRACKED_IDS:
                        continue
                    number = _int(a.get("id"))
                    value = a.get("raw", {})
                    count = _int(value.get("value")) if isinstance(value, dict) else None
                    if count is not None:
                        entry["ata_attributes"][str(number)] = count
            nv = raw.get("nvme_smart_health_information_log", {})
            if isinstance(nv, dict):
                for key in ("media_errors", "percentage_used", "unsafe_shutdowns",
                            "num_err_log_entries", "data_units_read", "data_units_written",
                            "available_spare", "available_spare_threshold", "critical_warning",
                            "temperature", "power_on_hours"):
                    v = _int(nv.get(key))
                    if v is not None:
                        entry["nvme"][key] = v
            scsi_defects = _int(raw.get("scsi_grown_defect_list"))
            if scsi_defects is not None:
                entry["scsi"]["grown_defect_list"] = scsi_defects
            scsi_log = raw.get("scsi_error_counter_log")
            if isinstance(scsi_log, dict):
                for operation in ("read", "write", "verify"):
                    obj = scsi_log.get(operation)
                    if not isinstance(obj, dict):
                        continue
                    count = _int(obj.get("total_uncorrected_errors"))
                    if count is not None:
                        entry["scsi"][f"{operation}_uncorrected"] = count
            for key in ("temperature", "power_on_time"):
                data = raw.get(key, {})
                if isinstance(data, dict):
                    metric = "current" if key == "temperature" else "hours"
                    value = _int(data.get(metric))
                    if value is not None:
                        entry["temperature_c" if key == "temperature" else "power_on_hours"] = value
        devices.append(entry)
    # USB bridges can present the same fabricated serial number for both bays.
    # Do not merge SMART histories when identifiers collide inside one scan.
    collisions = {}
    for device in devices:
        if device["identity_confidence"] in ("wwn", "serial"):
            collisions[device["identity"]] = collisions.get(device["identity"], 0) + 1
    for device in devices:
        if collisions.get(device["identity"], 0) > 1:
            device["identity"] = "device:" + device["device"].removeprefix("/dev/")
            device["identity_confidence"] = "collision"
    return devices
