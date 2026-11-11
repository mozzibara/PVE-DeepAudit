"""Portable, redacted, comparable health metrics extracted from collected evidence."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any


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
        if alternate and (not raw or not isinstance(raw.get("smart_status"), dict)):
            raw = alternate
            current = sat
        serial = str(raw.get("serial_number", "") if isinstance(raw, dict) else "") or str(dev.get("serial") or "")
        wwn = str(raw.get("wwn", {}).get("id", "") if isinstance(raw, dict) and
                  isinstance(raw.get("wwn"), dict) else "") or str(dev.get("wwn") or "")
        stable = (("wwn-sha256:", wwn) if wwn else ("serial-sha256:", serial) if serial else None)
        model = str(raw.get("model_name", "") if isinstance(raw, dict) else "") or str(dev.get("model") or "")
        entry: dict[str, Any] = {
            "device": f"/dev/{name}",
            "identity": (stable[0] + hashlib.sha256(stable[1].encode()).hexdigest()[:24]
                         if stable else "device:" + name),
            "identity_confidence": "wwn" if wwn else "serial" if serial else "path-only",
            "model": model[:120], "transport": str(dev.get("tran") or "unknown"),
            "size_bytes": _int(dev.get("size")),
            "evidence_id": current.get("id") if current else (records["lsblk"]["id"]),
            "smart_status": "unknown", "ata_attributes": {}, "nvme": {},
        }
        if isinstance(raw, dict):
            status = raw.get("smart_status", {})
            if isinstance(status, dict) and isinstance(status.get("passed"), bool):
                entry["smart_status"] = "passed" if status["passed"] else "failed"
            table = raw.get("ata_smart_attributes", {})
            if isinstance(table, dict) and isinstance(table.get("table"), list):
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
                            "available_spare", "available_spare_threshold", "critical_warning",
                            "temperature", "power_on_hours"):
                    v = _int(nv.get(key))
                    if v is not None:
                        entry["nvme"][key] = v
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
