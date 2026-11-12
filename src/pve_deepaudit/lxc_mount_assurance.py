"""Read-only LXC privilege and mount topology observations.

PVE LXC config's mpN first field can be a storage volume, a bind mount, or a
device mount. These are CONFIG observations only: effective host mounts,
idmapped permissions, ACLs and container escape are not established.
Raw source paths, mount targets, and guest names are never rendered.
"""
from __future__ import annotations

import re
from typing import Any

_MOUNT = re.compile(r"mp(?:[0-9]|[1-9][0-9]{1,2})\Z")
_STORE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}:.{1,300}\Z")
_SWITCH = {"0": False, "1": True}


def _mode(config: dict[str, Any]) -> str:
    value = config.get("unprivileged")
    if value is None:
        # PVE default mode is privileged, but absence may be due to a reduced
        # projection. Report as assumed rather than independently confirmed.
        return "default-unprivileged-not-observed"
    if type(value) is bool:
        return "unprivileged" if value else "privileged"
    if type(value) is int and value in (0, 1):
        return "unprivileged" if value == 1 else "privileged"
    if type(value) is str and value in ("0", "1"):
        return "unprivileged" if value == "1" else "privileged"
    return "unknown"


def _mount(value: Any) -> tuple[str, bool | None]:
    if not isinstance(value, str) or not value or len(value) > 500:
        return "unknown", None
    fields = value.split(",")
    if not fields or any(len(x) > 300 for x in fields):
        return "unknown", None
    source = fields[0].strip()
    if not source or any(ord(char) < 32 for char in source):
        return "unknown", None
    if source.startswith("/dev/"):
        kind = "device"
    elif source.startswith("/"):
        kind = "bind"
    elif _STORE.fullmatch(source):
        kind = "managed-volume"
    else:
        kind = "unknown"
    ro: bool | None = None
    seen_ro = False
    for part in fields[1:]:
        text = part.strip()
        if text.startswith("ro="):
            if seen_ro or text[3:] not in _SWITCH:
                return "unknown", None
            ro = _SWITCH[text[3:]]
            seen_ro = True
    return kind, ro


def inspect_lxc_config(guest: dict[str, Any]) -> dict[str, Any] | None:
    """Only already projected PVE guest config; never open host mount paths."""
    if not isinstance(guest, dict) or guest.get("type") != "lxc":
        return None
    vmid = str(guest.get("vmid", ""))
    if not re.fullmatch(r"[1-9][0-9]{1,9}", vmid):
        return None
    config = guest.get("config")
    if not isinstance(config, dict):
        return {
            "guest": f"lxc/{vmid}", "status": "unavailable",
            "mode": "unknown", "mounts": [], "evidence_ids": [
                guest["config_evidence"]] if isinstance(guest.get("config_evidence"), str) else [],
            "scope": "projected-config-only-no-effective-mount-proof",
        }
    keys = [key for key in sorted(config) if isinstance(key, str)
            and _MOUNT.fullmatch(key)]
    too_many = len(keys) > 100
    mounts = []
    for key in keys[:100]:
        kind, readonly = _mount(config[key])
        mounts.append({"key": key, "kind": kind, "readonly_configured": readonly})
    mode = _mode(config)
    incomplete = too_many or mode in (
        "unknown", "default-unprivileged-not-observed") or any(
            x["kind"] == "unknown" for x in mounts)
    return {
        "guest": f"lxc/{vmid}",
        "status": "partial" if incomplete else "observed-config",
        "mode": mode, "mounts": mounts,
        "mount_list_truncated": too_many,
        "evidence_ids": [guest["config_evidence"]] if isinstance(
            guest.get("config_evidence"), str) else [],
        "scope": "projected-config-only-no-effective-mount-proof",
    }


def lxc_mount_findings(guest: dict[str, Any]) -> list[dict[str, Any]]:
    info = inspect_lxc_config(guest)
    if info is None:
        return []
    ref = info["evidence_ids"]
    name = info["guest"]
    results = []

    def add(code: str, severity: str, title: str, message: str, target: str) -> None:
        results.append({
            "rule_id": code, "severity": severity, "title": title,
            "detail": message, "target": target, "evidence_ids": ref,
            "source": "native:deterministic",
        })

    if info["status"] == "unavailable":
        return []  # existing GUEST_CONFIG_UNKNOWN is authoritative
    mode = info["mode"]
    if mode == "unknown":
        add("LXC_PRIVILEGE_MODE_UNVERIFIED", "unknown",
            "LXC privilege mode cannot be classified",
            f"{name}: malformed projected privilege setting, no effective isolation claim", name)
    for mount in info["mounts"]:
        key, kind = mount["key"], mount["kind"]
        target = f"{name}/{key}"
        if kind == "unknown":
            add("LXC_MOUNT_TYPE_UNKNOWN", "unknown", "LXC mount type unverified",
                f"{target}: projected source is malformed/unsupported; mount rights unknown", target)
        elif kind == "device":
            add("LXC_DEVICE_MOUNT_CONFIGURED", "warning", "LXC device mount observed",
                f"{target}: device-backed mount configured; actual device access and host isolation unverified", target)
        elif kind == "bind" and mode == "privileged":
            add("LXC_PRIVILEGED_BIND_MOUNT", "warning",
                "Privileged LXC has an observed host bind mount",
                f"{target}: host bind source configured for privileged CT; real mount mode and escape are not proven", target)
        elif kind == "bind" and mode == "default-unprivileged-not-observed":
            add("LXC_BIND_PRIVILEGE_UNVERIFIED", "unknown",
                "LXC bind mount with implicit/default privilege mode",
                f"{target}: unprivileged omitted; privilege and runtime bind state require confirmation", target)
        if kind in ("bind", "device") and mount["readonly_configured"] is False:
            add("LXC_MOUNT_WRITE_CONFIGURED", "info",
                "LXC host-backed mount not configured read-only",
                f"{target}: ro=0 in CT config; effective mount permissions not checked", target)
    return results


def lxc_mount_inventory(guests: list[dict[str, Any]]) -> dict[str, Any]:
    """Bounded privacy-safe summary. No host paths, serials or guest names."""
    observations = []
    truncated = len(guests) > 1024
    for guest in guests[:1024]:
        info = inspect_lxc_config(guest)
        if info is not None:
            observations.append(info)
    return {
        "status": "partial" if truncated or any(
            x["status"] != "observed-config" for x in observations) else
                  "observed-config-only" if observations else "not-applicable",
        "guests": observations, "truncated": truncated,
        "scope": "PVE config snapshots; no effective mounts, idmap or actual isolation certification",
    }
