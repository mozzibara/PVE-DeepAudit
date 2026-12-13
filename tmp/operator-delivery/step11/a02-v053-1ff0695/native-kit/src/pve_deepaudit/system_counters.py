"""Bounded Linux /proc/net/dev and /proc/diskstats read-only counter snapshots.

Counter differences are computed offline between saved reports only and never
assert bandwidth utilization or physical disk attribution without stable IDs.
"""
from __future__ import annotations
import re
from typing import Any


def _parse_num(fields: list[str], index: int) -> int | None:
    if len(fields) <= index or not re.fullmatch(r"[0-9]{1,20}", fields[index]):
        return None
    return int(fields[index])


def counter_snapshot(records: dict[str, dict[str, Any]],
                     disks: list[dict[str, Any]]) -> dict[str, Any]:
    network = records.get("host-netdev")
    diskstat = records.get("host-diskstats")
    evidence = [x["id"] for x in (network, diskstat)
                if isinstance(x, dict) and x.get("id")]
    result: dict[str, Any] = {
        "status": "unavailable", "interfaces": {}, "disks": {}, "evidence_ids": evidence,
        "scope": "local Linux cumulative counters; traffic direction and disk IO only",
    }
    if network and network.get("status") == "ok" and not network.get("truncated"):
        for line in network.get("_stdout", "").splitlines()[2:]:
            if ":" not in line:
                continue
            name, cells = line.split(":", 1)
            name = name.strip()
            fields = cells.split()
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}", name):
                continue
            readings = [_parse_num(fields, i) for i in (0, 2, 8, 10)]
            if all(x is not None for x in readings) and len(result["interfaces"]) < 512:
                result["interfaces"][name] = dict(zip(
                    ("rx_bytes", "rx_errors", "tx_bytes", "tx_errors"), readings))
    identity = {str(x["device"]).removeprefix("/dev/"): x["identity"]
                for x in disks
                if isinstance(x, dict) and x.get("identity_confidence") in ("wwn", "serial")
                and isinstance(x.get("device"), str)
                and isinstance(x.get("identity"), str)}
    if diskstat and diskstat.get("status") == "ok" and not diskstat.get("truncated"):
        for line in diskstat.get("_stdout", "").splitlines():
            fields = line.split()
            if len(fields) < 14 or fields[2] not in identity:
                continue
            name = identity[fields[2]]
            if name in result["disks"]:
                continue
            values = [_parse_num(fields, i) for i in (3, 5, 7, 9)]
            if all(x is not None for x in values) and len(result["disks"]) < 512:
                result["disks"][name] = dict(zip(
                    ("read_ios", "read_sectors_512", "write_ios", "write_sectors_512"), values))
    if result["interfaces"] or result["disks"]:
        result["status"] = "partial"
    if (network and network.get("status") == "ok" and not network.get("truncated") and
            diskstat and diskstat.get("status") == "ok" and not diskstat.get("truncated")
            and result["interfaces"]):
        result["status"] = "observed"
    return result


def counter_coverage(snapshot: dict[str, Any],
                     records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Count semantically parsed counter channels, not command exit statuses.

    'complete' means two bounded families have at least one validated
    measured key; it is not proof every disk/NIC is visible or rate-safe.
    """
    def present(group: str, keys: tuple[str, ...]) -> bool:
        rows = snapshot.get(group)
        return (isinstance(rows, dict) and any(
            isinstance(row, dict) and all(
                type(row.get(key)) is int and 0 <= row[key] <= 2**64
                for key in keys)
            for row in rows.values()))
    state = snapshot.get("status")
    observed_net = (state in ("observed", "partial")
                    and present("interfaces", ("rx_bytes", "rx_errors",
                                               "tx_bytes", "tx_errors")))
    observed_disk = (state in ("observed", "partial")
                     and present("disks", ("read_ios", "read_sectors_512",
                                            "write_ios", "write_sectors_512")))
    successes = int(observed_net) + int(observed_disk)
    return {
        "status": ("complete" if successes == 2
                   else "partial" if successes else "unavailable"),
        "successful": successes, "attempted": 2,
        "evidence_ids": [
            records[key]["id"] for key in ("host-netdev", "host-diskstats")
            if isinstance(records.get(key), dict)
            and isinstance(records[key].get("id"), str)
        ],
        "scope": ("observed-keys-only-cumulative-counters-no-global-NIC-disk-"
                  "visibility-or-rate-proof"),
    }
