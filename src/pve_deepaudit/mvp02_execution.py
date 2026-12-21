"""C06 bounded execution and fixture harness with separate Native admission.

The worker boundary is separate from the supervising Python process. The
fixture-only process-group backend is explicitly NOT cgroup containment.
Native queries require the consumed Context, owned leaf and fixed projection.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import base64
import errno
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import time
import threading
from types import MappingProxyType
import uuid

from . import local_audit as raw
from .mvp02_scheduler import (
    NS, COLLECTION_SECONDS, BATCH_SECONDS, BATCH_CPU_SOFT_USEC, BATCH_CPU_HARD_USEC,
    SessionDeadline, FairPlan, Unit, _boottime_ns,
)

PROFILE = "mvp02-c06-fixture-v1"
LIMITS = MappingProxyType({"cpu.max": "25000 100000", "memory.high": "268435456",
    "memory.max": "536870912", "memory.swap.max": "0", "memory.oom.group": "1", "pids.max": "32"})
SEGMENT = 4 * 1024**2
RAW_CAP = 4 * 1024**3
DISK_CAP = 6 * 1024**3
OUTPUT_CAP = 16 * 1024**2
# Fixture-only encoded argv stays below Linux's 128 KiB per-argument bound.
FIXTURE_PAYLOAD_CAP = 64 * 1024
METADATA_RESERVE = 512 * 1024
PARENT = Path("/sys/fs/cgroup/pve-deepaudit-local")
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


# Existing local-only, non-activating storage vectors. UUIDs are not needed
# for the C06 structural observation; no physical membership is inferred.
P2_STORAGE = MappingProxyType({
    "zfs-datasets": ("personal-zfs-list", "zfs_datasets"),
    "dm-info": ("personal-dm-info", "device_mapper"),
    "dm-deps": ("personal-dm-deps", "device_mapper_dependencies"),
    "dm-status": ("personal-dm-status", "device_mapper_targets"),
})


# C06-only fixed observations; no filesystem activation, generic shell, or broad LVM scan.
P2_HOST_VECTORS = MappingProxyType({
    "p2-dmi": ("/usr/sbin/dmidecode", "--dev-mem", "/dev/null", "--type", "0,17"),
    "p2-pci": ("/usr/bin/lspci", "-A", "linux-sysfs", "-D", "-n", "-k"),
    "p2-usb-ids": ("/usr/bin/python3", "-I", "-B", "-c",
                   "from pve_deepaudit.mvp02_execution import _p2_usb_inventory_worker; _p2_usb_inventory_worker()"),
    "p2-sensors": ("/usr/bin/sensors", "-j"),
    "p2-zfs-properties": ("/usr/sbin/zfs", "list", "-H", "-p", "-t", "filesystem,volume",
                         "-o", "name,type,used,avail,refer,volsize,quota,reservation"),
    "p2-zfs-snapshots": ("/usr/sbin/zfs", "list", "-H", "-p", "-t", "snapshot",
                         "-o", "name,used,refer,creation"),
})
P2_HOST_TYPED = frozenset((*P2_HOST_VECTORS, "p2-zpool-status"))
P2_FREEBSD_TYPED = frozenset(("freebsd-process-names", "freebsd-listeners", "freebsd-interfaces",
    "freebsd-mountinfo", "freebsd-route", "freebsd-df", "freebsd-pf", "freebsd-userland"))


def _p2_init_kind(data):
    value = data.decode("ascii", "strict").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", value):
        raise ValueError("Unqualified init comm")
    return (value if value in ("systemd", "openrc-init", "init", "busybox", "runit", "s6-svscan") else "unknown") + "\n"


def _p2_uint(value, maximum=2**64-1):
    return type(value) is int and 0 <= value <= maximum


def _p2_num(text):
    if not re.fullmatch(r"[0-9]{1,20}", text) or int(text) >= 2**64:
        raise ValueError("Counter outside bound")
    return int(text)


def _p2_name(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:+@/-]{0,511}", value) is not None and all(
        part not in ("", ".", "..") for part in value.split("/"))


def _p2_host_typed(kind, data, *, projected=False):
    import math
    text = data.decode("ascii", "strict")
    if len(text) > PROJECTION_CAP:
        raise ValueError("P2 source cap")
    if projected:
        rows = json.loads(text, object_pairs_hook=raw._unique_pairs, parse_constant=raw._invalid_constant,
                          parse_float=raw._finite_float)
    elif kind == "p2-dmi":
        rows = []
        blocks = re.split(r"(?m)^Handle 0x[0-9A-Fa-f]{4}, DMI type (0|17), [0-9]+ bytes\s*$", text)
        for k, block in zip(blocks[1::2], blocks[2::2]):
            fields = {}
            for line in block.splitlines():
                key, sep, val = line.strip().partition(":")
                if sep and key in ("Version", "Release Date", "Size", "Speed", "Configured Memory Speed"):
                    if key in fields:
                        raise ValueError("Duplicate DMI field")
                    fields[key] = val.strip()
            if k == "0":
                version, date = fields.get("Version", ""), fields.get("Release Date", "")
                rows.append({"kind":"bios", "version":version if re.fullmatch(r"[A-Za-z0-9_.+ -]{1,64}", version) else None,
                             "date":date if re.fullmatch(r"[0-9]{2}/[0-9]{2}/[0-9]{4}", date) else None})
            else:
                size = fields.get("Size", "")
                m = re.fullmatch(r"([0-9]{1,10}) (kB|MB|GB|TB)", size)
                amount = 0 if size == "No Module Installed" else int(m[1])*1024**("kB MB GB TB".split().index(m[2])+1) if m else None
                speed = re.fullmatch(r"([0-9]{1,7}) (MT/s|MHz)", fields.get("Configured Memory Speed", fields.get("Speed", "")))
                rows.append({"kind":"memory-slot", "slot":sum(r["kind"]=="memory-slot" for r in rows), "size_bytes":amount,
                             "speed":int(speed[1]) if speed else None, "speed_unit":speed[2] if speed else None})
        if not rows:
            raise ValueError("DMI unavailable")
    elif kind == "p2-pci":
        rows = []
        header = re.compile(r"([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]) ([0-9a-f]{4}): ([0-9a-f]{4}):([0-9a-f]{4})(?: \(rev [0-9a-f]{2}\))?")
        label_allowed = False
        for line in text.splitlines():
            m = header.fullmatch(line)
            if m:
                rows.append(dict(zip(("address","class","vendor","device"),m.groups()), driver=None))
                label_allowed = True
                continue
            # pciutils -nk may print a firmware DeviceName immediately after
            # the numeric header, without a newline before Subsystem.
            # Discard the label; never interpret a fused driver or device.
            if label_allowed and re.fullmatch(r"\tDeviceName: [ -~]{0,1023}(?:\tSubsystem: [0-9a-f]{4}:[0-9a-f]{4})?", line):
                if header.search(line):
                    raise ValueError("Ambiguous PCI device label")
                label_allowed = False
                continue
            label_allowed = False
            if rows and (m := re.fullmatch(r"\s+Kernel driver in use: ([A-Za-z0-9_-]{1,64})", line)):
                if rows[-1]["driver"] is not None:
                    raise ValueError("Duplicate PCI driver")
                rows[-1]["driver"] = m[1]
            elif not (rows and re.fullmatch(r"\s+(?:Subsystem: [0-9a-f]{4}:[0-9a-f]{4}|Kernel modules: [A-Za-z0-9_, -]{1,512})", line)):
                raise ValueError("Unqualified PCI row")
        if not rows:
            raise ValueError("No PCI rows")
    elif kind == "p2-usb-ids":
        rows = json.loads(text, object_pairs_hook=raw._unique_pairs)
    elif kind == "p2-sensors":
        rows = []
        source = json.loads(text, object_pairs_hook=raw._unique_pairs, parse_constant=raw._invalid_constant,
                            parse_float=raw._finite_float)
        if type(source) is not dict or len(source) > 128:
            raise ValueError("Sensor source shape")
        for ci, chip in enumerate(source.values()):
            if type(chip) is not dict or len(chip) > 256:
                raise ValueError("Sensor chip shape")
            for channel in chip.values():
                if type(channel) is not dict:
                    continue  # Adapter label is not sensor evidence.
                for key,val in channel.items():
                    m = re.fullmatch(r"(temp|fan|in|power|curr|energy|humidity)([0-9]{1,4})_input", key)
                    if m:
                        if type(val) not in (int,float) or not -10**9 <= val <= 10**9 or not math.isfinite(val):
                            raise ValueError("Unqualified sensor value")
                        rows.append({"chip":ci, "kind":m[1], "channel":int(m[2]), "milli_value":round(val*1000)})
        if not rows:
            raise ValueError("No supported sensor rows")
    elif kind == "p2-zpool-status":
        from .storage_risk_assurance import _POOL, _VDEV
        result = raw._personal_extended_host_detail(lambda op: text if op == "personal-zpool-status" else None,
                                                    {"personal-zpool-status":"SUCCESS"})
        if result["source_states"]["personal-zpool-status"] != "OBSERVED":
            raise ValueError("Unqualified pool status")
        rows, pool = [], None
        for line in text.splitlines():
            if (m := _POOL.match(line)):
                pool = m[1]
                rows.append({"pool":pool,"vdev_rows":0,"row_read_error_sum":0,"row_write_error_sum":0,"row_checksum_error_sum":0,"scan":"UNKNOWN"})
            elif (m := re.fullmatch(r"\s*scan:\s*(.*)", line)) and pool is not None:
                v = m[1].lower()
                rows[-1]["scan"] = ("SCRUB_RUNNING" if v.startswith("scrub in progress") else "SCRUB_COMPLETED" if v.startswith("scrub repaired") else
                                    "RESILVER_RUNNING" if v.startswith("resilver in progress") else "RESILVER_COMPLETED" if v.startswith("resilvered") else
                                    "NONE_REPORTED" if v == "none requested" else "UNKNOWN")
        by_pool = {r["pool"]:r for r in rows}
        if len(by_pool) != len(rows):
            raise ValueError("Duplicate pool")
        for v in result["rows"]["zfs_vdevs"]:
            r = by_pool[v["pool"]]; r["vdev_rows"] += 1
            for key, source in (("row_read_error_sum","read_errors"),("row_write_error_sum","write_errors"),("row_checksum_error_sum","checksum_errors")):
                r[key] += v[source]
    else:
        rows = []
        keys = ("name","type","used","available","referenced","volsize","quota","reservation") if kind == "p2-zfs-properties" else ("name","used","referenced","creation")
        for line in text.splitlines():
            cells = line.split("\t")
            if len(cells) != len(keys):
                raise ValueError("ZFS column shape")
            row = dict(zip(keys,cells))
            for key in keys:
                if key not in ("name","type"):
                    row[key] = None if row[key] == "-" else _p2_num(row[key])
            rows.append(row)
    if (type(rows) is not list or len(rows) > 1024 or
            (kind in ("p2-dmi","p2-pci","p2-sensors") and not rows)):
        raise ValueError("P2 row bound")
    seen = set()
    for row in rows:
        if type(row) is not dict:
            raise ValueError("P2 row shape")
        if kind == "p2-dmi":
            if row.get("kind") == "bios":
                ok = set(row)=={"kind","version","date"} and (row["version"] is None or type(row["version"]) is str and re.fullmatch(r"[A-Za-z0-9_.+ -]{1,64}",row["version"])) and (row["date"] is None or type(row["date"]) is str and re.fullmatch(r"[0-9]{2}/[0-9]{2}/[0-9]{4}",row["date"]))
                identity = ("bios",)
            else:
                ok = (set(row)=={"kind","slot","size_bytes","speed","speed_unit"} and row["kind"]=="memory-slot" and _p2_uint(row["slot"],1023) and
                      (row["size_bytes"] is None or _p2_uint(row["size_bytes"])) and
                      ((row["speed"] is None and row["speed_unit"] is None) or (_p2_uint(row["speed"],9999999) and row["speed_unit"] in ("MT/s","MHz"))))
                identity = ("memory-slot",row.get("slot"))
        elif kind == "p2-pci":
            ok = (set(row)=={"address","class","vendor","device","driver"} and type(row["address"]) is str and re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]",row["address"]) and
                  all(type(row[k]) is str and re.fullmatch(r"[0-9a-f]{4}",row[k]) for k in ("class","vendor","device")) and
                  (row["driver"] is None or type(row["driver"]) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}",row["driver"])))
            identity = row.get("address")
        elif kind == "p2-usb-ids":
            ok = set(row)=={"bus","device","vid","pid"} and all(type(row[k]) is str and re.fullmatch(r"[0-9]{3}",row[k]) for k in ("bus","device")) and all(type(row[k]) is str and re.fullmatch(r"[0-9a-f]{4}",row[k]) for k in ("vid","pid"))
            identity = (row.get("bus"),row.get("device"))
        elif kind == "p2-sensors":
            ok = (set(row)=={"chip","kind","channel","milli_value"} and _p2_uint(row["chip"],127) and _p2_uint(row["channel"],9999) and row["kind"] in ("temp","fan","in","power","curr","energy","humidity") and type(row["milli_value"]) is int and abs(row["milli_value"]) <= 10**12)
            identity = (row.get("chip"),row.get("kind"),row.get("channel"))
        elif kind == "p2-zpool-status":
            ok = (set(row)=={"pool","vdev_rows","row_read_error_sum","row_write_error_sum","row_checksum_error_sum","scan"} and _p2_name(row["pool"]) and _p2_uint(row["vdev_rows"],1024) and row["vdev_rows"] > 0 and all(_p2_uint(row[k]) for k in ("row_read_error_sum","row_write_error_sum","row_checksum_error_sum")) and row["scan"] in ("SCRUB_RUNNING","SCRUB_COMPLETED","RESILVER_RUNNING","RESILVER_COMPLETED","NONE_REPORTED","UNKNOWN"))
            identity = row.get("pool")
        else:
            keys = {"name","type","used","available","referenced","volsize","quota","reservation"} if kind == "p2-zfs-properties" else {"name","used","referenced","creation"}
            ok = set(row)==keys and _p2_name(row["name"]) and all(row[k] is None or _p2_uint(row[k]) for k in keys-{"name","type"})
            if ok:
                ok = (row["type"] in ("filesystem","volume") and "@" not in row["name"]) if kind == "p2-zfs-properties" else row["name"].count("@")==1 and not row["name"].endswith("@") and row["creation"] is not None
            identity = row.get("name")
        if not ok or identity in seen:
            raise ValueError("Unqualified or duplicate P2 row")
        seen.add(identity)
    return rows


P2_MOUNT_IDS = tuple("p2-mount-capacity-" + str(i) for i in range(8))
# Reuse the existing private directory/mount-id guard verbatim except the
# root mount has no component to open. Never enumerate directory contents.
P2_MOUNT_PROGRAM = raw.BACKUP_ARTIFACT_PROGRAM.split("result = {'state':", 1)[0].replace(
    "for part in path[1:].split('/'):", "for part in filter(None, path[1:].split('/')):") + r'''result = {"state":"ACCESS_UNAVAILABLE","counters":None}
try:
    with ExitStack() as stack:
        pinned = open_path(stack)
        before = os.fstat(pinned)
        info = os.fstatvfs(pinned)
        after = open_path(stack)
        if not os.path.samestat(before, os.fstat(after)) or mounts() != expected:
            raise ValueError('mount changed')
        result = {"state":"OBSERVED","counters":{k:getattr(info,k) for k in
            ("f_frsize","f_blocks","f_bfree","f_bavail","f_files","f_ffree","f_favail")}}
except (OSError, ValueError):
    pass
print(json.dumps(result, sort_keys=True, separators=(',', ':')))
'''


def _p2_mount_targets(data):
    # Input is already sealed and normalized by mountinfo-guard.
    rows = {}
    for line in data.decode("ascii").splitlines():
        left, _, right = line.partition(" - ")
        a,b = left.split(),right.split()
        rows.setdefault(a[4],[]).append([a[0],a[2],a[3],b[0],b[1]])
    local = {"ext4","xfs","btrfs","zfs","tmpfs"}
    allowed = local | {"overlay","devtmpfs"}
    result, count = [], 0
    for path, mounts in sorted(rows.items()):
        if not any(m[3] in local for m in mounts):
            continue
        matching = {p: m for p,m in rows.items() if p == "/" or path == p or path.startswith(p+"/")}
        entry = {"mountpoint":path,"selection_state":"MOUNT_UNQUALIFIED"}
        if len(matching) <= 32 and all(len(v)==1 and v[0][3] in allowed and v[0][4] != "unqualified" for v in matching.values()):
            if count >= len(P2_MOUNT_IDS):
                entry["selection_state"] = "TARGET_LIMIT"
            else:
                chain = {p:v[0] for p,v in matching.items()}
                payload = json.dumps([path,chain,"",0],sort_keys=True,separators=(",", ":"))
                if len(payload.encode("ascii")) <= 8192:
                    entry.update(selection_state="SELECTED",operation=P2_MOUNT_IDS[count],payload=payload)
                    count += 1
        result.append(entry)
    return result


def _p2_mount_result(value):
    if type(value) is not dict or set(value) != {"state","counters"}:
        raise ValueError("Unqualified capacity receipt")
    state, c = value["state"],value["counters"]
    if state == "ACCESS_UNAVAILABLE" and c is None:
        return value
    keys = {"f_frsize","f_blocks","f_bfree","f_bavail","f_files","f_ffree","f_favail"}
    if (state != "OBSERVED" or type(c) is not dict or set(c) != keys or not all(_p2_uint(v) for v in c.values()) or
            not 0 < c["f_frsize"] <= 2**32 or not 0 <= c["f_bavail"] <= c["f_bfree"] <= c["f_blocks"] or
            not 0 <= c["f_favail"] <= c["f_ffree"] <= c["f_files"]):
        raise ValueError("Unqualified capacity counters")
    return value


def _p2_storage_rows(kind, text):
    source, field = P2_STORAGE[kind]
    result = raw._personal_extended_host_detail(lambda op: text if op == source else None, {source: "SUCCESS"})
    if result["source_states"][source] != "OBSERVED":
        raise ValueError("Unqualified storage metadata")
    rows = result["rows"][field]
    if kind == "dm-info":
        return [{k: v for k, v in row.items() if k != "reported_lvm_uuid"} for row in rows]
    return rows


# C09: only already-active, non-removable PCIe NVMe PV candidates. SATA/USB
# standby, multipath, remote, inactive and ambiguous devices remain excluded.
# This is a fixed C06 candidate, not a signed Native admission.
P2_LVM_OPERATION = "p2-lvm-report"
P2_LVM_PROGRAM = "from pve_deepaudit.mvp02_execution import _p2_lvm_worker; _p2_lvm_worker()"
_LVM_NAME = re.compile(r"[A-Za-z0-9_+][A-Za-z0-9_.+-]{0,126}\Z")
_LVM_PV = re.compile(r"nvme[0-9]{1,5}n[0-9]{1,5}(?:p[0-9]{1,5})?\Z")
_LVM_DISK = re.compile(r"nvme[0-9]{1,5}n[0-9]{1,5}\Z")


def _p2_lvm_selectors(block, before, after, boot_before, boot_after):
    from .mvp02_projection import block_inventory
    left, right = raw._kernel_disk_snapshot(before), raw._kernel_disk_snapshot(after)
    if (left is None or right is None or type(boot_before) is not str or
            not re.fullmatch(r"[0-9a-f]{64}", boot_before) or boot_before != boot_after):
        return None
    try:
        rows = block_inventory(block)["rows"]
    except (ValueError, TypeError):
        return None
    selected = []
    # Any omitted PV is not negative proof; a VG is later checked against its
    # reported PV count and partial flags. Do not infer completeness here.
    for row in rows:
        if row["filesystem_type"] != "LVM2_member":
            continue
        parent = rows[row["parent_index"]] if row["parent_index"] is not None else row
        name, disk = row["kname"] or row["name"], parent["kname"] or parent["name"]
        pair = left.get(disk)
        if (row["identity_ambiguous"] or parent["identity_ambiguous"] or row["name"] != name or
                parent["name"] != disk or not _LVM_PV.fullmatch(name) or not _LVM_DISK.fullmatch(disk) or
                parent["family"] != "PHYSICAL_CANDIDATE" or parent["parent_index"] is not None or
                parent["transport"] != "nvme" or parent["removable"] is not False or
                row["family"] not in ("PARTITION", "PHYSICAL_CANDIDATE") or
                not (name == disk or re.fullmatch(re.escape(disk) + r"p[0-9]{1,5}", name)) or
                pair is None or pair != right.get(disk) or pair[2] != "nvme" or
                not any(r["parent_index"] == row["index"] and r["family"] == "DEVICE_MAPPER" and
                        not r["identity_ambiguous"] for r in rows)):
            continue
        selected.append([name, disk, pair[0], pair[1], boot_before])
    if len(selected) > 8:
        return None  # never silently broaden or truncate a scan set
    return sorted(selected)


def _p2_lvm_selector_set(value):
    if type(value) is not list or not 0 < len(value) <= 8:
        raise ValueError("Unqualified LVM selector set")
    seen = set()
    for row in value:
        if type(row) is not list or len(row) != 5:
            raise ValueError("Unqualified LVM selector")
        name, disk, dev, seq, boot = row
        if (not all(type(x) is str for x in (name,disk,dev,boot)) or not _LVM_PV.fullmatch(name) or
                not _LVM_DISK.fullmatch(disk) or not (name == disk or re.fullmatch(re.escape(disk)+r"p[0-9]{1,5}",name)) or
                not re.fullmatch(r"[0-9a-f]{64}",boot) or name in seen or
                raw._kernel_disk_snapshot({"blockdevices":[{"name":disk,"kname":disk,"type":"disk","tran":"nvme","maj:min":dev,"disk-seq":seq}]}) is None):
            raise ValueError("Unqualified LVM selector")
        seen.add(name)
    # A device alias or mixed boot is never a valid set.
    if (len({r[4] for r in value}) != 1 or any(a[1] == b[1] and a[2:] != b[2:] or a[1] != b[1] and (a[2] == b[2] or a[3] == b[3])
            for a in value for b in value) or any(a[0] == b[1] and a[0] != b[0] for a in value for b in value)):
        raise ValueError("Ambiguous LVM selector set")
    return value


def _p2_lvm_vector(selectors):
    _p2_lvm_selector_set(selectors)
    paths = ["/dev/" + r[0] for r in selectors]
    filters = json.dumps(["a|^"+p+"$|" for p in paths]+["r|.*|"])
    # Both device list and filter must be exact; no host profiles, hints,
    # backup/archive, activation or metadata writes. Actual execution remains
    # P4-gated: version-specific device reopen / cache effects need live proof.
    config = ('devices { use_devicesfile=0 obtain_device_list_from_udev=0 scan_lvs=0 hints="none" filter='+filters+
              ' global_filter='+filters+' } backup { backup=0 archive=0 }')
    return ("/usr/sbin/lvm", "fullreport", "--readonly", "--devices", ",".join(paths),
            "--config", config, "--reportformat", "json", "--units", "b", "--nosuffix",
            "--configreport", "pv", "-o", "pv_name,pv_uuid,vg_name,vg_uuid,pv_size,pv_free,pv_attr",
            "--configreport", "vg", "-o", "vg_name,vg_uuid,vg_attr,vg_size,vg_free,pv_count,lv_count",
            "--configreport", "lv", "-o", "vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,pool_lv")


def _p2_lvm_parse(value):
    """LVM JSON -> typed PV/VG/LV metadata. UUIDs are transient join keys only."""
    if type(value) is not dict or set(value) != {"report"} or type(value["report"]) is not list or not 0 < len(value["report"]) <= 64:
        raise ValueError("LVM report shape")
    groups = {"pv": [], "vg": [], "lv": []}
    for report in value["report"]:
        if type(report) is not dict or not set(report) <= {"pv","vg","lv","pvseg","seg"}:
            raise ValueError("LVM report section")
        for kind, rows in report.items():
            if type(rows) is not list or len(rows) > 1024:
                raise ValueError("LVM section bound")
            if kind in groups:
                groups[kind].extend(rows)
                if len(groups[kind]) > 1024:
                    raise ValueError("LVM total row bound")
    def label(s, empty=False):
        if type(s) is not str or not (empty and s == "" or _LVM_NAME.fullmatch(s)):
            raise ValueError("LVM label")
        return s
    def ident(s):
        if type(s) is not str or not re.fullmatch(r"[A-Za-z0-9]{6}(?:-[A-Za-z0-9]{4}){5}-[A-Za-z0-9]{6}",s):
            raise ValueError("LVM identity")
        return s
    def fields(row, keys):
        if type(row) is not dict or not set(keys) <= set(row):
            raise ValueError("LVM row fields")
    vgs, pvs, lvs, used_ids = {}, {}, {}, set()
    for r in groups["vg"]:
        fields(r, ("vg_name","vg_uuid","vg_attr","vg_size","vg_free","pv_count","lv_count"))
        name, uid, attr = label(r["vg_name"]), ident(r["vg_uuid"]), r["vg_attr"]
        if name in vgs or uid in used_ids or type(attr) is not str or not re.fullmatch(r"[A-Za-z-]{6}",attr):
            raise ValueError("LVM duplicate VG or flags")
        used_ids.add(uid)
        size, free, pc, lc = (_p2_num(r[k]) for k in ("vg_size","vg_free","pv_count","lv_count"))
        if free > size or pc == 0 or pc > 1024 or lc > 1024:
            raise ValueError("LVM VG counters")
        # vg_attr: third position exported, fourth partial, sixth shared.
        vgs[name] = (uid, {"name":name,"size_bytes":size,"free_bytes":free,"pv_count":pc,"lv_count":lc,
                          "complete":False,"local_metadata":attr[2:4]=="--" and attr[5]=="-"})
    for r in groups["pv"]:
        fields(r,("pv_name","pv_uuid","vg_name","vg_uuid","pv_size","pv_free","pv_attr"))
        path, uid, vg, attr = r["pv_name"], ident(r["pv_uuid"]), label(r["vg_name"],True), r["pv_attr"]
        if type(path) is not str or not path.startswith("/dev/") or not _LVM_PV.fullmatch(path[5:]) or path in pvs or uid in used_ids or type(attr) is not str or not re.fullmatch(r"[A-Za-z-]{3}",attr):
            raise ValueError("LVM PV scope or duplicate")
        if (vg and (vg not in vgs or ident(r["vg_uuid"]) != vgs[vg][0])) or (not vg and r["vg_uuid"] != ""):
            raise ValueError("LVM PV/VG identity mismatch")
        used_ids.add(uid)
        size, free = _p2_num(r["pv_size"]), _p2_num(r["pv_free"])
        if not size or free > size:
            raise ValueError("LVM PV counters")
        pvs[path] = {"device":path[5:],"vg":vg or None,"size_bytes":size,"free_bytes":free,"qualified":attr[1:]=="--"}
    for r in groups["lv"]:
        fields(r,("vg_name","vg_uuid","lv_name","lv_uuid","lv_attr","lv_size","pool_lv"))
        vg, name, uid, attr, pool = label(r["vg_name"]), label(r["lv_name"]), ident(r["lv_uuid"]), r["lv_attr"], label(r["pool_lv"], True)
        if (vg not in vgs or ident(r["vg_uuid"]) != vgs[vg][0] or (vg,name) in lvs or uid in used_ids or
                type(attr) is not str or not re.fullmatch(r"[A-Za-z0-9-]{10}",attr)):
            raise ValueError("LVM LV identity or flags")
        used_ids.add(uid)
        lvs[vg,name] = {"vg":vg,"name":name,"size_bytes":_p2_num(r["lv_size"]),"pool":pool or None,
                       "kind":"thin-pool" if attr[0]=="t" else "thin-volume" if attr[0]=="V" else "other",
                       "qualified":attr[8]=="-"}
    for name, (_, vg) in vgs.items():
        pvrows = [p for p in pvs.values() if p["vg"] == name]
        lvrows = [l for l in lvs.values() if l["vg"] == name]
        vg["complete"] = (vg["local_metadata"] and len(pvrows)==vg["pv_count"] and len(lvrows)==vg["lv_count"] and
                          all(p["qualified"] for p in pvrows) and all(l["qualified"] and
                          (l["kind"] != "thin-volume" or l["pool"] is not None and
                           lvs.get((name,l["pool"]),{}).get("kind")=="thin-pool") for l in lvrows))
    return {"pvs":[pvs[k] for k in sorted(pvs)], "vgs":[vgs[k][1] for k in sorted(vgs)], "lvs":[lvs[k] for k in sorted(lvs)]}


def _p2_lvm_result(value, *, projected=False):
    if type(value) is not dict or set(value) != {"state","devices","report"} or value["state"] not in ("CAPTURED","ACCESS_UNAVAILABLE","TARGET_CHANGED","POWER_UNQUALIFIED","UNSUPPORTED","TOOL_MISSING"):
        raise ValueError("LVM receipt")
    devices = value["devices"]
    if type(devices) is not list or not 0 < len(devices) <= 8 or any(type(n) is not str or not _LVM_PV.fullmatch(n) for n in devices) or devices != sorted(set(devices)):
        raise ValueError("LVM receipt device set")
    report = value["report"]
    if value["state"] != "CAPTURED":
        if report is not None:
            raise ValueError("Failed LVM receipt retained metadata")
        return value
    if not projected:
        report = _p2_lvm_parse(report)
    else:
        # Strict projected schema; re-derive completeness and all cross-links.
        if type(report) is not dict or set(report) != {"pvs","vgs","lvs"} or any(type(v) is not list or len(v)>1024 for v in report.values()):
            raise ValueError("LVM projected report")
        names, vgnames, lvnames = set(), set(), set()
        def name(s): return type(s) is str and _LVM_NAME.fullmatch(s) is not None
        for r in report["vgs"]:
            if (type(r) is not dict or set(r)!={"name","size_bytes","free_bytes","pv_count","lv_count","complete","local_metadata"} or
                    not name(r["name"]) or r["name"] in vgnames or not all(_p2_uint(r[k]) for k in ("size_bytes","free_bytes","pv_count","lv_count")) or
                    not 0 < r["pv_count"] <= 1024 or r["lv_count"]>1024 or r["free_bytes"]>r["size_bytes"] or any(type(r[k]) is not bool for k in ("complete","local_metadata"))):
                raise ValueError("LVM projected VG")
            vgnames.add(r["name"])
        for r in report["pvs"]:
            if (type(r) is not dict or set(r)!={"device","vg","size_bytes","free_bytes","qualified"} or r["device"] not in devices or r["device"] in names or
                    (r["vg"] is not None and (not name(r["vg"]) or r["vg"] not in vgnames)) or not _p2_uint(r["size_bytes"]) or not r["size_bytes"] or not _p2_uint(r["free_bytes"]) or r["free_bytes"]>r["size_bytes"] or type(r["qualified"]) is not bool):
                raise ValueError("LVM projected PV")
            names.add(r["device"])
        for r in report["lvs"]:
            if (type(r) is not dict or set(r)!={"vg","name","size_bytes","pool","kind","qualified"} or not name(r["vg"]) or r["vg"] not in vgnames or not name(r["name"]) or (r["vg"],r["name"]) in lvnames or
                    (r["pool"] is not None and not name(r["pool"])) or r["kind"] not in ("thin-pool","thin-volume","other") or not _p2_uint(r["size_bytes"]) or type(r["qualified"]) is not bool):
                raise ValueError("LVM projected LV")
            lvnames.add((r["vg"],r["name"]))
        for vg in report["vgs"]:
            ps=[r for r in report["pvs"] if r["vg"]==vg["name"]]; ls=[r for r in report["lvs"] if r["vg"]==vg["name"]]
            pools={r["name"] for r in ls if r["kind"]=="thin-pool"}
            complete=(vg["local_metadata"] and len(ps)==vg["pv_count"] and len(ls)==vg["lv_count"] and all(r["qualified"] for r in ps) and
                      all(r["qualified"] and (r["kind"]!="thin-volume" or r["pool"] in pools) for r in ls))
            if vg["complete"] != complete:
                raise ValueError("LVM projected completeness")
    if any(p["device"] not in devices for p in report["pvs"]):
        raise ValueError("LVM report outside sealed devices")
    return {**value,"report":report}


def _p2_lvm_live_binding(selectors):
    """Passive endpoint checks, never an assertion of no-wake or same-FD scan."""
    _p2_lvm_selector_set(selectors)
    boot = _boot_id()
    if hashlib.sha256(boot.encode("ascii")).hexdigest() != selectors[0][4]:
        raise PermissionError("LVM boot drift")
    bindings = []
    for name, disk, dev, seq, _ in selectors:
        root = Path("/sys/class/block")
        parent = (root / disk).resolve(strict=True)
        pv = (root / name).resolve(strict=True)
        controller = (parent / "device").resolve(strict=True)
        if (not parent.is_relative_to("/sys/devices") or parent.name != disk or pv.name != name or
                controller != parent.parent or
                _p2_usb_field(controller / "transport") != "pcie" or _p2_usb_field(controller / "state") != "live" or
                _p2_usb_field(parent / "removable") != "0" or _p2_usb_field(parent / "dev") != dev or
                _p2_usb_field(parent / "diskseq") != str(seq) or
                (name != disk and (pv.parent != parent or not (pv / "partition").is_file())) or
                (name == disk and pv != parent)):
            raise PermissionError("LVM device identity unqualified")
        # A direct PCI controller only: no fabrics, virtual or subsystem
        # multipath namespace. No read of media until power is qualified.
        pci = (controller / "device").resolve(strict=True)
        if (not pci.is_relative_to("/sys/devices") or not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]",pci.name) or
                _p2_usb_field(pci / "power/runtime_status") != "active"):
            raise PermissionError("LVM power or transport unqualified")
        holders = sorted(p.name for p in (pv / "holders").iterdir())
        if not holders or len(holders)>64 or any(not re.fullmatch(r"dm-[0-9]{1,7}",h) for h in holders):
            raise PermissionError("Inactive or non-LVM PV")
        for holder in holders:
            dm = (root / holder).resolve(strict=True)
            if (not dm.is_relative_to("/sys/devices/virtual/block") or
                    not _p2_usb_field(dm / "dm/uuid").startswith("LVM-") or
                    _p2_usb_field(dm / "dm/suspended") != "0"):
                raise PermissionError("PV holder not an active LVM mapping")
        devname = _p2_usb_field(pv / "dev")
        if not re.fullmatch(r"[0-9]{1,4}:[0-9]{1,7}",devname):
            raise PermissionError("LVM PV number")
        number=tuple(map(int,devname.split(":")))
        for label, expected in ((disk,tuple(map(int,dev.split(":")))),(name,number)):
            st=os.stat("/dev/"+label,follow_symlinks=False)
            if not stat.S_ISBLK(st.st_mode) or (os.major(st.st_rdev),os.minor(st.st_rdev))!=expected:
                raise PermissionError("LVM device alias or drift")
        bindings.append((name,number,seq,tuple(holders),str(pv),str(pci)))
    if len({b[1] for b in bindings}) != len(bindings):
        raise PermissionError("LVM PV aliases")
    return boot, tuple(bindings)


def _p2_lvm_capture_candidate(selectors, *, binding, report):
    """Bounded, injected transport for offline rehearsal; no default launch.

    Endpoint matching is necessary, not a same-open-file-description proof.
    The actual installed LVM transport must be reviewed/admitted at P4.
    """
    selectors = _p2_lvm_selector_set(selectors)
    devices = sorted(r[0] for r in selectors)
    result={"state":"ACCESS_UNAVAILABLE","devices":devices,"report":None}
    try:
        before=binding(selectors)
        payload=report(_p2_lvm_vector(selectors))
        if type(payload) is not bytes or len(payload)>PROJECTION_CAP:
            return result
        try:
            after=binding(selectors)
        except (OSError,ValueError):
            return {**result,"state":"TARGET_CHANGED"}
        if after!=before:
            return {**result,"state":"TARGET_CHANGED"}
        value=json.loads(payload.decode("ascii"),object_pairs_hook=raw._unique_pairs,parse_constant=raw._invalid_constant)
        # Validate before returning any raw metadata to the caller.
        _p2_lvm_result({**result,"state":"CAPTURED","report":value})
        return {**result,"state":"CAPTURED","report":value}
    except FileNotFoundError:
        return {**result,"state":"TOOL_MISSING"}
    except LvmVersionUnsupported:
        return {**result,"state":"UNSUPPORTED"}
    except PermissionError:
        return {**result,"state":"POWER_UNQUALIFIED"}
    except (OSError,ValueError,TypeError,UnicodeError,RecursionError,subprocess.TimeoutExpired):
        return result


def _p2_lvm_confined_report(selected, binding, argv):
    """Concrete candidate transport; caller must own the admitted C06 leaf.

    No fallback to the host LVM configuration or global device view. The
    optional existing Bubblewrap tool must isolate /dev, /etc and /run.
    Installed-version qualification precedes device binding; actual compatibility
    and same-device reopen behaviour remain live gates.
    """
    from contextlib import ExitStack
    _p2_lvm_selector_set(selected)
    if argv != _p2_lvm_vector(selected):
        raise PermissionError("Unqualified LVM argv")
    bwrap = raw._trusted_vector(("/usr/bin/bwrap",))[0]
    executable = raw._trusted_vector(argv)[0]
    if not Path(executable).is_relative_to("/usr"):
        raise PermissionError("Unsupported LVM executable layout")
    executable_stamp = _executable_stamp(argv[0])
    boot, endpoints = binding
    if [x[0] for x in endpoints] != [x[0] for x in selected]:
        raise PermissionError("LVM endpoint set changed")
    command = [bwrap, "--unshare-all", "--die-with-parent", "--cap-drop", "ALL",
               "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin",
               "--setenv", "LC_ALL", "C", "--setenv", "LVM_SYSTEM_DIR", "/etc/lvm",
               "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
               "--symlink", "usr/sbin", "/sbin", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib64", "/lib64", "--tmpfs", "/etc", "--dir", "/etc/lvm",
               "--tmpfs", "/run", "--dir", "/run/lvm", "--tmpfs", "/tmp",
               "--tmpfs", "/var", "--dev", "/dev", "--proc", "/proc",
               "--ro-bind", "/sys", "/sys", "--chdir", "/"]
    # Version observation happens before a single host device is bound.
    # The same 15s limit covers version and report; no host config fallback.
    end = time.monotonic()+15
    _p2_lvm_version(_guarded_stdout([*command, "--", executable, "version", "--driverloaded", "n"],
                                    end=end, cap=4096))
    if _executable_stamp(argv[0]) != executable_stamp:
        raise PermissionError("LVM executable drift before device binding")
    # Hold qualified read-only handles through the command. The bind source
    # uses the opened device node, not a second caller-provided alias. LVM
    # still reopens the node: never claim the same open file description.
    with ExitStack() as stack:
        handles = []
        for name, number, seq, *_ in endpoints:
            fd = os.open("/dev/"+name, os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
            stack.callback(os.close,fd)
            held = stack.enter_context(raw._bound_health_handle(fd,number,seq,boot))
            handles.append(held)
            command.extend(("--dev-bind", "/proc/self/fd/"+str(held), "/dev/"+name))
        if _p2_lvm_live_binding(selected) != binding:
            raise PermissionError("LVM endpoint drift before launch")
        command.extend(("--", executable, *argv[1:]))
        # Same private namespace and remaining absolute worker budget.
        payload = _guarded_stdout(command, end=end, handles=tuple(handles))
        if _executable_stamp(argv[0]) != executable_stamp:
            raise PermissionError("LVM executable drift")
        return payload


def _guarded_stdout(command, *, end, handles=(), cap=None, executable=None):
    """Transient fixed worker output, under the already-owned C06 leaf."""
    cap = PROJECTION_CAP if cap is None else cap
    if not 0 < cap <= PROJECTION_CAP or time.monotonic() >= end:
        raise TimeoutError("Guarded worker budget exhausted")
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, pass_fds=handles, executable=executable,
                          env={"PATH":"/usr/bin:/usr/sbin","LC_ALL":"C"}, cwd="/") as proc:
        payload = bytearray()
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = end-time.monotonic()
                    if remaining <= 0 or not poll.select(remaining):
                        raise TimeoutError("Guarded worker deadline")
                    data = os.read(proc.stdout.fileno(), min(65536, cap+1-len(payload)))
                    if not data:
                        break
                    payload.extend(data)
                    if len(payload)>cap:
                        raise ValueError("Guarded worker output cap")
            if proc.wait(timeout=max(.01,end-time.monotonic())) != 0:
                raise OSError("Guarded worker failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
    return bytes(payload)


def _executable_stamp(path):
    resolved = raw._trusted_vector((path,))[0]
    st = Path(resolved).stat()
    return (resolved, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class LvmVersionUnsupported(PermissionError):
    """Version gate did not identify an explicitly qualified release family."""


def _p2_lvm_version(data):
    """Only the documented Debian 12/13 LVM fullreport release families.

    This is a capability gate, not live compatibility or no-wake evidence.
    """
    lines = data.decode("ascii", "strict").splitlines()
    versions = [line.strip().split(":",1)[1].strip() for line in lines
                if line.strip().startswith("LVM version:")]
    if len(versions) != 1 or not re.fullmatch(r"2\.03\.(?:16|31)(?:\(2\))?(?: \([0-9-]{10}\))?", versions[0]):
        raise LvmVersionUnsupported("LVM installed version unqualified")
    return versions[0]


def _p2_lvm_worker():
    if len(sys.argv) != 2:
        raise ValueError("Fixed LVM selector required")
    selected = _p2_lvm_selector_set(json.loads(sys.argv[1]))
    # Private worker: the parent fixed dispatcher requires consumed admission.
    observed = []
    def binding(value):
        result = _p2_lvm_live_binding(value)
        if not observed:
            observed.append(result)
        return result
    result = _p2_lvm_capture_candidate(selected,binding=binding,
        report=lambda argv:_p2_lvm_confined_report(selected,observed[0],argv))
    print(json.dumps(result,sort_keys=True,separators=(",",":")))


def _p2_usb_instances(value):
    disks = raw._kernel_disk_snapshot(value)
    if disks is None:
        raise ValueError("Unqualified disk instance snapshot")
    return {"blockdevices": [{"name": n, "kname": n, "type": "disk", "maj:min": dev,
            "disk-seq": seq, "tran": tran} for n, (dev, seq, tran) in sorted(disks.items())
            if (tran == "usb" and re.fullmatch(r"sd[a-z]+", n)) or (tran == "nvme" and _LVM_DISK.fullmatch(n))]}


def _p2_usb_binding(block, before, after, boot_before, boot_after):
    # This is endpoint evidence only, not a bound fd or a SMART launch permit.
    if not raw._validated_block_tree(block):
        return []
    left = raw._kernel_disk_snapshot(before)
    right = raw._kernel_disk_snapshot(after)
    boot_ok = (type(boot_before) is str and re.fullmatch(r"[0-9a-f]{64}", boot_before)
               and boot_before == boot_after)
    candidates = raw._device_probe_candidates(block)
    return [{"reported_name": row["reported_name"],
             "instance_state": ("ENDPOINTS_MATCH" if boot_ok and left is not None and right is not None
                and row["state"] != "AMBIGUOUS_REPORTED_IDENTITY" and left.get(row["reported_name"]) is not None
                and left[row["reported_name"]][2] == "usb"
                and left[row["reported_name"]] == right.get(row["reported_name"]) else "UNQUALIFIED"),
             "bridge_verified": False, "power_verified": False, "smart_execution_authorized": False,
             "physical_identity_verified": False, "no_wake_verified": False}
            for row in candidates if row["candidate_family"] == "USB_BRIDGE"]


# Narrow SAT candidate from smartmontools drivedb.h (152d:0578, 0204).
# The database describes a transport, not a wake guarantee. Other revisions,
# drivers and malformed ATA power responses are deliberately not probed.
USB_SAT_REVIEWED = frozenset({("152d", "0578", "0204")})
USB_HEALTH_PROGRAM = "from pve_deepaudit.mvp02_execution import _p2_usb_worker; _p2_usb_worker()"


def _p2_usb_reported_identity(block):
    candidates = raw._device_probe_candidates(block)
    if candidates is None:
        raise ValueError("Unqualified block inventory")
    return [{"name": r["reported_name"], "state": r["state"]} for r in candidates
            if r["candidate_family"] == "USB_BRIDGE"]


def _p2_usb_selector(value):
    if type(value) is not list or len(value) != 4:
        raise ValueError("Unqualified USB selector")
    name, dev, seq, boot = value
    if (type(name) is not str or not re.fullmatch(r"sd[a-z]+", name) or
            type(boot) is not str or not re.fullmatch(r"[0-9a-f]{64}", boot) or
            raw._kernel_disk_snapshot({"blockdevices": [{"name": name, "kname": name, "type": "disk",
                "maj:min": dev, "disk-seq": seq, "tran": "usb"}]}) is None):
        raise ValueError("Unqualified USB selector")
    return name, tuple(map(int, dev.split(":"))), seq, boot


def _p2_usb_targets(block, before, after, boot_before, boot_after):
    rows = _p2_usb_binding(block, before, after, boot_before, boot_after)
    if not rows:
        return []
    identity = block.get("usb_reported_identity")
    if identity is None:
        identity = _p2_usb_reported_identity(block)
    if type(identity) is not list or len(identity) != len(rows):
        identity = [None] * len(rows)
    left = raw._kernel_disk_snapshot(before) or {}
    count = 0
    result = []
    for row, reported in zip(rows, identity):
        name = row["reported_name"]
        state = "IDENTITY_UNQUALIFIED"
        entry = {"reported_name": name, "selection_state": state}
        if (row["instance_state"] == "ENDPOINTS_MATCH" and reported ==
                {"name": name, "state": "IDENTITY_GUARD_REQUIRED"}):
            if count == len(raw.PERSONAL_USB_IDS):
                entry["selection_state"] = "TARGET_LIMIT"
            else:
                selector = [name, left[name][0], left[name][1], boot_before]
                _p2_usb_selector(selector)
                entry.update(selection_state="SELECTED", operation=raw.PERSONAL_USB_IDS[count], selector=selector)
                count += 1
        result.append(entry)
    return result


def _p2_usb_field(path):
    with path.open("rb") as stream:
        data = stream.read(129)
    if len(data) > 128:
        raise ValueError("USB sysfs field bound")
    return data.decode("ascii", "strict").strip()


def _p2_usb_inventory(root=Path("/sys/bus/usb/devices"), devices=Path("/sys/devices")):
    def snapshot():
        rows = []
        entries = sorted(p for p in root.iterdir() if re.fullmatch(r"(?:usb[0-9]+|[0-9]+-[0-9]+(?:\.[0-9]+)*)",p.name))
        if len(entries) > 1024:
            raise ValueError("USB inventory cap")
        for path in entries:
            resolved = path.resolve(strict=True)
            if devices not in resolved.parents:
                raise ValueError("USB sysfs path unqualified")
            bus, dev, vid, pid = (_p2_usb_field(resolved/k) for k in ("busnum","devnum","idVendor","idProduct"))
            if not all(re.fullmatch(r"[0-9]{1,3}",n) and 0 < int(n) <= 999 for n in (bus,dev)):
                raise ValueError("USB address unqualified")
            rows.append({"bus":f"{int(bus):03d}","device":f"{int(dev):03d}","vid":vid,"pid":pid})
        return rows
    before = snapshot()
    if before != snapshot():
        raise ValueError("USB sysfs inventory changed")
    return _p2_host_typed("p2-usb-ids", json.dumps(before).encode("ascii"), projected=True)


def _p2_usb_inventory_worker():
    print(json.dumps(_p2_usb_inventory(), sort_keys=True, separators=(",", ":")))


def _p2_usb_sysfs(name, dev, seq):
    # Join through the actual SCSI disk ancestor and its nearest USB interface,
    # not a bus count, model string or an arbitrary caller path.
    path = Path("/sys/class/block") / name
    real = path.resolve(strict=True)
    scsi = (real / "device").resolve(strict=True)
    if (not real.is_relative_to("/sys/devices") or real.name != name or
            (real / "partition").exists() or real.parent.parent != scsi or
            not re.fullmatch(r"[0-9]+:[0-9]+:[0-9]+:0", scsi.name) or
            _p2_usb_field(real / "dev") != f"{dev[0]}:{dev[1]}" or
            _p2_usb_field(real / "diskseq") != str(seq) or _p2_usb_field(scsi / "type") != "0"):
        raise PermissionError("USB disk instance unqualified")
    interface = next((p for p in scsi.parents if re.fullmatch(r"[0-9]+-[0-9]+(?:\.[0-9]+)*:[0-9]+\.[0-9]+", p.name)), None)
    if interface is None:
        raise PermissionError("USB interface missing")
    bridge = interface.parent
    driver = (interface / "driver").resolve(strict=True)
    if (driver.parent != Path("/sys/bus/usb/drivers") or driver.name not in ("uas", "usb-storage") or
            _p2_usb_field(interface / "bInterfaceClass") != "08" or
            _p2_usb_field(interface / "bInterfaceSubClass") != "06" or
            _p2_usb_field(interface / "bInterfaceProtocol") != ("62" if driver.name == "uas" else "50")):
        raise PermissionError("USB storage transport unqualified")
    ids = tuple(_p2_usb_field(bridge / field) for field in ("idVendor", "idProduct", "bcdDevice"))
    if any(not re.fullmatch(r"[0-9a-f]{4}", v) for v in ids):
        raise ValueError("USB bridge identifiers unqualified")
    # Require a cached SCSI NAA identity; an enclosure serial alone is not
    # a media WWN. Keep this and the sysfs paths transient.
    try:
        wwid = _p2_usb_field(scsi / "wwid")
    except (OSError, ValueError, UnicodeError):
        wwid = None
    try:
        active = (_p2_usb_field(scsi / "state") == "running" and all(
            _p2_usb_field(p / "power/runtime_status") == "active" for p in (bridge, interface, scsi)))
    except (OSError, ValueError, UnicodeError):
        active = False
    return (real, interface, ids, driver.name, wwid), active


def _p2_sat_exchange(fd, *, identify=False):
    """Two fixed read-only SAT-16 commands; no caller-supplied CDB."""
    import ctypes
    import struct
    cdb = ctypes.create_string_buffer(bytes.fromhex("85 08 0e 00 00 00 01 00 00 00 00 00 00 00 ec 00" if identify else
                                                    "85 06 20 00 00 00 00 00 00 00 00 00 00 00 e5 00"), 16)
    sense = ctypes.create_string_buffer(64)
    data = ctypes.create_string_buffer(512)
    hdr = bytearray(88)
    struct.pack_into("=iiBBHI", hdr, 0, ord("S"), -3 if identify else -1, 16, 64, 0, 512 if identify else 0)
    struct.pack_into("=QQQI", hdr, 16, ctypes.addressof(data) if identify else 0,
                     ctypes.addressof(cdb), ctypes.addressof(sense), 5000)
    if fcntl.ioctl(fd, 0x2285, hdr, True) != 0:
        raise OSError("SAT transport failed")
    if identify:
        if any(hdr[64:76]) or struct.unpack_from("=I", hdr, 80)[0] != 0:
            raise OSError("ATA IDENTIFY response unqualified")
        return data.raw
    # Require current descriptor sense and exactly one ATA Return Descriptor.
    if (hdr[64:67] != b"\x02\x01\x00" or hdr[67] != 22 or struct.unpack_from("=HHi", hdr, 68) not in ((0, 0, 0), (0, 8, 0)) or
            struct.unpack_from("=I", hdr, 80)[0] != 1):
        raise OSError("ATA power response unqualified")
    response = sense.raw[:22]
    if (response[:4] != b"\x72\x01\x00\x1d" or response[7:10] != b"\x0e\x09\x0c" or
            response[10] != 0 or response[11] != 0 or response[12] != 0 or response[21] & 0xe9 != 0x40):
        raise OSError("ATA power descriptor unqualified")
    return {0: "STANDBY", 0x80: "ACTIVE_OR_IDLE", 0xff: "ACTIVE_OR_IDLE"}.get(response[13], "UNKNOWN")


def _p2_ata_identity(data):
    import struct
    if type(data) is not bytes or len(data) != 512 or data[510] != 0xa5 or sum(data) % 256:
        raise ValueError("ATA IDENTIFY checksum unqualified")
    words = struct.unpack("<256H", data)
    if words[0] & 0x8000 or words[84] & 0xc100 != 0x4100:
        raise ValueError("ATA media identity unqualified")
    serial = b"".join(w.to_bytes(2, "big") for w in words[10:20]).decode("ascii", "strict").strip()
    wwn = "".join(f"{w:04x}" for w in words[108:112])
    if not re.fullmatch(r"[!-~][ -~]{0,19}", serial) or serial.casefold() in ("unknown", "none", "0") or not re.fullmatch(r"[256][0-9a-f]{15}", wwn):
        raise ValueError("ATA media identity unavailable")
    return serial, wwn


def _p2_usb_capture(selector):
    name, dev, seq, digest = _p2_usb_selector(selector)
    result = {"state": "IDENTITY_UNQUALIFIED", "bridge": None, "power": "UNKNOWN", "same_fd_verified": False, "payload_b64": ""}
    try:
        boot = _boot_id()
        if hashlib.sha256(boot.encode("ascii")).hexdigest() != digest:
            return result
        binding, active = _p2_usb_sysfs(name, dev, seq)
        _, _, ids, driver, wwid = binding
        result["bridge"] = dict(zip(("vid", "pid", "revision", "driver"), (*ids, driver)))
        result["state"] = "UNSUPPORTED_BRIDGE"
        if ids not in USB_SAT_REVIEWED:
            return result
        result["state"] = "RUNTIME_POWER_UNQUALIFIED"
        if not active:
            return result
        result["state"] = "IDENTITY_UNQUALIFIED"
        if type(wwid) is not str or not re.fullmatch(r"naa\.[256][0-9a-f]{15}", wwid):
            return result
        # No write, exclusive claim, activation, retry or alternate route.
        # Even a read-only open or CHECK POWER MODE may wake a faulty bridge.
        import platform
        if sys.platform != "linux" or platform.machine() != "x86_64" or sys.byteorder != "little":
            result["state"] = "UNSUPPORTED_ABI"
            return result
        result["state"] = "ACCESS_UNAVAILABLE"
        fd = os.open("/dev/" + name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            result["state"] = "TARGET_CHANGED"
            with raw._bound_health_handle(fd, dev, seq, boot) as owned:
                if _p2_usb_sysfs(name, dev, seq) != (binding, True):
                    return result
                result["state"] = "POWER_UNQUALIFIED"
                power = _p2_sat_exchange(owned)
                result["power"] = power
                if power == "ACTIVE_OR_IDLE":
                    result["state"] = "MEDIA_IDENTITY_UNQUALIFIED"
                    identity = _p2_ata_identity(_p2_sat_exchange(owned, identify=True))
                    if wwid != "naa." + identity[1]:
                        return result
                    if _p2_usb_sysfs(name, dev, seq) != (binding, True):
                        result["state"] = "TARGET_CHANGED"
                        return result
                    result["state"] = "POWER_UNQUALIFIED"
                    power = _p2_sat_exchange(owned)
                    result["power"] = power
                    if power == "STANDBY":
                        payload = None
                    elif power == "ACTIVE_OR_IDLE":
                        if _p2_usb_sysfs(name, dev, seq) != (binding, True):
                            result["state"] = "TARGET_CHANGED"
                            return result
                        result["state"] = "SMART_READ_UNAVAILABLE"
                        payload = raw._read_bound_sat_smart(owned, dev, seq, boot)
                    else:
                        return result
                    if _p2_usb_sysfs(name, dev, seq) != (binding, True):
                        result["state"] = "TARGET_CHANGED"
                        return result
                elif power == "STANDBY":
                    payload = None
                    if _p2_usb_sysfs(name, dev, seq) != (binding, True):
                        result["state"] = "TARGET_CHANGED"
                        return result
                else:
                    return result
            result["same_fd_verified"] = True
            result["state"] = "STANDBY_REPORTED" if payload is None else "CAPTURED"
            if payload is not None:
                result["payload_b64"] = base64.b64encode(payload).decode("ascii")
        finally:
            os.close(fd)
    except PermissionError:
        result.update(state="TARGET_CHANGED" if result["state"] not in ("IDENTITY_UNQUALIFIED", "ACCESS_UNAVAILABLE") else result["state"],
                      same_fd_verified=False, payload_b64="")
    except (OSError, ValueError, UnicodeError):
        result.update(same_fd_verified=False, payload_b64="")
    return result


def _p2_usb_worker():
    if len(sys.argv) != 2:
        raise ValueError("Fixed USB selector required")
    print(json.dumps(_p2_usb_capture(json.loads(sys.argv[1])), sort_keys=True, separators=(",", ":")))


def _p2_usb_health_result(value, *, projected=False):
    fields = {"state", "bridge", "power", "same_fd_verified"}
    extra = {"health", "physical_identity_verified", "no_wake_verified", "smartctl_exit_bits"}
    if (type(value) is not dict or set(value) != fields | (extra if projected else {"payload_b64"}) or
            type(value["same_fd_verified"]) is not bool or value["power"] not in ("UNKNOWN", "STANDBY", "ACTIVE_OR_IDLE")):
        raise ValueError("Unqualified USB health response")
    bridge = value["bridge"]
    ids = None
    if bridge is not None:
        if (type(bridge) is not dict or set(bridge) != {"vid", "pid", "revision", "driver"} or
                bridge["driver"] not in ("uas", "usb-storage") or any(type(bridge[k]) is not str or
                not re.fullmatch(r"[0-9a-f]{4}", bridge[k]) for k in ("vid", "pid", "revision"))):
            raise ValueError("Unqualified USB bridge response")
        ids = tuple(bridge[k] for k in ("vid", "pid", "revision"))
    state = value["state"]
    failures = ("IDENTITY_UNQUALIFIED", "TARGET_CHANGED", "UNSUPPORTED_BRIDGE", "UNSUPPORTED_ABI", "RUNTIME_POWER_UNQUALIFIED",
                "POWER_UNQUALIFIED", "MEDIA_IDENTITY_UNQUALIFIED", "SMART_READ_UNAVAILABLE", "ACCESS_UNAVAILABLE")
    good = ("OBSERVED", "PARTIAL") if projected else ("CAPTURED",)
    if state not in failures + good + ("STANDBY_REPORTED",):
        raise ValueError("Unknown USB health state")
    if state == "UNSUPPORTED_BRIDGE" and (ids is None or ids in USB_SAT_REVIEWED):
        raise ValueError("Contradictory USB bridge response")
    if state in good + ("STANDBY_REPORTED",):
        if (ids not in USB_SAT_REVIEWED or value["same_fd_verified"] is not True or
                value["power"] != ("STANDBY" if state == "STANDBY_REPORTED" else "ACTIVE_OR_IDLE")):
            raise ValueError("Unqualified USB successful result")
    elif value["same_fd_verified"]:
        raise ValueError("Failure cannot claim verified FD")
    if projected:
        if any(value[k] is not False for k in ("physical_identity_verified", "no_wake_verified")) or value["smartctl_exit_bits"] is not None:
            raise ValueError("Unsupported USB health claim")
        health = value["health"]
        if state in good:
            keys = {"scope", "state", "reported_revision", "attributes", "vendor_raw_values_interpreted",
                    "threshold_status_verified", "physical_identity_verified", "overall_health_verified"}
            if (type(health) is not dict or set(health) != keys or health["scope"] != "reported-ata-smart-attribute-table" or
                    health["state"] != state or type(health["reported_revision"]) is not int or not 0 < health["reported_revision"] < 65535 or
                    any(health[k] is not False for k in keys - {"scope", "state", "reported_revision", "attributes"}) or
                    type(health["attributes"]) is not list or len(health["attributes"]) > 30 or
                    bool(health["attributes"]) != (state == "OBSERVED")):
                raise ValueError("Unqualified SMART table")
            seen = set()
            for attr in health["attributes"]:
                bounds = {"id": (1, 254), "reported_flags": (0, 65535), "reported_current": (0, 255), "reported_worst": (0, 255)}
                if (type(attr) is not dict or set(attr) != set(bounds) or any(type(attr[k]) is not int or not lo <= attr[k] <= hi
                        for k, (lo, hi) in bounds.items()) or attr["id"] in seen):
                    raise ValueError("Unqualified SMART attribute")
                seen.add(attr["id"])
        elif health is not None:
            raise ValueError("Unqualified SMART payload on failure")
        return value
    if type(value["payload_b64"]) is not str or len(value["payload_b64"]) > 684:
        raise ValueError("Unqualified SMART payload size")
    health = None
    if state == "CAPTURED":
        health = raw._normalize_bound_health_payload("ATA_SAT_SMART", base64.b64decode(value["payload_b64"], validate=True))
        if health is None:
            raise ValueError("Unqualified SMART payload")
        state = health["state"]
    elif value["payload_b64"]:
        raise ValueError("Unexpected SMART payload")
    return _p2_usb_health_result({**{k: value[k] for k in fields}, "state": state, "health": health,
            "physical_identity_verified": False, "no_wake_verified": False, "smartctl_exit_bits": None}, projected=True)


def _p2_thin_rows(rows):
    # Preserve typed kernel counters, not target-specific free-form status.
    if type(rows) is not list or len(rows) > 2048:
        raise ValueError("Unqualified DM status rows")
    seen = set()
    for row in rows:
        base = {"name", "start_sector", "sector_count", "target"}
        if (type(row) is not dict or not base <= set(row) or
                type(row["name"]) is not str or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,255}", row["name"]) or
                type(row["target"]) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", row["target"]) or
                any(type(row[k]) is not int or not 0 <= row[k] < 2**64 for k in ("start_sector", "sector_count")) or
                row["sector_count"] == 0 or (row["name"], row["start_sector"]) in seen):
            raise ValueError("Unqualified DM target")
        seen.add((row["name"], row["start_sector"]))
        if row["target"] == "thin-pool":
            if set(row) != base | {"metadata_blocks", "data_blocks", "reported_failure"} or type(row["reported_failure"]) is not bool:
                raise ValueError("Incomplete thin-pool counters")
            for k in ("metadata_blocks", "data_blocks"):
                v = row[k]
                if type(v) is not list or len(v) != 2 or any(type(n) is not int for n in v) or not 0 <= v[0] <= v[1] < 2**64 or not v[1]:
                    raise ValueError("Unqualified thin-pool ratio")
        elif set(row) != base:
            raise ValueError("Unexpected DM fields")
    return rows


@dataclass(frozen=True)
class Policy:
    # Accelerated settings are explicitly fixture-only, never a live profile.
    batch_ns: int = BATCH_SECONDS * NS
    batch_units: int = 64
    soft_usec: int = BATCH_CPU_SOFT_USEC
    hard_usec: int = BATCH_CPU_HARD_USEC
    command_ns: int = 30 * NS
    term_ns: int = 5 * NS
    kill_ns: int = 10 * NS
    output_cap: int = OUTPUT_CAP
    raw_cap: int = RAW_CAP
    disk_cap: int = DISK_CAP
    stale_ns: int = 60 * NS
    replay_ns: int = 3600 * NS
    pressure_ns: int = 900 * NS
    cooldown_ns: int = 30 * NS

    def __post_init__(self):
        caps = (BATCH_SECONDS * NS, 64, BATCH_CPU_SOFT_USEC, BATCH_CPU_HARD_USEC,
                300 * NS, 5 * NS, 10 * NS, OUTPUT_CAP, RAW_CAP, DISK_CAP, 60 * NS, 3600 * NS, 900 * NS, 120 * NS)
        if (any(type(v) is not int or not 0 < v <= cap for v, cap in zip(asdict(self).values(), caps))
                or self.soft_usec >= self.hard_usec or self.term_ns + self.kill_ns >= self.batch_ns
                or self.raw_cap > self.disk_cap):
            raise ValueError("Invalid bounded fixture policy")


class BatchBudget:
    """Absolute wall and cumulative CPU admission; never reset total CPU."""
    def __init__(self, deadline, policy, cpu):
        self.deadline, self.policy = deadline, policy
        self.origin = self.last = self.base = cpu
        self.started = deadline.elapsed_ns()
        self.sequence = 0

    def sample(self, cpu):
        if type(cpu) is not int or cpu < self.last:
            raise raw.LocalAuditError("CPU counter regressed or unavailable")
        self.last = cpu
        return cpu - self.base

    def remaining(self):
        return max(0, min(self.policy.batch_ns - (self.deadline.elapsed_ns() - self.started),
                          self.deadline.remaining_ns(collection=True)))

    def admit(self, cpu):
        used = self.sample(cpu)
        if used >= self.policy.soft_usec:
            return 0
        # Conservative quota estimate plus period margin; hard limit is also
        # sampled during execution. Sampling is not a kernel-exact CPU cap.
        cpu_ns = max(0, (self.policy.hard_usec - used - 100_000) * 4_000
                     - self.policy.term_ns - self.policy.kill_ns)
        offered = min(self.remaining() - self.policy.term_ns - self.policy.kill_ns, cpu_ns)
        return self.policy.command_ns if offered >= self.policy.command_ns else 0

    def rollover(self, cpu):
        self.sample(cpu)
        self.base, self.started = cpu, self.deadline.elapsed_ns()
        self.sequence += 1

    @property
    def total_usec(self):
        return self.last - self.origin


def _write_control(fd, name, value, *, dynamic_cpu=False):
    if (name not in LIMITS and name not in ("cgroup.kill", "cgroup.procs")) or (
            name in LIMITS and LIMITS[name] != value and not
            (dynamic_cpu is True and name == "cpu.max" and value == "10000 100000")) or (name == "cgroup.kill" and value != "1") or (
            name == "cgroup.procs" and not (value.isascii() and value.isdigit() and int(value) > 1)):
        raise raw.LocalAuditError("Unregistered C06 control")
    handle = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        data = value.encode("ascii")
        if os.write(handle, data) != len(data):
            raise raw.LocalAuditError("Incomplete C06 control write")
    finally:
        os.close(handle)


class StorageInterrupted(raw.LocalAuditError):
    """An actual write failed; a partially written record is never promoted."""


def _storage_interrupted(exc):
    return isinstance(exc, StorageInterrupted) or (
        isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT))


class SharedBoundaryError(raw.LocalAuditError):
    """The shared resource policy is no longer independently established."""


class Leaf:
    enforced = True

    def __init__(self, fd, validate):
        self.fd, self.validate = fd, validate
        self._last_limit_check = None
        self.rate = 25

    def set_rate(self, rate):
        if type(rate) is not int or rate not in (10, 25):
            raise SharedBoundaryError("Unregistered CPU rate")
        self.check_limits(force=True)
        if self.populated():
            raise SharedBoundaryError("CPU rate change requires empty owned leaf")
        if rate != self.rate:
            _write_control(self.fd, "cpu.max", f"{rate * 1000} 100000", dynamic_cpu=True)
            self.rate = rate
        self.check_limits(force=True)

    def check_limits(self, *, force=False):
        # Bound readback overhead; force checks on both sides of each unit.
        # This detects sampled drift, not a transient change between samples.
        now = _boottime_ns()
        if not force and self._last_limit_check is not None and now - self._last_limit_check < NS:
            return
        try:
            self.validate()
            if any(raw._control_read(self.fd, key) != (f"{self.rate * 1000} 100000" if key == "cpu.max" else value)
                   for key, value in LIMITS.items()):
                raise SharedBoundaryError("Cgroup limits changed")
        except (OSError, raw.LocalAuditError) as exc:
            raise SharedBoundaryError("Cgroup resource boundary unverified") from exc
        self._last_limit_check = now

    def usage(self):
        self.validate()
        n = raw._control_fields(self.fd, "cpu.stat").get("usage_usec")
        if type(n) is not int or n < 0:
            raise raw.LocalAuditError("Missing CPU accounting")
        return n

    def populated(self):
        self.validate()
        n = raw._control_fields(self.fd, "cgroup.events").get("populated")
        if n not in (0, 1):
            raise raw.LocalAuditError("Unknown cgroup population")
        return bool(n)

    def attach(self, proc):
        # proc is the just-spawned gated worker, not a caller-provided PID.
        self.validate()
        if self.populated() or _exited(proc):
            raise raw.LocalAuditError("Cgroup not empty or worker exited")
        self.check_limits(force=True)
        _write_control(self.fd, "cgroup.procs", str(proc.pid))
        if set(raw._control_read(self.fd, "cgroup.procs").split()) != {str(proc.pid)}:
            raise raw.LocalAuditError("Cgroup attach not confirmed")

    def kill(self):
        self.validate()
        if self.populated():
            _write_control(self.fd, "cgroup.kill", "1")


@contextmanager
def delegated_leaf(*, admission=None, deadline=None):
    """Require existing exclusive delegation; never enable controllers."""
    if admission is not None:
        from .mvp02_admission import require_active
        require_active(admission, deadline, collection=True)
    elif Path("/etc/pve").exists():
        raise raw.LocalAuditError("Offline fixture forbidden on PVE")
    if not any(line.split(" - ", 1)[0].split()[4:5] == ["/sys/fs/cgroup"] and
               line.split(" - ", 1)[-1].split()[:1] == ["cgroup2"]
               for line in Path("/proc/self/mountinfo").read_text().splitlines()):
        raise raw.LocalAuditError("Unified cgroup v2 required")
    root = os.open(PARENT.parent, FLAGS)
    parent = leaf = None
    name = "mvp02-" + uuid.uuid4().hex
    try:
        parent = os.open(PARENT.name, FLAGS, dir_fd=root)
        raw._check_dir(parent, private=False)
        if (os.fstat(parent).st_uid != os.geteuid() or raw._control_read(parent, "cgroup.procs")
                or raw._control_read(parent, "cgroup.type") != "domain"
                or not {"cpu", "memory", "pids"} <= set(raw._control_read(parent, "cgroup.subtree_control").split())
                or any(stat.S_ISDIR(os.stat(n, dir_fd=parent, follow_symlinks=False).st_mode) for n in os.listdir(parent))):
            raise raw.LocalAuditError("Exclusive predelegated empty parent required")
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Recheck child directories under the cooperative lock.
        if any(stat.S_ISDIR(os.stat(n, dir_fd=parent, follow_symlinks=False).st_mode) for n in os.listdir(parent)):
            raise raw.LocalAuditError("Existing leaf requires reconciliation")
        os.mkdir(name, 0o700, dir_fd=parent)
        leaf = os.open(name, FLAGS, dir_fd=parent)
        def validate():
            raw._check_dir(parent, private=False)
            raw._check_dir(leaf, private=False)
            raw._check_binding(root, PARENT.name, parent)
            raw._check_binding(parent, name, leaf)
            if raw._directory_identity(root) != (os.stat(PARENT.parent).st_dev, os.stat(PARENT.parent).st_ino):
                raise raw.LocalAuditError("Cgroup mount binding changed")
        validate()
        for control, value in LIMITS.items():
            _write_control(leaf, control, value)
            if raw._control_read(leaf, control) != value:
                raise raw.LocalAuditError("Cgroup limit readback mismatch")
        handle = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=leaf)
        os.close(handle)
        boundary = Leaf(leaf, validate)
        if boundary.populated():
            raise raw.LocalAuditError("New leaf populated")
        yield boundary
    finally:
        try:
            if leaf is not None:
                # Do not delete/kill unknown or still-populated leaves here.
                raw._check_binding(root, PARENT.name, parent)
                raw._check_binding(parent, name, leaf)
                if raw._control_fields(leaf, "cgroup.events").get("populated") == 0:
                    os.rmdir(name, dir_fd=parent)
                else:
                    raise raw.LocalAuditError("Owned leaf not proved empty; retained")
        finally:
            for fd in (leaf, parent, root):
                if fd is not None:
                    os.close(fd)


class FixtureGroup:
    """For fixed harmless subprocess tests only; no kernel limit claim."""
    enforced = False
    def usage(self):
        return 0  # Never interpreted as measured CPU.
    def check_limits(self, *, force=False):
        pass  # Group-only fixtures never establish kernel control.
    def attach(self, proc):
        pass
    def populated(self):
        return False  # Unknown outside the owned process group.
    def kill(self):
        pass


# The child accepts only the single-byte release gate before fixed work.
# No caller command/argv, PVE endpoint, credentials or shell is accepted.
PROGRAMS = MappingProxyType({"ok": "print('fixture')", "fail": "raise SystemExit(7)",
    "hang": "time.sleep(60)", "ignore-term": "signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(60)",
    "flood": "while True: os.write(1, b'x'*4096)",
    "heartbeat": "for _ in range(1200): print('heartbeat', flush=True); time.sleep(.05)",
    "detached": "p=os.fork()\nif p==0:\n os.setsid(); os.close(1); os.close(2); time.sleep(.8); os._exit(0)\nprint('fixture')"})
GATE = "import os,sys,time,signal\nif sys.stdin.buffer.read(1)!=b'1': raise SystemExit(98)\nos.nice(10)\n"


def _exited(proc):
    # WNOWAIT preserves the leader PID until group signals are finished.
    return os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _signal_group(proc, sig):
    if proc.returncode is not None:
        return
    try:
        os.killpg(proc.pid, sig)
    except ProcessLookupError:
        pass


def _terminate(proc, boundary, hard_end, policy, *, immediate=False):
    _signal_group(proc, signal.SIGTERM)
    until = min(hard_end, _boottime_ns() + (0 if immediate else policy.term_ns))
    while _boottime_ns() < until and (not _exited(proc) or boundary.populated()):
        time.sleep(.01)
    # Kill before reaping the leader; cgroup.kill also reaches setsid children.
    _signal_group(proc, signal.SIGKILL)
    boundary.kill()
    until = min(hard_end, _boottime_ns() + policy.kill_ns)
    while _boottime_ns() < until and (not _exited(proc) or boundary.populated()):
        time.sleep(.01)
    if not _exited(proc):
        return None, False
    return proc.wait(timeout=.01), boundary.enforced and not boundary.populated()


def _space(fd, policy, used, *, reserve=0):
    fs = os.fstatvfs(fd)
    filesystem_reserve = max(2 * 1024**3, fs.f_blocks * fs.f_frsize // 10)
    if type(reserve) is not int or reserve < 0:
        raise ValueError("Invalid finalization reserve")
    return max(0, min(fs.f_bavail * fs.f_frsize - filesystem_reserve - METADATA_RESERVE - reserve,
                      policy.disk_cap - used - METADATA_RESERVE - reserve))


def capture_fixture(fd, prefix, mode, *, boundary, budget, duration_ns, cap, check, stored=0, payload=None, reserve=0):
    """Actual bounded subprocess with streamed Raw. Only fixed fixture modes."""
    if (mode not in (*PROGRAMS, "payload") or not 0 < cap <= budget.policy.output_cap or duration_ns <= 0
            or (mode == "payload" and (type(payload) is not bytes or len(payload) > FIXTURE_PAYLOAD_CAP))
            or (mode != "payload" and payload is not None)):
        raise ValueError("Invalid capture admission")
    program = ("import base64; sys.stdout.buffer.write(base64.b64decode(" +
               repr(base64.b64encode(payload)) + ", validate=True))" if mode == "payload" else PROGRAMS[mode])
    expected = payload if mode == "payload" else b"fixture\n"
    return _capture_worker(fd, prefix, (sys.executable, "-I", "-B", "-c", GATE + program),
                           mode=mode, expected=expected, boundary=boundary, budget=budget,
                           duration_ns=duration_ns, cap=cap, check=check, stored=stored, reserve=reserve)


PROJECTION_CAP = 1024 * 1024


# P3 candidate routes: passive, fixed local GETs; no new credential or
# daemon access, no caller-supplied path. Scope is caller-visible metadata.
P3_PVE_PATHS = MappingProxyType({
    "p3-network-config": "/nodes/{node}/network",
    "p3-dns": "/nodes/{node}/dns",
    "p3-firewall-options": "/cluster/firewall/options",
    "p3-sdn-vnets": "/cluster/sdn/vnets",
    "p3-sdn-zones": "/cluster/sdn/zones",
    "p3-users": "/access/users",
    "p3-roles": "/access/roles",
    "p3-acl": "/access/acl",
    "p3-ha": "/cluster/ha/resources",
    "p3-replication": "/cluster/replication",
    "p3-time": "/nodes/{node}/time",
    "p3-subscription": "/nodes/{node}/subscription",
    "p3-repositories": "/nodes/{node}/apt/repositories",
})
P3_PBS = frozenset(("pbs-datastores", "pbs-tasks", "pbs-verify", "pbs-prune", "pbs-gc", "pbs-sync", "pbs-acl", "pbs-versions"))
P3_DOCKER = "p3-docker-inventory"
P3_NATIVE_PBS = "p3-pbs-native-detail"
class _W3DockerLimit(ValueError):
    pass


def _w3_docker_inspect_fields(value, known_volumes=()):
    # Owner-approved Inspect subset; missing fields are not defaults.
    config = value["HostConfig"]
    if type(config) is not dict:
        raise ValueError("inspect configuration")
    out = {"HostConfig": {}}
    host = out["HostConfig"]
    for key in ("Memory", "MemorySwap", "NanoCpus", "CpuQuota", "CpuPeriod", "PidsLimit"):
        if key not in config:
            continue
        v = config[key]
        minimum = -1 if key in ("MemorySwap", "CpuQuota", "PidsLimit") else 0
        if not (key == "PidsLimit" and v is None) and (type(v) is not int or not minimum <= v <= 2**63-1):
            raise ValueError("inspect resource type")
        host[key] = v
    if "Privileged" in config:
        if type(config["Privileged"]) is not bool:
            raise ValueError("inspect privilege type")
        host["Privileged"] = config["Privileged"]
    capabilities = set(("ALL CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP "
        "LINUX_IMMUTABLE NET_BIND_SERVICE NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE "
        "SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME "
        "SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG "
        "WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE").split())
    for key in ("CapAdd", "CapDrop"):
        if key not in config:
            continue
        values = config[key]
        if values is None:
            host[key] = None
            continue
        if type(values) is not list:
            raise ValueError("inspect capability type")
        if len(values) > 64:
            raise _W3DockerLimit("inspect capability bound")
        if any(type(v) is not str or v.removeprefix("CAP_") not in capabilities for v in values):
            raise ValueError("inspect capability enum")
        host[key] = sorted(set(v.removeprefix("CAP_") for v in values))
    state = value.get("State")
    if state is not None and type(state) is not dict:
        raise ValueError("inspect state type")
    health = state.get("Health") if state is not None else None
    if health is not None:
        if type(health) is not dict or health.get("Status") not in ("none", "starting", "healthy", "unhealthy"):
            raise ValueError("inspect health enum")
        out["State"] = {"Health": {"Status": health["Status"]}}
    if "Mounts" in value and value["Mounts"] is not None:
        mounts = value["Mounts"]
        if type(mounts) is not list:
            raise ValueError("inspect mount type")
        if len(mounts) > 64:
            raise _W3DockerLimit("inspect mount bound")
        out["Mounts"] = []
        for m in mounts:
            if type(m) is not dict or type(m.get("Type")) is not str:
                raise ValueError("inspect mount row")
            typ = m["Type"] if m["Type"] in ("bind", "volume", "tmpfs", "npipe", "cluster") else "unknown"
            row = {"Type": typ}
            if typ == "volume":
                name = m.get("Name")
                # Reuse only an already observed list name for this container.
                # A new or absent name is not an authorized backing identity.
                if type(name) is str and name in known_volumes and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,199}", name):
                    row["Name"] = name
            if "RW" in m:
                if type(m["RW"]) is not bool:
                    raise ValueError("inspect mount RW type")
                row["RW"] = m["RW"]
            out["Mounts"].append(row)
    return out


# Do not run docker CLI, use DOCKER_HOST, open an activation socket, or
# follow a replaced socket pathname. The worker deliberately supports only
# the narrower direct-listener case (systemd socket absent/masked).
P3_DOCKER_PROGRAM = r"""
import http.client, json, os, re, socket, stat, struct, subprocess, time
from pathlib import Path
PATH = '/run/docker.sock'
CAP = 262144
END = 0
LISTS = ('/containers/json?all=1','/images/json?all=1','/networks','/volumes')
class _W3DockerLimit(ValueError):
    pass


def _w3_docker_inspect_fields(value, known_volumes=()):
    # Owner-approved Inspect subset; missing fields are not defaults.
    config = value["HostConfig"]
    if type(config) is not dict:
        raise ValueError("inspect configuration")
    out = {"HostConfig": {}}
    host = out["HostConfig"]
    for key in ("Memory", "MemorySwap", "NanoCpus", "CpuQuota", "CpuPeriod", "PidsLimit"):
        if key not in config:
            continue
        v = config[key]
        minimum = -1 if key in ("MemorySwap", "CpuQuota", "PidsLimit") else 0
        if not (key == "PidsLimit" and v is None) and (type(v) is not int or not minimum <= v <= 2**63-1):
            raise ValueError("inspect resource type")
        host[key] = v
    if "Privileged" in config:
        if type(config["Privileged"]) is not bool:
            raise ValueError("inspect privilege type")
        host["Privileged"] = config["Privileged"]
    capabilities = set(("ALL CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP "
        "LINUX_IMMUTABLE NET_BIND_SERVICE NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE "
        "SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME "
        "SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG "
        "WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE").split())
    for key in ("CapAdd", "CapDrop"):
        if key not in config:
            continue
        values = config[key]
        if values is None:
            host[key] = None
            continue
        if type(values) is not list:
            raise ValueError("inspect capability type")
        if len(values) > 64:
            raise _W3DockerLimit("inspect capability bound")
        if any(type(v) is not str or v.removeprefix("CAP_") not in capabilities for v in values):
            raise ValueError("inspect capability enum")
        host[key] = sorted(set(v.removeprefix("CAP_") for v in values))
    state = value.get("State")
    if state is not None and type(state) is not dict:
        raise ValueError("inspect state type")
    health = state.get("Health") if state is not None else None
    if health is not None:
        if type(health) is not dict or health.get("Status") not in ("none", "starting", "healthy", "unhealthy"):
            raise ValueError("inspect health enum")
        out["State"] = {"Health": {"Status": health["Status"]}}
    if "Mounts" in value and value["Mounts"] is not None:
        mounts = value["Mounts"]
        if type(mounts) is not list:
            raise ValueError("inspect mount type")
        if len(mounts) > 64:
            raise _W3DockerLimit("inspect mount bound")
        out["Mounts"] = []
        for m in mounts:
            if type(m) is not dict or type(m.get("Type")) is not str:
                raise ValueError("inspect mount row")
            typ = m["Type"] if m["Type"] in ("bind", "volume", "tmpfs", "npipe", "cluster") else "unknown"
            row = {"Type": typ}
            if typ == "volume":
                name = m.get("Name")
                # Reuse only an already observed list name for this container.
                # A new or absent name is not an authorized backing identity.
                if type(name) is str and name in known_volumes and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,199}", name):
                    row["Name"] = name
            if "RW" in m:
                if type(m["RW"]) is not bool:
                    raise ValueError("inspect mount RW type")
                row["RW"] = m["RW"]
            out["Mounts"].append(row)
    return out


class RequestFailure(ValueError):
    pass
def remaining():
    v=END-time.monotonic()
    if v <= 0: raise TimeoutError('deadline')
    return v
def bounded(path, cap):
    with open(path,'rb') as f:
        data=f.read(cap+1)
    if len(data)>cap: raise ValueError('bound')
    return data.decode('ascii','strict')
def pairs(items):
    out={}
    for k,v in items:
        if k in out: raise ValueError('duplicate')
        out[k]=v
    return out
def unit(name):
    p=subprocess.run(('/usr/bin/systemctl','show','--no-pager','--all',
        '--property=Id,LoadState,ActiveState,SubState,MainPID',name),
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C','SYSTEMD_PAGER':'cat'},
        timeout=min(2,remaining()),check=True)
    if len(p.stdout)>4096: raise ValueError('unit bound')
    d=pairs([tuple(x.split('=',1)) for x in p.stdout.decode('ascii').splitlines()])
    if d.get('Id')!=name: raise ValueError('unit')
    return d
def proc_identity(pid):
    root=Path('/proc')/str(pid)
    if root.stat().st_uid!=0: raise ValueError('owner')
    exe=os.readlink(root/'exe')
    if exe not in ('/usr/bin/dockerd','/usr/sbin/dockerd'): raise ValueError('executable')
    st=os.stat(exe); running=os.stat(root/'exe')
    if (st.st_dev,st.st_ino)!=(running.st_dev,running.st_ino) or st.st_uid!=0 or st.st_mode&0o022 or not stat.S_ISREG(st.st_mode): raise ValueError('executable')
    fields=bounded(root/'stat',4096).rsplit(')',1)[1].split()
    return (pid,fields[19],st.st_dev,st.st_ino)
def holds(pid, inode):
    directory=Path('/proc')/str(pid)/'fd'
    count=0; found=False
    for entry in directory.iterdir():
        remaining(); count+=1
        if count>4096: raise ValueError('fd bound')
        try:
            found=found or os.readlink(entry)=='socket:['+inode+']'
        except FileNotFoundError:
            # A disappearing FD is not a stable exclusion proof.
            raise ValueError('fd drift')
    return found
def listen_inode():
    rows=[]
    for row in bounded('/proc/net/unix',CAP).splitlines()[1:]:
        f=row.split(maxsplit=7)
        if len(f)==8 and f[7] in (PATH,'/var/run/docker.sock'):
            if f[3:6]!=['00010000','0001','01'] or not f[6].isdigit(): raise ValueError('listener')
            rows.append(f[6])
    if len(rows)!=1: raise ValueError('listener')
    return rows[0]
def guard(fd):
    remaining()
    a=unit('docker.service'); b=unit('docker.socket')
    if (a.get('LoadState'),a.get('ActiveState'),a.get('SubState'))!=('loaded','active','running'):
        raise ValueError('daemon inactive')
    if b.get('LoadState') not in ('not-found','masked') or b.get('ActiveState')!='inactive':
        raise ValueError('activation not excluded')
    if not re.fullmatch(r'[1-9][0-9]{0,8}',a.get('MainPID','')) or int(a['MainPID'])<=1:
        raise ValueError('pid')
    pid=int(a['MainPID']); ident=proc_identity(pid)
    st=os.fstat(fd); current=os.lstat(PATH)
    if (st.st_dev,st.st_ino)!=(current.st_dev,current.st_ino): raise ValueError('path drift')
    inode=listen_inode()
    if not holds(pid,inode) or holds(1,inode): raise ValueError('listener ownership')
    return ident,inode
# No connection to a pathname after it is replaced. Peer identity is checked
# before any HTTP request. Never use a proxy, daemon CLI, POST or retry.
def get(fd, path, pid):
    if path not in LISTS and not re.fullmatch(r'/containers/[0-9a-f]{64}/json',path): raise ValueError('route')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(min(3,remaining())); conn.connect('/proc/self/fd/'+str(fd))
        peer=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        if peer[0]!=pid or peer[1]!=0: raise ValueError('peer')
        conn.settimeout(min(3,remaining()))
        conn.sendall(('GET '+path+' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode('ascii'))
        with http.client.HTTPResponse(conn) as response:
            response.begin()
            if response.status!=200: raise RequestFailure('ACCESS_UNAVAILABLE' if response.status in (401,403) else 'EXECUTION_FAILED')
            received=bytearray()
            while True:
                conn.settimeout(min(3,remaining()))
                chunk=response.read1(min(8192,CAP+1-len(received)))
                if not chunk: break
                received.extend(chunk)
                if len(received)>CAP: raise RequestFailure('LIMIT_EXCEEDED')
        try:
            return json.loads(received.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('constant')))
        except (ValueError, UnicodeError, RecursionError):
            raise RequestFailure('PARSE_FAILED') from None
def minimize(path, data, known_volumes=()):
    # Project even before guest stdout crosses the host boundary.
    def rows(value):
        if type(value) is list and len(value)>1000: raise _W3DockerLimit('rows')
        if type(value) is not list or any(type(x) is not dict for x in value): raise ValueError('rows')
        return value
    # Keep these checks aligned with the existing host list projection.
    # Reject the affected response before emitting PARTIAL, not its peers.
    def literal(value, pattern):
        if type(value) is not str or not re.fullmatch(pattern,value): raise ValueError('metadata')
        return value
    name=r'[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,199}'
    image=r'[A-Za-z0-9][A-Za-z0-9_./:@+-]{0,199}'
    digest=r'sha256:[a-f0-9]{64}'
    if path==LISTS[0]:
        out=[]
        for r in rows(data):
            net=r['NetworkSettings']['Networks']; labels=r.get('Labels'); state=r['State']
            if type(net) is not dict or type(labels) not in (dict,type(None)) or type(state) is not str: raise ValueError('relations')
            if len(net)>64: raise _W3DockerLimit('relations')
            mounts=rows(r['Mounts']); ports=rows(r['Ports'])
            if len(mounts)>64 or len(ports)>256: raise _W3DockerLimit('relations')
            clean_ports=[]
            for p in ports:
                if p.get('Type') not in ('tcp','udp','sctp') or any(type(p.get(k)) is not int or not 1<=p[k]<=65535 for k in ('PrivatePort','PublicPort') if k=='PrivatePort' or k in p):
                    raise ValueError('port')
                clean_ports.append({k:p[k] for k in ('Type','PrivatePort','PublicPort') if k in p})
            clean_mounts=[]
            for m in mounts:
                typ=m.get('Type')
                if type(typ) is not str: raise ValueError('mount')
                clean_mounts.append({'Type':typ if typ in ('bind','volume','tmpfs','npipe','cluster') else 'unknown',
                                     **({'Name':literal(m.get('Name'),name)} if typ=='volume' else {})})
            out.append({'Id':r['Id'],'ImageID':literal(r['ImageID'],digest),
                'State':state if state in ('created','restarting','running','removing','paused','exited','dead') else 'unknown',
                'Ports':clean_ports,'Mounts':clean_mounts,
                'NetworkSettings':{'Networks':{literal(k,name):{} for k in net}},
                'Labels':{k:literal(labels[k],name) for k in ('com.docker.compose.project','com.docker.compose.service') if (labels or {}).get(k) is not None}})
        # The existing global container identity check remains in main().
        return out
    if path==LISTS[1]:
        out=[]
        for r in rows(data):
            tags=r.get('RepoTags')
            if type(tags) not in (list,type(None)): raise ValueError('tags')
            tags=tags or []
            if len(tags)>20: raise _W3DockerLimit('tags')
            out.append({'Id':literal(r['Id'],digest),'RepoTags':[literal(t,image) for t in tags]})
        return out
    def named_rows(value):
        return [{'Name':literal(r['Name'],name),'Driver':literal(r['Driver'],name)} for r in rows(value)]
    if path==LISTS[2]: return named_rows(data)
    if path==LISTS[3]: return {'Volumes':named_rows(data['Volumes'])}
    ident=path.split('/')[2]
    policy=data['HostConfig']['RestartPolicy']
    if (data.get('Id')!=ident or type(policy) is not dict or policy.get('Name') not in ('','no','always','unless-stopped','on-failure')
            or type(policy.get('MaximumRetryCount')) is not int or not 0<=policy['MaximumRetryCount']<=2**31-1):
        raise ValueError('inspect identity or restart policy')
    out=_w3_docker_inspect_fields(data, known_volumes)
    out['Id']=ident
    out['HostConfig']['RestartPolicy']={'Name':policy['Name'] or 'no','MaximumRetryCount':policy['MaximumRetryCount']}
    return out
def main():
    global END
    END=time.monotonic()+12
    if os.geteuid()!=0 or bounded('/proc/1/comm',64).strip()!='systemd': raise ValueError('unsupported')
    parent=os.lstat('/run')
    if parent.st_uid!=0 or parent.st_mode&0o022 or not stat.S_ISDIR(parent.st_mode): raise ValueError('parent')
    fd=os.open(PATH,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid!=0 or st.st_mode&0o007: raise ValueError('socket')
        identity=guard(fd); result={}; dispositions={}
        def query(path):
            if guard(fd)!=identity: raise ValueError('drift')
            try:
                value=get(fd,path,identity[0][0])
            except RequestFailure as exc:
                state=str(exc)
            except PermissionError:
                state='ACCESS_UNAVAILABLE'
            except (OSError,http.client.HTTPException):
                state='TRANSPORT_FAILED'
            else:
                try:
                    known_volumes=()
                    if path not in LISTS:
                        ident=path.split('/')[2]
                        known_volumes=[m.get('Name') for r in result.get(LISTS[0],[]) if r['Id']==ident
                                       for m in r['Mounts'] if m.get('Type')=='volume']
                    value=minimize(path,value,known_volumes)
                    state='PARTIAL'
                except _W3DockerLimit:
                    state='LIMIT_EXCEEDED'
                except (ValueError,TypeError,KeyError,IndexError,RecursionError):
                    state='PARSE_FAILED'
            # Peer/guard drift still aborts; no receipt on uncertain identity.
            if guard(fd)!=identity: raise ValueError('drift')
            dispositions[path]=state
            if state=='PARTIAL': result[path]=value
        for path in LISTS: query(path)
        ids=[r['Id'] for r in result.get(LISTS[0],[])]
        if len(ids)!=len(set(ids)) or any(type(i) is not str or not re.fullmatch(r'[0-9a-f]{64}',i) for i in ids): raise ValueError('identities')
        for ident in sorted(ids)[:8]: query('/containers/'+ident+'/json')
        encoded=json.dumps({'guard':'DIRECT_LISTENER_PINNED','responses':result,'dispositions':dispositions},sort_keys=True,separators=(',',':'),allow_nan=False)
        if len(encoded)>1048576: raise ValueError('projection bound')
        print(encoded)
    finally: os.close(fd)
if __name__=='__main__':
    try: main()
    except (OSError,ValueError,TypeError,KeyError,IndexError,RuntimeError,TimeoutError,subprocess.SubprocessError,http.client.HTTPException):
        raise SystemExit(3)
"""
P3_DOCKER_VECTOR = ("/usr/bin/python3", "-I", "-B", "-c", P3_DOCKER_PROGRAM)
# PBS worker executes signed package code from the same source tree. No
# credential paths or endpoint selectors are accepted from the caller.
P3_PBS_VECTOR = ("/usr/bin/python3", "-I", "-B", "-c",
    "import sys;sys.path.insert(0,sys.argv[1]);from pve_deepaudit.mvp02_execution import _p3_pbs_native_worker;_p3_pbs_native_worker()",
    )

P3_UNITS = MappingProxyType({"app-docker-unit": "docker.service", "app-pbs-unit": "proxmox-backup-proxy.service"})
P3_NIC_IDS = tuple(f"p3-nic-{kind}-{i:02d}" for i in range(8) for kind in ("driver", "link"))
P3_TARGET_METADATA = ("p3-snapshot", "p3-pending")
W2_CURRENT = "w2-current-config"
W2_WORKLOAD = "w2-workload"
P3_FIREWALL_UNITS = MappingProxyType({"p3-firewall-legacy": "pve-firewall.service", "p3-firewall-nft": "proxmox-firewall.service"})
P3_HOST_VECTORS = MappingProxyType({
    "p3-ipv6-runtime": ("/usr/sbin/ip", "-j", "-6", "address", "show"),
    "p3-uptime": ("/usr/bin/cat", "/proc/uptime"),
    **{key: ("/usr/bin/systemctl", "show", "--no-pager", "--all", "--property=Id,LoadState,ActiveState,SubState", unit)
       for key, unit in P3_FIREWALL_UNITS.items()},
    "p3-nft-rules": ("/usr/sbin/nft", "-j", "list", "ruleset"),
    "p3-iptables-rules": ("/usr/sbin/iptables-legacy-save",),
    "p3-ip6tables-rules": ("/usr/sbin/ip6tables-legacy-save",),
    "p3-time-sync": ("/usr/bin/timedatectl", "show", "--property=NTP", "--property=NTPSynchronized"),
    "p3-kernel-log": ("/usr/bin/journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200", "-o", "json"),
})


P3_RULE_UNITS = MappingProxyType({"p3-nft-rules":"p3-firewall-nft", "p3-iptables-rules":"p3-firewall-legacy", "p3-ip6tables-rules":"p3-firewall-legacy"})


def _p3_rule_counts(kind, data, *, projected=False):
    keys = ("tables", "chains", "rules", "other_objects")
    if projected:
        doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
        if (type(doc) is not dict or set(doc) != set(keys) | {"effective_rules_verified"} or
                any(not _p2_uint(doc[k], 4096) for k in keys) or sum(doc[k] for k in keys) > 4096 or
                doc["effective_rules_verified"] is not False):
            raise ValueError("Unqualified firewall rule receipt")
        return doc
    counts = dict.fromkeys(keys, 0)
    if kind == "p3-nft-rules":
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=raw._unique_pairs)
        if type(doc) is not dict or set(doc) != {"nftables"}:
            raise ValueError("Unqualified nft list")
        rows = _p3_rows(doc["nftables"], 4096)
        for row in rows:
            if len(row) != 1 or type(next(iter(row.values()))) is not dict:
                raise ValueError("Unqualified nft object")
            key, val = next(iter(row.items()))
            if key == "metainfo":
                continue
            if key not in ("table", "chain", "rule", "set", "map", "element", "flowtable", "counter", "quota", "ct helper", "limit", "ct timeout", "ct expectation", "synproxy", "secmark"):
                raise ValueError("Unknown nft object")
            if val.get("family") not in ("ip", "ip6", "inet", "arp", "bridge", "netdev"):
                raise ValueError("Unqualified nft family")
            counts[{"table":"tables", "chain":"chains", "rule":"rules"}.get(key,"other_objects")] += 1
    else:
        active = False
        for line in data.decode("utf-8", "strict").splitlines():
            if not line or line.startswith("#"):
                continue
            if re.fullmatch(r"\*[A-Za-z0-9_]{1,40}", line) and not active:
                active = True; counts["tables"] += 1
            elif line == "COMMIT" and active:
                active = False
            elif active and re.fullmatch(r":[^ ]{1,128} (?:ACCEPT|DROP|-) \[\d{1,20}:\d{1,20}\]", line):
                counts["chains"] += 1
            elif active and line.startswith("-A "):
                counts["rules"] += 1
            else:
                raise ValueError("Unqualified legacy firewall output")
            if sum(counts.values()) > 4096:
                raise ValueError("Firewall row cap")
        if active:
            raise ValueError("Unsealed legacy firewall table")
    return {**counts, "effective_rules_verified": False}


def _p3_host_metadata(kind, data, *, projected=False):
    if kind in P3_RULE_UNITS:
        return _p3_rule_counts(kind, data, projected=projected)
    if kind == "p3-ipv6-runtime":
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=raw._unique_pairs)
        return _p3_ipv6(doc, projected=projected)
    if kind == "p3-uptime":
        if projected:
            doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
            if type(doc) is not dict or set(doc) != {"uptime_seconds"} or not _p2_uint(doc["uptime_seconds"], 2**63-1):
                raise ValueError("Unqualified uptime receipt")
            return doc
        m = re.fullmatch(r"([0-9]{1,18})(?:\.[0-9]{1,9})? [0-9]{1,18}(?:\.[0-9]{1,9})?\n?", data.decode("ascii"))
        if not m:
            raise ValueError("Unqualified uptime")
        return {"uptime_seconds": int(m[1])}
    if kind in P3_FIREWALL_UNITS:
        keys = {"Id", "LoadState", "ActiveState", "SubState"}
        if projected:
            doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
        else:
            pairs = [row.split("=", 1) for row in data.decode("ascii").splitlines()]
            if len(pairs) != 4 or any(len(p) != 2 for p in pairs):
                raise ValueError("Unqualified firewall service")
            doc = dict(pairs)
        if (type(doc) is not dict or set(doc) != keys or doc["Id"] != P3_FIREWALL_UNITS[kind] or
                doc["LoadState"] not in ("loaded", "not-found", "masked", "error", "bad-setting", "stub", "merged") or
                doc["ActiveState"] not in ("active", "inactive", "activating", "deactivating", "failed", "reloading", "maintenance", "refreshing") or
                doc["SubState"] not in ("running", "dead", "exited", "failed", "start", "stop", "auto-restart", "reload", "start-pre", "start-post", "stop-sigterm", "stop-sigkill", "final-sigterm", "final-sigkill")):
            raise ValueError("Unqualified firewall service receipt")
        return doc
    if kind == "p3-time-sync":
        keys = {"NTP", "NTPSynchronized"}
        if projected:
            doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
            if type(doc) is not dict or set(doc) != keys or any(type(v) is not bool for v in doc.values()):
                raise ValueError("Unqualified time sync receipt")
            return doc
        rows = data.decode("ascii").splitlines()
        pairs = [line.split("=", 1) for line in rows]
        if len(pairs) != 2 or any(len(pair) != 2 for pair in pairs):
            raise ValueError("Unqualified time sync output")
        doc = dict(pairs)
        if set(doc) != keys or any(v not in ("yes", "no") for v in doc.values()):
            raise ValueError("Unqualified time sync fields")
        return {k: v == "yes" for k, v in doc.items()}
    if projected:
        rows = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
    else:
        lines = data.decode("utf-8", "strict").splitlines()
        if len(lines) > 200:
            raise ValueError("Kernel log bound")
        rows = []
        for line in lines:
            row = json.loads(line, object_pairs_hook=raw._unique_pairs)
            if type(row) is not dict:
                raise ValueError("Unqualified log row")
            t, priority = row.get("__REALTIME_TIMESTAMP"), row.get("PRIORITY")
            if type(t) is not str or not re.fullmatch(r"[0-9]{1,16}", t) or priority not in ("0", "1", "2", "3", "4"):
                raise ValueError("Unqualified log fields")
            rows.append({"realtime_usec": int(t), "priority": int(priority)})
    if type(rows) is not list or len(rows) > 200 or any(type(r) is not dict or set(r) != {"realtime_usec", "priority"} or not _p2_uint(r["realtime_usec"], 4102444800000000) or not _p2_uint(r["priority"], 4) for r in rows):
        raise ValueError("Unqualified log receipt")
    return rows

P3_LINK_KINDS = frozenset(("bridge", "bond", "vlan", "veth", "tun", "tap", "dummy", "vrf", "vxlan", "wireguard", "macvlan", "ipvlan", "other"))
P3_NET_TYPES = frozenset(("eth", "bridge", "bond", "vlan", "OVSBridge", "OVSPort", "OVSIntPort", "OVSBond", "unknown"))


def _p3_ifname(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", value) is not None


def _p3_token(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,100}", value) is not None


def _p3_flag(value):
    if type(value) in (int, bool, str) and value in (0, 1, "0", "1"):
        return value in (1, "1")
    return None


def _p3_rows(value, limit=256):
    if type(value) is not list or len(value) > limit or any(type(r) is not dict for r in value):
        raise ValueError("Unqualified P3 row set")
    return value


def _p3_ipv6(value, *, projected=False):
    import ipaddress
    rows, names, indexes = [], set(), set()
    for row in _p3_rows(value):
        name, idx = row.get("ifname"), row.get("ifindex")
        if not _p3_ifname(name) or not _p2_uint(idx, 2**31-1) or not idx or name in names or idx in indexes:
            raise ValueError("Unqualified IPv6 interface")
        names.add(name); indexes.add(idx)
        clean = []
        for addr in _p3_rows(row.get("addresses" if projected else "addr_info"), 64):
            if not projected:
                if addr.get("family") != "inet6" or type(addr.get("local")) is not str:
                    raise ValueError("Unqualified IPv6 address")
                ipaddress.IPv6Address(addr["local"])
            prefix, scope = addr.get("prefixlen"), addr.get("scope")
            if not _p2_uint(prefix, 128) or scope not in ("global", "link", "host", "site", "nowhere"):
                raise ValueError("Unqualified IPv6 metadata")
            item = {"prefixlen": prefix, "scope": scope}
            for key in ("dynamic", "deprecated", "tentative", "dadfailed", "temporary"):
                if key in addr:
                    if type(addr[key]) is not bool:
                        raise ValueError("Unqualified IPv6 flag")
                    item[key] = addr[key]
            clean.append(item)
        rows.append({"ifname": name, "ifindex": idx, "addresses": clean})
    return rows


def _p3_nic_metadata(kind, data, *, projected=False):
    """Fixed ethtool metadata, never retain bus address or arbitrary output."""
    driver = kind == "p3-nic-driver"
    if projected:
        doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
    else:
        lines = data.decode("utf-8", "strict").splitlines()
        if len(lines) > 256:
            raise ValueError("NIC metadata bound")
        fields = {}
        keys = ("driver", "firmware-version", "bus-info") if driver else ("Speed", "Duplex", "Link detected")
        for line in lines:
            key, sep, val = line.strip().partition(":")
            if sep and key in keys:
                if key in fields:
                    raise ValueError("Duplicate NIC field")
                fields[key] = val.strip()
        if driver:
            name = fields.get("driver")
            if not _p3_token(name):
                raise ValueError("Unqualified NIC driver")
            firmware = fields.get("firmware-version", "")
            # Some drivers return opaque identifiers; keep only version-like
            # tokens with a numeric component, not arbitrary strings.
            fw = firmware if re.fullmatch(r"[0-9][A-Za-z0-9_.+-]{0,63}", firmware) else None
            bus = fields.get("bus-info", "")
            doc = {"driver": name, "firmware_version": fw,
                   "firmware_state": ("OBSERVED" if fw is not None else "ABSENT" if "firmware-version" not in fields else
                                      "EMPTY" if not firmware else "UNQUALIFIED"),
                   "bus_kind": "pci" if re.fullmatch(r"[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]", bus) else "usb" if bus.startswith("usb-") else "unknown"}
        else:
            speed = re.fullmatch(r"([0-9]{1,7})Mb/s", fields.get("Speed", ""))
            duplex = fields.get("Duplex")
            link = fields.get("Link detected")
            doc = {"speed_mbps": int(speed[1]) if speed else None,
                   "duplex": duplex.lower() if duplex in ("Full", "Half") else None,
                   "link_detected": {"yes": True, "no": False}.get(link)}
    if driver:
        # Old projected receipts lack the reason; keep them compatible without
        # inferring whether a missing firmware value was absent or rejected.
        keys = {"driver", "firmware_version", "bus_kind"}
        if (type(doc) is not dict or set(doc) not in (keys, keys | {"firmware_state"}) or not _p3_token(doc["driver"]) or
                doc["bus_kind"] not in ("pci", "usb", "unknown") or
                (doc["firmware_version"] is not None and (type(doc["firmware_version"]) is not str or not re.fullmatch(r"[0-9][A-Za-z0-9_.+-]{0,63}", doc["firmware_version"])) )):
            raise ValueError("Unqualified NIC driver receipt")
        if "firmware_state" in doc and doc["firmware_state"] not in (
                ("OBSERVED",) if doc["firmware_version"] is not None else ("ABSENT", "EMPTY", "UNQUALIFIED")):
            raise ValueError("Unqualified firmware state")
    elif (type(doc) is not dict or set(doc) != {"speed_mbps", "duplex", "link_detected"} or
          (doc["speed_mbps"] is not None and (not _p2_uint(doc["speed_mbps"], 10**7-1) or not doc["speed_mbps"])) or
          doc["duplex"] not in (None, "full", "half") or type(doc["link_detected"]) not in (bool, type(None))):
        raise ValueError("Unqualified NIC link receipt")
    return doc


def _p3_target_metadata(kind, value, *, projected=False):
    rows, seen = [], set()
    for row in _p3_rows(value):
        if kind == "p3-snapshot":
            if projected:
                if set(row) - {"current", "snaptime", "parent_present", "running"} or type(row.get("current")) is not bool or type(row.get("parent_present")) is not bool:
                    raise ValueError("Unqualified snapshot receipt")
                item = dict(row)
            else:
                name = row.get("name")
                if not _p3_token(name) or name in seen:
                    raise ValueError("Unqualified snapshot identity")
                seen.add(name)
                item = {"current": name == "current", "parent_present": "parent" in row}
                if "snaptime" in row:
                    item["snaptime"] = row["snaptime"]
                if "running" in row:
                    item["running"] = _p3_flag(row["running"])
            if ("snaptime" in item and not _p2_uint(item["snaptime"], 4102444800)) or ("running" in item and type(item["running"]) is not bool):
                raise ValueError("Unqualified snapshot fields")
        else:
            if projected:
                if set(row) != {"category", "pending", "delete", "current_present"} or any(type(row[k]) is not bool for k in ("pending", "delete", "current_present")) or row["category"] not in ("cpu", "memory", "network", "storage", "boot", "other"):
                    raise ValueError("Unqualified pending receipt")
                item = dict(row)
            else:
                key = row.get("key")
                if not _p3_token(key) or key in seen:
                    raise ValueError("Unqualified pending identity")
                seen.add(key)
                category = "cpu" if key in ("cores", "sockets", "cpu", "vcpus", "cpulimit", "cpuunits") else "memory" if key in ("memory", "balloon", "swap") else "network" if re.fullmatch(r"net[0-9]+",key) else "storage" if re.fullmatch(r"(?:scsi|virtio|ide|sata|unused|mp)[0-9]+|rootfs|efidisk0|tpmstate0",key) else "boot" if key in ("boot","bootdisk","onboot","startup") else "other"
                delete = row.get("delete", 0)
                if type(delete) not in (int, bool) or delete not in (0, 1, 2):
                    raise ValueError("Unqualified pending delete")
                item = {"category": category, "pending": "pending" in row, "delete": bool(delete), "current_present": "value" in row}
        rows.append(item)
    if kind == "p3-snapshot" and sum(r["current"] for r in rows) > 1:
        raise ValueError("Duplicate current snapshot marker")
    return rows


def _p3_repositories(value, *, projected=False):
    """Count bounded APT repository entries without preserving URI/options."""
    if type(value) is not dict:
        raise ValueError("Unqualified repository data")
    if projected:
        if set(value) != {"files", "entries", "enabled", "disabled", "unknown", "errors", "complete"} or any(not _p2_uint(value[k], 4096) for k in ("files", "entries", "enabled", "disabled", "unknown", "errors")) or value["entries"] != value["enabled"] + value["disabled"] + value["unknown"] or value["complete"] is not False:
            raise ValueError("Unqualified repository receipt")
        return value
    files = _p3_rows(value.get("files"), 256)
    errors = _p3_rows(value.get("errors", []), 256)
    counts = {"enabled": 0, "disabled": 0, "unknown": 0}
    for f in files:
        for r in _p3_rows(f.get("repositories"), 256):
            flag = _p3_flag(r.get("Enabled", r.get("enabled")))
            counts["enabled" if flag is True else "disabled" if flag is False else "unknown"] += 1
            if sum(counts.values()) > 4096:
                raise ValueError("Repository entry cap")
    return {"files": len(files), "entries": sum(counts.values()), **counts, "errors": len(errors), "complete": False}


def _p3_unit(kind, data):
    unit = P3_UNITS[kind]
    observation = raw._personal_unit_observation(data.decode("ascii", "strict"), unit, None)
    if observation["state"] != "OBSERVED":
        raise ValueError("Unqualified application unit")
    # Do not retain InvocationID, arbitrary paths, or control-group strings.
    return (f"Id={unit}\nLoadState={observation['load_state']}\nActiveState={observation['active_state']}\n"
            f"MainPID={observation['main_pid'] or 0}\n").encode("ascii")


P3_PBS_ROLES = frozenset(("Admin", "Audit", "DatastoreAdmin", "DatastoreReader", "DatastoreAudit", "DatastoreBackup", "DatastorePowerUser", "RemoteAdmin", "RemoteAudit", "RemoteSyncOperator", "NoAccess", "TapeAdmin", "TapeAudit", "TapeOperator", "other"))


def _p3_pbs_acl(value, *, projected=False):
    result, seen = [], set()
    for row in _p3_rows(value):
        if projected:
            if (set(row) != {"scope", "principal_type", "role", "propagate"} or
                    row["scope"] not in ("root", "datastore", "remote", "system", "tape", "other") or
                    row["principal_type"] not in ("user", "token", "group", "unknown") or
                    row["role"] not in P3_PBS_ROLES or type(row["propagate"]) is not bool):
                raise ValueError("Unqualified PBS ACL receipt")
            result.append(row)
            continue
        path, principal, role = row.get("path"), row.get("ugid"), row.get("roleid")
        if (type(path) is not str or not path.startswith("/") or len(path) > 512 or
                type(principal) is not str or not 0 < len(principal) <= 256 or not _p3_token(role) or
                _p3_flag(row.get("propagate")) is None or (path, principal, role) in seen):
            raise ValueError("Unqualified PBS ACL")
        seen.add((path, principal, role))
        scope = "root" if path == "/" else path.split("/")[1]
        if scope not in ("root", "datastore", "remote", "system", "tape"):
            scope = "other"
        typ = "group" if principal.startswith("@") else "token" if "!" in principal and "@" in principal else "user" if "@" in principal else "unknown"
        result.append({"scope": scope, "principal_type": typ, "role": role if role in P3_PBS_ROLES else "other", "propagate": _p3_flag(row["propagate"])})
    return result


def _p3_pbs(kind, value):
    if kind == "pbs-acl":
        return _p3_pbs_acl(value)
    # Preserve the reviewed local PBS parser's source-compatible structural
    # fields, not raw paths, owners, auth IDs, schedules or task messages.
    rows = _p3_rows(value, 64 if kind == "pbs-tasks" else 256)
    out, seen = [], set()
    from .pbs_job_assurance import project_job_config
    for r in rows:
        if kind == "pbs-tasks":
            status = r.get("status")
            out.append({"status": "OK" if status == "OK" else "ERROR" if type(status) is str and status.startswith(("ERROR", "FAIL")) else "UNKNOWN"})
            continue
        if kind == "pbs-datastores":
            name = r.get("name")
            if not _p3_token(name) or name in seen:
                raise ValueError("Unqualified PBS datastore identity")
            seen.add(name)
            out.append({"name": name})
            continue
        store = r.get("store")
        if not _p3_token(store):
            raise ValueError("Unqualified PBS job store")
        item = {"store": store}
        if kind in ("pbs-verify", "pbs-prune"):
            ident = r.get("id")
            if not _p3_token(ident) or (store, ident) in seen:
                raise ValueError("Unqualified PBS job identity")
            seen.add((store, ident))
            item["id"] = ident
            # Existing parser uses only presence of schedule/namespace. Use a
            # fixed redaction marker; do not imply an actual schedule or path.
            for k in ("schedule", "ns"):
                if k in r and r[k] is not None:
                    if type(r[k]) is not str or not 0 < len(r[k]) <= 256:
                        raise ValueError("Unqualified PBS job field")
                    item[k] = "present"
            fields = ("max-depth", "ignore-verified", "outdated-after") if kind == "pbs-verify" else (
                "max-depth", "disable", "keep-last", "keep-hourly", "keep-daily", "keep-weekly", "keep-monthly", "keep-yearly")
            for k in fields:
                if k in r:
                    if k in ("ignore-verified", "disable") and type(r[k]) is not bool or k not in ("ignore-verified", "disable") and not _p2_uint(r[k], 100000):
                        raise ValueError("Unqualified PBS typed setting")
                    item[k] = r[k]
        out.append(item)
    if kind in ("pbs-verify", "pbs-prune") and project_job_config(out, kind[4:]) is None:
        raise ValueError("Unqualified PBS job configuration")
    return out


def _p3_link_rows(value):
    rows, seen = [], set()
    indexes = set()
    for r in _p3_rows(value):
        name, index = r.get("ifname"), r.get("ifindex")
        if not _p3_ifname(name) or not _p2_uint(index, 2**31-1) or not index or name in seen or index in indexes:
            raise ValueError("Unqualified network interface")
        seen.add(name)
        indexes.add(index)
        link = r.get("linkinfo", {})
        if type(link) is not dict:
            raise ValueError("Unqualified linkinfo")
        info = link.get("info_data", {})
        if type(info) is not dict:
            raise ValueError("Unqualified link data")
        kind = link.get("info_kind")
        out = {"ifname": name, "ifindex": index, "linkinfo": {"info_kind": kind if kind in P3_LINK_KINDS else "other"}}
        if _p3_ifname(r.get("master")):
            out["master"] = r["master"]
        if _p3_ifname(r.get("link")):
            out["link"] = r["link"]
        if _p2_uint(r.get("mtu"), 2**31-1) and r["mtu"]:
            out["mtu"] = r["mtu"]
        if r.get("operstate") in ("UP", "DOWN", "UNKNOWN", "DORMANT", "LOWERLAYERDOWN", "NOTPRESENT", "TESTING"):
            out["operstate"] = r["operstate"]
        if kind == "vlan" and _p2_uint(info.get("id"), 4094):
            out["linkinfo"]["info_data"] = {"id": info["id"]}
        if kind == "bridge" and _p3_flag(info.get("vlan_filtering")) is not None:
            out["linkinfo"]["info_data"] = {"vlan_filtering": _p3_flag(info["vlan_filtering"])}
        if kind == "bond" and info.get("mode") in ("balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"):
            out["linkinfo"]["info_data"] = {"mode": info["mode"]}
        rows.append(out)
    return rows


def _p3_vlan_rows(value):
    rows, seen, entries = [], set(), 0
    for r in _p3_rows(value):
        name, vlans = r.get("ifname"), r.get("vlans")
        if not _p3_ifname(name) or name in seen:
            raise ValueError("Unqualified VLAN interface")
        seen.add(name)
        clean = []
        for v in _p3_rows(vlans, 4094):
            entries += 1
            vid, end = v.get("vlan"), v.get("vlanEnd", v.get("vlan"))
            if not _p2_uint(vid, 4094) or not vid or not _p2_uint(end, 4094) or end < vid:
                raise ValueError("Unqualified VLAN range")
            flags = v.get("flags", [])
            if type(flags) is not list or any(f not in ("PVID", "Egress Untagged") for f in flags):
                raise ValueError("Unqualified VLAN flags")
            clean.append({"vlan": vid, **({"vlanEnd": end} if end != vid else {}), "flags": sorted(set(flags))})
        rows.append({"ifname": name, "vlans": clean})
    # Preserve historical successful projections byte-for-byte. Expanded
    # bridge JSON is already bounded by PROJECTION_CAP and the per-interface
    # and interface-count limits. Only oversized representations are reduced;
    # retain the existing 8192 projected-range cap without dropping membership.
    if entries > 8192:
        entries = 0
        for row in rows:
            compact = []
            for v in row["vlans"]:
                if (compact and compact[-1]["flags"] == v["flags"] and
                        "PVID" not in v["flags"] and
                        compact[-1].get("vlanEnd", compact[-1]["vlan"]) + 1 == v["vlan"]):
                    compact[-1]["vlanEnd"] = v.get("vlanEnd", v["vlan"])
                else:
                    compact.append(v)
            row["vlans"] = compact
            entries += len(compact)
            if entries > 8192:
                raise ValueError("VLAN source cap")
    return rows


def _p3_pve(kind, value, *, projected=False):
    if kind == "p3-repositories":
        return _p3_repositories(value, projected=projected)
    if kind in P3_TARGET_METADATA:
        return _p3_target_metadata(kind, value, projected=projected)
    if kind in ("p3-dns", "p3-firewall-options", "p3-time", "p3-subscription"):
        if type(value) is not dict:
            raise ValueError("Unqualified PVE metadata")
        if kind == "p3-dns":
            import ipaddress
            # Retain only address family and configured slot, no resolver IP/domain.
            out = {}
            for k in ("dns1", "dns2", "dns3"):
                if k in value:
                    v = value[k]
                    if projected and v in ("ipv4", "ipv6"):
                        out[k] = v
                    elif type(v) is str:
                        out[k] = "ipv" + str(ipaddress.ip_address(v).version)
                    else:
                        raise ValueError("Unqualified DNS value")
            return out
        if kind == "p3-firewall-options":
            out = {k: _p3_flag(value[k]) for k in ("enable", "ebtables", "nftables") if k in value and _p3_flag(value[k]) is not None}
            out.update({k: value[k] for k in ("policy_in", "policy_out", "policy_forward") if value.get(k) in ("ACCEPT", "DROP", "REJECT")})
            return out
        if kind == "p3-time":
            return {k: value[k] for k in ("time", "localtime") if _p2_uint(value.get(k), 4102444800)}
        return {"status": value["status"]} if value.get("status") in ("active", "new", "notfound", "expired", "invalid", "unknown") else {}
    out, seen = [], set()
    for r in _p3_rows(value):
        item = {}
        if kind == "p3-network-config":
            name = r.get("iface")
            if not _p3_ifname(name) or name in seen:
                raise ValueError("Unqualified network declaration")
            seen.add(name)
            item = {"iface": name, "type": r["type"] if r.get("type") in P3_NET_TYPES else "unknown"}
            for k in ("active", "autostart", "bridge_vlan_aware"):
                if k in r and _p3_flag(r[k]) is not None:
                    item[k] = _p3_flag(r[k])
            for k in ("bridge_ports", "bond_slaves"):
                v = r.get(k)
                if type(v) is str and len(v) <= 512 and all(_p3_ifname(n) for n in v.split()):
                    item[k] = " ".join(v.split())
            for k in ("method", "method6"):
                if r.get(k) in ("manual", "static", "dhcp", "auto", "loopback"):
                    item[k] = r[k]
        elif kind in ("p3-sdn-vnets", "p3-sdn-zones"):
            k = "vnet" if kind.endswith("vnets") else "zone"
            ident = r.get(k)
            if not _p3_token(ident) or ident in seen:
                raise ValueError("Unqualified SDN declaration")
            seen.add(ident)
            item[k] = ident
            if k == "vnet" and _p3_token(r.get("zone")):
                item["zone"] = r["zone"]
            if _p2_uint(r.get("tag"), 16777215):
                item["tag"] = r["tag"]
            if r.get("type") in ("simple", "vlan", "qinq", "vxlan", "evpn", "vnet"):
                item["type"] = r["type"]
        elif kind == "p3-users":
            # Never persist account names, emails, tokens, group strings.
            if not projected and (type(r.get("userid")) is not str or "@" not in r["userid"] or r["userid"] in seen):
                raise ValueError("Unqualified account row")
            if not projected:
                seen.add(r["userid"])
            if projected and set(r) - {"enable", "expire"}:
                raise ValueError("Unqualified account receipt")
            if _p3_flag(r.get("enable")) is not None:
                item["enable"] = _p3_flag(r["enable"])
            if _p2_uint(r.get("expire"), 4102444800):
                item["expire"] = r["expire"]
        elif kind == "p3-roles":
            if not projected:
                if type(r.get("roleid")) is not str or not r["roleid"] or r["roleid"] in seen:
                    raise ValueError("Unqualified role identity")
                seen.add(r["roleid"])
                v = r.get("privs")
                if type(v) is not str or len(v) > 8192:
                    raise ValueError("Unqualified privilege list")
                privs = v.split(",") if v else []
                if any(not re.fullmatch(r"[A-Za-z][A-Za-z0-9.]{0,63}", p) for p in privs):
                    raise ValueError("Unqualified privilege")
                item["privilege_count"] = len(set(privs))
            elif _p2_uint(r.get("privilege_count"), 1024):
                item["privilege_count"] = r["privilege_count"]
        elif kind == "p3-acl":
            if r.get("type") in ("user", "group", "token"):
                item["type"] = r["type"]
            if _p3_flag(r.get("propagate")) is not None:
                item["propagate"] = _p3_flag(r["propagate"])
            path = r.get("path")
            if type(path) is str and path.startswith("/"):
                category = path.split("/")[1]
                item["path_scope"] = "root" if path == "/" else category if category in ("vms", "nodes", "storage", "pool", "sdn", "access", "mapping") else "other"
            elif r.get("path_scope") in ("root", "vms", "nodes", "storage", "pool", "sdn", "access", "mapping", "other"):
                item["path_scope"] = r["path_scope"]
        elif kind == "p3-ha":
            if r.get("state") in ("started", "stopped", "enabled", "disabled", "ignored"):
                item["state"] = r["state"]
            for k in ("max_restart", "max_relocate"):
                if _p2_uint(r.get(k), 100000):
                    item[k] = r[k]
        elif kind == "p3-replication":
            for k in ("disable", "remove_job"):
                if _p3_flag(r.get(k)) is not None:
                    item[k] = _p3_flag(r[k])
            if r.get("type") == "local":
                item["type"] = "local"
        else:
            raise ValueError("Unregistered P3 projection")
        # Empty partial rows preserve the caller-visible row count, not a
        # claim that unknown fields are absent or that access is complete.
        out.append(item)
    return out


def _p3_docker_projection(resource, value, *, daemon_active, activation_excluded):
    """Pure candidate projection; callers cannot turn booleans into live authority."""
    from .admin_readonly_runtime import fixed_docker_get_candidate
    from .docker_proxy_guard import minimize_docker_response
    from .guest_readonly_collector import _docker_list, project_docker_images
    _, route = fixed_docker_get_candidate(resource, daemon_active=daemon_active, activation_excluded=activation_excluded)
    minimized = json.loads(minimize_docker_response(route, json.dumps(value, allow_nan=False).encode("utf-8")))
    if resource == "images":
        doc = project_docker_images(minimized, "observed")
        if doc["status"] != "observed":
            raise ValueError("Unqualified Docker images")
        rows = doc["images"]
    else:
        rows, bad = _docker_list(minimized, resource)
        if bad:
            raise ValueError("Unqualified Docker list")
        if resource == "containers":
            if len({r["id"] for r in rows}) != len(rows):
                raise ValueError("Duplicate Docker identity")
            for r, original in zip(rows, value):
                ports = original.get("Ports")
                clean = []
                for p in _p3_rows(ports, 256):
                    if (p.get("Type") not in ("tcp", "udp", "sctp") or not _p2_uint(p.get("PrivatePort"), 65535) or not p["PrivatePort"]):
                        raise ValueError("Unqualified Docker port")
                    port = {"protocol": p["Type"], "private_port": p["PrivatePort"]}
                    if "PublicPort" in p:
                        if not _p2_uint(p["PublicPort"], 65535) or not p["PublicPort"]:
                            raise ValueError("Unqualified Docker published port")
                        port["public_port"] = p["PublicPort"]
                    clean.append(port)
                r["ports"] = clean
                r["mount_types"] = sorted(m["Type"] if type(m) is dict and m.get("Type") in ("bind", "volume", "tmpfs", "npipe", "cluster") else "unknown" for m in original["Mounts"])
                r["restart_policy"] = None  # list cannot establish inspect-only policy
    return {"rows": rows, "full_inventory_verified": False, "daemon_activation_performed": False, "transport_verified": False}



def _p3_docker_inspect_candidate(container_id, value, *, selected_ids, known_volumes=()):
    """One exact selected container, inspect-only typed fields; no transport authority."""
    if (type(selected_ids) not in (list, tuple) or len(selected_ids) > 8 or
            any(type(v) is not str or not re.fullmatch(r"[0-9a-f]{64}", v) for v in selected_ids) or
            len(set(selected_ids)) != len(selected_ids) or container_id not in selected_ids or
            type(value) is not dict or value.get("Id") != container_id):
        raise ValueError("Unqualified Docker inspect identity")
    config = value.get("HostConfig")
    policy = config.get("RestartPolicy") if type(config) is dict else None
    if type(policy) is not dict or policy.get("Name") not in ("", "no", "always", "unless-stopped", "on-failure"):
        raise ValueError("Unqualified restart policy")
    retries = policy.get("MaximumRetryCount")
    if not _p2_uint(retries, 2**31-1):
        raise ValueError("Unqualified restart retry count")
    approved = _w3_docker_inspect_fields(value, known_volumes)
    detail = {"id": container_id, "restart_policy": {"name": policy["Name"] or "no", "maximum_retry_count": retries},
              "transport_verified": False}
    if approved != {"HostConfig": {}}:
        detail["inspect_metadata"] = approved
    return detail


def _p3_pbs_detail_candidate(kind, value):
    """Existing authorized GET response only. No credential or transport admission."""
    from .pbs_inventory_assurance import project_status, project_groups, project_namespaces
    if kind == "version":
        if type(value) is not dict or not _p3_token(value.get("version")):
            raise ValueError("Unqualified PBS version")
        return {"version": value["version"], "transport_verified": False}
    if kind in ("status", "groups", "namespace"):
        project = {"status": project_status, "groups": project_groups, "namespace": project_namespaces}[kind]
        result = project(value)
        if result is None:
            raise ValueError("Unqualified PBS detail")
        return {**result, "transport_verified": False}
    if kind != "snapshots":
        raise ValueError("Unknown PBS detail")
    rows, seen = [], set()
    for row in _p3_rows(value, 1000):
        typ, ident, stamp = row.get("backup-type"), row.get("backup-id"), row.get("backup-time")
        if (typ not in ("vm", "ct", "host") or not _p3_token(ident) or not _p2_uint(stamp, 4102444800) or
                (typ, ident, stamp) in seen):
            raise ValueError("Unqualified PBS snapshot identity")
        seen.add((typ, ident, stamp))
        owner = row.get("owner")
        if owner is not None and (type(owner) is not str or not 0 < len(owner) <= 256):
            raise ValueError("Unqualified PBS owner")
        protected = row.get("protected")
        if protected is not None and type(protected) is not bool:
            raise ValueError("Unqualified PBS protected state")
        verification = row.get("verification")
        if verification is not None and type(verification) is not dict:
            raise ValueError("Unqualified PBS verification")
        state = verification.get("state") if verification is not None else "absent"
        rows.append({"type": typ, "backup_time": stamp, "owner_present": owner is not None,
                     "protected": protected, "verification": state if state in ("ok", "failed", "absent") else "unknown"})
    return {"rows": rows, "visible_snapshots": len(rows), "all_namespaces_visible_proven": False,
            "restore_proven": False, "transport_verified": False}


def _p3_pbs_query_candidate(responses):
    """Finite exact GET plan and projection for a synthetic or preauthorized response set.

    This function does not connect, read credentials or accept an endpoint from
    the caller. Unprovided responses stay unavailable, not empty. A separate
    signed transport must supply the responses under the original GET policy.
    Namespace and datastore caps are explicit; no invented pagination cursor.
    """
    from .pbs_inventory_assurance import safe_datastores, is_safe_inventory_path, NAMESPACE
    from .pbs_readonly import SNAPSHOT_PATH
    from urllib.parse import quote
    if type(responses) is not dict or len(responses) > 64:
        raise ValueError("Unqualified PBS response set")
    planned, results = [], []
    def get(path, kind, slot):
        if path != "version" and not is_safe_inventory_path(path) and not SNAPSHOT_PATH.fullmatch(path):
            raise ValueError("Unqualified PBS GET selector")
        planned.append(path)
        value = responses.get(path)
        if value is None:
            results.append({"slot": slot, "kind": kind, "state": "ACCESS_UNAVAILABLE", "metadata": None})
            return None
        try:
            if kind == "datastores":
                stores = safe_datastores(value)
                if stores is None:
                    raise ValueError("Unqualified PBS datastores")
                metadata = {"visible_count": len(stores)}
            else:
                metadata = _p3_pbs_detail_candidate(kind, value)
            results.append({"slot": slot, "kind": kind, "state": "PARTIAL", "metadata": metadata})
            return value
        except (ValueError, TypeError, RecursionError):
            results.append({"slot": slot, "kind": kind, "state": "PARSE_FAILED", "metadata": None})
            return None
    get("version", "version", "server")
    stores = safe_datastores(get("admin/datastore", "datastores", "server"))
    omitted_stores = None if stores is None else max(0, len(stores)-4)
    for i, store in enumerate((stores or [])[:4]):
        base, slot = "admin/datastore/" + store, f"store-{i}"
        get(base + "/status", "status", slot)
        namespaces = get(base + "/namespace?max-depth=1", "namespace", slot)
        names = None
        if namespaces is not None:
            names = [r["ns"] for r in namespaces if r["ns"]]
            if len(names) != len(set(names)) or any(not NAMESPACE.fullmatch(n) or "/" in n for n in names):
                names = None
        results.append({"slot": slot, "kind": "namespace-selection", "state": "PARTIAL" if names is not None else "UNKNOWN",
                        "metadata": {"omitted_namespaces": max(0, len(names)-4)} if names is not None else None})
        for j, namespace in enumerate(["", *(names or [])[:4]]):
            suffix = "?ns=" + quote(namespace, safe="/") if namespace else ""
            get(base + "/groups" + suffix, "groups", f"{slot}-ns-{j}")
            get(base + "/snapshots" + suffix, "snapshots", f"{slot}-ns-{j}")
    if set(responses) - set(planned):
        raise ValueError("Unplanned PBS response")
    return {"results": results, "planned_requests": len(planned), "omitted_datastores": omitted_stores,
            "all_namespaces_visible_proven": False, "transport_verified": False}


def _p3_docker_query_candidate(responses, *, daemon_active, activation_excluded, dispositions=None):
    """Exact list/inspect response set, not a daemon connector or live guard."""
    from .admin_readonly_runtime import fixed_docker_get_candidate
    if type(responses) is not dict or len(responses) > 12:
        raise ValueError("Unqualified Docker response set")
    planned, result = set(), {}
    for resource in ("containers", "images", "networks", "volumes"):
        _, path = fixed_docker_get_candidate(resource, daemon_active=daemon_active, activation_excluded=activation_excluded)
        planned.add(path)
        result[resource] = (_p3_docker_projection(resource, responses[path], daemon_active=daemon_active,
                              activation_excluded=activation_excluded) if path in responses else None)
    containers = result["containers"]
    ids = [] if containers is None else [r["id"] for r in containers["rows"]]
    selected = sorted(ids)[:8]
    for row in containers["rows"] if containers is not None else ():
        ident = row["id"]
        if ident not in selected:
            continue
        path = f"/containers/{ident}/json"
        planned.add(path)
        if path in responses:
            inspect = _p3_docker_inspect_candidate(ident, responses[path], selected_ids=selected, known_volumes=row["volumes"])
            row["restart_policy"] = inspect["restart_policy"]
            if "inspect_metadata" in inspect:
                row["inspect_metadata"] = inspect["inspect_metadata"]
    if set(responses) - planned:
        raise ValueError("Unplanned Docker response")
    if dispositions is not None:
        states = ("PARTIAL", "ACCESS_UNAVAILABLE", "EXECUTION_FAILED", "TRANSPORT_FAILED", "PARSE_FAILED", "LIMIT_EXCEEDED")
        if (type(dispositions) is not dict or set(dispositions) != planned or
                any(type(v) is not str or v not in states or (v == "PARTIAL") != (k in responses)
                    for k, v in dispositions.items())):
            raise ValueError("Unqualified Docker request dispositions")
    return {"inventory": result, "planned_requests": len(planned),
            "unplanned_inspect_count": None if containers is None else max(0, len(ids)-8),
            "full_inventory_verified": False, "transport_verified": False,
            **({"request_states": dispositions} if dispositions is not None else {})}

def _p3_docker_capture(value):
    """Canonical private response set; guard claim alone grants no live authority."""
    from .docker_proxy_guard import minimize_docker_response
    from .admin_readonly_runtime import fixed_docker_get_candidate
    if (type(value) is not dict or set(value) not in ({"guard", "responses"}, {"guard", "responses", "dispositions"}) or
            value["guard"] != "DIRECT_LISTENER_PINNED" or ("dispositions" in value and type(value["dispositions"]) is not dict)):
        raise ValueError("Unqualified Docker worker envelope")
    responses = value["responses"]
    inventory = _p3_docker_query_candidate(responses, daemon_active=True, activation_excluded=True, dispositions=value.get("dispositions"))
    out = {}
    for resource in ("containers", "images", "networks", "volumes"):
        _, path = fixed_docker_get_candidate(resource, daemon_active=True, activation_excluded=True)
        if path not in responses:
            continue
        clean = json.loads(minimize_docker_response(path, json.dumps(responses[path], allow_nan=False).encode()))
        if resource == "containers":
            for target, original, row in zip(clean, responses[path], inventory["inventory"][resource]["rows"]):
                target["Ports"] = [{"Type": p["protocol"], "PrivatePort": p["private_port"],
                                    **({"PublicPort": p["public_port"]} if "public_port" in p else {})} for p in row["ports"]]
                # Preserve mount type but only named volume relationships.
                target["Mounts"] = [{"Type": m["Type"] if m["Type"] in ("bind", "volume", "tmpfs", "npipe", "cluster") else "unknown",
                                      **({"Name": m["Name"]} if m["Type"] == "volume" else {})} for m in original["Mounts"]]
        out[path] = clean
    containers = inventory["inventory"]["containers"]
    known_volumes = {r["id"]:r["volumes"] for r in (containers["rows"] if containers is not None else ())}
    for path, item in responses.items():
        if path in out:
            continue
        ident = path.split("/")[2]
        policy = item["HostConfig"]["RestartPolicy"]
        out[path] = _w3_docker_inspect_fields(item, known_volumes[ident])
        out[path]["Id"] = ident
        out[path]["HostConfig"]["RestartPolicy"] = {"Name": policy["Name"] or "no", "MaximumRetryCount": policy["MaximumRetryCount"]}
    return {"guard": value["guard"], "responses": out,
            **({"dispositions": value["dispositions"]} if "dispositions" in value else {})}


def _p3_pbs_version(data, *, projected=False):
    """Reuse the fixed PBS manager version response, never persist other lines."""
    if projected:
        doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
    else:
        lines = [line for line in data.decode("ascii", "strict").splitlines()
                 if re.match(r"^proxmox-backup-server(?:[: ]|$)", line)]
        if len(lines) != 1:
            raise ValueError("Unqualified local PBS version")
        m = re.fullmatch(r"proxmox-backup-server:?[ \t]+(\S+)(?:[ \t]+(?:\(running version: ([^()\s]+)\)|running version: ([^()\s]+)))?[ \t]*", lines[0])
        if not m:
            raise ValueError("Unqualified local PBS version")
        doc = {"package_version": m[1], "running_version": m[2] or m[3]}
    if (type(doc) is not dict or set(doc) != {"package_version", "running_version"} or
            not _p3_token(doc["package_version"]) or (doc["running_version"] is not None and not _p3_token(doc["running_version"]))):
        raise ValueError("Unqualified local PBS version receipt")
    return doc


def _p3_pbs_native_detail(get, targets, *, namespace_children, check, job_metadata=False):
    """Fixed existing-token GET schedule; only explicit snapshot/group scopes.

    `get` is the already authenticated PBS GET adapter, not a new endpoint.
    Requests are never repeated. Unavailable data is not empty data. Existing
    4.2-family compatibility restriction is preserved for new inventory routes.
    """
    from .pbs_inventory_assurance import safe_datastores, is_safe_inventory_path, NAMESPACE, MAX_LIST
    from .pbs_readonly import TARGET, SNAPSHOT_PATH, _PBSGetFailure, PATHS
    from .pbs_job_assurance import is_safe_job_config_path
    from urllib.parse import quote
    if (type(targets) not in (tuple, list) or len(targets) > 8 or
            any(type(t) is not str or not TARGET.fullmatch(t) or len(t.partition("/")[2]) > 240 for t in targets) or len(set(targets)) != len(targets) or
            type(namespace_children) is not bool or (namespace_children and not any("/" in t for t in targets)) or type(job_metadata) is not bool):
        raise ValueError("Unqualified PBS scope")
    result, requested = [], set()
    def read(path, kind, slot):
        if path in requested or (path != "version" and not is_safe_inventory_path(path) and not SNAPSHOT_PATH.fullmatch(path)
                                 and not (job_metadata and (path in PATHS or is_safe_job_config_path(path)))):
            raise ValueError("Unqualified PBS GET route")
        requested.add(path)
        record = {"kind": kind, "slot": slot, "state": "ACCESS_UNAVAILABLE", "metadata": None}
        result.append(record)
        try:
            check()
        except TimeoutError:
            record["state"] = "DEFERRED_DEADLINE"
            return None
        try:
            value = get(path)
        except _PBSGetFailure as exc:
            record["state"] = exc.state
            return None
        except (OSError, ValueError, TimeoutError, TypeError, RuntimeError):
            # An untyped adapter error does not prove a particular phase.
            return None
        limit = {"datastores": 32, "groups": MAX_LIST, "namespace": MAX_LIST, "snapshots": 1000,
                 "job-verify": 2000, "job-gc": 2000, "job-prune": 2000, "config-verify": 256, "config-prune": 256}.get(kind)
        if limit is not None and type(value) is list and len(value) > limit:
            record["state"] = "LIMIT_EXCEEDED"
            return None
        try:
            if kind == "datastores":
                stores = safe_datastores(value)
                if stores is None:
                    raise ValueError("Unqualified PBS list")
                metadata = {"visible_count": len(stores)}
            elif kind in ("job-verify", "job-gc", "job-prune"):
                from .pbs_readonly import _projection
                metadata = _projection(value)
            elif kind in ("config-verify", "config-prune"):
                from .pbs_job_assurance import project_job_config
                metadata = project_job_config(value, kind[7:])
                if metadata is None:
                    raise ValueError("Unqualified PBS job config")
            else:
                metadata = _p3_pbs_detail_candidate(kind, value)
            record.update(state="PARTIAL", metadata=metadata)
            return value
        except (ValueError, TypeError, KeyError, RecursionError):
            record["state"] = "PARSE_FAILED"
            return None
    version = read("version", "version", "server")
    version_text = version.get("version") if type(version) is dict else None
    version_match = re.fullmatch(r"4\.([0-9]{1,2})(?:\.[0-9]{1,3})?(?:[-+~][A-Za-z0-9.+~-]+)?", version_text) if type(version_text) is str else None
    extended = bool(version_match and int(version_match[1]) >= 2)
    stores = safe_datastores(read("admin/datastore", "datastores", "server")) if extended else None
    # The existing inventory permission admits ACL-filtered store status and
    # one-level namespace lists. Do not infer full visibility from that list.
    for i, store in enumerate((stores or [])[:4]):
        base = "admin/datastore/" + store
        read(base+"/status", "status", f"store-{i}")
        read(base+"/namespace?max-depth=1", "namespace", f"store-{i}")
    for i, target in enumerate(targets):
        store, _, namespace = target.partition("/")
        base = "admin/datastore/" + store
        suffix = "?ns="+quote(namespace, safe="/") if namespace else ""
        # Snapshot listing is an existing explicitly scoped GET even on
        # older versions. New group/namespace queries remain version gated.
        read(base+"/snapshots"+suffix, "snapshots", f"target-{i}")
        if extended and stores is not None and store in stores:
            read(base+"/groups"+suffix, "groups", f"target-{i}")
            if namespace_children and namespace and NAMESPACE.fullmatch(namespace):
                read(base+"/namespace?parent="+quote(namespace, safe="/")+"&max-depth=1", "namespace", f"target-{i}")
    # The original Native full/family audit already admits these fixed GETs.
    # Keep explicitly scoped snapshot/inventory requests first and the same
    # deadline. Do not add a new remote Sync/task endpoint or privilege.
    if job_metadata:
        for path in PATHS:
            read(path, "job-"+path.rsplit("/",1)[1], "server")
        if extended:
            for kind in ("verify", "prune"):
                read("config/"+kind, "config-"+kind, "server")
    return {"schema": "pve-deepaudit-c06-pbs-detail-v2" if job_metadata else "pve-deepaudit-c06-pbs-detail-v1", "results": result,
            "configured_scope_count": len(targets), "extended_api_qualified": extended,
            "omitted_datastores": None if stores is None else max(0,len(stores)-4),
            "all_namespaces_visible_proven": False, "restore_proven": False}


def _w3_pbs_job_receipt(kind, metadata):
    from .pbs_readonly import _projection
    from .pbs_job_assurance import project_job_config
    if kind.startswith("job-"):
        template = _projection([])
        count = metadata.get("visible_jobs")
        outcomes = metadata.get("last_run_state_counts")
        if (not _p2_uint(count,2000) or type(outcomes) is not dict or set(outcomes) != {"ok","failure","unknown"}
                or not all(_p2_uint(v,count) for v in outcomes.values()) or sum(outcomes.values()) != count):
            return False
        return raw._metadata_bytes(metadata) == raw._metadata_bytes({**template,"visible_jobs":count,"last_run_state_counts":outcomes})
    template = project_job_config([],kind[7:])
    n = metadata.get("visible_jobs")
    if template is None or not _p2_uint(n,256) or set(metadata) != set(template):
        return False
    for k, v in template.items():
        item = metadata[k]
        if type(v) is int:
            if not _p2_uint(item,n):
                return False
        elif type(v) is dict:
            if type(item) is not dict or set(item) != set(v) or not all(_p2_uint(x,n) for x in item.values()):
                return False
        elif type(item) is not type(v) or item != v:
            return False
    if metadata["namespace_scoped_jobs"]+metadata["root_namespace_jobs"] != n:
        return False
    if kind == "config-prune":
        limited = n-metadata["no_retention_limit_configured_jobs"]
        counts = metadata["retention_setting_counts"].values()
        if metadata["scheduled_jobs"] != n or any(x>limited for x in counts) or sum(counts)<limited:
            return False
    return True


def _p3_pbs_native_receipt(doc):
    """Strict minimized receipt validation; no arbitrary paths or owner values."""
    if (type(doc) is not dict or set(doc) != {"schema", "results", "configured_scope_count", "extended_api_qualified", "omitted_datastores", "all_namespaces_visible_proven", "restore_proven"}
            or doc["schema"] not in ("pve-deepaudit-c06-pbs-detail-v1","pve-deepaudit-c06-pbs-detail-v2") or not _p2_uint(doc["configured_scope_count"],8)
            or type(doc["extended_api_qualified"]) is not bool or (doc["omitted_datastores"] is not None and not _p2_uint(doc["omitted_datastores"],28))
            or doc["all_namespaces_visible_proven"] is not False or doc["restore_proven"] is not False):
        raise ValueError("Unqualified PBS worker receipt")
    jobs = {"job-verify","job-gc","job-prune"} if doc["schema"].endswith("-v2") else set()
    if jobs and doc["extended_api_qualified"]:
        jobs.update(("config-verify","config-prune"))
    rows = _p3_rows(doc["results"],34+len(jobs))
    seen = set()
    for row in rows:
        if (set(row) != {"kind","slot","state","metadata"} or row["state"] not in ("PARTIAL","ACCESS_UNAVAILABLE","DEFERRED_DEADLINE","PARSE_FAILED","EXECUTION_FAILED","TRANSPORT_FAILED","LIMIT_EXCEEDED")
                or type(row["slot"]) is not str or type(row["kind"]) is not str):
            raise ValueError("Unqualified PBS request disposition")
        kind, slot, m = row["kind"], row["slot"], row["metadata"]
        key = (kind,slot)
        if key in seen:
            raise ValueError("Duplicate PBS request disposition")
        seen.add(key)
        if kind in ("version","datastores") or kind in jobs:
            qualified = slot == "server"
        elif kind == "status":
            qualified = bool(re.fullmatch(r"store-[0-3]",slot))
        elif kind in ("groups","snapshots","namespace"):
            qualified = (bool(re.fullmatch(r"store-[0-3]",slot)) and kind=="namespace" or
                         bool(re.fullmatch(r"target-[0-7]",slot)) and int(slot[-1])<doc["configured_scope_count"])
        else:
            qualified = False
        if not qualified or (not doc["extended_api_qualified"] and kind not in ("version","snapshots") and kind not in jobs):
            raise ValueError("Unqualified PBS request slot")
        if row["state"] != "PARTIAL":
            if m is not None:
                raise ValueError("Unqualified PBS failed metadata")
            continue
        if type(m) is not dict:
            raise ValueError("Unqualified PBS metadata")
        if kind in jobs:
            ok = _w3_pbs_job_receipt(kind, m)
        elif kind == "datastores":
            ok = set(m)=={"visible_count"} and _p2_uint(m["visible_count"],32)
        elif kind == "version":
            ok = set(m)=={"version","transport_verified"} and _p3_token(m["version"]) and m["transport_verified"] is False
        elif kind == "status":
            from .pbs_inventory_assurance import project_status
            ok = m == {**project_status({k:m[k] for k in ("total","used","avail") if k in m}), "transport_verified": False}
        elif kind == "namespace":
            from .pbs_inventory_assurance import project_namespaces
            n=m.get("visible_namespaces")
            ok=_p2_uint(n,2048) and m=={**project_namespaces([{"ns":""}]*n),"transport_verified":False}
        elif kind == "groups":
            fields={"visible_groups","type_counts","reported_snapshots","known_reported_snapshots","groups_with_unknown_backup_count","snapshot_count_complete","scope","all_namespaces_visible_proven","transport_verified"}
            c=m.get("type_counts"); n=m.get("visible_groups"); missing=m.get("groups_with_unknown_backup_count"); count=m.get("known_reported_snapshots")
            ok=(set(m)==fields and type(c) is dict and set(c)=={"vm","ct","host"} and all(_p2_uint(v,2048) for v in c.values())
                and _p2_uint(n,2048) and sum(c.values())==n and _p2_uint(missing,n) and _p2_uint(count,2048*1000000)
                and m["reported_snapshots"]==(None if missing else count) and m["snapshot_count_complete"] is (missing==0)
                and m["scope"]=="caller-visible-namespace-only-no-ownership-proof" and m["all_namespaces_visible_proven"] is False and m["transport_verified"] is False)
        else:
            fields={"rows","visible_snapshots","all_namespaces_visible_proven","restore_proven","transport_verified"}
            items=_p3_rows(m.get("rows"),1000)
            ok=(set(m)==fields and type(m["visible_snapshots"]) is int and m["visible_snapshots"]==len(items)
                and m["all_namespaces_visible_proven"] is False and m["restore_proven"] is False and m["transport_verified"] is False
                and all(set(r)=={"type","backup_time","owner_present","protected","verification"} and r["type"] in ("vm","ct","host")
                        and _p2_uint(r["backup_time"],4102444800) and type(r["owner_present"]) is bool
                        and type(r["protected"]) in (bool,type(None)) and r["verification"] in ("ok","failed","absent","unknown") for r in items))
        if not ok:
            raise ValueError("Unqualified PBS projected fields")
    if (not rows or rows[0]["kind"]!="version" or any(("snapshots",f"target-{i}") not in seen for i in range(doc["configured_scope_count"]))
            or any((kind,"server") not in seen for kind in jobs)):
        raise ValueError("Incomplete PBS planned dispositions")
    return doc


def _p3_pbs_native_worker():
    # This fixed child requires signed Native admission at the caller.
    # The fixture collector never invokes this service transport.
    from .autonomous_runtime import load_native_pbs_config
    from .pbs_readonly import _get_json, _origin, _token
    from .safeio import read_regular_bounded
    import ssl
    deadline = _boottime_ns()+12*NS
    def check():
        if _boottime_ns() >= deadline:
            raise TimeoutError("PBS detail budget")
    try:
        config = load_native_pbs_config()
        origin = _origin(config["url"])
        auth = _token(Path(config["token_file"]))
        context = ssl.create_default_context()
        context.load_verify_locations(cadata=read_regular_bounded(Path(config["ca_file"]),128000,min_bytes=50).decode("ascii"))
        def get(path):
            check()
            return _get_json(origin,path,auth,context,max(0.01,min(2,(deadline-_boottime_ns())/NS)),classify_failures=True)[0]
        doc=_p3_pbs_native_detail(get,config.get("snapshot_targets",()),namespace_children=config.get("namespace_children",False),check=check,job_metadata=True)
        print(json.dumps(_p3_pbs_native_receipt(doc),sort_keys=True,separators=(",",":"),allow_nan=False))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError):
        # Do not expose endpoint, credential, path, or TLS error text.
        raise SystemExit(3) from None


def _normalized_count_kind(kind):
    return kind in ("count-linux-process-names", "count-linux-listeners", "count-linux-mountinfo",
                    "count-qga-network-get-interfaces", "count-qga-get-fsinfo")


def _normalized_count(kind, data):
    """Validate a normalized receipt, not an alternative source input."""
    value = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs,
                       parse_constant=raw._invalid_constant)
    if (not _normalized_count_kind(kind) or type(value) is not dict or
            set(value) != {"status", "items_observed"} or value["status"] != "observed" or
            type(value["items_observed"]) is not int or not 0 <= value["items_observed"] <= 1024):
        raise ValueError("Unqualified count receipt")
    return value


# Fixed categories retain useful topology without private interface aliases,
# executable labels, addresses, mount paths, sources or arbitrary options.
_FREEBSD_IF_TYPES = frozenset(("lo", "em", "igb", "igc", "ix", "ixl", "re", "vtnet", "vmx", "ue", "wlan", "bridge", "lagg", "vlan", "tun", "tap", "wg", "epair", "other"))
_FREEBSD_FS_TYPES = frozenset(("ufs", "zfs", "tmpfs", "devfs", "fdescfs", "procfs", "linprocfs", "nullfs", "nfs", "msdosfs", "cd9660", "other"))
_FREEBSD_PROCESS_TYPES = frozenset(("init", "sshd", "cron", "syslogd", "devd", "ntpd", "dhclient", "unbound", "bracketed", "other"))


def _p2_freebsd_if_type(name):
    match = re.fullmatch(r"([a-z]+)[0-9]+(?:[ab])?", name)
    return match[1] if match and match[1] in _FREEBSD_IF_TYPES else "other"


def _p2_freebsd_counts(value, allowed, total):
    return (type(value) is dict and set(value) <= allowed and _p2_uint(total, 1024) and
            all(_p2_uint(n, 1024) and n > 0 for n in value.values()) and sum(value.values()) == total)


def _p2_freebsd_extra(kind, text, projected):
    from .admin_readonly_projection import project_pf_info
    if projected:
        value = json.loads(text, object_pairs_hook=raw._unique_pairs)
    elif kind == "freebsd-userland":
        value = {"status":"observed", "version":text.strip()}
    elif kind == "freebsd-pf":
        value = project_pf_info(text)
    elif kind == "freebsd-interfaces":
        names = text.split()
        if not names or len(names) != len(set(names)) or not all(re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,31}", n) for n in names):
            raise ValueError("FreeBSD interface list")
        from collections import Counter
        value = {"status":"observed","items_observed":len(names),
                 "interface_types":dict(Counter(_p2_freebsd_if_type(n) for n in names))}
    elif kind == "freebsd-route":
        lines = [l.strip() for l in text.splitlines() if l.strip()]
        if not lines or lines.pop(0) != "Routing tables":
            raise ValueError("FreeBSD route header")
        counts, defaults, family, header = {"Internet:":0,"Internet6:":0}, 0, None, False
        from collections import Counter
        seen, gateway, interfaces = set(), Counter(), Counter()
        netif_index = None
        for line in lines:
            if line in counts and line not in seen:
                if family is not None and not header:
                    raise ValueError("Incomplete route table")
                family, header = line, False; seen.add(line)
            elif family is not None and not header and line.split()[:3] == ["Destination","Gateway","Flags"] and "Netif" in line.split():
                columns = line.split()
                if len(columns) != len(set(columns)) or not 4 <= len(columns) <= 9:
                    raise ValueError("FreeBSD route columns")
                netif_index = columns.index("Netif")
                header = True
            elif family is not None and header:
                cols = line.split()
                if (not 4 <= len(cols) <= 9 or cols[:3] == ["Destination","Gateway","Flags"] or
                        not re.fullmatch(r"[A-Za-z]+", cols[2]) or len(cols) <= netif_index or
                        not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,31}", cols[netif_index])):
                    raise ValueError("FreeBSD route row")
                counts[family] += 1; defaults += cols[0] == "default"
                gateway["gateway" if "G" in cols[2] else "non_gateway"] += 1
                interfaces[_p2_freebsd_if_type(cols[netif_index])] += 1
            else:
                raise ValueError("FreeBSD route section")
        if not seen or not header:
            raise ValueError("Incomplete route table")
        value = {"status":"observed","ipv4_rows":counts["Internet:"],"ipv6_rows":counts["Internet6:"],"default_rows":defaults,
                 "families_observed":sorted("ipv4" if f=="Internet:" else "ipv6" for f in seen),
                 "route_types":dict(gateway),"interface_types":dict(interfaces)}
    elif kind == "freebsd-mountinfo":
        from collections import Counter
        seen, rows, types, modes = set(), 0, Counter(), Counter()
        root_type = root_mode = None
        for line in text.splitlines():
            cols = line.split()
            if (len(cols)!=6 or not cols[1].startswith("/") or cols[1] in seen or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",cols[2]) or
                    not all(re.fullmatch(r"[0-9]{1,10}", x) for x in cols[4:])):
                raise ValueError("FreeBSD mount row")
            seen.add(cols[1]); rows += 1
            fs = cols[2] if cols[2] in _FREEBSD_FS_TYPES else "other"
            options = cols[3].split(",")
            mode = "ro" if "ro" in options and "rw" not in options else "rw" if "rw" in options and "ro" not in options else "unknown"
            types[fs] += 1; modes[mode] += 1
            if cols[1] == "/":
                root_type, root_mode = fs, mode
        if "/" not in seen:
            raise ValueError("FreeBSD root mount missing")
        value = {"status":"observed","items_observed":rows,"filesystem_types":dict(types),
                 "access_modes":dict(modes),"root_filesystem_type":root_type,"root_access_mode":root_mode}
    elif kind == "freebsd-df":
        lines = text.splitlines()
        if not lines or lines[0].split() != ["Filesystem","1024-blocks","Used","Avail","Capacity","iused","ifree","%iused","Mounted","on"]:
            raise ValueError("FreeBSD df header")
        seen, rows = set(), []
        for line in lines[1:]:
            cells = line.split()
            if len(cells)!=9 or not cells[8].startswith("/") or cells[8] in seen or not all(re.fullmatch(r"-?[0-9]{1,20}%",cells[i]) or cells[i]=="-" for i in (4,7)):
                raise ValueError("FreeBSD df row")
            seen.add(cells[8])
            available = int(cells[3]) if re.fullmatch(r"-?[0-9]{1,20}",cells[3]) else None
            rows.append({"blocks_kib":_p2_num(cells[1]),"used_kib":_p2_num(cells[2]),"available_kib":available,
                         "inodes_used":_p2_num(cells[5]),"inodes_free":_p2_num(cells[6]),
                         "mount_scope":"root" if cells[8]=="/" else "other"})
        value = {"status":"observed","cached_only":True,"rows":rows}
    else:
        raise ValueError("Unregistered FreeBSD projection")
    if type(value) is not dict or value.get("status") != "observed":
        raise ValueError("FreeBSD metadata unqualified")
    if kind == "freebsd-userland":
        ok = set(value)=={"status","version"} and type(value["version"]) is str and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}-(?:RELEASE|STABLE|CURRENT)(?:-p[0-9]{1,6})?",value["version"]) is not None
    elif kind == "freebsd-pf":
        ok = set(value)=={"status","enabled","state_entries"} and type(value["enabled"]) is bool and _p2_uint(value["state_entries"],10**12-1)
    elif kind == "freebsd-route":
        ok = (set(value)=={"status","ipv4_rows","ipv6_rows","default_rows","families_observed","route_types","interface_types"} and
              all(_p2_uint(value[k],1024) for k in ("ipv4_rows","ipv6_rows","default_rows")) and value["default_rows"] <= value["ipv4_rows"]+value["ipv6_rows"] <= 1024 and
              value["families_observed"] in (["ipv4"], ["ipv6"], ["ipv4","ipv6"]) and
              all(not value[f+"_rows"] or f in value["families_observed"] for f in ("ipv4","ipv6")) and
              _p2_freebsd_counts(value["route_types"], {"gateway","non_gateway"}, value["ipv4_rows"]+value["ipv6_rows"]) and
              _p2_freebsd_counts(value["interface_types"], _FREEBSD_IF_TYPES, value["ipv4_rows"]+value["ipv6_rows"]))
    elif kind == "freebsd-df":
        ok = (set(value)=={"status","cached_only","rows"} and value["cached_only"] is True and type(value["rows"]) is list and 0 < len(value["rows"]) <= 128 and
              all(type(r) is dict and set(r)=={"blocks_kib","used_kib","available_kib","inodes_used","inodes_free","mount_scope"} and
                  all(_p2_uint(r[k]) for k in ("blocks_kib","used_kib","inodes_used","inodes_free")) and type(r["available_kib"]) is int and abs(r["available_kib"])<2**64 and r["mount_scope"] in ("root","other") for r in value["rows"]) and
              sum(r["mount_scope"]=="root" for r in value["rows"]) <= 1)
    elif kind == "freebsd-interfaces":
        ok = (set(value)=={"status","items_observed","interface_types"} and
              _p2_freebsd_counts(value["interface_types"], _FREEBSD_IF_TYPES, value["items_observed"]) and value["items_observed"]>0)
    else:
        modes = {"ro","rw","unknown"}
        ok = (set(value)=={"status","items_observed","filesystem_types","access_modes","root_filesystem_type","root_access_mode"} and
              _p2_freebsd_counts(value["filesystem_types"], _FREEBSD_FS_TYPES, value["items_observed"]) and
              _p2_freebsd_counts(value["access_modes"], modes, value["items_observed"]) and
              type(value["root_filesystem_type"]) is str and value["root_filesystem_type"] in value["filesystem_types"] and
              type(value["root_access_mode"]) is str and value["root_access_mode"] in value["access_modes"])
    if not ok:
        raise ValueError("FreeBSD metadata shape")
    return value


def _p2_freebsd_metadata(kind, data, *, projected=False):
    from .admin_readonly_projection import (_PROCESS, project_freebsd_listeners, validate_freebsd_listeners)
    text = data.decode("ascii", "strict")
    if kind not in ("freebsd-process-names", "freebsd-listeners"):
        return _p2_freebsd_extra(kind, text, projected)
    if projected:
        value = json.loads(text, object_pairs_hook=raw._unique_pairs)
        if kind == "freebsd-listeners":
            if type(value) is not dict or set(value) != {"status","items_observed","tcp_rows","udp_rows","protocol_families"}:
                raise ValueError("Unqualified FreeBSD listener detail")
            validate_freebsd_listeners({k:v for k,v in value.items() if k != "protocol_families"})
            families = value["protocol_families"]
            if (not _p2_freebsd_counts(families, {p+f for p in ("tcp","udp") for f in ("4","6","46")}, value["items_observed"]) or
                    any(sum(n for k,n in families.items() if k.startswith(p)) != value[p+"_rows"] for p in ("tcp","udp"))):
                raise ValueError("Unqualified FreeBSD listener families")
        elif (type(value) is not dict or set(value) != {"status", "items_observed", "process_types"} or
                not _p2_freebsd_counts(value["process_types"], _FREEBSD_PROCESS_TYPES, value["items_observed"]) or value["items_observed"] == 0):
            raise ValueError("Unqualified FreeBSD process count")
    elif kind == "freebsd-process-names":
        rows = text.splitlines()
        if not 1 <= len(rows) <= 1024 or not all(_PROCESS.fullmatch(row.strip()) for row in rows):
            raise ValueError("Unqualified FreeBSD process list")
        from collections import Counter
        names = [r.strip() for r in rows]
        value = {"status": "observed", "items_observed": len(rows),
                 "process_types":dict(Counter("bracketed" if n.startswith("[") else n if n in _FREEBSD_PROCESS_TYPES - {"bracketed"} else "other" for n in names))}
    else:
        # sockstat may report an account name rather than a numeric UID.
        # Validate the name's grammar, then remove it before reusing the parser.
        lines = text.splitlines()
        if not lines or len(lines) > 1025:
            raise ValueError("Unqualified FreeBSD socket list")
        normalized = [lines[0]]
        for line in lines[1:]:
            fields = line.split()
            if len(fields) != 7 or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", fields[0]):
                raise ValueError("Unqualified FreeBSD socket row")
            normalized.append(" ".join(["0", *fields[1:]]))
        value = project_freebsd_listeners("\n".join(normalized))
        from collections import Counter
        value["protocol_families"] = dict(Counter(line.split()[4] for line in normalized[1:]))
    if value["status"] != "observed":
        raise ValueError("Unqualified FreeBSD metadata")
    return value


def _qga_exec_projection(kind):
    # Only reviewed synchronous qm guest exec projections may qualify remote
    # completion; direct guest cmd and capability replies are not envelopes.
    return kind in {"qga-"+name for name in (
        "kernel", "os-release", "packages-deb", "packages-rpm", "packages-apk", "packages-freebsd",
        "service-files", "service-units", "timer-files", "timer-units",
        "linux-interfaces", "count-linux-process-names", "count-linux-listeners", "count-linux-mountinfo",
        "guest-executable-summary", *P2_FREEBSD_TYPED, "init-kind",
        *raw.DEB_PAGES)}


BACKUP_TASK_PROJECTION = "backup-task-index-v3"


def _project_backup_task_page(data, node):
    """Project only qualified task index observations, never UPID or error text.

    The canonical task key digest preserves duplicate detection across pages.
    The caller's exact window is checked again by the C06 ledger; the broad
    envelope here only validates the source row shape and timestamp range.
    """
    rows = json.loads(data.decode("utf-8", "strict"), object_pairs_hook=raw._local_task_pairs,
                      parse_constant=raw._invalid_constant, parse_float=raw._finite_float)
    keys = raw._local_task_keys(rows, {"node": node, "since": 0, "until": 4102444800})
    if keys is None:
        raise ValueError("Unqualified backup task index page")
    projected = []
    for row, key in zip(rows, keys):
        # Reuse the existing local task outcome semantics for this single
        # row; do not collapse duplicates at this projection stage.
        window = {"node": node, "since": 0, "until": 4102444800}
        _, observations = raw._local_backup_observations(
            {raw.PAGE_IDS[0]: raw._metadata_bytes([row])}, window, raw.PAGE_IDS[:1], "PLAN_EXHAUSTED")
        if len(observations) != 1:
            raise ValueError("Unqualified backup task outcome")
        observation = observations[0]
        projected.append({"task_key_sha256": _digest([BACKUP_TASK_PROJECTION, key]),
                          "starttime": observation["starttime"], "endtime": observation["endtime"],
                          "state": observation["state"]})
    return {"schema": BACKUP_TASK_PROJECTION, "rows": projected}


def _backup_task_page_rows(data, *, window=None):
    value = json.loads(data.decode("ascii", "strict"), object_pairs_hook=raw._unique_pairs)
    if (type(value) is not dict or set(value) != {"schema", "rows"}
            or value["schema"] != BACKUP_TASK_PROJECTION or type(value["rows"]) is not list
            or len(value["rows"]) > raw.PAGE_SIZE
            or json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") != data):
        raise ValueError("Invalid projected backup task page")
    since, until = (0, 4102444800) if window is None else (window["since"], window["until"])
    for row in value["rows"]:
        if (type(row) is not dict or set(row) != {"task_key_sha256", "starttime", "endtime", "state"}
                or not raw._is_sha(row["task_key_sha256"]) or type(row["starttime"]) is not int
                or not since <= row["starttime"] <= until
                or row["state"] not in ("OK", "WARNINGS", "FAILED", "RUNNING", "UNKNOWN")):
            raise ValueError("Invalid projected backup task row")
        end = row["endtime"]
        if (end is not None and (type(end) is not int or not row["starttime"] <= end <= 4102444800)
                or row["state"] == "RUNNING" and end is not None
                or row["state"] in ("OK", "WARNINGS", "FAILED") and end is None):
            raise ValueError("Invalid projected backup task timing")
    return value["rows"]


# Legacy fixed Host slots retained by C06, with explicit narrower privacy
# projections. Native admission remains required for all firewall queries.
HOST_FIREWALL_ALIASES = ("personal-nft-tables", "personal-nft-ruleset")
HOST_UNIT_KINDS = tuple("personal-unit-" + str(i) for i in range(len(raw.PERSONAL_UNITS)))
HOST_TYPED = ("host-unit-runtime", "mdstat-summary", "netdev-counters", "process-executable-summary", *HOST_UNIT_KINDS)


def _host_slot_metadata(kind, data, *, projected=False):
    """Bounded typed metadata only. No free-form descriptions or executable paths."""
    value = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs) if projected else None
    if kind == "host-unit-runtime":
        from .mvp02_projection import unit_name
        states = (frozenset(("loaded","not-found","masked","error","bad-setting","stub","merged")),
                  frozenset(("active","inactive","failed","activating","deactivating","reloading","maintenance","refreshing")),
                  frozenset(("running","dead","exited","failed","waiting","elapsed","start","stop","auto-restart","reload","start-pre","start-post","stop-sigterm","stop-sigkill","final-sigterm","final-sigkill")))
        if not projected:
            rows = []
            # Native vector explicitly asks for service/timer types, no legend.
            for line in data.decode("utf-8", "strict").splitlines():
                parts = line.lstrip("● ").split(maxsplit=4)
                try:
                    if len(parts) < 4 or not all(x in allowed for x,allowed in zip(parts[1:4],states)):
                        raise ValueError("Unqualified systemd fields")
                    unit_name(parts[0], kind=parts[0].rsplit(".", 1)[-1])
                    rows.append(dict(zip(("unit", "load", "active", "sub"), parts[:4])))
                except ValueError:
                    rows.append(None)
            value = rows
        if type(value) is not list or len(value)>5000:
            raise ValueError("Unit runtime row bound")
        for row in value:
            if row is None:
                continue
            if type(row) is not dict or set(row)!={"unit","load","active","sub"} or type(row["unit"]) is not str or not all(row[k] in allowed for k,allowed in zip(("load","active","sub"),states)):
                raise ValueError("Unit runtime receipt")
            unit_name(row["unit"], kind=row["unit"].rsplit(".",1)[-1])
        return value
    if kind == "netdev-counters":
        if not projected:
            value = raw._local_network_counters({"host-netdev":{"status":"ok","truncated":False,"_stdout":data.decode("ascii")}})
        keys = {"interfaces_observed","rx_bytes_sum","rx_errors_sum","tx_bytes_sum","tx_errors_sum"}
        if (type(value) is not dict or set(value)!=keys|{"evidence_id","rate_verified","scope"}
                or not _p2_uint(value["interfaces_observed"],512) or not value["interfaces_observed"]
                or any(not _p2_uint(value[k],512*(2**64-1)) for k in keys-{"interfaces_observed"})
                or value["evidence_id"]!="host-netdev" or value["rate_verified"] is not False
                or value["scope"]!="sum-of-observed-interface-counters-may-double-count-traffic"):
            raise ValueError("Unqualified network counters")
        return value
    if kind == "process-executable-summary":
        if not projected:
            seen, known = set(), 0
            for line in data.decode("utf-8", "strict").splitlines():
                match = re.fullmatch(r" *([1-9][0-9]{0,9})(?: +(.+))?",line.rstrip())
                if not match or int(match[1]) >= 2**31 or match[1] in seen:
                    raise ValueError("Unqualified process identity")
                seen.add(match[1])
                path = match[2] or ""
                if path.startswith("/") and len(path)<=4096 and "\x00" not in path:
                    known += 1
            value = {"processes":len(seen),"path_observed_count":known,"process_binding_verified":False}
        if (type(value) is not dict or set(value)!={"processes","path_observed_count","process_binding_verified"}
                or not _p2_uint(value["processes"],65536) or not value["processes"]
                or not _p2_uint(value["path_observed_count"],value["processes"]) or value["process_binding_verified"] is not False):
            raise ValueError("Unqualified executable summary")
        return value
    if kind in HOST_UNIT_KINDS:
        unit = raw.PERSONAL_UNITS[HOST_UNIT_KINDS.index(kind)]
        if not projected:
            result = raw._personal_unit_observation(data.decode("ascii"),unit,None)
            if result["state"]!="OBSERVED":
                raise ValueError("Unqualified unit manager response")
            value = {k:result[k] for k in ("unit","state","main_pid","active_state","load_state","process_binding_verified")}
        if (type(value) is not dict or set(value)!={"unit","state","main_pid","active_state","load_state","process_binding_verified"}
                or value["unit"]!=unit or value["state"]!="OBSERVED" or value["process_binding_verified"] is not False
                or value["main_pid"] is not None and (not _p2_uint(value["main_pid"],2**31-1) or not value["main_pid"])
                or value["active_state"] not in ("active","inactive","failed","activating","deactivating","reloading","maintenance","refreshing")
                or value["load_state"] not in ("loaded","not-found","masked","error","bad-setting","merged","stub")):
            raise ValueError("Unqualified unit receipt")
        return value
    if kind == "mdstat-summary":
        if not projected:
            from .mdraid_state import mdraid_metrics
            text = data.decode("ascii","strict")
            if len(text.splitlines())>4096:
                raise ValueError("RAID row bound")
            metric = raw._local_mdraid_qualify(mdraid_metrics({"mdstat":{"id":"mdstat","status":"ok","truncated":False,"_stdout":text}}),text)
            if metric["status"] not in ("observed","partial"):
                raise ValueError("Unqualified RAID status")
            # Retain count/state and qualified member counters, no member paths.
            value={"status":metric["status"],"arrays":[{k:r[k] for k in ("device","state","level","members_seen","members_failed","members_spare","required","in_sync","degraded")} for r in metric["arrays"]]}
            if (len({r["device"] for r in value["arrays"]})!=len(value["arrays"]) or
                    not value["arrays"] and not any(re.fullmatch(r"unused devices:\s*<none>\s*",line) for line in text.splitlines())):
                raise ValueError("Ambiguous RAID inventory")
        if type(value) is not dict or set(value)!={"status","arrays"} or value["status"] not in ("observed","partial") or type(value["arrays"]) is not list or len(value["arrays"])>32:
            raise ValueError("Unqualified RAID receipt")
        seen=set()
        for row in value["arrays"]:
            if (type(row) is not dict or set(row)!={"device","state","level","members_seen","members_failed","members_spare","required","in_sync","degraded"}
                    or type(row["device"]) is not str or not re.fullmatch(r"/dev/md[0-9]{1,10}",row["device"]) or row["device"] in seen
                    or row["state"] not in ("active","inactive") or row["level"] not in (None,"raid0","raid1","raid4","raid5","raid6","raid10","linear","multipath")
                    or any(not _p2_uint(row[k],128) for k in ("members_seen","members_failed","members_spare"))
                    or row["members_failed"]>row["members_seen"] or row["members_spare"]>row["members_seen"]):
                raise ValueError("Unqualified RAID row")
            seen.add(row["device"])
            n,active,degraded=(row[k] for k in ("required","in_sync","degraded"))
            if n is None:
                if active is not None or degraded is not None or (row["state"]=="active" and row["level"] in ("raid1","raid4","raid5","raid6","raid10") and value["status"]!="partial"):
                    raise ValueError("Missing RAID membership")
            elif not _p2_uint(n,128) or not n or not _p2_uint(active,n) or type(degraded) is not int or degraded!=n-active:
                raise ValueError("Inconsistent RAID membership")
        return value
    raise ValueError("Unregistered host slot projection")


def _host_slot_complete(kind, value):
    if kind == "host-unit-runtime":
        return all(row is not None for row in value) and len({r["unit"] for r in value})==len(value)
    if kind == "mdstat-summary":
        return value["status"]=="observed"
    if kind == "process-executable-summary":
        return value["path_observed_count"]==value["processes"]
    return True


def _guest_executable_summary(data, *, projected=False):
    """Reuse the legacy lexical counts, never retain guest PID or path text."""
    if projected:
        value = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs,
                           parse_constant=raw._invalid_constant)
    else:
        value = raw._process_executable_observation(data.decode("utf-8", "strict"))
    fields = {"state", "rows_observed", "qualified_paths", "unqualified_paths", "path_categories",
              "runtime_basename_counts", "process_identity_verified", "application_binding_verified",
              "complete_inventory_verified"}
    if (type(value) is not dict or set(value) != fields or value["state"] not in ("OBSERVED", "PARTIAL")
            or any(value[k] is not False for k in ("process_identity_verified", "application_binding_verified", "complete_inventory_verified"))):
        raise ValueError("Unqualified guest executable summary")
    n, qualified, missing = (value[k] for k in ("rows_observed", "qualified_paths", "unqualified_paths"))
    if (not _p2_uint(n,8192) or n == 0 or not _p2_uint(qualified,n) or not _p2_uint(missing,n)
            or qualified+missing != n or value["state"] != ("PARTIAL" if missing else "OBSERVED")):
        raise ValueError("Inconsistent guest executable summary")
    for name, allowed in (("path_categories", {"LOCAL","SYSTEM","OPT","USER","SERVICE","STATE","TEMPORARY","OTHER"}),
                          ("runtime_basename_counts", {"dockerd","containerd","podman","conmon","crio","kubelet","runc","crun","java","node","python","python3","dotnet"})):
        counts = value[name]
        if (type(counts) is not dict or not set(counts) <= allowed
                or any(not _p2_uint(v,qualified) or v == 0 for v in counts.values())
                or sum(counts.values()) > qualified or name == "path_categories" and sum(counts.values()) != qualified):
            raise ValueError("Invalid guest executable count")
    return value


def _verify_projected_stdout(kind, data, *, node):
    """Revalidate normalized evidence without treating it as raw source bytes."""
    try:
        if kind == W2_WORKLOAD:
            doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs, parse_constant=raw._invalid_constant, parse_float=raw._finite_float)
            return _w2_g_receipt(doc) and json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") == data
        if kind in ("guard-config", "guard-status", "p3-pending", W2_CURRENT):
            doc = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs, parse_constant=raw._invalid_constant, parse_float=raw._finite_float)
            w2 = _w2_fixture_receipt(kind, doc, node=node)
            if w2 is not None:
                return w2 and json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") == data
            if kind == W2_CURRENT:
                return False
        base = kind[4:] if kind.startswith("qga-") and kind != "qga-capabilities" else kind
        if base == "guest-executable-summary":
            if kind != base:
                from . import mvp02_local_audit as deep
                state, output = deep.qga_completion(data, encoding="pve-text")
                if state != "SUCCESS":
                    return False
                inner = output.encode("ascii")
            else:
                inner = data
            value = _guest_executable_summary(inner, projected=True)
            canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
            if kind != base:
                canonical = json.dumps({"exited":1,"exitcode":0,"out-truncated":0,"out-data":canonical.decode("ascii")},
                                       sort_keys=True,separators=(",", ":")).encode("ascii")
            return canonical == data
        if kind in HOST_TYPED:
            value = _host_slot_metadata(kind,data,projected=True)
            return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")==data
        if kind == BACKUP_TASK_PROJECTION:
            _backup_task_page_rows(data)
            return True
        if kind == "usb-boot-digest":
            return re.fullmatch(rb"[0-9a-f]{64}", data) is not None
        if kind == P3_DOCKER:
            value = _p3_docker_capture(json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs))
            return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind == P3_NATIVE_PBS:
            value = _p3_pbs_native_receipt(json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs))
            return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind == "pbs-versions":
            return json.dumps(_p3_pbs_version(data, projected=True), sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind == "pbs-acl":
            value = _p3_pbs_acl(json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs), projected=True)
            return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind in ("p3-nic-driver", "p3-nic-link"):
            return json.dumps(_p3_nic_metadata(kind, data, projected=True), sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind in P3_HOST_VECTORS or kind in P3_PVE_PATHS or kind in P3_TARGET_METADATA:
            value = (_p3_host_metadata(kind, data, projected=True) if kind in P3_HOST_VECTORS else
                     _p3_pve(kind, json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs), projected=True))
            return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind == P2_LVM_OPERATION:
            value = _p2_lvm_result(json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs), projected=True)
            return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind == "usb-health":
            value = _p2_usb_health_result(json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs), projected=True)
            return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind == "usb-block-topology":
            value = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
            if type(value) is not dict or set(value) != {"blockdevices", "usb_reported_identity"}:
                return False
            block = {"blockdevices": value["blockdevices"]}
            identities = _p2_usb_reported_identity(block)
            if (type(value["usb_reported_identity"]) is not list or len(identities) != len(value["usb_reported_identity"]) or
                    any(type(a) is not dict or set(a) != {"name", "state"} or a["name"] != b["name"] or
                        a["state"] not in ("IDENTITY_GUARD_REQUIRED", "AMBIGUOUS_REPORTED_IDENTITY", "REPORTED_IDENTITY_UNAVAILABLE") or
                        (b["state"] == "AMBIGUOUS_REPORTED_IDENTITY" and a["state"] != b["state"])
                        for a, b in zip(value["usb_reported_identity"], identities))):
                return False
            canonical = json.dumps(block, sort_keys=True, separators=(",", ":")).encode("ascii")
            return (_project_stdout("block-topology", canonical, node=node, _host_disk_models=True) == ("SUCCESS", canonical) and
                    json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data)
        if kind == "dm-status":
            rows = _p2_thin_rows(json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs))
            return json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if kind == "usb-tree-summary":
            value = json.loads(data.decode("ascii"), object_pairs_hook=raw._unique_pairs)
            keys = ("root_hub_rows", "interface_rows", "mass_storage_interface_rows", "uas_interface_rows", "usb_storage_interface_rows")
            return (type(value) is dict and set(value) == set(keys) | {"disk_attachment_verified", "evidence_id"}
                    and all(type(value[k]) is int and 0 <= value[k] <= 1000 for k in keys)
                    and 0 < value[keys[0]] and value[keys[0]] + value[keys[1]] <= 1000
                    and value[keys[3]] + value[keys[4]] <= value[keys[2]] <= value[keys[1]]
                    and value["disk_attachment_verified"] is False and value["evidence_id"] == "usb-tree"
                    and json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") == data)
        if kind in P2_HOST_TYPED:
            return json.dumps(_p2_host_typed(kind, data, projected=True), sort_keys=True, separators=(",", ":")).encode("ascii") == data
        if base in P2_FREEBSD_TYPED:
            if kind != base:
                from . import mvp02_local_audit as deep
                state, output = deep.qga_completion(data, encoding="pve-text")
                if state != "SUCCESS":
                    return False
                inner = output.encode("ascii")
            else:
                inner = data
            value = _p2_freebsd_metadata(base, inner, projected=True)
            canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
            if kind != base:
                canonical = json.dumps({"exited":1,"exitcode":0,"out-truncated":0,"out-data":canonical.decode("ascii")},
                                       sort_keys=True,separators=(",", ":")).encode("ascii")
            return canonical == data
        if _normalized_count_kind(base) or base in ("network-ip-route", "network-ip-links"):
            if base != kind:
                from . import mvp02_local_audit as deep
                state, output = deep.qga_completion(data, encoding="pve-text")
                if state != "SUCCESS":
                    return False
                inner = output.encode("ascii")
            else:
                inner = data
            if _normalized_count_kind(base):
                value = _normalized_count(base, inner)
            else:
                value = json.loads(inner.decode("ascii"), object_pairs_hook=raw._unique_pairs)
                fields = {"items_observed","scope"} | ({"default_routes_observed"} if base == "network-ip-route" else set())
                if (type(value) is not dict or set(value) != fields or
                        value["scope"] != "bounded-network-structural-metadata-no-addresses-or-names" or
                        type(value["items_observed"]) is not int or not 0 <= value["items_observed"] <= 4096 or
                        ("default_routes_observed" in fields and (type(value["default_routes_observed"]) is not int or
                         not 0 <= value["default_routes_observed"] <= value["items_observed"]))):
                    return False
            normalized = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
            if base != kind:
                normalized = json.dumps({"exited":1,"exitcode":0,"out-truncated":0,"out-data":normalized.decode("ascii")},
                                        sort_keys=True,separators=(",",":")).encode("ascii")
            return normalized == data
        return _project_stdout(kind, data, node=node) == ("SUCCESS", data)
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return False


def _project_stdout(kind, data, *, node, _host_disk_models=False):
    """Allowlisted, bounded transient output -> parser-compatible private bytes.

    Never persist the original JSON, free-form stderr, or unknown fields.
    A malformed response has no qualified projection. No live authority.
    """
    from . import mvp02_local_audit as deep
    from .admin_readonly_runtime import project_qga_capabilities
    if type(data) is not bytes or len(data) > PROJECTION_CAP:
        raise ValueError("Projection input bound")
    def encoded(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    def parsed():
        return json.loads(data.decode("utf-8", "strict"), object_pairs_hook=raw._unique_pairs,
                          parse_constant=raw._invalid_constant, parse_float=raw._finite_float)
    if kind == W2_WORKLOAD:
        value = parsed()
        if not _w2_g_receipt(value):
            raise ValueError("Invalid workload fixture receipt")
        return "SUCCESS", encoded(value)
    if kind == "guest-executable-summary":
        return "SUCCESS", encoded(_guest_executable_summary(data))
    if kind in HOST_TYPED:
        return "SUCCESS", encoded(_host_slot_metadata(kind,data))
    if kind == BACKUP_TASK_PROJECTION:
        return "SUCCESS", encoded(_project_backup_task_page(data, node))
    if kind in ("p3-nic-driver", "p3-nic-link"):
        return "SUCCESS", encoded(_p3_nic_metadata(kind, data))
    if kind in P3_HOST_VECTORS:
        return "SUCCESS", encoded(_p3_host_metadata(kind, data))
    if kind == P3_DOCKER:
        return "SUCCESS", encoded(_p3_docker_capture(parsed()))
    if kind == P3_NATIVE_PBS:
        return "SUCCESS", encoded(_p3_pbs_native_receipt(parsed()))
    if kind == "pbs-versions":
        return "SUCCESS", encoded(_p3_pbs_version(data))
    if kind in P3_PBS:
        return "SUCCESS", encoded(_p3_pbs(kind, parsed()))
    if kind in P3_UNITS:
        return "SUCCESS", _p3_unit(kind, data)
    if kind == "p3-links":
        return "SUCCESS", encoded(_p3_link_rows(parsed()))
    if kind == "p3-bridge-vlan":
        return "SUCCESS", encoded(_p3_vlan_rows(parsed()))
    if kind in P3_PVE_PATHS or kind in P3_TARGET_METADATA:
        return "SUCCESS", encoded(_p3_pve(kind, parsed()))
    if _qga_exec_projection(kind):
        state, output = deep.qga_completion(data, encoding="pve-text")
        page = kind[4:] if kind[4:] in raw.DEB_PAGES else None
        if page is not None and state == "COMMAND_FAILED" and deep._empty_deb_partition(data, page):
            # Preserve the exact qualified no-match envelope, not a fabricated
            # zero exit or unreviewed stderr. Replay must validate the selector.
            return "SUCCESS", encoded({"exited":1,"exitcode":1,"out-truncated":0,
                "out-data":"","err-data":"dpkg-query: no packages found matching "+raw._deb_pattern(page)+"\n"})
        if state != "SUCCESS" or type(output) is not str:
            return state, b""
        inner = "packages-deb" if page is not None else "guest-kernel" if kind == "qga-kernel" else kind[4:]
        state, value = _project_stdout(inner, output.encode("utf-8"), node=node)
        if page is not None and any(line[0] not in raw.DEB_GROUPS[raw.DEB_PAGES.index(page)]
                                    for line in value.decode("ascii").splitlines() if line):
            raise ValueError("Package row outside fixed selector")
        if state != "SUCCESS":
            return state, b""
        return "SUCCESS", encoded({"exited": 1, "exitcode": 0, "out-truncated": 0,
                                   "out-data": value.decode("ascii")})
    if kind == "pve-manager-version":
        # Fixed pveversion -v. Only the two core package versions are
        # retained; build strings, hostname and other package rows are not.
        lines = data.decode("ascii", "strict").splitlines()
        if len(lines) > 256 or len(data) > 65536:
            raise ValueError("PVE version bound")
        found = {}
        for line in lines:
            name, sep, version = line.partition(": ")
            if name not in ("pve-manager", "proxmox-ve"):
                continue
            match = re.fullmatch(r"([0-9][A-Za-z0-9.+:~\-]{0,63})(?: \([^\r\n]{1,256}\))?", version)
            if not sep or name in found or match is None:
                raise ValueError("Unqualified PVE package version")
            found[name] = match[1]
        if "pve-manager" not in found:
            raise ValueError("PVE manager version missing")
        return "SUCCESS", ("".join(f"{k}: {found[k]}\n" for k in sorted(found))).encode("ascii")
    if kind in ("kernel", "guest-kernel"):
        value = data.decode("ascii", "strict").strip().split()
        if (len(value) != 3 or value[0] not in (("Linux", "FreeBSD") if kind == "guest-kernel" else ("Linux",)) or
                not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~:-]{0,127}", v) for v in value[1:])):
            raise ValueError("Unqualified platform response")
        return "SUCCESS", (" ".join(value) + "\n").encode("ascii")
    if kind == "os-release":
        fields = {}
        for line in data.decode("utf-8", "strict").splitlines():
            key, sep, value = line.partition("=")
            if not sep or key not in ("ID", "VERSION_ID"):
                continue
            if key in fields:
                raise ValueError("Duplicate platform field")
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}", value):
                raise ValueError("Unqualified platform field")
            fields[key] = value
        if "ID" not in fields:
            raise ValueError("Missing distribution identity")
        return "SUCCESS", "".join(k+"="+fields[k]+"\n" for k in sorted(fields)).encode("ascii")
    if kind == "memory":
        text = data.decode("ascii", "strict")
        if raw._local_memory(text) is None:
            raise ValueError("Unqualified memory response")
        return "SUCCESS", ("\n".join(" ".join(line.split()) for line in text.splitlines() if line.strip())+"\n").encode("ascii")
    if kind.startswith("pressure-"):
        from .pressure import pressure_metrics
        text = data.decode("ascii", "strict")
        rows = {}
        for line in text.splitlines():
            parts = line.split()
            if not parts:
                continue
            if parts[0] not in ("some", "full") or parts[0] in rows:
                raise ValueError("Unqualified pressure category")
            fields = {}
            for token in parts[1:]:
                key, sep, val = token.partition("=")
                if not sep or key in fields or key not in ("avg10", "avg60", "avg300", "total") or not re.fullmatch(r"[0-9]{1,20}(?:\.[0-9]{1,6})?", val):
                    raise ValueError("Unqualified pressure field")
                fields[key] = val
            if "avg10" not in fields:
                raise ValueError("Missing pressure average")
            rows[parts[0]] = fields["avg10"]
        projected = "".join(k+" avg10="+v+"\n" for k,v in sorted(rows.items()))
        metrics = pressure_metrics({kind: {"status": "ok", "_stdout": projected}})
        if next((m["status"] for m in metrics if "pressure-"+m["resource"] == kind), None) != "observed":
            raise ValueError("Unqualified pressure observation")
        return "SUCCESS", projected.encode("ascii")
    if kind == "init-kind":
        return "SUCCESS", _p2_init_kind(data).encode("ascii")
    if kind in P2_HOST_TYPED:
        return "SUCCESS", encoded(_p2_host_typed(kind, data))
    if kind in P2_FREEBSD_TYPED:
        return "SUCCESS", encoded(_p2_freebsd_metadata(kind, data))
    if kind == "packages-freebsd":
        from .admin_readonly_projection import project_freebsd_packages
        result = project_freebsd_packages(data.decode("ascii", "strict"))
        if result["status"] != "observed":
            raise ValueError("Unqualified FreeBSD package inventory")
        return "SUCCESS", "".join(row["name"]+"\t"+row["version"]+"\n" for row in result["packages"]).encode("ascii")
    if kind == "mountinfo-guard":
        # Only selectors used by the existing mounted-directory helper.
        # Mount options and arbitrary remote source identifiers are discarded.
        lines = data.decode("ascii", "strict").splitlines()
        if not 0 < len(lines) <= 1024:
            raise ValueError("Mount guard row cap")
        rows, seen = [], set()
        def path(value):
            return (len(value) <= 512 and re.fullmatch(r"/(?:[A-Za-z0-9_.@+-]+/)*[A-Za-z0-9_.@+-]*", value)
                    and all(part not in (".", "..") for part in value.split("/")))
        for line in lines:
            left, sep, right = line.partition(" - ")
            a, b = left.split(), right.split()
            if (not sep or len(a) < 6 or len(b) != 3 or not all(re.fullmatch(r"[1-9][0-9]{0,9}", k) for k in a[:2])
                    or a[0] in seen or not re.fullmatch(r"[0-9]{1,10}:[0-9]{1,10}", a[2])
                    or not all(path(v) for v in a[3:5]) or not re.fullmatch(r"[A-Za-z0-9_.+-]{1,32}", b[0])):
                raise ValueError("Unqualified mount guard")
            seen.add(a[0])
            fs, source = b[:2]
            local = (fs in ("ext4","xfs","btrfs") and source.startswith("/dev/") and path(source)
                     or fs == "zfs" and re.fullmatch(r"[A-Za-z0-9_.+@:-]+(?:/[A-Za-z0-9_.+@:-]+)*", source) and len(source) <= 512
                     or (fs, source) in (("tmpfs","tmpfs"),("tmpfs","none"),("devtmpfs","udev"),("devtmpfs","devtmpfs"),("overlay","overlay")))
            rows.append(" ".join((*a[:5], "guard-only", "-", fs, source if local else "unqualified", "guard-only")))
        if not any(row.split()[4] == "/" for row in rows):
            raise ValueError("Missing root mount")
        return "SUCCESS", ("\n".join(rows)+"\n").encode("ascii")
    if kind == "usb-tree-summary":
        result = raw._usb_tree_observation(data.decode("ascii", "strict"))
        if result is None:
            raise ValueError("Unqualified USB tree")
        return "SUCCESS", encoded(result)
    if kind == "zpool-capacity":
        lines = data.decode("ascii", "strict").splitlines()
        if len(lines) > 128 or len(data) > 65536:
            raise ValueError("Pool inventory cap")
        rows, seen = [], set()
        for line in lines:
            cols = line.split()
            if (len(cols) != 5 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", cols[0]) or cols[0] in seen or
                    not all(re.fullmatch(r"(?:[0-9]+(?:\.[0-9]+)?[KMGTPEZY]?[B]?|-)", v) for v in cols[1:4]) or
                    cols[4] not in ("ONLINE","DEGRADED","FAULTED","OFFLINE","UNAVAIL","SUSPENDED","REMOVED")):
                raise ValueError("Unqualified pool inventory")
            seen.add(cols[0])
            rows.append("\t".join(cols))
        return "SUCCESS", ("\n".join(rows)+("\n" if rows else "")).encode("ascii")
    if kind == "usb-boot-digest":
        boot = data.decode("ascii", "strict").strip()
        if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) or boot == "00000000-0000-0000-0000-000000000000":
            raise ValueError("Unqualified boot identity")
        return "SUCCESS", hashlib.sha256(boot.encode("ascii")).hexdigest().encode("ascii")
    if kind == P2_LVM_OPERATION:
        return "SUCCESS", encoded(_p2_lvm_result(parsed()))
    if kind == "usb-instances":
        return "SUCCESS", encoded(_p2_usb_instances(parsed()))
    if kind in P2_STORAGE:
        rows = _p2_storage_rows(kind, data.decode("ascii", "strict"))
        if kind == "dm-status":
            return "SUCCESS", encoded(_p2_thin_rows(rows))
        if kind == "zfs-datasets":
            lines = ["\t".join(row[k] for k in ("dataset", "used", "available", "mountpoint")) for row in rows]
        elif kind == "dm-info":
            lines = [f"{r['name']}|{r['major']}|{r['minor']}||{r['attributes']}" for r in rows]
        else:
            lines = [f"{r['name']}: {len(r['reported_dependencies'])} dependencies : " +
                     " ".join(f"({a}, {b})" for a, b in r['reported_dependencies']) for r in rows]
        return "SUCCESS", ("\n".join(lines)+("\n" if lines else "")).encode("ascii")
    if kind.startswith("packages-"):
        manager = kind.removeprefix("packages-")
        text = data.decode("ascii", "strict")
        from .guest_readonly_collector import NAME, VERSION, MAX_PACKAGES
        lines = text.splitlines()
        if len(lines) > MAX_PACKAGES:
            raise ValueError("Package projection cap")
        # Preserve complete, strictly typed rows; never drop malformed rows
        # and thereby promote an incomplete package inventory to observed.
        for line in lines:
            cells = line.split("\t")
            if manager == "deb":
                if (len(cells) != 5 or not NAME.fullmatch(cells[0]) or not VERSION.fullmatch(cells[1])
                        or not NAME.fullmatch(cells[2]) or not re.fullmatch(r"[uihrp][ncHUFWti][ R]", cells[3])
                        or not re.fullmatch(r"[A-Za-z0-9 .,+~:!()|<>=\[\]/-]{0,8192}", cells[4])
                        or "/" in cells[4]):
                    raise ValueError("Unqualified Debian package row")
            elif manager == "rpm":
                if len(cells) != 3 or not NAME.fullmatch(cells[0]) or not VERSION.fullmatch(cells[1]) or not NAME.fullmatch(cells[2]):
                    raise ValueError("Unqualified RPM package row")
            elif manager != "apk" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+_.-]*-[0-9][A-Za-z0-9_.+~:-]*-r[0-9]+", line):
                raise ValueError("Unqualified APK package row")
        qualified = raw._qualify_local_packages(raw._project_local_packages(manager, text, "observed"))
        if qualified["status"] != "observed":
            raise ValueError("Incomplete package projection")
        return "SUCCESS", ("\n".join(lines)+("\n" if lines else "")).encode("ascii")
    if kind in ("service-files", "service-units", "timer-files", "timer-units"):
        from .guest_readonly_collector import NAME
        from .mvp02_projection import unit_name
        family, mode = kind.split("-")
        rows = []
        lines = data.decode("utf-8", "strict").splitlines()
        if len(lines) > 5000:
            raise ValueError("Systemd projection cap")
        for line in lines:
            parts = line.lstrip("● ").split(maxsplit=4)
            n = 2 if mode == "files" else 4
            try:
                if len(parts) < n or any(not NAME.fullmatch(p) for p in parts[1:n]):
                    raise ValueError("Unqualified systemd fields")
                unit_name(parts[0], kind=family)
            except ValueError:
                # Canonical rejection marker contains no original bytes. The
                # typed parser counts it as malformed, preserving PARTIAL on
                # replay while retaining independently valid sibling rows.
                rows.append("!mvp02-rejected-unit-row!")
                continue
            # Duplicate typed rows remain visible to the existing duplicate
            # rejection logic; never select an arbitrary first occurrence.
            rows.append(" ".join(parts[:n]))
        return "SUCCESS", ("\n".join(rows)+("\n" if rows else "")).encode("ascii")
    if kind.startswith("network-"):
        from .privacy_projection import project_network_metadata
        result = project_network_metadata(data.decode("utf-8","strict"), kind.removeprefix("network-"))
        if result is None:
            raise ValueError("Unqualified network structure")
        return "SUCCESS", encoded(json.loads(result))
    if kind.startswith("count-linux-"):
        result = raw._local_linux_metadata(kind.removeprefix("count-"), data.decode("utf-8","strict"))
        if result["status"] != "observed":
            raise ValueError("Unqualified Linux metadata")
        return "SUCCESS", encoded(result)
    value = parsed()
    if kind == "backup-storage-config":
        # Reuse the existing minimal storage projection, retaining only typed
        # private selector fields needed by the guarded local backup helper.
        _, base = _project_stdout("storage-config", data, node=node)
        rows = json.loads(base)
        if len(rows) != len(value):
            raise ValueError("Storage selection mismatch")
        for item, original in zip(rows, value):
            if item["storage"] != original.get("storage"):
                raise ValueError("Storage selection identity mismatch")
            if item.get("type") in ("lvm", "lvmthin", "zfspool"):
                for field in (("pool",) if item["type"] == "zfspool" else ("vgname", "thinpool")):
                    label = original.get(field)
                    if (type(label) is str and len(label) <= 240 and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,126}", part) for part in label.split("/")) and
                            (field == "pool" or "/" not in label)):
                        item[field] = label
            if item.get("type") in ("lvm","lvmthin","zfspool"):
                for field in ("disable","shared"):
                    if field in original:
                        v=original[field]
                        item[field]=v if type(v) in (bool,int,str) and v in (0,1,"0","1",False,True) else "unqualified"
                if "nodes" in original:
                    v=original["nodes"]
                    item["nodes"]=v if type(v) is str and len(v)<=4096 and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}",n) for n in v.split(",")) else ""
            if item.get("type") != "dir":
                continue
            path = original.get("path")
            if (type(path) is str and len(path) <= 512 and len(path.split("/")) <= 32
                    and re.fullmatch(r"/(?:[A-Za-z0-9_.@-]+/)*[A-Za-z0-9_.@-]+", path)
                    and all(p not in (".","..") for p in path.split("/"))):
                item["path"] = path
            for field in ("disable","shared"):
                if field in original:
                    v = original[field]
                    item[field] = v if type(v) in (bool,int,str) and v in (0,1,"0","1",False,True) else "unqualified"
            if "nodes" in original:
                v = original["nodes"]
                item["nodes"] = v if type(v) is str and len(v) <= 4096 and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", n) for n in v.split(",")) else ""
            if "is_mountpoint" in original:
                v = original["is_mountpoint"]
                item["is_mountpoint"] = v if type(v) in (bool,int,str) and (v in (0,1,"0","1","yes","no",False,True) or v == item.get("path")) else "unqualified"
            if "content-dirs" in original:
                item["content-dirs"] = True  # presence only, never arbitrary override
        return "SUCCESS", encoded(rows)
    if kind == "p2-mount-capacity":
        return "SUCCESS", encoded(_p2_mount_result(value))
    if kind == "backup-artifact":
        if raw._storage_artifact_observation(value) is None:
            raise ValueError("Unqualified backup metadata")
        return "SUCCESS", encoded(value)
    if kind == "cpu-topology":
        fields = {"CPU(s):", "On-line CPU(s) list:", "Thread(s) per core:", "Core(s) per socket:", "Socket(s):", "NUMA node(s):", "Architecture:"}
        if type(value) is not dict or type(value.get("lscpu")) is not list or len(value["lscpu"]) > 256:
            raise ValueError("Unqualified CPU inventory")
        rows, seen = [], set()
        for row in value["lscpu"]:
            if type(row) is not dict or type(row.get("field")) is not str:
                raise ValueError("Unqualified CPU row")
            key = row["field"]
            if key not in fields:
                continue
            data_value = row.get("data")
            pattern = r"[A-Za-z0-9_+-]{1,32}" if key == "Architecture:" else r"[0-9,-]{1,256}" if key == "On-line CPU(s) list:" else r"[0-9]{1,7}"
            if key in seen or type(data_value) is not str or not re.fullmatch(pattern, data_value):
                raise ValueError("Unqualified CPU field")
            if key not in ("Architecture:", "On-line CPU(s) list:", "NUMA node(s):") and int(data_value) < 1:
                raise ValueError("Nonpositive CPU topology count")
            seen.add(key)
            rows.append({"field": key, "data": data_value})
        if "CPU(s):" not in seen or "Architecture:" not in seen:
            raise ValueError("Missing CPU identity")
        return "SUCCESS", encoded({"lscpu": rows})
    if kind.startswith("count-qga-"):
        from .admin_readonly_projection import project_admin_qga_metadata
        result = project_admin_qga_metadata(kind.removeprefix("count-qga-"), value)
        if result["status"] != "observed":
            raise ValueError("Unqualified QGA metadata")
        return "SUCCESS", encoded(result)
    if kind == "linux-interfaces":
        from .admin_readonly_projection import project_admin_linux_metadata
        if project_admin_linux_metadata("linux-interfaces", data.decode("utf-8","strict"))["status"] != "observed":
            raise ValueError("Unqualified interface metadata")
        return "SUCCESS", encoded([{"ifindex":row["ifindex"]} for row in value])
    if kind == "usb-health":
        return "SUCCESS", encoded(_p2_usb_health_result(value))
    if kind == "usb-block-topology":
        state, topology = _project_stdout("block-topology", data, node=node, _host_disk_models=True)
        return state, encoded({**json.loads(topology), "usb_reported_identity": _p2_usb_reported_identity(value)})
    if kind == "block-topology":
        if not raw._validated_block_tree(value):
            raise ValueError("Unqualified block topology")
        def item(row, *, top_level=False):
            out = {k:row[k] for k in ("name","type")}
            # Same top-level disk cohort as disk_metrics; model label only,
            # not serial, WWN, paths, identity or nested-device metadata.
            if (_host_disk_models and top_level and row["type"] == "disk" and
                    re.fullmatch(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", row["name"])):
                model = row.get("model")
                if type(model) is str and len(model) <= 120:
                    model = model.strip(" ")
                    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+ -]{0,119}", model) and model.lower() not in ("unknown", "none", "null", "not specified", "0"):
                        out["model"] = model
            for k in ("kname","pkname","fstype"):
                v = row.get(k)
                if type(v) is str and re.fullmatch(r"[A-Za-z0-9_.+-]{1,100}",v):
                    out[k] = v
            if type(row.get("tran")) is str and row["tran"] in ("usb","sata","sas","ata","scsi","nvme","virtio"):
                out["tran"] = row["tran"]
            size = row.get("size")
            if type(size) is str and re.fullmatch(r"[0-9]{1,20}",size):
                size = int(size)
            if type(size) is int and 0 <= size < 2**64:
                out["size"] = size
            for k in ("ro","rm"):
                if type(row.get(k)) in (bool,int) and row[k] in (0,1):
                    out[k] = row[k]
            if "children" in row:
                out["children"] = [item(child) for child in row["children"]]
            return out
        result = {"blockdevices":[item(row, top_level=True) for row in value["blockdevices"]]}
        deep.block_inventory(result)
        return "SUCCESS", encoded(result)
    if kind == "node-status":
        if type(value) is not dict:
            raise ValueError("Unqualified node status")
        out = {}
        cpu = value.get("cpuinfo")
        if type(cpu) is dict and type(cpu.get("cpus")) is int and 0 < cpu["cpus"] < 1000000:
            out["cpuinfo"] = {"cpus": cpu["cpus"]}
        if type(value.get("uptime")) is int and 0 <= value["uptime"] < 2**63:
            out["uptime"] = value["uptime"]
        for key in ("memory", "swap", "rootfs"):
            obj = value.get(key)
            if type(obj) is dict and type(obj.get("total")) is int and type(obj.get("used")) is int and 0 <= obj["used"] <= obj["total"] < 2**63:
                out[key] = {k: obj[k] for k in ("total", "used")}
        if not out:
            raise ValueError("No qualified node status")
        return "SUCCESS", encoded(out)
    if kind in ("storage-config", "backup-jobs"):
        from .storage_plugin_assurance import TYPES, STORAGE
        key = "storage" if kind == "storage-config" else "id"
        rows = raw._control_rows(value, key, 1024 if key == "storage" else 500)
        if rows is None:
            raise ValueError("Unqualified control rows")
        out = []
        for row in rows:
            item = {key: row[key]}
            for field in (("disable", "shared") if key == "storage" else ("enabled", "all")):
                v = row.get(field)
                if type(v) in (bool,int,str) and v in (0,1,"0","1"):
                    item[field] = v
            if key == "storage":
                if type(row.get("type")) is str and row["type"] in TYPES:
                    item["type"] = row["type"]
                content = row.get("content")
                if type(content) is str and all(v.strip() in {"images","rootdir","vztmpl","iso","backup","snippets","import","none"} for v in content.split(",")):
                    item["content"] = content
            else:
                if type(row.get("storage")) is str and STORAGE.fullmatch(row["storage"]):
                    item["storage"] = row["storage"]
                if type(row.get("schedule")) is str and re.fullmatch(r"[A-Za-z0-9 :.,*/+~-]{1,128}", row["schedule"]):
                    item["schedule"] = row["schedule"]
            out.append(item)
        return "SUCCESS", encoded(out)
    if kind == "cluster-status":
        if type(value) is not list or any(type(row) is not dict for row in value):
            raise ValueError("Unqualified cluster response")
        rows = [row for row in value if row.get("type") == "cluster"]
        if len(rows) > 1:
            raise ValueError("Duplicate cluster record")
        out = []
        for row in rows:
            q = row.get("quorate")
            if type(q) not in (bool,int,str) or q not in (0,1,"0","1"):
                raise ValueError("Unqualified quorum")
            item = {"type": "cluster", "quorate": q}
            if type(row.get("nodes")) is int and 0 < row["nodes"] < 1000:
                item["nodes"] = row["nodes"]
            out.append(item)
        return "SUCCESS", encoded(out)
    if kind in ("direct-osinfo", "direct-vcpus"):
        from .admin_readonly_runtime import QGA_OS_IDENTITIES
        from .admin_readonly_projection import project_admin_qga_metadata
        if type(value) is dict and set(value) in ({"data"}, {"result"}):
            value = next(iter(value.values()))
        if kind == "direct-osinfo":
            # GuestOSInfo.id is optional. Preserve only nonblank field presence
            # for the existing parser's partial/unavailable distinction, not
            # actual optional text or a guessed OS identity. Replay is idempotent.
            if type(value) is dict and "id" not in value:
                optional = {"kernel-release", "kernel-version", "machine", "name", "pretty-name",
                            "version", "version-id", "variant", "variant-id"}
                if set(value) <= optional and all(type(v) is str for v in value.values()):
                    return "SUCCESS", encoded({k: "[redacted]" for k, v in value.items() if v.strip()})
            if type(value) is not dict or type(value.get("id")) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value["id"]):
                raise ValueError("Unqualified QGA OS identity")
            return "SUCCESS", encoded({"id": value["id"] if value["id"] in QGA_OS_IDENTITIES | {"mswindows","windows"} else "other"})
        if project_admin_qga_metadata("get-vcpus", value)["status"] != "observed":
            raise ValueError("Unqualified QGA vCPU metadata")
        return "SUCCESS", encoded([{"logical-id": row["logical-id"], "online": row["online"]} for row in value])
    if kind == "nodes":
        deep._c06_inventory(value, [], node)
        return "SUCCESS", encoded([{"node": node, "status": "online"}])
    if kind == "resources":
        rows = deep._c06_inventory([{"node": node, "status": "online"}], value, node)
        return "SUCCESS", encoded([{"node": node, "type": r["type"], "vmid": r["vmid"],
                                    "status": r["status"], "lock": r["lock"]} for r in rows])
    if type(value) is not dict:
        raise ValueError("Unqualified target response")
    if kind == "guard-config":
        digest = value.get("digest")
        if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{40}", digest):
            raise ValueError("Unqualified guard digest")
        result = {"digest": digest, "lock": "locked" if value.get("lock") not in (None, "") else None}
        if "vmid" in value:
            if type(value["vmid"]) is not int or value["vmid"] <= 0:
                raise ValueError("Unqualified guard VMID")
            result["vmid"] = value["vmid"]
        # Retain only canonical volume selectors; never disk options, paths,
        # credentials, passthrough arguments or arbitrary guest config text.
        from .storage_detail_preview import volume_target
        for key, v in value.items():
            if not re.fullmatch(r"(?:ide|sata|scsi|virtio|unused|mp)[0-9]{1,3}|rootfs|efidisk0|tpmstate0",key) or type(v) is not str or len(v)>4096:
                continue
            cells=v.split(",")
            selector=cells[0].removeprefix("file=").removeprefix("volume=")
            parsed=volume_target(selector)
            if parsed is not None and re.fullmatch(r"(?:vm|base|subvol)-[1-9][0-9]{2,8}-(?:disk-[0-9]{1,9}|cloudinit)",parsed[1]) and not any(c.startswith(("file=","volume=")) for c in cells[1:]):
                result[key]=selector
        for key, v in value.items():
            if not re.fullmatch(r"net[0-9]{1,3}", key) or type(v) is not str or len(v) > 4096:
                continue
            pairs = [cell.split("=", 1) for cell in v.split(",") if "=" in cell]
            selected = {}
            for field in ("bridge", "tag", "firewall"):
                values = [part for k, part in pairs if k == field]
                if len(values) == 1 and (field == "bridge" and _p3_ifname(values[0]) or
                        field == "tag" and re.fullmatch(r"[0-9]{1,4}", values[0]) and 1 <= int(values[0]) <= 4094 or
                        field == "firewall" and values[0] in ("0", "1")):
                    selected[field] = values[0]
            if "bridge" in selected:
                result[key] = ",".join(k+"="+v for k,v in sorted(selected.items()))
        return "SUCCESS", encoded(result)
    if kind == "guard-status":
        fields = {}
        for key in ("pid", "uptime", "vmid"):
            if key in value:
                v = value[key]
                if type(v) is not int or v < (0 if key == "uptime" else 1):
                    raise ValueError("Unqualified guard numeric field")
                fields[key] = v
        for key in ("status", "qmpstatus"):
            if key in value:
                v = value[key]
                fields[key] = v if v in ("running", "stopped", "paused", "suspended") or (key == "qmpstatus" and v is None) else "unknown"
        fields["lock"] = "locked" if value.get("lock") not in (None, "") else None
        return "SUCCESS", encoded(fields)
    if kind == "qga-capabilities":
        caps = project_qga_capabilities(value)
        # Empty/invalid capability observations cannot qualify a route.
        if not caps:
            raise ValueError("No qualified QGA capability")
        return "SUCCESS", encoded({"supported_commands": [{"name": name, "enabled": True} for name in sorted(caps)]})
    raise ValueError("Unregistered production projection")


def production_failure(capture, *, family, remote=False):
    """Translate bounded worker evidence without turning uncertainty into success."""
    if family not in ("host", "guest", "discovery") or type(remote) is not bool or (remote and family != "guest"):
        raise ValueError("Invalid production failure context")
    state, reason, rc = capture["state"], capture["reason"], capture["returncode"]
    released = capture["released"] is True
    contained = capture["host_containment_verified"] is True
    shared = reason in ("BATCH_CPU_HARD", "CGROUP_LIMIT_DRIFT", "SUPERVISOR_ERROR", "DESCENDANTS_UNCONFIRMED", "STORAGE_LIMIT")
    mapping = {"TIMEOUT": "TIMEOUT", "NO_PROGRESS": "TIMEOUT", "OUTPUT_LIMIT": "OUTPUT_TRUNCATED",
               "STORAGE_LIMIT": "STORAGE_LIMIT", "BATCH_CPU_HARD": "RESOURCE_LIMIT",
               "CGROUP_LIMIT_DRIFT": "RESOURCE_LIMIT", "DESCENDANTS_UNCONFIRMED": "PROCESS_GROUP_UNCERTAIN",
               "SUPERVISOR_ERROR": "LAUNCH_UNCERTAIN", "TIMEOUT_BEFORE_RELEASE": "DEADLINE_NOT_STARTED",
               "PROJECTION_REJECTED": "COMMAND_FAILED", "TOOL_MISSING": "TOOL_MISSING",
               "ACCESS_UNAVAILABLE": "ACCESS_UNAVAILABLE", "PROJECTION_UNREVIEWED": "ACCESS_UNAVAILABLE"}
    if reason == "COMMAND_COMPLETE":
        outcome = ("SUCCESS" if state == "OBSERVED" and rc == 0 and released and contained else
                   "SIGNALLED" if type(rc) is int and rc < 0 else
                   "COMMAND_FAILED" if state == "COMMAND_FAILED" and type(rc) is int and rc > 0 and contained else
                   "PROCESS_GROUP_UNCERTAIN")
    else:
        outcome = mapping.get(reason, "LAUNCH_UNCERTAIN")
        if reason not in mapping:
            shared = True
    uncertain = (outcome in raw.UNCERTAIN or (released and not contained) or
                 (remote and released and (outcome != "SUCCESS" or capture.get("remote_completion_verified") is not True)))
    if outcome == "SUCCESS" and uncertain:
        outcome = "PROCESS_GROUP_UNCERTAIN"
    scope = ("session" if shared or (released and not contained) or family == "discovery" and outcome != "SUCCESS"
             else "target" if family == "guest" and uncertain else "unit")
    return {"state": outcome, "reason": reason, "execution_uncertain": uncertain,
            "stop_scope": scope, "retry": False}



def _native_netns_stamp():
    current, initial = os.stat("/proc/self/ns/net"), os.stat("/proc/1/ns/net")
    if (current.st_dev, current.st_ino) != (initial.st_dev, initial.st_ino):
        raise PermissionError("Native host network namespace required")
    return (_boot_id(), current.st_dev, current.st_ino)


def _native_nic_binding(name, index):
    if not _p3_ifname(name) or not _p2_uint(index, 2**31-1) or not index or name == "lo":
        raise PermissionError("Unqualified NIC selector")
    link = (Path("/sys/class/net") / name).resolve(strict=True)
    device = (link / "device").resolve(strict=True)
    driver = (device / "driver").resolve(strict=True)
    if (not link.is_relative_to("/sys/devices") or link.is_relative_to("/sys/devices/virtual")
            or link.name != name or not device.is_relative_to("/sys/devices")
            or not driver.is_relative_to("/sys/bus") or not _p3_token(driver.name)
            or _p2_usb_field(link / "ifindex") != str(index)
            or _p2_usb_field(link / "iflink") != str(index)
            or _p2_usb_field(device / "power/runtime_status") != "active"):
        raise PermissionError("NIC identity or power unqualified")
    return (_native_netns_stamp(), tuple((str(p), p.stat().st_dev, p.stat().st_ino)
                                         for p in (link, device, driver)))


def _native_firewall_binding(operation, *, end):
    if operation not in P3_RULE_UNITS:
        raise PermissionError("Unqualified firewall selector")
    # A present module alone is not a no-autoload guarantee. Never modify
    # modules_disabled; only admit a host already enforcing this boundary.
    if _p2_usb_field(Path("/proc/sys/kernel/modules_disabled")) != "1":
        raise PermissionError("Firewall module activation not excluded")
    units = {}
    for source in P3_FIREWALL_UNITS:
        command = raw._trusted_vector(P3_HOST_VECTORS[source])
        units[source] = _p3_host_metadata(source, _guarded_stdout(command, end=end, cap=4096))
    selected = P3_RULE_UNITS[operation]
    if (units[selected]["LoadState"] != "loaded" or units[selected]["ActiveState"] != "active"
            or any(v["ActiveState"] not in ("inactive", "failed") for k,v in units.items() if k != selected)):
        raise PermissionError("Firewall backend ambiguous or inactive")
    modules = {"p3-nft-rules": ("nf_tables",), "p3-iptables-rules": ("x_tables", "ip_tables"),
               "p3-ip6tables-rules": ("x_tables", "ip6_tables")}[operation]
    stamps = []
    for name in modules:
        path = Path("/sys/module") / name
        if _p2_usb_field(path / "initstate") != "live":
            raise PermissionError("Firewall module not live")
        st = path.stat()
        stamps.append((name, st.st_dev, st.st_ino))
    return (_native_netns_stamp(), units, tuple(stamps))


def _native_guarded_network_worker():
    """Exact NIC/firewall query in the admitted leaf; discard on drift."""
    if len(sys.argv) != 2:
        raise ValueError("Guarded network selector required")
    selector = json.loads(sys.argv[1])
    if type(selector) is not list or not selector:
        raise ValueError("Guarded network selector malformed")
    end = time.monotonic()+12
    operation = selector[0]
    if type(operation) is str and operation in P3_NIC_IDS and len(selector) == 3:
        _, name, index = selector
        binding = lambda: _native_nic_binding(name, index)
        argv = ("/usr/sbin/ethtool", "-i", name) if "-driver-" in operation else ("/usr/sbin/ethtool", name)
    elif type(operation) is str and operation in (*P3_RULE_UNITS,*HOST_FIREWALL_ALIASES) and len(selector) == 1:
        binding = lambda: _native_firewall_binding("p3-nft-rules" if operation in HOST_FIREWALL_ALIASES else operation, end=end)
        argv = raw.HOST_PERSONAL_REGISTRY[operation] if operation == "personal-nft-tables" else P3_HOST_VECTORS["p3-nft-rules" if operation == "personal-nft-ruleset" else operation]
    else:
        raise ValueError("Guarded network selector denied")
    before = binding()
    stamp = _executable_stamp(argv[0])
    # xtables legacy save is a multicall executable: preserve its exact
    # fixed invocation name while exec uses the trusted resolved binary.
    # An nft alternative or an unexpected backend is not interchangeable.
    names = {"p3-nft-rules": {"nft"}, "p3-iptables-rules": {"iptables-legacy-save", "xtables-legacy-multi"},
             "p3-ip6tables-rules": {"ip6tables-legacy-save", "xtables-legacy-multi"}}
    if Path(stamp[0]).name not in names.get("p3-nft-rules" if operation in HOST_FIREWALL_ALIASES else operation, {"ethtool"}):
        raise PermissionError("Unexpected installed network executable")
    data = _guarded_stdout(argv, end=end, executable=stamp[0])
    if binding() != before or _executable_stamp(argv[0]) != stamp:
        raise PermissionError("Guarded network identity drift")
    # Only the parent projection can persist the transient output.
    sys.stdout.buffer.write(data)


def _prepare_registered_worker(fd, *, node, window, operation, plan=None, route_index=None, native=False, native_boot=None):
    """Prepare a fixed exec program from the current canonical route only.

    Private adapter; resolving or preparing a command does not authorize
    executing it. No public argv interface or new Native admission.
    """
    from .mvp02_collector import production_dispatch
    dispatch, projection = production_dispatch(fd, node=node, window=window, operation=operation, plan=plan, route_index=route_index, w2_native=native)
    if dispatch.argv is None or projection is None:
        return dispatch, None, None
    if projection == W2_WORKLOAD:
        from .mvp02_collector import _w2_saved_release_profile
        if not native or dispatch.argv[0] != "@w2-workload-native" or native_boot is None:
            raise PermissionError("G requires admitted Native binding")
        guest, vmid = dispatch.argv[2:]
        target = {"type": guest, "vmid": vmid}
        guard = raw._guest_guard(fd, plan, target, operation, "pre", SEGMENT)
        profile = _w2_saved_release_profile(fd, guest, node=node)
        if guard is None or profile is None:
            raise PermissionError("G saved identity unqualified")
        selector = [list(profile), [guest, int(vmid)], guard[1], native_boot]
        vector = (sys.executable, "-I", "-B", "-c",
                  "import sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parents[1])) + ");"
                  "from pve_deepaudit.mvp02_execution import _native_w2_workload_worker;_native_w2_workload_worker()",
                  json.dumps(selector, separators=(",", ":")))
        return dispatch, projection, (sys.executable, "-I", "-B", "-c", GATE + "os.execv(sys.argv[1], sys.argv[1:])", *vector)
    vector = raw._trusted_vector(dispatch.argv)
    # The trusted resolver may normalize a reviewed alias, but must preserve
    # every fixed argument and must not add a shell or another command.
    if type(vector) is not tuple or not vector or vector[1:] != dispatch.argv[1:]:
        raise raw.LocalAuditError("Fixed worker arguments changed")
    if native and operation in (*P3_NIC_IDS, *P3_RULE_UNITS, *HOST_FIREWALL_ALIASES):
        selector = [operation]
        if operation in P3_NIC_IDS:
            from .mvp02_collector import _p3_nic_targets
            targets = _p3_nic_targets(fd, node)
            index = int(operation[-2:])
            if targets is None or index >= len(targets) or targets[index]["ifname"] != dispatch.argv[-1]:
                raise PermissionError("NIC saved identity unqualified")
            selector.extend((targets[index]["ifname"], targets[index]["ifindex"]))
        vector = (sys.executable, "-I", "-B", "-c",
                  "import sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parents[1])) + ");"
                  "from pve_deepaudit.mvp02_execution import _native_guarded_network_worker;_native_guarded_network_worker()",
                  json.dumps(selector,separators=(",",":")))
    elif operation == P3_NATIVE_PBS and dispatch.argv == P3_PBS_VECTOR:
        vector = (*vector, str(Path(__file__).resolve().parents[1]))
    elif (operation == "p2-usb-ids" and dispatch.argv == P2_HOST_VECTORS[operation]
          or operation == P2_LVM_OPERATION and dispatch.argv[4] == P2_LVM_PROGRAM
          or operation in raw.PERSONAL_USB_IDS and dispatch.argv[4] == USB_HEALTH_PROGRAM):
        # Isolated Python does not import the package via PYTHONPATH. Bind
        # the worker to the exact independently verified Control source tree.
        vector = (*vector[:4], "import sys;sys.path.insert(0," + repr(str(Path(__file__).resolve().parents[1])) + ");" + vector[4], *vector[5:])
    return dispatch, projection, (sys.executable, "-I", "-B", "-c",
                                   GATE + "os.execv(sys.argv[1], sys.argv[1:])", *vector)


def _capture_registered_candidate(fd, *, node, window, operation, plan, boundary, budget,
                                  duration_ns, cap, check, stored=0, reserve=0, admission=None, route_index=None, expected_dispatch=None):
    """Internal projected PVE/Guest transport candidate, not a live entrypoint.

    The fixed dispatch is rebuilt from current saved evidence before launch.
    A live route requires the active consumed Native Context, not an input
    manifest or caller-supplied argv. No public execution path is added here.
    """
    if admission is not None:
        from .mvp02_admission import require_active
        require_active(admission, budget.deadline, collection=True)
    elif Path("/etc/pve").exists():
        raise raw.LocalAuditError("C06 signed Native admission required")
    if (type(boundary) is not Leaf or not boundary.enforced or
            not 0 < duration_ns <= budget.policy.command_ns or not 0 < cap <= budget.policy.output_cap):
        raise raw.LocalAuditError("C06 projected candidate boundary required")
    check()
    boundary.check_limits(force=True)
    from .mvp02_collector import production_dispatch
    dispatch, projection = production_dispatch(fd, node=node, window=window,
                                               operation=operation, plan=plan, route_index=route_index, w2_native=admission is not None)
    if expected_dispatch is not None and dispatch != expected_dispatch:
        raise raw.LocalAuditError("C06 admitted dispatch drift")
    remote = dispatch.argv is not None and dispatch.argv[:3] == ("/usr/sbin/qm", "guest", "exec")
    # No command or segments are created for unavailable, untrusted or
    # unsupported routes. Permission and tool absence are known prelaunch
    # outcomes, unlike a failure after releasing a remote request.
    def unavailable(reason):
        capture = {"state": "PARTIAL", "reason": reason, "returncode": None,
                   "released": False, "host_containment_verified": False, "streams": {}}
        return {"dispatch": dispatch, "projection_kind": projection, "capture": capture,
                "outcome": production_failure(capture, family=dispatch.family, remote=remote)}
    if admission is None and projection in (P3_DOCKER, P3_NATIVE_PBS):
        return unavailable("ACCESS_UNAVAILABLE")  # real service transport requires signed Native admission
    if admission is None and (operation in (*P3_RULE_UNITS,*HOST_FIREWALL_ALIASES) or operation == P2_LVM_OPERATION):
        return unavailable("ACCESS_UNAVAILABLE")  # installed guard runs only under Native admission
    if admission is None and operation in raw.PERSONAL_USB_IDS:
        return unavailable("ACCESS_UNAVAILABLE")  # actual USB execution requires P4 signed Native admission
    if dispatch.argv is None or projection is None:
        return unavailable(dispatch.unavailable_reason or "ACCESS_UNAVAILABLE")
    try:
        checked, kind, command = _prepare_registered_worker(fd, node=node, window=window,
                                                            operation=operation, plan=plan, route_index=route_index, native=admission is not None,
                                                            native_boot=admission["boot"] if admission is not None else None)
    except FileNotFoundError:
        return unavailable("TOOL_MISSING")
    except PermissionError:
        return unavailable("ACCESS_UNAVAILABLE")
    if checked != dispatch or kind != projection or command is None:
        raise raw.LocalAuditError("C06 fixed route changed before launch")
    # A 30s operation may already have consumed part of its admission
    # interval; the gated worker independently reserves TERM/KILL.
    if duration_ns <= budget.policy.term_ns + budget.policy.kill_ns:
        return unavailable("TIMEOUT_BEFORE_RELEASE")
    from .mvp02_collector import _w2_capture_guest, _w2_saved_release_profile, _w2_status_pid
    typed_guest = _w2_capture_guest(fd, dispatch.argv, kind, node=node, fixture=False, native=True) if admission is not None else None
    typed_pid = _w2_status_pid(fd, plan, dispatch.argv, operation, route_index) if typed_guest and kind == "guard-status" else None
    if kind == "guard-status" and typed_pid is None:
        typed_guest = None
    typed_release = _w2_saved_release_profile(fd, typed_guest, node=node) if typed_guest else None
    capture = _capture_worker(fd, operation, command, mode="fixed-registered", expected=None,
                              boundary=boundary, budget=budget, duration_ns=duration_ns, cap=cap,
                              check=check, stored=stored, reserve=reserve, projection=kind, node=node, typed_guest=typed_guest,
                              typed_vmid=int(dispatch.argv[2].split("/")[4]) if typed_guest else None, typed_release=typed_release, typed_pid=typed_pid)
    return {"dispatch": dispatch, "projection_kind": kind, "capture": capture,
            "outcome": production_failure(capture, family=dispatch.family, remote=remote)}


def capture_fixed_host_fixture(fd, prefix, source, *, window, boundary, budget, duration_ns, cap, check, stored=0, reserve=0):
    """Exercise the real gated exec path on a disposable non-PVE Linux host.

    Only the exact passive platform query is admitted here. This is not a
    production permission, nor a caller-argv interface. The same capture loop
    can later serve reviewed routes under a separately bound Native admission.
    """
    if Path("/etc/pve").exists() or source != "host-platform":
        raise raw.LocalAuditError("Fixed host fixture dispatch denied")
    if not 0 < cap <= budget.policy.output_cap or not 0 < duration_ns <= budget.policy.command_ns:
        raise ValueError("Invalid fixed dispatch budget")
    dispatch, projection, command = _prepare_registered_worker(fd, node=window["node"],
                            window=window, operation=source)
    if command is None or dispatch.family != "host" or projection != "kernel":
        raise raw.LocalAuditError("Fixed platform preparation denied")
    return _capture_worker(fd, prefix, command, mode="fixed-host-fixture", expected=None,
                           boundary=boundary, budget=budget, duration_ns=duration_ns, cap=cap,
                           check=check, stored=stored, reserve=reserve,
                           projection=projection, node=window["node"])


def _capture_worker(fd, prefix, command, *, mode, expected, boundary, budget, duration_ns, cap, check, stored, reserve,
                    projection=None, node=None, typed_guest=None, typed_vmid=None, typed_release=None, typed_pid=None):
    """One shared, gated, bounded capture loop; no public arbitrary-command entry."""
    policy = budget.policy
    begin = _boottime_ns()
    budget.deadline.elapsed_ns()
    # The fixed batch endpoint cannot drift as successive clock reads occur.
    hard_end = min(budget.deadline.absolute_ns(collection=True),
                   budget.deadline.absolute_ns(collection=True) - COLLECTION_SECONDS * NS + budget.started + policy.batch_ns)
    end = min(begin + duration_ns, hard_end - policy.term_ns - policy.kill_ns)
    if end <= begin:
        raise raw.LocalAuditError("No cleanup reservation")
    sinks = {s: raw._SegmentSink(fd, prefix + "." + s, SEGMENT) for s in ("stdout", "stderr")}
    counts = {s: 0 for s in sinks}
    hashes = {s: hashlib.sha256() for s in sinks}
    # Only selected projected routes use this bounded transient buffer.
    # Never write unqualified stdout or arbitrary stderr to a segment.
    transient = bytearray()
    input_bytes = 0
    input_stderr = 0
    source_hash = hashlib.sha256()
    projected_state = "NOT_ATTEMPTED"
    discarded = 0
    proc = None
    rc = None
    released = False
    reason = "COMMAND_COMPLETE"
    contained = False
    interrupted = False
    def append(sink, data):
        try:
            sink.append(data)
        except OSError as exc:
            # A failed short write/fsync (including EIO) cannot describe
            # a complete segment, even if the process has already exited.
            raise StorageInterrupted("C06 raw segment write interrupted") from exc
    try:
        check()
        boundary.check_limits(force=True)
        proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, close_fds=True, shell=False, cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "SYSTEMD_PAGER": "cat", "SYSTEMD_COLORS": "0"})
        boundary.attach(proc)
        if _boottime_ns() >= end:
            reason = "TIMEOUT_BEFORE_RELEASE"
        else:
            if os.write(proc.stdin.fileno(), b"1") != 1:
                raise raw.LocalAuditError("Worker gate write failed")
            released = True
        proc.stdin.close()
        with selectors.DefaultSelector() as selector:
            for name, pipe in (("stdout", proc.stdout), ("stderr", proc.stderr)):
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, name)
            while reason == "COMMAND_COMPLETE":
                check()
                _notify_progress()
                boundary.check_limits()
                if budget.sample(boundary.usage()) >= policy.hard_usec:
                    reason = "BATCH_CPU_HARD"
                    break
                now = _boottime_ns()
                if now >= end:
                    reason = "TIMEOUT"
                    break
                # Raw output is not semantic progress. Fixed fixtures have
                # no intermediate commit, so only the terminal result counts.
                if now - begin >= policy.stale_ns:
                    reason = "NO_PROGRESS"
                    break
                if not selector.get_map() and _exited(proc):
                    if boundary.populated() or mode == "detached":
                        reason = "DESCENDANTS_UNCONFIRMED"
                    break
                for key, _ in selector.select(.02):
                    try:
                        data = os.read(key.fd, 65536)
                    except BlockingIOError:
                        continue
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    if projection is not None:
                        limit = min(cap, PROJECTION_CAP)
                        allowed = min(len(data), limit - input_bytes)
                        input_bytes += allowed
                        if key.data == "stdout":
                            transient.extend(data[:allowed])
                            if typed_release is None:
                                source_hash.update(data[:allowed])
                        else:
                            input_stderr += allowed
                        if allowed < len(data):
                            discarded += len(data) - allowed
                            reason = "OUTPUT_LIMIT"
                            break
                        continue
                    allowed = min(len(data), cap - sum(counts.values()), _space(fd, policy, stored + sum(counts.values()), reserve=reserve))
                    if allowed:
                        piece = data[:allowed]
                        append(sinks[key.data], piece)
                        hashes[key.data].update(piece)
                        counts[key.data] += allowed
                    if allowed < len(data):
                        discarded += len(data) - allowed
                        reason = "OUTPUT_LIMIT" if sum(counts.values()) >= cap else "STORAGE_LIMIT"
                        break
        if reason == "COMMAND_COMPLETE":
            boundary.check_limits(force=True)
            rc = proc.wait(timeout=.01)
            contained = boundary.enforced and not boundary.populated()
            if projection is not None and rc == 0:
                try:
                    projected_state, qualified = (_w2_registered_projection(projection, bytes(transient), node=node,
                        release=typed_release, vmid=typed_vmid, pid=typed_pid) if typed_release else _project_stdout(projection, bytes(transient), node=node))
                except (ValueError, UnicodeError, TypeError, RecursionError):
                    projected_state, qualified = "PARSE_FAILED", b""
                if projected_state != "SUCCESS":
                    reason = "PROJECTION_REJECTED"
                elif len(qualified) > min(cap, _space(fd, policy, stored, reserve=reserve)):
                    projected_state = "STORAGE_LIMIT"
                    reason = "STORAGE_LIMIT"
                else:
                    append(sinks["stdout"], qualified)
                    hashes["stdout"].update(qualified)
                    counts["stdout"] = len(qualified)
        else:
            rc, contained = _terminate(proc, boundary, hard_end, policy, immediate=reason == "BATCH_CPU_HARD")
            boundary.check_limits(force=True)
    except BaseException as exc:
        storage_failed = _storage_interrupted(exc)
        interrupted = storage_failed or not isinstance(exc, Exception)
        reason = ("STORAGE_LIMIT" if storage_failed else
                  "CGROUP_LIMIT_DRIFT" if isinstance(exc, SharedBoundaryError) else "SUPERVISOR_ERROR")
        if proc is not None and proc.returncode is None:
            try:
                rc, contained = _terminate(proc, boundary, hard_end, policy)
            except Exception:
                contained = False
        if storage_failed:
            # A short write or failed fsync can leave an unsealed segment.
            # Preserve it, do not manufacture a complete result descriptor.
            raise StorageInterrupted("C06 storage write interrupted; unverified evidence retained") from exc
        if not isinstance(exc, Exception):
            raise
    finally:
        if proc is not None:
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                pipe.close()
        transient.clear()
        try:
            # finish() describes the last complete part. Never call it
            # after a failed write; close every descriptor, retain bytes.
            if not interrupted:
                for sink in sinks.values():
                    sink.finish()
        except OSError as exc:
            raise StorageInterrupted("C06 raw segment finish interrupted") from exc
        finally:
            for sink in sinks.values():
                sink.close()
    if reason == "COMMAND_COMPLETE":
        matched = (mode in ("ok", "payload") and counts["stdout"] == len(expected)
                   and hashes["stdout"].hexdigest() == hashlib.sha256(expected).hexdigest()
                   and counts["stderr"] == 0) if expected is not None else mode in ("fixed-host-fixture", "fixed-registered")
        state = "OBSERVED" if rc == 0 and matched else "COMMAND_FAILED"
        if boundary.enforced and not contained:
            state = "UNCERTAIN_EXECUTION"
    else:
        state = "UNCERTAIN_EXECUTION" if not contained or reason in ("BATCH_CPU_HARD", "DESCENDANTS_UNCONFIRMED", "SUPERVISOR_ERROR", "CGROUP_LIMIT_DRIFT") else "PARTIAL"
    result = {"state": state, "reason": reason, "returncode": rc, "host_containment_verified": contained,
        "pid": proc.pid if proc is not None else None, "released": released,
        "discarded_bytes_lower_bound": discarded, "unread_output_possible": reason != "COMMAND_COMPLETE",
        "streams": {s: {"bytes": counts[s], "sha256": hashes[s].hexdigest(), "parts": sinks[s].parts} for s in sinks}}
    if projection is not None:
        result["projection"] = {"kind": projection, "state": projected_state,
                                "input_stdout_bytes": input_bytes - input_stderr,
                                "input_stderr_bytes": input_stderr,
                                "input_stdout_sha256": None if typed_release is not None else source_hash.hexdigest(),
                                "projected_stdout_sha256": hashes["stdout"].hexdigest(),
                                "source_bytes_retained": False}
        result["remote_completion_verified"] = (_qga_exec_projection(projection)
                                                  and projected_state == "SUCCESS" and reason == "COMMAND_COMPLETE")
    return result


# Private in-process emitter installed only in the forked collector or
# fixed verifier. No arbitrary worker output can write this channel.
_PROGRESS = None


def _notify_progress(event="H"):
    if _PROGRESS is not None:
        _PROGRESS(event)


class ProgressWatch:
    """Parent-only clock. Heartbeats never renew meaningful progress."""
    def __init__(self, now, policy):
        self.heartbeat = self.progress = now
        self.wait_start = None
        self.wait_used = 0
        self.policy = policy
        self.sequence = 0

    def accept(self, data, now):
        for event in data:
            if event == ord("H"):
                self.heartbeat = now
            elif event == ord("P") and self.wait_start is None:
                self.heartbeat = self.progress = now
                self.sequence += 1
                self.wait_used = 0
            elif event == ord("W") and self.wait_start is None:
                if self.wait_used >= self.policy.pressure_ns + 15 * NS or now-self.progress >= self.policy.stale_ns:
                    raise raw.LocalAuditError("C06 supervisor pressure wait admission denied")
                self.heartbeat = self.wait_start = now
            elif event == ord("E") and self.wait_start is not None:
                # Exclude a bounded, declared pressure wait, not arbitrary
                # silence. Repeated heartbeats cannot extend its own limit.
                self.wait_used += now - self.wait_start
                if self.wait_used > self.policy.pressure_ns + 15 * NS:
                    raise raw.LocalAuditError("C06 supervisor pressure wait limit; unverified evidence retained")
                self.progress = min(now, self.progress + now - self.wait_start)
                self.heartbeat, self.wait_start = now, None
            else:
                raise raw.LocalAuditError("Invalid supervisor progress event")

    def check(self, now):
        if now - self.heartbeat >= self.policy.stale_ns:
            raise raw.LocalAuditError("C06 supervisor stale heartbeat; unverified evidence retained")
        if self.wait_start is not None:
            if self.wait_used + now - self.wait_start >= self.policy.pressure_ns + 15 * NS:
                raise raw.LocalAuditError("C06 supervisor pressure wait limit; unverified evidence retained")
        elif now - self.progress >= self.policy.stale_ns:
            raise raw.LocalAuditError("C06 supervisor no semantic progress; unverified evidence retained")


class _ProgressPipe:
    def __init__(self, fd, policy):
        self.fd = fd
        self.last = -10 * NS
        self.interval = min(10 * NS, max(1, policy.stale_ns // 3))

    def __call__(self, event):
        now = _boottime_ns()
        if event == "H" and now - self.last < self.interval:
            return
        if event not in ("H", "P", "W", "E"):
            raise raw.LocalAuditError("Unregistered progress event")
        try:
            if os.write(self.fd, event.encode("ascii")) != 1:
                raise raw.LocalAuditError("Short supervisor progress write")
        except BlockingIOError:
            # A full pipe already contains unread progress. A lost phase
            # transition fails closed rather than extending any timeout.
            if event in ("W", "E"):
                raise raw.LocalAuditError("Supervisor phase channel full")
            return
        self.last = now


def _supervise_fixture(run, *, boundary, deadline, policy, reserve_ns=0, admission=None):
    """Independent parent for collection, report publication and replay.

    Used by the disposable fixture or active admitted Native runner. Fork
    before spawning a worker, with no concurrent Python threads. The parent remains
    outside the worker leaf, owns the exact child PID and retains cleanup time.
    Failure never authorizes resume or a verified partial report.
    """
    if admission is not None:
        from .mvp02_admission import require_active
        require_active(admission, deadline)
    if (admission is None and Path("/etc/pve").exists()) or threading.active_count() != 1:
        raise raw.LocalAuditError("C06 supervisor admission denied")
    boot = _boot_id()
    deadline.elapsed_ns()
    if type(reserve_ns) is not int or reserve_ns < 0:
        raise ValueError("Invalid supervisor finalization reservation")
    hard_end = deadline.absolute_ns() - reserve_ns
    soft_end = hard_end - policy.term_ns - policy.kill_ns
    if _boottime_ns() >= soft_end or boundary.populated():
        raise raw.LocalAuditError("No supervisor cleanup reservation")
    reader, writer = os.pipe()
    progress_reader, progress_writer = os.pipe()
    os.set_blocking(progress_reader, False)
    os.set_blocking(progress_writer, False)
    try:
        pid = os.fork()
    except BaseException:
        for fd in (reader, writer, progress_reader, progress_writer):
            os.close(fd)
        raise
    if pid == 0:
        code = 1
        try:
            global _PROGRESS
            os.close(reader)
            os.close(progress_reader)
            _PROGRESS = _ProgressPipe(progress_writer, policy)
            _notify_progress()
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            try:
                receipt = raw._metadata_bytes(run())
                complete = True
            except Exception as exc:
                if not _storage_interrupted(exc):
                    raise
                receipt = raw._metadata_bytes({"supervisor_failure": "STORAGE_INTERRUPTED"})
                complete = False
            if len(receipt) > 4096 or os.write(writer, receipt) != len(receipt):
                raise raw.LocalAuditError("Supervisor receipt cap or short write")
            code = 0 if complete else 1
        finally:
            os._exit(code)
    os.close(writer)
    os.close(progress_writer)
    watch = ProgressWatch(_boottime_ns(), policy)
    status = None
    def poll():
        nonlocal status
        if status is None:
            child, value = os.waitpid(pid, os.WNOHANG)
            if child == pid:
                status = value
        return status
    def pause(end):
        time.sleep(max(0, min(.02, (end - _boottime_ns()) / NS)))
    def send(sig):
        if poll() is None:
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
    try:
        next_identity_check = 0
        while _boottime_ns() < soft_end:
            now = _boottime_ns()
            if now >= next_identity_check:
                if _boot_id() != boot:
                    raise raw.LocalAuditError("Supervisor boot identity lost")
                next_identity_check = now + NS
            # Do not refresh a stale clock with buffered pre-suspend events.
            watch.check(now)
            if poll() is not None:
                if _boottime_ns() >= soft_end:
                    raise raw.LocalAuditError("C06 outer deadline; unverified evidence retained")
                if os.WIFEXITED(status) and not boundary.populated():
                    os.set_blocking(reader, False)
                    data = os.read(reader, 4097)
                    if os.WEXITSTATUS(status) == 0:
                        if not 0 < len(data) <= 4096:
                            raise raw.LocalAuditError("Supervisor receipt missing or oversized")
                        if _boottime_ns() >= soft_end:
                            raise raw.LocalAuditError("C06 outer deadline; unverified evidence retained")
                        return json.loads(data)
                    if os.WEXITSTATUS(status) == 1 and data == raw._metadata_bytes({"supervisor_failure": "STORAGE_INTERRUPTED"}):
                        raise StorageInterrupted("C06 storage write interrupted; unverified evidence retained")
                raise raw.LocalAuditError("C06 supervisor child failed; unverified evidence retained")
            try:
                progress = os.read(progress_reader, 65536)
            except BlockingIOError:
                progress = b""
            watch.accept(progress, now)
            watch.check(now)
            pause(soft_end)
        raise raw.LocalAuditError("C06 outer deadline; unverified evidence retained")
    finally:
        try:
            # Never signal a reaped PID. Stop the collector before killing its
            # owned leaf, so it cannot intentionally admit another worker.
            cleanup_end = min(hard_end, _boottime_ns() + policy.term_ns + policy.kill_ns)
            if status is None:
                send(signal.SIGTERM)
                term_end = min(cleanup_end, _boottime_ns() + policy.term_ns)
                while _boottime_ns() < term_end and poll() is None:
                    pause(term_end)
                if poll() is None:
                    send(signal.SIGKILL)
            if boundary.populated():
                boundary.kill()
            kill_end = min(cleanup_end, _boottime_ns() + policy.kill_ns)
            while _boottime_ns() < kill_end:
                reaped = poll() is not None
                if reaped and not boundary.populated():
                    break
                if reaped and boundary.populated():
                    boundary.kill()
                pause(kill_end)
            if poll() is None or boundary.populated():
                raise raw.LocalAuditError("C06 supervisor containment uncertain; owned evidence retained")
        finally:
            os.close(reader)
            os.close(progress_reader)


def _boot_id():
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def _pressure_sample(meminfo, cpu_pressure, memory_pressure, io_pressure, loadavg, before, after, logical_cpus):
    """Normalize fixed procfs summaries to the existing PressureRate units.

    Invalid, missing or regressed counters fail closed; do not infer idle
    CPU from the first sample. No PVE or guest queries are made.
    """
    try:
        if type(logical_cpus) is not int or logical_cpus <= 0:
            return None
        def one(pattern, data):
            matches = re.findall(pattern, data, re.MULTILINE)
            if len(matches) != 1:
                raise ValueError("Missing or ambiguous kernel counter")
            return matches[0]
        def hundredths(value):
            whole, dot, fraction = value.partition(".")
            if not whole.isdecimal() or (dot and (not fraction.isdecimal() or len(fraction) > 2)):
                raise ValueError("Invalid decimal")
            return int(whole) * 100 + int(fraction.ljust(2, "0") or 0)
        def psi(data):
            value = hundredths(one(r"^some avg10=([0-9]+(?:\.[0-9]{1,2})?) avg60=", data))
            if value > 10000:
                raise ValueError("Invalid PSI")
            return value
        def cpu(data):
            fields = one(r"^cpu +([0-9 ]+)$", data).split()
            if not 8 <= len(fields) <= 10:
                raise ValueError("Invalid CPU counters")
            # guest and guest_nice are already included in user/nice.
            return tuple(int(v) for v in fields[:8])
        old, new = cpu(before), cpu(after)
        delta = tuple(b - a for a, b in zip(old, new))
        if min(delta) < 0 or sum(delta) <= 0:
            return None
        load = hundredths(loadavg.split()[0]) * 100 // logical_cpus
        return {"memory_kib": int(one(r"^MemAvailable:\s+([0-9]+) kB$", meminfo)),
                "cpu_psi": psi(cpu_pressure), "memory_psi": psi(memory_pressure), "io_psi": psi(io_pressure),
                "cpu_busy": (sum(delta) - delta[3] - delta[4]) * 10000 // sum(delta),
                "load_per_cpu": load}
    except (ValueError, TypeError, AttributeError, IndexError):
        return None


class KernelPressureSampler:
    """Fixed bounded Linux summary reader for the future approved dispatcher."""
    def __init__(self):
        self.previous = None
        self.last_ns = None
        self.normalized = None

    def sample(self, elapsed_ns):
        if type(elapsed_ns) is not int or elapsed_ns < 0 or (self.last_ns is not None and elapsed_ns < self.last_ns):
            raise ValueError("Invalid pressure sampling clock")
        if self.last_ns is not None and elapsed_ns - self.last_ns < 15 * NS:
            return self.last_ns, self.normalized
        self.last_ns = elapsed_ns
        self.normalized = None
        def read_pressure_summary(path):
            if path not in ("/proc/stat", "/proc/meminfo", "/proc/pressure/cpu",
                            "/proc/pressure/memory", "/proc/pressure/io", "/proc/loadavg"):
                raise ValueError("Unregistered kernel summary")
            with open(path, "r", encoding="ascii") as stream:
                data = stream.read(65537)
            if len(data) > 65536:
                raise ValueError("Kernel summary exceeds bound")
            return data
        try:
            current = read_pressure_summary("/proc/stat")
            before, self.previous = self.previous, current
            if before is not None:
                self.normalized = _pressure_sample(read_pressure_summary("/proc/meminfo"), read_pressure_summary("/proc/pressure/cpu"),
                                                   read_pressure_summary("/proc/pressure/memory"), read_pressure_summary("/proc/pressure/io"),
                                                   read_pressure_summary("/proc/loadavg"), before, current, os.cpu_count())
        except (OSError, ValueError):
            self.previous = None
        return self.last_ns, self.normalized


def _memory_ready():
    # Fixed kernel summary only; no arbitrary file or process inspection.
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            fields = line.split()
            return len(fields) == 3 and fields[2] == "kB" and int(fields[1]) >= 768 * 1024
    return False


def _source_digest():
    names = ("mvp02_execution.py", "mvp02_scheduler.py", "local_audit.py", "pbs_job_assurance.py", "guest_readonly_collector.py", "docker_proxy_guard.py", "pbs_readonly.py", "pbs_inventory_assurance.py", "autonomous_runtime.py")
    return _digest([(n, hashlib.sha256(Path(__file__).with_name(n).read_bytes()).hexdigest()) for n in names])


def _digest(doc):
    return hashlib.sha256(raw._metadata_bytes(doc)).hexdigest()


def _chain(previous, doc):
    return hashlib.sha256((previous + _digest(doc)).encode("ascii")).hexdigest()


def _final_states(plan, reason):
    return {key: ("NOT_ATTEMPTED", reason) if state == "PLANNED" else (state, why)
            for key, (state, why) in plan.dispositions().items()}


def _plan_rows(tasks):
    if type(tasks) is not list or not tasks or len(tasks) > 100_000:
        raise ValueError("Finite fixture plan required")
    rows = []
    for i, task in enumerate(tasks):
        if type(task) is not tuple or len(task) != 2 or type(task[0]) is not Unit or task[1] not in PROGRAMS or len(task[0].requires) > 32:
            raise ValueError("Invalid fixed fixture task")
        rows.append({"index": i, "unit": asdict(task[0]), "mode": task[1]})
    return rows


def run_fixture_session(base, tasks, *, policy=Policy(), allow_uncontained_fixture=False):
    """One new offline session. Never resume an old directory or launch PVE.

    All capture and checkpoint work shares one in-boot absolute deadline.
    Group-only execution is explicit test mode, not a fallback or acceptance.
    """
    if Path("/etc/pve").exists():
        raise raw.LocalAuditError("Offline fixture forbidden on PVE")
    if type(allow_uncontained_fixture) is not bool or type(policy) is not Policy:
        raise ValueError("Invalid fixture policy")
    deadline = SessionDeadline()
    boundary_context = _fixture_group if allow_uncontained_fixture else delegated_leaf
    with boundary_context() as boundary:
        return _run_session(base, tasks, policy, boundary, deadline)


@contextmanager
def _fixture_group():
    yield FixtureGroup()


def _run_session(base, tasks, policy, boundary, deadline):
    rows = _plan_rows(tasks)
    plan = FairPlan([u for u, _ in tasks], deadline=deadline)
    index = {u.key: i for i, (u, _) in enumerate(tasks)}
    boot = _boot_id()
    parent = raw._private_dir(Path(base))
    fd = None
    name = "session-" + uuid.uuid4().hex
    path = Path(base) / name
    stored = raw_bytes = 0
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = raw._new_dir(parent, name)
        def check():
            raw._check_path_binding(base, parent)
            raw._check_binding(parent, name, fd)
            if _boot_id() != boot or deadline.remaining_ns() == 0:
                raise raw.LocalAuditError("Session identity or deadline lost")
        def publish(filename, doc):
            nonlocal stored
            check()
            size = len(raw._metadata_bytes(doc))
            # Account metadata and conservative filesystem block rounding.
            charge = ((size + 4095) // 4096) * 4096 + 4096
            if stored + charge > policy.disk_cap or raw._free(fd) < charge:
                raise raw.LocalAuditError("Checkpoint storage exhausted")
            raw._publish(fd, filename, doc)
            stored += charge
        plan_chain = "0" * 64
        for row in rows:
            publish(f"plan-{row['index']:06d}.json", row)
            plan_chain = _chain(plan_chain, row)
        cpu_origin = boundary.usage()
        publish("manifest.json", {"profile": PROFILE, "session": name, "boot_id": boot,
            "plan_count": len(rows), "plan_chain": plan_chain, "policy": asdict(policy),
            "boundary": "cgroup-v2" if boundary.enforced else "fixture-group-only",
            "limits": dict(LIMITS) if boundary.enforced else None,
            "source_sha256": _source_digest(),
            "cpu_origin_usec": cpu_origin if boundary.enforced else None})
        budget = BatchBudget(deadline, policy, cpu_origin)
        sequence = 0
        batch_first = 0
        record_chain = checkpoint_chain = "0" * 64
        reason = "PLAN_EXHAUSTED"
        def checkpoint():
            nonlocal checkpoint_chain, batch_first
            if batch_first == sequence:
                return
            doc = {"batch": budget.sequence, "first": batch_first, "end": sequence,
                "record_chain": record_chain, "previous_checkpoint": checkpoint_chain,
                "cpu_start_usec": budget.base if boundary.enforced else None,
                "cpu_end_usec": budget.last if boundary.enforced else None,
                "elapsed_start_ns": budget.started, "elapsed_end_ns": deadline.elapsed_ns()}
            publish(f"batch-{budget.sequence:06d}.json", doc)
            checkpoint_chain = _chain(checkpoint_chain, doc)
            batch_first = sequence
        while True:
            check()
            if sequence == len(tasks):
                break
            if deadline.remaining_ns(collection=True) <= policy.term_ns + policy.kill_ns:
                reason = "SESSION_COLLECTION_CUTOFF"
                break
            # Do not reserve a unit while resources are unavailable.
            if not _memory_ready():
                pressure_end = min(deadline.elapsed_ns() + policy.pressure_ns, 82_800 * NS)
                while not _memory_ready() and deadline.elapsed_ns() < pressure_end:
                    check()
                    time.sleep(min(policy.cooldown_ns, max(0, pressure_end - deadline.elapsed_ns())) / NS)
                if not _memory_ready():
                    reason = "RESOURCE_PRESSURE"
                    break
            if raw_bytes >= policy.raw_cap or _space(fd, policy, stored) <= 0:
                reason = "STORAGE_LIMIT"
                break
            duration = budget.admit(boundary.usage())
            if duration <= 0 or sequence - batch_first >= policy.batch_units:
                checkpoint()
                budget.rollover(boundary.usage())
                duration = budget.admit(boundary.usage())
                if duration <= 0:
                    reason = "BATCH_ADMISSION_LIMIT"
                    break
            unit = plan.next_unit()
            if unit is None:
                if any(why == "SESSION_COLLECTION_CUTOFF" for _, why in plan.dispositions().values()):
                    reason = "SESSION_COLLECTION_CUTOFF"
                break
            i = index[unit.key]
            mode = tasks[i][1]
            prefix = f"unit-{i:06d}"
            start = {"index": i, "sequence": sequence, "batch": budget.sequence,
                "elapsed_ns": deadline.elapsed_ns(), "unit_key": unit.key, "generation": unit.generation,
                "argv_sha256": _digest([sys.executable, "-I", "-B", "-c", GATE + PROGRAMS[mode]])}
            publish(prefix + ".start.json", start)
            cap = min(policy.output_cap, policy.raw_cap - raw_bytes, _space(fd, policy, stored))
            result = capture_fixture(fd, prefix, mode, boundary=boundary, budget=budget,
                duration_ns=duration, cap=cap, check=check, stored=stored)
            amount = sum(s["bytes"] for s in result["streams"].values())
            raw_bytes += amount
            stored += sum(((p["bytes"] + 4095) // 4096) * 4096 + 4096
                          for stream in result["streams"].values() for p in stream["parts"])
            cpu = boundary.usage()
            budget.sample(cpu)
            if budget.last - budget.base >= policy.hard_usec and result["reason"] not in ("SUPERVISOR_ERROR", "CGROUP_LIMIT_DRIFT"):
                result.update(state="UNCERTAIN_EXECUTION", reason="BATCH_CPU_HARD")
            terminal = {"start_sha256": _digest(start), "elapsed_ns": deadline.elapsed_ns(),
                "cpu_usec": cpu if boundary.enforced else None, "capture": result}
            publish(prefix + ".result.json", terminal)
            record_chain = _chain(record_chain, terminal)
            plan.settle(unit.key, result["state"])
            sequence += 1
            if result["state"] == "UNCERTAIN_EXECUTION" and (not result["host_containment_verified"] or
                    result["reason"] in ("SUPERVISOR_ERROR", "CGROUP_LIMIT_DRIFT")):
                reason = "SHARED_CONTAINMENT_UNCERTAIN"
                break
        checkpoint()
        states = _final_states(plan, reason)
        publish("closure.json", {"reason": reason, "attempted": sequence, "raw_bytes": raw_bytes,
            "record_chain": record_chain, "checkpoint_chain": checkpoint_chain,
            "cpu_total_usec": budget.total_usec if boundary.enforced else None,
            "elapsed_ns": deadline.elapsed_ns(), "dispositions_sha256": _digest(states),
            "full_inventory_verified": False, "fixture_only": True})
        # R5 uses a distinct child with a fixed, bounded receipt, not the
        # collector's potentially blocked parser or a caller command.
        replay = _bounded_replay(path, deadline, policy, boundary)
        if deadline.remaining_ns() > 0:
            check()
            if stored + 8192 > policy.disk_cap or raw._free(parent) < 8192:
                raise raw.LocalAuditError("Verification receipt storage exhausted")
            raw._publish(parent, name + "-verification.json", {"profile": PROFILE,
                "session": name, "closure_sha256": _digest(raw._meta(fd, "closure.json")),
                "replay": replay, "elapsed_ns": deadline.elapsed_ns()})
        return path
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def verify_fixture_session(path):
    """Read-only deterministic streaming replay, no implicit resume.

    This verifier is cooperative; an independent R5 watchdog is still needed
    to bound filesystem stalls and the full production report/replay path.
    """
    path = Path(path)
    fd = raw._private_dir(path)
    try:
        snapshot = raw._file_snapshot(fd)
        if "closure.json" not in snapshot or raw._metadata_pending(fd, "closure.json"):
            return {"integrity_verified": False, "state": "UNSEALED_NO_REPLAY", "fixture_only": True}
        expected = set()
        def read(filename):
            expected.add(filename)
            return raw._meta(fd, filename)
        manifest = read("manifest.json")
        if (manifest["profile"] != PROFILE or manifest["session"] != path.name or
                manifest["source_sha256"] != _source_digest() or
                manifest["boundary"] not in ("cgroup-v2", "fixture-group-only") or
                manifest["limits"] != (dict(LIMITS) if manifest["boundary"] == "cgroup-v2" else None) or
                type(manifest["plan_count"]) is not int or not 0 < manifest["plan_count"] <= 100_000):
            raise raw.LocalAuditError("Invalid fixture manifest")
        policy = Policy(**manifest["policy"])
        rows, starts = [], []
        plan_chain = "0" * 64
        for i in range(manifest["plan_count"]):
            row = read(f"plan-{i:06d}.json")
            if row["index"] != i:
                raise raw.LocalAuditError("Plan order mismatch")
            plan_chain = _chain(plan_chain, row)
            unit = dict(row["unit"])
            unit["requires"] = tuple(unit["requires"])
            rows.append((Unit(**unit), row["mode"]))
            prefix = f"unit-{i:06d}"
            if prefix + ".start.json" in snapshot:
                start = read(prefix + ".start.json")
                if start["index"] != i:
                    raise raw.LocalAuditError("Started record filename mismatch")
                starts.append((start, read(prefix + ".result.json")))
        _plan_rows(rows)
        if plan_chain != manifest["plan_chain"]:
            raise raw.LocalAuditError("Plan digest mismatch")
        plan = FairPlan([u for u, _ in rows], deadline=SessionDeadline(clock_ns=lambda: 0))
        closure = read("closure.json")
        if closure["reason"] not in ("PLAN_EXHAUSTED", "SESSION_COLLECTION_CUTOFF", "RESOURCE_PRESSURE",
                                      "STORAGE_LIMIT", "BATCH_ADMISSION_LIMIT", "SHARED_CONTAINMENT_UNCERTAIN"):
            raise raw.LocalAuditError("Unregistered closure reason")
        record_chain = checkpoint_chain = "0" * 64
        amount = previous_end = 0
        by_batch = {}
        accounted = manifest["boundary"] == "cgroup-v2"
        previous_cpu = manifest["cpu_origin_usec"]
        shared_stop = False
        if (accounted and (type(previous_cpu) is not int or previous_cpu < 0)) or (not accounted and previous_cpu is not None):
            raise raw.LocalAuditError("Invalid CPU origin")
        for sequence, (start, terminal) in enumerate(sorted(starts, key=lambda pair: pair[0]["sequence"])):
            if shared_stop:
                raise raw.LocalAuditError("Launch after shared boundary uncertainty")
            i = start["index"]
            unit = plan.next_unit()
            if (type(i) is not int or not 0 <= i < len(rows) or unit != rows[i][0] or
                    start["sequence"] != sequence or start["unit_key"] != unit.key or
                    start["generation"] != unit.generation or
                    start["argv_sha256"] != _digest([sys.executable, "-I", "-B", "-c", GATE + PROGRAMS[rows[i][1]]]) or
                    start["elapsed_ns"] < previous_end or
                    terminal["elapsed_ns"] < start["elapsed_ns"] or terminal["elapsed_ns"] > 86_400 * NS or
                    terminal["start_sha256"] != _digest(start)):
                raise raw.LocalAuditError("Work identity/order mismatch")
            previous_end = terminal["elapsed_ns"]
            cpu = terminal["cpu_usec"]
            if (accounted and (type(cpu) is not int or cpu < previous_cpu)) or (not accounted and cpu is not None):
                raise raw.LocalAuditError("CPU accounting mismatch")
            previous_cpu = cpu
            capture = terminal["capture"]
            if (not accounted and capture["host_containment_verified"] is not False) or type(capture["released"]) is not bool:
                raise raw.LocalAuditError("Unsupported containment assertion")
            if set(capture["streams"]) != {"stdout", "stderr"}:
                raise raw.LocalAuditError("Invalid stream set")
            unit_bytes = 0
            for stream, info in capture["streams"].items():
                for _ in raw._segment_chunks(fd, f"unit-{i:06d}." + stream, info, SEGMENT, policy.output_cap, expected):
                    pass
                unit_bytes += info["bytes"]
            if unit_bytes > policy.output_cap:
                raise raw.LocalAuditError("Output cap exceeded")
            amount += unit_bytes
            if capture["state"] == "OBSERVED" and (rows[i][1] != "ok" or capture["reason"] != "COMMAND_COMPLETE" or capture["returncode"] != 0 or
                    capture["released"] is not True or capture["unread_output_possible"] is not False or
                    type(capture["discarded_bytes_lower_bound"]) is not int or capture["discarded_bytes_lower_bound"] != 0 or
                    (accounted and capture["host_containment_verified"] is not True) or
                    capture["streams"]["stdout"]["bytes"] != 8 or
                    capture["streams"]["stdout"]["sha256"] != hashlib.sha256(b"fixture\n").hexdigest() or capture["streams"]["stderr"]["bytes"] != 0):
                raise raw.LocalAuditError("Unsupported observed fixture result")
            if capture["reason"] in ("SUPERVISOR_ERROR", "CGROUP_LIMIT_DRIFT") and capture["state"] != "UNCERTAIN_EXECUTION":
                raise raw.LocalAuditError("Shared boundary error cannot be a verified result")
            shared_stop = capture["state"] == "UNCERTAIN_EXECUTION" and (
                not capture["host_containment_verified"] or capture["reason"] in ("SUPERVISOR_ERROR", "CGROUP_LIMIT_DRIFT"))
            plan.settle(unit.key, capture["state"])
            record_chain = _chain(record_chain, terminal)
            by_batch.setdefault(start["batch"], []).append((sequence, record_chain, cpu))
        last = 0
        last_cpu = manifest["cpu_origin_usec"]
        for batch, entries in sorted(by_batch.items()):
            doc = read(f"batch-{batch:06d}.json")
            if (doc["batch"] != batch or doc["first"] != last or doc["end"] != entries[-1][0] + 1 or
                    doc["first"] != entries[0][0] or doc["record_chain"] != entries[-1][1] or
                    doc["previous_checkpoint"] != checkpoint_chain or len(entries) != doc["end"] - doc["first"] or
                    len(entries) > policy.batch_units or
                    doc["elapsed_end_ns"] < doc["elapsed_start_ns"] or
                    (accounted and (not last_cpu <= doc["cpu_start_usec"] <= entries[0][2] or doc["cpu_end_usec"] < entries[-1][2])) or
                    (not accounted and (doc["cpu_start_usec"] is not None or doc["cpu_end_usec"] is not None))):
                raise raw.LocalAuditError("Batch checkpoint mismatch")
            last = doc["end"]
            last_cpu = doc["cpu_end_usec"]
            checkpoint_chain = _chain(checkpoint_chain, doc)
        if closure["reason"] == "PLAN_EXHAUSTED" and plan.next_unit() is not None:
            raise raw.LocalAuditError("Premature plan exhaustion")
        if shared_stop != (closure["reason"] == "SHARED_CONTAINMENT_UNCERTAIN"):
            raise raw.LocalAuditError("Shared boundary closure mismatch")
        states = _final_states(plan, closure["reason"])
        if (closure["attempted"] != len(starts) or last != len(starts) or closure["raw_bytes"] != amount or amount > policy.raw_cap or
                closure["record_chain"] != record_chain or closure["checkpoint_chain"] != checkpoint_chain or
                closure["dispositions_sha256"] != _digest(states) or closure["full_inventory_verified"] is not False or closure["fixture_only"] is not True or
                set(snapshot) != expected or sum(x[6] for x in snapshot.values()) > policy.disk_cap or
                (accounted and (type(closure["cpu_total_usec"]) is not int or closure["cpu_total_usec"] < last_cpu - manifest["cpu_origin_usec"])) or
                (not accounted and closure["cpu_total_usec"] is not None) or
                not previous_end <= closure["elapsed_ns"] <= 86_400 * NS):
            raise raw.LocalAuditError("Session closure mismatch")
        raw._finish_snapshot(path, fd, snapshot)
        return {"integrity_verified": True, "fixture_only": True, "full_inventory_verified": False,
                "state": "SEALED_FIXTURE" if all(s == "OBSERVED" for s, _ in states.values()) else "SEALED_PARTIAL",
                "dispositions": states, "raw_bytes": amount, "batch_count": len(by_batch),
                "cpu_accounting_verified": False, "cpu_record_consistency_verified": accounted,
                "cgroup_enforced_recorded": accounted}
    finally:
        os.close(fd)


REPLAY_PROGRAM = (GATE + "import json\nsys.path.insert(0, sys.argv[1])\n"
    "from pve_deepaudit.mvp02_execution import verify_fixture_session,_digest\n"
    "r=verify_fixture_session(sys.argv[2])\n"
    "print(json.dumps({'integrity_verified':r['integrity_verified'],'result_sha256':_digest(r)},sort_keys=True))\n")


COLLECTOR_REPLAY_PROGRAM = REPLAY_PROGRAM.replace(
    "from pve_deepaudit.mvp02_execution import verify_fixture_session,_digest",
    "from pve_deepaudit.mvp02_collector import verify_session as verify_fixture_session\n"
    "from pve_deepaudit import mvp02_execution as execution\n"
    "from pve_deepaudit.mvp02_execution import _digest\n"
    "execution._PROGRESS=lambda event: print('P',flush=True) if event=='P' else None")


NATIVE_REPLAY_PROGRAM = COLLECTOR_REPLAY_PROGRAM.replace(
    "verify_session as verify_fixture_session", "verify_native_session as verify_fixture_session").replace(
    "verify_fixture_session(sys.argv[2])", "verify_fixture_session(sys.argv[2],expected_admission_sha256=sys.argv[3])")


def _bounded_replay(path, deadline, policy, boundary, *, collector=False, native_admission=None):
    """Separate fixed verifier; no arbitrary command or unbounded output."""
    native_args = ()
    if native_admission is not None:
        from .mvp02_admission import require_active, _sha, _canonical
        require_active(native_admission, deadline)
        if not collector:
            raise ValueError("Native replay requires collector verifier")
        native_args = (_sha(_canonical(native_admission)),)
    if boundary.populated():
        return {"state": "CONTAINMENT_UNCERTAIN", "integrity_verified": False}
    deadline.elapsed_ns()
    hard_end = min(deadline.absolute_ns(), _boottime_ns() + policy.replay_ns)
    end = hard_end - policy.term_ns - policy.kill_ns
    if _boottime_ns() >= end:
        return {"state": "FINALIZATION_DEADLINE", "integrity_verified": False}
    proc = None
    result = {"state": "REPLAY_FAILED", "integrity_verified": False}
    try:
        boundary.check_limits(force=True)
        proc = subprocess.Popen((sys.executable, "-I", "-B", "-c", NATIVE_REPLAY_PROGRAM if native_admission is not None else COLLECTOR_REPLAY_PROGRAM if collector else REPLAY_PROGRAM,
                                 str(Path(__file__).resolve().parents[1]), str(path), *native_args),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=True, close_fds=True, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        boundary.attach(proc)
        if _boottime_ns() >= end or os.write(proc.stdin.fileno(), b"1") != 1:
            raise raw.LocalAuditError("Replay release failed")
        proc.stdin.close()
        os.set_blocking(proc.stdout.fileno(), False)
        data = bytearray()
        last_verified = _boottime_ns()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while _boottime_ns() < end and (selector.get_map() or not _exited(proc)):
                _notify_progress()
                if collector and _boottime_ns() - last_verified >= policy.stale_ns:
                    result["state"] = "REPLAY_STALLED"
                    return result
                boundary.check_limits()
                for key, _ in selector.select(.02):
                    try:
                        chunk = os.read(key.fd, 4096)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                    data.extend(chunk)
                    if collector:
                        # A progress line comes only from the fixed verifier
                        # after an independently validated ledger record.
                        while data.startswith(b"P\n"):
                            del data[:2]
                            last_verified = _boottime_ns()
                            _notify_progress("P")
                    if len(data) > 4096:
                        raise raw.LocalAuditError("Replay receipt cap exceeded")
            if selector.get_map() or not _exited(proc):
                result["state"] = "REPLAY_TIMEOUT"
                return result
        if _boottime_ns() >= end:
            result["state"] = "REPLAY_TIMEOUT"
            return result
        boundary.check_limits(force=True)
        if _boottime_ns() >= end:
            result["state"] = "REPLAY_TIMEOUT"
            return result
        if boundary.populated() or proc.wait(timeout=.01) != 0:
            return result
        if _boottime_ns() >= end:
            result["state"] = "REPLAY_TIMEOUT"
            return result
        doc = json.loads(data)
        if _boottime_ns() >= end:
            result["state"] = "REPLAY_TIMEOUT"
            return result
        if (type(doc) is dict and set(doc) == {"integrity_verified", "result_sha256"} and
                doc["integrity_verified"] is True and raw._is_sha(doc["result_sha256"])):
            result = {"state": "REPLAY_VERIFIED", **doc}
        return result
    except Exception:
        return result
    finally:
        if proc is not None:
            try:
                if proc.returncode is None:
                    _terminate(proc, boundary, hard_end, policy)
            finally:
                proc.stdin.close()
                proc.stdout.close()


# MVP03 W2: pure, bounded parsers; deliberately not registered as live routes.
def _w2_uint(value, minimum=0, maximum=2**64 - 1):
    if type(value) is str and re.fullmatch(r"[0-9]{1,20}", value):
        value = int(value)
    if type(value) is int and minimum <= value <= maximum:
        return value
    raise ValueError("Invalid W2 unsigned value")


def _w2_switch(value):
    if type(value) is bool:
        return value
    return bool(_w2_uint(value, 0, 1))


def _w2_options(value):
    if type(value) is not str or not 0 < len(value) <= 4096 or not value.isascii() or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid W2 declaration")
    cells = value.split(",")
    if len(cells) > 64 or not cells[0]:
        raise ValueError("Invalid W2 declaration")
    options = {}
    for cell in cells[1:]:
        key, sep, part = cell.partition("=")
        if not sep or not key or not part or key in options:
            raise ValueError("Invalid W2 declaration option")
        options[key] = part
    return cells[0], options


def _w2_declared_fixture(config, guest_type):
    """Pure synthetic projection candidate; not a Native persistence grant.

    Input is a caller-supplied config fixture, not an effective/current proof.
    Unknown fields and raw selectors are never returned. No default inference.
    """
    if guest_type not in ("qemu", "lxc") or type(config) is not dict or len(config) > 256:
        raise ValueError("Invalid W2 fixture")
    if any(type(k) is not str or len(k) > 64 for k in config):
        raise ValueError("Invalid W2 fixture key")
    shared = {"cores": (1, 65535), "memory": (1, 2**32 - 1), "cpuunits": (1, 2**32 - 1)}
    limits = {**shared, **({"sockets": (1, 65535), "vcpus": (0, 65535), "balloon": (0, 2**32 - 1)}
                          if guest_type == "qemu" else {"swap": (0, 2**32 - 1)})}
    switches = ("onboot", "protection", "template", "numa") if guest_type == "qemu" else ("onboot", "protection", "template", "unprivileged")
    fields = {}
    for key in (*limits, *switches):
        if key not in config:
            fields[key] = {"state": "NOT_OBSERVED"}
            continue
        try:
            value = _w2_uint(config[key], *limits[key]) if key in limits else _w2_switch(config[key])
            fields[key] = {"state": "DECLARED", "value": value}
        except ValueError:
            fields[key] = {"state": "UNQUALIFIED"}
    slots = {}
    for key in sorted(config):
        if not re.fullmatch(r"(?:ide|sata|scsi|virtio|unused|mp)[0-9]{1,3}|rootfs|efidisk0|tpmstate0|(?:usb|hostpci)[0-9]{1,3}", key):
            continue
        if len(slots) >= 128:
            raise ValueError("W2 slot bound exceeded")
        if key.startswith(("usb", "hostpci")):
            slots[key] = {"state": "PRESENT_UNQUALIFIED"}
            continue
        is_mount = key == "rootfs" or key.startswith("mp")
        if is_mount != (guest_type == "lxc"):
            slots[key] = {"state": "UNQUALIFIED"}
            continue
        try:
            source, options = _w2_options(config[key])
            if source.startswith(("file=", "volume=")):
                source = source.split("=", 1)[1]
            if "file" in options or "volume" in options or not source:
                raise ValueError("Ambiguous W2 source")
            kind = ("device-path" if source.startswith("/dev/") else "path" if source.startswith("/") else
                    "managed-selector" if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}:[^\s,]{1,300}", source) else "unknown")
            item = {"state": "DECLARED", "source_kind": kind, "effective_attachment_verified": False}
            for name in ("ro", "backup", "replicate", "ssd", "iothread", "quota", "acl"):
                if name in options:
                    item[name] = _w2_switch(options[name])
            if "size" in options:
                match = re.fullmatch(r"([0-9]{1,16})([KMGTP]?)", options["size"])
                if not match:
                    raise ValueError("Invalid W2 size")
                item["size_bytes"] = _w2_uint(int(match[1]) * 1024 ** (" KMGTP".index(match[2] or " ")))
            if "discard" in options:
                if options["discard"] not in ("on", "ignore"):
                    raise ValueError("Invalid W2 discard")
                item["discard"] = options["discard"]
            if "cache" in options:
                if options["cache"] not in ("none", "directsync", "writethrough", "writeback", "unsafe"):
                    raise ValueError("Invalid W2 cache")
                item["cache"] = options["cache"]
            slots[key] = item
        except ValueError:
            slots[key] = {"state": "UNQUALIFIED"}
    return {"scope": "synthetic-declaration-only", "fields": fields, "slots": slots,
            "slot_inventory_verified": False, "current_verified": False}


def _w2_cgroup_fixture(files):
    """Parse a fixed synthetic cgroup v2 sample; never open a file or path.

    A local knob is not a dedicated allocation or an effective ancestor limit.
    No caller-supplied names/strings are copied to the output.
    """
    scalar_limits = ("memory.min", "memory.low", "memory.high", "memory.max", "memory.swap.max")
    scalar_gauges = ("memory.current", "memory.swap.current")
    counters = {"cpu.stat": ("usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled", "throttled_usec", "nr_bursts", "burst_usec"),
                "memory.events": ("low", "high", "max", "oom", "oom_kill", "oom_group_kill", "sock_throttled")}
    pressure = ("cpu.pressure", "memory.pressure", "io.pressure")
    names = ("cpu.weight", "cpu.max", *scalar_limits, *scalar_gauges, *counters, *pressure)
    if type(files) is not dict or len(files) > len(names) or any(type(k) is not str or k not in names for k in files):
        raise ValueError("Unregistered W2 fixture input")
    result = {}
    for name in names:
        if name not in files:
            result[name] = {"state": "NOT_OBSERVED"}
            continue
        try:
            raw_value = files[name]
            if type(raw_value) is not str or not 0 < len(raw_value) <= 4096 or not raw_value.isascii():
                raise ValueError("Invalid W2 cgroup text")
            if name == "cpu.weight":
                value = _w2_uint(raw_value.strip(), 1, 10000)
            elif name == "cpu.max":
                cells = raw_value.split()
                if len(cells) != 2:
                    raise ValueError("Invalid W2 quota")
                value = {"quota_usec": "max" if cells[0] == "max" else _w2_uint(cells[0], 1),
                         "period_usec": _w2_uint(cells[1], 1)}
            elif name in scalar_limits + scalar_gauges:
                val = raw_value.strip()
                value = "max" if name in ("memory.high", "memory.max", "memory.swap.max") and val == "max" else _w2_uint(val)
            elif name in counters:
                value, seen = {}, set()
                for line in raw_value.splitlines():
                    cells = line.split()
                    if len(cells) != 2 or cells[0] in seen or len(seen) >= 64:
                        raise ValueError("Invalid W2 counters")
                    seen.add(cells[0])
                    number = _w2_uint(cells[1])
                    if cells[0] in counters[name]:
                        value[cells[0]] = number
                if not value:
                    raise ValueError("No recognized W2 counters")
            else:
                value = {}
                for line in raw_value.splitlines():
                    cells = line.split()
                    if len(cells) != 5 or cells[0] not in ("some", "full") or cells[0] in value:
                        raise ValueError("Invalid W2 pressure")
                    row = {}
                    for cell, expected in zip(cells[1:], ("avg10", "avg60", "avg300", "total")):
                        key, sep, val = cell.partition("=")
                        if not sep or key != expected:
                            raise ValueError("Invalid W2 pressure key")
                        if key == "total":
                            row[key] = _w2_uint(val)
                        else:
                            if not re.fullmatch(r"[0-9]{1,3}\.[0-9]{2}", val) or float(val) > 100:
                                raise ValueError("Invalid W2 pressure value")
                            row[key] = float(val)
                    value[cells[0]] = row
                if not value:
                    raise ValueError("No W2 pressure sample")
            result[name] = {"state": "PARSED", "value": value}
        except ValueError:
            result[name] = {"state": "UNQUALIFIED"}
    return {"scope": "synthetic-local-cgroup-v2-sample", "fields": result,
            "attribution_verified": False, "ancestor_limits_verified": False}


def _w2_cgroup_binding_fixture(target, before, after, local, ancestors):
    """Synthetic identity/ancestry oracle only; not a live route or proof.

    Caller fixtures model transient kernel identities, never paths. Return no
    identity tokens, and do not combine weights/protections or shared quotas.
    """
    denied = {"state": "UNQUALIFIED", "fixture_binding_verified": False,
              "attribution_verified": False, "ancestor_limits_verified": False}
    def identity(pair):
        return type(pair) is tuple and len(pair) == 2 and all(type(x) is int and 0 < x < 2**64 for x in pair)
    def valid(stamp):
        return (type(stamp) is dict and set(stamp) == {"target", "boot", "pid", "starttime", "namespace", "group", "ancestors", "member", "root_reached"}
                and type(stamp["target"]) is tuple and len(stamp["target"]) == 2
                and stamp["target"][0] in ("qemu", "lxc") and type(stamp["target"][1]) is int
                and 100 <= stamp["target"][1] <= 999999999 and stamp["target"] == target
                and type(stamp["boot"]) is str and re.fullmatch(r"[0-9a-f]{64}", stamp["boot"])
                and all(type(stamp[k]) is int and 0 < stamp[k] < 2**64 for k in ("pid", "starttime", "namespace"))
                and identity(stamp["group"]) and type(stamp["ancestors"]) is tuple and len(stamp["ancestors"]) <= 32
                and all(identity(x) for x in stamp["ancestors"])
                and len(set((stamp["group"], *stamp["ancestors"]))) == 1 + len(stamp["ancestors"])
                and stamp["member"] is True and stamp["root_reached"] is True)
    if not valid(before) or not valid(after):
        return denied
    if before != after:
        return {**denied, "state": "TARGET_CHANGED"}
    if (type(local) is not tuple or len(local) != 2 or not identity(local[0]) or local[0] != before["group"]
            or type(ancestors) is not tuple or len(ancestors) != len(before["ancestors"])):
        return denied
    limits = ("cpu.max", "memory.max", "memory.swap.max")
    try:
        sample = _w2_cgroup_fixture(local[1])
        hierarchy = []
        for item, expected in zip(ancestors, before["ancestors"]):
            if (type(item) is not tuple or len(item) != 2 or not identity(item[0]) or item[0] != expected
                    or type(item[1]) is not dict or set(item[1]) - set(limits)):
                return denied
            parsed = _w2_cgroup_fixture(item[1])["fields"]
            hierarchy.append({k: parsed[k] for k in limits})
    except (ValueError, TypeError):
        return denied
    return {**denied, "state": "SYNTHETIC_BOUND", "fixture_binding_verified": True,
            "local_fields": sample["fields"], "ancestor_hard_controls": hierarchy,
            "shared_ancestor_quota_dedicated": False}

# W2 approved-field candidate: fixed scalar schema, synthetic C/R/P capture only.
# Live activation requires version-specific schema and route acceptance.
def _w2_scalar_specs(guest, kind):
    if guest not in ('qemu', 'lxc') or kind not in ('guard-config', 'guard-status', 'p3-pending', W2_CURRENT):
        raise ValueError('Unregistered W2 scalar scope')
    q = guest == 'qemu'
    if kind == 'guard-status':
        return {'cpu': ('number', 0, 1, 'ratio'), 'cpus': ('number', 0, 65535, 'cpu_count'),
                **{k: ('uint', 0, 2**64-1, 'bytes') for k in ('mem', 'maxmem', *(('balloon', 'freemem') if q else ('swap', 'maxswap')))},
                'template': ('bool',)}
    return {'cores': ('uint', 1, 65535 if q else 8192, 'count'),
            'cpulimit': ('number', 0, 128 if q else 8192, 'cpu_count'),
            'cpuunits': ('uint', 1 if q else 0, 262144 if q else 500000, 'declared_units'),
            'memory': ('qmem' if q else 'mib', 16, (2**64-1)//(1024**2), 'bytes'),
            **({ 'sockets': ('uint', 1, 65535, 'count'), 'vcpus': ('uint', 0, 65535, 'count'),
                 'balloon': ('mib', 0, (2**64-1)//(1024**2), 'bytes'), 'numa': ('bool',),
                 'bios': ('enum', 'seabios', 'ovmf', 'unknown'),
                 'scsihw': ('enum', 'lsi', 'lsi53c810', 'megasas', 'pvscsi', 'virtio-scsi-pci', 'virtio-scsi-single', 'unknown')}
               if q else {'swap': ('mib', 0, (2**64-1)//(1024**2), 'bytes'), 'unprivileged': ('bool',)}),
            **{k: ('bool',) for k in ('onboot', 'template', 'protection')}}


def _w2_scalar_value(spec, value, *, normalized=False):
    name = spec[0]
    if name == 'compound':
        return _w2_compound_value(spec[1], spec[2], value, normalized=normalized)
    if name == 'bool':
        if normalized and type(value) is not bool:
            raise ValueError('Noncanonical W2 boolean')
        return _w2_switch(value)
    if name == 'enum':
        if type(value) is not str or len(value) > 128:
            raise ValueError('Invalid W2 enum')
        if normalized and value not in spec[1:]:
            raise ValueError('Noncanonical W2 enum')
        return value if value in spec[1:] else 'unknown'
    lo, hi, unit = spec[1:]
    if name == 'qmem':
        # Both pinned QEMU releases use a current= property with a default key.
        if not normalized and type(value) is str:
            props = _w2_props(value, 'current')
            if set(props) != {'current'}:
                raise ValueError('Unqualified QEMU memory property')
            value = props['current']
        name = 'mib'
    if name == 'mib' and normalized:
        if type(value) is not int or value % (1024**2):
            raise ValueError('Noncanonical W2 byte value')
        return _w2_uint(value//(1024**2), lo, hi) * 1024**2
    if name in ('uint', 'mib'):
        if normalized and type(value) is not int:
            raise ValueError('Noncanonical W2 integer')
        value = _w2_uint(value, lo, hi)
        return value * 1024**2 if name == 'mib' else value
    if not normalized and type(value) is str and re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,9})?', value):
        value = float(value)
    if type(value) not in (int, float) or not lo <= value <= hi:
        raise ValueError('Invalid W2 number')
    return value


def _w2_scalar_fields(value, guest, kind, *, normalized=False):
    if type(value) is not dict:
        raise ValueError('Invalid W2 scalar source')
    specs = _w2_field_specs(guest, kind, value)
    observed = ('OBSERVED_RUNTIME' if kind == 'guard-status' else
                'CURRENT_CONFIG_REPORTED' if kind == W2_CURRENT else 'DECLARED_API_REPORTED')
    out = {}
    if normalized and not set(value) <= set(specs):
        raise ValueError('Unregistered W2 field')
    for key, spec in specs.items():
        if key not in value:
            continue  # absent is not false/zero; no invented defaults
        unit = spec[-1] if spec[0] in ('uint', 'mib', 'qmem', 'number') else None
        if normalized:
            entry = value[key]
            if entry == {'state': 'UNQUALIFIED'}:
                out[key] = entry
                continue
            if type(entry) is not dict or set(entry) != {'state', 'value', 'unit'} or entry['state'] != observed or entry['unit'] != unit:
                raise ValueError('Invalid W2 scalar receipt')
            out[key] = {'state': observed, 'value': _w2_scalar_value(spec, entry['value'], normalized=True), 'unit': unit}
        else:
            try:
                out[key] = {'state': observed, 'value': _w2_scalar_value(spec, value[key]), 'unit': unit}
            except ValueError:
                out[key] = {'state': 'UNQUALIFIED'}
    return out


def _w2_fixture_projection(kind, data, *, node, guest):
    return _w2_typed_projection(kind, data, node=node, guest=guest, fixture_only=True)


def _w2_typed_projection(kind, data, *, node, guest, fixture_only, release=None):
    """Project fixed C/CC/R/P captures before persistence, not raw sidecars.

    The caller binds the guest and fixture bit to the registered vector and
    admission/schema gate. A normalized namespace in source bytes is ignored.
    """
    if type(fixture_only) is not bool or (release is not None and (release not in _W2_RELEASES or release[0] != guest)):
        raise ValueError("Invalid W2 capture scope")
    profile_fields = {"release": release[1]} if release is not None else {}
    state, base = _project_stdout("guard-config" if kind == W2_CURRENT else kind, data, node=node)
    if state != 'SUCCESS':
        return state, base
    source = json.loads(data.decode('utf-8'), object_pairs_hook=raw._unique_pairs,
                        parse_constant=raw._invalid_constant, parse_float=raw._finite_float)
    doc = json.loads(base)
    if kind == 'p3-pending':
        specs = _w2_field_specs(guest, kind, (r['key'] for r in source))
        for row, original in zip(doc, source):
            key = original.get('key')
            if key not in specs:
                continue
            fields = {name: _w2_scalar_fields({key: original[name]}, guest, kind)[key]
                      for name in ('value', 'pending') if name in original}
            disposition = ('PENDING_DELETE' if row['delete'] and not row['pending'] else
                           'PENDING_CHANGE' if row['pending'] and row['current_present'] and not row['delete'] else
                           'PENDING_ADD' if row['pending'] and not row['current_present'] and not row['delete'] else 'UNQUALIFIED')
            if row['pending'] or row['delete']:
                if release is not None:
                    for entry in fields.values():
                        _w2_release_fields(release, kind, {key: entry})
                row['_w2'] = {'fixture_only': fixture_only, 'guest': guest, 'key': key, 'fields': fields, 'state': disposition, **profile_fields}
    else:
        fields = _w2_scalar_fields(source, guest, kind)
        if fields or kind == W2_CURRENT:
            if release is not None:
                _w2_release_fields(release, kind, fields)
            doc['_w2'] = {'fixture_only': fixture_only, 'guest': guest, 'fields': fields, **profile_fields}
    return 'SUCCESS', json.dumps(doc, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def _w2_registered_projection(kind, data, *, node, release, vmid, pid=None):
    """Actual fixed capture: preserve E guards and fail closed on P fields.

    Raw response stays transient. A failed extension must not erase an
    otherwise qualified E guard; CC has no legacy E observation to fall back to.
    """
    if release not in _W2_RELEASES or type(vmid) is not int or not 100 <= vmid <= 999999999:
        raise ValueError("Unqualified W2 registered projection")
    state, base = _project_stdout("guard-config" if kind == W2_CURRENT else kind, data, node=node)
    if state != "SUCCESS":
        return state, base
    if kind in ("guard-config", "guard-status", W2_CURRENT):
        doc = json.loads(base)
        if "vmid" in doc and doc["vmid"] != vmid:
            raise ValueError("W2 target mismatch")
        if kind == "guard-status" and (type(pid) is not int or doc.get("pid") != pid or
                doc.get("status") != "running" or doc.get("qmpstatus") not in (None, "running")):
            return state, base
    try:
        return _w2_typed_projection(kind, data, node=node, guest=release[0], fixture_only=False, release=release)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        if kind == W2_CURRENT:
            raise
        return state, base


def _w2_fixture_receipt(kind, doc, *, node):
    """Validate normalized synthetic namespace and original E projection separately."""
    rows = doc if kind == 'p3-pending' else [doc]
    if type(rows) is not list or not any(type(row) is dict and '_w2' in row for row in rows):
        return None
    if any(type(row) is not dict for row in rows):
        return False
    bases, seen = [], set()
    for row in rows:
        base = {k: v for k, v in row.items() if k != '_w2'}
        bases.append(base)
        if '_w2' not in row:
            continue
        w2 = row['_w2']
        keys = {'fixture_only', 'guest', 'fields'} | ({'key', 'state'} if kind == 'p3-pending' else set())
        if type(w2) is not dict or set(w2) not in (keys, keys | {'release'}) or type(w2['fixture_only']) is not bool:
            return False
        guest = w2['guest']
        release = (guest, w2['release']) if 'release' in w2 else None
        if release is not None and (type(w2['release']) is not str or release not in _W2_RELEASES):
            return False
        if kind == 'p3-pending':
            key, fields = w2['key'], w2['fields']
            if type(key) is not str or key in seen:
                return False
            seen.add(key)
            category = _p3_target_metadata('p3-pending', [{'key': key}])[0]['category']
            if base.get("category") != category:
                return False
            if key not in _w2_field_specs(guest, kind, (key,)) or type(fields) is not dict or set(fields) != ({'value'} if base['current_present'] else set()) | ({'pending'} if base['pending'] else set()):
                return False
            expected = ('PENDING_DELETE' if base['delete'] and not base['pending'] else
                        'PENDING_CHANGE' if base['pending'] and base['current_present'] and not base['delete'] else
                        'PENDING_ADD' if base['pending'] and not base['current_present'] and not base['delete'] else 'UNQUALIFIED')
            if w2['state'] != expected or not (base['delete'] or base['pending']):
                return False
            for entry in fields.values():
                _w2_scalar_fields({key: entry}, guest, kind, normalized=True)
                if release is not None:
                    _w2_release_fields(release, kind, {key: entry})
        else:
            if release is not None:
                _w2_release_fields(release, kind, w2['fields'])
            if (not w2['fields'] and kind != W2_CURRENT) or _w2_scalar_fields(w2['fields'], guest, kind, normalized=True) != w2['fields']:
                return False
    if kind == 'p3-pending':
        guests = {r['_w2']['guest'] for r in rows if '_w2' in r}
        if len(guests) != 1 or len({(r['_w2']['fixture_only'], r['_w2'].get('release')) for r in rows if '_w2' in r}) != 1:
            return False
        _w2_field_specs(next(iter(guests)), kind, (r['_w2']['key'] for r in rows if '_w2' in r))
    base_doc = bases if kind == 'p3-pending' else bases[0]
    encoded = json.dumps(base_doc, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    return _verify_projected_stdout("guard-config" if kind == W2_CURRENT else kind, encoded, node=node)


def _w2_fixture_dirfd_sample(fd, *, ancestors=False):
    """Exercise the fixed-file reader on an already opened synthetic dirfd.

    No pathname or file selector argument. A real G route still needs an
    independently qualified workload root, cgroup2 fs and pre/post binding.
    This helper never establishes those facts or registers a live route.
    """
    if type(ancestors) is not bool or not stat.S_ISDIR(os.fstat(fd).st_mode):
        raise ValueError('Invalid W2 fixture directory')
    all_names = tuple(_w2_cgroup_fixture({})['fields'])
    names = ('cpu.max', 'memory.max', 'memory.swap.max') if ancestors else all_names
    root = os.fstat(fd)
    files, rejected = {}, set()
    for name in names:
        try:
            handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            continue
        except OSError:
            rejected.add(name)
            continue
        try:
            info = os.fstat(handle)
            if not stat.S_ISREG(info.st_mode) or info.st_dev != root.st_dev:
                raise ValueError('Invalid W2 control file')
            data = bytearray()
            while len(data) <= 4096:
                chunk = os.read(handle, 4097-len(data))
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > 4096:
                raise ValueError('W2 control limit')
            files[name] = data.decode('ascii')
        except (OSError, ValueError, UnicodeError):
            rejected.add(name)
        finally:
            os.close(handle)
    parsed = _w2_cgroup_fixture(files)['fields']
    return {name: {'state': 'UNQUALIFIED'} if name in rejected else parsed[name] for name in names}

# Fixed, version-shaped compound declarations. No live-route authorization.
def _w2_slot(key):
    if type(key) is not str or not re.fullmatch(r'(?:ide|sata|scsi|virtio|unused|mp|net|usb|hostpci|numa)(?:0|[1-9][0-9]{0,2})|rootfs|efidisk0|tpmstate0', key):
        return None
    match = re.search(r'[0-9]+$', key)
    return None if match and int(match[0]) > 255 else key


def _w2_field_specs(guest, kind, keys):
    specs = _w2_scalar_specs(guest, kind)
    if kind == 'guard-status':
        return specs
    common = {'ostype': 'qos' if guest == 'qemu' else 'los', 'startup': 'startup'}
    common.update({'cpu': 'cpu', 'machine': 'machine', 'agent': 'agent', 'boot': 'boot', 'bootdisk': 'bootdisk'} if guest == 'qemu' else {'features': 'features'})
    for key in keys:
        slot = _w2_slot(key)
        if not slot:
            continue
        family = ('netq' if guest == 'qemu' else 'netl') if slot.startswith('net') else None
        if guest == 'qemu':
            family = ('numa' if slot.startswith('numa') else 'usb' if slot.startswith('usb') else 'pci' if slot.startswith('hostpci') else
                      'disk' if slot.startswith(('ide', 'sata', 'scsi', 'virtio', 'unused', 'efidisk', 'tpmstate')) else family)
        elif slot == 'rootfs' or slot.startswith('mp'):
            family = 'rootfs' if slot == 'rootfs' else 'mount'
        if family:
            common[key] = family
    if sum(v in ('disk', 'rootfs', 'mount') for v in common.values()) > 128:
        raise ValueError('W2 compound slot bound')
    specs.update({key: ('compound', family, key) for key, family in common.items()})
    return specs


def _w2_props(value, default=None):
    if default and type(value) in (bool, int) and default == 'enabled':
        return {default: value}
    if type(value) is not str or not 0 < len(value) <= 4096 or not value.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Invalid W2 property')
    cells = value.split(',')
    if len(cells) > 64:
        raise ValueError('W2 property bound')
    out = {}
    for i, cell in enumerate(cells):
        key, sep, part = cell.partition('=')
        if not sep and i == 0 and default:
            key, part = default, key
        elif not sep:
            raise ValueError('Invalid W2 option')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', key) or not part or key in out:
            raise ValueError('Duplicate or malformed W2 option')
        out[key] = part
    return out


def _w2_ranges(value, lo, hi, *, normalized=False, limit=128):
    if normalized:
        if type(value) is not list or not 0 < len(value) <= limit:
            raise ValueError('Invalid W2 ranges')
        pairs = value
    else:
        if type(value) is not str or len(value) > 4096:
            raise ValueError('Invalid W2 range input')
        pairs = []
        for cell in value.split(';'):
            match = re.fullmatch(r'([0-9]{1,5})(?:-([0-9]{1,5}))?', cell)
            if not match or len(pairs) >= limit:
                raise ValueError('Invalid W2 range')
            pairs.append([int(match[1]), int(match[2] or match[1])])
    if any(type(p) is not list or len(p) != 2 or any(type(n) is not int for n in p) or not lo <= p[0] <= p[1] <= hi for p in pairs):
        raise ValueError('Invalid W2 range bounds')
    merged = []
    for a, b in sorted(pairs):
        if merged and a <= merged[-1][1]:
            raise ValueError('Overlapping W2 ranges')
        if merged and a == merged[-1][1] + 1:
            merged[-1][1] = b
        else:
            merged.append([a, b])
    if normalized and merged != value:
        raise ValueError('Noncanonical W2 ranges')
    return merged


def _w2_compound_value(family, slot, value, *, normalized=False):
    # Values in the schema are fixed categories or strict typed primitives.
    models = ('virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3', 'other', 'unknown')
    fs = ('ext4', 'xfs', 'btrfs', 'nfs', 'nfs4', 'cifs', 'fuse', 'overlay', 'tmpfs', 'other')
    enums = {'cpu': ('host', 'kvm64', 'qemu64', 'x86-64-v2', 'x86-64-v2-AES', 'x86-64-v3', 'x86-64-v4', 'other_builtin', 'custom', 'unknown'),
             'qos': ('linux', 'windows', 'bsd', 'solaris', 'other', 'unknown'),
             'los': ('debian', 'ubuntu', 'alpine', 'archlinux', 'fedora', 'centos', 'rocky', 'almalinux', 'opensuse', 'gentoo', 'devuan', 'other', 'unknown'),
             'machine': ('i440fx', 'q35', 'virt', 'other', 'unknown')}
    switches = {'agent': ('enabled',), 'features': ('nesting', 'keyctl', 'fuse', 'mknod', 'force_rw_sys'),
                'disk': ('backup', 'replicate', 'ro', 'ssd', 'iothread'), 'mount': ('backup', 'replicate', 'ro', 'quota', 'acl'),
                'rootfs': ('replicate', 'ro', 'quota', 'acl'), 'netq': ('link_down',), 'netl': ('link_down',)}
    schema = {k: ('bool',) for k in switches.get(family, ())}
    required = set()
    if family in enums:
        schema['family'] = ('enum', *enums[family]); required.add('family')
    if family == 'machine':
        schema['version'] = ('version',)
    if family == 'numa':
        schema.update(cpu_count=('uint', 1, 65536), host_node_count=('uint', 1, 65536), memory_bytes=('uint', 0, 2**64-1))
    if family == 'agent':
        schema['type'] = ('enum', 'virtio', 'isa', 'unknown')
    if family == 'startup':
        schema.update({k: ('uint', 0, 2**32-1) for k in ('order', 'up', 'down')})
    if family == 'boot':
        schema.update(order=('slots',), legacy=('legacy',))
    if family == 'bootdisk':
        schema['slot'] = ('slot',); required.add('slot')
    if family == 'features':
        schema['mount'] = ('fs',)
    if family in ('disk', 'mount', 'rootfs'):
        schema['source_kind'] = ('enum', *(('managed', 'device-path', 'path', 'empty', 'media', 'cloudinit', 'unknown') if family == 'disk' else ('managed', 'bind', 'device', 'unknown')))
        schema['size_bytes'] = ('uint', 0, 2**64-1); required.add('source_kind')
        if family == 'disk':
            schema.update(cache=('enum', 'none', 'directsync', 'writethrough', 'writeback', 'unsafe', 'unknown'), discard=('enum', 'on', 'ignore', 'unknown'), media=('enum', 'disk', 'cdrom', 'unknown'))
        else:
            schema['destination_kind'] = ('enum', 'root', 'other', 'unknown') if family == 'mount' else ('enum', 'root')
            required.add('destination_kind')
    if family in ('netq', 'netl'):
        schema['model' if family == 'netq' else 'type'] = ('enum', *(models if family == 'netq' else ('veth', 'other', 'unknown')))
        schema['trunks'] = ('ranges',)
    if family in ('usb', 'pci'):
        schema['category'] = ('enum', *(('usb-port', 'usb-id', 'mapped', 'spice', 'unknown') if family == 'usb' else ('pci-address', 'mapped', 'unknown')))
        required.add('category')
    if family == 'disk':
        if slot.startswith(('ide', 'sata')):
            for k in ('ro', 'iothread'): schema.pop(k, None)
        elif slot.startswith('virtio'):
            schema.pop('ssd', None)
        elif slot.startswith(('unused', 'efidisk', 'tpmstate')):
            schema = {k: v for k, v in schema.items() if k == 'source_kind' or k == 'size_bytes' and not slot.startswith('unused')}
    if not normalized:
        default = {'cpu': 'cputype', 'machine': 'type', 'agent': 'enabled', 'startup': 'order', 'boot': 'legacy', 'disk': 'file', 'mount': 'volume', 'rootfs': 'volume', 'usb': 'host', 'pci': 'host', 'netq': 'model'}.get(family)
        p = _w2_props(value, default) if family not in ('qos', 'los', 'bootdisk') else {}
        out = {k: _w2_switch(p[k]) for k in switches.get(family, ()) if k in p and k in schema}
        if family == 'cpu':
            v = p.get('cputype', '')
            out['family'] = (v if v in enums['cpu'][:7] else 'other_builtin' if v in ('qemu32', 'kvm32', '486', 'pentium', 'pentium2', 'pentium3', 'core2duo', 'Nehalem', 'Westmere', 'SandyBridge', 'IvyBridge', 'Haswell', 'Broadwell', 'Skylake-Client', 'EPYC', 'EPYC-Rome', 'EPYC-Milan') else 'custom' if re.fullmatch(r'custom-[A-Za-z0-9_.-]{1,128}', v) else 'unknown')
        elif family in ('qos', 'los'):
            if type(value) is not str or len(value) > 128:
                raise ValueError('Invalid W2 OS type')
            v = value
            out['family'] = ('linux' if v in ('l24', 'l26') else 'windows' if v in ('w2k','w2k3','w2k8','win7','win8','win10','win11','wvista','wxp') else v if v in ('solaris','other') else 'unknown') if family == 'qos' else v if v in enums['los'] else 'unknown'
        elif family == 'machine':
            machine = p.get('type', '')
            if machine == 'pc' or re.match(r'pc-[0-9]', machine):
                machine = 'i440fx' + machine[2:]
            m = re.fullmatch(r'(?:pc-)?(i440fx|q35|virt)(?:-([0-9]{1,3})\.([0-9]{1,3})(?:[+-]pve[0-9]{1,3})?)?', machine)
            out['family'] = m[1] if m else 'unknown'
            if m and m[2]: out['version'] = [int(m[2]), int(m[3])]
        elif family == 'numa':
            for k, label in (('cpus','cpu_count'), ('hostnodes','host_node_count')):
                if k in p: out[label] = sum(b-a+1 for a,b in _w2_ranges(p[k], 0, 65535))
            if 'memory' in p: out['memory_bytes'] = _w2_uint(p['memory'], 0, (2**64-1)//1048576)*1048576
        elif family == 'agent' and 'type' in p:
            out['type'] = p['type'] if p['type'] in ('virtio','isa') else 'unknown'
        elif family == 'startup':
            out.update({k: _w2_uint(p[k], 0, 2**32-1) for k in schema if k in p})
        elif family == 'boot':
            if 'legacy' in p: out['legacy'] = p['legacy']
            if 'order' in p: out['order'] = p['order'].split(';')
        elif family == 'bootdisk':
            out['slot'] = value
        elif family == 'features' and 'mount' in p:
            cells = p['mount'].split(';')
            if len(cells) > 16 or len(set(cells)) != len(cells) or any(not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', c) for c in cells): raise ValueError('Invalid W2 mount features')
            out['mount'] = sorted({c if c in fs else 'other' for c in cells})
        elif family in ('disk','mount','rootfs'):
            source = p.get(default, '')
            if not source or ('file' in p and 'volume' in p): raise ValueError('Ambiguous W2 volume')
            managed = re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}:[^\s,]{1,300}', source) is not None
            if family == 'disk':
                if any(k in p and k not in schema for k in ('cache', 'discard', 'media', 'backup', 'replicate', 'ro', 'ssd', 'iothread')):
                    raise ValueError('Unsupported W2 disk option')
                out['source_kind'] = ('empty' if source == 'none' else 'cloudinit' if managed and re.fullmatch(r'[^:]+:(?:cloudinit|vm-[0-9]+-cloudinit)', source) else 'media' if managed and p.get('media') == 'cdrom' else 'managed' if managed else 'device-path' if source.startswith('/dev/') else 'path' if source.startswith('/') else 'unknown')
                for k in ('cache','discard','media'):
                    if k in p and k in schema: out[k] = p[k] if p[k] in schema[k][1:] else 'unknown'
            else:
                out['source_kind'] = 'managed' if managed else 'device' if source.startswith('/dev/') else 'bind' if source.startswith('/') else 'unknown'
                if family == 'rootfs' and 'backup' in p: raise ValueError('Unsupported W2 rootfs option')
                dest = p.get('mp','')
                out['destination_kind'] = 'root' if family == 'rootfs' or dest == '/' else 'other' if dest.startswith('/') else 'unknown'
            if 'size' in p and 'size_bytes' in schema:
                m = re.fullmatch(r'([0-9]{1,16})([KMGTP]?)', p['size'])
                if not m: raise ValueError('Invalid W2 size')
                out['size_bytes'] = _w2_uint(int(m[1])*1024**(' KMGTP'.index(m[2] or ' ')))
        elif family in ('netq','netl'):
            if family == 'netq':
                other_models = ('ne2k_pci', 'ne2k_isa', 'pcnet', 'e1000-82540em', 'e1000-82544gc', 'e1000-82545em')
                aliases = [k for k in models[:-2] + other_models if k in p]
                if len(aliases) > 1 or (aliases and 'model' in p): raise ValueError('Ambiguous W2 NIC model')
                if aliases or 'model' in p:
                    model = aliases[0] if aliases else p['model']
                    out['model'] = model if model in models[:-2] else 'other' if model in other_models else 'unknown'
            elif 'type' in p: out['type'] = 'veth' if p['type'] == 'veth' else 'unknown'
            if 'trunks' in p:
                if family == 'netl' and not re.fullmatch(r'[0-9]+(?:;[0-9]+)*', p['trunks']):
                    raise ValueError('Unqualified LXC trunk syntax')
                out['trunks'] = _w2_ranges(p['trunks'], 1, 4094)
        elif family in ('usb','pci'):
            if 'mapping' in p and 'host' in p: raise ValueError('Ambiguous W2 passthrough')
            host = p.get('host','')
            out['category'] = ('mapped' if 'mapping' in p else 'spice' if family == 'usb' and host == 'spice' else
                'usb-id' if family == 'usb' and re.fullmatch(r'[0-9a-fA-F]{4}:[0-9a-fA-F]{4}', host) else
                'usb-port' if family == 'usb' and re.fullmatch(r'[0-9]+-[0-9]+(?:\.[0-9]+)*', host) else
                'pci-address' if family == 'pci' and re.fullmatch(r'(?:(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(?:\.[0-7])?)(?:;(?:(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(?:\.[0-7])?))*', host) else 'unknown')
        value = out
    if type(value) is not dict or not value or not required <= set(value) or not set(value) <= set(schema):
        raise ValueError('Invalid W2 compound receipt')
    for key, v in value.items():
        spec = schema[key]; mode = spec[0]
        if mode in ('bool','enum','uint'):
            if (mode == 'bool' and type(v) is not bool or mode == 'enum' and (type(v) is not str or v not in spec[1:]) or
                mode == 'uint' and (type(v) is not int or not spec[1] <= v <= spec[2])): raise ValueError('Invalid W2 compound type')
        elif mode == 'ranges': _w2_ranges(v, 1, 4094, normalized=True)
        elif mode == 'version':
            if value['family'] not in ('i440fx','q35','virt') or type(v) is not list or len(v) != 2 or any(type(n) is not int or not 0 <= n <= 999 for n in v): raise ValueError('Invalid W2 machine version')
        elif mode in ('slots','slot'):
            slots = v if mode == 'slots' else [v]
            if type(slots) is not list or not 0 < len(slots) <= 128 or any(not _w2_slot(s) or not s.startswith(('ide','sata','scsi','virtio') if mode == 'slot' else ('ide','sata','scsi','virtio','net')) for s in slots) or len(set(slots)) != len(slots): raise ValueError('Invalid W2 boot slots')
        elif mode == 'legacy':
            if type(v) is not str or not re.fullmatch(r'[acdn]{1,4}', v) or len(set(v)) != len(v): raise ValueError('Invalid W2 legacy boot')
        elif mode == 'fs':
            if type(v) is not list or not 0 < len(v) <= 16 or any(type(x) is not str or x not in fs for x in v) or sorted(set(v)) != v: raise ValueError('Invalid W2 filesystem list')
    return value

# G fixture route: the authority adapter supplies independently identified
# workload root and process evidence. Never derive the root from a PID leaf.
_W2_HARD_CONTROLS = ('cpu.max', 'memory.max', 'memory.swap.max')
_W2_G_DENIED = ('UNQUALIFIED', 'TARGET_CHANGED', 'UNSUPPORTED')


def _w2_g_path(path):
    if type(path) is not str or len(path) > 4096 or not path.startswith('/'):
        raise ValueError('Invalid workload path')
    parts = tuple(path[1:].split('/')) if path != '/' else ()
    if len(parts) > 32 or any(p in ('.', '..') or not re.fullmatch(r'[A-Za-z0-9_.@:-]{1,255}', p) for p in parts):
        raise ValueError('Invalid workload component')
    return parts


def _w2_g_identity(fd):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('Not a workload directory')
    return info.st_dev, info.st_ino


def _w2_g_chain(rootfd, parts):
    """Open only the qualified components relative to a pinned fixture mount."""
    handles = [os.dup(rootfd)]
    try:
        identities = [_w2_g_identity(handles[0])]
        for part in parts:
            handle = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=handles[-1])
            handles.append(handle)
            identity = _w2_g_identity(handle)
            if identity[0] != identities[0][0] or identity in identities:
                raise ValueError('Workload ancestry mismatch')
            identities.append(identity)
        return handles, tuple(identities)
    except BaseException:
        for handle in reversed(handles):
            os.close(handle)
        raise


def _w2_g_member(fd, pid):
    """Check one guarded PID, never return or persist a process list."""
    handle = os.open('cgroup.procs', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(fd).st_dev:
            return False
        data = bytearray()
        while len(data) <= 4096:
            chunk = os.read(handle, 4097-len(data))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > 4096 or not data or not data.endswith(b'\n'):
            return False
        lines = data.splitlines()
        if any(not re.fullmatch(rb'[1-9][0-9]{0,9}', line) or int(line) >= 2**31 for line in lines):
            return False
        return lines.count(str(pid).encode('ascii')) == 1
    finally:
        os.close(handle)


def _w2_g_stamp(rootfd, target, pid, doc):
    keys = {'target', 'authority', 'authority_pid', 'root', 'proc_cgroup', 'proc_stat',
            'boot', 'pidns', 'mntns', 'cgroupns', 'mount_identity', 'mount_root', 'filesystem'}
    if type(doc) is not dict or set(doc) != keys or doc['target'] != target or type(doc['authority_pid']) is not int or doc['authority_pid'] != pid:
        raise ValueError('Workload source mismatch')
    if doc['filesystem'] != 'cgroup2' or doc['mount_root'] != '/':
        raise ValueError('Unqualified hierarchy')
    authority = 'qemu-scope' if target[0] == 'qemu' else 'lxc-limiting-payload'
    if doc['authority'] != authority or doc['mount_identity'] != _w2_g_identity(rootfd):
        raise ValueError('Workload root authority mismatch')
    boot = doc['boot']
    if type(boot) is not str or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot) or boot == '00000000-0000-0000-0000-000000000000':
        raise ValueError('Invalid boot binding')
    if any(type(doc[k]) is not int or not 0 < doc[k] < 2**64 for k in ('pidns', 'mntns', 'cgroupns')):
        raise ValueError('Invalid namespace binding')
    identity = raw._process_stat_identity(doc['proc_stat'])
    if identity is None or identity[0] != pid:
        raise ValueError('Process binding mismatch')
    membership = doc['proc_cgroup']
    if type(membership) is not str or len(membership) > 4096 or not membership.startswith('0::') or membership.count('\n') != 1 or not membership.endswith('\n'):
        raise ValueError('Unsupported membership hierarchy')
    root, member = _w2_g_path(doc['root']), _w2_g_path(membership[3:-1])
    if not root or member[:len(root)] != root:
        raise ValueError('Process outside authoritative workload root')
    # Raw values and path components are transient; no hash or alias is emitted.
    stamp = (boot, doc['pidns'], doc['mntns'], doc['cgroupns'], identity, doc['mount_identity'], root, member)
    return stamp, root, member


def _w2_workload_fixture(rootfd, target, pid, observe):
    """Resolve a fixture root, sample once, rebind all identities afterwards.

    The observer models independent fixed PVE/kernel sources. This is not an
    installed-version source adapter or a real cgroupfs qualification grant.
    No actual host paths, global process scan or worker cgroup mutation.
    """
    denied = {'state': 'UNQUALIFIED', 'fixture_only': True}
    if (type(target) is not tuple or len(target) != 2 or target[0] not in ('qemu', 'lxc') or
            type(target[1]) is not int or not 100 <= target[1] <= 999999999 or type(pid) is not int or not 0 < pid < 2**31):
        return denied
    handles, after_handles = [], []
    sampled = False
    try:
        before_doc = observe()
        if type(before_doc) is dict and before_doc.get('filesystem') in ('cgroup', 'hybrid'):
            return {**denied, 'state': 'UNSUPPORTED'}
        before, root, member = _w2_g_stamp(rootfd, target, pid, before_doc)
        handles, chain = _w2_g_chain(rootfd, member)
        if not _w2_g_member(handles[-1], pid):
            return denied
        sampled = True
        local = _w2_fixture_dirfd_sample(handles[len(root)])
        ancestors = [_w2_fixture_dirfd_sample(handles[i], ancestors=True) for i in range(len(root)-1, -1, -1)]
        after, after_root, after_member = _w2_g_stamp(rootfd, target, pid, observe())
        if before != after or root != after_root or member != after_member:
            return {**denied, 'state': 'TARGET_CHANGED'}
        after_handles, after_chain = _w2_g_chain(rootfd, after_member)
        if chain != after_chain or not _w2_g_member(after_handles[-1], pid):
            return {**denied, 'state': 'TARGET_CHANGED'}
        return {'state': 'SYNTHETIC_BOUND', 'fixture_only': True, 'before_after_match': True,
                'ancestry_complete': True, 'attribution_verified': False, 'ancestor_limits_verified': False,
                'shared_ancestor_quota_dedicated': False, 'memory_events_scope': 'UNKNOWN',
                'local_fields': local, 'ancestor_hard_controls': ancestors}
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return {**denied, "state": "TARGET_CHANGED"} if sampled else denied
    finally:
        for handle in reversed(after_handles + handles):
            os.close(handle)


def _w2_g_field(name, entry):
    """Revalidate a projected fixed control by canonical parser round-trip."""
    if type(entry) is not dict:
        return False
    if entry in ({'state': 'NOT_OBSERVED'}, {'state': 'UNQUALIFIED'}):
        return True
    if set(entry) != {'state', 'value'} or entry['state'] != 'PARSED':
        return False
    v = entry['value']
    if name == 'cpu.max':
        if type(v) is not dict or set(v) != {'quota_usec', 'period_usec'}:
            return False
        text = f"{v['quota_usec']} {v['period_usec']}"
    elif name in ('cpu.stat', 'memory.events'):
        if type(v) is not dict or not v or len(v) > 8:
            return False
        text = '\n'.join(f'{k} {n}' for k, n in v.items())
    elif name.endswith('.pressure'):
        if type(v) is not dict or not v or len(v) > 2:
            return False
        if any(type(row) is not dict or set(row) != {'avg10', 'avg60', 'avg300', 'total'} for row in v.values()):
            return False
        text = '\n'.join(f"{k} avg10={row['avg10']:.2f} avg60={row['avg60']:.2f} avg300={row['avg300']:.2f} total={row['total']}" for k, row in v.items())
    else:
        text = str(v)
    parsed = _w2_cgroup_fixture({name: text})['fields'][name]
    return json.dumps(parsed, sort_keys=True, allow_nan=False) == json.dumps(entry, sort_keys=True, allow_nan=False)


def _w2_g_receipt(doc):
    if type(doc) is not dict or type(doc.get('fixture_only')) is not bool:
        return False
    fixture = doc['fixture_only']
    scope = {} if fixture else {'guest': doc.get('guest'), 'release': doc.get('release')}
    if not fixture and (type(scope['guest']) is not str or type(scope['release']) is not str or (scope['guest'], scope['release']) not in _W2_RELEASES):
        return False
    if doc.get('state') in _W2_G_DENIED:
        return set(doc) == {'state', 'fixture_only'} | set(scope)
    fixed = {'state': 'SYNTHETIC_BOUND' if fixture else 'OBSERVED_RUNTIME', 'fixture_only': fixture, 'before_after_match': True,
             'ancestry_complete': True, 'attribution_verified': not fixture, 'ancestor_limits_verified': False,
             'shared_ancestor_quota_dedicated': False, 'memory_events_scope': 'UNKNOWN', **scope}
    if set(doc) != set(fixed) | {'local_fields', 'ancestor_hard_controls'} or any(doc[k] is not v if type(v) is bool else doc[k] != v for k, v in fixed.items()):
        return False
    fields, ancestors = doc['local_fields'], doc['ancestor_hard_controls']
    if type(fields) is not dict or set(fields) != set(_w2_cgroup_fixture({})['fields']) or type(ancestors) is not list or not 1 <= len(ancestors) <= 32:
        return False
    return all(_w2_g_field(k, v) for k, v in fields.items()) and all(type(row) is dict and set(row) == set(_W2_HARD_CONTROLS) and all(_w2_g_field(k, v) for k, v in row.items()) for row in ancestors)


# Reviewed public source releases, not installed-binary or live authorization.
# Each release is pinned in the MVP03 minimum remaining delivery decision.
_W2_RELEASES = MappingProxyType({
    ('qemu', '8.3.8'): (8, 'qemu-server', '78a0c43e7c6b844d1c4f7ce037ce32c9ed6857cd'),
    ('qemu', '9.0.15'): (9, 'qemu-server', 'e4bf96735f8d9b4a9b1d911ee6420fb1f751f685'),
    ('lxc', '5.2.6'): (8, 'pve-container', 'a0a7cec91c6f57c4ca3b6317ff12a15d2c528177'),
    ('lxc', '6.0.14'): (9, 'pve-container', 'c130ab63bac2e46a6bffab3b84f50c014e02c07a'),
})


def _w2_release_profile(guest, manager, packages, *, node):
    """Match already-sealed E evidence; exact version, not a major-range grant."""
    if guest not in ('qemu', 'lxc') or not _verify_projected_stdout('pve-manager-version', manager, node=node) or not _verify_projected_stdout('packages-deb', packages, node=node):
        return None
    versions = dict(line.split(': ', 1) for line in manager.decode('ascii').splitlines())
    wanted = 'qemu-server' if guest == 'qemu' else 'pve-container'
    found = {}
    for line in packages.decode('ascii').splitlines():
        name, version, arch, status, _ = line.split('\t')
        base = name.split(':', 1)[0]
        if base not in ('pve-manager', wanted):
            continue
        if base in found or status != 'ii ' or arch not in ('amd64', 'all') or name not in (base, base + ':' + arch):
            return None
        found[base] = version
    profile = (guest, found.get(wanted))
    reviewed = _W2_RELEASES.get(profile)
    if reviewed is None or found.get('pve-manager') != versions['pve-manager'] or not versions['pve-manager'].startswith(str(reviewed[0]) + '.'):
        return None
    return profile


def _w2_release_slot(profile, slot):
    if profile not in _W2_RELEASES or not _w2_slot(slot):
        return False
    if profile[0] == 'qemu':
        limits = {'ide': 4, 'sata': 6, 'scsi': 31, 'virtio': 16, 'unused': 256,
                  'numa': 8, 'hostpci': 16, 'usb': 14, 'net': 32, 'efidisk': 1, 'tpmstate': 1}
    else:
        if slot == 'rootfs':
            return True
        # Conservative common LXC subset, not a claim about all supported NICs.
        limits = {'mp': 256, 'net': 10}
    m = re.fullmatch(r'([a-z]+)([0-9]+)', slot)
    return bool(m and m[1] in limits and int(m[2]) < limits[m[1]])


def _w2_release_fields(profile, kind, fields):
    """Validate normalized values against the bounded release-specific slots."""
    if profile not in _W2_RELEASES:
        raise ValueError('Unreviewed W2 package release')
    checked = _w2_scalar_fields(fields, profile[0], kind, normalized=True)
    for key, entry in checked.items():
        if _w2_slot(key) and not _w2_release_slot(profile, key):
            raise ValueError('Unqualified release slot')
        value = entry.get('value')
        if key in ('boot', 'bootdisk') and type(value) is dict:
            slots = value.get('order', [value['slot']] if 'slot' in value else [])
            if any(not _w2_release_slot(profile, slot) for slot in slots):
                raise ValueError('Unqualified release boot slot')
    return checked


def _w2_authority_vector(profile, target):
    """Fixed source candidate for a guarded target; no caller command/path."""
    if (profile not in _W2_RELEASES or type(target) is not tuple or len(target) != 2 or
            target[0] != profile[0] or type(target[1]) is not int or not 100 <= target[1] <= 999999999):
        raise ValueError('Unqualified workload authority target')
    vmid = str(target[1])
    if target[0] == 'qemu':
        return ('/usr/bin/systemctl', 'show', '--no-pager',
                '--property=Id,LoadState,ActiveState,SubState,Slice,ControlGroup', '--', vmid + '.scope')
    # Both reviewed PVE LXC releases implement the limiting (not ns) path.
    return ('/usr/bin/perl', '-MPVE::LXC::Command', '-e',
            'my $p = PVE::LXC::Command::get_cgroup_path($ARGV[0], undef, 1); exit 1 unless defined($p); print "$p\\n";', vmid)


def _w2_authority_path(profile, target, data):
    _w2_authority_vector(profile, target)
    if type(data) is not bytes or not 0 < len(data) <= 4096 or not data.endswith(b'\n'):
        raise ValueError('Unqualified authority response')
    text = data.decode('ascii', 'strict')
    if target[0] == 'qemu':
        expected = {'Id': str(target[1]) + '.scope', 'LoadState': 'loaded',
                    'ActiveState': 'active', 'SubState': 'running', 'Slice': 'qemu.slice'}
        pairs = [line.split('=', 1) for line in text.splitlines()]
        if len(pairs) != 6 or any(len(pair) != 2 for pair in pairs) or len(dict(pairs)) != 6:
            raise ValueError('Ambiguous QEMU scope response')
        fields = dict(pairs)
        path = fields.pop('ControlGroup', None)
        if fields != expected or path != '/qemu.slice/' + str(target[1]) + '.scope':
            raise ValueError('Unqualified QEMU scope')
    else:
        if text.count('\n') != 1:
            raise ValueError('Ambiguous LXC limiting path')
        path = text[:-1]
    if not _w2_g_path(path):
        raise ValueError('Unqualified workload root')
    return path  # M only: no path, digest or alias is a P output


def _w2_read_authority(profile, target, *, end):
    """Read candidate authority inside a future admitted worker; not registered.

    The caller still has to bind proc/mount identity and project before sealing.
    Never invoke from the public CLI or from a Replay verifier.
    """
    argv = _w2_authority_vector(profile, target)
    stamp = _executable_stamp(argv[0])
    data = _guarded_stdout((stamp[0], *argv[1:]), end=end, cap=4096)
    if _executable_stamp(argv[0]) != stamp:
        raise PermissionError('Workload authority executable changed')
    return _w2_authority_path(profile, target, data)


def _w2_kernel_mounts(data, proc_dev, cgroup_dev):
    """Verify the fixed full-root mounts, never infer from a directory name."""
    if type(data) is not str or not 0 < len(data) <= 4096 or not data.endswith('\n'):
        raise ValueError('Unqualified mountinfo bound')
    found, ids, cgroups = {}, set(), 0
    wanted = {'/proc': ('proc', proc_dev), '/sys/fs/cgroup': ('cgroup2', cgroup_dev)}
    for line in data.splitlines():
        left, sep, right = line.partition(' - ')
        cells, tail = left.split(), right.split()
        if (not sep or len(cells) < 6 or len(tail) != 3 or
                not re.fullmatch(r'[1-9][0-9]{0,19}', cells[0]) or
                not re.fullmatch(r'[0-9]+:[0-9]+', cells[2]) or cells[0] in ids):
            raise ValueError('Malformed mountinfo')
        ids.add(cells[0])
        mount, fs = cells[4], tail[0]
        if fs == 'cgroup':
            raise ValueError('Unsupported hybrid hierarchy')
        if fs == 'cgroup2':
            cgroups += 1
        if mount.startswith('/sys/fs/cgroup/'):
            raise ValueError('Nested workload mount')
        if mount not in wanted:
            continue
        expected_fs, dev = wanted[mount]
        major, minor = map(int, cells[2].split(':'))
        if (mount in found or cells[3] != '/' or fs != expected_fs or
                (major, minor) != (os.major(dev), os.minor(dev))):
            raise ValueError('Unqualified kernel mount')
        found[mount] = (int(cells[0]), dev)
    if set(found) != set(wanted) or cgroups != 1:
        raise ValueError('Incomplete kernel mounts')
    return found['/proc'], found['/sys/fs/cgroup']


@contextmanager
def _w2_kernel_dirs(parent, parts):
    """Only called with fixed components and one sealed numeric PID/FD."""
    handles = []
    try:
        current = parent
        for part in parts:
            if part not in ('/', 'proc', 'sys', 'fs', 'cgroup', 'kernel', 'random', 'ns', 'fdinfo') and not re.fullmatch(r'[1-9][0-9]{0,9}', part):
                raise ValueError('Unregistered kernel component')
            handle = os.open(part, FLAGS, dir_fd=current)
            handles.append(handle)
            current = handle
        yield current
    finally:
        for handle in reversed(handles):
            os.close(handle)


def _w2_kernel_text(fd, name):
    if name not in ('mountinfo', 'stat', 'cgroup', 'boot_id') and not re.fullmatch(r'[1-9][0-9]{0,9}', name):
        raise ValueError('Unregistered kernel file')
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(fd).st_dev:
            raise ValueError('Unqualified kernel file')
        data = bytearray()
        while len(data) <= 4096:
            chunk = os.read(handle, 4097-len(data))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > 4096:
            raise ValueError('Kernel file bound')
        return data.decode('utf-8', 'strict')
    finally:
        os.close(handle)


def _w2_kernel_namespaces(pidfd):
    with _w2_kernel_dirs(pidfd, ('ns',)) as nsfd:
        result = []
        for name in ('pid', 'mnt', 'cgroup'):
            match = re.fullmatch(name + r':\[([1-9][0-9]{0,19})\]', os.readlink(name, dir_fd=nsfd))
            if match is None or int(match[1]) >= 2**64:
                raise ValueError('Unqualified namespace identity')
            result.append(int(match[1]))
        return tuple(result)


def _w2_kernel_fd_mount(self_fd, handle):
    with _w2_kernel_dirs(self_fd, ('fdinfo',)) as fdinfo:
        data = _w2_kernel_text(fdinfo, str(handle))
    matches = re.findall(r'^mnt_id:\s*([1-9][0-9]{0,19})$', data, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError('Unqualified mount descriptor')
    return int(matches[0])


def _w2_native_workload_candidate(profile, target, pid, *, end, expected_boot=None):
    """Actual-source adapter called inside the fixed admitted workload worker.

    The proof is unsealable without the fixed worker release binding.
    This function never persists an observation, raw identity or path.
    """
    denied = {'state': 'UNQUALIFIED', 'fixture_only': False}
    if type(pid) is not int or not 0 < pid < 2**31:
        return denied
    try:
        _w2_authority_vector(profile, target)
        with _w2_kernel_dirs(None, ('/',)) as host, _w2_kernel_dirs(host, ('proc',)) as proc, _w2_kernel_dirs(host, ('sys', 'fs', 'cgroup')) as group:
            self_pid = str(os.getpid())
            initial = None

            def observe():
                nonlocal initial
                if time.monotonic() >= end:
                    raise ValueError('Workload deadline')
                with _w2_kernel_dirs(proc, (self_pid,)) as self_fd, _w2_kernel_dirs(proc, ('1',)) as init_fd:
                    mounts = _w2_kernel_mounts(_w2_kernel_text(self_fd, 'mountinfo'), os.fstat(proc).st_dev, os.fstat(group).st_dev)
                    if (_w2_kernel_fd_mount(self_fd, proc), _w2_kernel_fd_mount(self_fd, group)) != (mounts[0][0], mounts[1][0]):
                        raise ValueError('Mount descriptor mismatch')
                    namespaces = _w2_kernel_namespaces(self_fd)
                    if namespaces != _w2_kernel_namespaces(init_fd):
                        raise ValueError('Not the full host namespace')
                    stamp = (mounts, namespaces)
                    if initial is not None and initial != stamp:
                        raise ValueError('Host mount/namespace changed')
                    initial = stamp
                with _w2_kernel_dirs(proc, ('sys', 'kernel', 'random')) as boot_fd:
                    boot = _w2_kernel_text(boot_fd, 'boot_id').removesuffix('\n')
                    if expected_boot is not None and boot != expected_boot:
                        raise ValueError('Workload boot binding changed')
                with _w2_kernel_dirs(proc, (str(pid),)) as target_fd:
                    pidns, mntns, cgroupns = _w2_kernel_namespaces(target_fd)
                    stat_text = _w2_kernel_text(target_fd, 'stat')
                    membership = _w2_kernel_text(target_fd, 'cgroup')
                root = _w2_read_authority(profile, target, end=end)
                return {'target': target, 'authority': 'qemu-scope' if target[0] == 'qemu' else 'lxc-limiting-payload',
                        'authority_pid': pid, 'root': root, 'proc_cgroup': membership, 'proc_stat': stat_text,
                        'boot': boot, 'pidns': pidns, 'mntns': mntns, 'cgroupns': cgroupns,
                        'mount_identity': _w2_g_identity(group), 'mount_root': '/', 'filesystem': 'cgroup2'}

            proof = _w2_workload_fixture(group, target, pid, observe)
            if proof['state'] != 'SYNTHETIC_BOUND':
                return {**denied, 'state': proof['state']}
            # A candidate-only result, explicitly not sealable by _w2_g_receipt.
            # The physical cgroup proof is qualified here; effective allocation
            # and complete ancestor *limit values* are deliberately not asserted.
            return {**proof, 'state': 'OBSERVED_RUNTIME', 'fixture_only': False,
                    'attribution_verified': True}
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, TimeoutError):
        return denied


def _native_w2_workload_worker():
    """Fixed admitted-leaf adapter. Only normalized receipt reaches stdout."""
    if len(sys.argv) != 2:
        raise ValueError("G fixed selector required")
    selector = json.loads(sys.argv[1])
    if type(selector) is not list or len(selector) != 4:
        raise ValueError("G selector malformed")
    profile, target, pid, boot = selector
    if (type(profile) is not list or len(profile) != 2 or type(target) is not list or len(target) != 2 or
            type(pid) is not int or not 0 < pid < 2**31 or type(boot) is not str or str(uuid.UUID(boot)) != boot):
        raise ValueError("G binding malformed")
    profile, target = tuple(profile), tuple(target)
    _w2_authority_vector(profile, target)
    proof = _w2_native_workload_candidate(profile, target, pid, end=time.monotonic()+12, expected_boot=boot)
    proof = {**proof, 'guest': profile[0], 'release': profile[1]}
    if not _w2_g_receipt(proof) or proof['fixture_only'] is not False:
        raise ValueError("G unqualified receipt")
    sys.stdout.buffer.write(json.dumps(proof, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii'))
