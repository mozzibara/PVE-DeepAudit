"""C06 fixed source adapter and R0-R5 private session ledger.

Fixture and admitted Native recording are distinct; replay never executes.
The Native runner is private, not a public CLI or installation grant.
The registered vectors are evidence identities, never caller commands.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace
import fcntl
import hashlib
import json
import os
import re
import stat
from pathlib import Path
import uuid

from . import local_audit as raw, mvp02_local_audit as deep, mvp02_execution as ex
from .admin_readonly_runtime import _NODES, _RESOURCES, _target_path
from .admin_readonly_projection import plan_admin_routes
from .mvp02_scheduler import FairPlan, SessionDeadline, Unit

PROFILE = deep.C06_PLAN
CORE = ("kernel", "cpu", "block-devices", "interfaces", "systemd-units", "pve-version",
        "host-platform", "host-os-release", "device-boot-before", "device-instance-before",
        "host-block-transport", "device-instance-after", "device-boot-after", "host-memory", "pve-node-status")
DETAIL = tuple(dict.fromkeys((*raw.HOST_DOMAIN_REGISTRY, *raw.HOST_EXTRA_REGISTRY,
                             *raw.HOST_INVENTORY_REGISTRY, *raw.HOST_RUNTIME_REGISTRY, "usb-tree", *ex.P2_HOST_VECTORS)))
DEEP = ("pve-storage-config", "pve-backup-jobs", *ex.P3_FIREWALL_UNITS, *raw.HOST_PERSONAL_REGISTRY, *raw.HOST_PERSONAL_EXTENDED_REGISTRY,
        *raw.PERSONAL_USB_IDS, ex.P2_LVM_OPERATION, *ex.P2_MOUNT_IDS, *raw.PERSONAL_BACKUP_IDS, *ex.P3_PVE_PATHS, *(op for op in ex.P3_HOST_VECTORS if op not in ex.P3_FIREWALL_UNITS), ex.P3_NATIVE_PBS, *ex.P3_NIC_IDS)
PAGES = raw.ADAPTIVE_PAGE_IDS
# 512 is now a document-layout threshold, never a target admission limit.
PAGED_INVENTORY_THRESHOLD = 512
# Conservative in-memory plan estimate within the existing 256 MiB soft
# envelope. This is a planning limit, not a measured RSS guarantee.
PLAN_MEMORY_BYTES = 64 * 1024**2
PLAN_UNIT_ESTIMATE = 2048


@dataclass(frozen=True)
class Work:
    unit: Unit
    source: str
    slot: str
    page: int | None = None


def _work(target, generation, stage, source, slot, page=None):
    key = ex._digest([PROFILE, target, generation, source, page])
    return Work(Unit(key, target, generation, stage), source, slot, page)


def _work_specs(plan, selected, external, *, w2_current=False):
    """Finite work sources independent of live generation qualification."""
    for stage, names in ((1, CORE), (2, tuple(n for n in DETAIL if n not in CORE)), (3, DEEP), (4, PAGES)):
        for name in names:
            yield "host", stage, name, name, PAGES.index(name) if name in PAGES else None
    for i, target in enumerate(selected):
        key = target["type"] + ":" + target["vmid"]
        prefix = f"g{i:03d}-"
        for probe in deep._guest_probes(plan, target):
            stage = 1 if probe in (*raw.QGA_DIRECT_PROBES, "kernel", "os") else 3 if probe in (*raw.GUEST_APPLIANCE_REGISTRY, *deep.C06_APP_VECTORS) else 2
            yield key, stage, probe, prefix + probe, raw.DEB_PAGES.index(probe) if probe in raw.DEB_PAGES else None
    for i, target in enumerate(external):
        yield target["type"] + ":" + target["vmid"], 1, "external-config", f"e{i:03d}-config", None
    for i, target in enumerate((*selected, *external)):
        qualified = w2_current is True or (type(w2_current) is frozenset and target["type"] in w2_current)
        for source in (*ex.P3_TARGET_METADATA, *((ex.W2_CURRENT,) if qualified else ()),
                       *((ex.W2_WORKLOAD,) if qualified and i < len(selected) else ())):
            yield target["type"] + ":" + target["vmid"], 3, source, f"x{i:03d}-{source}", None


def build_plan(plan, generations, host_generation, *, route_index=None, w2_current=False):
    """Every discovered target has a disposition; no eight/900/512 cut."""
    selected = deep._guest_selected(plan) if route_index is None else route_index.selected
    external = deep._guest_external_targets(plan) if route_index is None else route_index.external
    return [_work(target, host_generation if target == "host" else generations[target],
                  stage, source, slot, page)
            for target, stage, source, slot, page in _work_specs(plan, selected, external, w2_current=w2_current)]


def _put_rows(ledger, prefix, rows):
    """Bound metadata by both row count and serialized bytes; replay same partition."""
    first, pages, pending, size = 0, 0, [], 0
    for row in rows:
        amount = len(raw._metadata_bytes(row))
        if amount > raw.META_CAP - 1024:
            raise raw.LocalAuditError("C06 paged metadata row exceeds cap")
        if pending and (len(pending) == 128 or size + amount > raw.META_CAP - 1024):
            ledger.put(f"{prefix}-{pages:06d}.json", {"first": first, "end": first+len(pending), "rows": pending})
            first += len(pending)
            pages += 1
            pending, size = [], 0
        pending.append(row)
        size += amount
    if pending:
        ledger.put(f"{prefix}-{pages:06d}.json", {"first": first, "end": first+len(pending), "rows": pending})
        pages += 1
    return pages


@dataclass(frozen=True)
class Dispatch:
    operation: str
    family: str
    argv: tuple[str, ...] | None
    timeout_seconds: int = 30
    unavailable_reason: str | None = None

    def denied(self):
        return replace(self, argv=None)


def _p2_usb_inputs(fd, node):
    def qualified(source, kind):
        state, data = raw._guest_saved(fd, source, ex.SEGMENT)
        if state != "SUCCESS":
            return None
        try:
            if not ex._verify_projected_stdout(kind, data, node=node):
                state, data = ex._project_stdout(kind, data, node=node)
            if state == "SUCCESS" and ex._verify_projected_stdout(kind, data, node=node):
                return data.decode("ascii") if kind == "usb-boot-digest" else json.loads(data)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            pass
        return None
    block = qualified("host-block-transport", "usb-block-topology")
    if block is None:
        return None
    return ex._p2_usb_targets(block, qualified("device-instance-before", "usb-instances"),
        qualified("device-instance-after", "usb-instances"), qualified("device-boot-before", "usb-boot-digest"),
        qualified("device-boot-after", "usb-boot-digest"))


def _p2_mount_inputs(fd, node):
    state, data = raw._guest_saved(fd, "host-mountinfo", ex.SEGMENT)
    if state != "SUCCESS":
        return None
    try:
        state, projected = ex._project_stdout("mountinfo-guard", data, node=node)
        return ex._p2_mount_targets(projected) if state == "SUCCESS" else None
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return None


def _p2_lvm_inputs(fd, node):
    def saved(source, kind):
        state,data=raw._guest_saved(fd,source,ex.SEGMENT)
        if state!="SUCCESS":
            return None
        try:
            if not ex._verify_projected_stdout(kind,data,node=node):
                state,data=ex._project_stdout(kind,data,node=node)
            if state=="SUCCESS" and ex._verify_projected_stdout(kind,data,node=node):
                return data.decode("ascii") if kind=="usb-boot-digest" else json.loads(data)
        except (ValueError,TypeError,UnicodeError,RecursionError):
            return None
    block=saved("host-block-transport","usb-block-topology")
    if block is None:
        return None
    return ex._p2_lvm_selectors({"blockdevices":block["blockdevices"]},
        saved("device-instance-before","usb-instances"),saved("device-instance-after","usb-instances"),
        saved("device-boot-before","usb-boot-digest"),saved("device-boot-after","usb-boot-digest"))


def _p2_lvm_observation(fd,node,*,projected):
    selected=_p2_lvm_inputs(fd,node)
    value=raw._guest_json(fd,ex.P2_LVM_OPERATION,ex.SEGMENT)
    if not selected or value is None:
        return None
    try:
        receipt=ex._p2_lvm_result(value,projected=projected)
        if receipt["devices"]!=sorted(r[0] for r in selected):
            return None
        return receipt
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return None


def _p2_backend_membership(config, stores, lvm, zfs, *, node):
    """Exact declared volid -> typed backend metadata, never live attachment."""
    from .storage_detail_preview import volume_target
    if type(config) is not dict or type(stores) is not list:
        return []
    inventory={r["storage"]:r for r in stores}
    rows=[]
    for slot, value in sorted(config.items()):
        if not re.fullmatch(r"(?:ide|sata|scsi|virtio|unused|mp)[0-9]{1,3}|rootfs|efidisk0|tpmstate0",slot):
            continue
        if type(value) is not str or len(value)>4096:
            continue
        cells=value.split(",")
        selector=cells[0].removeprefix("file=").removeprefix("volume=")
        parsed=volume_target(selector)
        if parsed is None or any(v.startswith(("file=","volume=")) for v in cells[1:]):
            continue
        store_id, volume=parsed
        row={"slot":slot,"storage":store_id,"volume":volume,"state":"BACKEND_UNQUALIFIED",
             "backend_membership_verified":False,"physical_backing_verified":False,"effective_attachment_verified":False,
             "evidence_ids":["pve-storage-config"]}
        rows.append(row)
        store=inventory.get(store_id,{})
        plugin=store.get("type")
        if plugin not in ("lvm","lvmthin","zfspool"):
            continue
        if (store.get("shared",0) not in (0,"0",False) or store.get("disable",0) not in (0,"0",False) or
                ("nodes" in store and node not in store["nodes"].split(","))):
            row["state"]="NONLOCAL_OR_DISABLED_BACKEND"
            continue
        if not re.fullmatch(r"(?:vm|base|subvol)-[1-9][0-9]{2,8}-(?:disk-[0-9]{1,9}|cloudinit)",volume):
            row["state"]="UNSUPPORTED_VOLUME_SELECTOR"
            continue
        if plugin=="zfspool":
            pool=store.get("pool")
            if type(pool) is not str:
                continue
            if any(other is not store and other.get("type")=="zfspool" and type(other.get("pool")) is str and
                   (other["pool"]==pool or other["pool"].startswith(pool+"/") or pool.startswith(other["pool"]+"/")) for other in stores):
                row["state"]="AMBIGUOUS_STORAGE_ALIAS"
                continue
            dataset=pool+"/"+volume
            row["evidence_ids"].append("p2-zfs-properties")
            matches=[r for r in zfs or () if r["name"]==dataset and r["type"]==("filesystem" if volume.startswith("subvol-") else "volume")]
            if len(matches)==1:
                row.update(state="BACKEND_METADATA_MATCH",backend_membership_verified=True)
        else:
            vg=store.get("vgname")
            if type(vg) is not str or (plugin=="lvmthin" and type(store.get("thinpool")) is not str):
                continue
            if any(other is not store and other.get("type") in ("lvm","lvmthin") and other.get("vgname")==vg for other in stores):
                row["state"]="AMBIGUOUS_STORAGE_ALIAS"
                continue
            row["evidence_ids"].append(ex.P2_LVM_OPERATION)
            if lvm is None or lvm["state"]!="CAPTURED":
                continue
            data=lvm["report"]
            group=next((r for r in data["vgs"] if r["name"]==vg and r["complete"]),None)
            lv=next((r for r in data["lvs"] if r["vg"]==vg and r["name"]==volume and r["qualified"]),None)
            if group is not None and lv is not None and (plugin=="lvmthin" and lv["kind"]=="thin-volume" and lv["pool"]==store["thinpool"] or
                    plugin=="lvm" and lv["kind"]=="other" and lv["pool"] is None):
                row.update(state="BACKEND_METADATA_MATCH",backend_membership_verified=True)
    # Duplicate declared volume attachment is ambiguous, even if metadata
    # matches. Never resolve aliases by picking the first row.
    counts=Counter((r["storage"],r["volume"]) for r in rows)
    for r in rows:
        if counts[r["storage"],r["volume"]]>1:
            r.update(state="AMBIGUOUS_VOLUME_REFERENCE",backend_membership_verified=False)
    return rows


def _p3_nic_targets(fd, node):
    # Use only a qualified previously observed host interface inventory.
    # "other" is not proof of physical hardware; the driver reply separately
    # distinguishes PCI/USB/unknown. No carrier or network probe is issued.
    state, data = raw._guest_saved(fd, "ip-links", ex.SEGMENT)
    if state != "SUCCESS":
        return None
    try:
        links = ex._p3_link_rows(json.loads(data, object_pairs_hook=raw._unique_pairs))
        return sorted((r for r in links if r["ifname"] != "lo" and r["linkinfo"]["info_kind"] == "other"), key=lambda r:r["ifindex"])
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return None


def fixed_dispatch(fd, *, node, window, operation, plan=None, route_index=None, w2_fixture=False, w2_native=False):
    """Canonical typed dispatch candidate; never accepts caller argv.

    Preserve the existing reviewed vector generators, saved target guards and
    exact route registry. Resolution alone grants no permission to execute or
    persist real output; configuration and other sensitive routes still need
    their reviewed capture policy and Native admission.
    """
    if window["node"] != node:
        raise raw.LocalAuditError("C06 dispatch node mismatch")
    if operation in (*raw.GUEST_DISCOVERY, "guest-nodes-final", "guest-resources-final"):
        original = operation.removesuffix("-final")
        return Dispatch(operation, "discovery", (_NODES, _RESOURCES)[raw.GUEST_DISCOVERY.index(original)])
    if operation in raw.PERSONAL_USB_IDS:
        target = next((row for row in _p2_usb_inputs(fd, node) or () if row.get("operation") == operation), None)
        vector = None if target is None else ("/usr/bin/python3", "-I", "-B", "-c", ex.USB_HEALTH_PROGRAM,
            json.dumps(target["selector"], separators=(",", ":")))
        return Dispatch(operation, "host", vector)
    if operation == ex.P2_LVM_OPERATION:
        selected = _p2_lvm_inputs(fd,node)
        vector = None if not selected else ("/usr/bin/python3","-I","-B","-c",ex.P2_LVM_PROGRAM,json.dumps(selected,separators=(",",":")))
        return Dispatch(operation,"host",vector)
    if operation in ex.P2_MOUNT_IDS:
        target = next((r for r in _p2_mount_inputs(fd,node) or () if r.get("operation") == operation), None)
        vector = None if target is None else ("/usr/bin/python3", "-I", "-B", "-c", ex.P2_MOUNT_PROGRAM, target["payload"])
        return Dispatch(operation, "host", vector)
    if operation in raw.PERSONAL_BACKUP_IDS:
        # Exact existing guarded helper; selectors come only from sealed
        # source evidence and never from the caller or an arbitrary path.
        targets = raw._storage_artifact_inputs(fd, window, ex.SEGMENT, mounted_local=True)
        target = next((r for r in targets or () if r.get("operation") == operation), None)
        vector = None
        if target is not None:
            payload = json.dumps([target["path"], target["mounts"], raw.BACKUP_ARTIFACT_NAME, raw.BACKUP_ARTIFACT_LIMIT],
                                 sort_keys=True, separators=(",", ":"))
            if len(payload.encode("utf-8")) <= 8192:
                vector = ("/usr/bin/python3", "-I", "-B", "-c", raw.BACKUP_ARTIFACT_PROGRAM, payload)
        return Dispatch(operation, "host", vector)
    if operation in ex.P3_NIC_IDS:
        targets = _p3_nic_targets(fd, node)
        index = int(operation[-2:])
        if targets is None or index >= len(targets):
            return Dispatch(operation, "host", None)
        name = targets[index]["ifname"]
        args = ("-i", name) if "-driver-" in operation else (name,)
        return Dispatch(operation, "host", ("/usr/sbin/ethtool", *args))
    if operation in ex.P3_PVE_PATHS:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", node):
            raise raw.LocalAuditError("Unqualified P3 node")
        return Dispatch(operation, "host", ("/usr/bin/pvesh", "get", ex.P3_PVE_PATHS[operation].format(node=node), "--output-format", "json"))
    if operation in ex.P3_RULE_UNITS:
        source = ex.P3_RULE_UNITS[operation]
        state, data = raw._guest_saved(fd, source, ex.SEGMENT)
        qualified = False
        if state == "SUCCESS":
            for projected in (True, False):
                try:
                    doc = ex._p3_host_metadata(source, data, projected=projected)
                    qualified = doc["LoadState"] == "loaded" and doc["ActiveState"] == "active"
                    break
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    pass
        return Dispatch(operation, "host", ex.P3_HOST_VECTORS[operation] if qualified else None)
    if operation == ex.P3_NATIVE_PBS:
        return Dispatch(operation, "host", ex.P3_PBS_VECTOR)
    if operation in ex.P3_HOST_VECTORS:
        return Dispatch(operation, "host", ex.P3_HOST_VECTORS[operation])
    if operation in ex.P2_HOST_VECTORS:
        return Dispatch(operation, "host", ex.P2_HOST_VECTORS[operation])
    if operation in (*CORE, *DETAIL, *DEEP, *PAGES):
        try:
            vector = raw._fixed_host_vectors(operation, v2=False, window=window)[0]
        except PermissionError:
            vector = None
        return Dispatch(operation, "host", vector)
    if type(plan) is not dict or plan.get("collector_profile") != PROFILE or plan.get("node") != node:
        raise raw.LocalAuditError("C06 guest dispatch requires bound plan")
    metadata = re.fullmatch(r"x(" + deep.C06_SLOT_PATTERN + r")-(p3-snapshot|p3-pending|(?:w2-current-config|w2-workload)(?:-(?:pre|post)-(?:config|status))?)", operation)
    if metadata:
        if route_index is not None and type(route_index) is not deep.C06RouteIndex:
            raise raw.LocalAuditError("Invalid C06 route index")
        fresh = deep._guest_fresh(fd, plan, ex.SEGMENT) if route_index is None else route_index.fresh(fd, plan, ex.SEGMENT)
        selected = deep._guest_selected(plan) if route_index is None else route_index.selected
        external = deep._guest_external_targets(plan) if route_index is None else route_index.external
        index = int(metadata[1])
        all_targets = (*selected, *external)
        if index >= len(all_targets):
            raise raw.LocalAuditError("Unregistered P3 target slot")
        if not fresh:
            return Dispatch(operation, "guest", None)
        target = all_targets[index]
        config_op = f"g{index:03d}-generation-pre-config" if index < len(selected) else f"e{index-len(selected):03d}-config"
        config = raw._guest_json(fd, config_op, ex.SEGMENT)
        if (type(config) is not dict or config.get("lock") not in (None, "") or
                not re.fullmatch(r"[0-9a-f]{40}", str(config.get("digest", ""))) or
                ("vmid" in config and str(config["vmid"]) != target["vmid"])):
            return Dispatch(operation, "guest", None)
        base = _target_path(node, target, "config")
        if metadata[2].startswith(ex.W2_WORKLOAD):
            # Internal evidence identity, not an executable/caller vector.
            if not (w2_fixture or w2_native) or index >= len(selected):
                return Dispatch(operation, "guest", None, unavailable_reason="PROJECTION_UNREVIEWED")
            phase = metadata[2].removeprefix(ex.W2_WORKLOAD)
            if phase:
                return Dispatch(operation, "guest", _target_path(node, target, "status/current" if phase.endswith("-status") else "config"))
            before = raw._guest_guard(fd, plan, target, operation, "pre", ex.SEGMENT)
            initial = raw._guest_guard(fd, plan, target, f"g{index:03d}-generation", "pre", ex.SEGMENT)
            if not raw._guest_same(initial, before):
                return Dispatch(operation, "guest", None)
            return Dispatch(operation, "guest", ("@w2-workload-fixture" if w2_fixture else "@w2-workload-native", node, target["type"], target["vmid"]))
        if metadata[2].startswith(ex.W2_CURRENT):
            if index >= len(selected) and target["state"] != "stopped":
                return Dispatch(operation, "guest", None)
            phase = metadata[2].removeprefix(ex.W2_CURRENT)
            if phase:
                if index >= len(selected):
                    return Dispatch(operation, "guest", None)
                return Dispatch(operation, "guest", _target_path(node, target, "status/current" if phase.endswith("-status") else "config"))
            if index < len(selected):
                before = raw._guest_guard(fd, plan, target, operation, "pre", ex.SEGMENT)
                initial = raw._guest_guard(fd, plan, target, f"g{index:03d}-generation", "pre", ex.SEGMENT)
                if not raw._guest_same(initial, before):
                    return Dispatch(operation, "guest", None)
            return Dispatch(operation, "guest", (*base, "--current", "1"))
        endpoint = metadata[2].removeprefix("p3-")
        return Dispatch(operation, "guest", (*base[:2], base[2].removesuffix("config")+endpoint, *base[3:]))
    if not re.fullmatch(r"(?:g" + deep.C06_SLOT_PATTERN + r"-.+|e" + deep.C06_SLOT_PATTERN + r"-config)", operation):
        raise raw.LocalAuditError("Unregistered C06 guest slot")
    initial = re.fullmatch(r"g(" + deep.C06_SLOT_PATTERN + r")-generation-pre-(config|status)", operation)
    if initial:
        if route_index is not None:
            if type(route_index) is not deep.C06RouteIndex:
                raise raw.LocalAuditError("Invalid C06 route index")
            route_index.fresh(fd, plan, ex.SEGMENT)
        selected = deep._guest_selected(plan) if route_index is None else route_index.selected
        index = int(initial[1])
        if index >= len(selected):
            raise raw.LocalAuditError("Unregistered initial guard slot")
        vector = _target_path(node, selected[index], "config" if initial[2] == "config" else "status/current")
    else:
        vector = deep._guest_expected_argv(fd, plan, operation, ex.SEGMENT, route_index=route_index)
    if vector is not None and not deep._registered_local_guest_argv(vector, c06=True):
        raise raw.LocalAuditError("C06 unregistered fixed guest vector")
    if vector is not None and raw._guest_min_timeout((*raw.RESOURCE_WRAPPER, *vector)) > 30:
        raise raw.LocalAuditError("C06 fixed guest timeout unsupported")
    return Dispatch(operation, "guest", vector)


def production_dispatch(fd, *, node, window, operation, plan=None, route_index=None, w2_fixture=False, w2_native=False):
    """Resolve a production-shaped candidate, not a Native launch grant.

    Only sources with a reviewed pre-persistence projection are eligible.
    Reuse the same plan/target guard resolver, never accept an argv override.
    Unreviewed routes retain an explicit unavailable disposition.
    """
    dispatch = fixed_dispatch(fd, node=node, window=window, operation=operation, plan=plan, route_index=route_index, w2_fixture=w2_fixture, w2_native=w2_native)
    # Native-shaped routes use equivalent existing bounded vectors rather
    # than collecting legacy hostname/free-form log data. No change to v2.
    if operation in ("kernel","kernel-warnings","systemd-units"):
        argv = {"kernel":raw.HOST_CONTROL_REGISTRY["host-platform"],
                "kernel-warnings":ex.P3_HOST_VECTORS["p3-kernel-log"],
                "systemd-units":("/usr/bin/systemctl","list-units","--type=service,timer","--all","--no-legend","--no-pager","--plain")}[operation]
        dispatch = replace(dispatch,argv=argv)
    if operation in ex.HOST_FIREWALL_ALIASES:
        # Require the same sealed backend eligibility as the guarded P3 route.
        guard = None if fd is None else fixed_dispatch(fd,node=node,window=window,operation="p3-nft-rules",plan=plan,route_index=route_index)
        if guard is None or guard.argv is None:
            dispatch=dispatch.denied()
    projection = projection_kind(dispatch)
    if re.fullmatch(r"x" + deep.C06_SLOT_PATTERN + r"-w2-current-config(?:-(?:pre|post)-(?:config|status))?", operation):
        if dispatch.argv is not None and not _w2_capture_guest(fd, dispatch.argv, projection, node=node, fixture=w2_fixture, require_version=True, native=w2_native):
            dispatch = replace(dispatch.denied(), unavailable_reason="PROJECTION_UNREVIEWED")
            projection = None
    if re.fullmatch(r"x" + deep.C06_SLOT_PATTERN + r"-w2-workload(?:-(?:pre|post)-(?:config|status))?", operation):
        # Both G and its guards require the appropriate source profile.
        if dispatch.argv is not None:
            argv, kind = dispatch.argv, projection
            if projection == ex.W2_WORKLOAD:
                argv, kind = _target_path(node, {"type": argv[2], "vmid": argv[3]}, "config"), "guard-config"
            if not _w2_capture_guest(fd, argv, kind, node=node, fixture=w2_fixture, require_version=True, native=w2_native):
                dispatch = replace(dispatch.denied(), unavailable_reason="PROJECTION_UNREVIEWED")
                projection = None
    return (dispatch if projection is not None or dispatch.argv is None else
            replace(dispatch.denied(), unavailable_reason="PROJECTION_UNREVIEWED"), projection)


def projection_kind(dispatch):
    """One projection registry for candidate transport and deterministic replay."""
    operation = dispatch.operation
    if dispatch.argv is None:
        return None
    projection = None
    if dispatch.family == "discovery":
        projection = {"guest-nodes": "nodes", "guest-resources": "resources"}[operation.removesuffix("-final")]
    elif dispatch.family == "host":
        if operation in PAGES:
            return ex.BACKUP_TASK_PROJECTION
        if operation in ex.P3_NIC_IDS:
            return "p3-nic-driver" if "-driver-" in operation else "p3-nic-link"
        projection = {"kernel":"kernel", "systemd-units":"host-unit-runtime", "mdstat":"mdstat-summary",
                      "host-netdev":"netdev-counters", "kernel-warnings":"p3-kernel-log",
                      "host-process-executables":"process-executable-summary",
                      **{op:op for op in ex.HOST_UNIT_KINDS}, **{op:"p3-nft-rules" for op in ex.HOST_FIREWALL_ALIASES},
                      "host-platform": "kernel", "host-os-release": "os-release", "pve-version": "pve-manager-version",
                      "host-memory": "memory", "pve-node-status": "node-status",
                      "cpu": "cpu-topology", "usb-tree": "usb-tree-summary", "personal-zpool-list": "zpool-capacity",
                      **{op: "usb-boot-digest" for op in ("device-boot-before", "device-boot-after")},
                      **{op: "usb-instances" for op in ("device-instance-before", "device-instance-after")},
                      **{source: kind for kind, (source, _) in ex.P2_STORAGE.items()},
                      **{op: op for op in ex.P2_HOST_VECTORS},
                      "personal-zpool-status": "p2-zpool-status", ex.P2_LVM_OPERATION: ex.P2_LVM_OPERATION,
                      "pve-storage-config": "backup-storage-config", "pve-backup-jobs": "backup-jobs",
                      **{op:"backup-artifact" for op in raw.PERSONAL_BACKUP_IDS},
                      **{op:"p2-mount-capacity" for op in ex.P2_MOUNT_IDS},
                      "cluster-status": "cluster-status", "host-packages": "packages-deb",
                      **{op: "usb-health" for op in raw.PERSONAL_USB_IDS},
                      "host-block-transport": "usb-block-topology", "block-devices": "block-topology",
                      "interfaces": "linux-interfaces", "ip-route": "network-ip-route", "ip-links": "p3-links",
                      "bridge-vlan-runtime": "p3-bridge-vlan", **{op: op for op in (*ex.P3_PVE_PATHS, *ex.P3_HOST_VECTORS, ex.P3_NATIVE_PBS)},
                      "host-mountinfo":"mountinfo-guard",
                      **{"host-"+p: "count-linux-"+p for p in ("process-names", "listeners")},
                      **{p: p for p in ("pressure-cpu", "pressure-memory", "pressure-io")},
                      **{"host-"+p: p for p in ("service-files", "service-units", "timer-files", "timer-units")}}.get(operation)
    elif dispatch.family == "guest" and dispatch.argv is not None:
        metadata = re.fullmatch(r"x" + deep.C06_SLOT_PATTERN + r"-(p3-snapshot|p3-pending|w2-current-config|w2-workload)", operation)
        if metadata:
            return metadata[1]
        if re.fullmatch(r"x" + deep.C06_SLOT_PATTERN + r"-(?:w2-current-config|w2-workload)-(?:pre|post)-(?:config|status)", operation):
            return "guard-status" if operation.endswith("-status") else "guard-config"
        if (re.fullmatch(r"e" + deep.C06_SLOT_PATTERN + r"-config", operation) or
                re.fullmatch(r"g" + deep.C06_SLOT_PATTERN + r"-.+-(?:pre|post)-config", operation)):
            projection = "guard-config"
        elif re.fullmatch(r"g" + deep.C06_SLOT_PATTERN + r"-.+-(?:pre|post)-status", operation):
            projection = "guard-status"
        elif re.fullmatch(r"g" + deep.C06_SLOT_PATTERN + r"-capabilities", operation):
            projection = "qga-capabilities"
        elif re.fullmatch(r"g" + deep.C06_SLOT_PATTERN + r"-(kernel|os)-read", operation):
            kind = "kernel" if operation.endswith("-kernel-read") else "os-release"
            if dispatch.argv[:3] == ("/usr/sbin/qm", "guest", "exec"):
                projection = "qga-" + kind
            elif dispatch.argv[:2] == ("/usr/sbin/pct", "exec"):
                projection = kind
        else:
            match = re.fullmatch(r"g" + deep.C06_SLOT_PATTERN + r"-(.+)-read", operation)
            if match:
                probe = match[1]
                vector = dispatch.argv
                remote = vector[:3] == ("/usr/sbin/qm", "guest", "exec")
                if vector[:3] == ("/usr/sbin/qm", "guest", "cmd"):
                    projection = {"qga-get-osinfo": "direct-osinfo", "qga-get-vcpus": "direct-vcpus",
                                  "qga-network-get-interfaces": "count-qga-network-get-interfaces",
                                  "qga-get-fsinfo": "count-qga-get-fsinfo"}.get(probe)
                elif remote or vector[:2] == ("/usr/sbin/pct", "exec"):
                    if probe == "packages" or probe in raw.DEB_PAGES:
                        for tool, kind in (("/usr/bin/dpkg-query", "packages-deb"),
                                           ("/usr/bin/rpm", "packages-rpm"), ("/sbin/apk", "packages-apk"),
                                           ("/usr/local/sbin/pkg-static", "packages-freebsd")):
                            if tool in vector:
                                projection = kind
                                break
                    elif not remote and probe in (*ex.P3_PBS, *ex.P3_UNITS, ex.P3_DOCKER) and vector[4:] == (raw.GUEST_APPLIANCE_REGISTRY.get(probe) or deep.C06_APP_VECTORS.get(probe)):
                        projection = probe
                    elif probe in ("service-files", "service-units", "timer-files", "timer-units"):
                        projection = probe
                    elif remote and probe in deep.C06_FREEBSD_VECTORS and vector[9:] == deep.C06_FREEBSD_VECTORS[probe]:
                        projection = probe if probe.startswith("freebsd-") else "freebsd-" + probe
                    elif probe == "init-kind" and vector[9 if remote else 4:] == deep.C06_INIT_VECTOR:
                        projection = "init-kind"
                    elif probe == "interfaces":
                        projection = "linux-interfaces"
                    elif remote and probe in ("process-names", "listeners") and vector[9:] in (
                            ("/bin/ps", "-ax", "-o", "comm="), ("/usr/bin/sockstat", "-46ln", "-P", "tcp,udp")):
                        projection = "freebsd-" + probe
                    elif probe == raw.GUEST_RUNTIME_PROBE and vector[9 if remote else 4:] == raw.GUEST_RUNTIME_ARGV:
                        projection = "guest-executable-summary"
                    elif probe in ("process-names", "listeners", "mountinfo"):
                        projection = "count-linux-" + probe
                    if projection is not None and remote:
                        projection = "qga-" + (probe if probe in raw.DEB_PAGES else projection)
    return projection


def _w2_fixture_guest(argv, kind):
    # The exact vector, never a caller-provided guest type or a raw value.
    if kind not in ("guard-config", "guard-status", "p3-pending", ex.W2_CURRENT) or type(argv) is not tuple or len(argv) < 3:
        return None
    if argv[:2] != ("/usr/bin/pvesh", "get"):
        return None
    endpoint = {"guard-config": "config", "guard-status": "status/current", "p3-pending": "pending", ex.W2_CURRENT: "config"}[kind]
    suffix = ("--output-format", "json", "--current", "1") if kind == ex.W2_CURRENT else ("--output-format", "json")
    if argv[3:] != suffix:
        return None
    target = re.fullmatch(r"/nodes/[A-Za-z0-9][A-Za-z0-9_.-]{0,127}/(qemu|lxc)/[1-9][0-9]{2,8}/" + endpoint, argv[2])
    return target[1] if target else None


def _w2_saved_release_profile(fd, guest, *, node):
    """Reuse existing private E package evidence; no new package command."""
    if fd is None:
        return None
    version_state, version = raw._guest_saved(fd, "pve-version", ex.SEGMENT)
    package_state, packages = raw._guest_saved(fd, "host-packages", ex.SEGMENT)
    if version_state != "SUCCESS" or package_state != "SUCCESS":
        return None
    return ex._w2_release_profile(guest, version, packages, node=node)


def _w2_status_pid(fd, plan, argv, operation, route_index=None):
    # Runtime gauges require an already-qualified running generation.
    # Initial R0 status is E-only, including on replay of its later files.
    if fd is None or plan is None or operation is None or operation.endswith("-generation-pre-status"):
        return None
    guest = _w2_fixture_guest(argv, "guard-status")
    if guest is None:
        return None
    vmid = argv[2].split("/")[4]
    selected = deep._guest_selected(plan) if route_index is None else route_index.selected
    for i, target in enumerate(selected):
        if (target["type"], target["vmid"]) == (guest, vmid):
            guard = raw._guest_guard(fd, plan, target, f"g{i:03d}-generation", "pre", ex.SEGMENT)
            return guard[1] if guard is not None else None
    return None


def _w2_capture_guest(fd, argv, kind, *, node, fixture, require_version=False, native=False):
    guest = _w2_fixture_guest(argv, kind)
    if guest is None or not argv[2].startswith("/nodes/" + node + "/"):
        return None
    if fixture is True and not require_version and kind != ex.W2_CURRENT:
        return guest  # existing synthetic C/R/P guards precede host version
    if fixture is not True:
        return guest if native is True and _w2_saved_release_profile(fd, guest, node=node) is not None else None
    if fd is None:
        return None
    state, data = raw._guest_saved(fd, "pve-version", ex.SEGMENT)
    if state != "SUCCESS" or not ex._verify_projected_stdout("pve-manager-version", data, node=node):
        return None
    version = dict(line.split(": ", 1) for line in data.decode("ascii").splitlines())["pve-manager"]
    # Synthetic protocol families only, no actual compatibility assertion.
    return guest if re.fullmatch(r"[89]\.[0-9]+\.[0-9]+(?:[-+~.][A-Za-z0-9.+~:-]+)?", version) else None


def _p3_saved(fd, source, kind, *, node, projected):
    state, data = raw._guest_saved(fd, source, ex.SEGMENT)
    if state != "SUCCESS":
        return None
    try:
        if not projected:
            state, data = ex._project_stdout(kind, data, node=node)
        if state == "SUCCESS" and ex._verify_projected_stdout(kind, data, node=node):
            return json.loads(data)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        pass
    return None


def _p3_guest_network(config, links, *, node):
    # No effective guest configuration or connectivity inference. Match only
    # a declared bridge label to a qualified host-side observation.
    if type(config) is not dict or config.get("lock") not in (None, ""):
        return None
    _, projected = ex._project_stdout("guard-config", json.dumps(config).encode(), node=node)
    host = {r["ifname"]: r for r in links or []}
    rows = []
    for slot, value in json.loads(projected).items():
        if not re.fullmatch(r"net[0-9]{1,3}", slot):
            continue
        fields = dict(c.split("=", 1) for c in value.split(","))
        name = fields["bridge"]
        match = host.get(name)
        rows.append({"slot": slot, "bridge": name, "vlan_tag": int(fields["tag"]) if "tag" in fields else None,
                     "firewall_declared": fields.get("firewall"),
                     "bridge_label_observed": match is not None and match["linkinfo"]["info_kind"] == "bridge",
                     "effective_attachment_verified": False, "connectivity_verified": False})
    if len(rows) > 32:
        return None  # no qualified declaration under the bounded slot contract
    return rows



def _w2_native_scope(fd, plan, target, row, guard, *, node, stores, links, blocked):
    """Private report qualification from existing projected C06 evidence only.

    No new capture, source field, raw identifier or effective configuration claim.
    The fixture parser receives only canonical already-allowed volume slots.
    """
    declaration = {"state": "ACCESS_UNAVAILABLE", "evidence_operations": [],
                   "volume_slots": None, "network_slots": None, "slot_inventory_verified": False}
    workload = {"state": "ACCESS_UNAVAILABLE", "running_guard_qualified": False,
                "cgroup_attribution_verified": False, "ancestor_limits_verified": False}
    result = {"declaration": declaration, "workload": workload, "backing_evidence": "ACCESS_UNAVAILABLE",
              "bridge_evidence": "ACCESS_UNAVAILABLE", "pending_evidence": "ACCESS_UNAVAILABLE",
              "snapshot_evidence": "ACCESS_UNAVAILABLE", "current_configuration_verified": False,
              "additional_actual_fields_authorized": False}
    state = row.get("state")
    if blocked or state == "TARGET_CHANGED":
        declaration["state"] = workload["state"] = "TARGET_CHANGED" if state == "TARGET_CHANGED" else "UNKNOWN"
        return result
    config = row.get("pve_configuration", {})
    ops = config.get("evidence_operations", [])
    stopped = state == "GUEST_STOPPED"
    if stopped:
        workload["state"] = "NOT_APPLICABLE"
        qualified = (row.get("p2_volume_membership_scope", {}).get("state") == "DECLARATION_ONLY" and
                     len(ops) == 1 and re.fullmatch(r"e" + deep.C06_SLOT_PATTERN + r"-config", ops[0]))
    else:
        qualified = False
        if (state not in ("UNKNOWN", "ACCESS_UNAVAILABLE") and guard is not None and len(ops) == 2 and
                ops[0].endswith("-pre-config") and ops[1] == ops[0].removesuffix("-pre-config") + "-post-config" and
                config.get("state") in ("OBSERVED", "UNKNOWN")):
            prefix = ops[0].removesuffix("-pre-config")
            before = raw._guest_guard(fd, plan, target, prefix, "pre", ex.SEGMENT)
            after = raw._guest_guard(fd, plan, target, prefix, "post", ex.SEGMENT)
            qualified = raw._guest_same(before, after) and raw._guest_same(after, guard)
            if qualified:
                workload.update(state="BLOCKED_BY_POLICY", running_guard_qualified=True)
    metadata = row.get("p3_pve_metadata", {})
    for field, count in (("pending_evidence", "pending_count"), ("snapshot_evidence", "snapshot_count")):
        if type(metadata.get(count)) is int:
            result[field] = "OBSERVED"
    if not qualified:
        return result
    declaration["evidence_operations"] = ops
    docs = [_p3_saved(fd, op, "guard-config", node=node, projected=True) for op in ops]
    doc = docs[0]
    if (type(doc) is not dict or any(d != doc for d in docs) or doc.get("lock") is not None or
            ("vmid" in doc and doc["vmid"] != int(target["vmid"]))):
        declaration["state"] = "UNQUALIFIED"
        return result
    if "_w2" in doc:
        fields = doc["_w2"]["fields"]
        declaration["typed_fields"] = fields
        result["synthetic_schema_only"] = doc["_w2"]["fixture_only"]
        result["additional_actual_fields_authorized"] = not doc["_w2"]["fixture_only"]
        # The existing host projections prove only canonical selector/bridge
        # metadata. New declarations do not widen that evidence or prove a mount.
        if any(re.fullmatch(r"(?:ide|sata|scsi|virtio|unused|mp)[0-9]{1,3}|rootfs|efidisk0|tpmstate0", k) for k in fields):
            result["backing_evidence_scope"] = "EXISTING_MANAGED_SELECTORS_ONLY"
        if any(k == "rootfs" or k.startswith("mp") for k in fields):
            result["mount_runtime_relation"] = "NOT_APPLICABLE" if stopped else "ACCESS_UNAVAILABLE"
        if any(k.startswith("net") for k in fields):
            result["runtime_attachment_state"] = "NOT_APPLICABLE" if stopped else "ACCESS_UNAVAILABLE"
    if not stopped:
        status_op = ops[1].removesuffix("-config") + "-status"
        status = _p3_saved(fd, status_op, "guard-status", node=node, projected=True)
        if type(status) is dict and "_w2" in status:
            result["runtime_gauges"] = {"evidence_operation": status_op, "fields": status["_w2"]["fields"]}
            result["synthetic_schema_only"] = status["_w2"]["fixture_only"]
            result["additional_actual_fields_authorized"] = not status["_w2"]["fixture_only"]
    pending_ops = metadata.get("evidence_operations", [])
    pending_op = next((op for op in pending_ops if op.endswith("-p3-pending")), None)
    if pending_op:
        pending = _p3_saved(fd, pending_op, "p3-pending", node=node, projected=True)
        if pending is not None and any("_w2" in item for item in pending):
            result["pending_typed"] = {"evidence_operation": pending_op, "configuration_consistency_verified": False,
                                       "rows": [item["_w2"] for item in pending if "_w2" in item]}
            result["synthetic_schema_only"] = next(item["_w2"]["fixture_only"] for item in pending if "_w2" in item)
            result["additional_actual_fields_authorized"] = not result["synthetic_schema_only"]
    volume = {k: v for k, v in doc.items() if re.fullmatch(
        r"(?:ide|sata|scsi|virtio|unused|mp)[0-9]{1,3}|rootfs|efidisk0|tpmstate0", k)}
    if len(volume) > 128:
        declaration["state"] = "DEFERRED_SIZE_LIMIT"
        return result
    slots = ex._w2_declared_fixture(volume, target["type"])["slots"]
    network = row.get("p3_network_declaration")
    declaration.update(state="DECLARATION_ONLY" if stopped else "GUARDED_DECLARATION_ONLY",
                       volume_slots=slots,
                       network_slots=None if network is None else [
                           {"slot": r["slot"], "vlan_tag": r["vlan_tag"], "firewall": None if r["firewall_declared"] is None
                            else ex._w2_switch(r["firewall_declared"])} for r in network])
    # An empty projection never establishes the absence of a device. Missing
    # host sources never establish an absent backend or bridge.
    members = row.get("p2_volume_membership")
    if slots and type(stores) is list and members:
        result["backing_evidence"] = ("METADATA_MATCH_ONLY" if all(r["backend_membership_verified"] for r in members)
                                      and {r["slot"] for r in members} == set(slots)
                                      and all(v["state"] == "DECLARED" for v in slots.values()) else "PARTIAL")
    elif not slots:
        result["backing_evidence"] = "NOT_OBSERVED"
    if network and links is not None:
        result["bridge_evidence"] = "LABEL_MATCH_ONLY" if all(r["bridge_label_observed"] for r in network) else "PARTIAL"
    elif network == []:
        result["bridge_evidence"] = "NOT_OBSERVED"
    return result


def _source_sha():
    return ex._digest([hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), deep._source_digest(), ex._source_digest(),
        *[hashlib.sha256(Path(__file__).with_name(n).read_bytes()).hexdigest()
          for n in ("admin_readonly_runtime.py", "admin_readonly_projection.py", "command.py")]])


class PressureRate:
    """Conservative candidate policy for normalized synthetic pressure samples.

    Percent values are basis points; load is per logical CPU. No kernel
    sampling or production threshold calibration is implied by this class.
    """
    fields = frozenset({"memory_kib", "cpu_psi", "memory_psi", "io_psi", "cpu_busy", "load_per_cpu"})

    def __init__(self):
        self.rate, self.low_since, self.last = 25, None, None

    def decide(self, sample, elapsed):
        if type(elapsed) is not int or elapsed < 0 or (self.last is not None and elapsed < self.last):
            raise raw.LocalAuditError("C06 pressure clock invalid")
        if self.last is not None and elapsed - self.last > 15 * ex.NS:
            self.low_since = None
        self.last = elapsed
        if (type(sample) is not dict or set(sample) != self.fields or
                any(type(v) is not int or v < 0 for v in sample.values()) or
                any(sample[k] > 10000 for k in ("cpu_psi", "memory_psi", "io_psi", "cpu_busy")) or
                sample["memory_kib"] < 768 * 1024 or sample["memory_psi"] >= 500 or sample["io_psi"] >= 500):
            self.low_since = None
            return 0
        if sample["cpu_psi"] >= 2000 or sample["cpu_busy"] >= 8500 or sample["load_per_cpu"] >= 10000:
            self.rate, self.low_since = 10, None
        elif self.rate == 10:
            if self.low_since is None:
                self.low_since = elapsed
            if elapsed - self.low_since >= 30 * ex.NS:
                self.rate, self.low_since = 25, None
        return self.rate


class CollectionStop(raw.LocalAuditError):
    """A controlled stop before the next operation, not a crash recovery."""


STOP_REASONS = frozenset({"STORAGE_LIMIT", "RESOURCE_PRESSURE", "COLLECTION_CUTOFF",
                          "BATCH_ADMISSION_LIMIT", "PLAN_STORAGE_LIMIT", "PLAN_MEMORY_LIMIT",
                          "INVENTORY_CAPTURE_LIMIT", "CAPTURE_SESSION_STOP", "INVENTORY_UNVERIFIED"})


@dataclass(frozen=True)
class ProjectedFixtureFailure:
    """Synthetic outcome only, never a real worker or admission receipt."""
    reason: str


@dataclass(frozen=True)
class W2WorkloadFixture:
    """An already-open disposable mount and observer; never Native input."""
    rootfd: int
    observe: object


class Ledger:
    """Append-only private segmented capture, or strict read-only replay."""
    def __init__(self, fd, fixtures=None, *, budget=None, boundary=None, check=None, deadline=None, pressure_samples=None, pressure_enabled=False, delegated=False, kernel_pressure=False,
                 fixed_platform=False, window=None, projected=False, native=None, recording=None):
        self.recording = fixtures is not None if recording is None else recording
        self.native = native
        if type(self.recording) is not bool or (native is None and self.recording != (fixtures is not None)):
            raise raw.LocalAuditError("C06 recording mode mismatch")
        if native is not None:
            if fixtures is not None or not projected or not delegated or not kernel_pressure or fixed_platform:
                raise raw.LocalAuditError("Native C06 cannot consume fixture bytes")
            if self.recording:
                from .mvp02_admission import require_active
                require_active(native, deadline)
                if type(boundary) is not ex.Leaf or not boundary.enforced or budget is None or budget.deadline is not deadline:
                    raise raw.LocalAuditError("Native C06 requires the admitted bounded leaf")
        self.route_plan = self.route_index = None
        self.native_elapsed_end = 0
        self.fd, self.fixtures, self.budget, self.boundary = fd, fixtures, budget, boundary
        self.check = check or (lambda: None)
        self.files, self.sequence, self.used, self.stored, self.chain = set(), 0, 0, 0, "0" * 64
        self.calls, self.results = Counter(), {}
        self.deadline = deadline or SessionDeadline(clock_ns=lambda: 0)
        self.batch_first, self.batch_count, self.batch_chain = 0, 0, "0" * 64
        self.batch_start = 0
        self.cpu_end = None
        self.work, self.completed, self.active = (), {}, None
        self.discovered = None
        self.discovery_targets = ()
        self.paged = False
        self.assignment_pages, self.assigned_sources, self.plan_pages = 0, None, 0
        self.finalization_reserve = 0
        self.active_sequence = 0
        self.pressure_samples, self.pressure_enabled = pressure_samples, pressure_enabled
        self.pressure_rate, self.delegated = PressureRate(), delegated
        self.kernel_pressure = kernel_pressure
        self.fixed_platform, self.window = fixed_platform, window
        self.projected, self.last_outcome, self.last_evidence = projected, None, None
        self.active_terminal = None
        self.pressure_sampler = ex.KernelPressureSampler() if kernel_pressure and self.recording else None
        self.stop_record = None
        if fixtures is None:
            try:
                self.stop_record = raw._meta(fd, "stop.json")
            except FileNotFoundError:
                pass

    def report_binding(self):
        if self.native is None:
            return {"profile": PROFILE, "fixture_only": True, "actual_pve": False}
        from .mvp02_admission import native_result_binding
        return native_result_binding(self.native, self.discovered is not None)

    def checkpoint(self, *, force=False):
        if self.sequence == self.batch_first:
            return
        name = f"batch-{self.sequence:06d}.json"
        if not self.recording:
            try:
                doc = raw._meta(self.fd, name)
            except FileNotFoundError:
                if force or self.sequence - self.batch_first >= ex.Policy().batch_units:
                    raise raw.LocalAuditError("C06 checkpoint missing")
                return
        elif force or self.sequence - self.batch_first >= ex.Policy().batch_units:
            measured = self.budget is not None and self.boundary.enforced
            if measured:
                self.budget.sample(self.boundary.usage())
            doc = {"first": self.batch_first, "end": self.sequence, "index": self.batch_count,
                   "record_chain": self.chain, "previous_checkpoint": self.batch_chain,
                   "elapsed_start_ns": self.batch_start, "elapsed_end_ns": self.deadline.elapsed_ns(),
                   "cpu_start_usec": self.budget.base if measured else None,
                   "cpu_end_usec": self.budget.last if measured else None}
        else:
            return
        fixed = {"first": self.batch_first, "end": self.sequence, "index": self.batch_count,
                 "record_chain": self.chain, "previous_checkpoint": self.batch_chain,
                 "elapsed_start_ns": self.batch_start}
        if (type(doc) is not dict or set(doc) != set(fixed) | {"elapsed_end_ns", "cpu_start_usec", "cpu_end_usec"}
                or raw._metadata_bytes({k: doc.get(k) for k in fixed}) != raw._metadata_bytes(fixed)
                or not 0 < self.sequence - self.batch_first <= ex.Policy().batch_units
                or type(doc["elapsed_end_ns"]) is not int
                or not self.batch_start <= doc["elapsed_end_ns"] <= 86_400 * ex.NS
                or doc["elapsed_end_ns"] - self.batch_start > ex.Policy().batch_ns):
            raise raw.LocalAuditError("C06 checkpoint binding mismatch")
        a, b = doc["cpu_start_usec"], doc["cpu_end_usec"]
        if (a is None) != (b is None) or (a is not None) != self.delegated or (a is not None and
                (type(a) is not int or type(b) is not int or not 0 <= a <= b
                 or b - a >= ex.Policy().hard_usec or (self.cpu_end is not None and a != self.cpu_end))):
            raise raw.LocalAuditError("C06 checkpoint CPU record mismatch")
        self.put(name, doc)
        self.batch_chain = ex._chain(self.batch_chain, doc)
        self.batch_first, self.batch_count = self.sequence, self.batch_count + 1
        self.batch_start, self.cpu_end = doc["elapsed_end_ns"], b
        if self.budget is not None:
            self.budget.rollover(self.boundary.usage())

    def stop(self, op, reason):
        if reason not in STOP_REASONS:
            raise raw.LocalAuditError("Unknown C06 stop reason")
        self.checkpoint(force=True)
        self.put("stop.json", {"operation": op, "sequence": self.sequence, "reason": reason,
                                "record_chain": self.chain})
        raise CollectionStop(reason)

    def kernel_admission(self, op, name):
        # During replay consume recorded normalized observations, not the
        # verifier's own host. Native recording uses the same bounded sampler.
        trace = []
        if not self.recording:
            try:
                record = raw._meta(self.fd, name)
            except FileNotFoundError:
                return False
            samples = record.get("samples")
            if type(samples) is not list or not 1 <= len(samples) <= 61:
                raise raw.LocalAuditError("Invalid kernel pressure trace")
        else:
            samples = None
        start = None
        waiting = False
        for index in range(61):
            if samples is None:
                elapsed = self.deadline.elapsed_ns()
                sampled_at, sample = self.pressure_sampler.sample(elapsed)
            else:
                if index >= len(samples):
                    raise raw.LocalAuditError("Incomplete kernel pressure trace")
                row = samples[index]
                if type(row) is not dict:
                    raise raw.LocalAuditError("Invalid kernel pressure row")
                elapsed, sampled_at, sample = row.get("elapsed_ns"), row.get("sampled_at_ns"), row.get("sample")
            if (type(elapsed) is not int or type(sampled_at) is not int or
                    not 0 <= sampled_at <= elapsed <= 82_800 * ex.NS or elapsed-sampled_at >= 15 * ex.NS or
                    (trace and elapsed - trace[-1]["elapsed_ns"] < 15 * ex.NS)):
                raise raw.LocalAuditError("Kernel pressure timing mismatch")
            if start is None:
                start = elapsed
            rate = self.pressure_rate.decide(sample, elapsed)
            trace.append({"elapsed_ns": elapsed, "sampled_at_ns": sampled_at, "sample": sample,
                          "requested_rate": rate})
            policy = ex.Policy()
            if index == 0 and not rate and self.sequence != self.batch_first:
                # Close committed work before waiting; replay sees the same
                # first zero-rate sample and consumes this checkpoint first.
                self.checkpoint(force=True)
            # Pressure wait is bounded by both its own limit and the current
            # batch, including the reservation for a command and cleanup.
            remaining = min(policy.pressure_ns - (elapsed-start), 82_800 * ex.NS - elapsed,
                            self.batch_start + policy.batch_ns - elapsed
                            - policy.command_ns - policy.term_ns - policy.kill_ns)
            if rate or remaining < 15 * ex.NS or index == 60:
                break
            if samples is None:
                if not waiting:
                    ex._notify_progress("W")
                    waiting = True
                self.check()
                ex._notify_progress()
                ex.time.sleep(15)
        if waiting:
            ex._notify_progress("E")
        expected = {"operation": op, "samples": trace, "requested_rate": rate,
                    "kernel_readback_recorded": self.delegated and rate != 0, "synthetic_sample": False}
        if self.recording and rate and self.delegated:
            self.boundary.set_rate(rate)
        self.put(name, expected)
        if not rate:
            self.stop(op, "RESOURCE_PRESSURE")
        return True

    def pressure(self, op):
        name = f"pressure-{self.sequence:06d}.json"
        if self.kernel_pressure:
            return self.kernel_admission(op, name)
        if not self.recording:
            try:
                doc = raw._meta(self.fd, name)
            except FileNotFoundError:
                return False
            if not self.pressure_enabled:
                raise raw.LocalAuditError("Unexpected pressure sample")
            sample, elapsed = doc["sample"], doc["elapsed_ns"]
        else:
            sample = self.pressure_samples.get(self.sequence)
            elapsed = self.deadline.elapsed_ns()
        rate = self.pressure_rate.decide(sample, elapsed)
        expected = {"operation": op, "sample": sample, "elapsed_ns": elapsed,
                    "requested_rate": rate, "kernel_readback_recorded": self.delegated and rate != 0,
                    "synthetic_sample": True}
        if self.recording and rate and self.delegated:
            self.boundary.set_rate(rate)
        self.put(name, expected)
        if not rate:
            self.stop(op, "RESOURCE_PRESSURE")
        return True

    def available(self):
        # Keep a separate conservative budget for plan/disposition metadata
        # and the partial-report receipt; never consume it as raw output.
        return ex._space(self.fd, ex.Policy(), self.stored, reserve=self.finalization_reserve)

    def admission(self, op, argv):
        if not self.recording:
            pressure_recorded = self.pressure(op)
            if self.stop_record is not None and self.stop_record.get("sequence") == self.sequence:
                if self.stop_record.get("operation") != op:
                    raise raw.LocalAuditError("C06 stop operation mismatch")
                self.stop(op, self.stop_record.get("reason"))
            self.checkpoint()
            if self.pressure_enabled and not pressure_recorded and raw._meta(self.fd, op + ".result.json")["streams"]:
                raise raw.LocalAuditError("C06 pressure record missing")
            return None
        if self.deadline.remaining_ns(collection=True) == 0:
            self.stop(op, "COLLECTION_CUTOFF")
        if self.used >= ex.RAW_CAP or self.available() <= 0:
            self.stop(op, "STORAGE_LIMIT")
        if self.budget is None or argv is None or (self.native is None and self.fixtures.get(argv) is None and not (self.fixed_platform and op == "host-platform")):
            return None
        if not self.kernel_pressure and not ex._memory_ready():
            self.stop(op, "RESOURCE_PRESSURE")
        if self.pressure_enabled:
            self.pressure(op)
        if self.deadline.remaining_ns(collection=True) == 0:
            self.stop(op, "COLLECTION_CUTOFF")
        duration = self.budget.admit(self.boundary.usage())
        if not duration:
            if self.sequence == self.batch_first:
                self.stop(op, "BATCH_ADMISSION_LIMIT")
            self.checkpoint(force=True)
            duration = self.budget.admit(self.boundary.usage())
        if not duration:
            self.stop(op, "BATCH_ADMISSION_LIMIT")
        return duration

    def put(self, name, doc):
        encoded = raw._metadata_bytes(doc)
        if len(encoded) > raw.META_CAP:
            raise raw.LocalAuditError("C06 metadata cap")
        doc = json.loads(encoded)
        self.check()
        if name in self.files:
            raise raw.LocalAuditError("Duplicate ledger record")
        # Normalize exactly as before (including JSON object keys), then
        # reuse the same canonical bytes for accounting, replay and chaining.
        encoded = raw._metadata_bytes(doc)
        charge = ((len(encoded) + 4095) // 4096) * 4096 + 4096
        if self.stored + charge > ex.DISK_CAP:
            if self.recording:
                raise ex.StorageInterrupted("C06 ledger storage limit during publication")
            raise raw.LocalAuditError("C06 ledger storage limit")
        if not self.recording:
            if raw._metadata_bytes(raw._meta(self.fd, name)) != encoded:
                raise raw.LocalAuditError("C06 ledger replay mismatch")
        else:
            fs = os.fstatvfs(self.fd)
            reserve = max(2 * 1024**3, fs.f_blocks * fs.f_frsize // 10)
            if raw._free(self.fd) - charge < reserve:
                raise ex.StorageInterrupted("C06 ledger reserve exhausted during publication")
            raw._publish(self.fd, name, doc)
        self.files.add(name)
        self.stored += charge
        self.chain = hashlib.sha256((self.chain + hashlib.sha256(encoded).hexdigest()).encode("ascii")).hexdigest()
        # Only newly committed or independently compared records qualify.
        # A start marker or pressure heartbeat alone does not.
        if not name.endswith(".start.json") and not name.startswith("pressure-"):
            ex._notify_progress("P")

    def _projected_call(self, dispatch):
        """Shared projected ledger with explicit fixture, Native and replay modes.

        Native recording requires the consumed active Context and an owned
        leaf. Fixture bytes cannot enter that mode; replay never launches.
        """
        op, argv = dispatch.operation, dispatch.argv
        kind = projection_kind(dispatch)
        w2_guest = _w2_capture_guest(self.fd, argv, kind, node=self.window["node"], fixture=self.native is None, native=self.native is not None)
        if self.native is not None and kind == "guard-status" and _w2_status_pid(self.fd, self.route_plan, argv, op, self.route_index) is None:
            w2_guest = None
        # Only previously completed operations qualify. Replay must not use
        # later package evidence to retroactively qualify the initial guards.
        w2_release = (_w2_saved_release_profile(self.fd, w2_guest, node=self.window["node"])
                      if w2_guest and all(self.results.get(op, {}).get("state") == "SUCCESS"
                                          for op in ("pve-version", "host-packages")) else None)
        actual = self.fixed_platform and op == "host-platform" and argv is not None
        remote = argv is not None and argv[:3] == ("/usr/sbin/qm", "guest", "exec")
        duration = self.admission(op, argv)
        start = {"operation": op, "sequence": self.sequence, "argv": list(argv) if argv is not None else None,
                 "dispatch_family": dispatch.family, "timeout_seconds": dispatch.timeout_seconds,
                 "transport": "registered-native-v3" if self.native is not None else "registered-platform-fixture" if actual else "projected-synthetic-fixture",
                 "projection_kind": kind, "unavailable_reason": dispatch.unavailable_reason}
        if self.native is not None:
            elapsed = self.deadline.elapsed_ns() if self.recording else raw._meta(self.fd, op + ".start.json")["elapsed_start_ns"]
            if type(elapsed) is not int or not self.native_elapsed_end <= elapsed < 82_800 * ex.NS:
                raise raw.LocalAuditError("Native capture start outside cutoff")
            start.update(elapsed_start_ns=elapsed, session=self.native["session"],
                         source_sha256=ex._digest([self.native["registry_sha256"], dispatch.family, op, start["argv"]]))
        self.put(op + ".start.json", start)
        self.sequence += 1
        if not self.recording:
            record = raw._meta(self.fd, op + ".capture.json")
            result = raw._meta(self.fd, op + ".result.json")
        else:
            streams, provenance = {}, None
            if self.native is not None:
                if argv is None:
                    capture = {"state": "PARTIAL", "reason": dispatch.unavailable_reason or "ACCESS_UNAVAILABLE",
                               "returncode": None, "released": False, "host_containment_verified": False, "streams": {}}
                else:
                    if not duration:
                        raise raw.LocalAuditError("Native capture admission denied")
                    transport = ex._capture_registered_candidate(self.fd, node=self.window["node"], window=self.window,
                        operation=op, plan=self.route_plan, route_index=self.route_index, expected_dispatch=dispatch,
                        boundary=self.boundary, budget=self.budget, duration_ns=duration,
                        cap=min(ex.OUTPUT_CAP, ex.RAW_CAP-self.used, self.available()), check=self.check,
                        stored=self.stored, reserve=self.finalization_reserve, admission=self.native)
                    if transport["dispatch"] != dispatch or transport["projection_kind"] != kind:
                        raise raw.LocalAuditError("Native capture dispatch mismatch")
                    capture = transport["capture"]
                streams = {k: {**v, "discarded_bytes": 0} for k,v in capture["streams"].items()}
                provenance = capture.get("projection")
            elif actual:
                if not duration or not self.boundary.enforced:
                    raise raw.LocalAuditError("Registered fixture requires bounded delegation")
                transport = ex._capture_registered_candidate(self.fd, node=self.window["node"], window=self.window,
                    operation=op, plan=None, boundary=self.boundary, budget=self.budget, duration_ns=duration,
                    cap=min(ex.OUTPUT_CAP, ex.RAW_CAP-self.used, self.available()), check=self.check,
                    stored=self.stored, reserve=self.finalization_reserve)
                capture = transport["capture"]
                if transport["dispatch"] != dispatch or transport["projection_kind"] != kind:
                    raise raw.LocalAuditError("Registered capture dispatch mismatch")
                streams = {k: {**v, "discarded_bytes": 0} for k,v in capture["streams"].items()}
                provenance = capture.get("projection")
            else:
                value = self.fixtures.get(argv) if argv is not None and kind is not None else None
                if type(value) is tuple:
                    i = self.calls[argv]
                    value = value[min(i, len(value)-1)] if value else None
                self.calls[argv] += 1
                if kind == ex.W2_WORKLOAD and value is not None:
                    if type(value) is not W2WorkloadFixture or argv[0] != "@w2-workload-fixture":
                        raise raw.LocalAuditError("G requires a workload fixture, not caller bytes")
                    target = {"type": argv[2], "vmid": argv[3]}
                    before = raw._guest_guard(self.fd, self.route_plan, target, op, "pre", ex.SEGMENT)
                    if before is None:
                        raise raw.LocalAuditError("G requires sealed running guard")
                    sample = ex._w2_workload_fixture(value.rootfd, (argv[2], int(argv[3])), before[1], value.observe)
                    # Only normalized P values enter the ledger/provenance.
                    # No identity/path/PID-list bytes or their hashes are retained.
                    value = json.dumps(sample, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
                capture = {"state": "PARTIAL", "reason": dispatch.unavailable_reason or "ACCESS_UNAVAILABLE", "returncode": None,
                           "released": False, "host_containment_verified": False, "remote_completion_verified": False}
                if type(value) is ProjectedFixtureFailure:
                    reason = value.reason
                    if reason not in ("TIMEOUT", "OUTPUT_LIMIT", "STORAGE_LIMIT", "CGROUP_LIMIT_DRIFT", "COMMAND_COMPLETE", "TOOL_MISSING"):
                        raise ValueError("Unregistered synthetic failure")
                    capture.update(reason=reason, released=reason != "TOOL_MISSING",
                                   host_containment_verified=reason != "TOOL_MISSING",
                                   returncode=7 if reason == "COMMAND_COMPLETE" else None,
                                   state="COMMAND_FAILED" if reason == "COMMAND_COMPLETE" else "PARTIAL")
                elif value is not None:
                    if type(value) is not bytes:
                        raise ValueError("Invalid projected fixture output")
                    if len(value) > ex.PROJECTION_CAP:
                        capture.update(reason="OUTPUT_LIMIT", released=True, host_containment_verified=True)
                    else:
                        try:
                            state, qualified = (ex._w2_typed_projection(kind, value, node=self.window["node"], guest=w2_guest, fixture_only=True, release=w2_release)
                                                if w2_guest else ex._project_stdout(kind, value, node=self.window["node"]))
                            if state == "SUCCESS" and kind in ("guard-config","guard-status",ex.W2_CURRENT):
                                target = re.fullmatch(r"/nodes/[^/]+/(?:lxc|qemu)/([1-9][0-9]{2,8})/(?:config|status/current)", argv[2])
                                doc = json.loads(qualified)
                                if target is None or ("vmid" in doc and doc["vmid"] != int(target[1])):
                                    raise ValueError("Projected guard target mismatch")
                        except (ValueError, UnicodeError, TypeError, RecursionError):
                            state, qualified = "PARSE_FAILED", b""
                        capture.update(reason="PROJECTION_REJECTED", released=True,
                                       host_containment_verified=True, returncode=0)
                        if state == "SUCCESS":
                            cap = min(ex.OUTPUT_CAP, ex.RAW_CAP-self.used, self.available())
                            if len(qualified) > cap:
                                capture["reason"] = "STORAGE_LIMIT"
                            else:
                                capture.update(state="OBSERVED", reason="COMMAND_COMPLETE",
                                               remote_completion_verified=remote and ex._qga_exec_projection(kind))
                                for name, data in (("stdout", qualified), ("stderr", b"")):
                                    sink = raw._SegmentSink(self.fd, op+"."+name, ex.SEGMENT)
                                    try:
                                        sink.append(data)
                                        sink.finish()
                                    finally:
                                        sink.close()
                                    streams[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                                     "parts": sink.parts, "discarded_bytes": 0}
                        provenance = {"kind": kind, "state": state, "input_stdout_bytes": len(value),
                                      "input_stderr_bytes": 0, "input_stdout_sha256": hashlib.sha256(value).hexdigest(),
                                      "projected_stdout_sha256": streams.get("stdout",{}).get("sha256", hashlib.sha256(b"").hexdigest()),
                                      "source_bytes_retained": False}
            keys = ("state", "reason", "returncode", "released", "host_containment_verified")
            evidence = {k: capture[k] for k in keys}
            evidence["remote_completion_verified"] = capture.get("remote_completion_verified", False)
            outcome = ex.production_failure(evidence, family=dispatch.family, remote=remote)
            record = {"fixture_only": self.native is None, "transport": start["transport"], "evidence": evidence,
                      "projection": provenance, "outcome": outcome}
            result = {"operation": op, "argv_sha256": raw._argv_digest(argv) if argv is not None and evidence["released"] else None,
                      "state": outcome["state"], "returncode": evidence["returncode"],
                      "execution_uncertain": outcome["execution_uncertain"], "streams": streams}
            if self.native is not None:
                record.update(elapsed_end_ns=self.deadline.elapsed_ns(), source_sha256=start["source_sha256"])
        # Recompute mapping from the sealed outcome, not a saved PASS
        # label. This is not independent proof of unretained source bytes.
        if (type(record) is not dict or set(record) != {"fixture_only","transport","evidence","projection","outcome"} | ({"elapsed_end_ns", "source_sha256"} if self.native is not None else set())
                or record["fixture_only"] is not (self.native is None) or record["transport"] != start["transport"]):
            raise raw.LocalAuditError("Projected capture record mismatch")
        if self.native is not None and (record["source_sha256"] != start["source_sha256"] or
                type(record["elapsed_end_ns"]) is not int or not start["elapsed_start_ns"] <= record["elapsed_end_ns"] <= 86_400 * ex.NS):
            raise raw.LocalAuditError("Native capture timing or source binding mismatch")
        if self.native is not None:
            self.native_elapsed_end = record["elapsed_end_ns"]
        evidence = record["evidence"]
        if (type(evidence) is not dict or set(evidence) != {"state","reason","returncode","released","host_containment_verified","remote_completion_verified"}
                or evidence["state"] not in ("OBSERVED","COMMAND_FAILED","PARTIAL","UNCERTAIN_EXECUTION")
                or any(type(evidence[k]) is not bool for k in ("released","host_containment_verified","remote_completion_verified"))
                or (evidence["returncode"] is not None and type(evidence["returncode"]) is not int)
                or (argv is None and evidence["released"])):
            raise raw.LocalAuditError("Projected capture evidence mismatch")
        outcome = ex.production_failure(evidence, family=dispatch.family, remote=remote)
        if (record["outcome"] != outcome or
                (dispatch.unavailable_reason is not None and evidence["reason"] != dispatch.unavailable_reason)):
            raise raw.LocalAuditError("Projected outcome mismatch")
        expected = {"operation": op, "argv_sha256": raw._argv_digest(argv) if argv is not None and evidence["released"] else None,
                    "state": outcome["state"], "returncode": evidence["returncode"],
                    "execution_uncertain": outcome["execution_uncertain"]}
        if type(result) is not dict or set(result) != set(expected)|{"streams"} or any(result[k] != v for k,v in expected.items()):
            raise raw.LocalAuditError("Projected result mismatch")
        streams = result["streams"]
        if type(streams) is not dict or set(streams) not in (set(), {"stdout","stderr"}):
            raise raw.LocalAuditError("Projected streams mismatch")
        stdout = b""
        for name, info in streams.items():
            if (type(info) is not dict or set(info) != {"bytes","sha256","parts","discarded_bytes"}
                    or info["discarded_bytes"] != 0 or (name == "stderr" and info["bytes"] != 0)):
                raise raw.LocalAuditError("Projected stream bounds")
            data = raw._read_segments(self.fd, op+"."+name, info, ex.SEGMENT, ex.OUTPUT_CAP, self.files, materialize=True)
            if name == "stdout":
                stdout = data
            self.used += info["bytes"]
            self.stored += sum(((p["bytes"]+4095)//4096)*4096+4096 for p in info["parts"])
        if self.used > ex.RAW_CAP or self.stored > ex.DISK_CAP:
            raise raw.LocalAuditError("Projected raw limit")
        provenance = record["projection"]
        if provenance is not None:
            if (type(provenance) is not dict or set(provenance) != {"kind","state","input_stdout_bytes","input_stderr_bytes","input_stdout_sha256","projected_stdout_sha256","source_bytes_retained"}
                    or provenance["kind"] != kind or provenance["source_bytes_retained"] is not False
                    or any(type(provenance[k]) is not int or provenance[k] < 0 for k in ("input_stdout_bytes","input_stderr_bytes"))
                    or provenance["input_stdout_bytes"] + provenance["input_stderr_bytes"] > ex.PROJECTION_CAP
                    or (provenance["input_stdout_sha256"] is not None if self.native is not None and w2_release is not None else not raw._is_sha(provenance["input_stdout_sha256"]))
                    or provenance["projected_stdout_sha256"] != hashlib.sha256(stdout).hexdigest()):
                raise raw.LocalAuditError("Projected provenance mismatch")
        if outcome["state"] == "SUCCESS":
            if kind is None or provenance is None or provenance["state"] != "SUCCESS" or set(streams) != {"stdout","stderr"}:
                raise raw.LocalAuditError("Projected success lacks evidence")
            if not ex._verify_projected_stdout(kind, stdout, node=self.window["node"]):
                raise raw.LocalAuditError("Projected stream not canonical")
            if kind == ex.W2_WORKLOAD:
                sample = json.loads(stdout)
                marker = "@w2-workload-fixture" if self.native is None else "@w2-workload-native"
                if (argv[0] != marker or sample["fixture_only"] is not (self.native is None) or
                        provenance["input_stdout_bytes"] != len(stdout) or provenance["input_stdout_sha256"] != provenance["projected_stdout_sha256"]):
                    raise raw.LocalAuditError("G provenance mismatch")
                if self.native is not None:
                    profile = _w2_saved_release_profile(self.fd, argv[2], node=self.window["node"])
                    if profile is None or (sample.get("guest"), sample.get("release")) != profile:
                        raise raw.LocalAuditError("G release mismatch")
            if kind in ("guard-config", "guard-status", "p3-pending", ex.W2_CURRENT):
                document = json.loads(stdout)
                rows = document if kind == "p3-pending" else [document]
                if any("_w2" in row and (w2_guest is None or row["_w2"]["guest"] != w2_guest or
                       row["_w2"]["fixture_only"] is not (self.native is None) or
                       row["_w2"].get("release") != (w2_release[1] if w2_release else None)) for row in rows):
                    raise raw.LocalAuditError("W2 capture scope mismatch")
            if kind in ("guard-config","guard-status",ex.W2_CURRENT):
                target = re.fullmatch(r"/nodes/[^/]+/(?:lxc|qemu)/([1-9][0-9]{2,8})/(?:config|status/current)", argv[2])
                doc = json.loads(stdout)
                if target is None or ("vmid" in doc and doc["vmid"] != int(target[1])):
                    raise raw.LocalAuditError("Projected guard target mismatch")
                if self.native is not None and kind == "guard-status" and "_w2" in doc and (
                        doc.get("pid") != _w2_status_pid(self.fd, self.route_plan, argv, op, self.route_index) or
                        doc.get("status") != "running" or doc.get("qmpstatus") not in (None, "running")):
                    raise raw.LocalAuditError("W2 runtime generation mismatch")
        elif stdout:
            raise raw.LocalAuditError("Failed projection retained qualified stdout")
        self.put(op + ".capture.json", record)
        self.put(op + ".result.json", result)
        self.results[op], self.last_outcome, self.last_evidence = result, outcome, evidence
        if outcome["stop_scope"] == "session":
            self.active_terminal = ("UNCERTAIN_EXECUTION" if outcome["execution_uncertain"] else "PARTIAL", outcome["state"])
            self.stop(op, "CAPTURE_SESSION_STOP")
        if self.sequence - self.batch_first >= ex.Policy().batch_units:
            self.checkpoint(force=True)
        return outcome["state"]

    def call(self, dispatch):
        if type(dispatch) is not Dispatch or dispatch.timeout_seconds != 30:
            raise raw.LocalAuditError("C06 typed dispatch required")
        self.last_outcome, self.last_evidence = None, None
        if self.projected:
            return self._projected_call(dispatch)
        op, argv = dispatch.operation, dispatch.argv
        actual_platform = self.fixed_platform and op == "host-platform" and argv is not None
        if actual_platform and dispatch.family != "host":
            raise raw.LocalAuditError("C06 fixed fixture route mismatch")
        duration = self.admission(op, argv)
        start = {"operation": op, "sequence": self.sequence,
                 "argv": list(argv) if argv is not None else None,
                 "dispatch_family": dispatch.family, "timeout_seconds": dispatch.timeout_seconds,
                 "transport": "fixed-platform-fixture" if actual_platform else "synthetic-fixture"}
        self.put(op + ".start.json", start)
        self.sequence += 1
        digest = raw._argv_digest(argv) if argv is not None else None
        if not self.recording:
            result = raw._meta(self.fd, op + ".result.json")
        else:
            value = self.fixtures.get(argv) if argv is not None else None
            if type(value) is tuple:
                i = self.calls[argv]
                value = value[min(i, len(value)-1)] if value else None
            self.calls[argv] += 1
            if value is not None and type(value) is not bytes:
                raise ValueError("Fixture output must be bytes")
            if value is None and not actual_platform:
                result = dict(state="ACCESS_UNAVAILABLE", returncode=None, execution_uncertain=False, streams={})
            else:
                self.check()
                cap = min(ex.OUTPUT_CAP, ex.RAW_CAP-self.used, self.available())
                if cap <= 0:
                    raise raw.LocalAuditError("C06 capture storage limit")
                if self.budget is not None:
                    if not duration:
                        raise raw.LocalAuditError("C06 capture admission denied")
                    if actual_platform:
                        capture = ex.capture_fixed_host_fixture(self.fd, op, op, window=self.window,
                            boundary=self.boundary, budget=self.budget, duration_ns=duration, cap=cap,
                            check=self.check, stored=self.stored, reserve=self.finalization_reserve)
                    else:
                        capture = ex.capture_fixture(self.fd, op, "payload", boundary=self.boundary, budget=self.budget,
                            duration_ns=duration, cap=cap, check=self.check, stored=self.stored, payload=value,
                            reserve=self.finalization_reserve)
                    if actual_platform and self.boundary.enforced:
                        mapped = ex.production_failure(capture, family="host")
                        if mapped["state"] != "SUCCESS" or mapped["execution_uncertain"]:
                            raise raw.LocalAuditError("C06 fixed platform outcome not qualified")
                    if self.budget.sample(self.boundary.usage()) >= self.budget.policy.hard_usec:
                        raise raw.LocalAuditError("C06 hard CPU limit; unsealed capture retained")
                    if capture["state"] != "OBSERVED" or (self.boundary.enforced and not capture["host_containment_verified"]):
                        raise raw.LocalAuditError("C06 fixture worker incomplete; unsealed capture retained")
                    streams = {k: {**v, "discarded_bytes": 0} for k, v in capture["streams"].items()}
                else:
                    streams = {}
                    for name, data in (("stdout", value[:cap]), ("stderr", b"")):
                        sink = raw._SegmentSink(self.fd, op + "." + name, ex.SEGMENT)
                        try:
                            sink.append(data)
                            sink.finish()
                        finally:
                            sink.close()
                        streams[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "parts": sink.parts,
                                         "discarded_bytes": len(value)-len(data) if name == "stdout" else 0}
                result = dict(state="SUCCESS" if actual_platform or len(value) <= cap else "OUTPUT_TRUNCATED", returncode=0,
                              execution_uncertain=False, streams=streams)
            result.update(operation=op, argv_sha256=digest)
        if (type(result) is not dict or set(result) != {"operation", "argv_sha256", "state", "returncode", "execution_uncertain", "streams"}
                or result["operation"] != op or result["argv_sha256"] != digest or result["execution_uncertain"] is not False):
            raise raw.LocalAuditError("C06 capture binding mismatch")
        state, streams = result["state"], result["streams"]
        if actual_platform and state != "SUCCESS":
            raise raw.LocalAuditError("C06 fixed platform capture not verified")
        if actual_platform:
            projection = (raw._meta(self.fd, op + ".projection.json") if not self.recording
                          else capture["projection"])
            if (type(projection) is not dict or set(projection) != {"kind", "state", "input_stdout_bytes",
                    "input_stderr_bytes", "input_stdout_sha256", "projected_stdout_sha256", "source_bytes_retained"}
                    or projection["kind"] != "kernel" or projection["state"] != "SUCCESS"
                    or projection["source_bytes_retained"] is not False
                    or any(type(projection[k]) is not int or projection[k] < 0
                           for k in ("input_stdout_bytes", "input_stderr_bytes"))
                    or not 0 < projection["input_stdout_bytes"] <= ex.PROJECTION_CAP
                    or projection["input_stdout_bytes"] + projection["input_stderr_bytes"] > ex.PROJECTION_CAP
                    or not raw._is_sha(projection["input_stdout_sha256"])
                    or projection["projected_stdout_sha256"] != streams["stdout"]["sha256"]
                    or streams["stderr"]["bytes"] != 0):
                raise raw.LocalAuditError("C06 projection provenance mismatch")
            self.put(op + ".projection.json", projection)
        if state == "ACCESS_UNAVAILABLE":
            if streams != {} or result["returncode"] is not None:
                raise raw.LocalAuditError("C06 unavailable capture contradiction")
        elif state in ("SUCCESS", "OUTPUT_TRUNCATED"):
            if argv is None or set(streams) != {"stdout", "stderr"} or type(result["returncode"]) is not int or result["returncode"] != 0:
                raise raw.LocalAuditError("C06 capture contradiction")
            discarded = 0
            for name, info in streams.items():
                if set(info) != {"bytes", "sha256", "parts", "discarded_bytes"} or type(info["discarded_bytes"]) is not int or info["discarded_bytes"] < 0:
                    raise raw.LocalAuditError("C06 invalid stream")
                raw._read_segments(self.fd, op + "." + name, info, ex.SEGMENT, ex.OUTPUT_CAP, self.files)
                self.used += info["bytes"]
                self.stored += sum(((p["bytes"]+4095)//4096)*4096+4096 for p in info["parts"])
                discarded += info["discarded_bytes"]
            if (self.used > ex.RAW_CAP or sum(v["bytes"] for v in streams.values()) > ex.OUTPUT_CAP
                    or self.stored > ex.DISK_CAP) or (state == "SUCCESS") != (discarded == 0):
                raise raw.LocalAuditError("C06 raw limit or truncation contradiction")
        else:
            raise raw.LocalAuditError("C06 unknown capture state")
        self.put(op + ".result.json", result)
        self.results[op] = result
        if self.sequence - self.batch_first >= ex.Policy().batch_units:
            self.checkpoint(force=True)
        return state


def _projected_backup_observations(pages, window):
    """C06 v3 task-key index only, with no complete snapshot inference."""
    seen, duplicates, refs, counts, short = {}, set(), [], [], False
    previous, inversions, status = None, 0, "WINDOW_END_OBSERVED_NOT_SNAPSHOT"
    for op in PAGES:
        try:
            rows = ex._backup_task_page_rows(pages[op], window=window)
        except (KeyError, ValueError, TypeError, UnicodeError, RecursionError):
            counts.append(None)
            status = "PARTIAL"
            continue
        refs.append(op)
        counts.append(len(rows))
        for i, row in enumerate(rows):
            start, key = row["starttime"], row["task_key_sha256"]
            if short:
                status = "PARTIAL"
            if previous is not None and start > previous:
                inversions += 1
            previous = start
            if key in seen:
                duplicates.add(key)
                continue
            seen[key] = {"operation": op, "row_index": i, "starttime": start,
                         "endtime": row["endtime"], "state": row["state"]}
        short = short or len(rows) < raw.PAGE_SIZE
    if status != "PARTIAL" and not short:
        status = "PAGE_LIMIT_REACHED"
    if duplicates or inversions:
        status = "PARTIAL"
    records = [dict(row, state="UNKNOWN") if key in duplicates else row for key, row in seen.items()]
    outcomes = {state: 0 for state in ("OK", "WARNINGS", "FAILED", "RUNNING", "UNKNOWN")}
    for row in records:
        outcomes[row["state"]] += 1
    pagination = {"status": status, "page_counts_observed": counts, "snapshot_complete": False}
    summary = {"scope": "reported-vzdump-task-index-not-backup-artifact-or-restore",
               "coverage": "PARTIAL" if outcomes["UNKNOWN"] else status,
               "observed_distinct_task_keys": len(records) if refs else None,
               "outcomes": outcomes if refs else None, "duplicate_keys": len(duplicates),
               "order_inversions_observed": inversions, "evidence_ids": refs,
               "snapshot_complete": False, "guest_backup_verified": False, "restore_verified": False}
    return summary, records, pagination


def _work_evidence(ledger, work):
    ops = [work.slot, *(work.slot + "-" + phase for phase in raw.GUEST_PHASES)]
    return [{"record": op + ".result.json", "sha256": ex._digest(ledger.results[op]),
             "capture_state": ledger.results[op]["state"]} for op in ops if op in ledger.results]


def _write_dispositions(ledger, rows):
    if ledger.paged:
        return _put_rows(ledger, "disposition-page", rows)
    for i, row in enumerate(rows):
        ledger.put(f"disposition-{i:06d}.json", row)
    return 0


def _drive(ledger, manifest, deadline):
    try:
        return _collect(ledger, manifest, deadline)
    except CollectionStop as exc:
        counts = Counter()
        def stopped():
            for w in ledger.work:
                state, reason = ledger.completed.get(w.unit.key, ("NOT_ATTEMPTED", str(exc)))
                if w.unit.key == ledger.active and ledger.sequence > ledger.active_sequence:
                    state, reason = ledger.active_terminal or ("UNCERTAIN_EXECUTION", "UNIT_INTERRUPTED_AFTER_CAPTURE")
                counts[state] += 1
                yield {"key": w.unit.key, "state": state, "reason": reason,
                       "source": w.source, "target": w.unit.target, "generation": w.unit.generation,
                       "page": w.page, "evidence": _work_evidence(ledger, w)}
        disposition_pages = _write_dispositions(ledger, stopped())
        unplanned = ({"target": key, "state": "NOT_ATTEMPTED", "reason": str(exc)}
                     for key in (() if ledger.work else ledger.discovery_targets))
        unplanned_pages = _put_rows(ledger, "unplanned-target-page", unplanned) if ledger.paged else 0
        report = {**ledger.report_binding(),
                  "state": "PARTIAL", "stop_reason": str(exc), "full_inventory_verified": False,
                  "planned": len(ledger.work), "plan_complete": bool(ledger.work),
                  "discovered": ledger.discovered,
                  "inventory_drift_state": "NOT_VERIFIED",
                  "unplanned_target_state": None if ledger.work else "NOT_ATTEMPTED",
                  "unplanned_targets": [] if ledger.paged else list(unplanned),
                  **({"unplanned_target_pages": unplanned_pages, "assignment_pages": ledger.assignment_pages,
                      "assigned_sources": ledger.assigned_sources, "plan_pages": ledger.plan_pages,
                      "disposition_pages": disposition_pages,
                      "unadmitted_source_state": None if ledger.work else "NOT_ATTEMPTED",
                      "unadmitted_source_reason": None if ledger.work else str(exc)} if ledger.paged else {}),
                  "counts": dict(counts), "completed_operations": ledger.sequence,
                  "raw_bytes": ledger.used, "checkpoint_chain": ledger.batch_chain,
                  "count_scope": "capture-dispositions-not-observed-fields", **({"fixed_platform_fixture_recorded": ledger.fixed_platform} if ledger.native is None else {}),
                  "chain": ledger.chain,
                  **({"projected_fixture_recorded": True} if ledger.projected and ledger.native is None else {})}
        if ledger.native is not None:
            report["state"] = {0: "BOUNDED_SUCCESS", 1: "PARTIAL", 3: "REQUIRED_COLLECTION_FAILED"}[_native_exit(ledger, report)]
        ledger.put("partial-report.json", report)
        return report


def _inventory_drift(ledger, route, inventory, node):
    """Two bounded observations, not a snapshot or permission to re-admit."""
    fd = ledger.fd
    operations = ("guest-nodes-final", "guest-resources-final")
    for op in operations:
        ledger.call(route(op))
    records = {op: {"state": ledger.results[op]["state"],
                    "stdout_sha256": ledger.results[op]["streams"].get("stdout", {}).get("sha256")}
               for op in (*raw.GUEST_DISCOVERY, *operations)}
    final = None
    if all(records[op]["state"] == "SUCCESS" for op in operations):
        try:
            final = deep._c06_inventory(raw._guest_json(fd, operations[0], ex.SEGMENT),
                                        raw._guest_json(fd, operations[1], ex.SEGMENT), node)
        except ValueError:
            pass
    before = {row["vmid"]: row for row in inventory}
    after = {} if final is None else {row["vmid"]: row for row in final}
    ids = sorted(before.keys() | after.keys(), key=int)
    counts = Counter()
    for first in range(0, len(ids), 128):
        page = []
        for vmid in ids[first:first+128]:
            old, new = before.get(vmid), after.get(vmid)
            state = ("FINAL_UNKNOWN" if final is None else "ADDED" if old is None else
                     "REMOVED" if new is None else "TYPE_CHANGED" if old["type"] != new["type"] else
                     "STATE_CHANGED" if old != new else "UNCHANGED")
            counts[state] += 1
            page.append({"vmid": vmid, "before": old, "after": new, "state": state,
                         "new_work_admitted": False})
        ledger.put(f"inventory-drift-page-{first//128:06d}.json",
                   {"first": first, "end": first+len(page), "rows": page})
    state = ("UNKNOWN" if final is None else "DRIFT_OBSERVED" if before != after else "ENDPOINTS_MATCH")
    ledger.put("inventory-drift.json", {"state": state, "initial_count": len(before),
               "final_count": None if final is None else len(after), "counts": dict(counts),
               "pages": (len(ids)+127)//128, "evidence": records,
               "snapshot_verified": False, "new_work_admitted": False})
    return state


def _p3_disposition(kind, detail):
    """Grade the exact bounded observation, not system health or full access."""
    if detail is None:
        return "PARTIAL", "P3_METADATA_UNQUALIFIED"
    if kind in ("p3-nic-driver","p3-nic-link"):
        complete = (detail["firmware_version"] is not None and detail["bus_kind"]!="unknown" if kind=="p3-nic-driver" else
                    detail["link_detected"] is False or (detail["link_detected"] is True and detail["speed_mbps"] is not None and detail["duplex"] is not None))
    elif kind in ("p3-uptime","p3-time-sync",*ex.P3_FIREWALL_UNITS,"p3-kernel-log","p3-ipv6-runtime","p3-bridge-vlan"):
        complete = True
    elif kind in ex.P3_RULE_UNITS:
        # Structural counts only; effective policy is deliberately not proven.
        complete = True
    elif kind == "p3-time":
        complete = "time" in detail
    elif kind == "p3-subscription":
        complete = detail.get("status") not in (None,"unknown")
    elif kind == "p3-repositories":
        complete = detail["unknown"]==0 and detail["errors"]==0
    elif kind == "p3-dns":
        complete = bool(detail)
    elif kind == "p3-firewall-options":
        # Explicit enable alone does not establish all declaration fields.
        complete = {"enable", "ebtables", "nftables", "policy_in", "policy_out", "policy_forward"} <= detail.keys()
    elif kind == "p3-network-config":
        complete = all(r["type"]!="unknown" for r in detail)
    elif kind == "p3-sdn-vnets":
        complete = all("zone" in r for r in detail)
    elif kind == "p3-sdn-zones":
        complete = all("type" in r for r in detail)
    elif kind == "p3-links":
        complete = all(r.get("linkinfo",{}).get("info_kind") in ex.P3_LINK_KINDS for r in detail)
    elif kind == "p3-users":
        complete = all(set(r)=={"enable","expire"} for r in detail)
    elif kind == "p3-roles":
        complete = all(set(r)=={"privilege_count"} for r in detail)
    elif kind == "p3-acl":
        complete = all(set(r)=={"type","propagate","path_scope"} for r in detail)
    elif kind == "p3-ha":
        complete = all("state" in r for r in detail)
    elif kind == "p3-replication":
        complete = all(r.get("type")=="local" and "disable" in r for r in detail)
    elif kind == "p3-snapshot":
        complete = all(r["current"] or "snaptime" in r for r in detail)
    elif kind == "p3-pending":
        complete = all(r["category"]!="other" for r in detail)
    elif kind == ex.P3_NATIVE_PBS:
        rows={(r["kind"],r["slot"]):r for r in detail["results"]}
        stores=rows.get(("datastores","server"),{}).get("metadata") or {}
        n=stores.get("visible_count")
        complete = (detail["extended_api_qualified"] and detail["omitted_datastores"]==0 and type(n) is int and 0<=n<=4
                    and all(r["state"]=="PARTIAL" for r in rows.values())
                    and all((kind,f"store-{i}") in rows for i in range(n) for kind in ("status","namespace"))
                    and all((kind,f"target-{i}") in rows for i in range(detail["configured_scope_count"]) for kind in ("groups","snapshots"))
                    and all(r["metadata"].get("capacity_visible") is True
                            and {"total", "used", "avail"} <= set(r["metadata"])
                            for r in rows.values() if r["kind"]=="status")
                    and all(r["metadata"].get("snapshot_count_complete") is True for r in rows.values() if r["kind"]=="groups")
                    and all(x["protected"] is not None and x["verification"]!="unknown" for r in rows.values() if r["kind"]=="snapshots" for x in r["metadata"]["rows"]))
    else:
        # Identity/ACL-limited or intentionally incomplete observations must
        # remain partial until the source-specific applicability is proved.
        complete = False
    return ("OBSERVED","P3_BOUNDED_METADATA_OBSERVED") if complete else ("PARTIAL","P3_CALLER_VISIBLE_METADATA")


def _systemd_disposition(source, text):
    """Qualify the same independent source used by the private report."""
    name = source.removeprefix("host-")
    family, mode = name.split("-")
    index = 0 if mode == "files" else 1
    sources = {k: [(None,"unavailable"), (None,"unavailable")] for k in ("service","timer")}
    sources[family][index] = (text, "observed")
    projection = deep.systemd_projection({k:tuple(v) for k,v in sources.items()})
    key = {"service-files":"unit_files_status", "service-units":"runtime_status",
           "timer-files":"timer_files_status", "timer-units":"timer_runtime_status"}[name]
    state = deep.systemd_source_state(projection, key, "OBSERVED")
    return ("OBSERVED", "CAPTURE_COMPLETE") if state == "OBSERVED" else ("PARTIAL", "SYSTEMD_SOURCE_PARTIAL")


def _collect(ledger, manifest, deadline):
    fd, node, window = ledger.fd, manifest["node"], manifest["window"]
    if ledger.recording and deadline.remaining_ns(collection=True) == 0:
        ledger.stop("guest-nodes", "COLLECTION_CUTOFF")
    route_index = None
    def route(operation, plan=None):
        index = route_index if plan is not None else None
        ledger.route_plan, ledger.route_index = plan, index
        if ledger.projected:
            return production_dispatch(fd, node=node, window=window, operation=operation, plan=plan, route_index=index, w2_fixture=ledger.native is None, w2_native=ledger.native is not None)[0]
        return fixed_dispatch(fd, node=node, window=window, operation=operation, plan=plan, route_index=index)
    ledger.call(route("guest-nodes"))
    ledger.call(route("guest-resources"))
    # The upstream cluster/resources GET has no cursor/offset. A truncated
    # or oversized capture cannot supply an authoritative discovery count.
    for op in raw.GUEST_DISCOVERY:
        result = ledger.results[op]
        if (result["state"] == "OUTPUT_TRUNCATED"
                or result["streams"].get("stdout", {}).get("bytes", 0) > raw.PARSE_CAP):
            ledger.stop(op, "INVENTORY_CAPTURE_LIMIT")
    nodes = raw._guest_json(fd, "guest-nodes", ex.SEGMENT)
    resources = raw._guest_json(fd, "guest-resources", ex.SEGMENT)
    try:
        inventory = deep._c06_inventory(nodes, resources, node)
    except ValueError as exc:
        if ledger.native is not None:
            ledger.stop("guest-resources", "INVENTORY_UNVERIFIED")
        raise raw.LocalAuditError("C06 authoritative inventory unverified") from exc
    info = raw._meta(fd, "guest-resources.result.json")["streams"]["stdout"]
    plan = dict(node=node, inventory=inventory, origin_run=manifest["session"], origin_inventory_sha256=info["sha256"],
                projection_profile=deep.PROFILE, collector_profile=PROFILE, metadata_profile=raw.GUEST_METADATA_PROFILE,
                qga_metadata_profile=raw.QGA_DIRECT_PROFILE, runtime_profile=raw.GUEST_RUNTIME_PROFILE,
                partition_profile=raw.PARTITION_PROFILE, appliance_profile=raw.GUEST_APPLIANCE_PROFILE)
    generations, guards, initial_blocked = {}, {}, set()
    ledger.paged = (len(inventory) > PAGED_INVENTORY_THRESHOLD
                    or len(raw._metadata_bytes(plan)) > raw.META_CAP)
    route_index = deep.C06RouteIndex(fd, plan, ex.SEGMENT) if ledger.paged else None
    selected = deep._guest_selected(plan) if route_index is None else route_index.selected
    external = deep._guest_external_targets(plan) if route_index is None else route_index.external
    targets = ({t["type"]+":"+t["vmid"]: t for t in deep._guest_routes(plan)}
               if route_index is None else route_index.by_key)
    ledger.discovered = len(inventory)
    target_rows = list(targets.values())
    # Retain discovered targets even if admission stops during R0 guards,
    # before the finite work plan exists. These are work dispositions,
    # not assertions that discovery or a generation guard was never read.
    ledger.discovery_targets = tuple(targets)
    for first in range(0, len(target_rows), 128):
        page = target_rows[first:first+128]
        ledger.put(f"discovery-page-{first//128:06d}.json", {"first": first, "end": first + len(page),
                   "source_sha256": info["sha256"], "rows": page,
                   **({"inventory_rows": inventory[first:first+128]} if ledger.paged else {})})
    # The existing package sources are observed once before R0 on Native.
    # Their later plan units reuse the completed receipts, not a new query.
    preflight = set()
    w2_selection = ledger.projected and ledger.native is None
    if ledger.native is not None and (selected or external):
        for op in ("pve-version", "host-packages"):
            ledger.call(route(op))
            preflight.add(op)
        w2_selection = frozenset(guest for guest in ("qemu", "lxc")
            if _w2_saved_release_profile(fd, guest, node=node) is not None)
    if ledger.paged:
        # Index is reconstructed from the captured inventory on replay, never
        # trusted as a replacement source. Source assignments are streamed
        # before guards, so a planned stop still accounts for every source.
        ledger.put("inventory.json", {**{k: v for k,v in plan.items() if k != "inventory"},
                   "inventory_count": len(inventory), "inventory_pages": (len(inventory)+127)//128,
                   "inventory_sha256": ex._digest(inventory), "page_prefix": "discovery-page"})
        def assignments():
            for target, stage, source, slot, page in _work_specs(plan, selected, external, w2_current=w2_selection):
                yield {"target": target, "stage": stage, "source": source, "slot": slot, "page": page}
        ledger.assigned_sources = sum(1 for _ in _work_specs(plan, selected, external, w2_current=w2_selection))
        ledger.assignment_pages = _put_rows(ledger, "assignment-page", assignments())
        # The source list remains finite even if materializing its scheduler
        # would exceed the soft envelope. No arbitrary target exclusion.
        if ledger.assigned_sources * PLAN_UNIT_ESTIMATE > PLAN_MEMORY_BYTES:
            ledger.stop("guest-inventory", "PLAN_MEMORY_LIMIT")
        reserve = 1024**2 + ledger.assigned_sources * 16384 + len(targets) * 16384
        if ((ledger.recording and ledger.available() < reserve + ledger.assigned_sources * 8192)
                or (not ledger.recording and ledger.stop_record is not None
                    and ledger.stop_record.get("operation") == "guest-inventory"
                    and ledger.stop_record.get("reason") == "PLAN_STORAGE_LIMIT"
                    and ledger.stop_record.get("sequence") == ledger.sequence)):
            ledger.stop("guest-inventory", "PLAN_STORAGE_LIMIT")
        ledger.finalization_reserve = reserve
    for key, target in targets.items():
        generations[key] = ex._digest([manifest["boot"], target, info["sha256"]])
    for i, target in enumerate(selected):
        key = target["type"]+":"+target["vmid"]
        slot = f"g{i:03d}-generation"
        for phase in ("config", "status"):
            ledger.call(route(slot + "-pre-" + phase, plan))
            if ledger.last_outcome and ledger.last_outcome["stop_scope"] == "target":
                initial_blocked.add(key)
                break
        guard = None if key in initial_blocked else deep._guest_guard(fd, plan, target, slot, "pre", ex.SEGMENT)
        guards[key] = guard
        generations[key] = ex._digest([generations[key], guard])
    if not ledger.paged:
        ledger.put("inventory.json", plan)
    work = build_plan(plan, generations, ex._digest([manifest["boot"], node, window]), route_index=route_index, w2_current=w2_selection)
    by_key = {w.unit.key: w for w in work}
    # A plan record and a terminal disposition each have bounded metadata
    # and block rounding. Reserve one additional MiB for closure/checkpoints.
    # This is a conservative admission estimate, not an ENOSPC guarantee.
    final_reserve = 1024**2 + len(work) * 16384
    if not ledger.paged:
        if ledger.recording and ledger.available() < final_reserve + len(work) * 8192:
            ledger.stop("guest-inventory", "PLAN_STORAGE_LIMIT")
        if not ledger.recording and ledger.stop_record is not None and ledger.stop_record.get("operation") == "guest-inventory" and ledger.stop_record.get("reason") == "PLAN_STORAGE_LIMIT":
            ledger.stop("guest-inventory", "PLAN_STORAGE_LIMIT")
        ledger.finalization_reserve = final_reserve
        for i, w in enumerate(work):
            ledger.put(f"plan-{i:06d}.json", asdict(w))
    else:
        if len(work) != ledger.assigned_sources:
            raise raw.LocalAuditError("C06 source assignment mismatch")
        ledger.plan_pages = _put_rows(ledger, "plan-page", (asdict(w) for w in work))
    ledger.work = work
    # Admission owns the collection cutoff and records the exact stop point.
    # The scheduler must not silently return a shorter plan on live elapsed time.
    fair = FairPlan([w.unit for w in work], deadline=SessionDeadline(clock_ns=lambda: 0))
    observations, count, blocked = {}, 0, set()
    while (unit := fair.next_unit()) is not None:
        ledger.check()
        w = by_key[unit.key]
        ledger.active, ledger.active_sequence = unit.key, ledger.sequence
        ledger.active_terminal = None
        state, why = "ACCESS_UNAVAILABLE", "ROUTE_UNAVAILABLE"
        if unit.target in initial_blocked:
            state, why = "UNCERTAIN_EXECUTION", "INITIAL_GUARD_EXECUTION_UNCERTAIN"
        elif unit.target == "host":
            if w.slot in preflight:
                capture = ledger.results[w.slot]["state"]
                record = raw._meta(fd, w.slot + ".capture.json")
                ledger.last_outcome, ledger.last_evidence = record["outcome"], record["evidence"]
            else:
                capture = ledger.call(route(w.slot))
            state, why = ("OBSERVED", "CAPTURE_COMPLETE") if capture == "SUCCESS" else (
                "UNCERTAIN_EXECUTION" if ledger.last_outcome and ledger.last_outcome["execution_uncertain"] else "PARTIAL",
                ledger.last_outcome["reason"] if ledger.last_outcome else capture)
            if ledger.projected and w.source in PAGES and state == "OBSERVED":
                try:
                    _, data = raw._guest_saved(fd, w.slot, ex.SEGMENT)
                    rows = ex._backup_task_page_rows(data, window=window)
                    if any(row["state"] == "UNKNOWN" for row in rows):
                        state, why = "PARTIAL", "BACKUP_TASK_OUTCOME_UNQUALIFIED"
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    state, why = "PARTIAL", "BACKUP_TASK_WINDOW_UNQUALIFIED"
            if ledger.native is not None and state == "PARTIAL" and w.source in (*ex.P3_RULE_UNITS,*ex.HOST_FIREWALL_ALIASES):
                selected_backend=ex.P3_RULE_UNITS.get(w.source,"p3-firewall-nft")
                units={op:_p3_saved(fd,op,op,node=node,projected=True) for op in ex.P3_FIREWALL_UNITS}
                other=next(op for op in units if op!=selected_backend)
                if (all(units.values()) and units[selected_backend]["ActiveState"]=="inactive"
                        and units[selected_backend]["LoadState"] in ("loaded","not-found","masked")
                        and units[other]["LoadState"]=="loaded" and units[other]["ActiveState"]=="active"
                        and capture=="ACCESS_UNAVAILABLE" and raw._meta(fd,w.slot+".start.json")["argv"] is None):
                    state,why="NOT_APPLICABLE","INACTIVE_ALTERNATE_FIREWALL_BACKEND"
            if w.source in ex.P3_NIC_IDS and state != "UNCERTAIN_EXECUTION":
                candidates = _p3_nic_targets(fd, node)
                if candidates is not None and int(w.source[-2:]) >= len(candidates):
                    state, why = "NOT_APPLICABLE", "NO_QUALIFIED_NIC_FOR_SLOT"
                elif state == "OBSERVED":
                    kind = "p3-nic-driver" if "-driver-" in w.source else "p3-nic-link"
                    detail = _p3_saved(fd, w.slot, kind, node=node, projected=ledger.projected)
                    state, why = _p3_disposition(kind, detail) if ledger.native is not None else ("PARTIAL", "P3_NIC_METADATA" if detail is not None else "P3_NIC_UNQUALIFIED")
            if state == "OBSERVED" and w.source in (*ex.P3_PVE_PATHS, *ex.P3_HOST_VECTORS, ex.P3_NATIVE_PBS, "ip-links", "bridge-vlan-runtime"):
                kind = {"ip-links":"p3-links", "bridge-vlan-runtime":"p3-bridge-vlan"}.get(w.source,w.source)
                detail = _p3_saved(fd, w.slot, kind, node=node, projected=ledger.projected)
                state, why = _p3_disposition(kind, detail) if ledger.native is not None else ("PARTIAL", "P3_CALLER_VISIBLE_METADATA" if detail is not None else "P3_METADATA_UNQUALIFIED")
            if ledger.projected and state == "OBSERVED" and w.source in ("systemd-units","mdstat","host-netdev","host-process-executables",*ex.HOST_UNIT_KINDS):
                kind = {"systemd-units":"host-unit-runtime","mdstat":"mdstat-summary","host-netdev":"netdev-counters","host-process-executables":"process-executable-summary"}.get(w.source,w.source)
                detail = _p3_saved(fd,w.slot,kind,node=node,projected=True)
                if detail is None or not ex._host_slot_complete(kind,detail):
                    state,why="PARTIAL","HOST_METADATA_UNQUALIFIED"
            if state == "OBSERVED" and w.source in ("p2-dmi","p2-pci"):
                try:
                    _, data = raw._guest_saved(fd,w.slot,ex.SEGMENT)
                    rows = ex._p2_host_typed(w.source,data,projected=ledger.projected)
                    if (w.source == "p2-pci" and any(r["driver"] is None for r in rows) or
                        w.source == "p2-dmi" and (not {"bios","memory-slot"} <= {r["kind"] for r in rows} or any(
                            (r["kind"] == "bios" and (r["version"] is None or r["date"] is None)) or
                            (r["kind"] == "memory-slot" and (r["size_bytes"] is None or r["size_bytes"] != 0 and r["speed"] is None)) for r in rows))):
                        state, why = "PARTIAL", "HARDWARE_FIELDS_UNQUALIFIED"
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    state, why = "PARTIAL", "HARDWARE_FIELDS_UNQUALIFIED"
            if state == "OBSERVED" and w.source in ("host-service-files","host-service-units","host-timer-files","host-timer-units"):
                _, data = raw._guest_saved(fd, w.slot, ex.SEGMENT)
                try:
                    state, why = _systemd_disposition(w.source, data.decode("utf-8", "strict"))
                except (AttributeError, UnicodeError, ValueError):
                    state, why = "PARTIAL", "SYSTEMD_SOURCE_PARTIAL"
            if w.source in raw.PERSONAL_USB_IDS:
                candidates = _p2_usb_inputs(fd, node)
                target = next((r for r in candidates or () if r.get("operation") == w.source), None)
                if target is None and candidates is not None and state != "UNCERTAIN_EXECUTION":
                    state, why = "NOT_APPLICABLE", "NO_QUALIFIED_USB_TARGET_FOR_SLOT"
                elif state == "OBSERVED":
                    try:
                        detail = raw._guest_json(fd, w.slot, ex.SEGMENT)
                        detail = ex._p2_usb_health_result(detail, projected=ledger.projected)
                        why = detail["state"]
                        state = ("OBSERVED" if why == "OBSERVED" else "UNSUPPORTED" if why in ("UNSUPPORTED_BRIDGE", "UNSUPPORTED_ABI") else
                                 "ACCESS_UNAVAILABLE" if why == "ACCESS_UNAVAILABLE" else "PARTIAL")
                    except (ValueError, TypeError, UnicodeError, RecursionError):
                        state, why = "PARTIAL", "USB_HEALTH_UNQUALIFIED"
            if w.source == ex.P2_LVM_OPERATION and state != "UNCERTAIN_EXECUTION":
                detail = _p2_lvm_observation(fd,node,projected=ledger.projected)
                if state == "OBSERVED":
                    if detail is None:
                        state,why="PARTIAL","LVM_REPORT_UNQUALIFIED"
                    elif detail["state"] != "CAPTURED":
                        state,why=("UNSUPPORTED" if detail["state"]=="UNSUPPORTED" else "PARTIAL"),detail["state"]
                    elif not detail["report"]["vgs"] or not all(r["complete"] for r in detail["report"]["vgs"]) or set(detail["devices"])!={r["device"] for r in detail["report"]["pvs"]}:
                        state,why="PARTIAL","LVM_METADATA_PARTIAL"
                elif not _p2_lvm_inputs(fd,node):
                    state,why="PARTIAL","LVM_ELIGIBILITY_UNQUALIFIED"
            if w.source in ex.P2_MOUNT_IDS:
                mount_candidates = _p2_mount_inputs(fd,node)
                target = next((r for r in mount_candidates or () if r.get("operation") == w.source), None)
                if target is None and mount_candidates is not None and state != "UNCERTAIN_EXECUTION":
                    state, why = "NOT_APPLICABLE", "NO_QUALIFIED_MOUNT_FOR_SLOT"
                elif state == "OBSERVED":
                    try:
                        detail = ex._p2_mount_result(raw._guest_json(fd,w.slot,ex.SEGMENT))
                        if detail["state"] != "OBSERVED":
                            state, why = "PARTIAL", detail["state"]
                    except (ValueError, TypeError, UnicodeError, RecursionError):
                        state, why = "PARTIAL", "MOUNT_CAPACITY_UNQUALIFIED"
            if w.source in raw.PERSONAL_BACKUP_IDS:
                backup_candidates = raw._storage_artifact_inputs(fd, window, ex.SEGMENT, mounted_local=True)
                backup_target = next((r for r in backup_candidates or () if r.get("operation") == w.source), None)
                if backup_target is None and backup_candidates is not None and state != "UNCERTAIN_EXECUTION":
                    state, why = "NOT_APPLICABLE", "NO_QUALIFIED_BACKUP_TARGET_FOR_SLOT"
                elif state == "OBSERVED":
                    detail = raw._storage_artifact_observation(raw._guest_json(fd, w.slot, ex.SEGMENT))
                    if detail is None or detail["state"] != "OBSERVED":
                        state, why = "PARTIAL", detail["state"] if detail is not None else "BACKUP_METADATA_UNQUALIFIED"
        elif w.source in (ex.W2_CURRENT, ex.W2_WORKLOAD):
            target = targets[unit.target]
            running = unit.target in guards
            # Run only when the version/route qualifies. No extra live guards
            # for a blocked version, and no start/status request for stopped.
            first = route(w.slot + "-pre-config", plan) if running else route(w.slot, plan)
            if first.argv is not None:
                if running:
                    for suffix in ("pre-config", "pre-status"):
                        ledger.call(route(w.slot + "-" + suffix, plan))
                        if ledger.last_outcome and ledger.last_outcome["stop_scope"] == "target":
                            state, why = "UNCERTAIN_EXECUTION", ledger.last_outcome["reason"]
                            break
                    before = raw._guest_guard(fd, plan, target, w.slot, "pre", ex.SEGMENT)
                    if state != "UNCERTAIN_EXECUTION" and not raw._guest_same(guards[unit.target], before):
                        state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED_OR_UNKNOWN"
                if state != "UNCERTAIN_EXECUTION":
                    capture = ledger.call(route(w.slot, plan))
                    released = ledger.last_evidence["released"]
                    g_sample = (_p3_saved(fd, w.slot, ex.W2_WORKLOAD, node=node, projected=True)
                                if w.source == ex.W2_WORKLOAD and capture == "SUCCESS" else None)
                    if g_sample is not None and g_sample["state"] == "TARGET_CHANGED":
                        state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED_OR_UNKNOWN"
                    elif ledger.last_outcome and ledger.last_outcome["stop_scope"] == "target":
                        state, why = "UNCERTAIN_EXECUTION", ledger.last_outcome["reason"]
                    elif running and released:
                        for suffix in ("post-config", "post-status"):
                            ledger.call(route(w.slot + "-" + suffix, plan))
                            if ledger.last_outcome and ledger.last_outcome["stop_scope"] == "target":
                                state, why = "UNCERTAIN_EXECUTION", ledger.last_outcome["reason"]
                                break
                        after = raw._guest_guard(fd, plan, target, w.slot, "post", ex.SEGMENT)
                        if not raw._guest_same(before, after):
                            state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED_OR_UNKNOWN"
                        elif state != "UNCERTAIN_EXECUTION":
                            guards[unit.target] = after
                    if state != "UNCERTAIN_EXECUTION" and capture == "SUCCESS":
                        current = _p3_saved(fd, w.slot, w.source, node=node, projected=True)
                        if w.source == ex.W2_WORKLOAD:
                            if current is not None and current["state"] == "SYNTHETIC_BOUND":
                                state, why = "PARTIAL", "SYNTHETIC_WORKLOAD_BOUND"
                            elif current is not None and current["state"] == "OBSERVED_RUNTIME" and current["fixture_only"] is False:
                                state, why = ("OBSERVED", "WORKLOAD_RUNTIME_REPORTED") if any(v["state"] == "PARSED" for v in current["local_fields"].values()) else ("PARTIAL", "WORKLOAD_CONTROLS_UNAVAILABLE")
                            elif current is not None and current["state"] == "TARGET_CHANGED":
                                state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED_OR_UNKNOWN"
                            else:
                                state, why = "ACCESS_UNAVAILABLE", "WORKLOAD_UNQUALIFIED"
                        else:
                            initial_op = f"e{int(w.slot.split('-')[0][1:])-len(selected):03d}-config"
                            anchor = raw._guest_json(fd, initial_op, ex.SEGMENT) if not running else {"digest": before[0]}
                            if type(current) is dict and type(anchor) is dict and current.get("digest") == anchor.get("digest") and current.get("lock") is None:
                                state, why = ("PARTIAL" if ledger.native is None else "OBSERVED"), "CURRENT_CONFIG_REPORTED"
                            else:
                                state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED_OR_UNKNOWN"
            else:
                state, why = "ACCESS_UNAVAILABLE", first.unavailable_reason or "ROUTE_UNAVAILABLE"
        elif w.source in ex.P3_TARGET_METADATA:
            capture = ledger.call(route(w.slot, plan))
            if ledger.last_outcome and ledger.last_outcome["execution_uncertain"]:
                state, why = "UNCERTAIN_EXECUTION", ledger.last_outcome["reason"]
            elif capture == "SUCCESS":
                detail=_p3_saved(fd,w.slot,w.source,node=node,projected=ledger.projected)
                state,why=_p3_disposition(w.source,detail) if ledger.native is not None else ("PARTIAL","PVE_DECLARATION_METADATA_ONLY")
            else:
                state, why = "ACCESS_UNAVAILABLE", ledger.last_outcome["reason"] if ledger.last_outcome else capture
        elif w.source == "external-config":
            capture = ledger.call(route(w.slot, plan))
            state, why = ("OBSERVED", "CONFIG_CAPTURE_ONLY") if capture == "SUCCESS" else (
                "UNCERTAIN_EXECUTION" if ledger.last_outcome and ledger.last_outcome["execution_uncertain"] else "ACCESS_UNAVAILABLE",
                ledger.last_outcome["reason"] if ledger.last_outcome else capture)
        elif guards[unit.target] is not None:
            target = targets[unit.target]
            pre_attempted = False
            launched = False
            read_reason = None
            for phase in raw.GUEST_PHASES:
                if phase == "read" and target["type"] == "qemu" and w.source == deep._guest_probes(plan, target)[0]:
                    op = w.slot.split("-", 1)[0] + "-capabilities"
                    dispatch = route(op, plan)
                    if not deep._guest_same(guards[unit.target], deep._guest_guard(fd, plan, target, w.slot, "pre", ex.SEGMENT)):
                        dispatch = dispatch.denied()
                    ledger.call(dispatch)
                    if ledger.last_outcome and ledger.last_outcome["stop_scope"] == "target":
                        state, why = "UNCERTAIN_EXECUTION", ledger.last_outcome["state"]
                        break
                op = w.slot + "-" + phase
                dispatch = route(op, plan)
                argv = dispatch.argv
                if phase.startswith("pre-") and argv is not None:
                    pre_attempted = True
                if phase == "read":
                    before = deep._guest_guard(fd, plan, target, w.slot, "pre", ex.SEGMENT)
                    if (argv is not None or pre_attempted) and not deep._guest_same(guards[unit.target], before):
                        dispatch = dispatch.denied()
                        state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED_OR_UNKNOWN"
                    launched = dispatch.argv is not None
                if ledger.projected and phase.startswith("post-") and not launched:
                    dispatch = dispatch.denied()
                ledger.call(dispatch)
                if ledger.projected and phase == "read":
                    launched = ledger.last_evidence["released"]
                    read_reason = ledger.last_outcome["reason"]
                if ledger.last_outcome and ledger.last_outcome["stop_scope"] == "target":
                    state, why = "UNCERTAIN_EXECUTION", ledger.last_outcome["state"]
                    break
            if state != "UNCERTAIN_EXECUTION":
                observed, value = deep._guest_observation(fd, plan, target, w.slot, ex.SEGMENT)
                after = deep._guest_guard(fd, plan, target, w.slot, "post", ex.SEGMENT)
                if observed == "TARGET_CHANGED" or (after is not None and not deep._guest_same(guards[unit.target], after)):
                    state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED"
                elif observed == "OBSERVED":
                    guards[unit.target] = after
                    state, why = "OBSERVED", "GUARDED_CAPTURE_COMPLETE"
                    if ledger.projected and w.source == "qga-get-osinfo":
                        # A completed direct read can lack OS identity. Do not
                        # claim full observation or block independent later reads.
                        if raw._qga_direct_projection(w.source, value)["status"] != "observed":
                            state, why = "PARTIAL", "QGA_OS_ID_UNQUALIFIED"
                    if ledger.projected and w.source == raw.GUEST_RUNTIME_PROBE:
                        try:
                            detail = ex._guest_executable_summary(value.encode("ascii"), projected=True)
                            if detail["state"] != "OBSERVED":
                                state, why = "PARTIAL", "GUEST_EXECUTABLE_PATHS_PARTIAL"
                        except (ValueError, TypeError, AttributeError, UnicodeError, RecursionError):
                            state, why = "PARTIAL", "GUEST_EXECUTABLE_SUMMARY_UNQUALIFIED"
                    if w.source == ex.P3_DOCKER:
                        state, why = "PARTIAL", "DOCKER_BOUNDED_METADATA"
                    if w.source in ex.P3_PBS:
                        # These local list sources are bounded / ACL-limited;
                        # successful capture does not prove complete PBS scope.
                        state, why = "PARTIAL", "PBS_CALLER_VISIBLE_METADATA"
                    if w.source == "init-kind":
                        try:
                            if ex._p2_init_kind(value.encode("ascii")) in ("unknown\n", "init\n"):
                                state, why = "PARTIAL", "INIT_KIND_UNQUALIFIED"
                        except (ValueError, TypeError, UnicodeError, AttributeError):
                            state, why = "PARTIAL", "INIT_KIND_UNQUALIFIED"
                    if w.source in ("service-files","service-units","timer-files","timer-units"):
                        if (w.source == "service-units" and deep._guest_platform(fd, plan, target,
                                w.slot.split("-",1)[0]+"-", ex.SEGMENT)["distribution_id"] == "haos"):
                            from .admin_readonly_projection import project_haos_runtime
                            state, why = "PARTIAL", ("HAOS_LIMITED_RUNTIME" if project_haos_runtime(value)["status"] == "partial"
                                                     else "HAOS_RUNTIME_UNQUALIFIED")
                        else:
                            state, why = _systemd_disposition(w.source, value)
                elif launched and (after is None or (target["type"] == "qemu" and observed == "UNKNOWN")):
                    state, why = "UNCERTAIN_EXECUTION", "POST_GUARD_OR_REMOTE_COMPLETION_UNVERIFIED"
                else:
                    state, why = "PARTIAL", read_reason if read_reason == "PROJECTION_UNREVIEWED" else observed
                    if (w.source in (*raw.GUEST_APPLIANCE_REGISTRY, *deep.C06_APP_VECTORS) and not launched and observed == "ACCESS_UNAVAILABLE"
                            and read_reason != "PROJECTION_UNREVIEWED"):
                        applicability = deep._guest_application_state(fd, plan, target, w.slot.split("-",1)[0]+"-", w.source, ex.SEGMENT)
                        if applicability == "NOT_APPLICABLE":
                            state, why = "NOT_APPLICABLE", "APPLICATION_ABSENCE_QUALIFIED"
                        elif applicability == "UNKNOWN":
                            state, why = "PARTIAL", "APPLICATION_APPLICABILITY_UNKNOWN"
                    if (not launched and observed == "ACCESS_UNAVAILABLE" and read_reason != "PROJECTION_UNREVIEWED"
                            and (w.source in raw.GUEST_PROBES[3:] or w.source.startswith("freebsd-"))):
                        prefix = w.slot.split("-", 1)[0] + "-"
                        platform = deep._guest_platform(fd, plan, target, prefix, ex.SEGMENT)
                        if w.source in raw.GUEST_PROBES[3:]:
                            init = deep._guest_observation(fd, plan, target, prefix+"init-kind", ex.SEGMENT)[1]
                            if platform["distribution_id"] == "alpine" or init in ("openrc-init\n", "busybox\n", "runit\n", "s6-svscan\n"):
                                state, why = "UNSUPPORTED", "SYSTEMD_PROFILE_UNSUPPORTED"
                        if w.source.startswith("freebsd-") and platform["distribution_id"] not in (None, "freebsd"):
                            state, why = "NOT_APPLICABLE", "FREEBSD_PLATFORM_NOT_MATCHED"
        fair.settle(unit.key, state)
        if state == "UNCERTAIN_EXECUTION":
            blocked.add(unit.target)
        observations[unit.key] = (state, why)
        ledger.put(f"unit-{count:06d}.json", {"key": unit.key, "state": state, "reason": why})
        ledger.completed[unit.key] = (state, why)
        ledger.active = None
        count += 1
    drift_state = _inventory_drift(ledger, route, inventory, node)
    ledger.checkpoint(force=True)
    dispositions = fair.dispositions()
    counts = Counter()
    by_target = defaultdict(dict)
    def settled():
        for w in work:
            state, reason = observations.get(w.unit.key, dispositions[w.unit.key])
            counts[state] += 1
            by_target[w.unit.target][w.source] = state
            yield {"key": w.unit.key, "state": state, "reason": reason,
                   "source": w.source, "target": w.unit.target, "generation": w.unit.generation,
                   "page": w.page, "evidence": _work_evidence(ledger, w)}
    disposition_pages = _write_dispositions(ledger, settled())
    # R5: project only replay-checked capture records through I03's parsers.
    # New ledger, not a forged I03 Raw manifest or historical report.
    verdict = {"schema": deep.SCHEMA_GUEST, "guest_plan": plan, "segment_bytes": ex.SEGMENT,
               "outcomes": [(op, doc["state"]) for op, doc in ledger.results.items()], "allocations": {},
               "sealed_evidence": {op: doc["streams"] for op, doc in ledger.results.items() if doc["streams"]},
               "integrity_verified": False, "source_observed_sha256": manifest["source_sha256"],
               "stop_reason": "PLAN_EXHAUSTED", "projected_fixture": ledger.projected}
    # The legacy host projector gets two explicit aliases for the R0 reads.
    host_view = {**verdict, "schema": deep.SCHEMA_V2, "collector_profile": PROFILE, "page_window": window,
                 "outcomes": list(verdict["outcomes"]), "sealed_evidence": dict(verdict["sealed_evidence"])}
    for alias, original in (("pve-nodes", "guest-nodes"), ("pve-guests", "guest-resources")):
        host_view["outcomes"].append((alias, ledger.results[original]["state"]))
        host_view["sealed_evidence"][alias] = verdict["sealed_evidence"][original]
    host = {"host_domain_detail": deep._host_domain_detail(fd, host_view),
            "host_inventory_detail": deep._host_inventory_detail(fd, host_view),
            "host_control_detail": deep._host_control_detail(fd, host_view),
            "operations": [{"operation": w.source, "capture_state": ledger.results.get(w.slot, {}).get("state", "NOT_ATTEMPTED")}
                           for w in work if w.unit.target == "host"], "full_inventory_verified": False}
    if ledger.native is not None and ledger.results.get("pve-version", {}).get("state") == "SUCCESS":
        _, version = raw._guest_saved(fd, "pve-version", ex.SEGMENT)
        if not ex._verify_projected_stdout("pve-manager-version", version, node=node):
            raise raw.LocalAuditError("Native PVE version projection mismatch")
        host["pve_version"] = dict(line.split(": ", 1) for line in version.decode("ascii").splitlines())
    if ledger.projected:
        kinds={"systemd-units":"host-unit-runtime","mdstat":"mdstat-summary","host-netdev":"netdev-counters",
               "host-process-executables":"process-executable-summary","kernel-warnings":"p3-kernel-log",
               **{op:op for op in ex.HOST_UNIT_KINDS}, **{op:"p3-nft-rules" for op in ex.HOST_FIREWALL_ALIASES}}
        metadata = {op:_p3_saved(fd,op,kind,node=node,projected=True) for op,kind in kinds.items()}
        # Keep potentially large rows in the original sealed evidence. A
        # small index points at the exact replay-validated projections.
        host["bounded_host_metadata"]={op:{"evidence_id":op,"projection":kinds[op],
                 "qualified":value is not None,"rows":len(value) if type(value) is list else None}
                 for op,value in metadata.items()}
        domain=host["host_domain_detail"]
        if metadata["mdstat"] is not None:
            domain["mdraid"]={**metadata["mdstat"],"evidence_id":"mdstat","source":"kernel:/proc/mdstat","full_inventory_verified":False}
            domain["source_states"]["mdstat"]="VALIDATED_INPUT" if metadata["mdstat"]["status"]=="observed" else "PARTIAL"
        if metadata["host-netdev"] is not None:
            domain["extended_observations"]["network_counters"]=metadata["host-netdev"]
            domain["source_states"]["host-netdev"]="VALIDATED_INPUT"
        if metadata["kernel-warnings"] is not None:
            domain["source_states"]["kernel-warnings"]="BOUNDED_METADATA_OBSERVED"
    # Keep newly qualified passive hardware/storage evidence independently
    # sourced; USB tree counts do not establish disk-to-bridge identity.
    p2 = {}
    for source, kind in (("cpu", "cpu-topology"), ("usb-tree", "usb-tree-summary"),
                         ("personal-zpool-list", "zpool-capacity")):
        state, data = raw._guest_saved(fd, source, ex.SEGMENT)
        if state != "SUCCESS":
            continue
        try:
            if not ledger.projected:
                state, data = ex._project_stdout(kind, data, node=node)
            if state != "SUCCESS" or not ex._verify_projected_stdout(kind, data, node=node):
                continue
            if source == "personal-zpool-list":
                rows = [dict(zip(("pool","size","allocated","free","health"), line.split("\t")))
                        for line in data.decode("ascii").splitlines()]
                # The registered zpool list command is display-mode, not -p.
                # Keep the original unit-bearing text, never claim exact bytes.
                for row in rows:
                    row["capacity_precision"] = {k: "UNAVAILABLE" if row[k] == "-" else "APPROXIMATE_DISPLAY"
                                                 for k in ("size", "allocated", "free")}
                p2["zfs_pool_capacity"] = rows
            else:
                p2[source.replace("-", "_")] = json.loads(data)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            continue
    for kind, (source, field) in ex.P2_STORAGE.items():
        state, data = raw._guest_saved(fd, source, ex.SEGMENT)
        if state != "SUCCESS":
            continue
        try:
            if not ledger.projected:
                state, data = ex._project_stdout(kind, data, node=node)
            if state == "SUCCESS" and ex._verify_projected_stdout(kind, data, node=node):
                p2[field] = (ex._p2_thin_rows(json.loads(data)) if kind == "dm-status" else
                             ex._p2_storage_rows(kind, data.decode("ascii")))
        except (ValueError, TypeError, UnicodeError, RecursionError):
            continue
    for source in (*ex.P2_HOST_VECTORS, "personal-zpool-status"):
        state, data = raw._guest_saved(fd, source, ex.SEGMENT)
        if state != "SUCCESS":
            continue
        kind = source if source in ex.P2_HOST_VECTORS else "p2-zpool-status"
        try:
            if not ledger.projected:
                state, data = ex._project_stdout(kind, data, node=node)
            if state == "SUCCESS" and ex._verify_projected_stdout(kind, data, node=node):
                p2[kind.replace("-", "_")] = json.loads(data)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            continue
    def identity(source, kind):
        state, data = raw._guest_saved(fd, source, ex.SEGMENT)
        if state != "SUCCESS":
            return None
        try:
            if not ledger.projected:
                state, data = ex._project_stdout(kind, data, node=node)
            if state == "SUCCESS" and ex._verify_projected_stdout(kind, data, node=node):
                return data.decode("ascii") if kind == "usb-boot-digest" else json.loads(data)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            pass
        return None
    p2["usb_instance_binding"] = ex._p2_usb_binding(raw._guest_json(fd, "host-block-transport", ex.SEGMENT),
        identity("device-instance-before", "usb-instances"), identity("device-instance-after", "usb-instances"),
        identity("device-boot-before", "usb-boot-digest"), identity("device-boot-after", "usb-boot-digest"))
    usb_rows = []
    for target in _p2_usb_inputs(fd, node) or ():
        row = {k: target[k] for k in ("reported_name", "selection_state")}
        op = target.get("operation")
        if op is not None:
            detail = None
            try:
                value = raw._guest_json(fd, op, ex.SEGMENT)
                if value is not None:
                    detail = ex._p2_usb_health_result(value, projected=ledger.projected)
            except (ValueError, TypeError, UnicodeError, RecursionError):
                pass
            row.update(evidence_id=op, observation=detail,
                       capture_state=ledger.results.get(op, {}).get("state", "NOT_ATTEMPTED"))
        usb_rows.append(row)
    p2["usb_health"] = usb_rows
    mount_rows = []
    mount_targets = _p2_mount_inputs(fd,node)
    for target in mount_targets or ():
        row = {k:target[k] for k in ("mountpoint","selection_state")}
        op = target.get("operation")
        if op is not None:
            row.update(evidence_id=op, capture_state=ledger.results.get(op,{}).get("state","NOT_ATTEMPTED"))
            try:
                row["observation"] = ex._p2_mount_result(raw._guest_json(fd,op,ex.SEGMENT))
            except (ValueError, TypeError, UnicodeError, RecursionError):
                row["observation"] = None
        mount_rows.append(row)
    lvm = _p2_lvm_observation(fd,node,projected=ledger.projected)
    p2["lvm_scope"] = {"state":lvm["state"] if lvm else "UNKNOWN","full_inventory_verified":False,
                       "active_mapping_verified":False,"physical_backing_verified":False}
    if lvm and lvm["report"] is not None:
        for name, rows in lvm["report"].items():
            p2["lvm_"+name]=rows
    stores=raw._guest_json(fd,"pve-storage-config",ex.SEGMENT)
    try:
        if stores is not None and not ledger.projected:
            _,sd=ex._project_stdout("backup-storage-config",json.dumps(stores).encode(),node=node)
            stores=json.loads(sd)
    except (ValueError,TypeError,UnicodeError,RecursionError):
        stores=None
    p2["mount_capacity"] = mount_rows
    p2["mount_capacity_scope"] = {"inventory_qualified":mount_targets is not None,"target_limit":len(ex.P2_MOUNT_IDS),"full_inventory_verified":False}
    host["host_control_detail"]["observations"]["p2_passive"] = p2
    # Every candidate storage is represented, including unmounted/shared,
    # unsupported and the existing finite eight-slot limit. No content read.
    backup_targets = raw._storage_artifact_inputs(fd, window, ex.SEGMENT, mounted_local=True)
    backup_rows, backup_files = [], []
    for target in backup_targets or ():
        row = {k:target[k] for k in ("storage","selection_state")}
        op = target.get("operation")
        if op is not None:
            value = raw._guest_json(fd, op, ex.SEGMENT)
            detail = raw._storage_artifact_observation(value)
            row.update(evidence_id=op, observation=detail,
                       capture_state=ledger.results.get(op, {}).get("state","NOT_ATTEMPTED"))
            if detail is not None:
                backup_files.extend({"storage":target["storage"],"filename":name,"size_bytes":size,"mtime_ns":mtime}
                                    for name,size,mtime in value["artifacts"])
        backup_rows.append(row)
    host["host_control_detail"]["observations"]["p2_backup"] = {
        "inventory_qualified":backup_targets is not None, "target_limit":len(raw.PERSONAL_BACKUP_IDS),
        "entry_limit_per_target":raw.BACKUP_ARTIFACT_LIMIT, "targets":backup_rows,"files":backup_files,
        "content_read":False,"full_inventory_verified":False}
    pages = {}
    for op in PAGES:
        state, data = raw._guest_saved(fd, op, ex.SEGMENT)
        if state == "SUCCESS":
            pages[op] = data
    if ledger.projected:
        summary, task_rows, pagination = _projected_backup_observations(pages, window)
    else:
        summary, task_rows = raw._local_backup_observations(pages, window, PAGES, "PLAN_EXHAUSTED")
        pagination = raw._assess_pages(pages, window, PAGES, "PLAN_EXHAUSTED")
    page_rows = [{"source": op, "index": i,
                  "capture_state": ledger.results.get(op, {}).get("state", "NOT_ATTEMPTED"),
                  "stdout_sha256": ledger.results.get(op, {}).get("streams", {}).get("stdout", {}).get("sha256")}
                 for i, op in enumerate(PAGES)]
    for row, qualified_count in zip(page_rows, pagination["page_counts_observed"]):
        row["qualified_row_count"] = qualified_count
    ledger.put("page-coverage.json", {"window": window, "pages": page_rows,
               "all_fixed_pages_captured": len(pages) == len(PAGES),
               "all_fixed_pages_qualified": all(row["qualified_row_count"] is not None for row in page_rows),
               "coverage": summary["coverage"], "pagination": pagination,
               "duplicate_keys": summary["duplicate_keys"], "order_inversions_observed": summary["order_inversions_observed"],
               "full_history_verified": False})
    host["host_control_detail"]["backup_task_index"] = summary
    host["host_control_detail"]["observations"]["control"]["backup_tasks"] = task_rows
    p3 = {"full_inventory_verified": False, "connectivity_verified": False,
          "docker_inventory_state": "ACCESS_UNAVAILABLE", "docker_activation_excluded_verified": False}
    for source, kind in (("ip-links", "p3-links"), ("bridge-vlan-runtime", "p3-bridge-vlan"),
                         *((op, op) for op in (*ex.P3_PVE_PATHS, *ex.P3_HOST_VECTORS))):
        p3[source] = _p3_saved(fd, source, kind, node=node, projected=ledger.projected)
    native_pbs = _p3_saved(fd, ex.P3_NATIVE_PBS, ex.P3_NATIVE_PBS, node=node, projected=ledger.projected)
    p3["pbs_native_summary"] = None if native_pbs is None else {k:v for k,v in native_pbs.items() if k != "results"}
    # Page snapshot metadata separately; no 1000-row array in an inline report.
    p3["pbs_native_results"] = [] if native_pbs is None else [
        {**r, "metadata": {k:v for k,v in r["metadata"].items() if k != "rows"}} if r["kind"] == "snapshots" and r["metadata"] is not None else r
        for r in native_pbs["results"]]
    p3["pbs_native_snapshots"] = [] if native_pbs is None else [
        {"slot": r["slot"], **item} for r in native_pbs["results"] if r["kind"] == "snapshots" and r["metadata"] is not None
        for item in r["metadata"]["rows"]]
    vlans = p3["bridge-vlan-runtime"]
    if vlans is not None:
        p3["bridge_vlan_interface_count"] = len(vlans)
        p3["bridge-vlan-runtime"] = [{"ifname": r["ifname"], **v} for r in vlans for v in r["vlans"]]
    candidates = _p3_nic_targets(fd, node)
    p3["nic_candidate_count"] = len(candidates) if candidates is not None else None
    p3["nic_candidate_unplanned"] = max(0, len(candidates)-8) if candidates is not None else None
    p3["nic_identity_stability_verified"] = False
    p3["nic_metadata"] = [dict(ifname=r["ifname"], ifindex=r["ifindex"],
        driver=_p3_saved(fd,f"p3-nic-driver-{i:02d}","p3-nic-driver",node=node,projected=ledger.projected),
        link=_p3_saved(fd,f"p3-nic-link-{i:02d}","p3-nic-link",node=node,projected=ledger.projected))
        for i,r in enumerate((candidates or [])[:8])]
    links = p3["ip-links"]
    vnets = p3["p3-sdn-vnets"]
    p3["sdn_runtime_label_relations"] = None if links is None or vnets is None else [
        {"vnet": r["vnet"], "bridge_label_observed": any(l["ifname"] == r["vnet"] and l["linkinfo"]["info_kind"] == "bridge" for l in links),
         "effective_sdn_verified": False} for r in vnets]
    # A service being active does not prove rules are applied or traffic filtered.
    p3["firewall_rules_effective_verified"] = False
    p3["boot_time_estimate"] = None
    uptime, timestamp = p3["p3-uptime"], p3["p3-time"]
    if uptime is not None and timestamp is not None and timestamp.get("time", -1) >= uptime["uptime_seconds"]:
        p3["boot_time_estimate"] = timestamp["time"] - uptime["uptime_seconds"]
    p3["boot_time_exact_verified"] = False
    host["host_control_detail"]["observations"]["p3"] = p3
    block = host["host_control_detail"]["observations"]["control"]["block_inventory"]
    for filename, doc in raw._host_report_documents(host, "host-report.json"):
        ledger.put(filename, doc)
    guest_verdict = ({**verdict, "outcomes": dict(verdict["outcomes"])}
                     if route_index is not None else verdict)
    metadata_slots = {t["type"]+":"+t["vmid"]: i for i,t in enumerate((*selected,*external))}
    app_slots = {(w.unit.target,w.source): w.slot for w in work if w.source in ("pbs-acl", "pbs-versions", ex.P3_DOCKER)}
    for i, (key, target) in enumerate(targets.items()):
        row = deep._project_guest_ledger(fd, guest_verdict, only=key, route_index=route_index, rows_only=True)[0]
        row["generation"] = generations[key]
        row["source_states"] = by_target[key]
        row["bounded_stage_complete"] = False
        row.pop("budget", None)  # I03 allocation schema does not describe this ledger.
        if key in blocked:
            row.update(state="UNKNOWN", observations={}, bounded_stage_complete=False)
            row.pop("pve_configuration", None)
            row.pop("personal_appliance", None)
            row.pop("personal_runtime_paths", None)
            row.pop("runtime_service_label_observation", None)
            row.pop("systemd_coverage", None)
            row.pop("application_applicability", None)
        config=row.get("pve_configuration",{})
        ops=config.get("evidence_operations",[])
        external_config = len(ops) == 1 and re.fullmatch(r"e" + deep.C06_SLOT_PATTERN + r"-config", ops[0])
        if row.get("state") == "GUEST_STOPPED" and key not in blocked:
            # One observed PVE declaration, not a running guest or a stable
            # snapshot. No new status/config/guest operation is scheduled.
            doc = raw._guest_json(fd, ops[0], ex.SEGMENT) if external_config and config.get("state") == "OBSERVED" else None
            qualified = type(doc) is dict and doc.get("lock") in (None, "")
            row["p2_volume_membership_scope"] = {
                "state": "DECLARATION_ONLY" if qualified else "CONFIG_UNQUALIFIED",
                "evidence_operations": ops, "snapshot_consistency_verified": False,
                "effective_attachment_verified": False, "full_inventory_verified": False}
            if qualified:
                row["p2_volume_membership"] = _p2_backend_membership(doc, stores, lvm, p2.get("p2_zfs_properties"), node=node)
                for member in row["p2_volume_membership"]:
                    member["evidence_ids"][:0] = ops
                row["p3_network_declaration"] = _p3_guest_network(doc, p3["ip-links"], node=node)
        if external_config and ledger.projected and config.get("state") == "OBSERVED":
            # The guard projection drops arbitrary config details; omitted
            # passthrough, options and mounts cannot be reported as absent.
            config.update(state="UNKNOWN", detail=None, declared_references=None)
        if key not in blocked and row.get("state") not in ("TARGET_CHANGED","UNKNOWN","ACCESS_UNAVAILABLE") and config.get("state") in ("OBSERVED","UNKNOWN") and len(ops)==2:
            docs=[raw._guest_json(fd,op,ex.SEGMENT) for op in ops]
            if docs[0] is not None and docs[0]==docs[1]:
                row["p2_volume_membership"]=_p2_backend_membership(docs[0],stores,lvm,p2.get("p2_zfs_properties"),node=node)
                for member in row["p2_volume_membership"]:
                    member["evidence_ids"][:0]=ops
                row["p3_network_declaration"] = _p3_guest_network(docs[0], p3["ip-links"], node=node)
        if key not in blocked:
            j = metadata_slots[key]
            # Publish bounded summary, not snapshot names or pending values.
            snapshot = _p3_saved(fd, f"x{j:03d}-p3-snapshot", "p3-snapshot", node=node, projected=ledger.projected)
            pending = _p3_saved(fd, f"x{j:03d}-p3-pending", "p3-pending", node=node, projected=ledger.projected)
            row["p3_pve_metadata"] = {"snapshot_count": None if snapshot is None else sum(not r["current"] for r in snapshot),
                "snapshot_times": None if snapshot is None else [r["snaptime"] for r in snapshot if not r["current"] and "snaptime" in r],
                "pending_count": None if pending is None else sum(r["pending"] or r["delete"] for r in pending),
                "pending_categories": None if pending is None else dict(Counter(r["category"] for r in pending if r["pending"] or r["delete"])),
                "evidence_operations": [f"x{j:03d}-{source}" for source in ex.P3_TARGET_METADATA],
                "configuration_consistency_verified": False, "full_inventory_verified": False}
        if ledger.projected:
            row["w2_native"] = _w2_native_scope(fd, plan, target, row, guards.get(key), node=node,
                stores=stores, links=p3["ip-links"], blocked=key in blocked)
            g = f"x{metadata_slots[key]:03d}-{ex.W2_WORKLOAD}"
            sample = (_p3_saved(fd, g, ex.W2_WORKLOAD, node=node, projected=True)
                      if key not in blocked and drift_state == "ENDPOINTS_MATCH" and by_target[key].get(ex.W2_WORKLOAD) in ("PARTIAL", "OBSERVED") else None)
            if sample is not None and sample["state"] in ("SYNTHETIC_BOUND", "OBSERVED_RUNTIME"):
                row["w2_native"]["workload"].update(state=sample["state"], evidence_operation=g,
                    sample=sample, cgroup_attribution_verified=sample["attribution_verified"], ancestor_limits_verified=False)
            elif ledger.native is not None and row["w2_native"]["workload"]["state"] == "BLOCKED_BY_POLICY":
                row["w2_native"]["workload"].update(state="ACCESS_UNAVAILABLE",
                    reason="NO_QUALIFIED_WORKLOAD_CAPTURE" if type(w2_selection) is frozenset and target["type"] in w2_selection else "VERSION_SCHEMA_UNQUALIFIED")
            cc = f"x{metadata_slots[key]:03d}-{ex.W2_CURRENT}"
            current = (_p3_saved(fd, cc, ex.W2_CURRENT, node=node, projected=True)
                       if key not in blocked and drift_state == "ENDPOINTS_MATCH" and by_target[key].get(ex.W2_CURRENT) in ("PARTIAL", "OBSERVED") else None)
            if current is not None:
                typed = current["_w2"]
                row["w2_native"]["current_configuration"] = {"state": "CURRENT_CONFIG_REPORTED", "evidence_operation": cc,
                    "fields": typed["fields"], "fixture_only": typed["fixture_only"], "effective_configuration_verified": False}
                row["w2_native"]["current_configuration_verified"] = not typed["fixture_only"]
                row["w2_native"]["synthetic_schema_only"] = typed["fixture_only"]
                row["w2_native"]["additional_actual_fields_authorized"] = not typed["fixture_only"]
            else:
                row["w2_native"]["current_configuration"] = {"state": "ACCESS_UNAVAILABLE", "effective_configuration_verified": False,
                    "reason": "VERSION_SCHEMA_UNQUALIFIED" if ledger.native is not None and (type(w2_selection) is not frozenset or target["type"] not in w2_selection) else "NO_QUALIFIED_CURRENT_CAPTURE"}
        if key not in blocked and row.get("state") not in ("GUEST_STOPPED", "TARGET_CHANGED", "UNKNOWN", "ACCESS_UNAVAILABLE"):
            docker_state = "ACCESS_UNAVAILABLE"
            docker_slot = app_slots.get((key, ex.P3_DOCKER))
            docker_read = ledger.results.get(docker_slot+"-read", {}) if docker_slot else {}
            # Qualify only the reviewed route, never global Docker absence.
            # A launched, failed or uncertain read must not become inactive.
            if target["type"] == "qemu":
                docker_state = "UNSUPPORTED"
            elif (docker_read.get("state") == "ACCESS_UNAVAILABLE" and
                  docker_read.get("argv_sha256") is None and not docker_read.get("streams")):
                from .admin_readonly_runtime import LINUX_DISTRIBUTION_MANAGERS
                platform = row.get("observations", {}).get("platform", {})
                manager = LINUX_DISTRIBUTION_MANAGERS.get(platform.get("distribution_id"))
                applicability = row.get("application_applicability", {}).get("app-docker-unit")
                services = [r for r in row.get("personal_appliance", {}).get("services", []) if r["unit"] == "docker.service"]
                if platform.get("status") == "observed" and manager in ("rpm", "apk"):
                    docker_state = "UNSUPPORTED"
                elif by_target[key].get(ex.P3_DOCKER) == "NOT_APPLICABLE":
                    docker_state = "NOT_APPLICABLE"
                elif (applicability == "ELIGIBLE" and len(services) == 1 and
                      services[0]["state"] == "OBSERVED" and services[0]["load_state"] == "loaded" and
                      services[0]["active_state"] == "inactive" and services[0]["main_pid"] is None):
                    docker_state = "INACTIVE"
            row["p3_docker_scope"] = {"inventory_state": docker_state, "activation_excluded_verified": False,
                                       "actual_transport_verified": False}
            for source in (ex.P3_DOCKER, "pbs-versions"):
                slot = app_slots.get((key, source))
                if slot is None or by_target[key].get(source) != "PARTIAL":
                    continue
                state, text = deep._guest_observation(fd, plan, target, slot, ex.SEGMENT)
                if state != "OBSERVED":
                    continue
                try:
                    data = text.encode("utf-8")
                    if not ledger.projected:
                        _, data = ex._project_stdout(source, data, node=node)
                    if not ex._verify_projected_stdout(source, data, node=node):
                        continue
                    value = json.loads(data)
                    if source == ex.P3_DOCKER:
                        # Keep large detail arrays in sealed evidence; the report
                        # records bounded per-resource counts, not live proof.
                        inventory = ex._p3_docker_query_candidate(value["responses"], daemon_active=True, activation_excluded=True, dispositions=value.get("dispositions"))
                        scope_state = "PARTIAL"
                        if "request_states" in inventory and not any(v is not None for v in inventory["inventory"].values()):
                            scope_state = ("ACCESS_UNAVAILABLE" if all(v == "ACCESS_UNAVAILABLE" for v in inventory["request_states"].values()) else "UNKNOWN")
                        row["p3_docker_scope"] = {"inventory_state":scope_state, "activation_excluded_verified":False,
                            "actual_transport_verified":False, "sealed_operation":slot+"-read", "planned_requests":inventory["planned_requests"],
                            "unplanned_inspect_count":inventory["unplanned_inspect_count"],
                            "visible_counts":{k:None if v is None else len(v["rows"]) for k,v in inventory["inventory"].items()}}
                        containers = inventory["inventory"]["containers"]
                        details = [{"id": r["id"], "restart_policy": r["restart_policy"], **r["inspect_metadata"]}
                                   for r in (containers["rows"] if containers is not None else ()) if "inspect_metadata" in r]
                        if "request_states" in inventory or details:
                            row["observations"]["w3_docker"] = {"inspect_details": details,
                                "request_states": [{"route": k, "state": v} for k,v in sorted(inventory.get("request_states",{}).items())],
                                "sealed_operation":slot+"-read", "effective_resources_verified":False,
                                "physical_mount_binding_verified":False, "missing_field_meaning":"UNKNOWN",
                                "resource_units":{"Memory":"bytes", "MemorySwap":"bytes_memory_plus_swap",
                                                  "NanoCpus":"nano_cpus", "CpuQuota":"microseconds", "CpuPeriod":"microseconds",
                                                  "PidsLimit":"count"}}
                    else:
                        row["p3_pbs_version"] = value
                except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
                    pass
            if target["type"] == "lxc" and "pbs-acl" in by_target[key]:
                prefix = app_slots.get((key,"pbs-acl"))
                # The source is published only from a guarded, sealed read.
                acl = None
                if prefix is not None and by_target[key]["pbs-acl"] == "PARTIAL":
                    state, data = deep._guest_observation(fd, plan, target, prefix, ex.SEGMENT)
                    if state == "OBSERVED":
                        try:
                            if ledger.projected:
                                if ex._verify_projected_stdout("pbs-acl", data.encode("ascii"), node=node):
                                    acl = json.loads(data)
                            else:
                                acl = ex._p3_pbs_acl(json.loads(data, object_pairs_hook=raw._unique_pairs))
                        except (ValueError, TypeError, UnicodeError, RecursionError):
                            pass
                row["p3_pbs_acl"] = {"metadata": acl, "all_acl_paths_visible_proven": False}

        documents = raw._guest_report_pages(row, i)
        if documents[-1][1].get("state") == "DEFERRED_SIZE_LIMIT" and "w3_docker" in row["observations"]:
            # Prefer retaining already supported report details; raw stays sealed.
            row["observations"]["w3_docker"] = {"state":"DEFERRED_SIZE_LIMIT"}
            documents = raw._guest_report_pages(row, i)
            if documents[-1][1].get("state") == "DEFERRED_SIZE_LIMIT":
                row["observations"].pop("w3_docker")
                documents = raw._guest_report_pages(row, i)
        if ledger.projected and documents[-1][1].get("state") == "DEFERRED_SIZE_LIMIT":
            # The new report detail must not displace previously supported
            # evidence or widen the existing 64 KiB publication contract.
            w2 = row["w2_native"]
            row["w2_native"] = {**{k: v for k, v in w2.items() if k not in ("runtime_gauges", "pending_typed", "current_configuration", "workload")},
                "workload": {"state": "DEFERRED_SIZE_LIMIT", "cgroup_attribution_verified": False, "ancestor_limits_verified": False},
                "declaration": {**{k: v for k, v in w2["declaration"].items() if k != "typed_fields"},
                "state": "DEFERRED_SIZE_LIMIT", "volume_slots": None, "network_slots": None},
                "current_configuration_verified": False}
            documents = raw._guest_report_pages(row, i)
            if documents[-1][1].get("state") == "DEFERRED_SIZE_LIMIT":
                row["w2_native"] = {"state": "DEFERRED_SIZE_LIMIT"}
                documents = raw._guest_report_pages(row, i)
                if documents[-1][1].get("state") == "DEFERRED_SIZE_LIMIT":
                    # No room even for the marker: preserve the original
                    # report contract. Missing W2 detail is not absence proof.
                    row.pop("w2_native")
                    documents = raw._guest_report_pages(row, i)
        for filename, doc in documents:
            ledger.put(filename, doc)
    report = {**ledger.report_binding(), "private_only": True,
              **({"delegated_fixture_recorded": manifest["delegated_fixture"],
                  "fixed_platform_fixture_recorded": manifest["fixed_platform_fixture"]} if ledger.native is None else {}),
              "discovered": len(inventory), "eligible": len(selected), "planned": len(work), "attempted": count,
              "counts": dict(counts), "count_scope": "capture-dispositions-not-observed-fields", "block_rows": len(block),
              "raw_bytes": ledger.used, "chain": ledger.chain, "full_inventory_verified": False,
              "host_report": "host-report.json", "guest_reports": len(targets),
              "checkpoint_chain": ledger.batch_chain, "batch_count": ledger.batch_count,
              "page_coverage": "page-coverage.json", "inventory_drift": "inventory-drift.json",
              "inventory_drift_state": drift_state, "state": "PARTIAL", "stop_reason": "PLAN_EXHAUSTED",
              "discovery_pages": (len(inventory)+127)//128,
              **({"assignment_pages": ledger.assignment_pages, "assigned_sources": ledger.assigned_sources,
                  "plan_pages": ledger.plan_pages, "disposition_pages": disposition_pages} if ledger.paged else {}),
              **({"projected_fixture_recorded": True} if ledger.projected and ledger.native is None else {})}
    if ledger.native is not None:
        report["state"] = {0: "BOUNDED_SUCCESS", 1: "PARTIAL", 3: "REQUIRED_COLLECTION_FAILED"}[_native_exit(ledger, report)]
    ledger.put("report.json", report)
    return report


def run_fixture(base, *, node, window, fixtures, bounded=False, delegated=False, pressure_samples=None, kernel_pressure=False, fixed_platform=False, projected=False):
    """Only synthetic data; explicitly request real disposable delegation or group-only workers."""
    if (Path("/etc/pve").exists() or type(fixtures) is not dict or type(bounded) is not bool
            or type(delegated) is not bool or (delegated and not bounded)
            or type(fixed_platform) is not bool or (fixed_platform and not bounded)
            or type(projected) is not bool or (projected and fixed_platform and not delegated)
            or type(kernel_pressure) is not bool or (kernel_pressure and (not bounded or pressure_samples is not None))
            or (pressure_samples is not None and (not bounded or type(pressure_samples) is not dict))):
        raise raw.LocalAuditError("C06 fixture admission denied")
    raw._page_window(window, PAGES)
    if fixed_platform and raw._fixed_host_vectors("host-platform", v2=False, window=window)[0] in fixtures:
        raise raw.LocalAuditError("Ambiguous fixed platform fixture source")
    if window["node"] != node:
        raise ValueError("C06 node/window mismatch")
    deadline = SessionDeadline()
    parent = raw._private_dir(base)
    fd = None
    name = "run-" + uuid.uuid4().hex
    boot = ex._boot_id()
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = raw._new_dir(parent, name)
        path = Path(base) / name
        def check():
            ex._notify_progress()
            raw._check_path_binding(base, parent)
            raw._check_binding(parent, name, fd)
            if ex._boot_id() != boot or deadline.remaining_ns() == 0:
                raise raw.LocalAuditError("C06 session identity or deadline lost")
        manifest = {"profile": PROFILE, "session": name, "boot": boot, "node": node, "window": window,
                    "source_sha256": _source_sha(), "fixture_only": True, "bounded_fixture": bounded,
                    "delegated_fixture": delegated, "synthetic_pressure": pressure_samples is not None,
                    "kernel_pressure": kernel_pressure, "outer_supervisor_fixture": delegated,
                    "fixed_platform_fixture": fixed_platform, "projected_fixture": projected}
        boundary_context = ex.delegated_leaf if delegated else ex._fixture_group
        with boundary_context() as boundary:
            if boundary.enforced is not delegated:
                raise raw.LocalAuditError("C06 fixture boundary mismatch")
            boundary.check_limits(force=True)
            def collect_and_verify():
                budget = ex.BatchBudget(deadline, ex.Policy(), boundary.usage()) if bounded else None
                ledger = Ledger(fd, fixtures, budget=budget, boundary=boundary, check=check, deadline=deadline,
                                pressure_samples=pressure_samples, pressure_enabled=pressure_samples is not None or kernel_pressure,
                                delegated=delegated, kernel_pressure=kernel_pressure,
                                fixed_platform=fixed_platform, window=window, projected=projected)
                ledger.put("manifest.json", manifest)
                _drive(ledger, manifest, deadline)
                replay = ex._bounded_replay(path, deadline, ex.Policy(), boundary, collector=True)
                if replay["state"] != "REPLAY_VERIFIED":
                    raise raw.LocalAuditError("C06 independent replay failed")
                boundary.check_limits(force=True)
                if boundary.populated():
                    raise raw.LocalAuditError("C06 fixture boundary not empty")
                check()
                fs = os.fstatvfs(parent)
                reserve = max(2 * 1024**3, fs.f_blocks * fs.f_frsize // 10)
                if ledger.stored + 8192 > ex.DISK_CAP or raw._free(parent) - 8192 < reserve:
                    raise raw.LocalAuditError("C06 verification receipt storage exhausted")
                return {"profile": PROFILE, "session": name, "replay": replay, "actual_pve": False}
            if delegated:
                # Keep a separate bounded window for committing the final
                # receipt after independent collection/replay child exit.
                receipt = ex._supervise_fixture(collect_and_verify, boundary=boundary, deadline=deadline,
                                                policy=ex.Policy(), reserve_ns=30 * ex.NS)
            else:
                receipt = collect_and_verify()
            check()
            if (type(receipt) is not dict or set(receipt) != {"profile", "session", "replay", "actual_pve"}
                    or receipt["profile"] != PROFILE or receipt["session"] != name or receipt["actual_pve"] is not False
                    or type(receipt["replay"]) is not dict or receipt["replay"].get("state") != "REPLAY_VERIFIED"
                    or receipt["replay"].get("integrity_verified") is not True
                    or not raw._is_sha(receipt["replay"].get("result_sha256"))):
                raise raw.LocalAuditError("C06 supervisor receipt binding mismatch")
            # Final receipt is published only after successful outer exit.
            # Its fsync is also inside a bounded child, not the parent loop.
            def publish_receipt():
                check()
                raw._publish(parent, name + "-verification.json", receipt)
                ex._notify_progress("P")
                return {"published": True}
            if delegated:
                if ex._supervise_fixture(publish_receipt, boundary=boundary, deadline=deadline,
                                          policy=ex.Policy()) != {"published": True}:
                    raise raw.LocalAuditError("C06 receipt publication unverified")
            else:
                publish_receipt()
            check()
        return path
    except OSError as exc:
        if ex._storage_interrupted(exc):
            raise ex.StorageInterrupted("C06 storage write interrupted; unverified evidence retained") from exc
        raise
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def _read_manifest(fd, path):
    manifest = raw._meta(fd, "manifest.json")
    if (set(manifest) != {"profile", "session", "boot", "node", "window", "source_sha256", "fixture_only", "bounded_fixture", "delegated_fixture", "synthetic_pressure", "kernel_pressure", "outer_supervisor_fixture", "fixed_platform_fixture", "projected_fixture"}
            or manifest["profile"] != PROFILE or manifest["session"] != Path(path).name or manifest["source_sha256"] != _source_sha()
            or manifest["fixture_only"] is not True or type(manifest["bounded_fixture"]) is not bool
            or type(manifest["delegated_fixture"]) is not bool
            or type(manifest["synthetic_pressure"]) is not bool
            or type(manifest["projected_fixture"]) is not bool
            or (manifest["projected_fixture"] and manifest["fixed_platform_fixture"] and not manifest["delegated_fixture"])
            or type(manifest["fixed_platform_fixture"]) is not bool
            or (manifest["fixed_platform_fixture"] and not manifest["bounded_fixture"])
            or type(manifest["outer_supervisor_fixture"]) is not bool
            or manifest["outer_supervisor_fixture"] != manifest["delegated_fixture"]
            or type(manifest["kernel_pressure"]) is not bool
            or (manifest["kernel_pressure"] and manifest["synthetic_pressure"])
            or ((manifest["delegated_fixture"] or manifest["synthetic_pressure"] or manifest["kernel_pressure"]) and not manifest["bounded_fixture"])):
        raise raw.LocalAuditError("C06 manifest mismatch")
    raw._page_window(manifest["window"], PAGES)
    if manifest["window"]["node"] != manifest["node"]:
        raise raw.LocalAuditError("C06 node/window mismatch")
    return manifest


def _replay_ledger(fd, manifest, *, check=None):
    return Ledger(fd, check=check, pressure_enabled=manifest["synthetic_pressure"] or manifest["kernel_pressure"],
                    delegated=manifest["delegated_fixture"], kernel_pressure=manifest["kernel_pressure"],
                    fixed_platform=manifest["fixed_platform_fixture"], window=manifest["window"], projected=manifest["projected_fixture"])


def verify_session(path):
    fd = raw._private_dir(path)
    try:
        snapshot = raw._file_snapshot(fd)
        manifest = _read_manifest(fd, path)
        ledger = _replay_ledger(fd, manifest)
        ledger.put("manifest.json", manifest)
        report = _drive(ledger, manifest, SessionDeadline(clock_ns=lambda: 0))
        if ledger.files != set(snapshot):
            raise raw.LocalAuditError("C06 unexpected or unsealed evidence")
        raw._finish_snapshot(path, fd, snapshot)
        return {**report, "integrity_verified": True}
    finally:
        os.close(fd)


def inspect_interrupted_session(path):
    """Offline read-only crash diagnosis, not resume or a new success seal.

    Reconstruct the same deterministic ledger as far as committed evidence
    permits. A pending/guarded record is never accepted by raw._meta.
    Missing or damaged suffixes remain unverified; no writes/deletion/retry.
    """
    path = Path(path)
    if Path("/etc/pve").exists() or not re.fullmatch(r"run-[0-9a-f]{32}", path.name):
        raise raw.LocalAuditError("Offline interrupted session required")
    deadline = SessionDeadline()
    parent = raw._private_dir(path.parent)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = raw._private_dir(path)
        try:
            def inspect():
                snapshot = raw._file_snapshot(fd)
                def check():
                    raw._check_path_binding(path.parent, parent)
                    raw._check_binding(parent, path.name, fd)
                    if deadline.remaining_ns() == 0:
                        raise raw.LocalAuditError("Interrupted inspection deadline")
                    ex._notify_progress()
                summary = {"state": "UNVERIFIED_INTERRUPTED", "integrity_verified": False,
                           "receipt_verified": False, "actual_pve": False, "resume_authorized": False,
                           "files_present": len(snapshot), "pending_or_guarded_files": sum(
                               n.endswith(".pending") or n.endswith(raw._CHECKPOINT_SUFFIX) for n in snapshot),
                           "replayed_results": 0, "replayed_checkpoints": 0, "checkpoint_chain": None,
                           "checkpointed_operations": 0, "validated_uncheckpointed_results": 0,
                           "reason": "MISSING_OR_INVALID_MANIFEST"}
                try:
                    manifest = _read_manifest(fd, path)
                except (FileNotFoundError, raw.LocalAuditError, ValueError, TypeError, KeyError):
                    raw._finish_snapshot(path, fd, snapshot)
                    check()
                    return summary
                ledger = _replay_ledger(fd, manifest, check=check)
                try:
                    ledger.put("manifest.json", manifest)
                    report = _drive(ledger, manifest, SessionDeadline(clock_ns=lambda: 0))
                except FileNotFoundError:
                    summary["reason"] = "INCOMPLETE_OR_UNCOMMITTED_LEDGER"
                except (raw.LocalAuditError, ValueError, TypeError, KeyError, OSError):
                    summary["reason"] = "INVALID_OR_UNVERIFIED_LEDGER"
                else:
                    if ledger.files == set(snapshot):
                        summary.update(state="SEALED_REPLAYABLE", reason="RECEIPT_NOT_VERIFIED")
                        expected = {"profile": PROFILE, "session": path.name, "actual_pve": False,
                                    "replay": {"state": "REPLAY_VERIFIED", "integrity_verified": True,
                                               "result_sha256": ex._digest({**report, "integrity_verified": True})}}
                        try:
                            receipt = raw._meta(parent, path.name+"-verification.json")
                        except FileNotFoundError:
                            pass
                        except (raw.LocalAuditError, ValueError, TypeError, OSError):
                            summary.update(reason="INVALID_OR_UNCOMMITTED_RECEIPT")
                        else:
                            if receipt == expected and raw._meta(parent, path.name+"-verification.json") == expected:
                                summary.update(state="VERIFIED_RECEIPT", reason="VERIFIED",
                                               receipt_verified=True, integrity_verified=True)
                            else:
                                summary.update(reason="RECEIPT_MISMATCH")
                    else:
                        summary["reason"] = "UNSEALED_OR_EXTRA_FILES"
                summary.update(replayed_results=len(ledger.results), replayed_checkpoints=ledger.batch_count,
                               checkpoint_chain=ledger.batch_chain, checkpointed_operations=ledger.batch_first,
                               validated_uncheckpointed_results=max(0,len(ledger.results)-ledger.batch_first))
                raw._finish_snapshot(path, fd, snapshot)
                check()
                return summary
            # Reuse the independent parent; at most the existing 1h replay
            # budget, no authority to launch any worker or resume the session.
            return ex._supervise_fixture(inspect, boundary=ex.FixtureGroup(), deadline=deadline,
                                         policy=ex.Policy(), reserve_ns=(86_400-3600)*ex.NS)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def verify_receipt(path):
    """Recompute the sealed session and compare the independent child receipt."""
    path = Path(path)
    fd = raw._private_dir(path.parent)
    try:
        name = path.name + "-verification.json"
        receipt = raw._meta(fd, name)
        report = verify_session(path)
        expected = {"profile": PROFILE, "session": path.name, "actual_pve": False,
                    "replay": {"state": "REPLAY_VERIFIED", "integrity_verified": True,
                               "result_sha256": ex._digest(report)}}
        if receipt != expected or raw._meta(fd, name) != expected:
            raise raw.LocalAuditError("C06 replay receipt mismatch")
        raw._check_path_binding(path.parent, fd)
        return receipt
    finally:
        os.close(fd)


def _native_manifest(fd, path):
    from .mvp02_admission import validate_start_manifest
    manifest = raw._meta(fd, "manifest.json")
    if (type(manifest) is not dict or set(manifest) != {"schema", "session", "boot", "node", "window", "source_sha256", "admission", "collection_started_elapsed_ns"}
            or manifest["schema"] != "pve-deepaudit-native-c06-v1" or manifest["session"] != Path(path).name
            or manifest["source_sha256"] != _source_sha()):
        raise raw.LocalAuditError("Native C06 manifest mismatch")
    admission = validate_start_manifest(manifest["admission"])
    if (admission["session"] != manifest["session"] or admission["boot"] != manifest["boot"]
            or admission["registry_sha256"] != manifest["source_sha256"]):
        raise raw.LocalAuditError("Native C06 admission binding mismatch")
    raw._page_window(manifest["window"], PAGES)
    if manifest["window"]["node"] != manifest["node"]:
        raise raw.LocalAuditError("Native C06 node/window mismatch")
    return manifest


def _native_exit(ledger, report):
    # Preserve the v2 minimum Host collection semantics, but grade from this
    # independently reconstructed C06 source ledger and dispositions only.
    # host-platform is the existing hostname-free uname -srm projection;
    # the unprojected legacy uname -a route is not a success prerequisite.
    required = ("host-platform", "cpu", "block-devices", "interfaces", "pve-version", "guest-nodes", "guest-resources",
                "pve-storage-config", "host-block-transport")
    if any(ledger.results.get(op, {}).get("state") != "SUCCESS" for op in required) or ledger.discovered is None:
        return 3
    if report["stop_reason"] != "PLAN_EXHAUSTED":
        return 1
    host = raw._meta(ledger.fd, "host-report.json")
    control = host.get("host_control_detail", {}).get("source_states", {})
    if any(control.get(op) not in ("OBSERVED", "PARTIAL") for op in ("pve-storage-config", "host-block-transport")):
        return 3
    pages = raw._meta(ledger.fd, "page-coverage.json")
    if (report.get("inventory_drift_state") != "ENDPOINTS_MATCH" or not report.get("planned")
            or sum(report["counts"].values()) != report["planned"]
            or any(state not in ("OBSERVED", "NOT_APPLICABLE") for state in report["counts"])
            or pages.get("all_fixed_pages_qualified") is not True
            or pages.get("coverage") != "WINDOW_END_OBSERVED_NOT_SNAPSHOT"
            or pages.get("duplicate_keys") != 0 or pages.get("order_inversions_observed") != 0):
        return 1
    return 0


def _native_drive(ledger, manifest, deadline):
    start = manifest["collection_started_elapsed_ns"]
    if (type(start) is not int or not 0 <= start < 82_800 * ex.NS or
            (ledger.recording and start != ledger.budget.started)):
        raise raw.LocalAuditError("Native initial batch timing mismatch")
    ledger.batch_start = ledger.native_elapsed_end = start
    ledger.put("manifest.json", manifest)
    report = _drive(ledger, manifest, deadline)
    receipt = {"schema": "pve-deepaudit-native-deep-receipt-v1", "profile": report["profile"],
               "session": manifest["session"], "admission_sha256": report["admission_sha256"],
               "plan_sha256": report["plan_sha256"], "commit": report["commit"],
               "manifest_sha256": report["manifest_sha256"], "registry_sha256": report["registry_sha256"],
               "actual_options": report["actual_options"], "actual_options_verified": report["actual_options_verified"],
               "actual_pve": report["actual_pve"], "observation_scope": report["observation_scope"], "full_inventory_verified": False,
               "audit_status": report["state"],
               "exit_code": _native_exit(ledger, report), "report_sha256": ex._digest(report)}
    ledger.put("native-closure.json", receipt)
    return receipt


def verify_native_session(path, *, expected_admission_sha256):
    """Read-only exact byte/replay consistency; never a new signature or live observation."""
    fd = raw._private_dir(path)
    try:
        snapshot = raw._file_snapshot(fd)
        manifest = _native_manifest(fd, path)
        from .mvp02_admission import _sha, _canonical
        if not raw._is_sha(expected_admission_sha256) or _sha(_canonical(manifest["admission"])) != expected_admission_sha256:
            raise raw.LocalAuditError("Native replay admission differs from independently supplied binding")
        ledger = Ledger(fd, recording=False, native=manifest["admission"], pressure_enabled=True,
                        delegated=True, kernel_pressure=True, projected=True, window=manifest["window"])
        receipt = _native_drive(ledger, manifest, SessionDeadline(clock_ns=lambda: 0))
        if ledger.files != set(snapshot):
            raise raw.LocalAuditError("Native C06 unexpected or unsealed evidence")
        raw._finish_snapshot(path, fd, snapshot)
        return {**receipt, "integrity_verified": True}
    finally:
        os.close(fd)


def _run_native_session(base, admission, deadline, *, node, window):
    """Trusted Control candidate: active consumed approval and one owned leaf.

    No public CLI or installation path. All persistence uses existing private
    ledger primitives and a separate watchdog/replay before a final receipt.
    """
    from .mvp02_admission import require_active, native_target_identity, validate_start_manifest
    require_active(admission, deadline, collection=True)
    validate_start_manifest(admission)
    raw._page_window(window, PAGES)
    if (window["node"] != node or native_target_identity() != (node, admission["target_sha256"])
            or admission["registry_sha256"] != _source_sha()):
        raise raw.LocalAuditError("Native C06 source or target binding mismatch")
    name = admission["session"]
    parent = raw._private_dir(base)
    fd = None
    owner = os.getpid()
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd = raw._new_dir(parent, name)
        path = Path(base) / name
        manifest = {"schema": "pve-deepaudit-native-c06-v1", "session": name, "boot": admission["boot"],
                    "node": node, "window": window, "source_sha256": _source_sha(), "admission": admission}
        def check():
            require_active(admission, deadline)
            if os.getpid() != owner and os.getppid() != owner:
                raise raw.LocalAuditError("Native C06 supervisor parent lost")
            raw._check_path_binding(base, parent)
            raw._check_binding(parent, name, fd)
            if native_target_identity() != (node, admission["target_sha256"]):
                raise raw.LocalAuditError("Native C06 target drift")
            ex._notify_progress()
        with ex.delegated_leaf(admission=admission, deadline=deadline) as boundary:
            boundary.check_limits(force=True)
            def collect_and_verify():
                check()
                budget = ex.BatchBudget(deadline, ex.Policy(), boundary.usage())
                ledger = Ledger(fd, recording=True, native=admission, budget=budget, boundary=boundary,
                                check=check, deadline=deadline, pressure_enabled=True, delegated=True,
                                kernel_pressure=True, projected=True, window=window)
                receipt = _native_drive(ledger, {**manifest, "collection_started_elapsed_ns": budget.started}, deadline)
                replay = ex._bounded_replay(path, deadline, ex.Policy(), boundary, collector=True, native_admission=admission)
                expected = ex._digest({**receipt, "integrity_verified": True})
                if replay != {"state": "REPLAY_VERIFIED", "integrity_verified": True, "result_sha256": expected}:
                    raise raw.LocalAuditError("Native C06 independent replay mismatch")
                boundary.check_limits(force=True)
                if boundary.populated():
                    raise raw.LocalAuditError("Native C06 containment uncertain")
                check()
                fs = os.fstatvfs(parent)
                reserve = max(2 * 1024**3, fs.f_blocks * fs.f_frsize // 10)
                if ledger.stored + 8192 > ex.DISK_CAP or raw._free(parent) - 8192 < reserve:
                    raise raw.LocalAuditError("Native C06 receipt storage exhausted")
                return {**receipt, "integrity_verified": True, "replay": replay}
            receipt = ex._supervise_fixture(collect_and_verify, boundary=boundary, deadline=deadline,
                                            policy=ex.Policy(), reserve_ns=30*ex.NS, admission=admission)
            check()
            binding = {k: admission[k] for k in ("profile", "session", "commit", "manifest_sha256", "registry_sha256", "plan_sha256")}
            if (any(receipt.get(k) != v for k,v in binding.items()) or receipt.get("integrity_verified") is not True
                    or receipt.get("actual_options") != admission["approved_options"]
                    or receipt.get("actual_options_verified") is not True or receipt.get("full_inventory_verified") is not False
                    or type(receipt.get("exit_code")) is not int or receipt["exit_code"] not in (0,1,3)
                    or receipt.get("replay") != {"state": "REPLAY_VERIFIED", "integrity_verified": True,
                         "result_sha256": ex._digest({k:v for k,v in receipt.items() if k != "replay"})}):
                raise raw.LocalAuditError("Native C06 receipt binding mismatch")
        # The owned cgroup must be proved empty and removed before the
        # final receipt is published. This child only publishes metadata.
        def publish():
            check()
            raw._publish(parent, name + "-native-verification.json", receipt)
            ex._notify_progress("P")
            return {"published": True}
        if ex._supervise_fixture(publish, boundary=ex.FixtureGroup(), deadline=deadline,
                                 policy=ex.Policy(), admission=admission) != {"published": True}:
            raise raw.LocalAuditError("Native C06 receipt publication unverified")
        check()
        return receipt
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


# R07 is a separate private retrieval contract. It cannot launch collection.
NATIVE_EXPORT_SCHEMA = "pve-deepaudit-native-deep-archive-v1"
NATIVE_EXPORT_CAP = ex.DISK_CAP + 64*1024**2
NATIVE_EXPORT_FILES = 100_000
NATIVE_EXPORT_MANIFEST_CAP = 32*1024**2


def _export_name(value):
    return (type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}",value) is not None
            and not value.endswith((".",".pending")))


def export_native_session(base, *, session, commit, admission_sha256, receipt_sha256):
    """One exact sealed private audit -> stored ZIP, without collection or retry.

    Caller has verified installed Control and explicitly authorized retrieval.
    Bound the archive separately from the 24h collection. Preserve source
    bytes and incomplete publication on error; never select latest or overwrite.
    """
    import time
    import zipfile
    from .mvp02_admission import _hex
    if (type(session) is not str or not re.fullmatch(r"run-[0-9a-f]{32}",session)
            or not _hex(commit,40) or not _hex(admission_sha256,64) or not _hex(receipt_sha256,64)):
        raise raw.LocalAuditError("Exact export pins required")
    started = ex._boottime_ns()
    token = raw._DERIVED_DEADLINE.set(min(raw._DERIVED_DEADLINE.get(),time.monotonic()+3600))
    def check():
        raw._check_derived_deadline()
        if ex._boottime_ns()-started >= 3600*ex.NS:
            raise raw.LocalAuditError("Native export deadline exhausted")
    parent, fd = None, None
    name = session+"-native-audit.zip"
    pending = name+".pending"
    descriptor_name = session+"-native-archive.json"
    try:
        parent=raw._private_dir(base)
        fcntl.flock(parent,fcntl.LOCK_EX|fcntl.LOCK_NB)
        path=Path(base)/session
        fd=raw._private_dir(path)
        snapshot=raw._file_snapshot(fd)
        receipt=raw._meta(parent,session+"-native-verification.json")
        if (type(receipt) is not dict or receipt.get("schema")!="pve-deepaudit-native-deep-receipt-v1"
                or receipt.get("session")!=session or receipt.get("commit")!=commit or receipt.get("admission_sha256")!=admission_sha256
                or receipt.get("integrity_verified") is not True or receipt.get("exit_code") not in (0,1,3)
                or ex._digest(receipt)!=receipt_sha256):
            raise raw.LocalAuditError("Native export receipt mismatch")
        expected={k:v for k,v in receipt.items() if k!="replay"}
        if (receipt.get("replay")!={"state":"REPLAY_VERIFIED","integrity_verified":True,"result_sha256":ex._digest(expected)}
                or verify_native_session(path,expected_admission_sha256=admission_sha256)!=expected):
            raise raw.LocalAuditError("Native export replay mismatch")
        raw._finish_snapshot(path,fd,snapshot)
        check()
        if (not 0<len(snapshot)<=NATIVE_EXPORT_FILES or not all(_export_name(n) for n in snapshot)
                or len({n.casefold() for n in snapshot})!=len(snapshot)):
            raise raw.LocalAuditError("Unsafe archive inventory")
        total=sum(st[6] for st in snapshot.values())
        fs=os.fstatvfs(parent)
        reserve=max(2*1024**3,fs.f_blocks*fs.f_frsize//10)
        if total>ex.DISK_CAP or fs.f_bavail*fs.f_frsize-reserve<total+64*1024**2:
            raise raw.LocalAuditError("Archive storage unavailable")
        # Fail closed on all remnants; never replace an earlier receipt or ZIP.
        for filename in (name,pending,descriptor_name,descriptor_name+".pending",descriptor_name+".checkpoint.pending"):
            try: os.stat(filename,dir_fd=parent,follow_symlinks=False)
            except FileNotFoundError: continue
            raise raw.LocalAuditError("Archive already exists or publication interrupted")
        rows=[]
        with os.fdopen(raw._new_file(parent,pending),"wb") as output:
            with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_STORED,allowZip64=True) as archive:
                for filename, stamp in sorted(snapshot.items()):
                    check()
                    source=os.open(filename,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        before=os.fstat(source)
                        if (raw._file_stamp(before)!=stamp or not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
                                or before.st_uid!=os.geteuid() or stat.S_IMODE(before.st_mode)!=0o600):
                            raise raw.LocalAuditError("Archive source identity changed")
                        h,size=hashlib.sha256(),0
                        with archive.open("session/"+filename,"w",force_zip64=True) as out:
                            while True:
                                check()
                                block=os.read(source,65536)
                                if not block: break
                                size+=len(block)
                                if size>before.st_size:
                                    raise raw.LocalAuditError("Archive source grew")
                                h.update(block)
                                out.write(block)
                        if (size!=before.st_size or raw._file_stamp(os.fstat(source))!=stamp
                                or raw._file_stamp(os.stat(filename,dir_fd=fd,follow_symlinks=False))!=stamp):
                            raise raw.LocalAuditError("Archive source changed")
                        rows.append({"path":"session/"+filename,"bytes":size,"sha256":h.hexdigest()})
                    finally:
                        os.close(source)
                manifest={"schema":NATIVE_EXPORT_SCHEMA,"session":session,"commit":commit,
                          "admission_sha256":admission_sha256,"receipt_sha256":receipt_sha256,"files":rows}
                manifest_bytes=raw._metadata_bytes(manifest)
                if len(manifest_bytes)>NATIVE_EXPORT_MANIFEST_CAP:
                    raise raw.LocalAuditError("Archive manifest cap")
                archive.writestr("manifest.json",manifest_bytes)
                archive.writestr("receipt.json",raw._metadata_bytes(receipt))
            output.flush()
            os.fsync(output.fileno())
        raw._finish_snapshot(path,fd,snapshot)
        check()
        if raw._meta(parent,session+"-native-verification.json")!=receipt:
            raise raw.LocalAuditError("Archive receipt drift")
        info=raw._read_blob(parent,pending,NATIVE_EXPORT_CAP)
        descriptor={"schema":NATIVE_EXPORT_SCHEMA,"session":session,"commit":commit,"admission_sha256":admission_sha256,
                    "receipt_sha256":receipt_sha256,"manifest_sha256":hashlib.sha256(manifest_bytes).hexdigest(),
                    "archive_sha256":info["sha256"],"archive_bytes":info["bytes"],"archive_name":name,
                    "audit_exit_code":receipt["exit_code"],"private_only":True,"audit_reexecuted":False}
        raw._check_path_binding(base,parent)
        check()
        raw._rename_noreplace(parent,pending,name)
        os.fsync(parent)
        raw._publish(parent,descriptor_name,descriptor)
        return descriptor
    finally:
        if fd is not None: os.close(fd)
        if parent is not None: os.close(parent)
        raw._DERIVED_DEADLINE.reset(token)
