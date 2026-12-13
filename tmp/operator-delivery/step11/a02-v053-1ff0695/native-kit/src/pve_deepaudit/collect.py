"""Native Proxmox audit collectors: fixed GET calls and read-only OS utilities."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .command import SafeRunner
from .smart_state import is_explicit_standby


def as_json(rec: dict[str, Any]) -> Any | None:
    if rec["status"] != "ok" or rec["truncated"]:
        return None
    try:
        value = json.loads(rec["_stdout"])
        if isinstance(value, dict) and set(value) == {"data"}:
            return value["data"]
        return value
    except (ValueError, TypeError):
        return None


_TASK_UPID = re.compile(r"UPID:[A-Za-z0-9_.:@!-]{8,240}\Z")


def select_backup_task_sample_upids(records: dict[str, dict[str, Any]],
                                    limit: int = 8) -> list[str]:
    """Select bounded, unique task details from every observed page.

    Raw UPIDs are transient for local GETs only. Production SafeRunner stores
    only hashed UPIDs in evidence and puts raw selectors in a memory-only key.
    The first page receives up to four samples, then older visible pages each
    receive one, then unfilled slots go to newest remaining tasks. This does
    not establish complete history or a representative random sample.
    """
    cap = max(0, min(limit, 8))
    if not cap:
        return []
    pages: list[list[tuple[int, str]]] = []
    for n in range(5):
        rec = records.get("backup-tasks" if n == 0 else f"backup-task-page-{n}")
        if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("truncated"):
            break
        tasks = rec.get("_private_task_index")
        if tasks is None:  # mock collectors and legacy synthetic fixtures
            tasks = as_json(rec)
        if not isinstance(tasks, list) or len(tasks) > 200:
            break
        entries: list[tuple[int, str]] = []
        for task in tasks:
            if not isinstance(task, dict):
                continue
            if task.get("type") not in (None, "vzdump"):
                continue
            upid = task.get("upid")
            if not isinstance(upid, str) or not _TASK_UPID.fullmatch(upid):
                continue
            stamp = task.get("starttime")
            if type(stamp) is int and 0 < stamp < 4_102_444_800:
                started = stamp
            elif isinstance(stamp, str) and re.fullmatch(r"[0-9]{1,10}", stamp):
                started = min(int(stamp), 4_102_444_800)
            else:
                started = 0
            entries.append((started, upid))
        entries.sort(key=lambda x: x[0], reverse=True)
        pages.append(entries)
        if len(tasks) != 200:
            break

    chosen: list[str] = []
    seen: set[str] = set()
    def take(entry: tuple[int, str]) -> None:
        if len(chosen) < cap and entry[1] not in seen:
            chosen.append(entry[1])
            seen.add(entry[1])

    if pages:
        for row in pages[0][:min(4, cap)]:
            take(row)
        for page in pages[1:]:
            for row in page:
                if row[1] not in seen:
                    take(row)
                    break
        for row in sorted((entry for page in pages for entry in page),
                          key=lambda x: x[0], reverse=True):
            take(row)
            if len(chosen) == cap:
                break
    return chosen


def parse_snapshot_metadata(payload: Any) -> tuple[list[dict[str, Any]], str]:
    """Conservatively parse the PVE QEMU/LXC snapshot-list GET response.

    The 'current' pseudo-snapshot has no creation timestamp and is ignored.
    Malformed non-current entries prevent a complete coverage claim while valid
    snapshots are still evaluated for age. Names are hashed for report privacy.
    """
    if not isinstance(payload, list):
        return [], "invalid-response"
    if len(payload) > 200:
        return [], "truncated:snapshot-count"
    snapshots: list[dict[str, Any]] = []
    invalid = 0
    for entry in payload:
        if not isinstance(entry, dict):
            invalid += 1
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name or len(name) > 256:
            invalid += 1
            continue
        if name == "current":
            continue
        raw_time = entry.get("snaptime")
        if type(raw_time) is int:
            timestamp = raw_time
        elif isinstance(raw_time, str) and re.fullmatch(r"[0-9]{1,12}", raw_time):
            timestamp = int(raw_time)
        else:
            invalid += 1
            continue
        if timestamp < 1 or timestamp > 253402300799:
            invalid += 1
            continue
        ram = entry.get("vmstate")
        if type(ram) is bool:
            includes_ram: bool | None = ram
        elif ram in (0, 1, "0", "1"):
            includes_ram = str(ram) == "1"
        elif ram is None:
            includes_ram = None
        else:
            includes_ram = None
        snapshots.append({
            "name_hash": hashlib.sha256(name.encode("utf-8")).hexdigest()[:16],
            "created_unix": timestamp,
            "includes_ram": includes_ram,
        })
    return snapshots, ("ok" if invalid == 0 else f"partial:invalid-entries={invalid}")


def list_table(stdout: str) -> list[dict[str, str]]:
    """Parse qm list and pct list fallback without matching status headings."""
    result = []
    for line in stdout.splitlines()[1:]:
        columns = line.split()
        if columns and re.fullmatch(r"[1-9][0-9]{1,9}", columns[0]):
            result.append({"vmid": columns[0],
                           "status": next((x for x in columns[1:]
                                           if x in ("running", "stopped", "paused")),
                                          "unknown")})
    return result


class Collector:
    def __init__(self, runner: SafeRunner) -> None:
        self.runner = runner
        self.collected: dict[str, dict[str, Any]] = {}
        self.guests: list[dict[str, Any]] = []
        self.node_name = ""
        self.backup_task_since: int | None = None
        self.storage_probes: list[dict[str, Any]] = []
        self.requested_volume_targets: tuple[str, ...] = ()
        self.requested_prune_targets: tuple[str, ...] = ()
        self.volume_detail_probes: list[dict[str, Any]] = []
        self.prune_preview_probes: list[dict[str, Any]] = []
        self.node_rrd_info: dict[str, Any] | None = None
        self.node_rrd_evidence: str | None = None
        self.snapshot_config_probes: list[dict[str, Any]] = []
        self.p1_guest_probes: list[dict[str, Any]] = []
        self.backup_job_details: list[dict[str, Any]] = []
        self._snapshot_config_count = 0
        self._qga_disk_count = 0
        self._lxc_interface_count = 0

    def import_guest_local_evidence(
        self, envelopes: list[bytes], trusted_keys: dict[tuple[str, str], bytes],
        challenges: dict[tuple[str, str], str], *, now: Any = None,
        transport_outcomes: dict | None = None,
    ) -> dict[str, Any]:
        """Offline, out-of-band import against the current PVE guest inventory.

        Never invokes guest commands. The independent operator-provisioned
        key and nonce must be bound to the same guest outside this component.
        Only verified/minimized source coverage is persisted.
        """
        from .guest_evidence_import import correlate_guest_evidence
        return correlate_guest_evidence(
            {"guests": self.guests}, envelopes, trusted_keys, challenges,
            self.runner.store, now=now, transport_outcomes=transport_outcomes)

    def take(self, key: str, args: tuple[str, ...], category: str = "host") -> dict[str, Any]:
        rec = self.runner.run(category, key, args)
        self.collected[key] = rec
        return rec

    def discover_guest_inventory(self) -> None:
        resources = self.take("resources", ("pvesh", "get", "/cluster/resources",
                                            "--type", "vm", "--output-format", "json"))
        qm = self.take("qm-list", ("qm", "list"))
        pct = self.take("pct-list", ("pct", "list"))
        guests: dict[tuple[str, str], dict[str, Any]] = {}
        data = as_json(resources)
        if isinstance(data, list):
            for item in data:
                if not isinstance(item, dict):
                    continue
                kind = item.get("type")
                vmid = str(item.get("vmid", ""))
                if kind not in ("qemu", "lxc") or not re.fullmatch(r"[1-9][0-9]{1,9}", vmid):
                    continue
                guests[(kind, vmid)] = {
                    "type": kind, "vmid": vmid,
                    "name": str(item.get("name", ""))[:100],
                    "status": str(item.get("status", "unknown")),
                    "lock": (str(item["lock"])[:30] if isinstance(item.get("lock"), str) and item["lock"] in {
                        "backup", "clone", "create", "migrate", "rollback",
                        "snapshot", "snapshot-delete", "suspended", "suspending"
                    } else None),
                    "inventory_source": resources["id"]
                }
        for kind, rec in (("qemu", qm), ("lxc", pct)):
            if rec["status"] == "ok":
                for item in list_table(rec["_stdout"]):
                    k = (kind, item["vmid"])
                    if k not in guests:
                        guests[k] = {
                            "type": kind, **item, "name": "",
                            "inventory_source": rec["id"]
                        }
        self.guests = [guests[k] for k in sorted(
            guests, key=lambda x: (x[0], int(x[1])))]

    def scan(self) -> dict[str, Any]:
        self.take("hostname", ("hostname",))
        self.take("uname", ("uname", "-a"))
        self.take("pveversion", ("pveversion", "-v"))
        self.take("reboot-required", ("test", "-f", "/run/reboot-required"))
        self.take("sshd-effective", ("sshd", "-T"))
        self.take("pveproxy-defaults", ("cat", "/etc/default/pveproxy"))
        self.take("kernel-warnings", ("journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200"))
        self.take("legacy-firewall-unit", ("systemctl", "is-enabled", "pve-firewall"))
        self.take("nft-firewall-unit", ("systemctl", "is-enabled", "proxmox-firewall"))
        self.take("cpu", ("lscpu", "-J"))
        self.take("sensors", ("sensors", "-j"))
        self.take("lsusb", ("lsusb", "-t"))
        # Directory metadata only: no opening disks, SMART spin-up, or resets.
        # Raw by-id labels are HMAC projected by SafeRunner before persistence.
        self.take("zfs-device-aliases", ("ls", "-l", "/dev/disk/by-id"))
        self.take("mdstat", ("cat", "/proc/mdstat"))
        self.take("host-netdev", ("cat", "/proc/net/dev"))
        self.take("host-diskstats", ("cat", "/proc/diskstats"))
        for res in ("cpu", "memory", "io"):
            self.take(f"pressure-{res}", ("cat", f"/proc/pressure/{res}"))
        self.take("mdadm-scan", ("mdadm", "--detail", "--scan"))
        for key, args in (
            ("free", ("free", "-b")),
            ("df", ("df", "-P")),
            ("lsblk", ("lsblk", "-b", "-J", "-o", "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME")),
            ("pvesm", ("pvesm", "status")),
            ("zpool-status", ("zpool", "status", "-x")),
            ("zpool-status-verbose", ("zpool", "status", "-v")),
            ("zpool-list", ("zpool", "list", "-H", "-o", "name,size,alloc,free,health")),
            ("zfs-list", ("zfs", "list", "-H", "-o", "name,used,avail,mountpoint")),
            ("pvs", ("pvs", "--reportformat", "json")),
            ("vgs", ("vgs", "--reportformat", "json")),
            ("lvs", ("lvs", "--reportformat", "json")),
            ("ip-address", ("ip", "-j", "addr")),
            ("ip-route", ("ip", "-j", "route")),
            ("ip-links", ("ip", "-j", "-d", "link", "show")),
            ("bridge-vlan-runtime", ("bridge", "-j", "vlan", "show")),
            ("sockets", ("ss", "-tuln")),
            ("firewall", ("pvesh", "get", "/cluster/firewall/options", "--output-format", "json")),
            ("cluster-firewall-rules", ("pvesh", "get", "/cluster/firewall/rules", "--output-format", "json")),
            ("pve-users", ("pvesh", "get", "/access/users", "--output-format", "json")),
            ("sdn-zones", ("pvesh", "get", "/cluster/sdn/zones", "--output-format", "json")),
            ("sdn-vnets", ("pvesh", "get", "/cluster/sdn/vnets", "--output-format", "json")),
            ("pve-acls", ("pvesh", "get", "/access/acl", "--output-format", "json")),
            ("pve-effective-permissions", ("pvesh", "get", "/access/permissions", "--output-format", "json")),
            ("cluster-storage-config", ("pvesh", "get", "/storage", "--output-format", "json")),
            ("failed-services", ("systemctl", "--failed", "--no-pager", "--plain")),
            ("services", ("systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain")),
            ("pve-firewall-status", ("pve-firewall", "status")),
            ("journal", ("journalctl", "--no-pager", "-p", "warning", "-n", "200")),
            ("host-docker", ("docker", "ps", "-a", "--format", "{{json .}}")),
            ("backup-jobs", ("pvesh", "get", "/cluster/backup", "--output-format", "json")),
            ("backup-policy-not-backed-up", ("pvesh", "get", "/cluster/backup-info/not-backed-up", "--output-format", "json")),
            ("cluster-status", ("pvesh", "get", "/cluster/status", "--output-format", "json")),
            ("ha-current", ("pvesh", "get", "/cluster/ha/status/current", "--output-format", "json")),
            ("ha-resources", ("pvesh", "get", "/cluster/ha/resources", "--output-format", "json")),
            ("ceph-health", ("pvesh", "get", "/cluster/ceph/status", "--output-format", "json")),
        ):
            self.take(key, args)
        # Only pools explicitly referenced by observed backup jobs; GET
        # requires Pool.Audit and is HMAC-minimized before disk persistence.
        self._pool_members()
        self._official_backup_inclusions()
        hostname = self.collected["hostname"]["_stdout"].strip().split("\n")[0]
        self.take("nodes-list", ("pvesh", "get", "/nodes", "--output-format", "json"))
        listed = as_json(self.collected["nodes-list"])
        if isinstance(listed, list):
            valid_nodes = {str(n.get("node")) for n in listed if isinstance(n, dict)}
            if hostname not in valid_nodes and hostname.split(".")[0] in valid_nodes:
                hostname = hostname.split(".")[0]
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", hostname):
            self.node_name = hostname
            self._node(hostname)
        else:
            self.collected["node-error"] = {
                "id": "none", "status": "error", "name": "node validation",
                "_stderr": "Cannot infer a safe Proxmox node name", "_stdout": ""
            }
        self._auth_metadata()
        self._management_metadata()
        self._smart()
        self._mdadm()
        return {"node": hostname, "guests": self.guests}

    def _pool_members(self) -> None:
        from .pool_membership_assurance import POOL, pool_hash
        jobs = as_json(self.collected.get("backup-jobs", {}))
        if not isinstance(jobs, list) or len(jobs) > 500:
            return
        pools = sorted({
            j["pool"] for j in jobs if isinstance(j, dict)
            and isinstance(j.get("pool"), str) and POOL.fullmatch(j["pool"])
            and str(j.get("enabled", "1")).lower() not in ("0", "false")
            and str(j.get("disable", "0")).lower() not in ("1", "true")
        })
        for pool in pools[:16]:
            selector = "pool-members-" + pool_hash(self.runner._volume_join_key, pool)
            self.take(selector, ("pvesh", "get", "/pools", "--poolid", pool,
                                 "--output-format", "json"))

    def _official_backup_inclusions(self) -> None:
        """Query only bounded official job disk decisions; no write operations."""
        from .official_backup_inclusion import JOB_ID, job_token
        jobs = as_json(self.collected.get("backup-jobs", {}))
        secret = getattr(self.runner, "_volume_join_key", None)
        if not isinstance(jobs, list) or not isinstance(secret, bytes) or len(secret) < 32:
            return
        seen: set[str] = set()
        for job in jobs:
            if len(seen) >= 16:
                break
            if not isinstance(job, dict):
                continue
            identifier = job.get("id")
            if not isinstance(identifier, str) or not JOB_ID.fullmatch(identifier) or identifier in seen:
                continue
            seen.add(identifier)
            from .p1_api_assurance import project_backup_job_detail
            detail_label = "backup-job-detail-" + job_token(secret, identifier)
            detail = self.take(detail_label, (
                "pvesh", "get", f"/cluster/backup/{identifier}",
                "--output-format", "json"))
            safe_detail = (project_backup_job_detail(detail["_stdout"], secret)
                           if detail["status"] == "ok" else None)
            raw_detail = as_json(detail) if safe_detail is not None else None
            fields = ("schedule", "storage", "enabled", "mode",
                      "compress", "exclude", "vmid", "pool")
            differences = ([key for key in fields
                            if key in job and isinstance(raw_detail, dict) and key in raw_detail
                            and str(job[key]) != str(raw_detail[key])]
                           if isinstance(raw_detail, dict) else [])
            self.backup_job_details.append({
                "evidence": detail["id"],
                "status": detail["status"] if safe_detail is not None else "unknown",
                "divergent_options": differences})
            label = "backup-included-" + job_token(secret, identifier)
            self.take(label, ("pvesh", "get", f"/cluster/backup/{identifier}/included_volumes",
                              "--output-format", "json"))

    def _node(self, node: str) -> None:
        self.take("node-status", ("pvesh", "get", f"/nodes/{node}/status",
                                  "--output-format", "json"))
        from .p1_api_assurance import project_rrd
        from .capacity import _storage_active
        rrd = self.take("node-rrd-day", ("pvesh", "get",
            f"/nodes/{node}/rrddata", "--timeframe", "day", "--cf", "AVERAGE",
            "--output-format", "json"))
        self.node_rrd_evidence = rrd["id"]
        safe_rrd = project_rrd(rrd["_stdout"]) if rrd["status"] == "ok" else None
        self.node_rrd_info = json.loads(safe_rrd) if safe_rrd is not None else None
        self.take("replication-status", ("pvesh", "get",
                  f"/nodes/{node}/replication", "--output-format", "json"))
        self.take("node-storage", ("pvesh", "get", f"/nodes/{node}/storage",
                                   "--output-format", "json"))
        for key, suffix in (
            ("node-network", "network"), ("node-firewall", "firewall/options"),
            ("node-firewall-rules", "firewall/rules"), ("node-disks", "disks/list")
        ):
            self.take(key, ("pvesh", "get", f"/nodes/{node}/{suffix}",
                            "--output-format", "json"))
        # Fixed 90-day history, at most five pages. The server can reorder
        # concurrent tasks; downstream analysis deduplicates UPIDs and treats
        # page errors/full final pages as incomplete.
        self.backup_task_until = int(datetime.now(timezone.utc).timestamp())
        self.backup_task_since = self.backup_task_until - 90 * 86400
        for page in range(5):
            key = "backup-tasks" if page == 0 else f"backup-task-page-{page}"
            rec = self.take(key, ("pvesh", "get", f"/nodes/{node}/tasks",
                "--typefilter", "vzdump", "--source", "all",
                "--limit", "200", "--start", str(page * 200),
                "--since", str(self.backup_task_since), "--until",
                str(self.backup_task_until), "--output-format", "json"))
            data = as_json(rec)
            if not isinstance(data, list) or len(data) != 200:
                break
        # At most eight per-task GET status/log pairs across up to five pages.
        # Their raw UPIDs live only in memory; evidence stores hashes/projections.
        for inspected, upid in enumerate(
                select_backup_task_sample_upids(self.collected)):
            key = getattr(self.runner, "_volume_join_key", None)
            # A production SafeRunner always has a secret. Legacy synthetic
            # collector doubles omit it and use the prior SHA fixture format.
            if isinstance(key, bytes) and len(key) >= 32:
                digest = hmac.new(
                    key, ("task-upid\0" + upid).encode(),
                    hashlib.sha256).hexdigest()
                digest_key = "_task_upid_hmac"
            else:
                digest = hashlib.sha256(upid.encode("utf-8")).hexdigest()
                digest_key = "_task_upid_sha256"
            sample_status = self.take(f"backup-task-status-{inspected}",
                      ("pvesh", "get", f"/nodes/{node}/tasks/{upid}/status",
                       "--output-format", "json"))
            sample_log = self.take(f"backup-task-log-{inspected}",
                      ("pvesh", "get", f"/nodes/{node}/tasks/{upid}/log",
                       "--start", "0", "--limit", "3000",
                       "--output-format", "json"))
            # Only hash survives in report-linked memory. The EvidenceStore
            # also replaces any raw UPID from command argument persistence.
            sample_status[digest_key] = digest
            sample_log[digest_key] = digest
        # Enumerate real backup volumes; a schedule alone cannot prove a backup exists.
        storage_list = as_json(self.collected["node-storage"])
        # Per-storage GET is deliberately bounded; it may contact a remote
        # backend but never calls /identity or triggers a scan/discovery API.
        if isinstance(storage_list, list):
            from .privacy_projection import token
            from .runtime_api_assurance import project_storage_status
            visited: set[str] = set()
            for storage in storage_list[:128]:
                if len(visited) >= 32:
                    break
                if not isinstance(storage, dict):
                    continue
                ident = storage.get("storage")
                if not isinstance(ident, str) or not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", ident) or ident in visited:
                    continue
                visited.add(ident)
                # Storage status GET can probe a backend. Avoid touching an
                # inactive or unverified backend solely to cross-check its
                # activation bit; the node-list evidence remains available.
                list_active = _storage_active(storage.get("active"))
                if list_active is not True:
                    self.storage_probes.append({
                        "status": "not-collected",
                        "evidence": self.collected["node-storage"]["id"],
                        "list_active": list_active,
                        "detail_active": None,
                    })
                    continue
                digest = token(self.runner._volume_join_key,
                               "pve-storage-selector", ident, length=24)
                label = "storage-status-" + digest
                rec = self.take(label, ("pvesh", "get",
                    f"/nodes/{node}/storage/{ident}/status",
                    "--output-format", "json"))
                safe = project_storage_status(rec["_stdout"]) if rec["status"] == "ok" else None
                detail = json.loads(safe) if safe is not None else {}
                self.storage_probes.append({
                    "status": rec["status"] if safe is not None else "unknown",
                    "evidence": rec["id"],
                    "list_active": storage.get("active") if storage.get("active") in (0, 1) else None,
                    "detail_active": detail.get("active"),
                })
        if isinstance(storage_list, list):
            for storage in storage_list:
                if not isinstance(storage, dict):
                    continue
                identifier = storage.get("storage")
                if not isinstance(identifier, str) or not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", identifier):
                    continue
                contents = str(storage.get("content", "")).split(",")
                if "backup" not in contents and storage.get("type") != "pbs":
                    continue
                if _storage_active(storage.get("active")) is not True:
                    continue
                self.take(f"backup-content-{identifier}",
                          ("pvesh", "get", f"/nodes/{node}/storage/{identifier}/content",
                           "--content", "backup", "--output-format", "json"))
        # F04: fixed read-only image/rootdir inventory, HMAC projected
        # before persistence. This does NOT authorize orphan deletion.
        if getattr(self, "enable_volume_inventory", False) and isinstance(storage_list, list):
            selected = 0
            for storage in storage_list[:128]:
                if not isinstance(storage, dict):
                    continue
                ident = storage.get("storage")
                if not isinstance(ident, str) or not re.fullmatch(
                        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", ident):
                    continue
                if _storage_active(storage.get("active")) is not True:
                    continue
                kinds = {v.strip() for v in str(storage.get("content") or "").split(",")}
                if not kinds.intersection({"images", "rootdir"}):
                    continue
                if selected >= 64:
                    break
                selected += 1
                # PVE::Storage::volume_list($cfg, ..., $content) accepts
                # ONE content kind per request; a comma string selects none.
                # Both responses are HMAC-minimized before persistence.
                for kind in ("images", "rootdir"):
                    if kind not in kinds:
                        continue
                    self.take(f"volume-content-{kind}-{ident}",
                              ("pvesh", "get", f"/nodes/{node}/storage/{ident}/content",
                               "--content", kind, "--output-format", "json"))
        self._storage_selected_details(node, storage_list)
        self.discover_guest_inventory()
        for index, guest in enumerate(self.guests):
            kind, vmid = guest["type"], guest["vmid"]
            # Bound expensive per-guest GETs on unusually large inventories.
            if index < 256:
                from .runtime_api_assurance import project_guest_pending, project_guest_current
                for label, route, projector in (
                    ("pending", "pending", project_guest_pending),
                    ("runtime", "status/current", project_guest_current),
                ):
                    name = "current" if label == "runtime" else label
                    observed = self.take(
                        f"{kind}-{vmid}-{name}",
                        ("pvesh", "get", f"/nodes/{node}/{kind}/{vmid}/{route}",
                         "--output-format", "json"), "guest")
                    safe = projector(observed["_stdout"]) if observed["status"] == "ok" else None
                    guest[label + "_status"] = (
                        observed["status"] if safe is not None else "unknown")
                    guest[label + "_evidence"] = observed["id"]
                    guest[label + "_info"] = json.loads(safe) if safe is not None else None
            else:
                # Preserve explicit missing scope for coverage/UNKNOWN; do not
                # perform additional GETs beyond the 256-guest safety budget.
                for label in ("pending", "runtime"):
                    guest[label + "_status"] = "not-collected:limit"
                    guest[label + "_evidence"] = None
                    guest[label + "_info"] = None
            config = self.take(
                f"{kind}-{vmid}-config",
                ("pvesh", "get", f"/nodes/{node}/{kind}/{vmid}/config",
                 "--output-format", "json"), "guest")
            guest["config_evidence"] = config["id"]
            snapshot = self.take(
                f"{kind}-{vmid}-snapshots",
                ("pvesh", "get", f"/nodes/{node}/{kind}/{vmid}/snapshot",
                 "--output-format", "json"), "guest")
            guest["snapshot_evidence"] = snapshot["id"]
            guest["snapshot_status"] = snapshot["status"]
            if snapshot["status"] == "ok" and self._snapshot_config_count < 16:
                from .privacy_projection import token
                from .p1_api_assurance import SNAPSHOT_NAME, project_snapshot_summary
                raw_snapshots = as_json(snapshot)
                if isinstance(raw_snapshots, list) and len(raw_snapshots) <= 200:
                    inspected = 0
                    for item in raw_snapshots:
                        if inspected >= 4 or self._snapshot_config_count >= 16:
                            break
                        if not isinstance(item, dict):
                            continue
                        snapname = item.get("name")
                        if (not isinstance(snapname, str) or snapname == "current" or
                                not SNAPSHOT_NAME.fullmatch(snapname)):
                            continue
                        inspected += 1
                        self._snapshot_config_count += 1
                        digest = token(self.runner._volume_join_key, "pve-snapshot-name",
                                       snapname, length=24)
                        label = f"{kind}-{vmid}-snapshot-config-" + digest
                        cfg_rec = self.take(label, ("pvesh", "get",
                            f"/nodes/{node}/{kind}/{vmid}/snapshot/{snapname}/config",
                            "--output-format", "json"), "guest")
                        safe_cfg = (project_snapshot_summary(cfg_rec["_stdout"],
                                    self.runner._volume_join_key)
                                    if cfg_rec["status"] == "ok" else None)
                        self.snapshot_config_probes.append({
                            "evidence": cfg_rec["id"],
                            "guest_type": kind, "guest_vmid": vmid,
                            "status": cfg_rec["status"] if safe_cfg is not None else "unknown",
                            "summary": json.loads(safe_cfg) if safe_cfg is not None else None})
            guest["snapshots"] = []
            if snapshot["status"] == "ok" and not snapshot.get("truncated"):
                guest["snapshots"], guest["snapshot_status"] = parse_snapshot_metadata(
                    as_json(snapshot))
            guest["config_status"] = config["status"]
            guest["node"] = node
            # Only redacted, bounded configuration fields become structured metadata.
            config_data = as_json(config)
            # Never embed arbitrary Proxmox config into portable reports.
            safe_keys = {"unprivileged", "features", "agent", "onboot", "ostype",
                         "lock",
                         "tags", "startup", "backup"}
            if isinstance(config_data, dict):
                guest["config"] = {
                    key: str(value)[:500]
                    for key, value in config_data.items()
                    if (key in safe_keys or re.fullmatch(
                        r"(?:scsi|sata|virtio|ide|mp|unused)\d+|rootfs|efidisk0|tpmstate0", key))
                    and isinstance(value, (str, int, bool))
                }
                # Network details are limited to topology/firewall knobs, not MAC/IP.
                for key, value in config_data.items():
                    if re.fullmatch(r"net[0-9]+", key) and isinstance(value, str):
                        parts = value.split(",")
                        permitted = ("bridge=", "tag=", "firewall=", "name=", "type=")
                        guest["config"][key] = ",".join(
                            item[:100] for item in parts if item.startswith(permitted))
                    if re.fullmatch(r"(?:hostpci|usb)[0-9]+", key):
                        guest["config"][key] = "configured"
            else:
                guest["config"] = None
            if guest["status"] != "running":
                guest["internal_probe"] = "skipped:not-running"
                if kind == "qemu":
                    guest["agent_probes"] = {x: {"status": "not-observed-stopped",
                                               "evidence_id": None}
                                             for x in ("os", "filesystems", "interfaces")}
            elif kind == "qemu":
                if self._qga_disk_count < 32:
                    from .p1_api_assurance import project_qga_disk
                    self._qga_disk_count += 1
                    for suffix, area in (("get-disks", "disks"),
                                         ("get-diskstats", "diskstats")):
                        record = self.take(f"qemu-{vmid}-agent-{area}",
                            ("pvesh", "get",
                             f"/nodes/{node}/qemu/{vmid}/agent/{suffix}",
                             "--output-format", "json"), "guest")
                        safe_disk = project_qga_disk(record["_stdout"], area) if record["status"] == "ok" else None
                        self.p1_guest_probes.append({
                            "guest_type": "qemu", "area": area,
                            "status": record["status"] if safe_disk is not None else "unknown",
                            "evidence": record["id"],
                            "summary": json.loads(safe_disk) if safe_disk is not None else None,
                        })
                osinfo = self.take(
                    f"qemu-{vmid}-agent-os",
                    ("pvesh", "get",
                     f"/nodes/{node}/qemu/{vmid}/agent/get-osinfo",
                     "--output-format", "json"), "guest")
                guest["internal_probe"] = "agent-os-info:" + osinfo["status"]
                guest["internal_evidence"] = [osinfo["id"]]
                guest["agent_probes"] = {
                    "os": {"status": osinfo["status"], "evidence_id": osinfo["id"]}}
                for label, suffix in (("filesystems", "get-fsinfo"),
                                      ("interfaces", "network-get-interfaces")):
                    detail = self.take(
                        f"qemu-{vmid}-agent-{label}",
                        ("pvesh", "get",
                         f"/nodes/{node}/qemu/{vmid}/agent/{suffix}",
                         "--output-format", "json"), "guest")
                    guest["internal_evidence"].append(detail["id"])
                    guest["agent_probes"][label] = {
                        "status": detail["status"], "evidence_id": detail["id"]}
                guest["deep_probe"] = "skipped:no-safe-qga-shell-execution"
            elif kind == "lxc" and self._lxc_interface_count < 32:
                from .p1_api_assurance import project_lxc_interfaces
                self._lxc_interface_count += 1
                interface = self.take(f"lxc-{vmid}-runtime-interfaces",
                    ("pvesh", "get", f"/nodes/{node}/lxc/{vmid}/interfaces",
                     "--output-format", "json"), "guest")
                safe_if = (project_lxc_interfaces(interface["_stdout"])
                           if interface["status"] == "ok" else None)
                self.p1_guest_probes.append({
                    "guest_type": "lxc", "area": "interfaces",
                    "status": interface["status"] if safe_if is not None else "unknown",
                    "evidence": interface["id"],
                    "summary": json.loads(safe_if) if safe_if is not None else None,
                })
                # Existing opt-in pct exec probes remain separately gated.
                if self.runner.guest_enabled:
                    ids = []
                    for desc, cmd in (
                        ("os", ("cat", "/etc/os-release")),
                        ("uname", ("uname", "-a")),
                        ("df", ("df", "-P")),
                        ("services", ("systemctl", "--failed", "--no-pager", "--plain")),
                        ("docker", ("docker", "ps", "-a", "--format", "{{json .}}")),
                    ):
                        rec = self.take(f"lxc-{vmid}-{desc}",
                                        ("pct", "exec", vmid, "--", *cmd), "guest")
                        ids.append(rec["id"])
                    guest["internal_probe"] = "attempted:fixed-read-only"
                    guest["internal_evidence"] = ids
                else:
                    guest["internal_probe"] = "skipped:guest-probes-disabled"
            elif self.runner.guest_enabled:
                ids = []
                for desc, cmd in (
                    ("os", ("cat", "/etc/os-release")),
                    ("uname", ("uname", "-a")),
                    ("df", ("df", "-P")),
                    ("services", ("systemctl", "--failed", "--no-pager", "--plain")),
                    ("docker", ("docker", "ps", "-a", "--format", "{{json .}}")),
                ):
                    rec = self.take(f"lxc-{vmid}-{desc}",
                                    ("pct", "exec", vmid, "--", *cmd), "guest")
                    ids.append(rec["id"])
                guest["internal_probe"] = "attempted:fixed-read-only"
                guest["internal_evidence"] = ids
            else:
                guest["internal_probe"] = "skipped:guest-probes-disabled"

    def _storage_selected_details(self, node: str, storage_list: Any) -> None:
        """Explicitly selected storage probes; no automatic sweeping or writes.

        Inventory rows only establish that a target is locally visible/active.
        Inaccessible, disabled or filtered storages are UNKNOWN, not healthy.
        Raw selectors remain stack-local and are never included in report lists.
        """
        from .storage_detail_preview import (
            volume_target, preview_target, volume_evidence_name,
            preview_evidence_name,
        )
        from .privacy_projection import token
        secret = getattr(self.runner, "_volume_join_key", None)
        if not isinstance(secret, bytes) or len(secret) < 32:
            if self.requested_volume_targets or self.requested_prune_targets:
                raise ValueError("Storage details require a private per-run HMAC key")
            return
        available: dict[str, dict[str, Any]] = {}
        if isinstance(storage_list, list):
            for item in storage_list[:128]:
                if not isinstance(item, dict):
                    continue
                sid = item.get("storage")
                if isinstance(sid, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", sid):
                    available[sid] = item

        for selector in self.requested_volume_targets[:8]:
            parsed = volume_target(selector)
            if parsed is None:
                raise ValueError("Volume detail selector invalid")
            storage, volume = parsed
            meta = available.get(storage)
            if (not isinstance(meta, dict) or
                    str(meta.get("active", "0")).lower() not in ("1", "true")):
                self.volume_detail_probes.append({"status": "unknown", "evidence": None})
                continue
            name = volume_evidence_name(secret, selector)
            rec = self.take(name, ("pvesh", "get",
                f"/nodes/{node}/storage/{storage}/content/{volume}",
                "--output-format", "json"))
            parsed_info = as_json(rec)
            self.volume_detail_probes.append({
                "status": rec["status"] if isinstance(parsed_info, dict) else "unknown",
                "evidence": rec["id"],
                "summary": parsed_info if isinstance(parsed_info, dict) else None,
            })

        for selector in self.requested_prune_targets[:8]:
            parsed = preview_target(selector)
            if parsed is None:
                raise ValueError("Prune preview selector invalid")
            storage, kind, vmid = parsed
            meta = available.get(storage)
            contents = (set(str(meta.get("content") or "").split(","))
                        if isinstance(meta, dict) else set())
            if (not isinstance(meta, dict) or
                    str(meta.get("active", "0")).lower() not in ("1", "true")
                    or "backup" not in contents):
                self.prune_preview_probes.append({"status": "unknown", "evidence": None})
                continue
            name = preview_evidence_name(secret, selector)
            rec = self.take(name, ("pvesh", "get",
                f"/nodes/{node}/storage/{storage}/prunebackups",
                "--type", kind, "--vmid", vmid, "--output-format", "json"))
            parsed_info = as_json(rec)
            self.prune_preview_probes.append({
                "status": rec["status"] if isinstance(parsed_info, dict) else "unknown",
                "evidence": rec["id"],
                "summary": parsed_info if isinstance(parsed_info, dict) else None,
            })

    def _auth_metadata(self) -> None:
        self.take("pve-tfa-metadata",
                  ("pvesh", "get", "/access/tfa", "--output-format", "json"),
                  "security")
        user_record = self.collected.get("pve-users", {})
        users = user_record.get("_private_user_index") if isinstance(user_record, dict) else None
        # Production identifiers are transient; legacy fixtures without private
        # selectors do not justify per-account token GETs.
        if not isinstance(users, list):
            return
        # Never expand beyond 32 users: mark incomplete coverage in checks.
        for userid in users[:32]:
            if not isinstance(userid, str) or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.-]{0,90}@[A-Za-z0-9][A-Za-z0-9_.-]{0,30}", userid):
                continue
            digest = hashlib.sha256(userid.encode()).hexdigest()[:16]
            self.take(f"token-metadata-{digest}",
                      ("pvesh", "get", f"/access/users/{userid}/token",
                       "--output-format", "json"), "security")

    def _management_metadata(self) -> None:
        if self.node_name:
            self.take("pve-certificates-info",
                      ("pvesh", "get", f"/nodes/{self.node_name}/certificates/info",
                       "--output-format", "json"), "security")
        for key, args in (
            ("pve-live-tls", ("tls-local", "127.0.0.1:8006")),
            ("nft-tables", ("nft", "-j", "list", "tables")),
            ("nft-ruleset", ("nft", "-j", "list", "ruleset")),
            ("legacy-firewall-active", ("systemctl", "is-active", "pve-firewall")),
            ("nft-firewall-active", ("systemctl", "is-active", "proxmox-firewall")),
            ("time-sync", ("timedatectl", "show", "--property=NTP",
                           "--property=NTPSynchronized")),
            ("pve-service-pveproxy", ("systemctl", "is-active", "pveproxy")),
            ("pve-service-pvedaemon", ("systemctl", "is-active", "pvedaemon")),
            ("pve-service-pve-cluster", ("systemctl", "is-active", "pve-cluster")),
            ("pve-service-pvestatd", ("systemctl", "is-active", "pvestatd")),
            ("pve-custom-cert-key-present", ("test", "-f",
                                             "/etc/pve/local/pveproxy-ssl.key")),
            ("pve-custom-cert", ("openssl", "x509", "-in",
                                 "/etc/pve/local/pveproxy-ssl.pem", "-noout", "-text")),
            ("pve-default-cert", ("openssl", "x509", "-in",
                                  "/etc/pve/local/pve-ssl.pem", "-noout", "-text")),
        ):
            self.take(key, args, "security")

    def _smart(self) -> None:
        value = as_json(self.collected["lsblk"])
        if not isinstance(value, dict):
            return
        devices = value.get("blockdevices", [])
        if not isinstance(devices, list):
            return
        for disk in devices:
            if not isinstance(disk, dict) or disk.get("type") != "disk":
                continue
            name = disk.get("name", "")
            if not isinstance(name, str) or not re.fullmatch(
                r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)", name
            ):
                continue
            # Bounded, read-only udev metadata for bus/bridge topology.
            self.take(f"udev-{name}", ("udevadm", "info", "--query=property",
                                      f"--name=/dev/{name}"))
            # -n standby is a best-effort non-wakeup guard; USB bridges may differ.
            base = ("smartctl", "-j", "-a")
            if not getattr(self.runner, "wake_disks", False):
                base += ("-n", "standby")
            smart = self.take(f"smart-{name}", (*base, f"/dev/{name}"))
            rc = smart.get("returncode")
            needs_bridge_fallback = (name.startswith("sd")
                                     and str(disk.get("tran") or "").lower() == "usb"
                                     and isinstance(rc, int) and bool(rc & 0x03)
                                     and not is_explicit_standby(as_json(smart)))
            if needs_bridge_fallback:
                self.take(f"smart-sat-{name}", (*base, "-d", "sat", f"/dev/{name}"))
            if name.startswith("nvme"):
                self.take(f"nvme-{name}", ("nvme", "smart-log", f"/dev/{name}"))

    def _mdadm(self) -> None:
        rec = self.collected.get("mdstat")
        if not rec or rec["status"] != "ok":
            return
        # mdstat arrays use e.g. "md0 : active raid1 ..."
        devices = sorted(set(re.findall(r"(?m)^(md[0-9]+)\s*:", rec["_stdout"])))
        for md in devices:
            self.take(f"mdadm-{md}", ("mdadm", "--detail", f"/dev/{md}"))
