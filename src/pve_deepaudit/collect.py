"""Native Proxmox audit collectors: fixed GET calls and read-only OS utilities."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .command import SafeRunner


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

    def take(self, key: str, args: tuple[str, ...], category: str = "host") -> dict[str, Any]:
        rec = self.runner.run(category, key, args)
        self.collected[key] = rec
        return rec

    def scan(self) -> dict[str, Any]:
        self.take("hostname", ("hostname",))
        self.take("uname", ("uname", "-a"))
        self.take("pveversion", ("pveversion", "-v"))
        self.take("sshd-effective", ("sshd", "-T"))
        self.take("kernel-warnings", ("journalctl", "-k", "--no-pager", "-p", "warning", "-n", "200"))
        self.take("legacy-firewall-unit", ("systemctl", "is-enabled", "pve-firewall"))
        self.take("nft-firewall-unit", ("systemctl", "is-enabled", "proxmox-firewall"))
        self.take("cpu", ("lscpu", "-J"))
        self.take("sensors", ("sensors", "-j"))
        self.take("lsusb", ("lsusb", "-t"))
        self.take("mdstat", ("cat", "/proc/mdstat"))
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
            ("sockets", ("ss", "-tuln")),
            ("firewall", ("pvesh", "get", "/cluster/firewall/options", "--output-format", "json")),
            ("cluster-firewall-rules", ("pvesh", "get", "/cluster/firewall/rules", "--output-format", "json")),
            ("pve-users", ("pvesh", "get", "/access/users", "--output-format", "json")),
            ("pve-acls", ("pvesh", "get", "/access/acl", "--output-format", "json")),
            ("failed-services", ("systemctl", "--failed", "--no-pager", "--plain")),
            ("services", ("systemctl", "list-units", "--type=service", "--all", "--no-pager", "--plain")),
            ("pve-firewall-status", ("pve-firewall", "status")),
            ("journal", ("journalctl", "--no-pager", "-p", "warning", "-n", "200")),
            ("host-docker", ("docker", "ps", "-a", "--format", "{{json .}}")),
            ("backup-jobs", ("pvesh", "get", "/cluster/backup", "--output-format", "json")),
        ):
            self.take(key, args)
        hostname = self.collected["hostname"]["_stdout"].strip().split("\n")[0]
        self.take("nodes-list", ("pvesh", "get", "/nodes", "--output-format", "json"))
        listed = as_json(self.collected["nodes-list"])
        if isinstance(listed, list):
            valid_nodes = {str(n.get("node")) for n in listed if isinstance(n, dict)}
            if hostname not in valid_nodes and hostname.split(".")[0] in valid_nodes:
                hostname = hostname.split(".")[0]
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", hostname):
            self._node(hostname)
        else:
            self.collected["node-error"] = {
                "id": "none", "status": "error", "name": "node validation",
                "_stderr": "Cannot infer a safe Proxmox node name", "_stdout": ""
            }
        self._smart()
        self._mdadm()
        return {"node": hostname, "guests": self.guests}

    def _node(self, node: str) -> None:
        self.take("node-status", ("pvesh", "get", f"/nodes/{node}/status",
                                  "--output-format", "json"))
        self.take("node-storage", ("pvesh", "get", f"/nodes/{node}/storage",
                                   "--output-format", "json"))
        for key, suffix in (
            ("node-network", "network"), ("node-firewall", "firewall/options"),
            ("node-firewall-rules", "firewall/rules"), ("node-disks", "disks/list")
        ):
            self.take(key, ("pvesh", "get", f"/nodes/{node}/{suffix}",
                            "--output-format", "json"))
        self.take("backup-tasks", ("pvesh", "get", f"/nodes/{node}/tasks",
                                   "--typefilter", "vzdump", "--source", "all",
                                   "--limit", "200", "--output-format", "json"))
        # Cap task log/status GETs: a long-running host must remain responsive.
        tasks = as_json(self.collected["backup-tasks"])
        if isinstance(tasks, list):
            ordered = sorted((x for x in tasks if isinstance(x, dict)),
                             key=lambda x: int(x.get("starttime") or 0), reverse=True)
            inspected = 0
            for task in ordered:
                upid = task.get("upid", "")
                if not isinstance(upid, str) or not re.fullmatch(
                        r"UPID:[A-Za-z0-9_.:@!-]{8,240}", upid):
                    continue
                self.take(f"backup-task-status-{inspected}",
                          ("pvesh", "get", f"/nodes/{node}/tasks/{upid}/status",
                           "--output-format", "json"))
                self.take(f"backup-task-log-{inspected}",
                          ("pvesh", "get", f"/nodes/{node}/tasks/{upid}/log",
                           "--start", "0", "--limit", "3000",
                           "--output-format", "json"))
                inspected += 1
                if inspected >= 8:
                    break
        # Enumerate real backup volumes; a schedule alone cannot prove a backup exists.
        storage_list = as_json(self.collected["node-storage"])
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
                if str(storage.get("active", "1")).lower() in ("0", "false"):
                    continue
                self.take(f"backup-content-{identifier}",
                          ("pvesh", "get", f"/nodes/{node}/storage/{identifier}/content",
                           "--content", "backup", "--output-format", "json"))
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
        for guest in self.guests:
            kind, vmid = guest["type"], guest["vmid"]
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
            guest["snapshots"] = []
            snapshot_list = as_json(snapshot)
            if isinstance(snapshot_list, list) and len(snapshot_list) <= 200:
                for entry in snapshot_list:
                    if not isinstance(entry, dict):
                        continue
                    name = entry.get("name")
                    timestamp = entry.get("snaptime")
                    if not isinstance(name, str) or name == "current":
                        continue
                    if not isinstance(timestamp, int) or timestamp < 1:
                        continue
                    guest["snapshots"].append({
                        "name_hash": hashlib.sha256(name.encode()).hexdigest()[:16],
                        "created_unix": timestamp,
                        "includes_ram": bool(entry.get("vmstate")),
                    })
            elif isinstance(snapshot_list, list):
                guest["snapshot_status"] = "truncated:snapshot-count"
            elif snapshot["status"] == "ok":
                guest["snapshot_status"] = "invalid-response"
            guest["config_status"] = config["status"]
            guest["node"] = node
            # Only redacted, bounded configuration fields become structured metadata.
            config_data = as_json(config)
            # Never embed arbitrary Proxmox config into portable reports.
            safe_keys = {"unprivileged", "features", "agent", "onboot", "ostype",
                         "tags", "startup", "backup"}
            if isinstance(config_data, dict):
                guest["config"] = {
                    key: str(value)[:500]
                    for key, value in config_data.items()
                    if (key in safe_keys or re.fullmatch(
                        r"(?:scsi|sata|virtio|ide|mp)\d+|rootfs", key))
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
            elif kind == "qemu":
                osinfo = self.take(
                    f"qemu-{vmid}-agent-os",
                    ("pvesh", "get",
                     f"/nodes/{node}/qemu/{vmid}/agent/get-osinfo",
                     "--output-format", "json"), "guest")
                guest["internal_probe"] = "agent-os-info:" + osinfo["status"]
                guest["internal_evidence"] = [osinfo["id"]]
                for label, suffix in (("filesystems", "get-fsinfo"),
                                      ("interfaces", "network-get-interfaces")):
                    detail = self.take(
                        f"qemu-{vmid}-agent-{label}",
                        ("pvesh", "get",
                         f"/nodes/{node}/qemu/{vmid}/agent/{suffix}",
                         "--output-format", "json"), "guest")
                    guest["internal_evidence"].append(detail["id"])
                guest["deep_probe"] = "skipped:no-safe-qga-shell-execution"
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
            needs_bridge_fallback = (name.startswith("sd") and isinstance(rc, int)
                                     and bool(rc & 0x03) and not as_json(smart))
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
