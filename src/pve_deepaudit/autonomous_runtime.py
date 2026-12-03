"""Bounded adaptive read-only PVE audit with model/Work decision injection.

The trusted agent decides a *family*, not a shell argv, device path, vmid,
storage selector or PBS authority. Selectors are derived strictly from
read-only runtime inventories and remain in-process. Persistent decision
records contain only registered family names, counters and evidence IDs.
"""
from __future__ import annotations

import json
import hashlib
from datetime import datetime, timezone
import os
import select
from pathlib import Path
import re
import time
from typing import Any, Callable

from . import __version__
from .autonomous_probes import validate_audit_output_root
from .command import SafeRunner, _bound_pve_probe_name, allowed
from .privileged_broker import BrokerClient
from .collect import as_json, Collector
from .evidence import EvidenceStore
from .direct_evidence import record_direct
from .reports import write_reports
from .privacy_projection import token
from .smart_state import is_explicit_standby
from .safeio import read_regular_bounded
from .metrics import disk_metrics
from .smart_model_assurance import smart_model_assurance
from .docker_inventory import docker_inventory, docker_inventory_checks
from .mdraid_state import mdraid_metrics, mdraid_checks
from .capacity import storage_metrics
from .health import runtime_checks

ACTIONS = (
    "inventory", "guests", "smart-raid", "docker", "storage", "backup",
    "network", "pbs",
)
MAX_ACTIONS = 8
MAX_ACTION_RETRIES = 1
MAX_GUESTS = 16
MAX_DISKS = 16
MAX_STORAGES = 12
MAX_CALLS = 96
MAX_WALL_SECONDS = 600
VMID = re.compile(r"[1-9][0-9]{1,9}\Z")
NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\Z")
DEVICE = re.compile(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)\Z")
STORAGE = NODE
MD = re.compile(r"md[0-9]+\Z")


def load_operator_pbs_config(path: Path | None) -> dict[str, Any] | None:
    """Trusted operator-owned 0600 profile; never provided inside AI decisions."""
    if path is None:
        return None
    data = read_regular_bounded(Path(path), 4096, min_bytes=20,
                                require_private=True)
    def pairs(rows: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in rows:
            if key in result:
                raise ValueError("Duplicate operator profile key")
            result[key] = value
        return result
    profile = json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
    if (not isinstance(profile, dict) or
            not {"url", "token_file"} <= set(profile) or
            set(profile) - {"url", "token_file", "ca_file"}):
        raise ValueError("Invalid operator PBS profile")
    from .pbs_readonly import _origin, _token
    if type(profile["url"]) is not str:
        raise ValueError("Invalid operator PBS profile URL")
    _origin(profile["url"])
    file = profile["token_file"]
    if type(file) is not str or not Path(file).is_absolute():
        raise ValueError("Operator token path must be absolute")
    _token(Path(file))  # Validate private file shape; value never returned.
    if "ca_file" in profile:
        ca = profile["ca_file"]
        if type(ca) is not str or not Path(ca).is_absolute():
            raise ValueError("Operator CA path must be absolute")
        read_regular_bounded(Path(ca), 128000, min_bytes=50)
    return profile


NATIVE_PBS_ROOT = Path("/etc/pve-deepaudit/pbs-readonly")


def parse_native_pbs_profile(data):
    """Validate public policy shape only; actual token/CA checks remain local."""
    from .pbs_readonly import TARGET, _origin
    if type(data) is not dict or type(data.get("url")) is not str:
        raise ValueError("Invalid Native PBS policy")
    schema = data.get("schema")
    scope = {}
    if schema == "pve-deepaudit-native-pbs-v1" and set(data) == {"schema", "url"}:
        pass
    elif (schema == "pve-deepaudit-native-pbs-v2" and
          set(data) == {"schema", "url", "snapshot_targets", "namespace_children"}):
        targets = data["snapshot_targets"]
        children = data["namespace_children"]
        if (type(targets) is not list or not 1 <= len(targets) <= 8 or
                any(type(t) is not str or not TARGET.fullmatch(t) or
                    len(t.partition("/")[2]) > 240 for t in targets) or
                len(set(targets)) != len(targets) or type(children) is not bool or
                (children and not any("/" in t for t in targets))):
            raise ValueError("Invalid Native PBS metadata scope")
        scope = {"snapshot_targets": tuple(targets), "namespace_children": children}
    else:
        raise ValueError("Invalid Native PBS policy")
    return _origin(data["url"]), scope


def load_native_pbs_config() -> dict[str, Any]:
    """Fixed root-owned private policy. No caller-controlled credential paths."""
    from .predeploy_integration import _protected_transport_dir, _private_transport_file
    from .direct_evidence import _no_duplicate_keys
    from .pbs_readonly import _token
    if os.geteuid() != 0:
        raise ValueError("Native PBS requires local root")
    from .policy_generation import resolve_roots
    _,root = resolve_roots(None,NATIVE_PBS_ROOT)
    if root is None:
        raise ValueError("No approved PBS policy")
    _protected_transport_dir(root, 0)
    data = json.loads(_private_transport_file(root / "profile.json", 0, 4096),
                      object_pairs_hook=_no_duplicate_keys)
    url, scope = parse_native_pbs_profile(data)
    _private_transport_file(root / "token", 0, 1024)
    _token(root / "token")
    _private_transport_file(root / "ca.crt", 0, 128000)
    return {"url": url, "token_file": str(root / "token"), "ca_file": str(root / "ca.crt"), **scope}


TARGETED_GUEST_SCOPE = "authenticated-targeted-guest-inventory"


def _targeted_guest_coverage(session):
    """Fresh authenticated observation; only projected receipt persists."""
    from .predeploy_integration import collect_guest_tls_batch
    collector = Collector(session.runner)
    collector.discover_guest_inventory()
    snapshot = {"summary": {"guests": collector.guests},
                "evidence_manifest": session.store.manifest()}
    outcomes = {}
    try:
        batch = collect_guest_tls_batch(collector, snapshot, outcomes=outcomes)
    except (OSError, ValueError, TypeError, RuntimeError):
        batch, outcomes = ([], {}, {}), None
    receipt = collector.import_guest_local_evidence(*batch, now=datetime.now(timezone.utc),
                                                   transport_outcomes=outcomes)
    rows = receipt["items"]
    observed = sum(row["status"] == "partial" and row["source_status"] == "verified" for row in rows)
    payload = read_regular_bounded(session.store.path / "metadata/guest-import.json",
                                   8_000_000, require_private=True, require_single_link=True)
    attempted = (sum(row["transport_attempted"] for row in rows)
                 if outcomes is not None else len(rows))
    return {"status": "partial" if observed else "not-collected",
            "attempted": attempted if rows else None, "successful": observed,
            "evidence_ids": sorted({g["inventory_source"] for g in collector.guests}),
            "scope": TARGETED_GUEST_SCOPE, "source_sha256": hashlib.sha256(payload).hexdigest()}


# Public, reviewed rule names produced by the existing health/analyzer
# functions. Never accept a regex-shaped rule name from an external report.
AI_RULE_NAMES = frozenset({
    "DOCKER_RESTART_LOOP", "DOCKER_UNHEALTHY", "DOCKER_EXIT_NONZERO",
    "MD_ARRAY_INACTIVE", "MD_ARRAY_MAINTENANCE",
    "SMART_DEVICE_THRESHOLD_STATUS_CONFLICT",
    "SMART_MULTIBAY_IDENTIFIER_COLLISION",
    "PBS_LIVE_JOB_LAST_RUN_FAILURE", "PBS_LIVE_JOB_STATUS_UNKNOWN",
})
AI_SEVERITIES = ("critical", "warning", "unknown", "info")


def _safe_finding_signals(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate safe producer findings into source-registered model signals.

    Intentionally excludes free text, source selectors, vmid, host, device
    paths, network identifiers and HMAC tokens. Unrecognized rules can only
    affect severity totals, never become model-facing names.
    """
    if not isinstance(findings, list):
        raise ValueError("Invalid producer findings collection")
    by_severity = {level: 0 for level in AI_SEVERITIES}
    by_rule: dict[str, int] = {}
    for item in findings[:512]:
        if not isinstance(item, dict):
            continue
        severity = item.get("severity")
        if severity not in AI_SEVERITIES or type(severity) is not str:
            severity = "unknown"
        by_severity[severity] += 1
        code = item.get("rule_id")
        if type(code) is str and code in AI_RULE_NAMES:
            by_rule[code] = by_rule.get(code, 0) + 1
    return {
        "by_severity": by_severity,
        "registered_rules": [{"rule_id": rule, "count": count}
                             for rule, count in sorted(by_rule.items())],
        "unregistered_count": sum(by_severity.values()) - sum(by_rule.values()),
        "truncated": len(findings) > 512,
    }


def validate_decision(raw: str, pending: set[str]) -> str:
    """Strict one-key schema: model never controls host command arguments."""
    if type(raw) is not str or len(raw.encode("utf-8")) > 256:
        raise ValueError("AI decision exceeds fixed JSON budget")
    if type(pending) is not set or not pending.issubset(ACTIONS):
        raise ValueError("Invalid pending action set")
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate AI decision key")
            result[key] = value
        return result
    try:
        payload = json.loads(raw, object_pairs_hook=no_duplicates)
    except (TypeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("AI decision is not strict JSON") from None
    if (not isinstance(payload, dict) or set(payload) != {"next_action"} or
            type(payload["next_action"]) is not str or
            payload["next_action"] not in pending):
        raise ValueError("AI requested an unregistered or repeated action")
    return payload["next_action"]


def dynamic_targets(family: str, values: list[dict[str, Any]],
                    *, node: str = "") -> dict[str, Any]:
    """Derive bounded local selectors from trusted PVE/lsblk GETs; no AI input."""
    if family not in {"guests", "disks", "storages"} or type(values) is not list:
        raise ValueError("Invalid dynamic discovery family")
    if len(values) > 4096:
        raise ValueError("Dynamic inventory response exceeds item budget")
    if family == "guests" and (not isinstance(node, str) or not NODE.fullmatch(node)):
        raise ValueError("Invalid local PVE node selector")
    cap = {"guests": MAX_GUESTS, "disks": MAX_DISKS, "storages": MAX_STORAGES}[family]
    seen: set[Any] = set()
    targets: list[Any] = []
    eligible = 0
    for item in values:
        if not isinstance(item, dict):
            continue
        target: Any | None = None
        if family == "guests":
            kind = item.get("type")
            value = item.get("vmid")
            vmid = str(value) if type(value) in (int, str) else ""
            if (kind in {"qemu", "lxc"} and item.get("node") == node and
                    VMID.fullmatch(vmid)):
                target = (kind, vmid)
        elif family == "disks":
            name = item.get("name")
            if item.get("type") == "disk" and type(name) is str and DEVICE.fullmatch(name):
                target = name
        else:
            name = item.get("storage")
            active = item.get("active")
            if (type(name) is str and STORAGE.fullmatch(name) and
                    (active is True or type(active) is int and active == 1)):
                target = name
        if target is None or target in seen:
            continue
        seen.add(target)
        eligible += 1
        if len(targets) < cap:
            targets.append(item if family == "storages" else target)
    return {"targets": targets, "truncated": eligible > cap,
            "eligible": eligible, "limit": cap}


def choose_next(state: dict[str, Any]) -> str | None:
    """Fallback heuristic, not represented as an LLM; Work can override."""
    pending = state.get("pending", [])
    if not isinstance(pending, list):
        raise ValueError("Invalid planner state")
    # Explore unattempted domains before retrying one temporarily failed
    # family; the model may choose an available retry sooner.
    first_attempts = set(pending) - set(state.get("completed", []))
    allowed_next = first_attempts if first_attempts else set(pending)
    if "inventory" in allowed_next:
        return "inventory"
    observed = state.get("observed", {})
    preference = (
        (observed.get("guests", 0) > 0, "guests"),
        (observed.get("disks", 0) > 0, "smart-raid"),
        (observed.get("storages", 0) > 0, "storage"),
        (True, "docker"),
        (True, "backup"),
        (True, "network"),
        (True, "pbs"),
    )
    return next((action for ready, action in preference
                 if ready and action in allowed_next), None)


class _Session:
    def __init__(self, root: Path, *,
                 allow_lxc_processes: bool = False,
                 include_volume_metadata: bool = True,
                 pbs_config: dict[str, Any] | None = None,
                 privileged_broker: Path | None = None,
                 native_run_id: str | None = None) -> None:
        self.store = EvidenceStore(root, native_run_id=native_run_id)
        self.runner = SafeRunner(self.store, guest_enabled=allow_lxc_processes, timeout=8)
        if privileged_broker is not None:
            self.runner.privileged_capture = BrokerClient(privileged_broker).capture
        self.allow_lxc_processes = allow_lxc_processes
        self.include_volume_metadata = include_volume_metadata
        self.pbs_config = pbs_config
        self.records: dict[str, dict[str, Any]] = {}
        self.node: str | None = None
        self.guests: list[dict[str, Any]] = []
        self.disks: list[dict[str, Any]] = []
        self.storages: list[dict[str, Any]] = []
        self.mdstat = ""
        self.analysis_findings: list[dict[str, Any]] = []
        self.analysis_metrics: dict[str, Any] = {}
        self.calls = 0
        self.deadline = time.monotonic() + MAX_WALL_SECONDS
        self.incomplete: set[str] = set()
        self._current: list[dict[str, Any]] = []

    def take(self, label: str, argv: tuple[str, ...], category: str = "host"
             ) -> dict[str, Any] | None:
        if self.calls >= MAX_CALLS or time.monotonic() >= self.deadline:
            self.incomplete.add("total-command-or-wall-budget")
            return None
        # The SafeRunner binds the exact expected evidence name, projector and
        # source-authenticated selector. This is never a generic subprocess call.
        if not allowed(argv, guest_enabled=self.allow_lxc_processes):
            raise ValueError("Generated command refused by immutable read-only policy")
        rec = self.runner.run(category, label, argv)
        self.calls += 1
        self._current.append(rec)
        self.records[label] = rec
        return rec

    def _pve(self, path: str, category: str = "host") -> dict[str, Any] | None:
        argv = ("pvesh", "get", path, "--output-format", "json")
        label = _bound_pve_probe_name(argv)
        if not label:
            raise ValueError("Discovered PVE GET lacks exact source evidence binding")
        return self.take(label, argv, category)

    def _inventory(self) -> None:
        hostname = self.take("hostname", ("hostname",))
        nodes = self._pve("/nodes")
        resources = self.take("resources", ("pvesh", "get", "/cluster/resources",
                                            "--type", "vm", "--output-format", "json"))
        lsblk = self.take("lsblk", ("lsblk", "-b", "-J", "-o",
            "NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,MODEL,TRAN,SERIAL,WWN,RM,RO,PKNAME"))
        mdstat = self.take("mdstat", ("cat", "/proc/mdstat"))
        nodelist = as_json(nodes) if nodes is not None else None
        candidate = (hostname.get("_stdout", "").strip().splitlines()[0] if
                     hostname and hostname.get("status") == "ok" else "")
        if candidate and isinstance(nodelist, list):
            names = {row.get("node") for row in nodelist if isinstance(row, dict)}
            if candidate not in names and candidate.split(".")[0] in names:
                candidate = candidate.split(".")[0]
            if NODE.fullmatch(candidate) and candidate in names:
                self.node = candidate
        if not self.node:
            self.incomplete.add("node-unverified")
        rows = as_json(resources) if resources is not None else None
        self.guests = rows if isinstance(rows, list) else []
        parsed = as_json(lsblk) if lsblk is not None else None
        disks = parsed.get("blockdevices") if isinstance(parsed, dict) else None
        self.disks = disks if isinstance(disks, list) else []
        self.mdstat = (mdstat.get("_stdout", "") if
                       mdstat and mdstat.get("status") == "ok" else "")
        if self.node:
            response = self._pve(f"/nodes/{self.node}/storage")
            data = as_json(response) if response is not None else None
            self.storages = data if isinstance(data, list) else []
        if not self.guests or not self.disks or not self.storages:
            # Empty inventories can be correct. Do not claim their
            # completeness without checking the source response status.
            for label, observed in (("resources", self.guests),
                                    ("lsblk", self.disks), ("node-storage", self.storages)):
                source = self.records.get(label)
                if source is None or source["status"] != "ok":
                    self.incomplete.add("inventory-" + label)

    def _guests(self) -> None:
        if not self.node:
            self.incomplete.add("no-verified-node")
            return
        selection = dynamic_targets("guests", self.guests, node=self.node)
        if selection["truncated"]:
            self.incomplete.add("guest-limit")
        for kind, vmid in selection["targets"]:
            for suffix in ("config", "pending", "status/current", "snapshot"):
                self._pve(f"/nodes/{self.node}/{kind}/{vmid}/{suffix}", "guest")
            # QGA GET is a status/inventory read that may still contact a
            # guest agent. No arbitrary QGA command/exec or file-read API.
            item = next((x for x in self.guests if str(x.get("vmid")) == vmid
                         and x.get("type") == kind), {})
            if kind == "qemu" and item.get("status") == "running":
                for suffix in ("get-osinfo", "get-fsinfo"):
                    self._pve(f"/nodes/{self.node}/qemu/{vmid}/agent/{suffix}", "guest")
            elif kind == "lxc" and item.get("status") == "running":
                self._pve(f"/nodes/{self.node}/lxc/{vmid}/interfaces", "guest")

    def _smart_raid(self) -> None:
        selection = dynamic_targets("disks", self.disks)
        if selection["truncated"]:
            self.incomplete.add("disk-limit")
        for name in selection["targets"]:
            self.take("udev-" + name, ("udevadm", "info", "--query=property",
                                      "--name=/dev/" + name))
            args = ("smartctl", "-j", "-a", "-n", "standby", "/dev/" + name)
            smart = self.take("smart-" + name, args, "storage")
            row = next((x for x in self.disks if x.get("name") == name), {})
            rc = smart.get("returncode") if smart else None
            if (name.startswith("sd") and str(row.get("tran", "")).lower() == "usb"
                    and type(rc) is int and bool(rc & 0x03) and
                    not is_explicit_standby(as_json(smart))):
                self.take("smart-sat-" + name, (
                    "smartctl", "-j", "-a", "-n", "standby", "-d", "sat",
                    "/dev/" + name), "storage")
            if name.startswith("nvme"):
                self.take("nvme-" + name, ("nvme", "smart-log", "/dev/" + name), "storage")
        for md in list(dict.fromkeys(re.findall(r"(?m)^(md[0-9]+)\s*:", self.mdstat)))[:8]:
            if MD.fullmatch(md):
                self.take("mdadm-" + md, ("mdadm", "--detail", "/dev/" + md), "storage")

    def _docker(self) -> None:
        self.take("host-docker", ("docker", "ps", "-a", "--format", "{{json .}}"))
        if not self.allow_lxc_processes:
            self.incomplete.add("lxc-process-probes-disabled")
            return
        if not self.node:
            self.incomplete.add("no-verified-node")
            return
        selection = dynamic_targets("guests", self.guests, node=self.node)
        for kind, vmid in selection["targets"]:
            if kind == "lxc":
                item = next((x for x in self.guests if
                             x.get("type") == kind and str(x.get("vmid")) == vmid), {})
                if item.get("status") == "running":
                    self.take(f"lxc-{vmid}-docker", (
                        "pct", "exec", vmid, "--",
                        "docker", "ps", "-a", "--format", "{{json .}}"), "guest")

    def _storage(self) -> None:
        if not self.node:
            self.incomplete.add("no-verified-node")
            return
        selection = dynamic_targets("storages", self.storages)
        if selection["truncated"]:
            self.incomplete.add("storage-limit")
        for storage in selection["targets"]:
            ident = storage["storage"]
            label = "storage-status-" + token(
                self.runner._volume_join_key, "pve-storage-selector", ident, length=24)
            self.take(label, ("pvesh", "get",
                f"/nodes/{self.node}/storage/{ident}/status",
                "--output-format", "json"), "storage")
            if not self.include_volume_metadata:
                self.incomplete.add("volume-metadata-disabled")
                continue
            content = {s.strip() for s in str(storage.get("content", "")).split(",")}
            for kind in ("backup", "images", "rootdir"):
                if kind not in content:
                    continue
                name = ("backup-content-" + ident if kind == "backup"
                        else "volume-content-" + kind + "-" + ident)
                self.take(name, ("pvesh", "get",
                    f"/nodes/{self.node}/storage/{ident}/content", "--content",
                    kind, "--output-format", "json"), "storage")

    def _backup(self) -> None:
        for key, path in (
            ("backup-jobs", "/cluster/backup"),
            ("backup-policy-not-backed-up", "/cluster/backup-info/not-backed-up"),
        ):
            self._pve(path, "backup")

    def _network(self) -> None:
        for name, argv in (
            ("ip-address", ("ip", "-j", "addr")),
            ("ip-route", ("ip", "-j", "route")),
            ("bridge-vlan-runtime", ("bridge", "-j", "vlan", "show")),
        ):
            self.take(name, argv, "network")
        if self.node:
            self._pve(f"/nodes/{self.node}/network", "network")

    def _pbs(self) -> None:
        if self.pbs_config is None:
            self.incomplete.add("pbs-credentials-not-configured")
            return
        from .pbs_readonly import collect_pbs_readonly
        config = self.pbs_config
        # The external agent can only choose this *family*. It cannot provide
        # or alter URL, token, datastore, CA or HTTP method; these are pinned
        # by a local operator-controlled private configuration.
        try:
            result, pbs_findings = collect_pbs_readonly(
                config["url"], Path(config["token_file"]), self.store,
                ca_file=(Path(config["ca_file"]) if config.get("ca_file") else None),
                timeout=8, datastore_inventory=True,
                job_config=True,
                snapshot_targets=config.get("snapshot_targets", ()),
                namespace_children=config.get("namespace_children", False))
        except (ValueError, OSError, RuntimeError):
            # Never include URL, token path, certificate or response text in
            # model-facing output. PBS failure is UNKNOWN, not healthy.
            self.incomplete.add("pbs-get-unavailable-or-untrusted")
            return
        if result.get("status") != "complete":
            self.incomplete.add("pbs-partial-visibility")
        # Retain only already-projected PBS inventory and findings through
        # the portable report projection; never suppress a failed verify job.
        if not isinstance(result, dict) or not isinstance(pbs_findings, list):
            raise ValueError("Malformed PBS producer result")
        self.analysis_metrics["pbs_readonly"] = result
        self.analysis_findings.extend(pbs_findings)
        # Results have been pre-projected by PBS' direct evidence writer.
        # No external text is copied into this audit's free-text findings.
        self._current.extend(
            {"id": entry["id"], "status": entry["status"]}
            for entry in self.store.manifest()
            if entry["id"] not in {r["id"] for r in self._current}
            and entry.get("name", "").startswith("pbs-")
        )

    def act(self, action: str) -> dict[str, Any]:
        self._current = []
        before = self.calls
        before_findings = len(self.analysis_findings)
        before_missing = set(self.incomplete)
        actions = {
            "inventory": self._inventory,
            "guests": self._guests,
            "smart-raid": self._smart_raid,
            "docker": self._docker,
            "storage": self._storage,
            "backup": self._backup,
            "network": self._network,
            "pbs": self._pbs,
        }
        try:
            actions[action]()
        except (ValueError, OSError, RuntimeError, KeyError, TypeError):
            # Untrusted live inventory or projection failures are recorded as
            # incomplete; never promote to healthy or echo raw diagnostics.
            self.incomplete.add("source-validation-or-command-rejected")
        # Use existing production analyzers on the same ephemeral source view.
        # No unprojected analyzer input may be written to the report.
        action_findings: list[dict[str, Any]] = []
        try:
            self._evaluate_action(action, action_findings)
        except (ValueError, OSError, RuntimeError, KeyError, TypeError, OverflowError):
            # An analyzer error cannot turn a partially observed domain into
            # "healthy" or discard an otherwise verifiable evidence run.
            # The original exception can contain paths/secrets; never log it.
            self.incomplete.add("analyzer-validation-or-data-error")
            action_findings.clear()
        self.analysis_findings.extend(action_findings)
        count = sum(r.get("status") == "ok" for r in self._current)
        all_count = len(self._current)
        new_missing = sorted(self.incomplete - before_missing)
        state = ("complete" if count == all_count and all_count and not new_missing
                 else "partial" if count else "unavailable")
        return {
            "action": action, "attempted": all_count, "successful": count,
            "status": state, "evidence_ids": [r["id"] for r in self._current],
            "incomplete_scope_count": len(new_missing),
            "reason_codes": new_missing,
            "analyzer_finding_count": max(
                0, len(self.analysis_findings) - before_findings),
        }

    def _evaluate_action(self, action: str,
                         action_findings: list[dict[str, Any]]) -> None:
        if action == "smart-raid":
            disks = disk_metrics(self.records)
            smart, f_smart = smart_model_assurance(disks)
            md = mdraid_metrics(self.records)
            action_findings.extend(f_smart)
            action_findings.extend(mdraid_checks(md))
            self.analysis_metrics["disks"] = disks
            self.analysis_metrics["smart_model_assurance"] = smart
            self.analysis_metrics["mdraid"] = md
        elif action == "docker":
            docker = docker_inventory(self.records)
            action_findings.extend(docker_inventory_checks(docker))
            # Preserve established runtime unhealthy/restarting checks, which
            # are distinct from intentional nonzero exit observations.
            action_findings.extend(runtime_checks({
                key: value for key, value in self.records.items()
                if key == "host-docker" or re.fullmatch(r"lxc-[0-9]+-docker", key)
            }))
            self.analysis_metrics["docker"] = docker
        elif action == "storage" and self.node:
            self.analysis_metrics["storages"] = storage_metrics(
                self.records, self.node)


def run_autonomous_audit(
    output: Path, *, decide: Callable[[dict[str, Any]], str] | None = None,
    max_rounds: int = MAX_ACTIONS,
    allow_lxc_processes: bool = False,
    include_volume_metadata: bool = True,
    pbs_config: dict[str, Any] | None = None,
    privileged_broker: Path | None = None,
) -> dict[str, Any]:
    """Execute bounded adaptive rounds. External Work may supply decision callback.

    The fallback decision strategy is deterministic *not an LLM*.
    External model responses must be strict one-key action JSON with no raw
    selectors or shell fragments. It never edits running host code.
    """
    if type(max_rounds) is not int or not 1 <= max_rounds <= MAX_ACTIONS:
        raise ValueError("Invalid autonomous round limit")
    if decide is not None and not callable(decide):
        raise ValueError("Model decision adapter must be callable")
    root = validate_audit_output_root(output)
    session = _Session(root, allow_lxc_processes=allow_lxc_processes,
                       include_volume_metadata=include_volume_metadata,
                       pbs_config=pbs_config, privileged_broker=privileged_broker)
    state: dict[str, Any] = {
        "completed": [], "pending": list(ACTIONS),
        "observed": {}, "status": {}, "finding_counts": {}, "attempts": {},
        "finding_signals": _safe_finding_signals([]),
    }
    results: list[dict[str, Any]] = []
    model_decisions = 0
    aborted = False
    evidence_ids: list[str] = []
    for round_num in range(max_rounds):
        if not state["pending"]:
            break
        # Copy only enumerated source-supported counts; no raw node, VMID,
        # serial, IP, storage, command output or model-supplied free text.
        safe_context = json.loads(json.dumps(state))
        if decide is None:
            action = choose_next(safe_context)
            if action is None:
                break
        else:
            model_decisions += 1
            try:
                action = validate_decision(
                    decide(safe_context), set(state["pending"]))
            except (ValueError, TypeError, RuntimeError, KeyError,
                    OSError, EOFError, TimeoutError):
                aborted = True
                # No untrusted model text ever reaches evidence or stderr.
                entry = record_direct(
                    session.store, "autonomous-decision", "autonomous-decision-trace",
                    ["audit-decision"], "error",
                    '{"decision":"rejected","scope":"no-command-executed"}',
                    "", 1, 0.0, 2000)
                evidence_ids.append(entry["id"])
                session.incomplete.add("invalid-model-decision")
                break
        result = session.act(action)
        results.append(result)
        state["completed"].append(action)
        state["pending"].remove(action)
        state["status"][action] = result["status"]
        state["finding_counts"][action] = result["analyzer_finding_count"]
        state["finding_signals"] = _safe_finding_signals(session.analysis_findings)
        state["attempts"][action] = state["attempts"].get(action, 0) + 1
        if (result["status"] != "complete" and result["attempted"] > 0 and
                state["attempts"][action] <= MAX_ACTION_RETRIES):
            # A single bounded retry of an *already named* read-only family.
            # No retry for unconfigured PBS or an empty/invalid source.
            state["pending"].append(action)
        if action == "inventory":
            state["observed"] = {
                "guests": len(session.guests),
                "lxc": sum(row.get("type") == "lxc" for row in session.guests
                           if isinstance(row, dict)),
                "disks": len(session.disks),
                "storages": len(session.storages),
            }
        trace = record_direct(
            session.store, "autonomous-decision", "autonomous-decision-trace",
            ["audit-decision"], "ok",
            json.dumps({
                "turn": round_num + 1, "action": action,
                "attempted": result["attempted"],
                "successful": result["successful"], "status": result["status"],
                "unverified_scope": result["incomplete_scope_count"],
                "findings_count": result["analyzer_finding_count"],
            }, separators=(",", ":")), "", 0, 0.0, 4000)
        evidence_ids.extend(result["evidence_ids"] + [trace["id"]])
    failures = [r for r in results if r["status"] != "complete"]
    findings = [{
        "rule_id": "AUTONOMOUS_PROBE_UNAVAILABLE", "severity": "unknown",
        "title": "Autonomous read-only audit domain is incomplete",
        "detail": "Unavailable, skipped or truncated observations are not proof of health",
        "evidence_ids": r["evidence_ids"],
        "source": "native:autonomous-readonly",
    } for r in failures]
    findings.extend(session.analysis_findings)
    if aborted:
        findings.append({
            "rule_id": "AUTONOMOUS_PROBE_UNAVAILABLE", "severity": "unknown",
            "title": "Untrusted model decision rejected",
            "detail": "No command executed for an invalid proposal",
            "evidence_ids": evidence_ids[-1:],
            "source": "native:autonomous-readonly",
        })
    attempted = sum(r["attempted"] for r in results)
    succeeded = sum(r["successful"] for r in results)
    full = (len(results) == len(ACTIONS) and not failures and not aborted
            and not session.incomplete)
    # Domain-specific status is required for a meaningful AI follow-up;
    # "autonomous-readonly" alone cannot distinguish Docker vs SMART gaps.
    domains: dict[str, dict[str, Any]] = {}
    for entry in results:
        key = "autonomous-" + entry["action"]
        row = domains.setdefault(key, {
            "status": "complete", "attempted": 0, "successful": 0,
            "evidence_ids": [],
        })
        row["attempted"] += entry["attempted"]
        row["successful"] += entry["successful"]
        row["evidence_ids"].extend(entry["evidence_ids"])
        if entry["status"] != "complete":
            row["status"] = "partial" if row["successful"] else "unavailable"
        elif row["status"] != "complete":
            row["status"] = "partial"
    # Even full coverage of these bounded families is not whole-host health.
    report = {
        "schema_version": "1", "tool_version": __version__,
        "read_only_policy": True,
        "summary": {"guests": []},
        "findings": findings,
        "coverage": {
            "autonomous-readonly": {
                "status": ("complete" if full else "partial" if succeeded else "unavailable"),
                "attempted": attempted, "successful": succeeded,
                "evidence_ids": evidence_ids,
                "scope": "adaptive source-bound dynamic checks only; complete host health unproven",
            },
            **domains,
        },
        "metrics": session.analysis_metrics,
        "topology": {}, "network_topology": {}, "adapters": [],
        "evidence_manifest": session.store.manifest(),
    }
    write_reports(
        session.store.path, report, secret=session.runner._volume_join_key,
        trusted_manifest=session.store.manifest(),
    )
    return {
        "schema": "pve-deepaudit-autonomous-loop-v1",
        "read_only_policy": True,
        "report_dir": str(session.store.path),
        "rounds": len(results),
        "model_decisions": model_decisions,
        "decision_mode": "external-model" if decide else "deterministic-fallback",
        "calls": session.calls,
        "actions": [r["action"] for r in results],
        "status": report["coverage"]["autonomous-readonly"]["status"],
        "unknown_domains": [r["action"] for r in failures] +
                           (["model-decision"] if aborted else []),
        "stopped_due_to_invalid_model_decision": aborted,
        "complete_full_host_audit": False,
        "local_evidence_integrity_not_remote_attestation": True,
        "raw_source_identifiers_exposed": False,
    }


def read_model_json_line(stream: Any, *, timeout: float = 60.0) -> str:
    """Read one model decision with a *total* timeout, even for partial lines.

    Python buffered readline() can block forever if a remote Work client sends
    one byte then stalls. This reads at most 256 bytes using a descriptor,
    selecting before *each* byte, and fails closed on timeout, EOF or overrun.
    """
    if type(timeout) not in (int, float) or not 0 < timeout <= 60:
        raise ValueError("Invalid AI decision timeout")
    fd = stream.fileno()
    end = time.monotonic() + timeout
    data = bytearray()
    while len(data) <= 256:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("AI decision line timed out")
        try:
            ready, _, _ = select.select([fd], [], [], remaining)
        except (OSError, ValueError) as exc:
            raise ValueError("AI decision input descriptor unavailable") from None
        if not ready:
            raise TimeoutError("AI decision line timed out")
        char = os.read(fd, 1)
        if not char:
            raise ValueError("AI decision stream closed")
        if char == b"\n":
            try:
                return bytes(data).decode("utf-8")
            except UnicodeError:
                raise ValueError("AI decision not UTF-8") from None
        data.extend(char)
    raise ValueError("AI decision line exceeded size limit")


def work_safe_completion(result: dict[str, Any]) -> dict[str, Any]:
    """Produce the only permitted AI-facing final result on the stdio bridge.

    The operator-only direct CLI return includes the local evidence path;
    stdout consumed by an external model must never contain that path.
    """
    if (not isinstance(result, dict) or
            result.get("schema") != "pve-deepaudit-autonomous-loop-v1" or
            result.get("read_only_policy") is not True or
            type(result.get("rounds")) is not int or
            not 0 <= result["rounds"] <= MAX_ACTIONS or
            type(result.get("calls")) is not int or
            not 0 <= result["calls"] <= MAX_CALLS):
        raise ValueError("Malformed autonomous result; Work handoff refused")
    actions = result.get("actions")
    domains = result.get("unknown_domains")
    if (type(actions) is not list or len(actions) > MAX_ACTIONS or
            any(type(v) is not str or v not in ACTIONS for v in actions) or
            type(domains) is not list or len(domains) > MAX_ACTIONS + 1 or
            any(type(v) is not str or v not in (*ACTIONS, "model-decision")
                for v in domains)):
        raise ValueError("Untrusted autonomous result selector")
    if result.get("status") not in {"complete", "partial", "unavailable"}:
        raise ValueError("Invalid autonomous status")
    return {
        "schema": "pve-deepaudit-work-stdio-completion-v1",
        "type": "audit-complete",
        "read_only_policy": True,
        "rounds": result["rounds"],
        "calls": result["calls"],
        "actions": list(actions),
        "status": result["status"],
        "unknown_domains": list(domains),
        "stopped_due_to_invalid_model_decision": (
            result.get("stopped_due_to_invalid_model_decision") is True),
        "complete_full_host_audit": False,
        "run_path_disclosed": False,
        "safe_export_status": "separate-operator-handoff-required",
    }


NATIVE_FAMILY_DEPENDENCIES = frozenset({"guests", "smart-raid", "storage", "network"})


def run_native_family(output: Path, family: str, native_run_id: str, *,
                      guest_tls: bool = False, native_pbs: bool = False) -> Path:
    """Bounded targeted portable observation; never a complete technical scan.

    No guest exec, disk wake override, volume content, or new PBS credentials.
    Inventory is freshly observed only when necessary to derive safe selectors.
    """
    if (type(family) is not str or family not in ACTIONS or
            type(native_run_id) is not str or not re.fullmatch(r"native-[0-9a-f]{32}", native_run_id)):
        raise ValueError("Registered Native family and exact run identity required")
    if (guest_tls and family != "guests") or (native_pbs and family != "pbs"):
        raise ValueError("Invalid targeted transport scope")
    config = load_native_pbs_config() if native_pbs else None
    session = _Session(Path(output), include_volume_metadata=False,
                       native_run_id=native_run_id, pbs_config=config)
    rows = []
    if family in NATIVE_FAMILY_DEPENDENCIES:
        rows.append(session.act("inventory"))
    rows.append(session.act(family))
    findings = list(session.analysis_findings)
    domains = {}
    for row in rows:
        domains["autonomous-" + row["action"]] = {
            "status": row["status"], "attempted": row["attempted"],
            "successful": row["successful"], "evidence_ids": row["evidence_ids"]}
        if row["status"] != "complete":
            findings.append({"rule_id": "AUTONOMOUS_PROBE_UNAVAILABLE",
                "severity": "unknown", "title": "Autonomous read-only audit domain is incomplete",
                "detail": "Unavailable, skipped or truncated observations are not proof of health",
                "evidence_ids": row["evidence_ids"], "source": "native:autonomous-readonly"})
    if guest_tls:
        domains["guest-inventory"] = _targeted_guest_coverage(session)
    succeeded = sum(row["successful"] for row in rows)
    report = {"schema_version": "1", "tool_version": __version__,
              "read_only_policy": True, "summary": {},
              "findings": findings, "coverage": {
                  "autonomous-readonly": {"status": "partial" if succeeded else "unavailable",
                      "attempted": sum(row["attempted"] for row in rows),
                      "successful": succeeded,
                      "evidence_ids": [eid for row in rows for eid in row["evidence_ids"]]},
                  **domains},
              "metrics": session.analysis_metrics, "topology": {},
              "network_topology": {}, "adapters": [],
              "evidence_manifest": session.store.manifest()}
    write_reports(session.store.path, report, secret=session.runner._volume_join_key,
                  trusted_manifest=session.store.manifest())
    return session.store.path
