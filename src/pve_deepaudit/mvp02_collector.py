"""C06 fixed source adapter and R0-R5 offline session ledger.

No Native/CLI admission or real PVE dispatch: the only transport consumes
synthetic bytes or emits them through I06's bounded fixed fixture worker.
The registered vectors are evidence identities, never caller commands.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import uuid

from . import local_audit as raw, mvp02_local_audit as deep, mvp02_execution as ex
from .admin_readonly_runtime import _NODES, _RESOURCES, _target_path
from .mvp02_scheduler import FairPlan, SessionDeadline, Unit

PROFILE = deep.C06_PLAN
CORE = ("kernel", "cpu", "block-devices", "interfaces", "systemd-units", "pve-version",
        "host-platform", "host-os-release", "host-block-transport", "host-memory", "pve-node-status")
DETAIL = tuple(dict.fromkeys((*raw.HOST_DOMAIN_REGISTRY, *raw.HOST_EXTRA_REGISTRY,
                             *raw.HOST_INVENTORY_REGISTRY, *raw.HOST_RUNTIME_REGISTRY)))
DEEP = ("pve-storage-config", "pve-backup-jobs", *raw.HOST_PERSONAL_REGISTRY, *raw.HOST_PERSONAL_EXTENDED_REGISTRY)
PAGES = raw.ADAPTIVE_PAGE_IDS


@dataclass(frozen=True)
class Work:
    unit: Unit
    source: str
    slot: str
    page: int | None = None


def _work(target, generation, stage, source, slot, page=None):
    key = ex._digest([PROFILE, target, generation, source, page])
    return Work(Unit(key, target, generation, stage), source, slot, page)


def build_plan(plan, generations, host_generation):
    """Every discovered target has a disposition; no eight/900 admission cut."""
    rows = []
    for stage, names in ((1, CORE), (2, tuple(n for n in DETAIL if n not in CORE)), (3, DEEP), (4, PAGES)):
        rows.extend(_work("host", host_generation, stage, name, name,
                          PAGES.index(name) if name in PAGES else None) for name in names)
    for i, target in enumerate(deep._guest_selected(plan)):
        key = target["type"] + ":" + target["vmid"]
        prefix = f"g{i:03d}-"
        for probe in raw._guest_probes(plan, target):
            stage = 1 if probe in (*raw.QGA_DIRECT_PROBES, "kernel", "os") else 3 if probe in raw.GUEST_APPLIANCE_REGISTRY else 2
            rows.append(_work(key, generations[key], stage, probe, prefix + probe,
                              raw.DEB_PAGES.index(probe) if probe in raw.DEB_PAGES else None))
    for i, target in enumerate(deep._guest_external_targets(plan)):
        key = target["type"] + ":" + target["vmid"]
        rows.append(_work(key, generations[key], 1, "external-config", f"e{i:03d}-config"))
    return rows


def _source_sha():
    return ex._digest([hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), deep._source_digest(), ex._source_digest(),
        *[hashlib.sha256(Path(__file__).with_name(n).read_bytes()).hexdigest()
          for n in ("admin_readonly_runtime.py", "admin_readonly_projection.py", "command.py")]])


class Ledger:
    """Append-only private segmented capture, or strict read-only replay."""
    def __init__(self, fd, fixtures=None, *, budget=None, boundary=None, check=None):
        self.fd, self.fixtures, self.budget, self.boundary = fd, fixtures, budget, boundary
        self.check = check or (lambda: None)
        self.files, self.sequence, self.used, self.stored, self.chain = set(), 0, 0, 0, "0" * 64
        self.calls, self.results = Counter(), {}

    def put(self, name, doc):
        doc = json.loads(raw._metadata_bytes(doc))
        self.check()
        if name in self.files:
            raise raw.LocalAuditError("Duplicate ledger record")
        self.files.add(name)
        charge = ((len(raw._metadata_bytes(doc)) + 4095) // 4096) * 4096 + 4096
        if self.stored + charge > ex.DISK_CAP:
            raise raw.LocalAuditError("C06 ledger storage limit")
        if self.fixtures is None:
            if raw._meta(self.fd, name) != doc:
                raise raw.LocalAuditError("C06 ledger replay mismatch")
        else:
            if raw._free(self.fd) < charge:
                raise raw.LocalAuditError("C06 ledger storage limit")
            raw._publish(self.fd, name, doc)
        self.stored += charge
        self.chain = ex._chain(self.chain, doc)

    def call(self, op, argv):
        start = {"operation": op, "sequence": self.sequence,
                 "argv": list(argv) if argv is not None else None}
        self.put(op + ".start.json", start)
        self.sequence += 1
        digest = raw._argv_digest(argv) if argv is not None else None
        if self.fixtures is None:
            result = raw._meta(self.fd, op + ".result.json")
        else:
            value = self.fixtures.get(argv) if argv is not None else None
            if type(value) is tuple:
                i = self.calls[argv]
                value = value[min(i, len(value)-1)] if value else None
            self.calls[argv] += 1
            if value is not None and type(value) is not bytes:
                raise ValueError("Fixture output must be bytes")
            if value is None:
                result = dict(state="ACCESS_UNAVAILABLE", returncode=None, execution_uncertain=False, streams={})
            else:
                self.check()
                cap = min(ex.OUTPUT_CAP, ex.RAW_CAP-self.used, ex._space(self.fd, ex.Policy(), self.stored))
                if cap <= 0:
                    raise raw.LocalAuditError("C06 capture storage limit")
                if self.budget is not None:
                    duration = self.budget.admit(self.boundary.usage())
                    if not duration:
                        self.budget.rollover(self.boundary.usage())
                        duration = self.budget.admit(self.boundary.usage())
                    if not duration or not ex._memory_ready():
                        raise raw.LocalAuditError("C06 capture admission denied")
                    capture = ex.capture_fixture(self.fd, op, "payload", boundary=self.boundary, budget=self.budget,
                        duration_ns=duration, cap=cap, check=self.check, stored=self.stored, payload=value)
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
                result = dict(state="SUCCESS" if len(value) <= cap else "OUTPUT_TRUNCATED", returncode=0,
                              execution_uncertain=False, streams=streams)
            result.update(operation=op, argv_sha256=digest)
        if (type(result) is not dict or set(result) != {"operation", "argv_sha256", "state", "returncode", "execution_uncertain", "streams"}
                or result["operation"] != op or result["argv_sha256"] != digest or result["execution_uncertain"] is not False):
            raise raw.LocalAuditError("C06 capture binding mismatch")
        state, streams = result["state"], result["streams"]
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
        return state


def _drive(ledger, manifest, deadline):
    fd, node, window = ledger.fd, manifest["node"], manifest["window"]
    if deadline.remaining_ns(collection=True) == 0:
        raise raw.LocalAuditError("C06 collection deadline")
    ledger.call("guest-nodes", _NODES)
    ledger.call("guest-resources", _RESOURCES)
    nodes = raw._guest_json(fd, "guest-nodes", ex.SEGMENT)
    resources = raw._guest_json(fd, "guest-resources", ex.SEGMENT)
    try:
        inventory = raw._guest_inventory(nodes, resources, node)
    except ValueError as exc:
        raise raw.LocalAuditError("C06 authoritative inventory unverified") from exc
    info = raw._meta(fd, "guest-resources.result.json")["streams"]["stdout"]
    plan = dict(node=node, inventory=inventory, origin_run=manifest["session"], origin_inventory_sha256=info["sha256"],
                projection_profile=deep.PROFILE, collector_profile=PROFILE, metadata_profile=raw.GUEST_METADATA_PROFILE,
                qga_metadata_profile=raw.QGA_DIRECT_PROFILE, runtime_profile=raw.GUEST_RUNTIME_PROFILE,
                partition_profile=raw.PARTITION_PROFILE, appliance_profile=raw.GUEST_APPLIANCE_PROFILE)
    generations, guards = {}, {}
    selected = deep._guest_selected(plan)
    targets = {t["type"]+":"+t["vmid"]: t for t in deep._guest_routes(plan)}
    for key, target in targets.items():
        generations[key] = ex._digest([manifest["boot"], target, info["sha256"]])
    for i, target in enumerate(selected):
        key = target["type"]+":"+target["vmid"]
        slot = f"g{i:03d}-generation"
        for phase, endpoint in (("config", "config"), ("status", "status/current")):
            ledger.call(slot + "-pre-" + phase, _target_path(node, target, endpoint))
        guard = deep._guest_guard(fd, plan, target, slot, "pre", ex.SEGMENT)
        guards[key] = guard
        generations[key] = ex._digest([generations[key], guard])
    ledger.put("inventory.json", plan)
    work = build_plan(plan, generations, ex._digest([manifest["boot"], node, window]))
    by_key = {w.unit.key: w for w in work}
    for i, w in enumerate(work):
        ledger.put(f"plan-{i:06d}.json", asdict(w))
    fair = FairPlan([w.unit for w in work], deadline=deadline)
    observations, count, blocked = {}, 0, set()
    while (unit := fair.next_unit()) is not None:
        ledger.check()
        w = by_key[unit.key]
        state, why = "ACCESS_UNAVAILABLE", "ROUTE_UNAVAILABLE"
        if unit.target == "host":
            try:
                argv = raw._fixed_host_vectors(w.source, v2=False, window=window)[0]
            except PermissionError:
                argv = None
            capture = ledger.call(w.slot, argv)
            state, why = ("OBSERVED", "CAPTURE_COMPLETE") if capture == "SUCCESS" else ("PARTIAL", capture)
        elif w.source == "external-config":
            argv = deep._guest_expected_argv(fd, plan, w.slot, ex.SEGMENT)
            capture = ledger.call(w.slot, argv)
            state, why = ("OBSERVED", "CONFIG_CAPTURE_ONLY") if capture == "SUCCESS" else ("ACCESS_UNAVAILABLE", capture)
        elif guards[unit.target] is not None:
            target = targets[unit.target]
            pre_attempted = False
            launched = False
            for phase in raw.GUEST_PHASES:
                if phase == "read" and target["type"] == "qemu" and w.source == raw._guest_probes(plan, target)[0]:
                    op = w.slot[:5] + "capabilities"
                    argv = deep._guest_expected_argv(fd, plan, op, ex.SEGMENT)
                    if not deep._guest_same(guards[unit.target], deep._guest_guard(fd, plan, target, w.slot, "pre", ex.SEGMENT)):
                        argv = None
                    ledger.call(op, argv)
                op = w.slot + "-" + phase
                argv = deep._guest_expected_argv(fd, plan, op, ex.SEGMENT)
                if phase.startswith("pre-") and argv is not None:
                    pre_attempted = True
                if phase == "read":
                    before = deep._guest_guard(fd, plan, target, w.slot, "pre", ex.SEGMENT)
                    if (argv is not None or pre_attempted) and not deep._guest_same(guards[unit.target], before):
                        argv = None
                        state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED_OR_UNKNOWN"
                    launched = argv is not None
                ledger.call(op, argv)
            if state != "UNCERTAIN_EXECUTION":
                observed, _ = deep._guest_observation(fd, plan, target, w.slot, ex.SEGMENT)
                after = deep._guest_guard(fd, plan, target, w.slot, "post", ex.SEGMENT)
                if observed == "TARGET_CHANGED" or (after is not None and not deep._guest_same(guards[unit.target], after)):
                    state, why = "UNCERTAIN_EXECUTION", "TARGET_GENERATION_CHANGED"
                elif observed == "OBSERVED":
                    guards[unit.target] = after
                    state, why = "OBSERVED", "GUARDED_CAPTURE_COMPLETE"
                elif launched and (after is None or (target["type"] == "qemu" and observed == "UNKNOWN")):
                    state, why = "UNCERTAIN_EXECUTION", "POST_GUARD_OR_REMOTE_COMPLETION_UNVERIFIED"
                else:
                    state, why = "PARTIAL", observed
        fair.settle(unit.key, state)
        if state == "UNCERTAIN_EXECUTION":
            blocked.add(unit.target)
        observations[unit.key] = (state, why)
        ledger.put(f"unit-{count:06d}.json", {"key": unit.key, "state": state, "reason": why})
        count += 1
    dispositions = fair.dispositions()
    counts = Counter()
    for i, w in enumerate(work):
        state, reason = observations.get(w.unit.key, dispositions[w.unit.key])
        counts[state] += 1
        ledger.put(f"disposition-{i:06d}.json", {"key": w.unit.key, "state": state, "reason": reason})
    # R5: project only replay-checked capture records through I03's parsers.
    # New ledger, not a forged I03 Raw manifest or historical report.
    verdict = {"schema": deep.SCHEMA_GUEST, "guest_plan": plan, "segment_bytes": ex.SEGMENT,
               "outcomes": [(op, doc["state"]) for op, doc in ledger.results.items()], "allocations": {},
               "sealed_evidence": {op: doc["streams"] for op, doc in ledger.results.items() if doc["streams"]},
               "integrity_verified": False, "source_observed_sha256": manifest["source_sha256"],
               "stop_reason": "PLAN_EXHAUSTED"}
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
    pages = {}
    for op in PAGES:
        state, data = raw._guest_saved(fd, op, ex.SEGMENT)
        if state == "SUCCESS":
            pages[op] = data
    summary, task_rows = raw._local_backup_observations(pages, window, PAGES, "PLAN_EXHAUSTED")
    host["host_control_detail"]["backup_task_index"] = summary
    host["host_control_detail"]["observations"]["control"]["backup_tasks"] = task_rows
    block = host["host_control_detail"]["observations"]["control"]["block_inventory"]
    for filename, doc in raw._host_report_documents(host, "host-report.json"):
        ledger.put(filename, doc)
    for i, (key, target) in enumerate(targets.items()):
        row = deep._project_guest_ledger(fd, verdict, only=key)["guests"][0]
        row["generation"] = generations[key]
        row["source_states"] = {w.source: observations.get(w.unit.key, dispositions[w.unit.key])[0] for w in work if w.unit.target == key}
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
        for filename, doc in raw._guest_report_pages(row, i):
            ledger.put(filename, doc)
    report = {"profile": PROFILE, "fixture_only": True, "actual_pve": False, "private_only": True,
              "delegated_fixture_recorded": manifest["delegated_fixture"],
              "discovered": len(inventory), "eligible": len(selected), "planned": len(work), "attempted": count,
              "counts": dict(counts), "count_scope": "capture-dispositions-not-observed-fields", "block_rows": len(block),
              "raw_bytes": ledger.used, "chain": ledger.chain, "full_inventory_verified": False,
              "host_report": "host-report.json", "guest_reports": len(targets)}
    ledger.put("report.json", report)
    return report


def run_fixture(base, *, node, window, fixtures, bounded=False, delegated=False):
    """Only synthetic data; explicitly request real disposable delegation or group-only workers."""
    if (Path("/etc/pve").exists() or type(fixtures) is not dict or type(bounded) is not bool
            or type(delegated) is not bool or (delegated and not bounded)):
        raise raw.LocalAuditError("C06 fixture admission denied")
    raw._page_window(window, PAGES)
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
            raw._check_path_binding(base, parent)
            raw._check_binding(parent, name, fd)
            if ex._boot_id() != boot or deadline.remaining_ns() == 0:
                raise raw.LocalAuditError("C06 session identity or deadline lost")
        manifest = {"profile": PROFILE, "session": name, "boot": boot, "node": node, "window": window,
                    "source_sha256": _source_sha(), "fixture_only": True, "bounded_fixture": bounded,
                    "delegated_fixture": delegated}
        boundary_context = ex.delegated_leaf if delegated else ex._fixture_group
        with boundary_context() as boundary:
            if boundary.enforced is not delegated:
                raise raw.LocalAuditError("C06 fixture boundary mismatch")
            boundary.check_limits(force=True)
            budget = ex.BatchBudget(deadline, ex.Policy(), boundary.usage()) if bounded else None
            ledger = Ledger(fd, fixtures, budget=budget, boundary=boundary, check=check)
            ledger.put("manifest.json", manifest)
            _drive(ledger, manifest, deadline)
            replay = ex._bounded_replay(path, deadline, ex.Policy(), boundary, collector=True)
            if replay["state"] != "REPLAY_VERIFIED":
                raise raw.LocalAuditError("C06 independent replay failed")
            boundary.check_limits(force=True)
            if boundary.populated():
                raise raw.LocalAuditError("C06 fixture boundary not empty")
        return path
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def verify_session(path):
    fd = raw._private_dir(path)
    try:
        snapshot = raw._file_snapshot(fd)
        manifest = raw._meta(fd, "manifest.json")
        if (set(manifest) != {"profile", "session", "boot", "node", "window", "source_sha256", "fixture_only", "bounded_fixture", "delegated_fixture"}
                or manifest["profile"] != PROFILE or manifest["session"] != Path(path).name or manifest["source_sha256"] != _source_sha()
                or manifest["fixture_only"] is not True or type(manifest["bounded_fixture"]) is not bool
                or type(manifest["delegated_fixture"]) is not bool
                or (manifest["delegated_fixture"] and not manifest["bounded_fixture"])):
            raise raw.LocalAuditError("C06 manifest mismatch")
        raw._page_window(manifest["window"], PAGES)
        if manifest["window"]["node"] != manifest["node"]:
            raise raw.LocalAuditError("C06 node/window mismatch")
        ledger = Ledger(fd)
        ledger.put("manifest.json", manifest)
        report = _drive(ledger, manifest, SessionDeadline(clock_ns=lambda: 0))
        if ledger.files != set(snapshot):
            raise raw.LocalAuditError("C06 unexpected or unsealed evidence")
        raw._finish_snapshot(path, fd, snapshot)
        return {**report, "integrity_verified": True}
    finally:
        os.close(fd)
