"""Read-only recovery-point evidence, per-guest protection, and bounded task proof.

A scheduled job is intent, a completed task is an execution event, and a stored
backup volume is an artifact. None alone proves recoverability.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any


def _get(record: dict[str, Any] | None) -> Any:
    if not record or record.get("status") != "ok" or record.get("truncated"):
        return None
    try:
        obj = json.loads(record.get("_stdout", ""))
    except (ValueError, TypeError):
        return None
    if isinstance(obj, dict) and set(obj) == {"data"}:
        obj = obj["data"]
    return obj


def _int(x: Any) -> int | None:
    if x is None or isinstance(x, bool):
        return None
    try:
        return int(x)
    except (ValueError, TypeError, OverflowError):
        return None


def _emit(rule: str, level: str, title: str, detail: str,
          evidence: list[str], target: str) -> dict[str, Any]:
    return {
        "rule_id": rule, "severity": level, "title": title,
        "detail": detail[:1000], "evidence_ids": list(dict.fromkeys(evidence)),
        "target": target, "source": "native:deterministic",
    }


def _permission_at(paths: Any, resource: str, privilege: str) -> bool:
    """Effective privilege at a PVE permission path; conservative when absent."""
    if not isinstance(paths, dict):
        return False
    # More-specific ACLs can override inherited rights. Prefer exact
    # effective paths when provided by PVE, then closest ancestor.
    candidates = [path for path in paths if isinstance(path, str)
                  and (resource == path or resource.startswith(path.rstrip("/") + "/"))]
    for path in sorted(candidates, key=len, reverse=True):
        value = paths.get(path)
        if isinstance(value, dict):
            return value.get(privilege) in (1, "1", True)
        if isinstance(value, list):
            # Some API clients normalize effective permissions to privilege names.
            return privilege in value
    return False


def _backup_visible(records: dict[str, dict[str, Any]],
                    guest: dict[str, Any], storages: list[str]) -> bool:
    """PVE may return empty content lists on missing VM/Storage privileges.

    A zero-length backup list is evidence of absence only after effective
    privileges to enumerate guest backups have been confirmed.
    """
    permissions = _get(records.get("pve-effective-permissions"))
    if not isinstance(permissions, dict) or not storages:
        return False
    # A storage- or VM-specific grant can hide sibling resources from PVE.
    # Full-scope /storage and /vms audit access is required for absence claims.
    if not (_permission_at(permissions, "/vms", "VM.Audit") and
            _permission_at(permissions, "/storage", "Datastore.Audit")):
        return False
    vmid = str(guest.get("vmid", ""))
    vm = f"/vms/{vmid}"
    if not (_permission_at(permissions, vm, "VM.Audit") and
            _permission_at(permissions, vm, "VM.Backup")):
        return False
    for storage in storages:
        path = f"/storage/{storage}"
        if not _permission_at(permissions, path, "Datastore.Audit"):
            return False
        if not any(_permission_at(permissions, path, privilege) for privilege in (
                "Datastore.AllocateSpace", "Datastore.Allocate")):
            return False
    return True


def _parse_retention(value: Any, maxfiles: Any = None) -> bool | None:
    """True=pruned, False=explicit unlimited, None=unverified/inherited."""
    if isinstance(value, dict):
        keeps = {str(key).lower(): _int(v) for key, v in value.items()
                 if str(key).lower().startswith("keep-")}
    elif isinstance(value, str):
        pairs = re.findall(r"\b(keep-[a-z]+)\s*[:=]\s*\"?([0-9]+)",
                           value.lower())
        keeps = {key: int(count) for key, count in pairs}
    else:
        keeps = {}
    if keeps:
        if keeps.get("keep-all") == 1:
            return False
        return any(k != "keep-all" and count is not None and count > 0
                   for k, count in keeps.items())
    if maxfiles is not None:
        limit = _int(maxfiles)
        return (limit > 0) if limit is not None else None
    return None


def _job_retention(job: dict[str, Any], configs: Any) -> bool | None:
    own = _parse_retention(job.get("prune-backups"), job.get("maxfiles"))
    # A PBS datastore may prune independently of PVE even if PVE says keep-all.
    target = str(job.get("storage") or "local")
    storage = (next((x for x in configs if isinstance(x, dict) and
                     str(x.get("storage")) == target), None)
               if isinstance(configs, list) else None)
    if storage and str(storage.get("type", "")).lower() == "pbs" and own is False:
        return None
    if own is not None:
        return own
    if not isinstance(configs, list):
        return None
    target = str(job.get("storage") or "local")
    match = next((x for x in configs if isinstance(x, dict) and
                  str(x.get("storage")) == target), None)
    if not match:
        return None
    # A PBS datastore may prune from its own server; PVE does not prove that.
    if str(match.get("type", "")).lower() == "pbs":
        return None
    return _parse_retention(match.get("prune-backups"), match.get("maxfiles"))


def _enabled(job: dict[str, Any]) -> bool | None:
    """Tri-state PVE backup activation (True / False / UNKNOWN).

    Missing flags retain PVE's default enabled/disable semantics. Explicit
    malformed flag values never silently become an enabled schedule.
    """
    def flag(key: str, default: bool) -> bool | None:
        if key not in job:
            return default
        value = job[key]
        if type(value) is bool:
            return value
        if type(value) is int and value in (0, 1):
            return bool(value)
        if isinstance(value, str):
            text = value.lower().strip()
            if text in ("0", "false"):
                return False
            if text in ("1", "true"):
                return True
        return None
    enabled, disabled = flag("enabled", True), flag("disable", False)
    if enabled is None or disabled is None:
        return None
    # Inconsistent explicit fields cannot prove either active or inactive.
    if "enabled" in job and "disable" in job and enabled == disabled:
        return None
    return enabled and not disabled


def _schedule(job: dict[str, Any]) -> bool | None:
    """Valid non-empty PVE calendar declaration, absent, or malformed."""
    if "schedule" not in job or job["schedule"] is None:
        return False
    value = job["schedule"]
    if not isinstance(value, str) or len(value) > 256:
        return None
    return bool(value.strip())


def _selection(job: dict[str, Any], vmid: str) -> str:
    """yes, no or unknown: avoid interpreting pool/selection modes as exclusion."""
    state = _enabled(job)
    if state is None:
        return "unknown"
    calendar = _schedule(job)
    if calendar is None:
        return "unknown"
    if state is False or calendar is False:
        return "no"
    includes = re.split(r"[\s,;]+", str(job.get("vmid") or "").strip())
    excludes = re.split(r"[\s,;]+", str(job.get("exclude") or "").strip())
    if vmid in excludes:
        return "no"
    if vmid in includes:
        return "yes"
    if str(job.get("all", "0")).lower() in ("1", "true"):
        return "yes"
    if job.get("pool"):
        return "unknown"
    if job.get("selection-mode") in ("pool", "exclude", "all"):
        return "unknown"
    return "no"


def _kind(item: dict[str, Any]) -> str | None:
    subtype = str(item.get("subtype") or item.get("type") or "").lower()
    if subtype in ("qemu", "vm"):
        return "qemu"
    if subtype in ("lxc", "ct"):
        return "lxc"
    volume = str(item.get("volid") or "")
    if re.search(r"(?:/vm/|vzdump-qemu-)", volume):
        return "qemu"
    if re.search(r"(?:/ct/|vzdump-lxc-)", volume):
        return "lxc"
    return None


def _latest_artifacts(records: dict[str, dict[str, Any]]):
    """Return artifact lookup, completeness, and a bounded list of evidence IDs."""
    storage = records.get("node-storage")
    data = _get(storage)
    if not isinstance(data, list):
        return {}, False, [storage["id"]] if storage else [], 0
    expected: list[str] = []
    disabled = 0
    unresolved = 0
    for item in data:
        if not isinstance(item, dict):
            continue
        name = item.get("storage")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", name):
            continue
        contents = str(item.get("content", ""))
        if "backup" not in [part.strip() for part in contents.split(",")] and item.get("type") != "pbs":
            continue
        # Do not inventory an unverified or inactive backend. An absent
        # activation bit cannot certify a complete visible backup list.
        from .capacity import _storage_active
        active = _storage_active(item.get("active"))
        if active is False:
            disabled += 1
            continue
        if active is None:
            unresolved += 1
            continue
        expected.append(name)
    refs = [storage["id"]]
    if not expected:
        return {}, False, refs, disabled + unresolved
    observed: dict[tuple[str, str], list[dict[str, Any]]] = {}
    complete = disabled == 0 and unresolved == 0
    for name in expected:
        rec = records.get(f"backup-content-{name}")
        content = _get(rec)
        if rec:
            refs.append(rec["id"])
        if not isinstance(content, list):
            complete = False
            continue
        for item in content:
            if not isinstance(item, dict):
                continue
            vmid = _int(item.get("vmid"))
            kind = _kind(item)
            if not vmid or not kind:
                continue
            # Never persist raw volume identifiers, notes, or storage credentials.
            observed.setdefault((kind, str(vmid)), []).append({
                "storage": name,
                "ctime": _int(item.get("ctime")),
                "size": _int(item.get("size")),
                "protected": item.get("protected"),
                "encrypted": item.get("encrypted"),
                "verification_state": item.get("verification_state")
                    if item.get("verification_state") in ("ok", "failed", "unknown") else None,
                "evidence_id": rec["id"],
            })
    return observed, complete, refs, len(expected) + disabled + unresolved


def _task_history_scope(records: dict[str, dict[str, Any]], node: str) -> tuple[bool, str]:
    """An API response may contain only the caller's tasks without Sys.Audit.

    The node-wide privilege is needed independently of backup-storage access.
    Even when granted, this collector's 200-entry window is never full history.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", node or ""):
        return False, "The PVE node identity could not be verified"
    permissions = _get(records.get("pve-effective-permissions"))
    if not isinstance(permissions, dict):
        return False, "Effective PVE permissions were not available"
    if not _permission_at(permissions, f"/nodes/{node}", "Sys.Audit"):
        return False, f"Sys.Audit on /nodes/{node} was not established; only caller-owned tasks may be visible"
    return True, "Node-wide Sys.Audit was verified"


def _task_results(records: dict[str, dict[str, Any]], *, with_quality: bool = False):
    first = records.get("backup-tasks")
    data = _get(first)
    if not isinstance(data, list):
        result = (None, [first["id"]] if first else [], 0, 0, 0, {})
        quality = {"incomplete": True, "bounded": False,
                   "duplicates": 0, "pages": 0, "invalid_timestamps": 0}
        return (*result, quality) if with_quality else result
    refs = [first["id"]]
    incomplete = len(data) > 200
    pages: list[list[dict[str, Any]]] = [data[:200]]
    for page in range(1, 5):
        if len(pages[-1]) < 200:
            break
        rec = records.get(f"backup-task-page-{page}")
        payload = _get(rec)
        if rec:
            refs.append(rec["id"])
        if not isinstance(payload, list) or len(payload) > 200:
            incomplete = True
            break
        pages.append(payload)
    bounded = len(pages[-1]) >= 200
    tasks: list[dict[str, Any]] = []
    seen: set[str] = set()
    duplicate_count = 0
    for page in pages:
        for task in page:
            if not isinstance(task, dict):
                incomplete = True
                continue
            upid = task.get("upid")
            digest = task.get("upid_sha256")
            identity = (digest if isinstance(digest, str) and
                        re.fullmatch(r"[0-9a-f]{64}", digest)
                        else upid if isinstance(upid, str) else None)
            if identity is not None and identity in seen:
                duplicate_count += 1
                continue
            if identity is not None:
                seen.add(identity)
            tasks.append(task)
    invalid_times = sum(
        bool(task.get("type") in (None, "vzdump")) and
        not (isinstance(_int(task.get("starttime")), int)
             and _int(task.get("starttime")) > 0)
        for task in tasks)
    tasks.sort(key=lambda x: _int(x.get("starttime")) or 0, reverse=True)
    failed = succeeded = warnings = 0
    guest_runs: dict[str, str] = {}
    # v0.5.1 sorted the concatenated pages while collected status/log
    # samples were indexed only by their ordinal on page zero. A page drift
    # could silently attach a different VM's log to a task. Match by the
    # collector's private UPID digest instead; no UPID needs to be persisted
    # again in portable reports.
    status_by_upid: dict[str, dict[str, Any]] = {}
    log_by_upid: dict[str, dict[str, Any]] = {}
    linked = False
    for key, record in records.items():
        if not isinstance(record, dict):
            continue
        sha = record.get("_task_upid_hmac") or record.get("_task_upid_sha256")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            continue
        if key.startswith("backup-task-status-"):
            status_by_upid[sha] = record
            linked = True
        if key.startswith("backup-task-log-"):
            log_by_upid[sha] = record
            linked = True
    examined = 0
    for task in tasks:
        if task.get("type") not in (None, "vzdump"):
            continue
        upid = task.get("upid")
        stored_digest = task.get("upid_hmac") or task.get("upid_sha256")
        if isinstance(stored_digest, str) and re.fullmatch(r"[0-9a-f]{64}", stored_digest):
            digest = stored_digest
        elif isinstance(upid, str) and re.fullmatch(r"UPID:[A-Za-z0-9_.:@!-]{8,240}", upid):
            digest = hashlib.sha256(upid.encode("utf-8")).hexdigest()
        else:
            digest = None
        if digest is not None:
            if linked:
                status_rec = status_by_upid.get(digest)
                log_rec = log_by_upid.get(digest)
            elif examined < 8:
                # Compatibility for pre-v0.5.1 test fixtures with no private
                # sample digests; production collector always attaches these.
                status_rec = records.get(f"backup-task-status-{examined}")
                log_rec = records.get(f"backup-task-log-{examined}")
            else:
                status_rec = log_rec = None
            examined += 1
        else:
            status_rec = log_rec = None
        status = _get(status_rec)
        if isinstance(status, dict):
            if status_rec:
                refs.append(status_rec["id"])
            exitstatus = status.get("exitstatus")
        else:
            exitstatus = None
        if exitstatus is None:
            exitstatus = task.get("exitstatus")
        if exitstatus is None:
            # Official /nodes/<node>/tasks archived index returns the final
            # outcome as 'status' (OK, WARNINGS:n, error string). RUNNING and
            # stopped without exitstatus are *not* evidence of success.
            exitstatus = task.get("status")
        exitstr = str(exitstatus).upper().strip() if exitstatus is not None else ""
        if exitstr == "OK":
            succeeded += 1
        elif exitstr.startswith("WARNINGS:"):
            succeeded += 1
            warnings += 1
        elif exitstr.startswith(("ERROR", "FAIL", "ABORT", "TASK ERROR")):
            failed += 1
        log = _get(log_rec)
        task_outcomes: dict[str, str] = {}
        if isinstance(log, list):
            if log_rec:
                refs.append(log_rec["id"])
            for entry in log:
                if not isinstance(entry, dict):
                    continue
                line = str(entry.get("t") or "")
                ok = re.search(r"(?i)\bFinished Backup of (?:VM|CT)\s+(\d+)\b", line)
                bad = re.search(r"(?i)\b(?:ERROR:\s*)?Backup of (?:VM|CT)\s+(\d+)\s+failed\b", line)
                if ok:
                    task_outcomes.setdefault(ok.group(1), "finished")
                if bad:
                    task_outcomes[bad.group(1)] = "failed"
        for vmid, outcome in task_outcomes.items():
            guest_runs.setdefault(vmid, outcome)
    result = (tasks, refs, failed, succeeded, warnings, guest_runs)
    quality = {"incomplete": incomplete, "bounded": bounded,
               "duplicates": duplicate_count, "pages": len(pages),
               "invalid_timestamps": invalid_times}
    return (*result, quality) if with_quality else result

def backup_checks(
    records: dict[str, dict[str, Any]],
    guests: list[dict[str, Any]],
    *, max_age_hours: int = 336, now: datetime | None = None,
    node_name: str = "", history_since: int | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    current = now or datetime.now(timezone.utc)
    current_sec = int(current.timestamp())
    jobs_rec = records.get("backup-jobs")
    jobs = _get(jobs_rec)
    if not isinstance(jobs, list):
        findings.append(_emit("BACKUP_JOBS_UNKNOWN", "unknown",
            "Backup schedules unavailable", "Schedule collection failed or returned an unknown format",
            [jobs_rec["id"]] if jobs_rec else [], "backup"))
    active_jobs = [j for j in jobs if isinstance(j, dict)] if isinstance(jobs, list) else []
    storage_config = _get(records.get("cluster-storage-config"))
    if isinstance(jobs, list):
        for index, job in enumerate(active_jobs):
            target = f"backup/job/{str(job.get('id') or index)[:80]}"
            evidence = [jobs_rec["id"]]
            state = _enabled(job)
            if state is None:
                findings.append(_emit("BACKUP_JOB_ENABLEMENT_UNKNOWN", "unknown",
                    "Backup job activation cannot be verified",
                    "Malformed or contradictory enabled/disable flag; no reliable enabled or disabled conclusion",
                    evidence, target))
                continue
            if state is False:
                findings.append(_emit("BACKUP_JOB_DISABLED", "info",
                    "Configured backup job is disabled",
                    "An inactive scheduled job may be intentional; verify backup coverage",
                    evidence, target))
                continue
            calendar = _schedule(job)
            if calendar is None:
                findings.append(_emit("BACKUP_JOB_SCHEDULE_UNKNOWN", "unknown",
                    "Backup job schedule metadata cannot be verified",
                    "Malformed calendar value cannot prove an enabled recurring job",
                    evidence, target))
            elif calendar is False:
                findings.append(_emit("BACKUP_JOB_NO_SCHEDULE", "warning",
                    "Enabled backup job has no schedule",
                    "The job cannot run automatically without a calendar schedule",
                    evidence, target))
            retention = _job_retention(job, storage_config)
            if retention is False:
                storage = str(job.get("storage") or "local")
                findings.append(_emit("BACKUP_RETENTION_UNLIMITED", "warning",
                    "Backup retention is explicitly unbounded",
                    f"Job target storage {storage} is configured to keep every backup",
                    evidence + ([records["cluster-storage-config"]["id"]]
                                if records.get("cluster-storage-config") else []),
                    target))
            elif retention is None:
                findings.append(_emit("BACKUP_RETENTION_UNKNOWN", "unknown",
                    "Backup retention cannot be verified",
                    "Job/storage settings or external PBS prune scheduling were not verified",
                    evidence + ([records["cluster-storage-config"]["id"]]
                                if records.get("cluster-storage-config") else []),
                    target))
        collisions: dict[tuple[str, str], list[str]] = {}
        for index, job in enumerate(active_jobs):
            if _enabled(job) is not True or _schedule(job) is not True:
                continue
            storage = str(job.get("storage") or "local").lower()
            key = (storage, str(job["schedule"]).strip().lower())
            collisions.setdefault(key, []).append(str(job.get("id") or index)[:80])
        for (storage, schedule), names in collisions.items():
            if len(names) > 1:
                findings.append(_emit("BACKUP_SCHEDULE_OVERLAP", "warning",
                    "Backup jobs share storage and schedule",
                    f"{len(names)} enabled jobs on {storage} start at the same schedule ({schedule[:100]}), potentially contending for I/O",
                    [jobs_rec["id"]], f"backup/storage/{storage}"))

    artifacts, complete, artifact_refs, storage_count = _latest_artifacts(records)
    storage_items = _get(records.get("node-storage"))
    if isinstance(storage_items, list) and any(
            isinstance(x, dict) and str(x.get("type", "")).lower() == "pbs"
            for x in storage_items):
        findings.append(_emit("PBS_VERIFICATION_NOT_OBSERVED", "unknown",
            "PVE inventory does not independently prove PBS verification",
            "PBS verify/GC/prune and restore success require separately sourced evidence; a stored volume is not a successful restore",
            artifact_refs, "backup/pbs"))
    if not complete:
        findings.append(_emit("BACKUP_ARTIFACT_COVERAGE_UNKNOWN", "unknown",
            "Backup storage inventory incomplete",
            f"Enumerated {storage_count} candidate backup storages; unavailable/offline storage or missing metadata may hide recovery points",
            artifact_refs, "backup"))
    backend_rec = records.get("backup-policy-not-backed-up")
    backend = _get(backend_rec)
    backend_uncovered: set[tuple[str, str]] = set()
    malformed_backend = 0
    if isinstance(backend, list):
        for item in backend[:2000]:
            if not isinstance(item, dict):
                malformed_backend += 1
                continue
            kind, vmid = str(item.get("type") or ""), _int(item.get("vmid"))
            if kind not in ("qemu", "lxc") or vmid is None or vmid == 0:
                malformed_backend += 1
                continue
            backend_uncovered.add((kind, str(vmid)))
    if not isinstance(backend, list) or len(backend) > 2000 or malformed_backend:
        findings.append(_emit("BACKUP_POLICY_BACKEND_UNKNOWN", "unknown",
            "PVE native backup-policy scope incomplete",
            "Native not-backed-up endpoint unavailable, truncated or contains invalid entries",
            [backend_rec["id"]] if backend_rec else [], "backup/policy"))
    tasks, task_refs, failures, successes, warnings, guest_runs, quality = _task_results(records, with_quality=True)
    scope_ok, scope_detail = _task_history_scope(records, node_name)
    permission_rec = records.get("pve-effective-permissions")
    scope_refs = task_refs + ([permission_rec["id"]] if permission_rec else [])
    if tasks is not None and not scope_ok:
        findings.append(_emit("BACKUP_HISTORY_VISIBILITY_UNKNOWN", "unknown",
            "Backup task visibility is permission-scoped",
            scope_detail + "; successful API requests do not establish node-wide history",
            scope_refs, "backup/history"))
    if tasks is not None and quality["bounded"]:
        findings.append(_emit("BACKUP_HISTORY_WINDOW_LIMIT", "unknown",
            "Backup task history reached the bounded query limit",
            f"Last observed page filled the 200-record limit across {quality['pages']} page(s); older tasks may be omitted",
            task_refs, "backup/history"))
    if tasks is not None and quality["incomplete"]:
        findings.append(_emit("BACKUP_HISTORY_PAGE_INCOMPLETE", "unknown",
            "Backup task pagination incomplete",
            "A required page failed, was malformed, or contains more than the configured limit",
            task_refs, "backup/history"))
    if tasks is not None and quality["duplicates"]:
        findings.append(_emit("BACKUP_HISTORY_PAGE_DRIFT", "unknown",
            "Overlapping task pages observed",
            f"{quality['duplicates']} duplicate UPID(s) found; concurrent tasks may have shifted offset pages",
            task_refs, "backup/history"))
    if tasks is not None and quality["invalid_timestamps"]:
        findings.append(_emit("BACKUP_HISTORY_ORDER_UNKNOWN", "unknown",
            "Backup task ordering not fully verifiable",
            f"{quality['invalid_timestamps']} vzdump tasks have missing/invalid starttime; latest-run attribution may be uncertain",
            task_refs, "backup/history"))
    if tasks is not None and history_since is not None:
        findings.append(_emit("BACKUP_HISTORY_TIME_WINDOW", "info",
            "Backup history is time bounded",
            "Only tasks from the configured recent 90-day period are queried; this is not complete lifetime history",
            task_refs, "backup/history"))
    if tasks is None:
        findings.append(_emit("BACKUP_HISTORY_UNKNOWN", "unknown",
            "Recent vzdump execution history unavailable",
            "Task query failed; backup success cannot be inferred", task_refs, "backup"))
    else:
        if warnings:
            findings.append(_emit("BACKUP_TASK_WARNINGS", "warning",
                "Recent backup tasks completed with warnings",
                f"{warnings} task(s) ended with WARNINGS status; review per-guest logs",
                task_refs, "backup"))
        if failures:
            findings.append(_emit("BACKUP_RECENT_FAILURE", "warning",
                "Recent vzdump tasks failed",
                f"{failures} failed task(s) in collected bounded history", task_refs, "backup"))
        if not successes:
            findings.append(_emit("BACKUP_RECENT_SUCCESS_UNVERIFIED", "unknown",
                "Recent successful vzdump task not verified",
                "No explicit exitstatus=OK in bounded history; this does not prove no backup exists",
                task_refs, "backup"))
    for guest in guests:
        vmid = str(guest.get("vmid", ""))
        kind = str(guest.get("type", ""))
        target = f"{kind}/{vmid}"
        backend_positive = (kind, vmid) in backend_uncovered
        if backend_positive:
            findings.append(_emit("BACKUP_POLICY_UNCOVERED_PVE", "warning",
                "PVE reports guest not covered by an enabled backup job",
                f"{target}: native PVE not-backed-up list contains this guest; manual backup files can still exist",
                [backend_rec["id"]] if backend_rec else [], target))
        if isinstance(jobs, list):
            selection = [_selection(job, vmid) for job in active_jobs]
            if backend_positive and "yes" in selection:
                findings.append(_emit("BACKUP_POLICY_SOURCES_DISAGREE", "unknown",
                    "Backup policy sources disagree",
                    f"{target}: native PVE list reports uncovered but static schedule fields select guest",
                    [x["id"] for x in (jobs_rec, backend_rec) if x], target))
            if "yes" not in selection and not backend_positive:
                if "unknown" in selection:
                    findings.append(_emit("BACKUP_POLICY_AMBIGUOUS", "unknown",
                        "Backup job scope includes pool-based selection",
                        f"{target}: unable to determine eligibility from static job fields",
                        [jobs_rec["id"]], target))
                else:
                    findings.append(_emit("BACKUP_POLICY_GAP", "warning",
                        "No scheduled backup job selected for guest",
                        f"{target}: manual or externally managed backups may still exist",
                        [jobs_rec["id"]], target))
        volumes = artifacts.get((kind, vmid), [])
        candidates = _get(records.get("node-storage"))
        online_storages = [
            str(x["storage"]) for x in candidates
            if isinstance(x, dict) and isinstance(x.get("storage"), str) and
            (str(x.get("type", "")).lower() == "pbs" or
             "backup" in [p.strip() for p in str(x.get("content", "")).split(",")]) and
            str(x.get("active", "1")).lower() not in ("0", "false")
        ] if isinstance(candidates, list) else []
        permissions_proven = _backup_visible(records, guest, online_storages)
        if complete and not volumes and not permissions_proven:
            perm = records.get("pve-effective-permissions")
            findings.append(_emit("BACKUP_VISIBILITY_UNKNOWN", "unknown",
                "Backup absence cannot be proven with current permissions",
                f"{target}: filtered backup lists may be empty despite real recovery points",
                artifact_refs + ([perm["id"]] if perm else []), target))
        if complete and not volumes and permissions_proven:
            findings.append(_emit("BACKUP_ARTIFACT_MISSING", "warning",
                "Guest has no observed backup artifact",
                f"{target}: no backup artifact found in all enumerated online backup storages",
                artifact_refs, target))
        elif volumes:
            dated = [v for v in volumes if v.get("ctime") is not None and
                     0 < v["ctime"] <= current_sec]
            if not dated:
                findings.append(_emit("BACKUP_TIMESTAMP_UNKNOWN", "unknown",
                    "Guest backups lack usable timestamp",
                    f"{target}: found {len(volumes)} artifact(s), no reliable age",
                    list(dict.fromkeys(v["evidence_id"] for v in volumes)), target))
            else:
                latest = max(dated, key=lambda v: v["ctime"])
                age_hours = (current_sec - latest["ctime"]) / 3600
                if max_age_hours > 0 and age_hours > max_age_hours:
                    findings.append(_emit("BACKUP_ARTIFACT_STALE", "warning",
                        "Latest guest backup older than configured threshold",
                        f"{target}: latest observed backup is {age_hours:.1f} h old (limit {max_age_hours} h), storage={latest['storage']}",
                        [latest["evidence_id"]], target))
        if guest_runs.get(vmid) == "failed":
            findings.append(_emit("BACKUP_GUEST_LOG_FAILURE", "warning",
                "Guest backup failed in recent task log",
                f"{target}: failure marker in bounded vzdump task log", task_refs, target))
    return findings
