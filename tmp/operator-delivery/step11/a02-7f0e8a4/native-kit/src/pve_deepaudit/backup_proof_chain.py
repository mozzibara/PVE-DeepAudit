"""F03: evidence ladder from schedule -> task -> backup artifact -> verification -> restore.

A successful backup task, job last-run flag, backup list, or operator-supplied
restore assertion proves only its own step. Never promote one into another.
"""
from __future__ import annotations

from typing import Any
from .backup import _latest_artifacts, _task_results, _get, _enabled, _schedule


def build_backup_proof_chain(records: dict[str, dict[str, Any]],
                             guests: list[dict[str, Any]],
                             pbs: dict[str, Any],
                             recovery: list[dict[str, Any]],
                             expectations: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    artifacts, all_visible, refs, stores = _latest_artifacts(records)
    tasks, task_refs, failures, successes, warnings, _, q = _task_results(records, with_quality=True)
    jobs = _get(records.get("backup-jobs"))
    # A count is complete for the visible job list only when every
    # activation flag is interpretable. Unknown must not be ignored as zero.
    scheduled = (
        sum(_enabled(j) is True and _schedule(j) is True
            for j in jobs)
        if isinstance(jobs, list) and all(
            isinstance(j, dict) and _enabled(j) is not None
            and _schedule(j) is not None for j in jobs)
        else None
    )
    verify = pbs.get("jobs", {}).get("verify") if isinstance(pbs, dict) else None
    verified_job_count = (verify.get("last_run_state_counts", {}).get("ok")
                          if isinstance(verify, dict) else None)
    points = sum(len(rows) for rows in artifacts.values())
    any_artifact_source_ok = any(
        key.startswith("backup-content-") and isinstance(rec, dict)
        and rec.get("status") == "ok" and not rec.get("truncated")
        for key, rec in records.items()
    )
    source_scope = (
        "unavailable" if tasks is None and jobs is None and not any_artifact_source_ok
        else "partial" if not all_visible or tasks is None or
             q.get("incomplete") or q.get("bounded")
        else "observed-scoped"
    )
    mapped = []
    observed_verifications = {"ok": 0, "failed": 0, "unknown": 0, "absent": 0}
    for rows in artifacts.values():
        for item in rows:
            state = item.get("verification_state")
            if state in ("ok", "failed", "unknown"):
                observed_verifications[state] += 1
            else:
                observed_verifications["absent"] += 1
    for guest in guests[:1024]:
        if not isinstance(guest, dict):
            continue
        guest_key = (guest.get("type"), str(guest.get("vmid")))
        if guest_key[0] not in ("qemu", "lxc"):
            continue
        present = artifacts.get(guest_key)
        states = [x.get("verification_state") for x in present or []]
        observation = ("reported-failure-on-visible-artifact" if "failed" in states
                       else "reported-ok-on-all-visible-artifacts"
                       if states and all(x == "ok" for x in states)
                       else "partial-or-unknown")
        mapped.append({"guest": f"{guest_key[0]}/{guest_key[1]}",
                       "artifact_observation": "listed" if present else
                       "unknown" if not all_visible else "not-listed-in-visible-scope",
                       "pve_pbs_last_verification_observation": observation,
                       "snapshot_verification": "unknown",
                       "restore_proven": False})
    chain = {
        "status": source_scope, "scope": "single-node-visible-PVE/PBS-and-optional-external-evidence",
        "enabled_scheduled_jobs_visible": scheduled,
        "task_results": {"successful": successes, "failed": failures, "warnings": warnings,
                         "source_complete": False,
                         "observed_page_sample_readable": bool(
                             tasks is not None and not q.get("incomplete")
                             and not q.get("bounded")),
                         "reason": "PVE ACL visibility and concurrent offset drift remain unproven"},
        "artifacts_listed": points, "storage_inventories_attempted": stores,
        "artifact_inventory_complete": all_visible,
        "pbs_verify_jobs_last_run_ok": verified_job_count,
        "pve_pbs_visible_artifact_verification_state_counts": observed_verifications,
        "pve_reported_verification_not_independent_restore": True,
        "pbs_snapshot_manifest_verification": "unknown",
        "pbs_chunk_integrity_verified": False,
        "external_recovery_reports": len(recovery),
        "external_recovery_trust": "unverified-operator-supplied",
        "independently_verified_restore": False,
        "guests": mapped,
        "evidence_ids": list(dict.fromkeys(refs + task_refs + (pbs.get("evidence_ids", [])
            if isinstance(pbs, dict) else [])))[:128],
        "note": "A PBS verify job last-run OK is NOT snapshot-by-snapshot verification and an external restore claim is NOT a locally witnessed restore",
    }
    findings: list[dict[str, Any]] = []
    # PVE PBSPlugin list_volumes exposes *last recorded* per-artifact
    # verification.state. Failed is an observed warning, not failed restore.
    # Counts are limited to caller-visible volumes (ACL and namespaces).
    if observed_verifications["failed"]:
        findings.append({
            "rule_id": "PBS_VISIBLE_ARTIFACT_LAST_VERIFY_FAILED",
            "severity": "warning",
            "title": "PBS-backed stored backups report failed verification",
            "detail": (
                f"{observed_verifications['failed']} caller-visible backup"
                " artifacts report a failed last verification state;"
                " verify status age, namespace/ACL, and test recoverability"
                " independently; no destructive action is performed"
            ),
            "target": "backup/pbs-visible-artifacts",
            "evidence_ids": refs[:128],
            "source": "native:p1-backup-verification",
        })
    if points or successes or verified_job_count:
        findings.append({
            "rule_id": "BACKUP_PROOF_CHAIN_RESTORE_UNVERIFIED", "severity": "unknown",
            "title": "Backup evidence cannot establish independent recoverability",
            "detail": "Tasks, storage artifacts and PBS verification jobs are distinct evidence levels; snapshot manifest/chunk verification and a witnessed restore remain unproven",
            "target": "backup/recoverability", "evidence_ids": chain["evidence_ids"],
            "source": "native:p0-proof-chain",
        })
    return chain, findings
