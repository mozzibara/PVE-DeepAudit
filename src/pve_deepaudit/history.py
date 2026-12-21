"""Conservative longitudinal report comparison.

A disappeared finding is 'not-observed', never automatically 'resolved'.
No Proxmox commands or network traffic are used by this module.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import json
from typing import Any
from .docker_inventory import docker_changes
from .mdraid_history import compare_mdraid_progress


ORDER = {"unknown": 0, "info": 1, "warning": 2, "critical": 3}


def _read(path: Path) -> dict[str, Any]:
    requested = path.expanduser()
    if requested.is_symlink():
        raise ValueError("Refusing symlinked comparison input")
    source = requested.resolve(strict=True)
    if source.stat().st_size > 10_000_000:
        raise ValueError("Comparison report is invalid or too large")
    raw = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema_version") != "1":
        raise ValueError("Input must be schema_version=1 report.json")
    if (not isinstance(raw.get("findings", []), list) or
            not isinstance(raw.get("coverage", {}), dict) or
            not isinstance(raw.get("metrics", {}), dict) or
            not isinstance(raw.get("metrics", {}).get("disks", []), list) or
            not isinstance(raw.get("metrics", {}).get("storages", []), list)):
        raise ValueError("Malformed report fields; cannot compare safely")
    if not isinstance(raw.get("metrics", {}).get("docker", {}), dict):
        raise ValueError("Malformed Docker inventory; cannot compare safely")
    if any(not isinstance(x, dict) for x in raw.get("coverage", {}).values()):
        raise ValueError("Malformed coverage entries")
    return raw


def _key(finding: dict[str, Any]) -> tuple[str, str, str]:
    return (str(finding.get("rule_id") or finding.get("title", "")),
            str(finding.get("target", "host")),
            str(finding.get("source", "native:deterministic")))


def _compare_instances(before: list[dict[str, Any]], after: list[dict[str, Any]]):
    # Matching must retain repeated occurrences of the same rule and target.
    groups_old, groups_new = {}, {}
    for f in before:
        if isinstance(f, dict):
            groups_old.setdefault(_key(f), []).append(f)
    for f in after:
        if isinstance(f, dict):
            groups_new.setdefault(_key(f), []).append(f)
    added, vanished, escalated = [], [], []
    for group in sorted(groups_old.keys() | groups_new.keys()):
        old, new = list(groups_old.get(group, [])), list(groups_new.get(group, []))
        pairs = []
        for item in new[:]:
            identity = item.get("instance_key")
            if identity is None:
                continue
            match = next((x for x in old if x.get("instance_key") == identity), None)
            if match is not None:
                pairs.append((match, item)); old.remove(match); new.remove(item)
        for item in new[:]:
            match = next((x for x in old if x.get("instance_key") is None and
                          item.get("instance_key") is None and
                          x.get("detail") == item.get("detail") and
                          x.get("title") == item.get("title")), None)
            if match is not None:
                pairs.append((match, item)); old.remove(match); new.remove(item)
        old.sort(key=lambda x: (str(x.get("title")), str(x.get("detail"))))
        new.sort(key=lambda x: (str(x.get("title")), str(x.get("detail"))))
        while old and new and old[0].get("instance_key") is None and new[0].get("instance_key") is None:
            pairs.append((old.pop(0), new.pop(0)))
        added.extend(new)
        vanished.extend(old)
        for left, right in pairs:
            if ORDER.get(str(right.get("severity")), 0) > ORDER.get(str(left.get("severity")), 0):
                escalated.append({"from": left, "to": right})
    return added, vanished, escalated


def typed_expected_state(expected, observed):
    """Compare only concrete typed observations; absent is not a negative value.

    Compound expectations are a conjunction of explicitly named members, not
    a complete-inventory assertion. No equality of labels proves identity.
    """
    if expected is None or observed is None or observed == "unknown" or expected == "unknown":
        return "UNKNOWN"
    if type(expected) is dict:
        if not expected or type(observed) is not dict:
            return "UNKNOWN"
        states = [typed_expected_state(v, observed.get(k)) for k, v in expected.items()]
        return "UNKNOWN" if "UNKNOWN" in states else "DIFFERENT" if "DIFFERENT" in states else "MATCH"
    # Existing W2 numeric ratio/count schemas admit int and float; bool never
    # compares as a number, and byte-valued fields remain strictly integers.
    if type(expected) in (int, float) and type(observed) in (int, float):
        return "MATCH" if expected == observed else "DIFFERENT"
    if type(expected) is not type(observed):
        return "UNKNOWN"
    if type(expected) is list:
        if len(expected) != len(observed):
            return "DIFFERENT"
        states = [typed_expected_state(a, b) for a, b in zip(expected, observed)]
        return "UNKNOWN" if "UNKNOWN" in states else "DIFFERENT" if "DIFFERENT" in states else "MATCH"
    return "MATCH" if expected == observed else "DIFFERENT"


def diff_reports(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    new, disappeared, escalated = _compare_instances(
        previous.get("findings", []), current.get("findings", []))
    prev_cov, curr_cov = previous.get("coverage", {}), current.get("coverage", {})
    regressions = []
    # Coverage can degrade from a bounded partial observation to a complete
    # inability to observe. Do not flag only complete->partial while treating
    # partial->unavailable as a clean or resolved diagnostic.
    rank = {"complete": 3, "partial": 2,
            "unavailable": 1, "unknown": 1, "not-collected": 0}
    for area in sorted(set(prev_cov) | set(curr_cov)):
        old, now = prev_cov.get(area, {}), curr_cov.get(area, {})
        was = str(old.get("status", "not-collected"))
        is_now = str(now.get("status", "not-collected"))
        if not old:
            continue
        if not now:
            if was != "not-collected":
                regressions.append({"area": area, "from": was, "to": "not-collected"})
        elif was in rank and is_now in rank and rank[is_now] < rank[was]:
            regressions.append({"area": area, "from": was, "to": is_now})
        elif was == "complete" and is_now != "complete":
            regressions.append({"area": area, "from": was, "to": is_now})
    levels = Counter(str(f.get("severity", "unknown")) for f in current.get("findings", [])
                     if isinstance(f, dict))
    # Only compare devices with a stable serial-derived identity; /dev/sdX can reorder.
    def indexed(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
        disks = report.get("metrics", {}).get("disks", [])
        return {d["identity"]: d for d in disks if isinstance(d, dict) and
                str(d.get("identity", "")).startswith(("serial-sha256:", "wwn-sha256:"))}
    old_disks, new_disks = indexed(previous), indexed(current)
    changes = []
    normalized_changes = []
    identity_conflicts = []
    ata_trend_uncertainties = []
    for key in sorted(set(old_disks) & set(new_disks)):
        old, now = old_disks[key], new_disks[key]
        secondary_before = old.get("identity_secondary")
        secondary_after = now.get("identity_secondary")
        if secondary_before and secondary_after and secondary_before != secondary_after:
            identity_conflicts.append({
                "identity": key,
                "reason": "Same WWN/serial primary identity, but hashed model+serial changed; do not compare device counters",
                "previous_device": old.get("device"),
                "current_device": now.get("device"),
            })
            continue
        # Historical normalized ATA values are observational only. Compare
        # only stable identities with equal, nonempty firmware; a firmware
        # change may redefine attribute scaling without hardware degradation.
        if (isinstance(old.get("firmware"), str) and old.get("firmware")
                and old.get("firmware") == now.get("firmware")):
            before_details = old.get("ata_attribute_details", {})
            after_details = now.get("ata_attribute_details", {})
            if isinstance(before_details, dict) and isinstance(after_details, dict):
                for aid in sorted(set(before_details) & set(after_details)):
                    before_row, after_row = before_details[aid], after_details[aid]
                    if not isinstance(before_row, dict) or not isinstance(after_row, dict):
                        continue
                    before_num = before_row.get("normalized_value")
                    after_num = after_row.get("normalized_value")
                    if type(before_num) is int and type(after_num) is int and before_num != after_num:
                        normalized_changes.append({
                            "device_identity": key, "attribute": aid,
                            "before": before_num, "after": after_num,
                            "delta": after_num - before_num,
                            "trend": "observed-only-vendor-meaning-unverified",
                            "evidence_id": now.get("evidence_id"),
                        })
        comparable_ata_firmware = (isinstance(old.get("firmware"), str)
                                   and bool(old.get("firmware"))
                                   and old.get("firmware") == now.get("firmware")
                                   and isinstance(old.get("model"), str)
                                   and bool(old.get("model"))
                                   and old.get("model") == now.get("model")
                                   and isinstance(secondary_before, str)
                                   and bool(secondary_before)
                                   and secondary_before == secondary_after)
        if not comparable_ata_firmware and (
                old.get("ata_attributes") or now.get("ata_attributes")):
            ata_trend_uncertainties.append({
                "device_identity": key,
                "reason": "model-or-firmware-unmatched; ATA raw units cannot be compared",
            })
        for group in ("ata_attributes", "nvme", "scsi"):
            if group == "ata_attributes" and not comparable_ata_firmware:
                continue
            before = old.get(group, {})
            after = now.get(group, {})
            if not isinstance(before, dict) or not isinstance(after, dict):
                continue
            monitored = (("5", "187", "197", "198", "199") if group == "ata_attributes" else
                         ("media_errors", "unsafe_shutdowns", "percentage_used", "num_err_log_entries")
                         if group == "nvme" else
                         ("grown_defect_list", "read_uncorrected", "write_uncorrected", "verify_uncorrected"))
            for field in monitored:
                prev_value, curr_value = before.get(field), after.get(field)
                if type(prev_value) is int and type(curr_value) is int and curr_value > prev_value:
                    changes.append({
                        "device_identity": key, "current_device": now.get("device"),
                        "metric": f"{group}.{field}", "previous": prev_value,
                        "current": curr_value, "increase": curr_value - prev_value,
                        "evidence_id": now.get("evidence_id"),
                    })
    old_storage = {(s.get("node"), s.get("storage")): s
                   for s in previous.get("metrics", {}).get("storages", [])
                   if isinstance(s, dict) and s.get("status") == "observed"}
    new_storage = {(s.get("node"), s.get("storage")): s
                   for s in current.get("metrics", {}).get("storages", [])
                   if isinstance(s, dict) and s.get("status") == "observed"}
    storage_changes = []
    for key in sorted(old_storage.keys() & new_storage.keys()):
        before, after = old_storage[key], new_storage[key]
        old_used, new_used = before.get("used_bytes"), after.get("used_bytes")
        if type(old_used) is not int or type(new_used) is not int:
            continue
        storage_changes.append({
            "node": key[0], "storage": key[1],
            "before_used_bytes": old_used, "current_used_bytes": new_used,
            "delta_used_bytes": new_used - old_used,
            "current_evidence_id": after.get("evidence_id"),
            "warning": "A two-point difference is not a reliable capacity forecast",
        })
    docker_delta = docker_changes(previous.get("metrics", {}).get("docker", {}),
                                  current.get("metrics", {}).get("docker", {}))
    counter_rates = {"status": "unknown", "net_bytes_per_second": {},
                     "disk_bytes_per_second": {},
                     "note": "Interface names may be reused; disk counters require stable hardware IDs"}
    try:
        before_time = datetime.fromisoformat(str(previous["created_at"]).replace("Z", "+00:00"))
        after_time = datetime.fromisoformat(str(current["created_at"]).replace("Z", "+00:00"))
        duration = (after_time.astimezone(timezone.utc) -
                    before_time.astimezone(timezone.utc)).total_seconds()
        if before_time.tzinfo is None or after_time.tzinfo is None or not 10 <= duration <= 7 * 86400:
            raise ValueError("Counter sample interval unknown or implausible")
        old_counts = previous.get("metrics", {}).get("system_counters", {})
        new_counts = current.get("metrics", {}).get("system_counters", {})
        if (not isinstance(old_counts, dict) or not isinstance(new_counts, dict)
                or old_counts.get("status") != "observed"
                or new_counts.get("status") != "observed"):
            raise ValueError("Both counter snapshots must be observed")
        counter_rates["status"] = "partial"
        for group, keys, dest in (
            ("interfaces", ("rx_bytes", "tx_bytes"), "net_bytes_per_second"),
            ("disks", ("read_sectors_512", "write_sectors_512"), "disk_bytes_per_second"),
        ):
            olds, news = old_counts.get(group, {}), new_counts.get(group, {})
            if not isinstance(olds, dict) or not isinstance(news, dict):
                continue
            for name in sorted(set(olds) & set(news)):
                left, right = olds[name], news[name]
                if not isinstance(left, dict) or not isinstance(right, dict):
                    continue
                if not all(type(left.get(k)) is int and type(right.get(k)) is int
                           and 0 <= left[k] <= right[k] for k in keys):
                    continue
                multiplier = 512 if group == "disks" else 1
                counter_rates[dest][name] = {
                    k.removesuffix("_sectors_512") + "_bytes_per_sec"
                    if group == "disks" else k + "_per_sec":
                    round((right[k] - left[k]) * multiplier / duration, 3)
                    for k in keys}
        if counter_rates["net_bytes_per_second"] or counter_rates["disk_bytes_per_second"]:
            counter_rates["status"] = "observed"
    except (ValueError, TypeError, KeyError, OverflowError, AttributeError):
        pass
    private_id_diffs_unavailable = any(
        isinstance(d, dict) and (
            d.get("cross_run_identity_comparable") is False or
            str(d.get("identity") or "").startswith(("serial-hmac:", "wwn-hmac:")))
        for report in (previous, current)
        for d in report.get("metrics", {}).get("disks", [])
        if isinstance(report.get("metrics", {}).get("disks", []), list)
    )
    return {
        "disk_identity_comparison_unavailable_per_run_hmac": private_id_diffs_unavailable,
        "disk_identity_comparison_scope": (
            "per-run-HMAC-cannot-correlate-cross-scan-identity"
            if private_id_diffs_unavailable else
            "legacy-stable-identity-only-when-secondary-and-firmware-match"),
        "mdraid_progress": compare_mdraid_progress(previous, current),
        "docker_changes": docker_delta,
        "counter_rates": counter_rates,
        "disk_identity_conflicts": identity_conflicts,
        "storage_usage_deltas": storage_changes,
        "disk_metric_increases": changes,
        "disk_ata_normalized_changes": normalized_changes,
        "disk_ata_trend_uncertainties": ata_trend_uncertainties,
        "previous_created_at": previous.get("created_at"),
        "current_created_at": current.get("created_at"),
        "new_findings": new,
        "no_longer_observed": disappeared,
        "escalated": escalated,
        "coverage_regressions": regressions,
        "current_severity_counts": dict(levels),
        "warning": ("A finding no longer observed may be hidden by incomplete "
                    "collection. It is not evidence that an issue was remediated."),
    }


def compare_files(old_path: Path, new_path: Path) -> dict[str, Any]:
    return diff_reports(_read(old_path), _read(new_path))
