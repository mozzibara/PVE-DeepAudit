"""Official PVE HA, replication, Ceph GET-only readouts with bounded projection.

Sources: PVE/API2/HA/{Status,Resources}.pm (pve-ha-manager),
PVE/API2/Replication.pm and PVE/API2/Cluster/Ceph.pm (pve-manager).
No unfiltered resource IDs, Ceph FSIDs, node names, or error text is stored.
"""
from __future__ import annotations
import json
from typing import Any

SOURCES = ("ha-current", "ha-resources", "replication-status", "ceph-health")


def _count(v: Any) -> int | None:
    return v if type(v) is int and 0 <= v <= 1_000_000 else None


def project_resilience_source(name: str, raw: str) -> str | None:
    if name not in SOURCES:
        return None
    try:
        doc = json.loads(raw)
        if isinstance(doc, dict) and set(doc) == {"data"}:
            doc = doc["data"]
    except (ValueError, TypeError):
        return None
    if name == "ceph-health":
        if not isinstance(doc, dict):
            return None
        h = doc.get("health")
        status = h.get("status") if isinstance(h, dict) else None
        status = status if isinstance(status, str) and status in {
            "HEALTH_OK", "HEALTH_WARN", "HEALTH_ERR"} else "unknown"
        osd = doc.get("osdmap")
        if isinstance(osd, dict) and isinstance(osd.get("osdmap"), dict):
            osd = osd["osdmap"]
        if not isinstance(osd, dict):
            osd = {}
        total = _count(osd.get("num_osds"))
        up = _count(osd.get("num_up_osds"))
        in_count = _count(osd.get("num_in_osds"))
        complete = None not in (total, up, in_count)
        coherent = (up <= total and in_count <= total) if complete else None
        safe = {"source": name, "health": status,
                "osd_total": total, "osd_up": up, "osd_in": in_count,
                "osd_counts_coherent": coherent,
                "osd_down": total - up if coherent else None,
                "osd_out": total - in_count if coherent else None}
        return json.dumps(safe, separators=(",", ":"))
    if not isinstance(doc, list) or len(doc) > 2000 or any(
            not isinstance(x, dict) for x in doc):
        return None
    if name == "ha-current":
        counts = {x: 0 for x in ("quorum", "master", "lrm", "service", "fencing")}
        errors = 0
        quorum_values: list[bool] = []
        for row in doc:
            kind = row.get("type")
            if not isinstance(kind, str) or kind not in counts:
                continue
            counts[kind] += 1
            if kind == "quorum":
                val = row.get("quorate")
                if type(val) is bool or type(val) is int and val in (0, 1):
                    quorum_values.append(bool(val))
            if kind == "service" and any(
                    isinstance(row.get(k), str) and row[k].lower().strip() == "error"
                    for k in ("state", "crm_state")):
                errors += 1
        safe = {"source": name, "type_counts": counts, "service_errors": errors,
                "quorate": (quorum_values[0] if quorum_values and
                            all(v == quorum_values[0] for v in quorum_values)
                            else None)}
    elif name == "ha-resources":
        errors = sum(isinstance(row.get("errors"), dict) and bool(row["errors"])
                     for row in doc)
        safe = {"source": name, "resources_visible": len(doc),
                "configuration_errors": errors}
    else:
        errors = 0
        uncertain = 0
        for row in doc:
            error = row.get("error")
            if isinstance(error, str):
                errors += int(bool(error.strip()))
            elif error is not None and error is not False:
                # Unknown upstream schema cannot be interpreted as a clean run.
                uncertain += 1
        indeterminate = sum(row.get("last_sync") is None and
                            row.get("last-sync") is None for row in doc)
        safe = {"source": name, "jobs_visible": len(doc),
                "explicit_errors": errors, "unknown_error_fields": uncertain,
                "missing_sync_time": indeterminate}
    safe["scope"] = "caller-permission-scoped-not-cluster-exhaustive"
    return json.dumps(safe, separators=(",", ":"))


def resilience_metrics(records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    refs: list[str] = []
    results: dict[str, Any] = {}
    for key in SOURCES:
        rec = records.get(key)
        if isinstance(rec, dict) and isinstance(rec.get("id"), str):
            refs.append(rec["id"])
        if not isinstance(rec, dict) or rec.get("status") != "ok" or rec.get("truncated"):
            results[key] = {"state": "unknown"}
            continue
        try:
            value = json.loads(rec.get("_stdout", ""))
        except (ValueError, TypeError):
            value = None
        if not isinstance(value, dict) or value.get("source") != key:
            results[key] = {"state": "unknown"}
        else:
            results[key] = {**value, "state": "observed"}
    success = sum(v.get("state") == "observed" for v in results.values())
    return {"status": "partial" if success else "unavailable",
            "successful": success, "attempted": len(SOURCES),
            "probes": results, "evidence_ids": list(dict.fromkeys(refs)),
            "scope": "PVE GET-only; missing optional service/permissions is UNKNOWN"}


def resilience_checks(meta: dict[str, Any]) -> list[dict[str, Any]]:
    refs, probes = meta.get("evidence_ids", []), meta.get("probes", {})
    result: list[dict[str, Any]] = []
    def add(code: str, severity: str, detail: str):
        result.append({"rule_id": code, "severity": severity,
                       "title": code.replace("_", " ").title(), "detail": detail,
                       "target": "pve-resilience", "evidence_ids": refs,
                       "source": "native:deterministic"})
    for key in SOURCES:
        if probes.get(key, {}).get("state") != "observed":
            add("PVE_RESILIENCE_SOURCE_UNKNOWN", "unknown",
                f"{key}: not installed, permission denied or unsupported response")
    ha = probes.get("ha-current", {})
    if ha.get("state") == "observed":
        if ha.get("quorate") is False:
            add("PVE_HA_QUORUM_ABSENT", "critical", "HA status explicitly reports no quorum")
        if ha.get("service_errors", 0) > 0:
            add("PVE_HA_SERVICE_ERROR", "warning",
                f"{ha['service_errors']} caller-visible HA services report error")
    res = probes.get("ha-resources", {})
    if res.get("state") == "observed" and res.get("configuration_errors", 0) > 0:
        add("PVE_HA_CONFIG_ERROR", "warning", "HA resource configuration errors visible")
    repl = probes.get("replication-status", {})
    if repl.get("state") == "observed":
        if repl.get("explicit_errors", 0) > 0:
            add("PVE_REPLICATION_ERROR", "warning", "Visible replication jobs report errors")
        if repl.get("unknown_error_fields", 0) > 0:
            add("PVE_REPLICATION_SCHEMA_UNKNOWN", "unknown",
                "One or more replication job error fields use an unrecognized schema")
    ceph = probes.get("ceph-health", {})
    if ceph.get("state") == "observed":
        if ceph.get("health") in ("HEALTH_WARN", "HEALTH_ERR"):
            add("PVE_CEPH_HEALTH_WARN" if ceph["health"] == "HEALTH_WARN" else "PVE_CEPH_HEALTH_ERR",
                "warning" if ceph["health"] == "HEALTH_WARN" else "critical",
                f"Ceph explicitly reports {ceph['health']}; does not prove data loss")
        if ceph.get("osd_counts_coherent") is False:
            add("PVE_CEPH_OSD_COUNTER_CONTRADICTION", "unknown",
                "Reported OSD up/in counts exceed the total; OSD availability cannot be certified")
        elif ceph.get("osd_counts_coherent") is True:
            if ceph.get("osd_down", 0) > 0:
                add("PVE_CEPH_OSDS_DOWN", "warning",
                    f"{ceph['osd_down']} caller-visible OSD(s) reported down; PG health and data integrity are not inferred")
            if ceph.get("osd_out", 0) > 0:
                add("PVE_CEPH_OSDS_OUT", "warning",
                    f"{ceph['osd_out']} caller-visible OSD(s) reported out; no recovery action is taken")
    return result
