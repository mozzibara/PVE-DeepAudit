"""Metadata-only Docker inventory from fixed docker ps -a JSON lines.

Based on Trove's distinction between state and health. Without a separate
Docker inspect/restart policy, an exited container is NOT assumed unhealthy.
No Docker socket mounting, network connection, images, labels or environment.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .evidence import redact


STATES = frozenset({
    "running", "created", "exited", "dead", "paused", "restarting",
    "removing", "unknown",
})
DOCKER_KEY = re.compile(r"(?:host-docker|lxc-[0-9]+-docker)\Z")
EXIT = re.compile(r"(?i)\bExited\s+\(([0-9]{1,3})\)")


def docker_inventory(records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    sources = []
    services = []
    for name, rec in sorted(records.items()):
        if not DOCKER_KEY.fullmatch(name):
            continue
        source = {"name": name, "status": "unavailable",
                  "evidence_id": rec.get("id"), "observed": 0, "malformed": 0}
        sources.append(source)
        if rec.get("status") != "ok" or rec.get("truncated"):
            source["reason"] = ("truncated" if rec.get("truncated")
                else "binary-unavailable" if rec.get("status") == "unavailable"
                else "timeout" if rec.get("status") == "timeout"
                else "permission-or-runtime-error")
            continue
        rows = rec.get("_stdout", "").splitlines()
        if len(rows) > 1000:
            source["status"] = "partial"
            source["malformed"] = len(rows) - 1000
            rows = rows[:1000]
        else:
            source["status"] = "observed"
        for line in rows:
            try:
                obj = json.loads(line)
            except (ValueError, TypeError):
                source["malformed"] += 1
                continue
            if not isinstance(obj, dict):
                source["malformed"] += 1
                continue
            container_id = str(obj.get("ID") or obj.get("Id") or "").strip()
            raw_name = obj.get("Names") or obj.get("Name") or ""
            if isinstance(raw_name, list):
                raw_name = raw_name[0] if raw_name else ""
            container_name = redact(str(raw_name).strip("/"))[:100]
            if not container_name:
                source["malformed"] += 1
                continue
            state = str(obj.get("State") or "unknown").strip().lower()
            if state not in STATES:
                state = "unknown"
            state_text = str(obj.get("Status") or "")[:140]
            status = state_text.lower()
            if "unhealthy" in status:
                health = "unhealthy"
            elif re.search(r"\(\s*healthy\s*\)", status):
                health = "healthy"
            else:
                health = "unknown"
            exit_code = None
            m = EXIT.search(state_text)
            if m:
                exit_code = int(m.group(1))
            services.append({
                "source": name, "name": container_name,
                "container_id_hash": (hashlib.sha256(container_id.encode()).hexdigest()[:16]
                                      if container_id else None),
                "image": redact(str(obj.get("Image") or ""))[:140],
                "state": state, "health": health,
                "exit_code": exit_code, "evidence_id": rec.get("id"),
                "health_basis": "docker-ps-status-only",
                "compose_project_hash": (str(obj["ComposeProjectHash"])
                    if isinstance(obj.get("ComposeProjectHash"), str) and
                    re.fullmatch(r"[0-9a-f]{16}", obj["ComposeProjectHash"]) else None),
                "compose_service_hash": (str(obj["ComposeServiceHash"])
                    if isinstance(obj.get("ComposeServiceHash"), str) and
                    re.fullmatch(r"[0-9a-f]{16}", obj["ComposeServiceHash"]) else None),
            })
            source["observed"] += 1
        if source["malformed"]:
            source["status"] = "partial"
    return {
        "status": ("observed" if sources and all(s["status"] == "observed" for s in sources)
                   else "partial" if any(
                       s["status"] == "observed" or
                       (s["status"] == "partial" and s["observed"] > 0)
                       for s in sources)
                   else "unavailable" if sources else "not-collected"),
        "sources": sources, "containers": services,
        "scope": "Docker ps -a on host and explicitly opted-in LXC only; no VM internal Docker discovery",
    }


def docker_inventory_checks(inv: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    for container in inv.get("containers", []):
        if (container.get("state") != "exited" or
                container.get("exit_code") in (None, 0)):
            continue
        # A nonzero exit may be intentional. Restart policy and healthcheck
        # state require Docker inspect, which is not collected by this tool.
        findings.append({
            "rule_id": "DOCKER_EXIT_NONZERO", "severity": "info",
            "title": "Docker container last exited with a nonzero code",
            "detail": f"{container['source']}/{container['name']}: exit={container['exit_code']}; restart policy unverified",
            "target": f"{container['source']}/{container['name']}",
            "evidence_ids": [container["evidence_id"]] if container.get("evidence_id") else [],
            "source": "native:deterministic",
        })
    return findings


def docker_changes(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """State transitions only if the same source was successfully inspected twice."""
    def indexed(obj: dict[str, Any]):
        sources = {s["name"] for s in obj.get("sources", [])
                   if isinstance(s, dict) and s.get("status") == "observed"}
        result = {}
        for item in obj.get("containers", []):
            if (isinstance(item, dict) and item.get("source") in sources
                    and isinstance(item.get("name"), str)):
                result[(item["source"], item["name"])] = item
        return sources, result

    old_sources, old = indexed(previous)
    new_sources, new = indexed(current)
    comparable = old_sources & new_sources
    state_changes, no_longer_observed = [], []
    for key in sorted(set(old) & set(new)):
        if key[0] not in comparable:
            continue
        before, after = old[key], new[key]
        # Name reuse after a container replacement must not be described
        # as a state transition of the same container.
        ident_before, ident_after = before.get("container_id_hash"), after.get("container_id_hash")
        if ident_before and ident_after and ident_before != ident_after:
            no_longer_observed.append({
                "source": key[0], "name": key[1],
                "classification": "container-identity-changed-not-a-state-transition",
            })
            continue
        if before.get("state") != after.get("state") and not (ident_before and ident_after):
            no_longer_observed.append({
                "source": key[0], "name": key[1],
                "classification": "container-identity-missing-not-a-state-transition",
            })
            continue
        if before.get("state") != after.get("state"):
            state_changes.append({
                "source": key[0], "name": key[1], "before": before.get("state"),
                "after": after.get("state"),
                "current_evidence_id": after.get("evidence_id"),
                "classification": "state-transition-not-failure-proof",
            })
    for key in sorted(set(old) - set(new)):
        if key[0] in comparable:
            no_longer_observed.append({
                "source": key[0], "name": key[1],
                "classification": "not-observed-not-proven-failed",
            })
    return {
        "state_changes": state_changes,
        "no_longer_observed": no_longer_observed,
        "note": "An exited or missing container is not inherently unhealthy; expected restart policy and successful source coverage must be independently verified",
    }
