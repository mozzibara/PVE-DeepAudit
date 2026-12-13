"""Review-only R34 replay of an existing linked sealed audit; no probes or writes."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys

BASE_COMMIT = "7f0e8a469270cd7172f58c8bf8bd08154b305c77"
CANDIDATE_COMMIT = "18fc7d04de2c13efa5930b00c8e5380c797ac475"
HELPER_SHA = "509f7f005c5b141a318bd02cf1a2701c8b17bed15294bb05fc241fb446ad8b13"
ANALYZER_SHA = "c24cdfebe5fcf7727366603cbe10719ede2a967d4c0860130ac29937bc8de4eb"
FIELDS = {"installed": ("unit", "state"), "timers": ("unit", "state"),
          "runtime": ("unit", "load", "active", "sub"),
          "timer_runtime": ("unit", "load", "active", "sub")}
STAGE = "INPUT"


def require(ok):
    if not ok:
        raise ValueError("REPLAY_CONTRACT_MISMATCH")


def load_module(name, path, sha):
    import hashlib
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file())
    data = path.read_bytes()
    require(len(data) <= 2_000_000 and hashlib.sha256(data).hexdigest() == sha)
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    # Execute the exact already-hashed bytes, not a second mutable path read.
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


def read_only(event, args):
    if event == "open":
        flags = args[2]
        if type(flags) is int and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise PermissionError("REPLAY_READ_ONLY")
    if (event.startswith(("subprocess.", "socket.", "os.exec", "os.spawn", "os.posix_spawn")) or
            event in {"os.system", "os.fork", "os.forkpty", "os.remove", "os.rename", "os.mkdir",
                      "os.rmdir", "os.chmod", "os.chown", "os.link", "os.symlink", "os.truncate",
                      "os.utime", "os.setxattr", "os.removexattr", "os.kill", "os.killpg"}):
        raise PermissionError("REPLAY_READ_ONLY")


def systemd_compare(old, inputs, actual):
    from pve_deepaudit.guest_readonly_collector import project_systemd_services
    from pve_deepaudit.technical_reports import _admin_linux_detail, _entries
    source = old._qualify_local_systemd(project_systemd_services(inputs))
    valid = {}
    rejected = 0
    for field, keys in FIELDS.items():
        valid[field] = []
        for row in source[field]:
            try:
                valid[field].extend(_entries([row], keys))
            except ValueError:
                rejected += 1
    try:
        _admin_linux_detail({"systemd": source})
        original_accepted = True
    except ValueError:
        original_accepted = False
    expected_failed = sorted({row["unit"] for key in ("runtime", "timer_runtime")
                              for row in valid[key] if row["active"] == "failed"})
    good = (not original_accepted and rejected > 0 and type(actual) is dict and
            all(actual.get(k) == v for k, v in valid.items()) and
            actual.get("malformed") == source["malformed"] + rejected and
            actual.get("failed") == expected_failed and actual.get("status") == "partial")
    return {"baseline_accepted": original_accepted, "input_rows": sum(len(source[k]) for k in FIELDS),
            "rejected_rows": rejected, "expected_preserved": sum(map(len, valid.values())),
            "candidate_rows": sum(len(actual.get(k, [])) for k in FIELDS) if type(actual) is dict else 0,
            "candidate_status": actual.get("status") if type(actual) is dict else "missing", "pass": good}


def compare(old, new, helper, report, h, g, hm, gm, gr, rows, baseline, current):
    host, guest = current["host"], current["guest"]
    old_host = helper.doc(report / "host-report.json")
    inv = host["host_inventory_detail"]
    domain = host["host_domain_detail"]
    hd, gd = old._private_dir(h), old._private_dir(g)
    try:
        def saved(fd, manifest, op):
            state, raw = old._guest_saved(fd, op, manifest["segment_bytes"])
            require(state == "SUCCESS" and type(raw) is bytes)
            return raw.decode("utf-8", errors="strict")
        def services(fd, manifest, op):
            return {k: tuple((saved(fd, manifest, op(k + "-" + part)), "observed")
                             for part in ("files", "units")) for k in ("service", "timer")}
        result = {"systemd": {"host": systemd_compare(old, services(hd, hm, lambda x: "host-" + x),
                                                     inv["observations"].get("systemd"))}, "qga": {}}
        text = saved(hd, hm, "host-process-names")
        from pve_deepaudit.admin_readonly_projection import project_admin_linux_metadata
        before = project_admin_linux_metadata("linux-process-names", text)
        after = inv["namespace_metadata"]["host-process-names"]
        result["process_names"] = {"baseline_status": before["status"], "input_rows": len(text.splitlines()),
                                   "candidate_status": after["status"], "candidate_rows": after["items_observed"],
                                   "pass": before["status"] == "unknown" and after["status"] == "observed" and
                                   after["items_observed"] == len(text.splitlines())}
        text = saved(hd, hm, "bridge-vlan-runtime")
        data = json.loads(text, object_pairs_hook=old._unique_pairs,
                          parse_constant=old._invalid_constant, parse_float=old._finite_float)
        membership = new._local_bridge_membership(data)
        observation = domain["extended_observations"]["bridge_vlans"]
        before = old_host["host_domain_detail"]["source_states"]["bridge-vlan-runtime"]
        after = domain["source_states"]["bridge-vlan-runtime"]
        result["bridge_vlan"] = {"baseline_state": before, "candidate_state": after,
                                "candidate_interfaces": observation.get("interface_count") if observation else None,
                                "candidate_ranges": observation.get("vlan_ranges_observed") if observation else None,
                                "pass": before == "DEFERRED_SIZE_LIMIT" and after == "VALIDATED_INPUT" and
                                membership is not None and observation is not None and
                                observation["interface_count"] == len(membership) and
                                observation["vlan_ranges_observed"] == sum(map(len, membership.values())) and
                                observation["packet_reachability_verified"] is False}
        isolated = {**host, "host_domain_detail": {**domain, "source_states": {
            "kernel-warnings": domain["source_states"]["kernel-warnings"]}}}
        before = old._personal_audit_outcome(isolated, guest)
        after = new._personal_audit_outcome(isolated, guest)
        result["kernel_warnings"] = {"candidate_state": domain["source_states"]["kernel-warnings"],
                                     "baseline_isolated_partial": "HOST_DOMAIN_PARTIAL" in before["coverage_reasons"],
                                     "candidate_isolated_partial": "HOST_DOMAIN_PARTIAL" in after["coverage_reasons"],
                                     "pass": old_host["host_domain_detail"]["source_states"]["kernel-warnings"] ==
                                     domain["source_states"]["kernel-warnings"] == "TEXT_OBSERVED" and
                                     "HOST_DOMAIN_PARTIAL" in before["coverage_reasons"] and
                                     "HOST_DOMAIN_PARTIAL" not in after["coverage_reasons"]}
        plan = gm["guest_plan"]
        selected = {t["vmid"]: i for i, t in enumerate(old._guest_selected(plan))}
        by_id = {row["vmid"]: row for row in guest["guests"]}
        require(len(by_id) == len(rows) and set(by_id) == {row["vmid"] for row in rows})
        for i, row in enumerate(rows):
            vmid = row["vmid"]
            if vmid not in selected:
                continue
            slot = f"G{i + 1:02d}"
            prefix = f"g{selected[vmid]:03d}-"
            corrected = by_id[vmid]
            if row.get("normalization_failures", {}).get("systemd") == "PROJECTION_REJECTED":
                result["systemd"][slot] = systemd_compare(old, services(gd, gm, lambda x: prefix + x + "-read"),
                                                        corrected["observations"].get("systemd"))
            if (row.get("capture_states", {}).get("qga-get-osinfo") == "SUCCESS" and
                    row.get("operations", {}).get("qga-get-osinfo") == "PARSE_FAILED"):
                projection = corrected["observations"].get("qga_metadata", {}).get("qga-get-osinfo", {})
                state = corrected["operations"].get("qga-get-osinfo")
                result["qga"][slot] = {"candidate_state": state, "candidate_status": projection.get("status"),
                                       "identity_not_inferred": projection.get("reported_os_id") is None,
                                       "pass": (state, projection.get("status")) in {
                                           ("PARTIAL", "partial"), ("UNKNOWN", "unavailable")} and
                                       projection.get("reported_os_id") is None}
        # Exercise the real publication projection without publishing any private file.
        names = set()
        for filename, document in new._combined_documents(current):
            require(filename not in names and len(new._metadata_bytes(document)) <= new.META_CAP)
            names.add(filename)
            if filename == "guest-report.json":
                require(not any(ref["state"] == "DEFERRED_SIZE_LIMIT" for ref in document["guests"]))
        result["publication_documents"] = len(names)
        result["baseline_outcome"] = baseline["personal_outcome"]
        result["candidate_outcome"] = new._personal_audit_outcome(host, guest)
        result["bounded_stop_preserved"] = guest["stop_reason"] == gr["stop_reason"] == "UNCERTAIN_EXECUTION"
        result["fresh_inventory_matched"] = guest["fresh_inventory_matched"] is True
        result["full_inventory_verified"] = current["full_inventory_verified"]
        result["pass"] = (len(result["systemd"]) > 1 and bool(result["qga"]) and
                          all(x["pass"] for x in result["systemd"].values()) and
                          all(x["pass"] for x in result["qga"].values()) and
                          all(result[k]["pass"] for k in ("process_names", "bridge_vlan", "kernel_warnings")) and
                          result["bounded_stop_preserved"] and result["fresh_inventory_matched"] and
                          result["candidate_outcome"]["exit_code"] in (0, 1) and
                          result["full_inventory_verified"] is False)
        return result
    finally:
        os.close(hd)
        os.close(gd)


def main():
    global STAGE
    p = argparse.ArgumentParser()
    for name in ("receipt", "receipt_sha256", "audit_root", "release", "helper", "analyzer"):
        p.add_argument(name, type=str if name == "receipt_sha256" else Path)
    args = p.parse_args()
    sys.dont_write_bytecode = True
    sys.addaudithook(read_only)
    helper = load_module("_r34_review_binding", args.helper, HELPER_SHA)
    STAGE = "BASELINE_BINDING"
    raw = helper.read(args.receipt)
    require(helper.digest(raw) == args.receipt_sha256)
    r = json.loads(raw)
    a = r["audit"]
    require(r["phase"] == "COMPLETE" and a["audit_status"] == "PARTIAL" and all(a["verification"].values()))
    manifest = helper.read(args.release / "manifest.json")
    require(helper.digest(manifest) == a["manifest_sha256"])
    release = json.loads(manifest)
    require(release["commit"] == r["commit"] == a["commit"] == BASE_COMMIT)
    known = set()
    for f in release["files"]:
        path = args.release / f["path"]
        require(path.is_relative_to(args.release) and f["path"] not in known)
        data = helper.read(path, 3_000_000)
        require(len(data) == f["size"] and helper.digest(data) == f["sha256"])
        known.add(f["path"])
    src = args.release / "src"
    require(src.is_dir() and all(str(x.relative_to(args.release)) in known for x in src.rglob("*") if x.is_file()))
    source_sha = helper.digest(helper.read(src / "pve_deepaudit/local_audit.py"))
    sys.path.insert(0, str(src))
    from pve_deepaudit import local_audit as old
    require(Path(old.__file__) == src / "pve_deepaudit/local_audit.py")
    require(old._source_digest() == source_sha)
    report, h, g, hm, gm, hs, gs, gr = helper.bind(args.audit_root, args.receipt, r, source_sha)
    STAGE = "SEALED_REPLAY"
    new = load_module("pve_deepaudit._r34_candidate_analysis", args.analyzer, ANALYZER_SHA)
    require(new._source_digest() == ANALYZER_SHA)
    with old._raw_inputs(h, g) as check:
        fd = old._private_dir(report)
        try:
            snapshot = old._file_snapshot(fd)
            baseline = old.verify_local_combined_report(report, h, g, personal_status=True)
            require(baseline["integrity_verified"] is True and baseline["origin_cross_run_verified"] is True)
            rows = []
            for ref in gr["guests"]:
                require(ref["file"] in snapshot and ref["file"].startswith("guest-") and ref["file"].endswith(".json"))
                data = helper.read(report / ref["file"])
                require(len(data) == ref["bytes"] and helper.digest(data) == ref["sha256"])
                rows.append(json.loads(data))
            current = new.analyze_local_combined(h, g)
            require(current["integrity_verified"] is True and current["origin_cross_run_verified"] is True and
                    current["analysis_source_sha256"] == ANALYZER_SHA)
            STAGE = "EFFECT_COMPARISON"
            result = compare(old, new, helper, report, h, g, hm, gm, gr, rows, baseline, current)
            check()
            old._finish_snapshot(report, fd, snapshot)
        finally:
            os.close(fd)
    print(json.dumps({"status": "R34_REPLAY_PASS" if result["pass"] else "R34_REPLAY_REVIEW_REQUIRED",
                      "candidate_commit": CANDIDATE_COMMIT, "original_report_verified": True,
                      "raw_and_report_preserved": True, "origin_verified": True,
                      "new_audits": 0, "new_host_guest_probes": 0, "effects": result}, sort_keys=True))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"status": "BLOCKED_REPLAY", "stage": STAGE, "error_type": type(exc).__name__}))
        sys.exit(2)
