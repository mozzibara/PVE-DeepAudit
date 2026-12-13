"""R34 sealed-evidence review. No collection, subprocess, network, or writes."""
import argparse
from collections import Counter
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys


def require(ok):
    if not ok:
        raise ValueError("REVIEW_CONTRACT_MISMATCH")


def read(path, limit=4*1024*1024):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size <= limit)
    with path.open("rb") as stream:
        data = stream.read(limit+1)
    require(len(data) == st.st_size <= limit)
    return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def doc(path):
    return json.loads(read(path))


def states(manifest, summary):
    ops = manifest["operations"]
    rows = summary["outcomes"]
    require(len(set(ops)) == len(ops) and [x[0] for x in rows] == ops[:len(rows)])
    return dict(Counter([x[1] for x in rows] + ["NOT_ATTEMPTED"]*(len(ops)-len(rows))))


def run_name(name):
    require(type(name) is str and re.fullmatch(r"run-[0-9a-f]{32}", name))
    return name


def bind(root, receipt, r, source_sha):
    start, end = (receipt.parent / ("audit."+suffix+".json") for suffix in ("started", "done"))
    for marker in (start, end):
        require(doc(marker) == {"phase":"audit", "commit":r["commit"]})
    lo, hi = start.stat().st_mtime_ns, end.stat().st_mtime_ns
    require(lo <= hi)
    count = r["audit"]["counts"]
    matches = []
    for p in root.glob("personal-*/report/report-*/combined-report.json"):
        if not lo <= p.stat().st_mtime_ns <= hi:
            continue
        try:
            c = doc(p)
            raw = p.parents[2]/"raw"
            h, g = raw/run_name(c["host_run"]), raw/run_name(c["guest_run"])
            hm, gm, hs, gs = [doc(d/f) for d,f in ((h,"manifest.json"),(g,"manifest.json"),(h,"summary.json"),(g,"summary.json"))]
            require(lo <= hm["started_unix_ns"] <= gm["started_unix_ns"] <= hi)
            require(c["analysis_source_sha256"] == hm["source_observed_sha256"] == gm["source_observed_sha256"] == source_sha)
            require(gm["guest_plan"]["origin_run"] == h.name)
            require(states(hm,hs) == count["host_operations"] and states(gm,gs) == count["guest_operations"])
            gr = doc(p.parent/"guest-report.json")
            require(gr["fresh_inventory_matched"] is True and len(gr["guests"]) == count["guest_inventory_count"])
            require(gr["stop_reason"] == gs["stop_reason"])
            matches.append((p.parent,h,g,hm,gm,hs,gs,gr))
        except (ValueError, KeyError, TypeError, OSError):
            continue
    require(len(matches) == 1)
    return matches[0]


def systemd_shape(a, parser, validator, entries, inputs):
    d = a._qualify_local_systemd(parser(inputs))
    rejected = Counter()
    total = 0
    for key, fields in (("installed",("unit","state")),("timers",("unit","state")),
                        ("runtime",("unit","load","active","sub")),("timer_runtime",("unit","load","active","sub"))):
        for row in d[key]:
            total += 1
            for field in fields:
                try:
                    entries([row], (field,))
                except ValueError:
                    rejected[key+":"+field] += 1
    try:
        validator({"systemd":d})
        accepted = True
    except ValueError:
        accepted = False
    return {"baseline_section_accepted":accepted,"rows":total,"parser_malformed":d["malformed"],"rejected_fields":dict(rejected)}


def qga_shape(a, raw):
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=a._unique_pairs, parse_constant=a._invalid_constant, parse_float=a._finite_float)
    except (ValueError, UnicodeError, RecursionError):
        return {"shape":"STRICT_JSON_REJECTED"}
    wrapper = "NONE"
    if type(value) is dict and set(value) in ({"data"},{"result"}):
        wrapper = next(iter(value))
        value = value[wrapper]
    id_present = type(value) is dict and "id" in value
    identity = value.get("id") if id_present else None
    return {"shape":type(value).__name__,"wrapper":wrapper,"id_present":id_present,
            "id_string":type(identity) is str,"id_format_valid":type(identity) is str and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",identity)),
            "projection_accepted":a._qga_direct_projection("qga-get-osinfo",text)["status"] == "observed"}


def literal_ip(value, interface=False):
    try:
        return ipaddress.ip_interface(value).ip if interface else ipaddress.ip_address(value)
    except (ValueError,TypeError):
        return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("receipt",type=Path)
    p.add_argument("receipt_sha256")
    p.add_argument("audit_root",type=Path)
    p.add_argument("release",type=Path)
    args = p.parse_args()
    rb = read(args.receipt)
    require(digest(rb) == args.receipt_sha256)
    r = json.loads(rb)
    audit = r["audit"]
    require(r["phase"] == "COMPLETE" and audit["audit_status"] == "PARTIAL" and all(audit["verification"].values()))
    manifest_bytes = read(args.release/"manifest.json")
    require(digest(manifest_bytes) == audit["manifest_sha256"])
    release = json.loads(manifest_bytes)
    require(release["commit"] == r["commit"] == audit["commit"])
    known = set()
    for f in release["files"]:
        path = args.release/f["path"]
        require(path.is_relative_to(args.release) and f["path"] not in known)
        data = read(path,3_000_000)
        require(len(data) == f["size"] and digest(data) == f["sha256"])
        known.add(f["path"])
    src = args.release/"src"
    require(src.is_dir() and all(str(x.relative_to(args.release)) in known for x in src.rglob("*") if x.is_file()))
    source_sha = digest(read(src/"pve_deepaudit/local_audit.py"))
    sys.path.insert(0,str(src))
    from pve_deepaudit import local_audit as a, admin_readonly_projection as ap
    from pve_deepaudit.guest_readonly_collector import project_systemd_services
    from pve_deepaudit.technical_reports import _admin_linux_detail, _entries
    report,h,g,hm,gm,hs,gs,gr = bind(args.audit_root,args.receipt,r,source_sha)
    plan = gm["guest_plan"]
    rows = []
    for ref in gr["guests"]:
        require(re.fullmatch(r"guest-[0-9]+\.json",ref["file"]))
        raw = read(report/ref["file"])
        require(len(raw) == ref["bytes"] and digest(raw) == ref["sha256"])
        rows.append(json.loads(raw))
    targets = a._guest_selected(plan)
    slots = {row["vmid"]:f"G{i+1:02d}" for i,row in enumerate(rows)}
    selected = {t["vmid"]:i for i,t in enumerate(targets)}
    limits = [op for op,state in gs["outcomes"] if state == "RESOURCE_LIMIT"]
    require(len(limits) == 1 and gs["outcomes"][-1][0] == limits[0] and gs["stop_reason"] == "UNCERTAIN_EXECUTION")
    op = limits[0]
    hd,gd = a._private_dir(h),a._private_dir(g)
    try:
        meta = a._meta(gd,op+".result.json")
        require(meta["state"] == "RESOURCE_LIMIT" and meta["execution_uncertain"] is True)
        start = a._meta(gd,op+".start.json")
        m = re.fullmatch(r"g([0-9]{3})-(.*)",op)
        loc = {"slot":None,"probe":None,"phase":"OTHER"}
        if m:
            t = targets[int(m[1])]
            loc["slot"] = slots[t["vmid"]]
            for phase in ("pre-config","pre-status","read","post-config","post-status"):
                if m[2].endswith("-"+phase):
                    probe = m[2][:-(len(phase)+1)]
                    require(probe in a._guest_probes(plan,t))
                    loc.update(probe=probe,phase=phase)
        out = {"status":"R34_SEALED_METADATA_REVIEW","receipt_sha256_verified":True,"report_binding":"UNIQUE_WINDOW_ORIGIN_AND_COUNTS_MATCH","new_audits":0,"new_host_guest_probes":0,
               "resource_limit":{**loc,"cpu_start_usec":gm.get("cpu_start_usec"),"cpu_end_usec":gs.get("cpu_end_usec"),"budget_usec":a.CPU_BUDGET_USEC,"allocated_ns":start.get("allocated_ns"),"execution_uncertain":True},"systemd":{},"qga":{},"pbs":{}}
        def saved(fd,manifest,op):
            state,raw = a._guest_saved(fd,op,manifest["segment_bytes"])
            require(state == "SUCCESS" and type(raw) is bytes)
            return raw
        def systemd(fd,manifest,makeop):
            result = {}
            for kind in ("service","timer"):
                result[kind] = tuple((saved(fd,manifest,makeop(kind+"-"+part)).decode("utf-8"),"observed") for part in ("files","units"))
            return systemd_shape(a,project_systemd_services,_admin_linux_detail,_entries,result)
        out["systemd"]["host"] = systemd(hd,hm,lambda x:"host-"+x)
        host = doc(report/"host-report.json")
        out["kernel_warning_state"] = host["host_domain_detail"]["source_states"].get("kernel-warnings")
        out["omitted_top_level_disk_rows"] = host["host_control_detail"].get("unsupported_top_level_disk_rows")
        raw = saved(hd,hm,"host-process-names")
        try:
            text = raw.decode("utf-8")
            names = text.splitlines()
            bad = [x.strip() for x in names if not ap._PROCESS.fullmatch(x.strip())]
            out["process_names"] = {"utf8_valid":True,"rows":len(names),"invalid_rows":len(bad),"slash_rows":sum("/" in x for x in bad),"internal_space_rows":sum(any(c.isspace() for c in x) for x in bad),"non_ascii_rows":sum(not x.isascii() for x in bad),"bounded_text":ap._bounded_text(text)}
        except UnicodeError:
            out["process_names"] = {"utf8_valid":False}
        bridge = json.loads(saved(hd,hm,"bridge-vlan-runtime"))
        out["bridge_vlan"] = {"list_shape":type(bridge) is list,"interface_rows":len(bridge) if type(bridge) is list else None,"max_vlan_entries":max((len(x.get("vlans",[])) for x in bridge if type(x) is dict and type(x.get("vlans")) is list),default=0) if type(bridge) is list else None}
        stores = json.loads(saved(hd,hm,"pve-storage-config"))
        pbs = [x for x in stores if type(x) is dict and x.get("type") == "pbs"]
        servers = {literal_ip(x.get("server")) for x in pbs} - {None}
        out["pbs"] = {"pbs_storage_count":len(pbs),"literal_ip_servers":len(servers),"declared_address_match_slots":[]}
        for row in rows:
            slot = slots[row["vmid"]]
            if row["vmid"] in selected:
                prefix = f"g{selected[row['vmid']]:03d}-"
                if row.get("normalization_failures",{}).get("systemd") == "PROJECTION_REJECTED":
                    out["systemd"][slot] = systemd(gd,gm,lambda x:prefix+x+"-read")
                if row.get("capture_states",{}).get("qga-get-osinfo") == "SUCCESS" and row.get("operations",{}).get("qga-get-osinfo") == "PARSE_FAILED":
                    out["qga"][slot] = qga_shape(a,saved(gd,gm,prefix+"qga-get-osinfo-read"))
            cfg = row.get("pve_configuration",{})
            if row["type"] == "lxc" and cfg.get("state") == "OBSERVED" and cfg.get("evidence_operations"):
                config_op = cfg["evidence_operations"][0]
                require(config_op in gm["operations"])
                config = json.loads(saved(gd,gm,config_op))
                addresses = {literal_ip(part.split("=",1)[1],True) for k,v in config.items() if re.fullmatch(r"net[0-9]+",k) and type(v) is str for part in v.split(",") if part.startswith(("ip=","ip6="))} - {None}
                if servers & addresses:
                    out["pbs"]["declared_address_match_slots"].append(slot)
        print(json.dumps(out,sort_keys=True))
    finally:
        os.close(hd); os.close(gd)


if __name__ == "__main__":
    try:
        main()
    except (ValueError,KeyError,TypeError,OSError,RuntimeError,IndexError,ImportError,AttributeError) as exc:
        print(json.dumps({"status":"BLOCKED_REVIEW","error_type":type(exc).__name__}))
        sys.exit(2)
