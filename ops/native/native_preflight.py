#!/usr/bin/env python3
"""Native-only metadata preflight; never install, read credentials, or start a service."""
import json
import os
from pathlib import Path
import stat
import sys
import re
import subprocess
import shutil

DIRS={"/opt/pve-deepaudit-control":None,"/opt/pve-deepaudit":None,
      "/etc/pve-deepaudit":None,"/var/lib/pve-deepaudit/audits":0o700,
      "/var/lib/pve-deepaudit/challenges":0o700,"/var/lib/pve-deepaudit/native-sessions":0o700}
FILES={"/etc/pve-deepaudit/release-allowed-signers","/etc/pve-deepaudit/control-allowed-signers",
       "/etc/pve-deepaudit/control-approved-commit"}
BINARIES={"/usr/bin/python3","/usr/bin/pvesh","/usr/bin/pveversion","/usr/bin/ssh-keygen","/usr/bin/systemctl","/usr/bin/systemd-run"}
OPTIONAL={"smartctl":"/usr/sbin/smartctl","nvme":"/usr/sbin/nvme","qm":"/usr/sbin/qm","pct":"/usr/sbin/pct","mdadm":"/usr/sbin/mdadm"}
SERVICES=("pve-deepaudit-broker.service","pve-deepaudit-native.service","pve-deepaudit-native.socket")


def bounded_fixed(argv,cap=131072):
    """Only callers below select exact fixed read-only commands; no raw output persisted."""
    import select
    import time
    with subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","LANG":"C"},shell=False) as proc:
        try:
            result=bytearray()
            end=time.monotonic()+8
            while time.monotonic()<end:
                ready,_,_=select.select([proc.stdout],[],[],max(0,end-time.monotonic()))
                if not ready:
                    return None
                piece=os.read(proc.stdout.fileno(),min(65536,cap+1-len(result)))
                if not piece:
                    return bytes(result) if proc.wait(timeout=max(.1,end-time.monotonic()))==0 else None
                result.extend(piece)
                if len(result)>cap:
                    return None
            return None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)



def _storage_projection(raw):
    """Validate configured storage identities in memory only; unknown != zero.

    The bounded fixed PVE inventory is not a discovery of external PBS servers.
    No storage names, endpoints, raw responses or credentials are returned.
    """
    def unique(pairs):
        obj={}
        for key,value in pairs:
            if key in obj:
                raise ValueError("Duplicate storage field")
            obj[key]=value
        return obj

    if type(raw) is not bytes or len(raw)>2_000_000:
        return None
    try:
        rows=json.loads(raw,object_pairs_hook=unique,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if type(rows) is not list or len(rows)>4096:
            return None
        seen=set()
        projection=[]
        for row in rows:
            if type(row) is not dict:
                return None
            name,kind=row.get("storage"),row.get("type")
            if (type(name) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",name)
                    or name in seen or type(kind) is not str
                    or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}",kind)):
                return None
            seen.add(name)
            projection.append((name,kind))
        return tuple(sorted(projection))
    except (ValueError,TypeError,RecursionError,UnicodeError):
        return None


def pbs_storage_count(raw):
    projection=_storage_projection(raw)
    return None if projection is None else sum(kind=="pbs" for _,kind in projection)


def _inventory_projection(raw, *, require_node=False):
    """Strict single-node list projection. Unknown status remains unknown."""
    if type(raw) is not bytes or len(raw)>2_000_000:
        raise ValueError("Incomplete guest inventory")
    def unique(pairs):
        out={}
        for key,value in pairs:
            if key in out:
                raise ValueError("Duplicate guest field")
            out[key]=value
        return out
    try:
        rows=json.loads(raw,object_pairs_hook=unique,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError,RecursionError,TypeError) as exc:
        raise ValueError("Invalid guest inventory") from exc
    if type(rows) is not list or len(rows)>4096:
        raise ValueError("Invalid guest inventory")
    found=[];vmids=set();nodes=set()
    for row in rows:
        if type(row) is not dict:
            raise ValueError("Invalid guest row")
        kind=row.get("type")
        value=row.get("vmid")
        if kind not in ("qemu","lxc") or type(value) not in (int,str):
            raise ValueError("Invalid guest identity")
        vmid=str(value)
        if not re.fullmatch(r"[1-9][0-9]{2,8}",vmid) or vmid in vmids:
            raise ValueError("Duplicate or invalid VMID")
        if "id" in row and row["id"]!=kind+"/"+vmid:
            raise ValueError("Conflicting guest identity")
        vmids.add(vmid)
        node=row.get("node")
        if require_node or "node" in row:
            if type(node) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",node):
                raise ValueError("Invalid node identity")
            nodes.add(node)
        if len(nodes)>1:
            raise ValueError("Single node required")
        status=row.get("status")
        state=status if status in ("running","stopped","paused","suspended","unknown") else "unknown"
        found.append({"type":kind,"vmid":vmid,"state":state})
    return sorted(found,key=lambda r:(r["type"],r["vmid"])),tuple(sorted(nodes))


def guest_inventory(raw):
    return _inventory_projection(raw)[0]


def read_inventory():
    """Two bounded fixed read-only snapshots; no raw data retained."""
    def sample():
        rows,nodes=_inventory_projection(bounded_fixed(
            ["/usr/bin/pvesh","get","/cluster/resources","--type","vm","--output-format","json"],2_000_000),
            require_node=True)
        storage=_storage_projection(bounded_fixed(
            ["/usr/bin/pvesh","get","/storage","--output-format","json"],2_000_000))
        return rows,nodes,storage
    first=sample()
    if sample()!=first:
        raise ValueError("Inventory changed during observation")
    storage=first[2]
    return first[0],None if storage is None else sum(kind=="pbs" for _,kind in storage)


def inspect():
    checks={}
    for i,(path,mode) in enumerate(sorted(DIRS.items())):
        try:
            p=Path(path)
            m=p.lstat()
            ok=stat.S_ISDIR(m.st_mode) and m.st_uid==0 and m.st_gid==0 and not m.st_mode&0o022
            ok=ok and (mode is None or stat.S_IMODE(m.st_mode)==mode)
            ok=ok and all(stat.S_ISDIR(x.lstat().st_mode) and x.lstat().st_uid==0 and x.lstat().st_gid==0
                          and not x.lstat().st_mode&0o022 for x in p.parents)
            checks["directory_"+str(i)]="PASS" if ok else "BLOCKED"
        except FileNotFoundError:
            checks["directory_"+str(i)]="MISSING"
        except OSError:
            checks["directory_"+str(i)]="UNKNOWN"
    for i,path in enumerate(sorted(FILES)):
        try:
            m=Path(path).lstat()
            checks["trust_metadata_"+str(i)]="PASS" if (
                stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_gid==0 and
                m.st_nlink==1 and not m.st_mode&0o022) else "BLOCKED"
        except FileNotFoundError:
            checks["trust_metadata_"+str(i)]="MISSING"
        except OSError:
            checks["trust_metadata_"+str(i)]="UNKNOWN"
    checks["pve_marker_present"]=Path("/etc/pve").is_dir()
    checks["fixed_binaries_present"]=all(Path(p).is_file() for p in BINARIES)
    checks["python_supported"]=sys.version_info[:2]>=(3,11)
    checks["root_observation"]=getattr(os,"geteuid",lambda:-1)()==0
    try:
        parents={p for base in (Path("/opt"),Path("/etc"),Path("/var/lib")) for p in (base,*base.parents)}
        checks["protected_install_parents"]=all(stat.S_ISDIR(p.lstat().st_mode) and p.lstat().st_uid==0 and p.lstat().st_gid==0 and not p.lstat().st_mode&0o022 for p in parents)
    except OSError:
        checks["protected_install_parents"]=False
    checks["optional_tools"]={name:Path(path).is_file() for name,path in OPTIONAL.items()}
    checks["pve_major"]=None
    checks["guest_inventory_counts"]=None
    checks["pbs_storage_count"]=None
    checks["project_services_inactive"]=None
    checks["audit_space_at_least_1gib"]=None
    if checks["pve_marker_present"] and checks["fixed_binaries_present"]:
        try:
            version=bounded_fixed(["/usr/bin/pveversion","-v"])
            match=re.search(rb"(?m)^pve-manager: ([0-9]+)\.",version or b"")
            checks["pve_major"]=int(match.group(1)) if match else None
            data=bounded_fixed(["/usr/bin/pvesh","get","/cluster/resources","--type","vm","--output-format","json"],2_000_000)
            try:
                rows,_=_inventory_projection(data,require_node=True)
                checks["guest_inventory_counts"]={kind:sum(x["type"]==kind for x in rows) for kind in ("qemu","lxc")}
            except ValueError:
                pass  # Invalid/truncated/duplicate inventory remains unknown.
            # Reuse the existing fixed cluster-storage-config read-only API.
            try:
                checks["pbs_storage_count"]=pbs_storage_count(bounded_fixed(
                    ["/usr/bin/pvesh","get","/storage","--output-format","json"],2_000_000))
            except (OSError,ValueError,subprocess.SubprocessError):
                pass  # Unknown PBS scope must not erase other independent checks.
            states=[]
            for name in SERVICES:
                state=bounded_fixed(["/usr/bin/systemctl","show","--property=ActiveState","--value",name],256)
                states.append(state.strip() if state else None)
            checks["project_services_inactive"]=all(state==b"inactive" for state in states)
            checks["audit_space_at_least_1gib"]=shutil.disk_usage("/var/lib").free>=1073741824
        except (OSError,ValueError,subprocess.SubprocessError):
            pass
    return {"schema":"pve-deepaudit-native-preflight-v1","mode":"READ_ONLY_NO_INSTALL",
            "checks":checks,"trust_verified":False,"live_pve_acceptance_complete":False,
            "installation_authorized":False,"automatic_deployment_enabled":False,
            "status":"OPERATOR_REVIEW_REQUIRED"}


if __name__=="__main__":
    print(json.dumps(inspect(),sort_keys=True))
