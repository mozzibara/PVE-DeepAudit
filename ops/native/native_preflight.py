#!/usr/bin/env python3
"""Native-only metadata preflight; never install, read credentials, or start a service."""
import json
import os
from pathlib import Path
import stat
import sys

DIRS={"/opt/pve-deepaudit-control":None,"/opt/pve-deepaudit":None,
      "/etc/pve-deepaudit":None,"/var/lib/pve-deepaudit/audits":0o700,
      "/var/lib/pve-deepaudit/challenges":0o700,"/var/lib/pve-deepaudit/native-sessions":0o700}
FILES={"/etc/pve-deepaudit/release-allowed-signers","/etc/pve-deepaudit/control-allowed-signers",
       "/etc/pve-deepaudit/control-approved-commit"}
BINARIES={"/usr/bin/python3","/usr/bin/pvesh","/usr/bin/pveversion","/usr/bin/ssh-keygen","/usr/bin/systemctl"}


def inspect():
    checks={}
    for i,(path,mode) in enumerate(sorted(DIRS.items())):
        try:
            p=Path(path)
            m=p.lstat()
            ok=stat.S_ISDIR(m.st_mode) and m.st_uid==0 and m.st_gid==0 and not m.st_mode&0o022
            ok=ok and (mode is None or stat.S_IMODE(m.st_mode)==mode)
            ok=ok and all(stat.S_ISDIR(x.lstat().st_mode) and x.lstat().st_uid==0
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
    return {"schema":"pve-deepaudit-native-preflight-v1","mode":"READ_ONLY_NO_INSTALL",
            "checks":checks,"trust_verified":False,"live_pve_acceptance_complete":False,
            "installation_authorized":False,"automatic_deployment_enabled":False,
            "status":"OPERATOR_REVIEW_REQUIRED"}


if __name__=="__main__":
    print(json.dumps(inspect(),sort_keys=True))
