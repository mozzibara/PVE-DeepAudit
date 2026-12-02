"""Actual disposable CI stage verification, no installation approval."""
import json
import os
from pathlib import Path
import subprocess
import sys
sys.path[:0]=["/opt/pve-deepaudit-trusted/src","/opt/pve-deepaudit-trusted"]
from ops.worker import coordinator as co, autodeploy as gate, approval_issuer as issuer, pipeline

def main():
    if os.geteuid()!=0 or Path("/etc/pve").exists():
        raise RuntimeError("Non-PVE fixture required")
    value=json.loads((co.ROOT/"disabled-stage.json").read_bytes())
    assert value["status"]=="PROTECTED_DISABLED_STAGE_CREATED"
    assert value["installation_authorized"] is False and value["automatic_deployment_enabled"] is False
    assert value["root_private_key_generated"] is False
    assert len(value["role_ids"])==5
    for path in (co.POLICY,gate.POLICY_PATH,issuer.POLICY):
        assert json.loads(path.read_bytes())["enabled"] is False
        gate._trusted_root_file(path)
    gate._check_signer_sets()
    assert value["bare_repository_initialized"] is True and value["remote_fetched"] is False
    from ops.worker import attestation_plan
    assert attestation_plan._git(co.ROOT/"repository.git","rev-parse","--is-bare-repository",limit=32)==b"true\n"
    pins=json.loads((co.TRUSTED/"review-pins.json").read_bytes())
    assert pipeline.fixed_suite_digest(co.TRUSTED/"fixed-suite")==pins["fixed_suite_sha256"]
    for role,ids in value["role_ids"].items():
        denied=[str(co.ROOT/"private-run"),"/root/ci-operator-stage/ephemeral-offline-fixture"]
        for owner,name in (("release","worker-release-key"),("approval","approval-key")):
            if owner!=role:
                denied.append(str(co.ROOT/name))
        subprocess.run(["/usr/bin/python3","-I","-B","-c",
            "import os,sys;assert all(not os.access(p,os.R_OK) for p in sys.argv[1:]);p=\"/var/lib/pve-deepaudit-attestor/repository.git\";assert os.access(p,os.R_OK|os.X_OK) and not os.access(p,os.W_OK)",*denied],
            user=ids["uid"],group=ids["gid"],extra_groups=[],check=True,timeout=10)
    for load in (co.load_policy,gate.load_policy):
        try:
            load()
        except ValueError:
            pass
        else:
            raise RuntimeError("Disabled stage unexpectedly enabled")
    assert not (gate.WORKER_ROOT/"active").exists()
    print("ACTUAL_DISABLED_OPERATOR_STAGE_VERIFIED; NO_INSTALLATION_AUTHORIZATION")

if __name__=="__main__":
    main()
