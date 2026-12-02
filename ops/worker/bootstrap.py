"""Read-only, disabled-by-default operator bootstrap planning."""
import json
import os
from pathlib import Path
import shutil

from ops.worker import isolated_runner as sandbox


def plan_status() -> dict:
    return {
        "mode": "PLAN_ONLY", "installation_authorized": False,
        "automatic_deployment_enabled": False, "predeploy_p0_complete": False,
        "host_modified": False, "keys_generated": False,
        "linux": os.name == "posix" and Path("/proc").is_dir(),
        "bwrap_present": sandbox.BWRAP.is_file(),
        "prlimit_present": sandbox.PRLIMIT.is_file(),
        "git_present": shutil.which("git") is not None,
        "ssh_keygen_present": shutil.which("ssh-keygen") is not None,
        "rootfs_present": sandbox.ROOTFS.is_dir(),
        "fixed_suite_present": sandbox.FIXED.is_dir(),
        "operator_review_required": True,
    }


if __name__ == "__main__":
    print(json.dumps(plan_status(), sort_keys=True))
