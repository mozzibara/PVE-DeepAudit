#!/usr/bin/python3
"""Fixed operator-owned entrypoint. No automatic installation or enablement."""
from pathlib import Path
import json
import subprocess
import sys

ROOT = Path("/opt/pve-deepaudit-trusted")
if Path(__file__).resolve() != ROOT / "operator_entry.py":
    raise SystemExit(2)
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from ops.worker import bootstrap, coordinator, supervisor


def main():
    if len(sys.argv) == 7 and sys.argv[1] in {"initial-rootfs","initial-baseline"}:
        from ops.worker import initial_stage
        if sys.argv[1] == "initial-rootfs":
            result=initial_stage.build(sys.argv[2],sys.argv[3],Path(sys.argv[4]),Path(sys.argv[5]),confirmation=sys.argv[6])
        else:
            result=initial_stage.finalize(sys.argv[2],sys.argv[3],sys.argv[4],Path(sys.argv[5]),confirmation=sys.argv[6])
        print(json.dumps(result,sort_keys=True))
        return 0
    if len(sys.argv) != 2:
        return 2
    action = sys.argv[1]
    if action == "plan":
        result = bootstrap.plan_status()
    elif action == "prepare":
        result = coordinator.prepare_release()
    elif action in {"deploy", "recover", "audit"}:
        result = supervisor.supervise(action)
    else:
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print('{"status":"BLOCKED","host_configuration_changed":false}')
        raise SystemExit(2)
