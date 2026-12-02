#!/usr/bin/python3
"""Fixed operator-owned entrypoint. No automatic installation or enablement."""
from pathlib import Path
import json
import sys

ROOT = Path("/opt/pve-deepaudit-trusted")
if Path(__file__).resolve() != ROOT / "operator_entry.py":
    raise SystemExit(2)
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from ops.worker import bootstrap, coordinator, supervisor


def main():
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
    except (OSError, ValueError, KeyError):
        print('{"status":"BLOCKED","host_configuration_changed":false}')
        raise SystemExit(2)
