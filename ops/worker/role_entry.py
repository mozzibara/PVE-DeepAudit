#!/usr/bin/python3
"""Copy only into a reviewed root-owned trusted installation; not a repo CLI."""
import sys
from pathlib import Path

ROOT = Path("/opt/pve-deepaudit-trusted")
if Path(__file__).resolve() != ROOT / "role_entry.py":
    raise SystemExit(2)
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from ops.worker import coordinator as co


def main():
    if len(sys.argv) not in {2, 3}:
        return 2
    role = sys.argv[1]
    if role == "initial-worker-sign" and len(sys.argv) == 2:
        from ops.worker import initial_stage
        initial_stage.sign_initial()
        return 0
    policy = co.load_policy()
    if role in {"updater-deploy", "updater-recover", "updater-audit"}:
        if len(sys.argv) != 3 or not sys.argv[2].isdigit():
            return 2
        from ops.worker import supervisor
        supervisor.updater_role(policy, role[8:], int(sys.argv[2]))
        return 0
    if len(sys.argv) != 2:
        return 2
    if role == "worker-sign":
        co.sign_worker_role(policy)
    elif role == "approval-sign":
        co.sign_approval_role(policy)
    else:
        return 2
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError):
        raise SystemExit(2)
