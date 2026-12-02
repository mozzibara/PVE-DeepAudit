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
    if len(sys.argv) != 2:
        return 2
    policy = co.load_policy()
    role = sys.argv[1]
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
