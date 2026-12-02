"""Pinned static checks, independent of candidate test modifications."""
import subprocess
import sys

CHECKS = (
    "audit_source_inventory", "audit_command_evidence_routes", "audit_direct_evidence",
    "audit_persistence_sinks", "audit_report_semantics", "audit_report_contract_v0534",
)


def main():
    for name in CHECKS:
        result = subprocess.run(
            [sys.executable, "-B", "/fixed/tools/" + name + ".py", "--format", "summary"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=30, check=False)
        if result.returncode:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
