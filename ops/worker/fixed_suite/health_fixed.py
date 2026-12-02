"""Pinned bounded functional Worker health check in a keyless sandbox.

Functional health is not proof against intentionally deceptive candidate code.
All inputs are fixed synthetic projected counts; no private evidence is read.
"""
import json
import re
import subprocess
import sys
import tempfile

SCHEMA = "pve-deepaudit-worker-projected-input-v1"
ADVICE = "pve-deepaudit-worker-advice-v1"
BASE = {"schema": SCHEMA, "finding_count": 0, "coverage_area_count": 1,
        "evidence_count": 1, "critical_observed": 0, "warning_observed": 0,
        "unknown_observed": 0, "truncated": False}
CASES = (
    ({}, "NO_ADDITIONAL_FINDINGS"),
    ({"unknown_observed": 1}, "UNKNOWN"),
    ({"coverage_area_count": 0}, "UNKNOWN"),
    ({"truncated": True}, "UNKNOWN"),
    ({"finding_count": 1, "warning_observed": 1}, "REVIEW_REQUIRED"),
    ({"finding_count": 1, "critical_observed": 1}, "REVIEW_REQUIRED"),
)
SCRIPT = """
import json, sys
from pve_deepaudit.analysis_projected import advise
sys.stdout.write(json.dumps([advise(item) for item in json.load(sys.stdin)],
                            separators=(",", ":"), allow_nan=False))
"""


def capture(args, *, payload=None, cap=4096):
    with tempfile.TemporaryFile() as out:
        try:
            result = subprocess.run(args, input=payload, stdout=out,
                stderr=subprocess.DEVNULL, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        out.seek(0)
        raw = out.read(cap + 1)
        return raw if result.returncode == 0 and 0 < len(raw) <= cap else None


def main():
    version = capture([sys.executable, "-B", "-m", "pve_deepaudit", "--version"],
                      payload=b"", cap=128)
    if version is None or not re.fullmatch(
            rb"(?:pve-deepaudit )?v?[0-9]+\.[0-9]+\.[0-9]+\s*", version):
        return 2
    fixtures = [{**BASE, **delta} for delta, _ in CASES]
    raw = capture([sys.executable, "-B", "-c", SCRIPT],
                  payload=json.dumps(fixtures).encode("ascii"))
    if raw is None:
        return 2
    try:
        advice = json.loads(raw)
    except (ValueError, UnicodeError):
        return 2
    if type(advice) is not list or len(advice) != len(CASES):
        return 2
    for item, (_, expected) in zip(advice, CASES):
        if (type(item) is not dict or set(item) != {"schema", "status", "advisory"}
                or item["schema"] != ADVICE or item["status"] != expected
                or item["advisory"] is not True):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
