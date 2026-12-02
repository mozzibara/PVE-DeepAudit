"""Pinned runtime entrypoint; candidate gets only a projected JSON object."""
import json
from pathlib import Path
import sys


def main():
    data = Path("/input/projected.json").read_bytes()
    if len(data) > 4096:
        return 2
    value = json.loads(data)
    sys.path.insert(0, "/fixed/src")
    from pve_deepaudit.analysis_projected import advise
    result = advise(value)
    # Parent never trusts arbitrary strings or this process's claims.
    sys.stdout.write(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
