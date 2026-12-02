"""Pinned bounded CLI health check in a keyless sandbox."""
import re
import subprocess
import sys


def main():
    result = subprocess.run(
        [sys.executable, "-B", "-m", "pve_deepaudit", "--version"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=15, check=False)
    return 0 if result.returncode == 0 and len(result.stdout) <= 128 and re.fullmatch(
        rb"(?:pve-deepaudit )?v?[0-9]+\.[0-9]+\.[0-9]+\s*", result.stdout) else 2


if __name__ == "__main__":
    raise SystemExit(main())
