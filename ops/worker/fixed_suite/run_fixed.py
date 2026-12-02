"""Run the operator-pinned baseline suite against the candidate overlay.

A test suite is not proof that malicious code is safe. The candidate can
affect in-process Python semantics. OS isolation is an independent gate.
No raw test output leaves the sandbox.
"""
import os
from pathlib import Path
import sys
import unittest

ROOT = Path("/fixed")
MIN_TESTS = 1870


def main():
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"))
    with open(os.devnull, "w") as out:
        result = unittest.TextTestRunner(stream=out, verbosity=0).run(suite)
    return 0 if (result.wasSuccessful() and result.testsRun >= MIN_TESTS
                 and not result.skipped and not result.expectedFailures
                 and not result.unexpectedSuccesses) else 2


if __name__ == "__main__":
    raise SystemExit(main())
