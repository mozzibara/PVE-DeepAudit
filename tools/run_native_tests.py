#!/usr/bin/env python3
"""CI-only Native regression partition in an actual Worker-free source tree.

Do not execute against a PVE installation. The full legacy suite still runs.
Explicit exclusions are pinned to direct Worker imports; unexpected changes
fail instead of silently removing diagnostic tests.
"""
from __future__ import annotations
import ast
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEGACY = frozenset({
    "test_approval_issuer.py", "test_attestation_plan.py",
    "test_exact_ci_attempt.py", "test_fixed_worker_health.py",
    "test_initial_stage.py", "test_integrated_worker_trust.py",
    "test_operator_kit_v2.py", "test_projected_worker.py",
    "test_signed_worker_pipeline.py", "test_single_account_deployment.py",
    "test_worker_autodeploy_v0541.py",
})


def worker_imports(path: Path) -> bool:
    for node in ast.walk(ast.parse(path.read_bytes())):
        if isinstance(node, ast.Import):
            names = [x.name for x in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
            if node.module == "ops":
                names += ["ops." + x.name for x in node.names]
        else:
            continue
        if any(x == "ops.worker" or x.startswith("ops.worker.") for x in names):
            return True
    return False


def partition(root: Path) -> tuple[list[Path], list[Path]]:
    paths = sorted((root / "tests").glob("test_*.py"))
    excluded = [p for p in paths if p.name in LEGACY]
    if {p.name for p in excluded} != LEGACY:
        raise ValueError("Native test exclusion inventory changed")
    actual = {p.name for p in paths if worker_imports(p)}
    if actual != LEGACY:
        raise ValueError("Mixed or unclassified Worker test import: " +
                         ",".join(sorted(actual ^ LEGACY)))
    return [p for p in paths if p.name not in LEGACY], excluded


def main() -> int:
    included, excluded = partition(ROOT)
    with tempfile.TemporaryDirectory(prefix="pve-native-test-") as temp:
        stage = Path(temp)
        for name in ("src", "tools", "docs", "ops/preflight", "ops/broker", "ops/ssh", "ops/native"):
            shutil.copytree(ROOT / name, stage / name,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name in ("pyproject.toml", "README.md", ".github/workflows/tests.yml"):
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, stage / name)
        (stage / "tests").mkdir()
        for path in included:
            shutil.copyfile(path, stage / "tests" / path.name)
        if (stage / "ops/worker").exists():
            raise ValueError("Worker payload present in Native test tree")
        script = (
            "import sys,unittest,pathlib;"
            "p=pathlib.Path.cwd();sys.path[:0]=[str(p/'src'),str(p)];"
            "suite=unittest.defaultTestLoader.discover(str(p/'tests'));"
            "r=unittest.TextTestRunner(verbosity=1).run(suite);"
            "assert not any(n=='ops.worker' or n.startswith('ops.worker.') for n in sys.modules);"
            "print('NATIVE_TESTS_WITHOUT_WORKER',r.testsRun);"
            "raise SystemExit(0 if r.wasSuccessful() and not r.skipped and not r.expectedFailures and not r.unexpectedSuccesses else 2)"
        )
        print("Native test files={}, legacy files={}, Worker tree absent".format(
              len(included), len(excluded)), flush=True)
        return subprocess.run([sys.executable, "-I", "-B", "-c", script],
                              cwd=stage, timeout=600, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
