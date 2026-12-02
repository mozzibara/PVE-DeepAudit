#!/usr/bin/env python3
"""Read the sole literal package version without importing candidate code."""
from __future__ import annotations
import ast
from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / "src/pve_deepaudit/__init__.py"
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")


def read_version(path: Path = SOURCE) -> str:
    raw = path.read_bytes()
    if len(raw) > 16384:
        raise ValueError("Version metadata too large")
    body = ast.parse(raw).body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        body = body[1:]
    if (len(body) != 1 or not isinstance(body[0], ast.Assign) or
            len(body[0].targets) != 1 or not isinstance(body[0].targets[0], ast.Name) or
            body[0].targets[0].id != "__version__" or
            not isinstance(body[0].value, ast.Constant) or
            type(body[0].value.value) is not str or not SEMVER.fullmatch(body[0].value.value)):
        raise ValueError("Exactly one literal semantic version required")
    return body[0].value.value


if __name__ == "__main__":
    print(read_version())
