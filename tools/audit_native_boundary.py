#!/usr/bin/env python3
"""Nonexecuting audit of Native package's explicit operations dependencies.

Checks all package Python sources, including literal dynamic imports. This
is a dependency regression guard, not a sandbox or proof of arbitrary-code
safety. The separate release inventory and isolated CLI tests cover packaging
and importability. Do not relax production root authorization.
"""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/pve_deepaudit"


def inventory(root: Path = SOURCE) -> dict:
    modules = []
    violations = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or not path.is_file():
            raise ValueError("Linked or nonregular package source")
        modules.append(name)
        tree = ast.parse(path.read_bytes(), filename=name)
        for node in ast.walk(tree):
            targets = []
            if isinstance(node, ast.Import):
                targets = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                targets = [node.module or ""]
            elif isinstance(node, ast.Call) and node.args:
                f = node.func
                literal = node.args[0]
                if ((isinstance(f, ast.Name) and f.id in {"__import__", "import_module"}) or
                    (isinstance(f, ast.Attribute) and f.attr == "import_module")):
                    if isinstance(literal, ast.Constant) and isinstance(literal.value, str):
                        targets = [literal.value]
            for target in targets:
                if target == "ops" or target.startswith("ops."):
                    violations.append({"module": name, "line": node.lineno, "target": target})
    return {"schema": "pve-deepaudit-native-dependency-audit-v1",
            "module_count": len(modules), "modules": modules,
            "violations": violations, "ok": bool(modules) and not violations,
            "scope": "explicit-imports-and-literal-dynamic-imports-only",
            "installation_authorized": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("json", "summary"), default="summary")
    args = parser.parse_args(argv)
    result = inventory()
    if args.format == "json":
        print(json.dumps(result, sort_keys=True))
    else:
        print("native dependency audit: modules={} ops_imports={} ok={}".format(
            result["module_count"], len(result["violations"]), result["ok"]))
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
