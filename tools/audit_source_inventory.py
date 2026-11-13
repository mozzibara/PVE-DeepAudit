#!/usr/bin/env python3
"""Static AST inventory for the entire current PVE DeepAudit source tree.

This is an inventory, NOT runtime branch coverage or proof of correctness.
It never imports or executes the audited modules, subprocesses, or Proxmox APIs.
Potentially lossy expressions are review leads, not automatically bugs.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import json
from pathlib import Path
from typing import Any

SOURCE = Path(__file__).resolve().parents[1] / "src" / "pve_deepaudit"
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
BRANCH_NODES = {
    ast.If: "if",
    ast.IfExp: "conditional-expression",
    ast.For: "for",
    ast.AsyncFor: "async-for",
    ast.While: "while",
    ast.Try: "try",
    ast.ExceptHandler: "except-handler",
    ast.Match: "match",
    ast.BoolOp: "boolean-expression",
    ast.Assert: "assert",
}
if hasattr(ast, "TryStar"):
    BRANCH_NODES[ast.TryStar] = "try-star"


def _is_missing_like(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return node.value in (None, 0, False, "", ())
    return isinstance(node, (ast.List, ast.Dict, ast.Set, ast.Tuple)) and not (
        getattr(node, "elts", None) or getattr(node, "keys", None)
    )


class Index(ast.NodeVisitor):
    def __init__(self, source: str) -> None:
        self.source = source
        self.scopes: list[str] = []
        self.functions: list[dict[str, Any]] = []
        self.classes: list[str] = []
        self.branches: Counter[str] = Counter()
        self.calls: Counter[str] = Counter()
        self.review: list[dict[str, Any]] = []

    def _flag(self, node: ast.AST, kind: str) -> None:
        self.review.append({"line": node.lineno,
                            "function": ".".join(self.scopes) or "<module>",
                            "pattern": kind})

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.classes.append(".".join(self.scopes + [node.name]))
        self.scopes.append(node.name)
        self.generic_visit(node)
        self.scopes.pop()

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        fullname = ".".join(self.scopes + [node.name])
        self.functions.append({"name": fullname, "line": node.lineno,
                               "decision_sites": 0})
        self.scopes.append(node.name)
        self.generic_visit(node)
        self.scopes.pop()

    visit_FunctionDef = _function
    visit_AsyncFunctionDef = _function

    def visit(self, node: ast.AST) -> Any:
        for cls, label in BRANCH_NODES.items():
            if isinstance(node, cls):
                self.branches[label] += 1
                if self.scopes:
                    path = ".".join(self.scopes)
                    for entry in reversed(self.functions):
                        if entry["name"] == path:
                            entry["decision_sites"] += 1
                            break
                break
        return super().visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        target = node.func
        if isinstance(target, ast.Name):
            self.calls[target.id] += 1
            if target.id in {"bool", "all", "any"}:
                self._flag(node, target.id + "-requires-coverage-review")
        elif isinstance(target, ast.Attribute):
            self.calls[target.attr] += 1
            if target.attr == "get" and len(node.args) >= 2 and _is_missing_like(node.args[1]):
                self._flag(node, "dict.get-lossy-default")
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        if isinstance(node.op, ast.Or) and any(_is_missing_like(x) for x in node.values[1:]):
            self._flag(node, "or-lossy-default")
        self.generic_visit(node)


def inventory(root: Path = SOURCE) -> dict[str, Any]:
    modules: list[dict[str, Any]] = []
    totals: Counter[str] = Counter()
    for path in sorted(root.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        visitor = Index(path.name)
        visitor.visit(tree)
        lines = source.splitlines()
        result = {
            "module": path.name,
            "lines": len(lines),
            "classes": visitor.classes,
            "functions": visitor.functions,
            "branch_sites_by_type": dict(sorted(visitor.branches.items())),
            "call_names": dict(visitor.calls.most_common(30)),
            "review_locations": visitor.review,
        }
        modules.append(result)
        totals["modules"] += 1
        totals["lines"] += len(lines)
        totals["classes"] += len(visitor.classes)
        totals["functions"] += len(visitor.functions)
        totals["ast_decision_sites"] += sum(visitor.branches.values())
        totals["review_locations"] += len(visitor.review)
    return {
        "schema": "pve-deepaudit-ast-inventory-v1",
        "scope": "static-Python-AST-no-execution-not-runtime-coverage",
        "totals": dict(totals),
        "modules": modules,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("summary", "json"), default="summary")
    arguments = parser.parse_args()
    report = inventory()
    if arguments.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("AST inventory (static only; does not measure tested branch coverage)")
        for key, value in report["totals"].items():
            print(f"{key}: {value}")
        for module in sorted(report["modules"], key=lambda x: sum(
                x["branch_sites_by_type"].values()), reverse=True)[:12]:
            print(f"{module['module']}: "
                  f"{len(module['functions'])} functions, "
                  f"{sum(module['branch_sites_by_type'].values())} decision sites, "
                  f"{len(module['review_locations'])} review locations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
