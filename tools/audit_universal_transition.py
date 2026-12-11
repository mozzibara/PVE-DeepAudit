#!/usr/bin/env python3
"""Exact baseline AST index, not a semantic or runtime-completeness proof.

No audited module is imported or executed. Git object reads are fixed to the
operator-reviewed baseline and checked against the tracked file register.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import subprocess

BASE = "9124549934fcf6d002d6eba017b63d2fd8e71f8b"
TREE = "93f28cd1f6b704ffd2fd7690c518838f4a1b7570"
REGISTER = "docs/governance/UNIVERSAL_LOCAL_FILE_REGISTER_2026-12-08.csv"
ROOT = Path(__file__).resolve().parents[1]
DISPOSITIONS = {"KEEP", "MODIFY", "SEPARATE", "RETIRE"}


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], timeout=30)


def blob_sha(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def selected(path):
    return path.startswith("src/pve_deepaudit/") or path.startswith("tests/")


def exact_rows(root):
    if git(root, "rev-parse", BASE + "^{tree}").decode().strip() != TREE:
        raise ValueError("Baseline tree mismatch")
    entries = {}
    for row in git(root, "ls-tree", "-r", "-z", BASE).split(b"\0"):
        if not row:
            continue
        meta, path = row.split(b"\t", 1)
        mode, kind, sha = meta.decode().split()
        if kind == "blob":
            entries[path.decode()] = sha
    with (root / REGISTER).open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 484 or len({r["path"] for r in rows}) != 484:
        raise ValueError("Incomplete or duplicate baseline register")
    if {r["path"]: r["git_blob_sha"] for r in rows} != entries:
        raise ValueError("Baseline path/blob register mismatch")
    if any(r["disposition"] not in DISPOSITIONS for r in rows):
        raise ValueError("Unknown disposition")
    result = [r for r in rows if selected(r["path"])]
    if sum(r["path"].startswith("src/") for r in result) != 98 or len(result) != 272:
        raise ValueError("Unexpected baseline source/test count")
    return result


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted(node.value)
        return parent + "." + node.attr if parent else None
    return None


class Index(ast.NodeVisitor):
    def __init__(self, path):
        self.path = path
        self.scope = []
        self.functions = []
        self.classes = []
        self.imports = []
        self.calls = []
        self.assertions = []
        self.branches = []

    def site(self, node):
        return {"scope": ".".join(self.scope) or "<module>", "line": node.lineno,
                "column": node.col_offset, "end_line": getattr(node, "end_lineno", node.lineno)}

    def visit_ClassDef(self, node):
        self.classes.append({**self.site(node), "name": node.name})
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node):
        self.functions.append({**self.site(node), "name": node.name,
            "qualified": ".".join([*self.scope, node.name]),
            "test": node.name.startswith("test_"), "async": isinstance(node, ast.AsyncFunctionDef)})
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Import(self, node):
        for alias in node.names:
            self.imports.append({**self.site(node), "module": alias.name,
                                 "alias": alias.asname or alias.name.split(".")[0], "symbol": None})

    def visit_ImportFrom(self, node):
        for alias in node.names:
            self.imports.append({**self.site(node), "module": "." * node.level + (node.module or ""),
                                 "alias": alias.asname or alias.name, "symbol": alias.name})

    def visit_Call(self, node):
        name = dotted(node.func)
        self.calls.append({**self.site(node), "callee": name, "expression": ast.unparse(node.func)})
        leaf = name.rsplit(".", 1)[-1] if name else ""
        if leaf.startswith("assert") or name in {"pytest.raises", "pytest.warns", "pytest.fail"}:
            self.assertions.append({**self.site(node), "kind": "assertion-call", "expression": ast.unparse(node)})
        self.generic_visit(node)

    def visit_Assert(self, node):
        self.assertions.append({**self.site(node), "kind": "assert-statement", "expression": ast.unparse(node)})
        self.generic_visit(node)

    def visit(self, node):
        if isinstance(node, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.Try,
                             ast.TryStar, ast.ExceptHandler, ast.Match, ast.BoolOp)):
            self.branches.append({**self.site(node), "kind": type(node).__name__})
        return super().visit(node)


def candidate_edges(item, modules):
    # Candidate only: lexical import aliases and same-module definitions can
    # be shadowed/rebound. Dynamic dispatch, monkeypatches, external/native
    # calls and attribute chains are not a proved call graph.
    imports = {}
    for imp in item["imports"]:
        if imp["scope"] == "<module>":
            imports.setdefault(imp["alias"], []).append(imp)
    local = {f["name"] for f in item["functions"] if f["scope"] == "<module>"}
    for call in item["calls"]:
        name = call["callee"]
        candidate = None
        if name:
            head, _, tail = name.partition(".")
            options = imports.get(head, [])
            if len(options) == 1:
                imp = options[0]
                module = imp["module"]
                if module.startswith(".") and item["path"].startswith("src/"):
                    module = "pve_deepaudit." + module.lstrip(".")
                candidate = ".".join(x for x in (module.rstrip("."), imp["symbol"], tail) if x)
            elif head in local and not tail and not options:
                candidate = item["path"] + ":" + head
            elif head in {"self", "cls"} and tail and "." not in tail:
                parent = call["scope"].rsplit(".", 1)[0]
                if any(f["qualified"] == parent + "." + tail for f in item["functions"]):
                    candidate = item["path"] + ":" + parent + "." + tail
        call["candidate_target"] = candidate
        call["resolution"] = "LEXICAL_CANDIDATE" if candidate else "UNRESOLVED"
        if candidate:
            for mod, disposition in modules.items():
                if candidate == mod or candidate.startswith(mod + "."):
                    call["target_disposition"] = disposition
                    break


def audit(root):
    rows = exact_rows(root)
    modules = {"pve_deepaudit." + Path(r["path"]).stem: r["disposition"] for r in rows
               if r["path"].startswith("src/") and r["path"].endswith(".py")}
    out, counts = [], Counter()
    for row in rows:
        data = git(root, "cat-file", "blob", row["git_blob_sha"])
        if blob_sha(data) != row["git_blob_sha"] or len(data) != int(row["bytes"]):
            raise ValueError("Blob identity mismatch: " + row["path"])
        item = {"path": row["path"], "git_blob_sha": row["git_blob_sha"], "sha256": hashlib.sha256(data).hexdigest(),
                "primary_disposition": row["disposition"], "semantic_review": "PENDING", "lines": len(data.splitlines())}
        if row["path"].endswith(".json"):
            obj = json.loads(data)
            item.update({"kind": "data", "top_level_type": type(obj).__name__, "top_level_items": len(obj)})
            counts["json_data"] += 1
        elif row["path"].endswith(".py"):
            index = Index(row["path"])
            index.visit(ast.parse(data, filename=row["path"]))
            item.update({"kind": "python", **{key: getattr(index, key) for key in
                        ("functions", "classes", "imports", "calls", "assertions", "branches")}})
            candidate_edges(item, modules)
            counts["python_files"] += 1
            for key in ("functions", "classes", "imports", "calls", "assertions", "branches"):
                counts[key] += len(item[key])
            counts["test_functions"] += sum(f["test"] for f in item["functions"])
            counts["lexical_call_candidates"] += sum(c["resolution"] == "LEXICAL_CANDIDATE" for c in item["calls"])
            counts["unresolved_calls"] += sum(c["resolution"] == "UNRESOLVED" for c in item["calls"])
            item["separate_dependency_leads"] = [c for c in item["calls"] if c.get("target_disposition") == "SEPARATE"]
            counts["separate_dependency_leads"] += len(item["separate_dependency_leads"])
        else:
            raise ValueError("Unexpected baseline source/test type")
        counts["files"] += 1
        counts["lines"] += item["lines"]
        out.append(item)
    return {"schema": "pve-deepaudit-universal-transition-ast-v1", "baseline": BASE, "tree": TREE,
            "scope": "exact baseline AST structure; lexical call candidates only; semantic review pending",
            "totals": dict(counts), "files": out}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    result = audit(ROOT)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    full = args.output / "transition-ast.json"
    full.write_text(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    summary = {k: result[k] for k in ("schema", "baseline", "tree", "scope", "totals")}
    summary["index_sha256"] = hashlib.sha256(full.read_bytes()).hexdigest()
    summary["files"] = [{"path": f["path"], "disposition": f["primary_disposition"], "lines": f["lines"],
                         **{key: len(f.get(key, [])) for key in ("functions", "calls", "assertions", "separate_dependency_leads")}}
                        for f in result["files"]]
    (args.output / "transition-summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("UNIVERSAL_TRANSITION_TOTALS=" + json.dumps({k: v for k, v in summary.items() if k != "files"}, sort_keys=True))
    for f in summary["files"]:
        print("UNIVERSAL_TRANSITION_FILE=" + json.dumps(f, sort_keys=True))


if __name__ == "__main__":
    main()
