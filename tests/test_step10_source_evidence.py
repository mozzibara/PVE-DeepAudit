"""Independent fixture Git trees; no host collection or network access."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import warnings
import zipfile

spec = importlib.util.spec_from_file_location("step10_source", Path(__file__).resolve().parents[1] / "tools/audit_step10_source_evidence.py")
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
BASE = "1" * 40
HEAD = "2" * 40
BASE_TREE = "8838424b22ffe67bb14e641630229f2785c621f2"
HEAD_TREE = "2ff3d32c74c0a8b7ebce4dcf80ab2bf0a62cf6a8"


def zipped(rows, comment=b""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.comment = comment
        for name, data, mode in rows:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = mode << 16
            z.writestr(info, data)
    return buf.getvalue()


def inner(commit, x, *, extra=(), run_mode=0o100755):
    return zipped([("src/pve_deepaudit/demo.py", b"x = " + x + b"\n", 0o100644),
                   ("tests/test_demo.py", b"test\n", 0o100644), ("run", b"#!/bin/sh\n", run_mode), *extra], commit.encode())


def artifact(*, candidate=None, index_change=None, summary_change=None, manifest_change=None):
    base = inner(BASE, b"1")
    head = inner(HEAD, b"2") if candidate is None else candidate
    rows = [{"path": "src/pve_deepaudit/demo.py", "git_blob_sha": "7d4290a117a4ddcc11daae7ea675841033830c8f", "primary_disposition": "KEEP", "lines": 1},
            {"path": "tests/test_demo.py", "git_blob_sha": "9daeafb9864cf43055ae93beb0afd6c7d144bfa4", "primary_disposition": "KEEP", "lines": 1}]
    index = {"schema": "pve-deepaudit-universal-transition-ast-v1", "baseline": BASE, "tree": BASE_TREE, "scope": "fixture", "totals": {"files": 2}, "files": rows}
    if index_change:
        index_change(index)
    raw = json.dumps(index).encode()
    summary = {**index, "index_sha256": hashlib.sha256(raw).hexdigest(), "files": [{"path": row["path"], "disposition": row["primary_disposition"], "lines": row["lines"], "functions": 0, "calls": 0, "assertions": 0, "separate_dependency_leads": 0} for row in index["files"]]}
    if summary_change:
        summary_change(summary)
    manifest = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n" for name, data in zip(a.SOURCE_NAMES, (base, head)))
    if manifest_change:
        manifest = manifest_change(manifest)
    return zipped([(a.SOURCE_NAMES[0], base, 0o100644), (a.SOURCE_NAMES[1], head, 0o100644),
                   (a.CHECKSUM_NAME, manifest.encode(), 0o100644), (a.INDEX_NAME, raw, 0o100644),
                   (a.SUMMARY_NAME, json.dumps(summary).encode(), 0o100644)])


class Step10SourceEvidenceTests(unittest.TestCase):
    def verify(self, data, sha=None):
        with patch.object(a, "BASE_COMMIT", BASE), patch.object(a, "BASE_TREE", BASE_TREE):
            return a.verify_source_artifact(data, expected_sha256=sha or hashlib.sha256(data).hexdigest(), expected_commit=HEAD, expected_tree=HEAD_TREE)

    def test_exact_source_artifact_never_promotes_full_gate(self):
        result = self.verify(artifact())
        self.assertTrue(result["source_identity_verified"])
        self.assertEqual(result["source_archives"][a.SOURCE_NAMES[1]]["tree"], HEAD_TREE)
        self.assertEqual(result["indexed_baseline_files"], 2)
        for key in ("ci_success_verified", "semantic_acceptance_verified", "step10_complete"):
            self.assertIs(result[key], False)

    def test_exact_outer_and_inner_hash_tree_commit_mismatches(self):
        with self.assertRaises(ValueError):
            self.verify(artifact(), "0" * 64)
        for data in (artifact(candidate=inner(BASE, b"2")), artifact(candidate=inner(HEAD, b"1")),
                     artifact(candidate=inner(HEAD, b"2", run_mode=0o100644)),
                     artifact(manifest_change=lambda s: "0" * 64 + s[64:])):
            with self.subTest(data_sha=hashlib.sha256(data).hexdigest()), self.assertRaises(ValueError):
                self.verify(data)

    def test_reject_ambiguous_zip_paths_and_object_modes(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            bad = [inner(HEAD,b"2",extra=[("run",b"duplicate",0o100644)]),
                   inner(HEAD,b"2",extra=[("../outside",b"x",0o100644)]),
                   inner(HEAD,b"2",extra=[("tests",b"conflict",0o100644)]),
                   inner(HEAD,b"2",extra=[("link",b"target",0o120000)])]
        for candidate in bad:
            with self.subTest(candidate_sha=hashlib.sha256(candidate).hexdigest()), self.assertRaises(ValueError):
                self.verify(artifact(candidate=candidate))

    def test_reject_index_blob_scope_summary_and_manifest_drift(self):
        changes = [artifact(index_change=lambda d: d["files"][0].update(git_blob_sha="0"*40)),
                   artifact(index_change=lambda d: d["files"].pop()),
                   artifact(summary_change=lambda d: d.update(index_sha256="0"*64)),
                   artifact(summary_change=lambda d: d["files"][0].update(calls=42)),
                   artifact(manifest_change=lambda s: s.splitlines()[0]+"\n"+s.splitlines()[0]+"\n")]
        for data in changes:
            with self.subTest(data_sha=hashlib.sha256(data).hexdigest()), self.assertRaises(ValueError):
                self.verify(data)
