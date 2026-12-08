"""Synthetic tests for static indexing; no audited imports or execution."""
import ast
import unittest
from tools.audit_universal_transition import Index, candidate_edges, blob_sha


class TransitionASTTests(unittest.TestCase):
    def test_functions_calls_asserts_and_lexical_candidates(self):
        code = """from pve_deepaudit import privacy_projection as pp
def helper():
    return 1
class Cases:
    def test_case(self):
        assert helper() == 1
        self.assertEqual(pp.token(b'x','d','v'), 'z')
        with self.assertRaises(ValueError):
            self.call()
    def call(self):
        return helper()
"""
        idx = Index("tests/test_fixture.py")
        idx.visit(ast.parse(code))
        item = {"path": idx.path, "functions": idx.functions, "calls": idx.calls, "imports": idx.imports}
        candidate_edges(item, {"pve_deepaudit.privacy_projection": "SEPARATE"})
        self.assertEqual(len(idx.functions), 3)
        self.assertEqual(len(idx.assertions), 3)
        self.assertEqual(sum(f["test"] for f in idx.functions), 1)
        self.assertTrue(any(c.get("target_disposition") == "SEPARATE" for c in idx.calls))
        self.assertTrue(any(c["candidate_target"] == "tests/test_fixture.py:Cases.call" for c in idx.calls))
        self.assertTrue(all(c["resolution"] in ("LEXICAL_CANDIDATE", "UNRESOLVED") for c in idx.calls))
        self.assertTrue(all("line" in a and "expression" in a for a in idx.assertions))

    def test_nonliteral_call_remains_unresolved(self):
        idx = Index("src/pve_deepaudit/fixture.py")
        idx.visit(ast.parse("factory()()"))
        candidate_edges({"path": idx.path, "functions": idx.functions, "calls": idx.calls, "imports": idx.imports}, {})
        self.assertTrue(all(c["resolution"] == "UNRESOLVED" for c in idx.calls))

    def test_git_blob_identity(self):
        self.assertEqual(blob_sha(b""), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")
