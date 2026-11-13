"""PBS 4.2 parent-scoped namespace GET: strict path grammar, bounded traversal and privacy."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.pbs_inventory_assurance import is_safe_inventory_path
from pve_deepaudit.pbs_readonly import _get_json, collect_pbs_readonly


class PBSNamespaceChildrenV0523Tests(unittest.TestCase):
    def test_parent_query_allowlist_rejects_crawling_options(self):
        for path in (
            "admin/datastore/main/namespace?parent=team/dev&max-depth=1",
            "admin/datastore/main/namespace?max-depth=1&parent=team/dev",
        ):
            self.assertTrue(is_safe_inventory_path(path))
        for path in (
            "admin/datastore/main/namespace?parent=team/dev&max-depth=7",
            "admin/datastore/main/namespace?parent=../private&max-depth=1",
            "admin/datastore/main/namespace?parent=team&max-depth=1&start=0",
            "admin/datastore/main/namespace?parent=team&parent=private&max-depth=1",
            "admin/datastore/main/namespace?parent=team&max-depth=1&extra=",
            "admin/datastore/main/groups?ns=team&extra=",
            "admin/datastore/main/namespace?parent=team",
        ):
            self.assertFalse(is_safe_inventory_path(path), path)
            with self.assertRaises(ValueError):
                _get_json("https://invalid.example", path, "token", None, 1)

    def _exercise(self, ns_rows, *, visible=True):
        paths = []
        def get(_, path, *__):
            paths.append(path)
            if path == "version":
                return {"version": "4.2.10-1"}, "a" * 64
            if path == "admin/datastore":
                return ([{"store": "secretstore"}] if visible else []), "a" * 64
            if path.endswith("/status"):
                return {"total": 500, "used": 100}, "a" * 64
            if "/namespace?parent=" in path:
                return ns_rows, "a" * 64
            if "/namespace?" in path:
                return [{"ns": "PRIVATE/ns"}], "a" * 64
            if "/groups" in path or "/snapshots" in path:
                return [], "a" * 64
            if path in ("admin/verify", "admin/gc", "admin/prune"):
                return [], "a" * 64
            raise AssertionError(path)
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "pbs-token"
            token.write_text("PBSAPIToken=reader@pbs!audit:top-secret123456")
            token.chmod(0o600)
            store = EvidenceStore(Path(tmp) / "evidence")
            with patch("pve_deepaudit.pbs_readonly._get_json", side_effect=get):
                model, findings = collect_pbs_readonly(
                    "https://private-pbs.invalid", token, store,
                    datastore_inventory=True, namespace_children=True,
                    snapshot_targets=("secretstore/PRIVATE/ns",))
            evidence = "\n".join((store.path / x["path"]).read_text()
                                 for x in store.manifest())
        return model, findings, paths, evidence

    def test_explicit_child_query_only_and_no_parent_text_in_evidence(self):
        model, findings, paths, evidence = self._exercise(
            [{"ns": "PRIVATE/ns/child-one"}, {"ns": "PRIVATE/ns"}])
        self.assertIn(
            "admin/datastore/secretstore/namespace?parent=PRIVATE/ns&max-depth=1",
            paths)
        self.assertEqual(sum("namespace?parent=" in p for p in paths), 1)
        self.assertEqual(len(model["namespace_children"]), 1)
        item = next(iter(model["namespace_children"].values()))
        self.assertEqual(item["visible_namespaces"], 2)
        self.assertTrue(item["explicit_parent_scoped"])
        self.assertFalse(item["recursive_coverage_proven"])
        self.assertFalse(any(x["rule_id"] == "PBS_NAMESPACE_CHILDREN_UNKNOWN"
                             for x in findings))
        for leak in ("secretstore", "PRIVATE", "child-one",
                     "top-secret123456", "private-pbs.invalid"):
            self.assertNotIn(leak, evidence)

    def test_mismatched_server_results_are_unknown(self):
        model, findings, _, _ = self._exercise([{"ns": "other-store/foreign"}])
        item = next(iter(model["namespace_children"].values()))
        self.assertEqual(item["status"], "unknown")
        self.assertIn("PBS_NAMESPACE_CHILDREN_UNKNOWN",
                      {x["rule_id"] for x in findings})

    def test_acl_filtered_datastore_never_claims_empty_namespace(self):
        model, _, paths, _ = self._exercise([], visible=False)
        self.assertFalse(any("namespace?parent=" in x for x in paths))
        self.assertEqual(next(iter(model["namespace_children"].values()))
                         ["status"], "unknown")

    def test_flag_without_inventory_or_explicit_parent_rejected_before_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            token.write_text("PBSAPIToken=user@pbs!audit:top-secret123456")
            token.chmod(0o600)
            output = EvidenceStore(Path(tmp) / "evidence")
            for selected, inventory in (
                (("store/ns",), False), (("store",), True), ((), True),
            ):
                with self.subTest(selected=selected, inventory=inventory):
                    with self.assertRaises(ValueError):
                        collect_pbs_readonly("https://pbs.invalid", token, output,
                            datastore_inventory=inventory,
                            namespace_children=True, snapshot_targets=selected)


if __name__ == "__main__":
    unittest.main()
