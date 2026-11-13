"""PBS 4.2 bounded read-only inventory, ACL and privacy regression."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.pbs_inventory_assurance import (
    is_safe_inventory_path, file_query, safe_datastores, project_groups,
    project_files, project_status, project_namespaces,
)
from pve_deepaudit.pbs_readonly import collect_pbs_readonly, _get_json


class PBSInventoryTests(unittest.TestCase):
    def test_exact_read_only_paths_not_destructive_download_or_unsafe_queries(self):
        for valid in (
            "admin/datastore", "admin/datastore/secure/status",
            "admin/datastore/secure/groups?ns=team/sub",
            "admin/datastore/secure/namespace?max-depth=1",
            "admin/datastore/secure/files?backup-type=vm&backup-id=100&backup-time=1790000000",
        ):
            self.assertTrue(is_safe_inventory_path(valid), valid)
        for invalid in (
            "admin/datastore/secure/verify",
            "admin/datastore/secure/namespace?max-depth=7",
            "admin/datastore/secure/prune", "admin/datastore/secure/download",
            "admin/datastore/secure/files?backup-type=vm&backup-id=../etc&backup-time=1790000000",
            "admin/datastore/secure/files?backup-type=vm&backup-id=100&backup-time=1790000000&file-name=secret",
            "admin/datastore/secure/groups?ns=../private",
            "admin/datastore/secure/status?verbose=1",
        ):
            self.assertFalse(is_safe_inventory_path(invalid), invalid)
        for invalid in ("admin/datastore/secure/download",
                        "admin/datastore/secure/prune",
                        "admin/datastore/secure/files?file-name=sensitive"):
            with self.assertRaises(ValueError):
                _get_json("https://invalid.example:8007", invalid,
                          "a", None, 2)

    def test_schema_projection_no_selectors_or_filenames(self):
        self.assertEqual(safe_datastores([{"store": "secret_store", "comment": "PRIVATE-NOTE"}]),
                         ["secret_store"])
        self.assertIsNone(safe_datastores([{"store": "../bad"}]))
        self.assertIsNone(project_groups([{"backup-id": "s", "backup-type": "unknown"}]))
        self.assertEqual(project_groups([
            {"backup-type": "vm", "backup-id": "SECRET-DEVICE", "backup-count": 2}
        ])["visible_groups"], 1)
        status = project_status({"total": 1000, "used": 500,
                                 "path": "/home/PRIVATE-NAME"})
        self.assertNotIn("PRIVATE", json.dumps(status))
        files = project_files([
            {"filename": "index.json.blob", "size": 120},
            {"filename": "backup-SECRET-DEVICE.fidx", "size": 80},
            {"filename": "secret-user.txt", "size": None}])
        self.assertTrue(files["manifest_listed"])
        self.assertEqual(files["visible_files"], 3)
        self.assertNotIn("SECRET", json.dumps(files))
        self.assertEqual(project_namespaces([{"ns": "SECRET-NAMESPACE"}])
                         ["visible_namespaces"], 1)
        self.assertIsNone(file_query("store", "", {
            "backup-type": "vm", "backup-id": "../bad", "backup-time": 1790000000}))

    @patch("pve_deepaudit.pbs_readonly._get_json")
    def test_opt_in_version_gated_inventory_and_private_evidence(self, get):
        def fixture(origin, path, auth, ctx, timeout):
            if path == "version":
                return ({"version": "4.2.10-1"}, "a" * 64)
            if path in ("admin/verify", "admin/gc", "admin/prune"):
                return ([], "b" * 64)
            if path == "admin/datastore":
                return ([{"store": "secretstore", "comment": "SECRET-COMMENT"}], "c" * 64)
            if path.endswith("/status"):
                return ({"total": 100000, "used": 50000, "path": "PRIVATE-PATH"}, "d" * 64)
            if path.endswith("/namespace?max-depth=1"):
                return ([{"ns": "secret-ns"}], "e" * 64)
            if "/groups" in path:
                return ([{"backup-type": "vm", "backup-id": "SECRET-ID",
                          "backup-count": 1}], "f" * 64)
            if "/snapshots" in path:
                return ([{"backup-type": "vm", "backup-id": "123",
                          "backup-time": 1790000000}], "1" * 64)
            if "/files?" in path:
                return ([{"filename": "index.json.blob", "size": 99},
                         {"filename": "PRIVATE-FILE.img.fidx", "size": 100}], "2" * 64)
            raise AssertionError("unexpected route: " + path)

        get.side_effect = fixture
        with tempfile.TemporaryDirectory() as temp:
            key = Path(temp) / "token"
            key.write_text("PBSAPIToken=user@pbs!readonly:1234567890abcdef")
            key.chmod(0o600)
            store = EvidenceStore(Path(temp) / "evidence")
            result, findings = collect_pbs_readonly(
                "https://pbs.invalid", key, store,
                snapshot_targets=("secretstore/secret-ns",),
                datastore_inventory=True)
            self.assertEqual(result["server_version"], "4.2")
            self.assertEqual(len(result["datastores"]), 1)
            self.assertEqual(len(result["groups"]), 1)
            self.assertEqual(len(result["files"]), 1)
            self.assertEqual(len(result["namespaces"]), 1)
            self.assertFalse(findings)
            all_evidence = "\n".join((store.path / record["path"]).read_text()
                                     for record in store.manifest())
            for secret in ("secretstore", "secret-ns", "SECRET-ID", "PRIVATE",
                           "PBSAPIToken", "pbs.invalid", "PRIVATE-FILE"):
                self.assertNotIn(secret, all_evidence)

    @patch("pve_deepaudit.pbs_readonly._get_json")
    def test_unsupported_family_fails_closed_no_inventory_dispatch(self, get):
        def fixture(origin, path, auth, ctx, timeout):
            if path == "version":
                return ({"version": "3.4.0"}, "a" * 64)
            return ([], "a" * 64)
        get.side_effect = fixture
        with tempfile.TemporaryDirectory() as temp:
            key = Path(temp) / "auth"
            key.write_text("PBSAPIToken=user@pbs!readonly:1234567890abcdef")
            key.chmod(0o600)
            output, findings = collect_pbs_readonly(
                "https://pbs.invalid", key,
                EvidenceStore(Path(temp) / "out"), datastore_inventory=True)
            self.assertEqual(len(output["datastores"]), 0)
            self.assertIn("PBS_INVENTORY_VERSION_UNKNOWN",
                          {x["rule_id"] for x in findings})
            self.assertFalse(any(path.startswith("admin/datastore")
                                 for _, path, *_ in get.call_args_list
                                 for _ in ())) # asserted below with call arguments
            self.assertEqual([call.args[1] for call in get.call_args_list],
                             ["admin/verify", "admin/gc", "admin/prune", "version"])


if __name__ == "__main__":
    unittest.main()
