"""osquery offline fixed-column package-only import; never execute SQL."""
from pathlib import Path
import json
import tempfile
import unittest
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.osquery_adapter import import_osquery_packages


class OsqueryAdapterTests(unittest.TestCase):
    def test_input_minimized_no_names_or_versions_persisted(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "rows.json"
            p.write_text(json.dumps([{"name": "private-package-123",
                                      "version": "secret_version-1.2"}]))
            store = EvidenceStore(Path(root) / "ev")
            findings, meta, projected = import_osquery_packages(
                "host=" + str(p), store)
            self.assertEqual(projected["package_rows"], 1)
            self.assertEqual(len(projected["distinct_package_version_hashes"]), 1)
            content = json.dumps(projected) + json.dumps(findings)
            content += (store.path / store.manifest()[0]["path"]).read_text()
            self.assertNotIn("private-package-123", content)
            self.assertNotIn("secret_version", content)
            self.assertEqual(meta["trust"], "external-unverified")

    def test_unexpected_process_environment_field_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "bad.json"
            p.write_text(json.dumps([{"name": "bash", "version": "1",
                                      "cmdline": "password=leak"}]))
            store = EvidenceStore(Path(root) / "ev")
            with self.assertRaises(ValueError):
                import_osquery_packages("host=" + str(p), store)
            self.assertEqual(store.manifest(), [])

if __name__ == "__main__":
    unittest.main()
