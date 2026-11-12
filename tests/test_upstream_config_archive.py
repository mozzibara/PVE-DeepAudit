"""ProxSave-inspired host configuration archive integrity, no restore/secret readback."""
import tempfile
from pathlib import Path
import json
import unittest
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.config_archive import inspect_host_archives


class HostArchiveTests(unittest.TestCase):
    def test_equal_bytes_distinct_inodes_only_proves_local_equality(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / "main.tar.gz", Path(root) / "copy.tar.gz"
            for p in (a, b):
                p.write_bytes(b"Secret root config: not-to-be-persisted" * 10)
                p.chmod(0o600)
            store = EvidenceStore(Path(root) / "evidence")
            metrics, findings = inspect_host_archives(
                ["node=" + str(a)], ["node=" + str(b)], store)
            self.assertTrue(metrics["archives"][0]["second_copy_same_bytes"])
            self.assertTrue(metrics["archives"][0]["separate_file_inode"])
            self.assertEqual(findings[0]["severity"], "unknown")
            serialized = json.dumps(metrics) + " ".join(
                (store.path / r["path"]).read_text() for r in store.manifest())
            self.assertNotIn("Secret root config", serialized)
            self.assertNotIn(str(a), serialized)
            self.assertNotIn(str(b), serialized)

    def test_copy_mismatch_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / "primary", Path(root) / "second"
            a.write_bytes(b"original")
            b.write_bytes(b"changed")
            a.chmod(0o600)
            b.chmod(0o600)
            store = EvidenceStore(Path(root) / "ev")
            _, findings = inspect_host_archives(["x=" + str(a)],
                                                ["x=" + str(b)], store)
            self.assertEqual(findings[0]["rule_id"], "HOST_CONFIG_COPY_HASH_MISMATCH")
            alias = Path(root) / "alias"
            alias.symlink_to(a)
            _, findings = inspect_host_archives(["y=" + str(alias)], [], store)
            self.assertEqual(findings[0]["rule_id"],
                             "HOST_CONFIG_ARCHIVE_INTEGRITY_UNKNOWN")
            a.chmod(0o644)
            _, findings = inspect_host_archives(["z=" + str(a)], [], store)
            self.assertEqual(findings[0]["severity"], "unknown")

if __name__ == "__main__":
    unittest.main()
